"""Own a crawler subprocess without forwarding wallet secrets to it."""
from contextlib import contextmanager
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time
import tomllib
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
import json
import re

ROOT = Path(__file__).resolve().parents[1]


def rust_environment(secret_names=()):
    return {key: value for key, value in os.environ.items()
        if key not in secret_names and not any(part in key.upper() for part in ("PRIVATE_KEY", "MNEMONIC", "SEED_PHRASE"))}


def rpc_endpoint(config, stable_rpc=False):
    if stable_rpc:
        address = config.get('rpc_listen_addr','127.0.0.1:8000')
        parsed = urlsplit('http://' + address)
        if not parsed.hostname or not parsed.port or parsed.path:
            raise ValueError('rpc_listen_addr must contain a host and a nonzero port')
        host = {'0.0.0.0':'127.0.0.1','::':'::1'}.get(parsed.hostname,parsed.hostname)
        host = '['+host+']' if ':' in host else host
        return address,f'http://{host}:{parsed.port}/rpc'
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1',0))
        port = reservation.getsockname()[1]
    return f'127.0.0.1:{port}',f'http://127.0.0.1:{port}/rpc'


@contextmanager
def running_crawler(config_path, no_build=False, secret_names=(), stable_rpc=False, journal_path=None):
    env = rust_environment(secret_names)
    if not no_build:
        subprocess.run(["cargo", "build", "--locked"], cwd=ROOT, env=env, check=True)
    config_path = Path(config_path).resolve()
    text = config_path.read_text(encoding="utf-8")
    config = tomllib.loads(text)
    if journal_path is not None:
        import tomlkit
        document=tomlkit.parse(text)
        document['transaction_journal_path']=str(Path(journal_path).resolve())
        text=tomlkit.dumps(document)
    if config.get("chain_spec_path"):
        # Preserve paths in custom configurations moved into the temporary directory.
        genesis = Path(config["chain_spec_path"]).resolve()
        text = text.replace('chain_spec_path = ' + json.dumps(config["chain_spec_path"]),
            'chain_spec_path = ' + json.dumps(str(genesis)))
    address,url = rpc_endpoint(config,stable_rpc)
    if stable_rpc:
        parsed = urlsplit(url)
        try:
            check = socket.create_connection((parsed.hostname,parsed.port),timeout=0.5)
        except OSError: pass
        else:
            check.close()
            raise RuntimeError(f'RPC address {address} is already in use. Close the other crawler or attach with --connect {url}')
    text = re.sub(r'(?m)^\s*rpc_listen_addr\s*=.*$', 'rpc_listen_addr = '+json.dumps(address), text, count=1)
    if "rpc_listen_addr" not in config:
        text += '\nrpc_listen_addr = '+json.dumps(address)+'\n'
    for field in ("p2p_listen_addr", "discv4_listen_addr"):
        if field in config:
            text = text.replace(config[field], "0.0.0.0:0")
    binary = Path(env.get("CARGO_TARGET_DIR", str(ROOT / "target"))) / "debug" / ("eth-p2p-crawler.exe" if os.name == "nt" else "eth-p2p-crawler")
    logs = ROOT / "logs"
    logs.mkdir(exist_ok=True)
    log_path = logs / f'crawler-{urlsplit(url).port}.log'
    with tempfile.TemporaryDirectory(prefix="crawler-") as temporary:
        temporary_config = Path(temporary) / "config.toml"
        temporary_config.write_text(text, encoding="utf-8")
        with log_path.open("w", encoding="utf-8") as output:
            flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
            process = subprocess.Popen([str(binary), "--config-path", str(temporary_config)],
                cwd=ROOT, env=env, stdout=output, stderr=subprocess.STDOUT, creationflags=flags)
            try:
                deadline = time.monotonic()+20
                while True:
                    if process.poll() is not None:
                        raise RuntimeError(f'Crawler exited before RPC startup; see {log_path}')
                    try:
                        request = Request(url,data=json.dumps({'jsonrpc':'2.0','id':1,'method':'eth_chainId','params':[]}).encode(),headers={'Content-Type':'application/json'})
                        with urlopen(request,timeout=0.5) as response:
                            ready = json.load(response)
                        if isinstance(ready.get('result'),str): break
                    except (OSError,ValueError): pass
                    if time.monotonic() >= deadline:
                        raise RuntimeError(f'Crawler RPC did not become ready; see {log_path}')
                    time.sleep(0.1)
                yield url, process
            finally:
                if process.poll() is None:
                    process.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
