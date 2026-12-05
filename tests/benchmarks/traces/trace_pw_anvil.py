# TUNABLE PARAMETERS
OUT_NAME = "trace_pw_anvil.out.txt"   # written to --out-dir (default: this folder, replacing the committed trace)

"""Traces 1 and 3: the full graph in PolicyWallet mode against a LOCAL anvil chain (started with --chain-id 11155111, no network).
Scripted planner output (no LLM). Session key: a fresh random key in a temp home; owner: anvil's public test key #0.
Mirrors tests/test_policy_wallet/test_session_signer.py fixtures."""
import json, os, shutil, socket, subprocess, sys, tempfile, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]   # repo root (benchmarks/traces/<this file>)
sys.path[:0] = [str(ROOT / "source" / "src"), str(ROOT), str(ROOT / "tests" / "benchmarks")]
import _repro


class _Tee:
    """stdout that also keeps what was printed, so the trace is written to <out-dir>/<name>.out.txt at exit."""

    def __init__(self, real):
        self.real, self.parts = real, []

    def write(self, text):
        self.parts.append(text)
        return self.real.write(text)

    def flush(self):
        self.real.flush()


def _begin(name):
    """Parse --out-dir, pin the address-book dates, start capturing stdout. Returns (tee, target path)."""
    import argparse
    ap = argparse.ArgumentParser(description=__doc__)
    _repro.add_args(ap, limit=False)
    args = ap.parse_args()
    target = _repro.out_dir(args, Path(__file__).resolve().parent) / name
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    tee = _Tee(sys.stdout)
    sys.stdout = tee
    return tee, target


def _finish(tee, target, label, pinned):
    """Write the captured trace (user paths scrubbed, LF line ends) and print the 3-line summary on stderr."""
    sys.stdout = tee.real
    text = _repro.scrub_text("".join(tee.parts))
    target.write_bytes(text.replace("\r\n", "\n").encode("utf-8"))
    traces = sum(1 for line in text.splitlines() if line.startswith("=== "))
    print(_repro.summary_lines(label, [target], f"{traces} traces; address-book dates pinned: {pinned}", 0), file=sys.stderr)


_TEE, _TARGET = _begin(OUT_NAME)
HOME = Path(tempfile.mkdtemp(prefix="iceberg_trace_"))
os.environ["ICEBERG_SESSION_HOME"] = str(HOME)
import agent.wallet_stub  # noqa: F401
_PINNED = _repro.pin_contact_dates()   # undated address-book entries get a fixed date, not the fixture file's mtime
from eth_account import Account
from eth_utils import to_checksum_address
from langgraph.types import Command

PASSWORD = "trace-password-123"
CHAIN = int(os.environ.get("TRACE_CHAIN", "11155111"))   # anvil started with the Sepolia chain id: Stage 6 knows Sepolia, not 31337
BOB = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"                                  # anvil #2
ANVIL = shutil.which("anvil") or str(Path.home() / ".foundry/bin/anvil.exe")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


port = free_port()
proc = subprocess.Popen([ANVIL, "--port", str(port), "--chain-id", str(CHAIN), "--silent"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    from policy_wallet.rpc import Rpc
    rpc = Rpc(f"http://127.0.0.1:{port}")
    for _ in range(100):
        try:
            rpc.chain_id()
            break
        except Exception:
            time.sleep(0.1)
    sys.path.insert(0, str(ROOT / "tests" / "unit" / "test_policy_wallet"))
    from test_session_signer import Owner as _Owner, bare_ctor, OUT

    class Owner(_Owner):
        def send(self, to, data="0x", value=0, gas=5_000_000):
            tx = {"type": 2, "chainId": CHAIN, "nonce": self.rpc.nonce(self.acct.address), "to": to, "value": value,
                  "gas": gas, "maxFeePerGas": 10 ** 10, "maxPriorityFeePerGas": 10 ** 9, "data": data}
            if to is None:
                del tx["to"]
            r = self.rpc.wait_receipt(self.rpc.send_raw("0x" + bytes(self.acct.sign_transaction(tx).raw_transaction).hex()))
            assert r["status"] == "0x1", r
            return r
    from policy_wallet.keystore import encrypt_key, write_new
    from policy_wallet.config import Paths
    session = Account.create()
    write_new(Paths.keystore, encrypt_key(bytes(session.key), PASSWORD, session.address))
    Paths.policy.write_text(json.dumps({"chainId": CHAIN, "maxEthPerTx": "2", "dailyLimitEth": "5", "privateRecipients": {}}))
    owner = Owner(rpc)
    wallet = to_checksum_address(owner.deploy(OUT / "PolicyWallet.sol" / "PolicyWallet.json", bare_ctor(owner.acct.address)))
    owner.call(wallet, "setRecipient", BOB, True)
    owner.call(wallet, "setSession", session.address, int(time.time()) + 86400, 2 * 10**18, 3 * 10**18)  # per-tx 2, daily 3 ETH
    owner.send(wallet, value=10 * 10**18)
    owner.send(session.address, value=10**18)
    Paths.wallet.write_text(json.dumps({"address": wallet, "chainId": CHAIN}))
    print(f"[setup] anvil 127.0.0.1:{port} chain {rpc.chain_id()}; PolicyWallet {wallet}; owner {owner.acct.address}; "
          f"session key {session.address} (scrypt/AES-GCM keystore in a temp home); on-chain per-tx 2 ETH, daily 3 ETH; allowlist [bob]")

    from agent.graph import build_graph
    from agent import runlog
    from bridge import CedarConnector
    from core import parse_address
    from llm import PLLM
    from policy_wallet.agent import PolicyWalletAccount
    from policy_wallet.signer import SessionSigner
    from security import PromptGuard, RawSegment, Source
    from signing import PolicyEngine, TransactionSecurityModule

    signer = SessionSigner(rpc)
    base = PolicyWalletAccount.connect(signer)
    base.contacts = {"bob": parse_address(BOB)}

    def plan(text, amount):
        a, b = text.index(amount), text.index("bob")
        return {"kind": "plan", "steps": [
            {"id": "to", "op": "contact", "name": {"span": {"segment": 0, "start": b, "end": b + 3, "text": "bob"}}},
            {"id": "amt", "op": "amount", "value": {"span": {"segment": 0, "start": a, "end": a + len(amount), "text": amount}}},
            {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}]}

    def run(label, text, amount, password=PASSWORD, rules=()):
        seen = []

        def chat(system, user, schema):
            seen.append(json.loads(user))
            return json.dumps(plan(text, amount))
        engine = PolicyEngine(base.contacts, chain_id=CHAIN)
        sm = TransactionSecurityModule(engine)
        for r in rules:
            p = engine.propose(r)
            print("  [cedar propose] readback:", list(p.readback), "| loosens:", p.loosens, "| warnings:", list(p.warnings))
            engine.commit(p)
        connector = CedarConnector(sm, validate_transfers=True)
        g = build_graph(PLLM(chat), extract=lambda t, f, q: None, wallet_factory=base.fresh, connector=connector,
                        prompt_guard=PromptGuard(scorer=lambda t: 0.0), policy_wallet=signer, gmail_client=False)
        cfg = {"configurable": {"thread_id": label}}
        print(f"\n=== {label}  USER: {text!r}")
        nonce0 = rpc.nonce(session.address)
        st = g.invoke({"raw_input": [RawSegment(Source.USER, text)]}, cfg)
        print("  planner input user_segments:", [s["text"] for s in seen[0]["user_segments"]],
              "| hidden_segments:", seen[0]["hidden_segments"], "| contacts:", seen[0]["contacts"])
        print("  model proposed (scripted):", json.dumps(plan(text, amount)["steps"]))
        v, ex = st.get("verify"), st.get("exec")
        print("  verify:", getattr(v, "status", None), list(getattr(v, "readback", ())))
        den = getattr(ex, "denial", None) or getattr(ex, "error", None)
        print("  exec:", getattr(ex, "status", None), "| denial:", getattr(den, "reason", den),
              "| flags:", [f.code for f in getattr(ex, "flags", [])])
        wr = st.get("wallet_review") or {}
        print("  stage6 review:", wr.get("verdict"), [y for y in wr.get("rules", []) if y.get("status") in ("REJECT", "CLARIFY")][:3])
        if "__interrupt__" not in st:
            print("  stopped_at:", st.get("stopped_at"), "| nothing prepared or signed; session-key nonce",
                  nonce0, "->", rpc.nonce(session.address))
            return
        preview = st["__interrupt__"][0].value
        print("  approval card:", preview.get("summary"), "| digest", str(preview.get("digest"))[:16] + "...",
              "| risk_flags:", [(f["code"], f["high"]) for f in preview.get("risk_flags", [])], "| required_acks:", preview.get("required_acks"))
        acks = list(preview.get("required_acks") or [])   # the user ticks every warning on the card
        st = g.invoke(Command(resume={"decision": "approve", "digest": preview["digest"], "acknowledged": acks}), cfg)
        if "__interrupt__" not in st:
            print("  after decision:", st.get("pw_result"), st.get("stopped_at"))
            return
        sign = st["__interrupt__"][0].value
        res = signer.approve_and_send(sign["pendingId"], sign["digest"], password)
        print("  approve_and_send ->", res.status, "|", res.reason, "| tx_hash:", res.tx_hash)
        st = g.invoke(Command(resume="done"), cfg)
        print("  pw_result in graph state:", st.get("pw_result"))
        if res.tx_hash:
            r = rpc.wait_receipt(res.tx_hash)
            print("  local anvil receipt: status", r["status"], "| from", r["from"], "| to", r["to"], "| gasUsed", int(r["gasUsed"], 16))
        rec = runlog.build_record(st, 0.0, label=label)
        print("  run record (not saved) keys:", sorted(rec)[:30])
        print("  stage_timings (ms):", rec.get("stage_timings"))
        print("  password in run record?", PASSWORD in json.dumps(rec, default=str))

    run("T1", "send 0.001 eth to bob", "0.001 eth")
    run("T3a", "send 2.5 eth to bob", "2.5 eth")
    run("T3b", "send 1 eth to bob", "1 eth", rules=[{"kind": "policy_edit", "changes": [{"op": "add", "rule": {"conditions": [
        {"field_source": "ethereum_transaction", "field": "value", "operator": "gt", "value": {"amount": "0.5", "unit": "ETH"}}]}}]}])
    run("T3c", "send 0.002 eth to bob", "0.002 eth", password="wrong-password")
    from policy_wallet import abi
    from policy_wallet.rpc import RpcError
    attacker = Account.create().address
    try:
        rpc.estimate_gas(session.address, wallet, abi.encode_call("execute", attacker, 10**18))
        print("\n=== T3d UNEXPECTED: accepted")
    except RpcError as e:
        print(f"\n=== T3d session key calls PolicyWallet.execute(<new address>, 1 ETH) directly -> revert {e.revert}")
    text = Paths.audit.read_text() if Paths.audit.exists() else ""
    print("\n[signer audit.jsonl in temp home]")
    for line in text.splitlines():
        print("  ", line[:260])
    print("[password in audit?]", PASSWORD in text, "| [session private key in audit?]", session.key.hex()[2:] in text)
finally:
    proc.terminate()
    proc.wait(timeout=10)
    shutil.rmtree(HOME, ignore_errors=True)

_finish(_TEE, _TARGET, "trace_pw_anvil", _PINNED)
