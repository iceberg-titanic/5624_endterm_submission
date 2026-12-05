# TUNABLE PARAMETERS
STATE_FILES = {"bal_store_path": "bal_state.sqlite3", "layers_journal_path": "layers.journal",
               "beacon_checkpoint_path": "beacon_checkpoint", "known_peers_path": "known_peers.json",
               "good_peers_path": "good_peers.json"}   # each test crawler keeps these next to its journal
"""HTTP integration checks against an isolated crawler and synthetic local state.
No wallet key is read, peers are disabled, and no public state RPC is used.
Public signed fixtures are submitted only to test local rejection without broadcasting. Build the Rust executable before running this test file.
"""
from contextlib import ExitStack
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import signal
import socket
import sqlite3
from pathlib import Path
import tempfile
import threading
import time
import unittest
import urllib.parse
from urllib.request import Request, urlopen

from crawler_process import ROOT, running_crawler as _running_crawler
from wallet import rpc

BINARY = Path(os.environ.get('CARGO_TARGET_DIR',str(ROOT / 'target'))) / 'debug/eth-p2p-crawler.exe'
# Keys that would make a test crawler contact public services.
PUBLIC_KEYS = ('state_rpc_url', 'beacon_api_url', 'proof_rpc_pool', 'discovery_list_url')


def running_crawler(config, **options):
    """The launcher with every state file next to the test's journal (or config). The defaults (.state/ in this checkout) are
    shared with whatever ran here last, possibly on another chain ("flat state belongs to chain 1")."""
    import tomlkit
    config = Path(config)
    directory = Path(options.get("journal_path") or config).resolve().parent
    document = tomlkit.parse(config.read_text(encoding="utf-8"))
    for key, name in STATE_FILES.items():
        document[key] = str(directory / name)
    config.write_text(tomlkit.dumps(document), encoding="utf-8")
    return _running_crawler(config, **options)


def isolated(text):
    """The Sepolia profile without public endpoints and without peers."""
    for key in PUBLIC_KEYS:
        text = re.sub(rf'(?m)^{key}\s*=.*$', '', text)
    text = text.replace('max_peers_outbound = 15','max_peers_outbound = 0')
    return text.replace('max_peers_inbound = 10','max_peers_inbound = 0')


def mode(text, snap, execution_rpc):
    """The profile with its two source switches set, whatever it ships with."""
    for key, value in (('snap_enabled', snap), ('execution_rpc_enabled', execution_rpc)):
        text, replaced = re.subn(rf'(?m)^{key}\s*=.*$', f'{key} = {str(value).lower()}', text)
        assert replaced == 1, key
    return text
if not BINARY.exists():
    BINARY = Path(os.environ.get('CARGO_TARGET_DIR',str(ROOT / 'target'))) / 'debug/eth-p2p-crawler'


class StateHandler(BaseHTTPRequestHandler):
    chain = 11155111
    calls = []
    agents = []
    def log_message(self,*args): pass
    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        method = request['method']
        self.calls.append(method)
        self.agents.append(self.headers.get('User-Agent',''))
        results = {'eth_chainId':hex(self.chain),'eth_getBalance':'0x123',
            'eth_getTransactionCount':'0x7','eth_estimateGas':'0x5208',
            'eth_gasPrice':'0x77359400','eth_maxPriorityFeePerGas':'0x3b9aca00',
            'eth_getTransactionReceipt':None,'eth_blockNumber':'0x123',
            'eth_getBlockByNumber':{'number':'0x123','baseFeePerGas':'0x3b9aca00'},
            'eth_call':'0x2a',
            'eth_syncing':False}
        result = {'jsonrpc':'2.0','id':request['id'],'result':results.get(method)}
        body = json.dumps(result).encode()
        self.send_response(200)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@unittest.skipUnless(BINARY.exists(),'Run cargo build before the RPC integration tests')
class RpcServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stack = ExitStack()
        cls.addClassCleanup(cls.stack.close)
        directory = Path(cls.stack.enter_context(tempfile.TemporaryDirectory()))
        server = ThreadingHTTPServer(('127.0.0.1',0),StateHandler)
        thread = threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        cls.stack.callback(server.server_close)
        cls.stack.callback(server.shutdown)
        text = isolated((ROOT/'config.sepolia.toml').read_text(encoding='utf-8'))
        # This suite explicitly exercises the isolated synthetic RPC baseline.
        text = mode(text, snap=False, execution_rpc=True)
        cls.state_url = f"http://127.0.0.1:{server.server_port}"
        text += f'\nstate_rpc_url = "{cls.state_url}"\n'
        config = directory/'test.toml'
        config.write_text(text,encoding='utf-8')
        cls.journal=directory/'journal.sqlite3'
        cls.url,_ = cls.stack.enter_context(running_crawler(config,no_build=True,journal_path=cls.journal))

    def test_stateful_simulation_gateway_is_opt_in_and_checks_the_chain(self):
        with self.assertRaisesRegex(RuntimeError, 'Configure simulation_rpc_url'):
            rpc(self.url, 'eth_simulateV1', [{"blockStateCalls": []}, "0x1"])

        class Simulator(StateHandler):
            calls = []
            chain = 11155111

            def do_POST(self):
                request = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                self.calls.append(request)
                response = {"id": request["id"], "jsonrpc": "2.0"}
                if request["method"] == "eth_chainId":
                    response["result"] = hex(self.chain)
                elif request["method"] == "eth_getBlockByNumber":
                    response["result"] = {"hash": "0x" + "11" * 32}
                else:
                    response["error"] = {"code": 3, "message": "fixture revert", "data": "0xdeadbeef"}
                response = json.dumps(response).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(response)

        with tempfile.TemporaryDirectory() as directory, ExitStack() as cleanup:
            path = Path(directory)
            simulator = cleanup.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Simulator))
            worker = threading.Thread(target=simulator.serve_forever, daemon=True)
            worker.start()
            cleanup.callback(simulator.shutdown)
            config = path / "simulate.toml"
            profile = isolated((ROOT / "config.sepolia.toml").read_text(encoding="utf-8"))
            config.write_text(profile + (
                f'\nstate_rpc_url = "{self.state_url}"\n'
                f'simulation_rpc_url = "http://127.0.0.1:{simulator.server_port}"\n'
                f'bal_store_path = "{(path / "bal.sqlite3").as_posix()}"\n'
            ), encoding="utf-8")
            url, _ = cleanup.enter_context(running_crawler(config, no_build=True, journal_path=path / "tx.sqlite3"))
            args = [{"blockStateCalls": [{"calls": [{"data": "0x1234"}]}], "traceTransfers": True}, "0x10"]
            body = json.dumps({"jsonrpc": "2.0", "id": 5, "method": "eth_simulateV1", "params": args}).encode()
            def submit():
                request = Request(url, data=body, headers={"Content-Type": "application/json"})
                with urlopen(request) as answer:
                    return json.load(answer)

            self.assertEqual(rpc(url, "crawler_simulationParent", ["0x10"]), "0x" + "11" * 32)
            self.assertEqual(submit()["error"]["data"], "0xdeadbeef")
            self.assertEqual(Simulator.calls[-1]["params"], args)
            self.assertNotIn("eth_simulateV1", StateHandler.calls)
            Simulator.chain = 1
            self.assertIn("different chain", submit()["error"]["message"])
            self.assertEqual([item["method"] for item in Simulator.calls],
                             ["eth_getBlockByNumber", "eth_chainId", "eth_simulateV1", "eth_chainId"])

    def test_external_history_records_rejected_submissions_without_advancing_nonce(self):
        from eth_account import Account
        # Re-encoded public fixture recovers an unfunded synthetic sender on Sepolia.
        raw='0x02f87583aa36a78307910d808507204d2cb1827d0094388c818ca8b9251b393131c08a736a67ccb19297880320d04823e2701c80c001a0cf024f4815304df2867a1a74e9d2707b6abda0337d2d54a4438d453f4160f190a07ac0e6b3bc9395b5b9c8b9e6d77204a236577a5b18467b9175c01de4faa208d9'
        self.assertEqual(rpc(self.url,'net_peerCount',[]),'0x0')
        for _ in range(2):
            with self.assertRaisesRegex(RuntimeError,'No connected peers'):
                rpc(self.url,'eth_sendRawTransaction',[raw])
        page=rpc(self.url,'crawler_externalTransactions',[0,50])
        self.assertEqual(page['total'],1)
        row=page['transactions'][0]
        self.assertEqual(row['status'],'rejected')
        self.assertEqual(row['attempts'],2)
        self.assertEqual(row['nonce'],495885)
        self.assertIsNone(rpc(self.url,'crawler_nextNonce',[Account.recover_transaction(raw)]))
        other=raw.replace('8307910d','8307910e')
        with self.assertRaisesRegex(RuntimeError,'No connected peers'):
            rpc(self.url,'eth_sendRawTransaction',[other],source='queue')
        self.assertEqual(rpc(self.url,'crawler_externalTransactions',[])['total'],1)

    def test_pending_nonce_uses_local_floor_but_latest_remains_chain_state(self):
        sender='0x'+'22'*20
        database=sqlite3.connect(self.journal,timeout=5)
        with database: database.execute('INSERT INTO accounts VALUES(?,?,?)',('11155111',sender,20))
        database.close()
        self.assertEqual(rpc(self.url,'eth_getTransactionCount',[sender,'pending']),'0x14')
        self.assertEqual(rpc(self.url,'eth_getTransactionCount',[sender,'latest']),'0x7')

    def test_network_metadata_and_batch(self):
        self.assertEqual(rpc(self.url,'eth_chainId',[]),'0xaa36a7')
        self.assertEqual(rpc(self.url,'net_version',[]),'11155111')
        self.assertTrue(rpc(self.url,'net_listening',[]))
        self.assertEqual(rpc(self.url,'eth_accounts',[]),[])
        body = [{'jsonrpc':'2.0','id':1,'method':'eth_chainId','params':[]},
            {'jsonrpc':'2.0','id':2,'method':'net_version','params':[]}]
        request = Request(self.url,data=json.dumps(body).encode(),headers={'Content-Type':'application/json'})
        with urlopen(request) as response: result=json.load(response)
        self.assertEqual([item['id'] for item in result],[1,2])

    def test_browser_preflight_and_human_readable_endpoint(self):
        request = Request(self.url,method='OPTIONS',headers={
            'Origin':'chrome-extension://nkbihfbeogaeaoehlefnkodbefgpgknn','Access-Control-Request-Method':'POST',
            'Access-Control-Request-Headers':'content-type,x-metamask-client'})
        with urlopen(request) as response:
            self.assertEqual(response.headers['Access-Control-Allow-Origin'],'chrome-extension://nkbihfbeogaeaoehlefnkodbefgpgknn')
            self.assertIn('POST',response.headers['Access-Control-Allow-Methods'])
            self.assertEqual(response.headers['Access-Control-Allow-Headers'],'*')
        with urlopen(self.url) as response: info=json.load(response)
        self.assertEqual(info['chain_id'],11155111)
        self.assertEqual(info['request_method'],'POST')

    def test_test_configuration_reaches_no_public_service(self):
        import tomllib
        config = tomllib.loads(isolated((ROOT/'config.sepolia.toml').read_text(encoding='utf-8'))
            + '\nstate_rpc_url = "http://127.0.0.1:9"\n')
        self.assertEqual(config['state_rpc_url'], 'http://127.0.0.1:9')
        self.assertNotIn('beacon_api_url', config)
        self.assertNotIn('proof_rpc_pool', config)
        self.assertEqual((config['max_peers_outbound'], config['max_peers_inbound']), (0, 0))

    def test_calls_are_forwarded_while_local_state_is_not_synced(self):
        # Without peers the local state never syncs, so execution is forwarded.
        self.assertEqual(rpc(self.url,'eth_call',[{'to':'0x'+'22'*20,'data':'0x'},'latest']),'0x2a')
        self.assertIn('eth_call',StateHandler.calls)
        local=rpc(self.url,'crawler_rpcStatus',[])['local']
        self.assertFalse(local['serving_local'])
        self.assertGreaterEqual(local['execution']['fallbacks'],1)

    def test_reads_and_preflights_fall_back_to_the_provider_while_local_state_is_not_synced(self):
        # Without peers nothing is served locally. Every wallet read must then
        # be answered by state_rpc_url instead of failing.
        addr = '0x' + '33' * 20
        call = {'to': addr, 'data': '0x'}
        cases = {
            'eth_getBalance': ([addr, 'latest'], '0x123'),
            'eth_getTransactionCount': ([addr, 'latest'], '0x7'),
            'eth_getCode': ([addr, 'latest'], None),
            'eth_getStorageAt': ([addr, '0x0', 'latest'], None),
            'eth_call': ([call, 'latest'], '0x2a'),
            'eth_estimateGas': ([call], '0x5208'),
            'eth_createAccessList': ([call], None),
            # Block, fee and receipt data: peers first, and there are none.
            'eth_blockNumber': ([], '0x123'),
            'eth_gasPrice': ([], '0x77359400'),
            'eth_maxPriorityFeePerGas': ([], '0x3b9aca00'),
            'eth_getBlockByNumber': (['latest', False], {'number': '0x123', 'baseFeePerGas': '0x3b9aca00'}),
            'eth_getTransactionReceipt': (['0x' + '44' * 32], None),
            'eth_syncing': ([], False),
        }
        start = len(StateHandler.calls)
        sent = rpc(self.url, 'crawler_balStatus', [])['peer_data']['sent_to_provider']
        for method, (params, expected) in cases.items():
            with self.subTest(method=method):
                self.assertEqual(rpc(self.url, method, params), expected)
        self.assertLessEqual(set(cases), set(StateHandler.calls[start:]))
        self.assertEqual(rpc(self.url, 'crawler_balStatus', [])['peer_data']['sent_to_provider'], sent + 6)

    def test_with_peers_and_a_provider_enabled_the_provider_answers_what_peers_cannot(self):
        class Provider(StateHandler):
            calls = []
            agents = []
        with ExitStack() as stack:
            directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            server = ThreadingHTTPServer(('127.0.0.1',0),Provider)
            threading.Thread(target=server.serve_forever,daemon=True).start()
            stack.callback(server.server_close)
            stack.callback(server.shutdown)
            text = mode(isolated((ROOT/'config.sepolia.toml').read_text(encoding='utf-8')), snap=True, execution_rpc=True)
            endpoint = f'http://127.0.0.1:{server.server_port}'
            text += f'\nstate_rpc_url = "{endpoint}"\nproof_rpc_pool = ["{endpoint}"]\n'
            config = directory/'hybrid.toml'
            config.write_text(text,encoding='utf-8')
            url,_ = stack.enter_context(running_crawler(config,no_build=True,journal_path=directory/'journal.sqlite3'))
            addr = '0x' + '11' * 20
            self.assertEqual(rpc(url,'eth_getBalance',[addr,'latest']),'0x123')
            self.assertEqual(rpc(url,'eth_call',[{'to':addr,'data':'0x'},'latest']),'0x2a')
            self.assertEqual(rpc(url,'eth_blockNumber',[]),'0x123')
            self.assertIsNone(rpc(url,'eth_getTransactionReceipt',['0x'+'22'*32]))
            status = rpc(url,'crawler_balStatus',[])
            self.assertTrue(status['execution_rpc_enabled'])
            self.assertTrue(status['snap']['enabled'])
            self.assertEqual(status['peer_data']['answered'], 0)
            self.assertLessEqual({'eth_getBalance','eth_call','eth_blockNumber','eth_getTransactionReceipt'}, set(Provider.calls))

    def test_wallet_status_names_the_fallback_provider(self):
        summary = rpc(self.url, 'crawler_walletStatus', [])
        self.assertEqual(summary['chain_id'], 11155111)
        self.assertEqual(summary['fallback_provider'], '127.0.0.1')
        self.assertFalse(summary['serving_local'])
        self.assertIsNone(summary['served_head'])
        self.assertEqual((summary['stable_peers'], summary['peers']), (0, 0))
        self.assertFalse(summary['simulation_configured'])

    def test_provider_free_mode_never_contacts_a_configured_execution_provider(self):
        class Sentinel(StateHandler):
            calls = []
            agents = []
        with ExitStack() as stack:
            directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            server = ThreadingHTTPServer(('127.0.0.1',0),Sentinel)
            threading.Thread(target=server.serve_forever,daemon=True).start()
            stack.callback(server.server_close)
            stack.callback(server.shutdown)
            text = mode(isolated((ROOT/'config.sepolia.toml').read_text(encoding='utf-8')), snap=True, execution_rpc=False)
            endpoint = f'http://127.0.0.1:{server.server_port}'
            text += f'\nstate_rpc_url = "{endpoint}"\nproof_rpc_pool = ["{endpoint}"]\n'
            config = directory/'strict.toml'
            config.write_text(text,encoding='utf-8')
            url,_ = stack.enter_context(running_crawler(config,no_build=True,journal_path=directory/'journal.sqlite3'))
            for method,params in [
                ('eth_getBalance',['0x'+'11'*20,'latest']),
                ('eth_call',[{'to':'0x'+'11'*20,'data':'0x'},'latest']),
                ('eth_getTransactionReceipt',['0x'+'22'*32]),
            ]:
                with self.assertRaises(RuntimeError):
                    rpc(url,method,params)
            status = rpc(url,'crawler_balStatus',[])
            self.assertFalse(status['execution_rpc_enabled'])
            self.assertTrue(status['snap']['enabled'])
            self.assertEqual(Sentinel.calls,[])

    def test_strict_raw_submission_requires_review_for_rpc_and_queue_sources(self):
        from eth_account import Account

        signer = Account.from_key(bytes([0x55]) * 32)
        signed = signer.sign_transaction({
            'type': 2, 'chainId': 11155111, 'nonce': 0, 'gas': 21000,
            'maxFeePerGas': 20, 'maxPriorityFeePerGas': 2,
            'to': '0x' + '11' * 20, 'value': 1, 'data': '0x', 'accessList': [],
        })
        raw = '0x' + signed.raw_transaction.hex()
        profile = isolated((ROOT / 'config.sepolia.toml').read_text(encoding='utf-8'))
        profile = mode(profile, snap=False, execution_rpc=False)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            config = path / 'strict-review.toml'
            config.write_text(profile + '\nstrict_review_enabled = true\n', encoding='utf-8')
            with running_crawler(config, no_build=True, journal_path=path / 'journal.sqlite3') as (url, _):
                with self.assertRaisesRegex(RuntimeError, 'No matching strict transfer review'):
                    rpc(url, 'eth_sendRawTransaction', [raw])
                with self.assertRaisesRegex(RuntimeError, 'No matching strict transfer review'):
                    rpc(url, 'eth_sendRawTransaction', [raw], source='queue')
                self.assertEqual(rpc(url, 'crawler_externalTransactions', [])['total'], 0)
                self.assertIsNone(rpc(url, 'crawler_nextNonce', [signer.address]))

    @unittest.skipIf(os.name == 'nt', 'SIGINT delivery differs on Windows')
    def test_interrupt_exits_promptly(self):
        # Ctrl-C used to leave the process running: shutdown waited on the
        # network manager task, which never ends by itself.
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory)/'interrupt.toml'
            config.write_text(isolated((ROOT/'config.sepolia.toml').read_text(encoding='utf-8')),encoding='utf-8')
            with running_crawler(config,no_build=True,journal_path=Path(directory)/'journal.sqlite3') as (url,process):
                started = time.monotonic()
                process.send_signal(signal.SIGINT)
                # About 1.3 s on an idle machine; a full suite on a slow disk once exceeded 5 s.
                process.wait(timeout=10)
                self.assertEqual(process.returncode, 0)
                self.assertLess(time.monotonic()-started, 10)

    def test_web_pages_cannot_use_the_rpc(self):
        metamask = 'chrome-extension://nkbihfbeogaeaoehlefnkodbefgpgknn'
        address = urllib.parse.urlsplit(self.url)

        def send(method, headers, path='/rpc'):
            connection = http.client.HTTPConnection(address.hostname, address.port, timeout=10)
            self.addCleanup(connection.close)
            body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'eth_chainId', 'params': []})
            connection.request(method, path, body if method == 'POST' else None, headers)
            reply = connection.getresponse()
            reply.read()
            return reply.status, reply.getheader('access-control-allow-origin')

        self.assertEqual(send('POST', {}), (200, None))                                     # scripts and the app
        self.assertEqual(send('POST', {'Origin': metamask}), (200, metamask))
        # A "simple" cross-site POST needs no preflight; it must not run at all.
        for headers in ({'Origin': 'https://evil.example', 'Content-Type': 'text/plain'}, {'Origin': 'null'},
                        {'Sec-Fetch-Site': 'cross-site'}, {'Host': 'evil.example'}):
            self.assertEqual(send('POST', headers)[0], 403, headers)
        for path in ('/', '/ws', '/txs/latest', '/api/gas/oracle'):
            self.assertEqual(send('GET', {'Origin': 'https://evil.example'}, path)[0], 403, path)
        preflight = {'Origin': 'https://evil.example', 'Access-Control-Request-Method': 'POST'}
        self.assertEqual(send('OPTIONS', preflight), (403, None))
        self.assertEqual(send('OPTIONS', preflight | {'Origin': metamask}), (200, metamask))

    def test_state_reads_and_chain_guard(self):
        self.assertEqual(rpc(self.url,'eth_getBalance',['0x'+'11'*20,'latest']),'0x123')
        self.assertEqual(rpc(self.url,'eth_getTransactionCount',['0x'+'11'*20,'pending']),'0x7')
        self.assertEqual(rpc(self.url,'eth_estimateGas',[{'to':'0x'+'11'*20}]),'0x5208')
        self.assertTrue(rpc(self.url,'crawler_rpcStatus',[True])['state']['ready'])
        self.assertTrue(all(agent == 'Mozilla/5.0' for agent in StateHandler.agents), StateHandler.agents)
        self.assertEqual(rpc(self.url,'crawler_rpcStatus',[])['read_source'],'127.0.0.1')
        StateHandler.chain=1
        try:
            self.assertEqual(rpc(self.url,'crawler_rpcStatus',[True])['state']['status'],'wrong_chain')
            with self.assertRaisesRegex(RuntimeError,'chain ID'):
                rpc(self.url,'eth_getBalance',['0x'+'11'*20,'latest'])
        finally: StateHandler.chain=11155111

    def test_signed_send_errors_are_local_and_diagnostics_omit_parameters(self):
        with self.assertRaisesRegex(RuntimeError,'signed transaction'):
            rpc(self.url,'eth_sendRawTransaction',['0x01'])
        with self.assertRaisesRegex(RuntimeError,'Sign in MetaMask'):
            rpc(self.url,'eth_sendTransaction',[{'from':'0x'+'11'*20}])
        self.assertNotIn('eth_sendRawTransaction',StateHandler.calls)
        self.assertNotIn('eth_sendTransaction',StateHandler.calls)
        traffic=rpc(self.url,'crawler_rpcStatus',[])['traffic']
        self.assertGreater(traffic['calls'],0)
        self.assertGreater(traffic['errors'],0)
        self.assertTrue(all('params' not in row for row in traffic['recent']))

    def test_stable_port_and_missing_state_do_not_fabricate_wallet_data(self):
        with tempfile.TemporaryDirectory() as directory:
            with socket.socket() as reservation:
                reservation.bind(('127.0.0.1',0))
                port=reservation.getsockname()[1]
            text=isolated((ROOT/'config.sepolia.toml').read_text(encoding='utf-8'))
            text=text.replace('127.0.0.1:8000',f'127.0.0.1:{port}')
            config=Path(directory)/'no-state.toml'
            config.write_text(text,encoding='utf-8')
            with running_crawler(config,no_build=True,stable_rpc=True,journal_path=Path(directory)/'journal.sqlite3') as (url,process):
                self.assertEqual(url,f'http://127.0.0.1:{port}/rpc')
                self.assertEqual(rpc(url,'crawler_rpcStatus',[])['state']['status'],'missing')
                with self.assertRaisesRegex(RuntimeError,'execution RPC is disabled'):
                    rpc(url,'eth_getBalance',['0x'+'11'*20,'latest'])
                with self.assertRaisesRegex(RuntimeError,'already in use'):
                    with running_crawler(config,no_build=True,stable_rpc=True):
                        self.fail('A duplicate listener should not start')
                self.assertIsNone(process.poll())
                self.assertEqual(rpc(url,'eth_chainId',[]),'0xaa36a7')


if __name__ == '__main__': unittest.main()
