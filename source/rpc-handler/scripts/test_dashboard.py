import asyncio
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock
from contextlib import contextmanager
from eth_account import Account
from textual.widgets import Input, Select

from dashboard import Dashboard, Source, WalletPrompt, SettingsPanel, main
from dashboard_data import QueueDocument, eth_to_wei, configure_wallet, wallet_address, _SESSION_KEYS


class DashboardTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        asyncio.get_running_loop().set_debug(False)

    async def test_workspaces(self):
        with tempfile.TemporaryDirectory() as directory:
            document = QueueDocument(Path(directory) / 'queue.toml')
            app = Dashboard(document, 'demo://offline', True)
            async with app.run_test(size=(160, 48)) as pilot:
                await pilot.pause()
                self.assertTrue(app.snapshot['connected'])
                self.assertFalse(app.service.running)
                app.save_screenshot('dashboard-overview.svg', str(Path(__file__).resolve().parents[1] / 'target'))
                # Pilot.click already ends with pause(); a second one only waits again.
                for name in ('compose', 'queue', 'history', 'peers', 'activity','pool','stats','rpc','external'):
                    await pilot.click('#nav-' + name)
                    self.assertEqual(app.workspace, name)
                    app.save_screenshot('dashboard-' + name + '.svg', str(Path(__file__).resolve().parents[1] / 'target'))
                    if name == 'rpc':
                        with patch('pyperclip.copy') as copy:
                            await pilot.click('#copy-rpc')
                            copy.assert_called_with('demo://offline')
                            await pilot.click('#copy-chain')
                            copy.assert_called_with('11155111')
                app.switch_workspace('peers')
                await pilot.pause()
                await pilot.click('#peers-table', offset=(3, 2))
                await pilot.click('#peer-messages')
                self.assertEqual(app.workspace, 'activity')
                self.assertTrue(app.peer_filter)
                app.switch_workspace('peers')
                await pilot.pause(0.3)
                await pilot.click('#peer-sent')
                self.assertEqual(app.query_one('#event-direction',Select).value,'out')
                self.assertEqual(len(app.table_rows['activity-table']),1)
                self.assertTrue(all(row['direction']=='out' for row in app.table_rows['activity-table'].values()))
                full = '0x' + 'ab' * 20
                with patch('pyperclip.copy') as copy:
                    app.copy_value(full)
                    copy.assert_called_once_with(full)
                app.switch_workspace('compose')
                app.query_one('#draft-id', Input).value = 'ui-test-draft'
                app.query_one('#draft-value', Input).value = '0.000000000000000001'
                await app.save_draft()
                saved = next(item for item in document.config().transactions if item['id'] == 'ui-test-draft')
                self.assertEqual(saved['value_wei'], '1')
                self.assertFalse(saved['enabled'])
                self.assertFalse(app.service.running)
                app.action_request_quit()
                await pilot.pause()
                await pilot.click('#cancel')
                self.assertEqual(len(app.screen_stack), 1)

    async def test_compact(self):
        with tempfile.TemporaryDirectory() as directory:
            app = Dashboard(QueueDocument(Path(directory) / 'q.toml'), 'demo://offline', True)
            async with app.run_test(size=(90, 30)) as pilot:
                await pilot.pause()
                await pilot.press('f1')
                await pilot.press('escape')
                self.assertFalse(app.service.running)

    async def test_network_selection_confirms_and_returns_restart_request(self):
        with tempfile.TemporaryDirectory() as directory:
            document = QueueDocument(Path(directory) / 'q.toml')
            app = Dashboard(document, 'demo://offline', True, allow_network_switch=True)
            async with app.run_test(size=(150,48)) as pilot:
                await pilot.click('#settings-button')
                app.save_screenshot('dashboard-settings.svg', str(Path(__file__).resolve().parents[1] / 'target'))
                app.screen.query_one('#settings-network', Select).value = 'hoodi'
                await pilot.click('#settings-apply')
                await pilot.pause(0.3)
                await pilot.click('#cancel')
                self.assertEqual(len(app.screen_stack),1)
                await pilot.click('#settings-button')
                app.screen.query_one('#settings-network', Select).value = 'hoodi'
                await pilot.click('#settings-apply')
                await pilot.pause(0.3)
                await pilot.click('#confirm')
            self.assertEqual(app.return_value, {'network':'hoodi','relay':True})

    async def test_missing_key_is_masked_and_session_only(self):
        account = Account.create()  # Unfunded; never submitted.
        with tempfile.TemporaryDirectory() as directory, patch.dict(_SESSION_KEYS,clear=True), patch('dashboard_data.settings',return_value={}), patch('dotenv.set_key') as write_key:
            document = QueueDocument(Path(directory) / 'q.toml')
            app = Dashboard(document,'demo://offline',False,source=Source(document,'demo://offline',True))
            async with app.run_test(size=(150,48)) as pilot:
                await pilot.pause()
                self.assertIsInstance(app.screen,WalletPrompt)
                field = app.screen.query_one('#wallet-secret',Input)
                self.assertTrue(field.password)
                app.save_screenshot('dashboard-wallet.svg', str(Path(__file__).resolve().parents[1] / 'target'))
                field.value = 'invalid'
                await pilot.click('#wallet-save')
                self.assertIsInstance(app.screen,WalletPrompt)
                self.assertEqual(field.value,'')
                field.value = account.key.hex()
                await pilot.pause(0.6)
                await pilot.click('#wallet-save')
                self.assertEqual(wallet_address(document.config()),account.address)
                self.assertFalse(app.service.running)
                self.assertNotIn(account.key.hex(),str(app.snapshot))
                write_key.assert_not_called()

    async def test_attached_crawler_cannot_switch_network(self):
        with tempfile.TemporaryDirectory() as directory:
            app = Dashboard(QueueDocument(Path(directory)/'q.toml'),'demo://offline',True)
            async with app.run_test(size=(150,48)) as pilot:
                await pilot.click('#settings-button')
                self.assertTrue(app.screen.query_one('#settings-network',Select).disabled)
                await pilot.press('escape')

    def test_exact_amounts(self):
        self.assertEqual(eth_to_wei('0.000000000000000001'), '1')
        for value in ('-1', 'NaN', '0.0000000000000000001'):
            with self.assertRaises(ValueError):
                eth_to_wei(value)

    def test_atomic_draft_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            document = QueueDocument(Path(directory) / 'q.toml')
            entry = dict(id='atomic-draft', enabled=True, to='self', gas=21000,
                value_wei='0', max_fee_gwei='2', priority_fee_gwei='1', data='0x')
            document.add_draft(entry)
            self.assertFalse(document.config().transactions[-1]['enabled'])
            original = document.path.read_bytes()
            with self.assertRaises(ValueError):
                document.add_draft(entry)
            self.assertEqual(document.path.read_bytes(), original)

    def test_network_restart_stops_old_sender_and_crawler_first(self):
        events, documents = [], []
        @contextmanager
        def crawler(config, *args, **kwargs):
            events.append(('start',config.name))
            yield 'http://unused',None
            events.append(('stop',config.name))
        def dashboard(document,*args,**kwargs):
            documents.append(document)
            app = Mock()
            app.service.thread = None
            app.service.close.side_effect = lambda: events.append(('sender','stopped'))
            app.run.return_value = {'network':'hoodi','relay':True} if len(documents)==1 else None
            return app
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'config.sepolia.toml').write_text('chain="sepolia"')
            with patch('dashboard.ROOT',root), patch('dashboard.running_crawler',crawler), patch('dashboard.Dashboard',side_effect=dashboard), patch('sys.argv',['dashboard','--network','sepolia','--no-build']):
                main()
            self.assertEqual([document.config().chain_id for document in documents],[11155111,560048])
            self.assertEqual(documents[1].config().key_env,'HOODI_PRIVATE_KEY')
            self.assertLess(events.index(('sender','stopped')),events.index(('stop','config.sepolia.toml')))
            self.assertLess(events.index(('stop','config.sepolia.toml')),events.index(('start','config.hoodi.toml')))

    def test_wallet_persistence_is_explicit_and_local(self):
        from dotenv import dotenv_values
        account = Account.create()
        with tempfile.TemporaryDirectory() as directory, patch.dict(_SESSION_KEYS,clear=True), patch('dashboard_data.ROOT',Path(directory)):
            configure_wallet('TEST_WALLET_KEY',account.key.hex(),persist=True)
            values = dotenv_values(Path(directory)/'.env',interpolate=False)
            self.assertEqual(values['TEST_WALLET_KEY'],account.key.hex())

    def test_fresh_external_journal_has_empty_queue_history(self):
        import sqlite3
        from dashboard_data import read_history, read_queue_records
        with tempfile.TemporaryDirectory() as directory:
            config = QueueDocument(Path(directory) / 'q.toml').config()
            config.state_file.parent.mkdir(exist_ok=True)
            with sqlite3.connect(config.state_file) as db:
                db.execute('CREATE TABLE rpc_transactions (hash TEXT)')
            db.close()
            self.assertEqual(read_history(config), ([], 0))
            self.assertEqual(read_queue_records(config, '0x' + '11' * 20), [])

    def test_queue_status_matches_normalized_journal_sender(self):
        import sqlite3
        from dashboard_data import read_queue_records
        account = Account.create()
        with tempfile.TemporaryDirectory() as directory:
            config = QueueDocument(Path(directory)/'q.toml').config()
            config.state_file.parent.mkdir(exist_ok=True)
            with sqlite3.connect(config.state_file) as db:
                db.execute('CREATE TABLE transactions (chain TEXT,sender TEXT,id TEXT,raw BLOB,status TEXT)')
                db.execute('INSERT INTO transactions VALUES (?,?,?,?,?)',(str(config.chain_id),account.address.lower(),config.transactions[0]['id'],None,'observed'))
            db.close()
            self.assertEqual(read_queue_records(config,account.address)[0]['status'],'observed')


if __name__ == '__main__':
    unittest.main()

