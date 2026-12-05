"""Mempool Control Room: terminal workspaces for drafts, queue, history and peers."""
import argparse
import asyncio
from collections import deque
from contextlib import ExitStack
from datetime import datetime
from decimal import Decimal
import json
from pathlib import Path
import re
import tempfile
import uuid

from rich.text import Text
from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, HorizontalScroll, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, ContentSwitcher, DataTable, Input, Label, OptionList, Select, Static, TextArea
from textual.widgets import Footer as TextualFooter

from crawler_process import ROOT, running_crawler
from dashboard_data import QueueDocument, QueueService, amount_eth, eth_to_wei, read_history, read_queue_records, wallet_address, wallet_key, configure_wallet
from wallet import rpc

WORKSPACES = [("overview", "Overview", "Your network at a glance"),
    ("compose", "New transaction", "Compose locally. Drafts never send automatically."),
    ("queue", "Transaction queue", "Enable drafts and control the durable sender"),
    ("history", "Transaction history", "Every persisted submission, with full copyable values"),
    ("peers", "Connected peers", "Execution peers, connection age and received ETH activity"),
    ("activity", "Peer activity", "Recent application-visible ETH messages and transaction announcements"),
    ("pool", "Resolved transactions", "Cached transaction bodies · decoded, not necessarily mined or executed"),
    ("stats", "Traffic statistics", "Crawler-lifetime application message counters · outbound means queued to the session"),
    ("rpc", "MetaMask RPC", "Stable wallet endpoint · MetaMask signs; the crawler broadcasts to peers"),
    ("external", "External transactions", "MetaMask and other RPC clients · persistent submissions, nonces and receipts")]

PROFILES = {"mainnet":(1,"config.toml","transactions.mainnet.local.toml"),
    "sepolia":(11155111,"config.sepolia.toml","transactions.local.toml"),
    "hoodi":(560048,"config.hoodi.toml","transactions.hoodi.local.toml")}


class Footer(TextualFooter):
    """Textual's footer, rebuilt only when the keys it shows change.

    Textual recomposes the footer on every focus change, creating and styling
    every key again even when the shown bindings are identical. With this many
    focusable widgets that was a large part of the cost of each interaction."""

    _shown = None

    def shown_keys(self, screen):
        palette = self.app.COMMAND_PALETTE_BINDING
        return (self.show_command_palette, self.app.ENABLE_COMMAND_PALETTE, tuple(
            (key, binding.key, binding.action, binding.description, enabled, tooltip,
                (binding.group.description, binding.group.compact) if binding.group else None)
            for key, (_, binding, enabled, tooltip) in screen.active_bindings.items()
            if binding.show or key == palette))

    def bindings_changed(self, screen):
        if self._bindings_ready and screen.app.app_focus and self.is_attached and screen is self.screen:
            shown = self.shown_keys(screen)
            if shown == self._shown:
                return
            self._shown = shown
        super().bindings_changed(screen)


def save_preferences(profile, relay):
    path = ROOT / '.state' / 'dashboard.json'
    path.parent.mkdir(exist_ok=True)
    temporary = path.with_name('dashboard-' + uuid.uuid4().hex + '.tmp')
    try:
        temporary.write_text(json.dumps({'network':profile,'relay':bool(relay)}), encoding='utf-8')
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def config_chain(path):
    import tomllib
    crawler = tomllib.loads(Path(path).read_text(encoding='utf-8'))
    chain = {"mainnet":1,"eth":1,"ethereum":1,"sepolia":11155111,"sep":11155111,"hoodi":560048}.get(crawler.get('chain','mainnet'))
    if chain is None:
        genesis = json.loads(Path(crawler['chain_spec_path']).read_text(encoding='utf-8'))
        chain = genesis['config']['chainId']
    return chain


class WalletPrompt(ModalScreen[bool]):
    def __init__(self, key_env):
        super().__init__()
        self.key_env = key_env

    def compose(self):
        with Vertical(classes="modal-box"):
            yield Static("CONFIGURE WALLET", classes="modal-title")
            yield Static(f"Missing or invalid {self.key_env}. Enter it here to use this network's sender.", classes="modal-message", markup=False)
            yield Input(password=True, placeholder="Private key · masked", id="wallet-secret")
            yield Checkbox("Save to local .env (otherwise session only)", id="wallet-persist")
            yield Static("", id="wallet-error", markup=False)
            with Horizontal(classes="actions"):
                yield Button("Later", id="wallet-later")
                yield Button("Use key", id="wallet-save", variant="primary")

    def on_mount(self):
        self.query_one('#wallet-secret', Input).focus()

    @on(Button.Pressed)
    def choose(self, event):
        event.stop()
        if event.button.id == 'wallet-later':
            self.query_one('#wallet-secret', Input).value = ''
            self.dismiss(False)
        elif event.button.id == 'wallet-save':
            field = self.query_one('#wallet-secret', Input)
            try:
                configure_wallet(self.key_env, field.value, self.query_one('#wallet-persist', Checkbox).value)
            except ValueError as error:
                field.value = ''
                self.query_one('#wallet-error', Static).update(str(error))
                return
            field.value = ''
            self.dismiss(True)

    def key_escape(self):
        self.query_one('#wallet-secret', Input).value = ''
        self.dismiss(False)


class SettingsPanel(ModalScreen[dict | None]):
    def __init__(self, profile, relay, switchable, key_env):
        super().__init__()
        self.profile, self.relay, self.switchable, self.key_env = profile, relay, switchable, key_env

    def compose(self):
        options = [("Ethereum mainnet · real ETH", "mainnet"),("Sepolia · testnet", "sepolia"),("Hoodi · testnet", "hoodi")]
        if self.profile not in PROFILES:
            options.append(("Current custom network", self.profile))
        with Vertical(classes="modal-box"):
            yield Static("NETWORK & RELAY SETTINGS", classes="modal-title")
            yield Label("Network · switching stops the sender and restarts the owned crawler")
            yield Select(options, value=self.profile, allow_blank=False, id="settings-network", disabled=not self.switchable)
            if not self.switchable:
                yield Static("Attached crawler: change its network externally, then reconnect.", classes="muted")
            yield Checkbox("Relay received + local transactions through shared gossip", value=self.relay, id="settings-relay")
            yield Static("Relay provides background traffic, not guaranteed anonymity. Sender addresses remain public. Stateless checks only.", classes="modal-message")
            yield Static(f"Wallet setting: {self.key_env}", markup=False)
            yield Button("Configure wallet key…", id="settings-wallet")
            with Horizontal(classes="actions"):
                yield Button("Cancel", id="settings-cancel")
                yield Button("Apply", id="settings-apply", variant="primary")

    @on(Button.Pressed)
    def choose(self, event):
        event.stop()
        if event.button.id == 'settings-wallet': self.dismiss({'wallet':True})
        elif event.button.id == 'settings-cancel': self.dismiss(None)
        elif event.button.id == 'settings-apply':
            self.dismiss({'network':self.query_one('#settings-network', Select).value,
                'relay':self.query_one('#settings-relay', Checkbox).value})

    def key_escape(self): self.dismiss(None)


def short(value, length=18):
    value = str(value or "—")
    return value if len(value) <= length else value[:length // 2 + 1] + "…" + value[-length // 2 + 2:]


def transaction_state(value):
    return {'broadcast':'submitted','observed':'peer seen'}.get(value,value)


def public_values(value, path="", result=None):
    result = [] if result is None else result
    if isinstance(value, dict):
        for key, item in value.items():
            public_values(item, f"{path}.{key}".strip("."), result)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            public_values(item, f"{path}[{index}]", result)
    elif isinstance(value, str) and value:
        # Wallet keys are never part of dashboard models. This picker exposes
        # complete public values, including addresses omitted from table widths.
        result.append((path, value))
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        result.append((path, str(value)))
    return result


class Confirm(ModalScreen[bool]):
    def __init__(self, title, message, confirm="Confirm"):
        super().__init__()
        self.heading, self.message, self.confirm_label = title, message, confirm

    def compose(self):
        with Vertical(classes="modal-box"):
            yield Static(self.heading, classes="modal-title", markup=False)
            yield Static(self.message, classes="modal-message", markup=False)
            with Horizontal(classes="actions"):
                yield Button("Cancel", id="cancel")
                yield Button(self.confirm_label, id="confirm", variant="primary")

    @on(Button.Pressed)
    def choose(self, event):
        self.dismiss(event.button.id == "confirm")

    def key_escape(self):
        self.dismiss(False)


class Picker(ModalScreen[str | None]):
    def __init__(self, title, options):
        super().__init__()
        self.heading, self.options = title, options

    def compose(self):
        with Vertical(classes="modal-box picker"):
            yield Static(self.heading, classes="modal-title", markup=False)
            yield OptionList(*(Text(label) for label, _ in self.options), id="picker-options")
            yield Button("Close", id="picker-close")

    @on(OptionList.OptionSelected)
    def selected(self, event):
        self.dismiss(self.options[event.option_index][1])

    @on(Button.Pressed, "#picker-close")
    def close_picker(self):
        self.dismiss(None)

    def key_escape(self):
        self.dismiss(None)


class Source:
    def __init__(self, document, url, demo=False):
        self.document, self.url, self.demo = document, url, demo
        self.cursor = 0
        self.events = deque(maxlen=1000)

    def fetch(self, page=0, all_networks=False, external_page=0):
        config = self.document.config()
        if self.demo:
            return self.example(config)
        rows, total = read_history(config, page, all_networks=all_networks)
        try: address = wallet_address(config)
        except ValueError: address = None  # Queue key issues must not block the wallet RPC monitor.
        data = {"config":config, "history":rows, "history_total":total, "wallet":address,
            "queue_records":read_queue_records(config,address),
            "peers":[], "events":list(self.events), "connected":False, "error":"", "chain_id":None}
        try:
            data["chain_id"] = int(rpc(self.url, "eth_chainId", []), 16)
            peer_state = rpc(self.url, "crawler_peerStatus", [config.stable_seconds])
            data["peers"] = peer_state["peers"]
            try: data['relay'] = rpc(self.url, 'crawler_relayStatus', [])
            except Exception: data['relay'] = None
            try:
                data['stats'] = rpc(self.url,'crawler_stats',[])
                data['pool'] = rpc(self.url,'crawler_relayTransactions',[])
            except Exception:
                data['stats'],data['pool'] = {},[]
            try: data['rpc'] = rpc(self.url,'crawler_rpcStatus',[])
            except Exception: data['rpc'] = {}
            try: data['external'] = rpc(self.url,'crawler_externalTransactions',[external_page*50,50])
            except Exception: data['external'] = {'transactions':[],'total':0,'unavailable':True}
            messages = rpc(self.url, "crawler_peerMessages", ["", self.cursor, 200])
            if messages.get("total_events", self.cursor) < self.cursor:
                self.events.clear()
                messages = rpc(self.url, "crawler_peerMessages", ["", 0, 200])
            self.cursor = messages["next_cursor"]
            self.events.extend(messages["events"])
            data.update(events=list(self.events), connected=True, history_gap=messages.get("history_gap", False))
        except Exception as error:
            data["error"] = str(error)
        return data

    def example(self, config):
        address = "0x" + "a1" * 20
        peer = "0x" + "b2" * 64
        peers = [{"id":peer, "client":"reth/v2.10.0 · linux-x86_64", "address":"192.0.2.42:30303",
            "ip":"192.0.2.42", "protocol":"Eth71", "connectedSeconds":1842, "ready":True,
            "messages":2481, "transactions":9876},
            {"id":"0x"+"c3"*64,"client":"Geth/v1.17.2 · linux-amd64", "address":"198.51.100.17:30303",
            "ip":"198.51.100.17","protocol":"Eth70","connectedSeconds":926,"ready":True,"messages":1493,"transactions":5102}]
        history = [{"id":"self-transfer-001","sender":address,"to":address,"nonce":152,
            "hash":"0x"+"d4"*32,"chain":str(config.chain_id),"status":"confirmed","attempts":1,
            "value_wei":"0","gas":21000,"max_fee_wei":2000000000,"data":"0x"},
            {"id":"contract-call-002","sender":address,"to":"0x"+"e5"*20,"nonce":153,
            "hash":"0x"+"f6"*32,"chain":str(config.chain_id),"status":"broadcast","attempts":2,
            "value_wei":"1000000000000000","gas":85000,"data":"0x12345678"}]
        events = [{"id":index,"at":"2026-11-06T12:00:00+00:00","peer":peer,
            "kind":kind,"summary":summary,"details":{"hashes":[history[0]["hash"]],
                "transactions":[{"sender":address,"to":address,"hash":history[0]["hash"],"value_wei":"0"}]}}
            for index,kind,summary in [(1,"connected","Reth execution session established"),
                (2,"hashes","64 pooled transaction hashes"),(3,"pooled_response","64 requested transactions"),
                (4,"transactions","12 full transactions"),(5,"gossip_hashes","Announced 64 transaction hashes")]]
        for event in events:
            event['direction'] = 'event' if event['kind']=='connected' else ('out' if event['kind'].startswith('gossip') else 'in')
        return {"config":config,"history":history,"history_total":2,"wallet":address,"peers":peers,"relay":{"enabled":True,"cached":128,"resolved_transactions":256,"duplicate_bodies":42,"pending_fetches":4},
            "stats":{"totals":{"received_messages":1234,"sent_messages":846,"received_transactions":256,"sent_transactions":197,"sent_hashes":1840,"received_hashes":2340},"by_kind":{"out:gossip_transactions":197,"out:gossip_hashes":649}},
            "pool":[dict(history[0],body_bytes=112,age_seconds=12)],
            "external":{"transactions":[dict(history[1],source="rpc",status="submitted",first_seen="2026-11-06T12:00:00Z",observing_peers=0,receipt=None)],"total":1},
            "rpc":{"state":{"configured":False,"ready":False,"status":"missing"},
                "traffic":{"calls":42,"errors":5,"recent":[
                    {"id":1,"at":"2026-11-06T12:00:00+00:00","method":"eth_chainId","ok":True,"error_code":None,"duration_ms":0},
                    {"id":2,"at":"2026-11-06T12:00:01+00:00","method":"eth_getBalance","ok":False,"error_code":-32000,"duration_ms":0}]}},
            "events":events,"connected":True,"error":"","chain_id":config.chain_id,"history_gap":False}


class Dashboard(App):
    TITLE = "MEMPOOL / CONTROL ROOM"
    CSS_PATH = "dashboard.tcss"
    BINDINGS = [Binding("f1", "menu", "Menu"), Binding("ctrl+n", "new", "New transaction"),
        Binding("ctrl+r", "refresh", "Refresh"), Binding("c", "copy_selected", "Copy value"),
        Binding("enter", "inspect", "Inspect"), Binding("ctrl+q", "request_quit", "Quit", priority=True)]

    def __init__(self, document, url, demo=False, source=None, allow_network_switch=False, preferred_relay=None):
        super().__init__()
        self.document, self.url, self.demo = document, url, demo
        self.source = source or Source(document, url, demo)
        self.service = QueueService(document, url)
        self.workspace = "overview"
        self.snapshot = {}
        self.details = {}
        self.peer_filter = ""
        self.page = 0
        self.external_page = 0
        self.polling = False
        self.updating = False
        self.tables = {}
        self.table_rows = {}
        self.observations = {}
        self.rpc_health = None
        self.allow_network_switch = allow_network_switch
        self.preferred_relay = preferred_relay
        self.profile = next((name for name, values in PROFILES.items() if values[0] == document.config().chain_id), 'custom')

    def compose(self) -> ComposeResult:
        with Horizontal(id="topbar"):
            yield Static("◈  MEMPOOL  /  CONTROL ROOM", id="brand")
            yield Static("LOCAL WALLET · DIRECT P2P", id="top-hint")
            yield Button("☰ Menu", id="menu-button")
            yield Button("Settings", id="settings-button")
            yield Button("Quit", id="quit-button", variant="error")
        with Horizontal(id="shell"):
            with Vertical(id="sidebar"):
                yield Static("WORKSPACES", classes="eyebrow")
                for index, (name, label, _) in enumerate(WORKSPACES):
                    nav_label = {"compose":"Compose", "queue":"Queue", "history":"History", "peers":"Peers", "activity":"Activity","pool":"Resolved TXs","stats":"Statistics","rpc":"Wallet RPC","external":"External TXs"}.get(name,label)
                    yield Button(f"{index+1:02}  {nav_label}", id="nav-"+name, classes="nav")
                yield Static("\nKEYBOARD\nTab  Move focus\n↑ ↓  Select a row\nC    Copy any value\nF1   Open menu\nCtrl+Q  Quit", id="key-help")
                yield Static("DRAFT FIRST\nYou choose when\nthe queue may sign.", id="nav-note")
            with Vertical(id="main"):
                yield Static("Overview", id="workspace-title")
                yield Static("Your network at a glance", id="workspace-hint", markup=False)
                with Horizontal(id="metrics"):
                    for identifier in ("network", "peers", "ready", "queue"):
                        yield Static("—", id="metric-"+identifier, classes="metric", markup=False)
                yield Static("Connecting to local crawler…", id="connection-banner", markup=False)
                with ContentSwitcher(initial="overview", id="workspaces"):
                    with Vertical(id="overview"):
                        with Horizontal(classes="actions"):
                            yield Button("＋ New transaction", id="overview-new", variant="primary")
                            yield Button("Open transaction queue", id="overview-queue")
                        yield Static("RECENT PEER ACTIVITY", classes="eyebrow")
                        yield Static("Loading traffic counters…",id="traffic-summary",markup=False)
                        yield DataTable(id="overview-events", cursor_type="row", zebra_stripes=True)
                        yield Static("SENDER WORKER · PAUSED", id="overview-worker", markup=False)
                        yield Static("No signed transactions are created until you explicitly start the sender.", classes="muted")
                    with VerticalScroll(id="compose"):
                        yield Static("NEW TRANSACTION  /  SAVED AS A DISABLED DRAFT", classes="eyebrow")
                        with Horizontal(classes="form-row"):
                            with Vertical(classes="field"):
                                yield Label("Transaction ID")
                                yield Input(id="draft-id", placeholder="A unique name for this payment")
                            with Vertical(classes="field"):
                                yield Label("Fee model")
                                yield Select([("EIP-1559", "eip1559"),("Legacy", "legacy")], value="eip1559", allow_blank=False, id="draft-type")
                        yield Label("Recipient · full address, 'self', or blank for contract deployment")
                        yield Input("self", id="draft-to")
                        with Horizontal(classes="form-row"):
                            with Vertical(classes="field"):
                                yield Label("Value · ETH")
                                yield Input("0", id="draft-value")
                            with Vertical(classes="field"):
                                yield Label("Gas limit")
                                yield Input("21000", id="draft-gas", type="integer")
                        with Horizontal(classes="form-row"):
                            with Vertical(classes="field"):
                                yield Label("Maximum fee / legacy gas price · gwei")
                                yield Input("2", id="draft-max")
                            with Vertical(classes="field"):
                                yield Label("Priority fee · gwei")
                                yield Input("1", id="draft-tip")
                        yield Label("Call data · 0x-prefixed hex")
                        yield TextArea("0x", id="draft-data")
                        yield Static("Value: 0 ETH · maximum gas cost: 0.000042 ETH", id="draft-preview", markup=False)
                        with Horizontal(classes="actions"):
                            yield Button("Save draft", id="save-draft", variant="primary")
                            yield Button("Reset form", id="reset-draft")
                        yield Static("Saving never signs or broadcasts. Enable the draft in Queue, then start the sender.", classes="muted")
                    with Vertical(id="queue"):
                        with Horizontal(classes="actions"):
                            yield Button("＋ New", id="queue-new", variant="primary")
                            yield Button("Enable / pause selected", id="toggle-draft")
                            yield Button("Start sender", id="start-worker", variant="success")
                            yield Button("Pause sender", id="stop-worker")
                        yield Static("Sender paused", id="worker-status", markup=False)
                        yield DataTable(id="queue-table", cursor_type="row", zebra_stripes=True)
                        with Horizontal(classes="actions"):
                            yield Input(placeholder="Starting nonce · needed once without a state node", id="initial-nonce", type="integer")
                            yield Button("Save starting nonce", id="save-nonce")
                        yield Static("Persisted nonces are never reset by this field. Signed transaction IDs are immutable.", classes="muted")
                    with Vertical(id="history"):
                        with HorizontalScroll(classes="actions"):
                            yield Checkbox("All networks in this journal", id="history-all")
                            yield Button("Previous", id="history-prev")
                            yield Button("Next", id="history-next")
                            yield Button("Check propagation",id="check-propagation")
                        yield Static("Loading local journal…", id="history-page", markup=False)
                        yield DataTable(id="history-table", cursor_type="row", zebra_stripes=True)
                        yield Static("Submitted = accepted locally · Peer seen = propagation · A receipt confirms execution.", classes="muted")
                    with Vertical(id="peers"):
                        yield Static("Select a peer to inspect its complete public ID, address and message counters.", classes="muted")
                        yield DataTable(id="peers-table", cursor_type="row", zebra_stripes=True)
                        with Horizontal(classes="actions"):
                            yield Button("Messages from selected peer", id="peer-messages", variant="primary")
                            yield Button("Sent messages",id="peer-sent")
                            yield Button("All peer messages", id="all-messages")
                    with Vertical(id="activity"):
                        with Horizontal(classes="actions"):
                            yield Select([('All','all'),('Received','in'),('Sent','out'),('Events','event')],value='all',allow_blank=False,id='event-direction')
                            yield Input(placeholder="Filter recent messages by kind, hash, peer ID or summary", id="event-search")
                            yield Button("Clear peer filter", id="clear-peer")
                        yield Static("All peers · recent ETH activity", id="activity-filter", markup=False)
                        yield DataTable(id="activity-table", cursor_type="row", zebra_stripes=True)
                        yield Static("Bounded application-visible history. Transport pings/encrypted frames are not a packet capture.", classes="muted")
                    with Vertical(id='pool'):
                        yield Static('Up to 200 cached bodies · protected local reserve first. Full cache counts are in Statistics.',classes='muted')
                        yield DataTable(id='pool-table',cursor_type='row',zebra_stripes=True)
                        yield Static('Resolved = body obtained and basic checks passed. Execution requires a receipt.',classes='muted')
                    with Vertical(id='stats'):
                        yield DataTable(id='stats-table',cursor_type='row',zebra_stripes=True)
                        yield Static('Body bytes count encoded transactions only, excluding framing. Events may expire; totals persist until crawler restart.',classes='muted')
                    with Vertical(id='rpc'):
                        yield Static('',id='rpc-connection',markup=False)
                        yield Static('',id='rpc-state',markup=False)
                        with HorizontalScroll(classes='actions'):
                            yield Button('Copy RPC URL',id='copy-rpc',variant='primary')
                            yield Button('Copy chain ID',id='copy-chain')
                            yield Button('Test state node',id='test-state')
                        yield Static('MetaMask keeps your wallet keys. No .env key is needed for MetaMask signing. Incoming RPC parameters are never logged here.',classes='muted')
                        yield DataTable(id='rpc-table',cursor_type='row',zebra_stripes=True)
                        yield Static('State reads go to the displayed provider, which can see queried addresses. Signed submissions stay on the P2P broadcaster.',classes='muted')
                    with Vertical(id='external'):
                        with HorizontalScroll(classes='actions'):
                            yield Button('Previous',id='external-prev')
                            yield Button('Next',id='external-next')
                            yield Button('Check propagation',id='external-check')
                        yield Static('',id='external-page',markup=False)
                        yield DataTable(id='external-table',cursor_type='row',zebra_stripes=True)
                        yield Static('Recorded when signed bytes reach this RPC. Submitted is not mined; a receipt determines execution. Accepted submissions advance the local nonce floor.',classes='muted')
            with Vertical(id="inspector"):
                yield Static("INSPECTOR", classes="eyebrow")
                yield Static("Select any row", id="detail-title", markup=False)
                yield Static("Full values stay intact here, even when table cells are shortened.", classes="muted")
                yield TextArea("{}", read_only=True, soft_wrap=True, id="detail-json")
                yield Button("Copy a value…", id="copy-value", variant="primary")
                yield Button("Copy complete details", id="copy-json")
        yield Footer()

    async def on_mount(self):
        self.switch_workspace("overview")
        self.reset_form()
        self.set_interval(1.5, self.poll)
        await self.poll()
        if not self.demo and not self.wallet_available():
            self.prompt_wallet()

    def wallet_available(self):
        try: return bool(wallet_address(self.document.config()))
        except ValueError: return False

    def prompt_wallet(self):
        if self.demo:
            self.notify('Wallet entry is disabled in demo mode')
            return
        self.push_screen(WalletPrompt(self.document.config().key_env), lambda _: self.action_refresh())

    def action_settings(self):
        enabled = bool((self.snapshot.get('relay') or {}).get('enabled'))
        self.push_screen(SettingsPanel(self.profile, enabled, self.allow_network_switch,
            self.document.config().key_env), self.settings_choice)

    def settings_choice(self, choice):
        if not choice: return
        if choice.get('wallet'):
            if self.service.running:
                self.notify('Pause the sender before changing its wallet', severity='error')
            else: self.prompt_wallet()
        elif choice['network'] != self.profile:
            if not self.allow_network_switch: return
            message = f"Switch to {choice['network']}? The sender will stop. This network has a separate queue and wallet setting."
            if self.service.running: message += '\nAn in-flight submission may finish on the current network.'
            def switch(ok):
                if ok:
                    self.service.stop()
                    self.exit(choice)
            self.push_screen(Confirm('Switch network', message, 'Switch network'), switch)
        elif self.demo:
            self.notify('Network settings are simulated in demo mode')
        else:
            self.run_worker(self.apply_relay(choice['relay']), exclusive=True, group='relay-setting')

    async def apply_relay(self, enabled):
        try:
            await asyncio.to_thread(rpc, self.url, 'crawler_setRelay', [enabled])
            if self.allow_network_switch and self.profile in PROFILES:
                await asyncio.to_thread(save_preferences, self.profile, enabled)
            self.notify('Shared relay enabled' if enabled else 'Direct broadcast mode enabled')
            await self.poll()
        except Exception:
            self.notify('Could not update relay mode; check the crawler connection', severity='error')

    def on_resize(self, event):
        self.set_class(event.size.width < 112, "compact")

    def switch_workspace(self, name):
        self.workspace = name
        self.query_one("#workspaces", ContentSwitcher).current = name
        _, title, hint = next(item for item in WORKSPACES if item[0] == name)
        self.query_one("#workspace-title", Static).update(title)
        self.query_one("#workspace-hint", Static).update(hint)
        for button in self.query(".nav"):
            button.set_class(button.id == "nav-"+name, "selected")
        self.inspect_current_row()

    def inspect_current_row(self):
        identifier = {"overview":"overview-events", "queue":"queue-table", "history":"history-table",
            "peers":"peers-table", "activity":"activity-table","pool":"pool-table","stats":"stats-table","rpc":"rpc-table","external":"external-table"}.get(self.workspace)
        if identifier:
            table = self.query_one("#"+identifier, DataTable)
            if table.row_count:
                key = str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value)
                details = self.table_rows.get(identifier,{}).get(key)
                if details:
                    self.set_details(details)

    def action_new(self):
        self.switch_workspace("compose")
        self.query_one("#draft-to", Input).focus()

    def action_menu(self):
        options = [(title, name) for name, title, _ in WORKSPACES] + [("Network & relay settings", "settings"),("Refresh", "refresh"),("Quit", "quit")]
        self.push_screen(Picker("CONTROL ROOM / MENU", options), self.menu_choice)

    def menu_choice(self, choice):
        if choice == 'settings':
            self.action_settings()
        elif choice == "quit":
            self.action_request_quit()
        elif choice == "refresh":
            self.action_refresh()
        elif choice:
            self.switch_workspace(choice)

    def action_request_quit(self):
        message = "Exit the dashboard? Your drafts, signed journal and next nonce remain saved."
        if self.service.running:
            message += "\n\nThe sender will stop. An in-flight submission may finish; no on-chain transaction is cancelled."
        self.push_screen(Confirm("Leave Control Room", message, "Stop & quit"), self.finish_quit)

    def finish_quit(self, confirmed):
        if confirmed:
            self.service.stop()
            self.exit()

    def action_refresh(self):
        self.run_worker(self.poll(), group="refresh", exclusive=True)

    async def poll(self):
        if self.polling or not self.query("#history-all"):
            return
        self.polling = True
        try:
            all_networks = self.query_one("#history-all", Checkbox).value
            self.snapshot = await asyncio.to_thread(self.source.fetch, self.page, all_networks,self.external_page)
            if self.preferred_relay is not None and self.snapshot.get('connected') and not self.demo:
                await asyncio.to_thread(rpc, self.url, 'crawler_setRelay', [self.preferred_relay])
                self.snapshot['relay'] = {'enabled':self.preferred_relay}
                self.preferred_relay = None
            if self.query("#history-all"):
                self.render_data()
        except Exception as error:
            for banner in self.query("#connection-banner"):
                banner.update("Configuration / journal error: " + str(error))
        finally:
            self.polling = False

    def update_table(self, identifier, columns, rows):
        table = self.query_one("#"+identifier, DataTable)
        signature = tuple((str(key),tuple(str(item) for item in cells)) for key,cells,_ in rows)
        self.table_rows[identifier] = {str(key):details for key,_,details in rows}
        if self.tables.get(identifier) == signature:
            return
        selected = None
        if table.row_count and table.cursor_row < table.row_count:
            selected = str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value)
        self.updating = True
        try:
            if not table.columns:
                table.add_columns(*columns)
            table.clear()
            for key, cells, _ in rows:
                table.add_row(*(Text(str(cell)) for cell in cells), key=str(key))
            if rows:
                index = next((index for index,(key,_,_) in enumerate(rows) if str(key)==selected),0)
                table.move_cursor(row=index, animate=False)
            self.tables[identifier] = signature
        finally:
            self.updating = False

    def render_data(self):
        data = self.snapshot
        config, peers, history = data["config"], data["peers"], data["history"]
        ready = sum(bool(peer.get("ready")) for peer in peers)
        enabled = sum(bool(item.get("enabled")) for item in config.transactions)
        labels = {1:"Ethereum",11155111:"Sepolia",560048:"Hoodi"}
        chain = data.get("chain_id") or config.chain_id
        for name, text in {"network":f"NETWORK\n{labels.get(chain, 'Custom')} · {chain}",
            "peers":f"EXECUTION PEERS\n{len(peers):02}","ready":f"STABLE / READY\n{ready:02}",
            "queue":f"ENABLED DRAFTS\n{enabled:02} / {len(config.transactions):02}"}.items():
            self.query_one("#metric-"+name, Static).update(text)
        banner = ("DEMO MODE · no live signing or broadcast" if self.demo else
            (f"● Connected · {self.url} · wallet {data['wallet'] or 'not configured'}" if data["connected"] else
             "○ Crawler offline · local drafts and history remain available"))
        if data.get("chain_id") is not None and chain != config.chain_id:
            banner = f"NETWORK MISMATCH · crawler {chain} / queue {config.chain_id} · sending blocked"
        relay = data.get('relay')
        if relay is not None:
            banner += f" · {'SHARED RELAY' if relay.get('enabled') else 'DIRECT MODE'} · {relay.get('cached',0)} cached"
        self.query_one("#connection-banner", Static).update(banner)
        rpc_state = data.get('rpc',{})
        backend = rpc_state.get('state',{})
        read_source = rpc_state.get('read_source') or 'configured provider'
        self.query_one('#rpc-connection',Static).update(f"RPC URL  {self.url}\nCHAIN ID  {chain}   ·   CURRENCY  ETH\nRPC CALLS  {rpc_state.get('traffic',{}).get('calls',0):,}   ·   ERRORS  {rpc_state.get('traffic',{}).get('errors',0):,}")
        health = self.rpc_health if backend.get('configured') else None
        self.query_one('#rpc-state',Static).update(
            ('RPC diagnostics unavailable · restart the crawler with the latest build.' if not rpc_state else
             ('State reads: '+read_source+' · last check: '+health['status'] if health else
             ('State reads: '+read_source+' · use Test state node to check its chain' if backend.get('configured') else
              'State provider missing · configure state_rpc_url for balances, nonce, gas estimates and receipts.'))))
        recent = rpc_state.get('traffic',{}).get('recent',[])
        self.update_table('rpc-table',['Time UTC','Method','Result','ms'],
            [(row['id'],[row['at'][11:19],row['method'],'OK' if row['ok'] else f"Error {row['error_code']}",row['duration_ms']],row) for row in reversed(recent)])
        by_id = {row["id"]:row for row in data.get("queue_records",history)}
        external=data.get('external',{})
        external_rows=external.get('transactions',[])
        self.update_table('external-table',['State','Nonce','Next local','Sender','Recipient','ETH','Attempts','Hash'],
            [(row['hash'],[transaction_state(row['status']),row['nonce'],row.get('next_nonce') if row.get('next_nonce') is not None else '—',short(row['sender']),short(row.get('to') or 'Contract creation'),amount_eth(row.get('value_wei',0)),row['attempts'],short(row['hash'])],row) for row in external_rows])
        self.query_one('#external-page',Static).update('Restart the crawler to enable external history.' if external.get('unavailable') else
            f"Page {self.external_page+1} · {external.get('total',0)} persistent RPC submissions · chain {config.chain_id}")
        self.query_one('#external-prev',Button).disabled=self.external_page==0
        self.query_one('#external-next',Button).disabled=(self.external_page+1)*50>=external.get('total',0)
        for row in [*history,*by_id.values()]:
            if row.get('hash') in self.observations:
                row['peer_observation'] = self.observations[row['hash']]
        queue_rows = []
        for item in config.transactions:
            record = by_id.get(item["id"], {})
            status = record.get("status", "enabled" if item.get("enabled") else "draft")
            details = dict(item, **{"chain":str(config.chain_id),"queue_state":status})
            if record:
                details.update(record)
            queue_rows.append((item["id"], [item["id"],transaction_state(status),"ON" if item.get("enabled") else "OFF",
                short(item.get("to", "self")),amount_eth(item.get("value_wei",0)),record.get("nonce","—")],details))
        self.update_table("queue-table",["ID","State","Enabled","Recipient","ETH","Nonce"],queue_rows)
        self.update_table("history-table",["ID","Chain","Nonce","State","Attempts","Hash"],
            [(f"{row['chain']}:{row['sender']}:{row['id']}",[row["id"],row["chain"],row["nonce"],transaction_state(row["status"]),
                row["attempts"],short(row["hash"])],row) for row in history])
        total = data["history_total"]
        self.query_one("#history-page", Static).update(f"Page {self.page+1} · {total} persisted transactions · up to 100 per page")
        self.query_one("#history-prev", Button).disabled = self.page == 0
        self.query_one("#history-next", Button).disabled = (self.page+1)*100 >= total
        self.update_table("peers-table",["Client","Endpoint","RX msgs","TX msgs","RX bodies","TX bodies","TX hashes","Age"],
            [(peer["id"],[peer["client"].split('/')[0],peer.get("address","—"),
                peer.get('traffic',{}).get('received_messages',peer.get('messages',0)),
                peer.get('traffic',{}).get('sent_messages',0),
                peer.get('traffic',{}).get('received_transactions',peer.get('transactions',0)),
                peer.get('traffic',{}).get('sent_transactions',0),peer.get('traffic',{}).get('sent_hashes',0),
                f"{peer['connectedSeconds']}s"],peer) for peer in peers])
        totals = data.get('stats',{}).get('totals',{})
        relay = data.get('relay') or {}
        self.query_one('#traffic-summary',Static).update(
            f"MESSAGES  ↓ {totals.get('received_messages',0):,}  ↑ {totals.get('sent_messages',0):,}  |  "
            f"BODIES  ↓ {totals.get('received_transactions',0):,}  ↑ {totals.get('sent_transactions',0):,}\n"
            f"RESOLVED RX {relay.get('received_resolved',0):,}  ·  CACHE {relay.get('cached',0):,}  ·  LOCAL {relay.get('local_cached',0)}  ·  "
            f"FETCHING {relay.get('pending_fetches',0)}  ·  MISSING {relay.get('missing_demand',0)}")
        metrics = [('traffic.'+name,name.replace('_',' ').title(),value) for name,value in totals.items()]
        metrics.append(('journal.total','Journal · current history filter',data['history_total']))
        metrics += [('relay.'+name,'Relay · '+name.replace('_',' '),value) for name,value in relay.items() if isinstance(value,(int,float)) and not isinstance(value,bool)]
        metrics += [('kind.'+name,'Messages · '+name,value) for name,value in sorted(data.get('stats',{}).get('by_kind',{}).items())]
        self.update_table('stats-table',['Metric','Total'],[(key,[name,f'{value:,}'],{'metric':name,'total':value}) for key,name,value in metrics])
        self.update_table('pool-table',['Hash','Reserve','Sender','Recipient','Nonce','Bytes','Age'],
            [(row['hash'],[short(row['hash']),'LOCAL' if row.get('local_reserve') else 'general',short(row.get('sender')),short(row.get('to')),row['nonce'],row['body_bytes'],f"{row['age_seconds']}s"],row) for row in data.get('pool',[])])
        search = self.query_one("#event-search", Input).value.lower()
        direction = self.query_one('#event-direction',Select).value
        events = [event for event in reversed(data["events"]) if
            (not self.peer_filter or event["peer"] == self.peer_filter) and
            (direction == 'all' or event.get('direction','in') == direction) and
            (not search or search in json.dumps(event).lower())]
        rows = [(event["id"],[event["at"][11:19],event.get('direction','in').upper(),event["kind"],short(event["peer"],16),event["summary"]],event) for event in events]
        self.update_table("activity-table",["Time UTC","Dir","Message","Peer","Summary"],rows)
        self.update_table("overview-events",["Time UTC","Dir","Message","Peer","Summary"],rows[:12])
        self.query_one("#activity-filter", Static).update(("Peer: "+self.peer_filter if self.peer_filter else "All peers") +
            f" · {len(events)} retained messages" + (" · earlier messages expired" if data.get("history_gap") else ""))
        status = self.service.status
        self.query_one("#worker-status", Static).update("Sender: "+status)
        self.query_one("#overview-worker", Static).update("SENDER WORKER · "+status.upper())
        self.query_one("#start-worker", Button).disabled = self.service.running or self.demo
        self.query_one("#stop-worker", Button).disabled = not self.service.running
        self.inspect_current_row()

    @on(DataTable.RowHighlighted)
    def highlighted(self, event):
        visible = {"overview":"overview-events", "queue":"queue-table", "history":"history-table",
            "peers":"peers-table", "activity":"activity-table","pool":"pool-table","stats":"stats-table","rpc":"rpc-table","external":"external-table"}.get(self.workspace)
        if not self.updating and event.data_table.id == visible:
            details = self.table_rows.get(event.data_table.id,{}).get(str(event.row_key.value))
            if details:
                self.set_details(details)

    @on(DataTable.RowSelected)
    def row_selected(self, event):
        self.highlighted(event)
        if self.has_class("compact"):
            self.action_inspect()

    def set_details(self, details):
        self.details = details
        self.query_one("#detail-title", Static).update(str(details.get("id",details.get("kind","Selection"))))
        self.query_one("#detail-json", TextArea).load_text(json.dumps(details,indent=2,default=str))

    def action_inspect(self):
        if self.details:
            self.push_screen(Picker("FULL PUBLIC VALUES", [(f"{name}: {short(value,60)}",value)
                for name,value in public_values(self.details)]), self.copy_value)

    def action_copy_selected(self):
        self.action_inspect()

    def copy_value(self, value):
        if value is None:
            return
        try:
            import pyperclip
            pyperclip.copy(value)
            self.notify("Copied the complete value", title="Clipboard")
        except Exception:
            self.copy_to_clipboard(value)
            self.notify("Copy sent to your terminal clipboard", title="Clipboard")

    def reset_form(self):
        self.query_one("#draft-id", Input).value = "tx-"+datetime.now().strftime("%Y%m%d-%H%M%S-")+uuid.uuid4().hex[:4]
        for identifier,value in [("draft-to","self"),("draft-value","0"),("draft-gas","21000"),("draft-max","2"),("draft-tip","1")]:
            self.query_one("#"+identifier, Input).value = value
        self.query_one("#draft-data", TextArea).load_text("0x")

    @on(Input.Changed)
    def input_changed(self, event):
        if event.input.id == "event-search" and self.snapshot:
            self.render_data()
        if event.input.id in ("draft-value","draft-gas","draft-max"):
            try:
                value = self.query_one("#draft-value", Input).value or "0"
                maximum = Decimal(self.query_one("#draft-max", Input).value or "0") * Decimal(self.query_one("#draft-gas", Input).value or "0") / 10**9
                self.query_one("#draft-preview", Static).update(f"Value: {value} ETH · maximum gas cost: {maximum:f} ETH")
            except Exception:
                pass

    @on(Checkbox.Changed, "#history-all")
    def history_scope(self):
        self.page = 0
        self.action_refresh()

    @on(Select.Changed,'#event-direction')
    def direction_changed(self):
        if self.snapshot: self.render_data()

    @on(Button.Pressed)
    async def button_pressed(self, event):
        identifier = event.button.id
        if identifier.startswith("nav-"):
            self.switch_workspace(identifier[4:])
        elif identifier == "menu-button": self.action_menu()
        elif identifier == 'settings-button': self.action_settings()
        elif identifier == 'copy-rpc': self.copy_value(self.url)
        elif identifier == 'copy-chain': self.copy_value(str(self.snapshot.get('chain_id') or self.document.config().chain_id))
        elif identifier == 'test-state':
            if self.demo: self.notify('State-node checks are disabled in demo mode')
            else: self.run_worker(self.test_state_node(),group='state-check',exclusive=True)
        elif identifier == "quit-button": self.action_request_quit()
        elif identifier in ("overview-new","queue-new"): self.action_new()
        elif identifier == "overview-queue": self.switch_workspace("queue")
        elif identifier == "reset-draft": self.reset_form()
        elif identifier == "copy-value": self.action_copy_selected()
        elif identifier == "copy-json": self.copy_value(json.dumps(self.details,indent=2,default=str))
        elif identifier == "save-draft": await self.save_draft()
        elif identifier == "toggle-draft": self.toggle_draft()
        elif identifier == "start-worker": self.start_worker()
        elif identifier == "stop-worker":
            self.service.stop()
            self.notify("Pausing sender; any in-flight request may finish")
        elif identifier == "save-nonce":
            try:
                await asyncio.to_thread(self.document.set_initial_nonce,self.query_one("#initial-nonce",Input).value)
                self.notify("Starting nonce saved. Existing allocator is unchanged.")
            except Exception as error: self.notify(str(error), severity="error")
        elif identifier in ("history-prev","history-next"):
            self.page = max(0,self.page + (-1 if identifier=="history-prev" else 1))
            await self.poll()
        elif identifier in ('external-prev','external-next'):
            self.external_page=max(0,self.external_page+(-1 if identifier=='external-prev' else 1))
            await self.poll()
        elif identifier in ('check-propagation','external-check'):
            selected = dict(self.details)
            if selected.get('status') in ('confirmed','reverted'):
                self.notify('The journal already records a receipt for this transaction')
            elif not selected.get('hash') or int(selected.get('chain',0)) != self.snapshot.get('chain_id'):
                self.notify('Select a transaction on the connected chain first')
            elif self.demo:
                self.notify('Peer observations are simulated in demo mode')
            else:
                try:
                    evidence = await asyncio.to_thread(rpc,self.url,'crawler_transactionStatus',[selected['hash']])
                    self.observations[selected['hash']] = evidence
                    self.render_data()
                    self.notify('Peer has returned the body; execution remains unconfirmed' if evidence['peer_seen'] else 'Watching hash in mixed probes; no peer body seen yet')
                except Exception:
                    self.notify('Propagation check unavailable',severity='error')
        elif identifier in ("peer-messages",'peer-sent'):
            if "protocol" in self.details:
                self.peer_filter = self.details["id"]
                self.query_one('#event-direction',Select).value = 'out' if identifier == 'peer-sent' else 'all'
                self.switch_workspace("activity")
                if self.snapshot: self.render_data()
            else: self.notify("Select a connected peer first")
        elif identifier in ("clear-peer","all-messages"):
            self.peer_filter = ""
            self.query_one('#event-direction',Select).value = 'all'
            self.switch_workspace("activity")
            if self.snapshot: self.render_data()

    async def test_state_node(self):
        try:
            result = await asyncio.to_thread(rpc,self.url,'crawler_rpcStatus',[True])
            self.rpc_health = result['state']
            self.render_data()
            if result['state'].get('ready'):
                self.notify('State node is reachable and its chain ID matches. This does not verify sync freshness.')
            else:
                self.notify(result['state'].get('message','State backend is not ready'),severity='warning')
        except Exception:
            self.notify('Cannot reach the crawler RPC',severity='error')

    async def save_draft(self):
        try:
            kind = self.query_one("#draft-type",Select).value
            entry = {"id":self.query_one("#draft-id",Input).value.strip(),"enabled":False,"type":kind,
                "to":self.query_one("#draft-to",Input).value.strip(),
                "value_wei":eth_to_wei(self.query_one("#draft-value",Input).value),
                "gas":int(self.query_one("#draft-gas",Input).value),
                "data":self.query_one("#draft-data",TextArea).text.strip()}
            if not entry["id"]: raise ValueError("Enter a transaction ID")
            if kind == "legacy": entry["gas_price_gwei"] = self.query_one("#draft-max",Input).value
            else: entry.update(max_fee_gwei=self.query_one("#draft-max",Input).value,
                priority_fee_gwei=self.query_one("#draft-tip",Input).value)
            await asyncio.to_thread(self.document.add_draft,entry)
            self.notify("Draft saved. Nothing was signed or sent.",title="Transaction desk")
            self.reset_form()
            await self.poll()
        except Exception as error:
            self.notify(str(error),severity="error",title="Draft not saved")

    def toggle_draft(self):
        identifier = self.details.get("id")
        entry = next((item for item in self.document.config().transactions if item["id"]==identifier),None)
        if not entry:
            self.notify("Select a transaction in Queue first")
            return
        enable = not entry.get("enabled",False)
        message = f"{'Enable' if enable else 'Pause'} {identifier}?"
        if enable and self.service.running:
            message += "\nThe sender is running. Enabling this entry authorizes automatic signing and broadcast."
        if not enable:
            message += "\nThis stops retries; it does not cancel a transaction already on-chain or in flight."
        def confirmed(ok):
            if ok:
                try:
                    self.document.set_enabled(identifier,enable)
                    self.action_refresh()
                except Exception as error: self.notify(str(error),severity="error")
        self.push_screen(Confirm("Queue permission",message,"Enable" if enable else "Pause"),confirmed)

    def start_worker(self):
        config = self.document.config()
        if self.demo or self.snapshot.get("chain_id") != config.chain_id:
            self.notify("Connect to the matching live network before starting",severity="error")
            return
        if not self.wallet_available():
            self.prompt_wallet()
            return
        enabled = [item for item in config.transactions if item.get("enabled")]
        if not enabled:
            self.notify("Enable at least one draft first")
            return
        value = sum(int(item.get("value_wei",0)) for item in enabled)
        message = (f"Network: {config.chain_id}\nEnabled entries: {len(enabled)}\nTotal value: {amount_eth(value)} ETH + gas\n\n"
            "Start automatic signing and P2P broadcasting? The sender reloads enabled entries, reserves durable nonces, "
            "and retries identical signed transactions. Newly enabled entries may send while it runs.")
        self.push_screen(Confirm("Start transaction sender",message,"Start sender"),
            lambda ok: self.service.start() if ok else None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--queue",type=Path)
    parser.add_argument("--crawler-config",type=Path)
    parser.add_argument('--network', choices=list(PROFILES))
    parser.add_argument("--connect",help="Attach to an existing crawler RPC; do not start/stop it")
    parser.add_argument("--no-build",action="store_true")
    parser.add_argument("--demo",action="store_true",help="Read-only network demo; no wallet reads or signing")
    args = parser.parse_args()
    if args.network and args.crawler_config:
        parser.error('Choose --network or --crawler-config')
    try:
        preferences = json.loads((ROOT / '.state' / 'dashboard.json').read_text(encoding='utf-8'))
    except (OSError, ValueError): preferences = {}
    if not isinstance(preferences,dict): preferences = {}
    profile = args.network or preferences.get('network','sepolia')
    if profile not in PROFILES: profile = 'sepolia'
    config_path = args.crawler_config or ROOT / PROFILES[profile][1]
    chain = config_chain(config_path)
    queue_path = args.queue or ROOT / next((values[2] for values in PROFILES.values() if values[0] == chain), f'transactions.{chain}.local.toml')
    preferred_relay = preferences.get('relay') if isinstance(preferences.get('relay'),bool) else None
    if args.connect: preferred_relay = None
    with ExitStack() as stack:
        temporary = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='dashboard-demo-'))) if args.demo else None
        built = args.no_build
        while True:
            if args.connect and not args.demo:
                try: chain = int(rpc(args.connect,'eth_chainId',[]),16)
                except Exception: pass
                if not args.queue:
                    queue_path = ROOT / next((values[2] for values in PROFILES.values() if values[0] == chain), f'transactions.{chain}.local.toml')
            document = QueueDocument(temporary / f'{chain}.toml' if temporary else queue_path, chain)
            with ExitStack() as session:
                url = 'demo://offline' if args.demo else args.connect
                if not url:
                    url,_ = session.enter_context(running_crawler(config_path,built,secret_names=(document.config().key_env,),stable_rpc=True,journal_path=document.config().state_file))
                    built = True
                app = Dashboard(document,url,args.demo,allow_network_switch=not bool(args.connect),preferred_relay=preferred_relay)
                try: choice = app.run()
                finally: app.service.close()
            # The old Rust process is now stopped. Never start another chain while
            # a signer from the previous network is still completing a request.
            if app.service.thread and app.service.thread.is_alive():
                app.service.thread.join(timeout=35)
                if app.service.thread.is_alive():
                    raise RuntimeError('Previous sender is still stopping; reopen the dashboard after it exits')
            if not isinstance(choice,dict) or choice.get('network') not in PROFILES:
                break
            profile = choice['network']
            chain, crawler_file, queue_file = PROFILES[profile]
            config_path, queue_path = ROOT / crawler_file, ROOT / queue_file
            preferred_relay = choice['relay']
            if not args.demo: save_preferences(profile,preferred_relay)


if __name__ == "__main__":
    main()

