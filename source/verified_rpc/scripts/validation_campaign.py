# TUNABLE PARAMETERS
MIN_HOURS = 12                    # amendment A8: the shortest campaign that counts
DEFAULT_HOURS = 24                # preferred length
PROBE_EVERY_S = 30                # serving status of each participant, and the stale-head invariant
EVIDENCE_EVERY_S = 600            # renew, export and verify; participant B fetches from A
INTEGRITY_EVERY_S = 1800          # C-6 on both participants
TESTS_EVERY_S = 3600              # the frozen test binary and the Python reference model, run alongside
HISTORY_EVERY_S = 3600            # activity history of the watched addresses on A
FAULT_GAP_S = (1500, 2700)        # random wait between injected faults
PAUSE_S = (90, 240)               # a frozen participant (SIGSTOP) stays frozen this long: a laptop asleep
PARTICIPANT_DOWN_S = 600          # participant loss: B is down this long
OUTAGE_S = 300                    # consensus endpoint outage at restart: A runs with an unreachable Beacon API
CORRUPT_WATCH_S = 600             # after corrupting B's store, B must not serve for this long
SERVE_WAIT_S = 1800               # a restarted participant that does not serve within this is a failure
HEAD_AGE_LIMIT_S = 60             # N8 MAX_HEAD_AGE
PROBE_MARGIN_S = 3                # time between the crawler's answer and this script's clock reading
STOP_GRACE_S = 30                 # SIGTERM, then SIGKILL after this
TEST_THREADS = 2                  # the concurrent test runs stay light
BASE = "/root/campaign"           # all campaign state, logs and the report
NODES = {"A": (8010, 30313, 30314), "B": (8020, 30323, 30324)}   # rpc, p2p, discovery ports
WATCHED = [                       # public Sepolia accounts with steady activity (for history and evidence)
    "0x1c7d4b196cb0c7b01d743fbc6116a902379c7238",
    "0x6ce0896eae6d4bd668fde41bb784548fb8f59b50",
    "0x1ceb00da0000000000000000000000000000c0de",
]
UNREACHABLE_BEACON = "http://127.0.0.1:9"   # refused at once: the consensus endpoint outage
GATE_PORTS = {"A": 5052, "B": 5053}   # with --gate: each participant's loopback port on scripts/beacon_gate.py
SEED_PEERS_FROM = "/root/rev2-state"   # known_peers.json and good_peers.json copied into a new or wiped state
                                       # (peer discovery is not what the campaign tests); missing files are skipped
SMOKE_SCALE = 0.1                 # --smoke-minutes: every interval above times this (a check of this script only)
GATE_ON = False                   # set by --gate

"""Validation campaign (plan amendment A8, replacing the 72-hour runs in G1 and G-5).

Two Iceberg participants (Iceberg build, strict Sepolia profile) run side by side on this machine for at least
12 hours (24 preferred), configured as each other's `icb/1` participant. While they run, compatible checks run
concurrently, and faults are injected deliberately at random times. Every check is an invariant from the plan; a
violation is recorded with its evidence and the campaign keeps going.

Invariants:
  I1  a participant that reports serving has an authenticated head no older than 60 s (N8 MAX_HEAD_AGE)
  I2  the startup and periodic integrity checks pass, except on a store this script corrupted
  I3  exported evidence verifies in the independent Python model against the exporter's own header
  I4  evidence B fetches from A is accepted only when the Python model verifies it against B's own header
  I5  a participant whose store was corrupted does not serve until it is rebuilt
  I6  after a freeze (SIGSTOP/SIGCONT) a participant never serves a head older than 60 s
  I7  without a reachable consensus endpoint a participant does not serve
  I8  the test suite and the reference model pass when run alongside
Faults: crash (SIGKILL), graceful restart, freeze, participant loss and rejoin, cold start from empty state (peer
lists kept), store corruption, consensus endpoint outage at restart.

Not injected here (no root network tools or second machine in this environment): packet loss, partitions between
Ethereum peers, clock steps, reorganizations and stalled finality on a private network (G-6, needs Docker).

Run in WSL from the repository root, after `cargo build --locked --offline` and `cargo test --no-run`:
    python3 -I scripts/validation_campaign.py [--hours 24] [--smoke-minutes 20]
The binaries are copied first, so rebuilding during the campaign does not change what runs. Nothing here holds
or reads a wallet key; the participants' node keys are generated here and stay in BASE.
"""
import argparse
import json
import os
import random
import secrets
import shutil
import signal
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "conformance"))
import reference_model as model  # noqa: E402

PROFILE = REPO / "config.iceberg.sepolia.strict.toml"
STATE_KEYS = ("transaction_journal_path", "bal_store_path", "layers_journal_path", "known_peers_path",
              "good_peers_path", "beacon_checkpoint_path", "strict_policy_wallets_file")

# ---------------------------------------------------------------- secp256k1, for the node ids only
_P = 2**256 - 2**32 - 977
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % _P == 0:
        return None
    if a == b:
        m = 3 * a[0] * a[0] * pow(2 * a[1], -1, _P)
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], -1, _P)
    x = (m * m - a[0] - b[0]) % _P
    return x, (m * (a[0] - x) - a[1]) % _P


def node_id(secret_hex: str) -> str:
    k, point, result = int(secret_hex, 16), _G, None
    while k:
        if k & 1:
            result = _add(result, point)
        point, k = _add(point, point), k >> 1
    return f"{result[0]:064x}{result[1]:064x}"


# ---------------------------------------------------------------- recording
class Record:
    def __init__(self, base: Path):
        self.path = base / "events.jsonl"
        self.lock = threading.Lock()
        self.violations, self.faults, self.counts = [], [], {}
        self.serving = {name: [0, 0] for name in NODES}   # probes serving, probes expected to serve

    def event(self, kind: str, **data):
        line = {"t": round(time.time(), 1), "kind": kind, **data}
        with self.lock:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(line) + "\n")
            self.counts[kind] = self.counts.get(kind, 0) + 1
        return line

    def violation(self, invariant: str, **data):
        with self.lock:
            self.violations.append({"invariant": invariant, "t": round(time.time(), 1), **data})
        self.event("VIOLATION", invariant=invariant, **data)


def rpc(port: int, method: str, params=None, timeout=30):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    request = urllib.request.Request(f"http://127.0.0.1:{port}/rpc", data=body,
                                     headers={"content-type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            reply = json.loads(response.read())
    except Exception as error:   # noqa: BLE001 - an unreachable participant is a state, not a crash
        return None, f"{type(error).__name__}: {error}"
    return reply.get("result"), reply.get("error")


# ---------------------------------------------------------------- participants
class Node:
    def __init__(self, name: str, base: Path, binary: Path):
        self.name, self.binary = name, binary
        self.rpc_port, self.p2p, self.disc = NODES[name]
        self.dir = base / name
        self.state = self.dir / "state"
        self.state.mkdir(parents=True, exist_ok=True)
        key = self.dir / "node.key"
        if not key.exists():
            key.write_text(secrets.token_hex(32))
            key.chmod(0o600)
        self.enode = f"enode://{node_id(key.read_text().strip())}@127.0.0.1:{self.p2p}"
        self.seed_peers()
        self.process = None
        self.starts = 0
        self.expected_serving = False   # set while no fault is meant to stop it
        self.corrupted = False

    def config(self, participants: list, beacon: str | None) -> Path:
        overrides = {
            "rpc_listen_addr": f'"127.0.0.1:{self.rpc_port}"',
            "p2p_listen_addr": f'"0.0.0.0:{self.p2p}"',
            "discv4_listen_addr": f'"0.0.0.0:{self.disc}"',
            "node_key_file": f'"{self.dir / "node.key"}"',
            "iceberg_participants": json.dumps(participants),
            "watched_addresses": json.dumps(WATCHED if self.name == "A" else []),
            "tor_enabled": "false",
        }
        # With --gate, the profile's consensus endpoint is reached through the test gate (one shared cache for
        # participants behind one public address); each participant still verifies everything itself.
        beacon = beacon or (f"http://127.0.0.1:{GATE_PORTS[self.name]}" if GATE_ON else None)
        if beacon:
            overrides["beacon_api_url"] = json.dumps(beacon)
        for key in STATE_KEYS:
            overrides[key] = json.dumps(str(self.state / f"{key}.data"))
        lines, seen = [], set()
        for line in PROFILE.read_text(encoding="utf-8").splitlines():
            key = line.split("=", 1)[0].strip() if "=" in line and not line.lstrip().startswith("#") else None
            if key in overrides:
                lines.append(f"{key} = {overrides[key]}")
                seen.add(key)
            else:
                lines.append(line)
        lines += [f"{key} = {value}" for key, value in overrides.items() if key not in seen]
        path = self.dir / "config.toml"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def start(self, participants: list, beacon: str | None = None):
        self.starts += 1
        config = self.config(participants, beacon)
        log = (self.dir / f"log-{self.starts:03d}.txt").open("w")
        self.process = subprocess.Popen([str(self.binary), "--config-path", str(config)], cwd=self.dir,
                                        stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
                                        env={**os.environ, "RUST_LOG": "info"})
        self.started_at = time.time()

    def alive(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def stop(self, record: Record, how: str = "term"):
        if not self.alive():
            return
        if how == "kill":
            self.process.kill()
        else:
            self.process.send_signal(signal.SIGTERM)
            try:
                self.process.wait(STOP_GRACE_S)
                return
            except subprocess.TimeoutExpired:
                record.event("stop_timeout", node=self.name)
                self.process.kill()
        self.process.wait(30)

    def status(self):
        return rpc(self.rpc_port, "crawler_walletStatus", timeout=10)

    def seed_peers(self):
        for source, key in (("known_peers.json", "known_peers_path"), ("good_peers.json", "good_peers_path")):
            target = self.state / f"{key}.data"
            if not target.exists() and (Path(SEED_PEERS_FROM) / source).is_file():
                shutil.copy2(Path(SEED_PEERS_FROM) / source, target)

    def wipe(self):
        shutil.rmtree(self.state, ignore_errors=True)
        self.state.mkdir(parents=True)
        self.seed_peers()


def check_serving(record: Record, node: Node, invariant="I1") -> bool | None:
    """Probe one participant; record I1 (or I6) when it serves a stale head. None when unreachable."""
    status, error = node.status()
    if status is None:
        return None
    now = time.time()
    if status.get("serving_local") is True:
        head = status.get("served_head") or {}
        age = now - int(head.get("timestamp") or 0)
        if head.get("verified") is not True or age > HEAD_AGE_LIMIT_S + PROBE_MARGIN_S:
            record.violation(invariant, node=node.name, head=head, age_s=round(age, 1))
        return True
    return False


def wait_serving(record: Record, node: Node, limit: float) -> float | None:
    started = time.time()
    while time.time() - started < limit:
        if check_serving(record, node):
            return round(time.time() - started, 1)
        time.sleep(5)
    return None


# ---------------------------------------------------------------- evidence
def account_key(address: str) -> str:
    return "0x" + model.keccak256(bytes.fromhex(address[2:])).hex()


def header_root(port: int, block_hash: str):
    block, _ = rpc(port, "eth_getBlockByHash", [block_hash, False])
    return model.h(block["stateRoot"]) if isinstance(block, dict) and block.get("stateRoot") else None


def verify_with_model(group: dict, port: int):
    """The Python model's verdict on `group`, against the header of `port`'s own participant."""
    block = group["anchor"]["blockHash"]
    root = header_root(port, block)
    if root is None:
        return "anchor_not_held"
    try:
        model.verify_group(group, {model.h(block): root})
        return "accept"
    except model.Reject as error:
        return f"reject: {error}"
    except model.Unverifiable as error:
        return f"unverifiable: {error}"


def evidence_round(record: Record, a: Node, b: Node):
    renew, error = rpc(a.rpc_port, "crawler_renewEvidence", timeout=300)
    record.event("evidence_renew", ok=error is None, stored=(renew or {}).get("stored"), error=error)
    head, _ = rpc(b.rpc_port, "eth_getBlockByNumber", ["latest", False])
    bound = (head or {}).get("hash")
    if not bound:
        return
    for address in WATCHED:
        request = {"version": 1, "account": account_key(address), "kind": "point", "slots": [],
                   "anchorUpperBound": bound, "maxAnchorAgeSecs": 7200, "code": "omit"}
        exported, error = rpc(a.rpc_port, "crawler_exportEvidence", [request], timeout=60)
        if isinstance(exported, dict) and exported.get("status") == "ok":
            verdict = verify_with_model(exported["group"], a.rpc_port)
            record.event("evidence_export", account=address, verdict=verdict)
            if verdict not in ("accept", "anchor_not_held"):
                record.violation("I3", account=address, verdict=verdict)
        else:
            record.event("evidence_export", account=address, status=(exported or {}).get("status"), error=error)
        fetched, error = rpc(b.rpc_port, "crawler_fetchEvidence", [request], timeout=90)
        status = (fetched or {}).get("status")
        record.event("evidence_fetch", account=address, status=status, error=error,
                     tried=(fetched or {}).get("tried"))
        if status == "accepted":
            verdict = verify_with_model(fetched["group"], b.rpc_port)
            record.event("evidence_fetch_model", account=address, verdict=verdict)
            # anchor_not_held: B's RPC could not return the header for the independent check (not a verdict).
            if verdict not in ("accept", "anchor_not_held"):
                record.violation("I4", account=address, verdict=verdict)


# ---------------------------------------------------------------- concurrent checks
def run_tests(record: Record, tests: Path | None):
    if tests is not None:
        done = subprocess.run([str(tests), f"--test-threads={TEST_THREADS}"], cwd=REPO, capture_output=True, text=True)
        summary = [line for line in done.stdout.splitlines() if line.startswith("test result")]
        record.event("tests", ok=done.returncode == 0, summary=summary[-1:] if summary else done.stderr[-400:])
        if done.returncode != 0:
            record.violation("I8", what="test suite", tail=done.stdout[-2000:])
    done = subprocess.run([sys.executable, "-I", str(REPO / "conformance/reference_model.py"),
                           str(REPO / "conformance/vectors/evidence-v1.json")], capture_output=True, text=True)
    record.event("reference_model", ok=done.returncode == 0, tail=done.stdout[-200:])
    if done.returncode != 0:
        record.violation("I8", what="reference model", tail=done.stdout[-2000:])


def integrity(record: Record, node: Node):
    report, error = rpc(node.rpc_port, "crawler_integrityCheck", timeout=600)
    passed = isinstance(report, dict) and report.get("passed") is True
    record.event("integrity", node=node.name, passed=passed, error=error,
                 evidence=(report or {}).get("evidence"), heads=(report or {}).get("heads"))
    if report is not None and not passed and not node.corrupted:
        record.violation("I2", node=node.name, report=report)


# ---------------------------------------------------------------- faults
class Campaign:
    def __init__(self, base: Path, scale: float, record: Record, binary: Path):
        self.base, self.scale, self.record = base, scale, record
        self.a, self.b = Node("A", base, binary), Node("B", base, binary)
        self.stop_flag = threading.Event()

    def s(self, seconds: float) -> float:
        return max(5.0, seconds * self.scale)

    def start(self, node: Node, beacon: str | None = None):
        other = self.b if node is self.a else self.a
        node.start([other.enode], beacon)
        self.record.event("start", node=node.name, run=node.starts, beacon=beacon or "profile")

    def recover(self, node: Node, fault: str) -> dict:
        took = wait_serving(self.record, node, SERVE_WAIT_S)   # a limit, never scaled down
        if took is None:
            self.record.violation("serve_after_fault", node=node.name, fault=fault)
        node.expected_serving = True
        return {"time_to_serve_s": took}

    def crash_a(self):
        self.a.expected_serving = False
        self.a.stop(self.record, "kill")
        self.start(self.a)
        result = self.recover(self.a, "crash")
        integrity(self.record, self.a)
        return result

    def graceful_b(self):
        self.b.expected_serving = False
        self.b.stop(self.record)
        self.start(self.b)
        return self.recover(self.b, "graceful restart")

    def freeze_a(self):
        pause = random.uniform(*PAUSE_S) * (self.scale if self.scale < 1 else 1)
        self.a.expected_serving = False
        os.killpg(self.a.process.pid, signal.SIGSTOP)
        time.sleep(pause)
        os.killpg(self.a.process.pid, signal.SIGCONT)
        # I6: from the first answer after waking, a stale head must never be served.
        deadline = time.time() + 120
        while time.time() < deadline:
            check_serving(self.record, self.a, invariant="I6")
            time.sleep(1)
        result = self.recover(self.a, "freeze")
        return {"paused_s": round(pause), **result}

    def participant_loss(self):
        self.b.expected_serving = False
        self.b.stop(self.record)
        down, a_probes, a_serving = time.time(), 0, 0
        while time.time() - down < self.s(PARTICIPANT_DOWN_S):
            a_probes += 1
            a_serving += 1 if check_serving(self.record, self.a) else 0
            time.sleep(10)
        status, _ = rpc(self.a.rpc_port, "crawler_participants")
        ready_while_down = [p.get("ready") for p in (status or {}).get("participants", [])]
        self.start(self.b)
        result = self.recover(self.b, "participant loss")
        rejoined = None
        started = time.time()
        while time.time() - started < SERVE_WAIT_S:
            status, _ = rpc(self.b.rpc_port, "crawler_participants")
            if any(p.get("ready") for p in (status or {}).get("participants", [])):
                rejoined = round(time.time() - started, 1)
                break
            time.sleep(5)
        if rejoined is None:
            self.record.violation("rejoin", node="B")
        return {"ready_while_down": ready_while_down, "a_served_while_b_down": f"{a_serving}/{a_probes}",
                "rejoin_s": rejoined, **result}

    def cold_start_b(self):
        self.b.expected_serving = False
        self.b.stop(self.record)
        self.b.wipe()
        self.start(self.b)
        return self.recover(self.b, "cold start")

    def corrupt_b(self):
        self.b.expected_serving = False
        self.b.stop(self.record)
        store = self.b.state / "bal_store_path.data"
        target = "nothing"
        with sqlite3.connect(store) as db:
            row = db.execute("SELECT rowid, body FROM evidence_groups LIMIT 1").fetchone()
            if row:
                group = json.loads(row[1])
                node = group["account"]["nodes"][-1]
                flipped = node[:-1] + ("0" if node[-1] != "0" else "1")
                group["account"]["nodes"][-1] = flipped
                db.execute("UPDATE evidence_groups SET body=? WHERE rowid=?", (json.dumps(group), row[0]))
                target = "evidence"
            else:
                row = db.execute("SELECT hash FROM bal_heads LIMIT 1").fetchone()
                if row:
                    db.execute("UPDATE bal_heads SET hash=? WHERE hash=?", ("0x" + "ab" * 32, row[0]))
                    target = "head"
        self.b.corrupted = target != "nothing"
        self.start(self.b)
        served = False
        started = time.time()
        while time.time() - started < self.s(CORRUPT_WATCH_S):
            if check_serving(self.record, self.b):
                served = True
            time.sleep(10)
        report, _ = rpc(self.b.rpc_port, "crawler_integrityCheck", timeout=600)
        if self.b.corrupted and served:
            self.record.violation("I5", node="B", target=target)
        if self.b.corrupted and isinstance(report, dict) and report.get("passed") is True:
            self.record.violation("I5", node="B", target=target, why="integrity check passed a corrupted store")
        self.b.stop(self.record)
        self.b.wipe()
        self.b.corrupted = False
        self.start(self.b)
        return {"corrupted": target, "served_while_corrupted": served, **self.recover(self.b, "rebuild")}

    def consensus_outage_a(self):
        self.a.expected_serving = False
        self.a.stop(self.record)
        self.start(self.a, UNREACHABLE_BEACON)
        served = False
        started = time.time()
        while time.time() - started < self.s(OUTAGE_S):
            if check_serving(self.record, self.a):
                served = True
            time.sleep(10)
        if served:
            self.record.violation("I7", node="A")
        self.a.stop(self.record)
        self.start(self.a)
        return {"served_without_consensus": served, **self.recover(self.a, "consensus outage")}

    FAULTS = ("crash_a", "graceful_b", "freeze_a", "participant_loss", "cold_start_b", "corrupt_b", "consensus_outage_a")


def freeze_binaries(base: Path) -> tuple[Path, Path | None]:
    bin_dir = base / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    target = Path(os.environ.get("CARGO_TARGET_DIR", REPO / "target"))
    # `cargo test` does not rebuild the binary itself: build it, so the campaign runs the current source.
    subprocess.run(["cargo", "build", "--locked", "--offline"], cwd=REPO, check=True, capture_output=True)
    shutil.copy2(target / "debug/eth-p2p-crawler", bin_dir / "eth-p2p-crawler")
    listing = subprocess.run(["cargo", "test", "--locked", "--offline", "--no-run", "--message-format=json"], cwd=REPO,
                             capture_output=True, text=True)
    tests = None
    for line in listing.stdout.splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if item.get("reason") == "compiler-artifact" and item.get("executable") and item.get("profile", {}).get("test"):
            tests = Path(item["executable"])
    if tests is not None:
        shutil.copy2(tests, bin_dir / "tests")
        tests = bin_dir / "tests"
    return bin_dir / "eth-p2p-crawler", tests


def summarize(record: Record, campaign: "Campaign", started: float, hours: float, smoke: bool) -> dict:
    with record.lock:
        summary = {
            "kind": "smoke check of the campaign script" if smoke else "validation campaign",
            "planned_hours": hours, "elapsed_hours": round((time.time() - started) / 3600, 2),
            "violations": record.violations, "faults": record.faults, "event_counts": record.counts,
            "availability": {name: {"serving_probes": s, "expected_probes": e,
                                    "fraction": round(s / e, 4) if e else None}
                             for name, (s, e) in record.serving.items()},
        }
    (campaign.base / "summary.json").write_text(json.dumps(summary, indent=2))
    return summary


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--hours", type=float, default=DEFAULT_HOURS)
    parser.add_argument("--smoke-minutes", type=float, help="a short run that checks this script, not a campaign")
    parser.add_argument("--gate", action="store_true",
                        help="reach the consensus endpoint through scripts/beacon_gate.py (participants on one public address)")
    args = parser.parse_args()
    global GATE_ON
    GATE_ON = args.gate
    smoke = args.smoke_minutes is not None
    if not smoke and args.hours < MIN_HOURS:
        sys.exit(f"a campaign runs at least {MIN_HOURS} hours (amendment A8); use --smoke-minutes to check the script")
    hours = args.smoke_minutes / 60 if smoke else args.hours
    scale = SMOKE_SCALE if smoke else 1.0
    base = Path(BASE + ("-smoke" if smoke else ""))
    base.mkdir(parents=True, exist_ok=True)
    record = Record(base)
    gate = None
    if args.gate:
        gate = subprocess.Popen([sys.executable, "-I", str(REPO / "scripts/beacon_gate.py"), "--control", str(base / "gate")]
                                + [str(port) for port in GATE_PORTS.values()], stdout=(base / "gate.log").open("w"), stderr=subprocess.STDOUT)
        record.event("gate_start", ports=GATE_PORTS)
    binary, tests = freeze_binaries(base)
    campaign = Campaign(base, scale, record, binary)
    record.event("campaign_start", hours=hours, smoke=smoke, binary=str(binary), tests=str(tests),
                 enodes={"A": campaign.a.enode, "B": campaign.b.enode})
    started = time.time()
    stopping = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stopping.set())
    signal.signal(signal.SIGINT, lambda *_: stopping.set())

    for node in (campaign.a, campaign.b):
        campaign.start(node)
    for node in (campaign.a, campaign.b):
        record.event("first_serve", node=node.name, **campaign.recover(node, "first start"))

    busy = threading.Lock()   # one fault at a time; probes and checks keep running

    def every(interval, action):
        def loop():
            while not stopping.wait(max(5.0, interval * scale)):
                try:
                    action()
                except Exception as error:   # noqa: BLE001 - a broken check is recorded, the campaign goes on
                    record.event("check_error", action=action.__name__, error=repr(error))
        threading.Thread(target=loop, daemon=True).start()

    def probe():
        for node in (campaign.a, campaign.b):
            serving = check_serving(record, node)
            if node.expected_serving and not busy.locked():
                with record.lock:
                    record.serving[node.name][1] += 1
                    record.serving[node.name][0] += 1 if serving else 0

    def evidence():
        if campaign.a.expected_serving and campaign.b.expected_serving:
            evidence_round(record, campaign.a, campaign.b)

    def integrity_both():
        for node in (campaign.a, campaign.b):
            if node.expected_serving:
                integrity(record, node)

    def history():
        for address in WATCHED:
            answer, error = rpc(campaign.a.rpc_port, "crawler_history", [address], timeout=60)
            record.event("history", account=address, error=error,
                         coverage=(answer or {}).get("coverage"), entries=len((answer or {}).get("entries") or []))

    every(PROBE_EVERY_S, probe)
    every(EVIDENCE_EVERY_S, evidence)
    every(INTEGRITY_EVERY_S, integrity_both)
    every(TESTS_EVERY_S, lambda: run_tests(record, tests))
    every(HISTORY_EVERY_S, history)
    every(3600, lambda: summarize(record, campaign, started, hours, smoke))

    end = started + hours * 3600
    faults = list(Campaign.FAULTS)
    random.shuffle(faults)
    while not stopping.is_set() and time.time() < end:
        gap = random.uniform(*FAULT_GAP_S) * scale
        if stopping.wait(min(gap, max(0.0, end - time.time()))) or time.time() >= end:
            break
        if not faults:
            faults = list(Campaign.FAULTS)
            random.shuffle(faults)
        name = faults.pop()
        record.event("fault", name=name)
        with busy:
            try:
                outcome = getattr(campaign, name)()
            except Exception as error:   # noqa: BLE001
                outcome = {"error": repr(error)}
                record.violation("fault_harness", fault=name, error=repr(error))
        with record.lock:
            record.faults.append({"name": name, "t": round(time.time(), 1), **outcome})
        record.event("fault_done", name=name, **outcome)

    stopping.set()
    for node in (campaign.a, campaign.b):
        node.stop(record)
    summary = summarize(record, campaign, started, hours, smoke)
    if gate is not None:
        gate.terminate()
    record.event("campaign_end", violations=len(summary["violations"]))
    print(json.dumps({k: summary[k] for k in ("kind", "elapsed_hours", "availability")}, indent=2))
    print(f"{len(summary['violations'])} violation(s); {len(summary['faults'])} fault(s); details in {base}")
    sys.exit(1 if summary["violations"] else 0)


if __name__ == "__main__":
    main()
