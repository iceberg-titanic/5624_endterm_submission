"""Fixed wallet workload for the reliability gates (Phase 0 onward).

Every phase replays the same load and reports the same numbers:

- every 12 s: eth_getBalance, eth_getTransactionCount, eth_getCode and
  eth_getStorageAt(slot 0) at "latest" for three watched addresses;
- every 60 s: eth_call and eth_estimateGas of a recent Sepolia transaction.

Reported: time to the first local answer, share of watched reads and
executions answered locally, proof lookups per eth_call, time from a new
verified head to it being served (polled every 0.5 s), peer requests that
waited for a full timeout, and local answers that differ from a reference node
at the same block. Works with any crawler build whose crawler_balStatus has the
counters read below. Standard library only.
"""
import argparse, json, statistics, sys, time, urllib.request

ADDRESSES = [
    "0x7f02c3e3c98b133055b8b348b2ac625669ed295d",  # deposit contract
    "0xfff9976782d46cc05630d1f6ebab18b2324d6b14",  # WETH
    "0x000f3df6d732807ef1319fb7b8bb8522d0beac02",  # EIP-4788 beacon roots (changes every block)
]
READS = ["eth_getBalance", "eth_getTransactionCount", "eth_getCode", "eth_getStorageAt"]


def call(url, method, params, timeout=30):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(url, body, {"content-type": "application/json", "user-agent": "workload"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def read_params(method, address, tag):
    return [address, "0x0", tag] if method == "eth_getStorageAt" else [address, tag]


def percentile(values, q):
    if not values:
        return None
    ordered = sorted(values)
    return ordered[round((len(ordered) - 1) * q)]


class Workload:
    def __init__(self, args):
        self.args = args
        self.errors = 0
        self.watched = {"total": 0, "local": 0}
        self.executions = {"total": 0, "local": 0}
        # Seconds per local execution, and whether it needed proof lookups.
        self.execution_seconds = []
        self.over_budget = 0
        self.lookups = {"eth_call": [], "eth_estimateGas": []}
        self.first_local = None
        self.latencies = []
        self.latency_times = []
        self.target_seen = {}
        self.measured = set()
        self.checks = {"compared": 0, "mismatches": 0, "skipped_head_moved": 0, "skipped_reference_behind": 0}
        self.mismatch_examples = []
        self.round = 0

    def status(self):
        return call(self.args.local, "crawler_balStatus", [], timeout=10)["result"]

    @staticmethod
    def served(status):
        """(number, hash) of the block local answers are computed at."""
        head = status.get("served_head") if "served_head" in status else status.get("tip")
        if not head or not status.get("serving_local"):
            return None
        return head["number"], head["hash"]

    @staticmethod
    def proof_lookups(status):
        proofs = status.get("proof_rpc", {})
        return proofs.get("verified_lookups", 0) + proofs.get("failed_lookups", 0)

    @staticmethod
    def timeouts(status):
        requests = status.get("peer_requests", {})
        return sum(requests.get(kind, {}).get("no_answer", 0) for kind in ("headers", "block_access_lists"))

    def note_local(self):
        if self.first_local is None:
            self.first_local = time.time() - self.args.started

    def poll_head(self):
        """Head seen -> served latency from the outside (both builds expose
        these). Polled every 0.5 s, so a head applied within one poll counts
        as 0: a coarse lower bound, for builds without head_to_served."""
        try:
            status = self.status()
        except Exception:
            return
        now = time.time()
        # From the light client's verification when it reports one, so time
        # before the sync noticed the head counts too.
        target = (status.get("verified_head") or {}).get("verified_block_hash") or status.get("target_head")
        if target and target not in self.target_seen and target not in self.measured:
            self.target_seen[target] = now
        served = self.served(status)
        # Builds with a provisional tip can serve past the verified head: the
        # head counts as served once the served block is at or above it.
        verified_number = status.get("verified_block")
        reached = None
        if served and served[1] in self.target_seen:
            reached = served[1]
        elif served and target in self.target_seen and verified_number is not None and served[0] >= verified_number:
            reached = target
        if reached:
            seen = self.target_seen.pop(reached)
            self.measured.add(reached)
            self.latencies.append((now - seen) * 1000)
            self.latency_times.append(now)
        # Heads never served (skipped by a newer one) are dropped after a minute.
        for hash_, seen in list(self.target_seen.items()):
            if now - seen > 60:
                del self.target_seen[hash_]

    def wallet_round(self):
        self.round += 1
        before = self.status()
        served_before = self.served(before)
        answers = {}
        for address in ADDRESSES:
            for method in READS:
                self.watched["total"] += 1
                try:
                    answers[(address, method)] = call(self.args.local, method, read_params(method, address, "latest")).get("result")
                except Exception:
                    self.errors += 1
        after = self.status()
        local = after["local_reads"] - before["local_reads"]
        self.watched["local"] += local
        if local > 0:
            self.note_local()
        # Check one address per round against the reference, only when every
        # read was local and the served block did not change meanwhile.
        if local == len(ADDRESSES) * len(READS) and served_before and self.args.reference:
            if self.served(after) != served_before:
                self.checks["skipped_head_moved"] += 1
                return
            address = ADDRESSES[self.round % len(ADDRESSES)]
            number = hex(served_before[0])
            for method in READS:
                try:
                    theirs = call(self.args.reference, method, read_params(method, address, number)).get("result")
                except Exception:
                    self.errors += 1
                    continue
                # The reference may not have our block yet (we can serve the
                # newest block before it does): not a mismatch.
                if theirs is None:
                    self.checks["skipped_reference_behind"] += 1
                    continue
                self.checks["compared"] += 1
                if theirs != answers.get((address, method)):
                    self.checks["mismatches"] += 1
                    if len(self.mismatch_examples) < 5:
                        self.mismatch_examples.append({"block": served_before[0], "address": address, "method": method,
                                                       "local": answers.get((address, method)), "reference": theirs})

    def recent_transaction(self):
        block = call(self.args.reference, "eth_getBlockByNumber", ["latest", True])["result"]
        for tx in reversed(block["transactions"]):
            if tx.get("type") in ("0x3", "0x4") or not tx.get("to") or tx["input"] in ("0x", ""):
                continue
            return {"from": tx["from"], "to": tx["to"], "value": tx["value"], "input": tx["input"], "gas": tx["gas"]}
        return None

    def execution_round(self):
        try:
            tx = self.recent_transaction()
        except Exception:
            self.errors += 1
            return
        if tx is None:
            return
        for method in ("eth_call", "eth_estimateGas"):
            before = self.status()
            started = time.time()
            try:
                call(self.args.local, method, [tx, "latest"], timeout=60)
            except Exception:
                self.errors += 1
            seconds = time.time() - started
            after = self.status()
            self.executions["total"] += 1
            execution = lambda status, key: status["local_execution"].get(key, 0)
            self.over_budget += execution(after, "over_budget") - execution(before, "over_budget")
            forwarded = execution(after, "fallbacks") - execution(before, "fallbacks")
            if forwarded == 0:
                self.executions["local"] += 1
                self.note_local()
                lookups = self.proof_lookups(after) - self.proof_lookups(before)
                self.lookups[method].append(lookups)
                self.execution_seconds.append((seconds, lookups > 0))

    def run(self):
        deadline = time.time() + 300
        while True:
            try:
                self.status()
                break
            except Exception:
                if time.time() > deadline:
                    sys.exit("crawler RPC did not come up")
                time.sleep(1)
        for address in ADDRESSES:
            call(self.args.local, "crawler_watchAddress", [address])
        start_status = self.status()
        started = time.time()
        next_wallet = next_execution = started
        while time.time() - started < self.args.duration:
            now = time.time()
            try:
                if now >= next_wallet:
                    next_wallet += 12
                    self.wallet_round()
                if now >= next_execution:
                    next_execution += 60
                    self.execution_round()
            except Exception:
                self.errors += 1
            self.poll_head()
            time.sleep(0.5)
        return self.summary(start_status, self.status())

    @staticmethod
    def latency_summary(values):
        return {"samples": len(values),
                "median": round(percentile(values, 0.5)) if values else None,
                "p95": round(percentile(values, 0.95)) if values else None,
                "max": round(max(values)) if values else None}

    @staticmethod
    def seconds_summary(values):
        return {"samples": len(values),
                "median": round(percentile(values, 0.5), 2) if values else None,
                "p95": round(percentile(values, 0.95), 2) if values else None,
                "max": round(max(values), 2) if values else None}

    def steady_latencies(self):
        if self.first_local is None:
            return []
        steady_from = self.args.started + self.first_local + 120
        return [ms for ms, at in zip(self.latencies, self.latency_times) if at >= steady_from]

    def summary(self, start, end):
        share = lambda counts: round(counts["local"] / counts["total"], 4) if counts["total"] else None
        lookups = lambda values: {"requests": len(values), "mean": round(statistics.mean(values), 2) if values else None,
                                  "median": statistics.median(values) if values else None}
        return {
            "label": self.args.label,
            "duration_s": self.args.duration,
            "time_to_first_local_answer_s": round(self.first_local, 1) if self.first_local is not None else None,
            "watched_reads": {**self.watched, "local_share": share(self.watched)},
            "executions": {**self.executions, "local_share": share(self.executions)},
            "proof_lookups_per_eth_call": lookups(self.lookups["eth_call"]),
            "proof_lookups_per_eth_estimateGas": lookups(self.lookups["eth_estimateGas"]),
            # Seconds per locally answered execution; "cold" ones needed lookups.
            "execution_seconds": {
                "all": self.seconds_summary([s for s, _ in self.execution_seconds]),
                "cold": self.seconds_summary([s for s, cold in self.execution_seconds if cold]),
            },
            "over_budget_share": round(self.over_budget / self.executions["total"], 4) if self.executions["total"] else None,
            "head_to_served_ms_polled": self.latency_summary(self.latencies),
            # Steady state: from two minutes after the first local answer, so
            # startup (few peers yet) does not dominate the tail.
            "head_to_served_ms_polled_steady": self.latency_summary(self.steady_latencies()),
            "peer_request_timeouts": self.timeouts(end) - self.timeouts(start),
            "blocks_applied": end.get("blocks_applied", 0) - start.get("blocks_applied", 0),
            "resets": end.get("resets", 0) - start.get("resets", 0),
            "reference_checks": {**self.checks, "examples": self.mismatch_examples},
            "errors": self.errors,
            # Present only in builds that report them.
            "crawler": {key: end.get(key) for key in ("head_to_served", "first_local_answer_s", "fallback_reasons")
                        if key in end},
            "expired_snapshots": end.get("local_execution", {}).get("expired_snapshots"),
            "peer_health": {key: end.get("peer_health", {}).get(key)
                            for key in ("first_peer_after_s", "zero_peer_s", "saved_good_peers")},
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--local", default="http://127.0.0.1:8000/rpc")
    parser.add_argument("--reference", default="https://sepolia.gateway.tenderly.co",
                        help="node for recent transactions and value checks; empty to skip checks")
    parser.add_argument("--duration", type=int, default=3600, help="seconds")
    parser.add_argument("--started", type=float, default=None,
                        help="epoch seconds the crawler was started (default: now)")
    parser.add_argument("--label", default="run")
    parser.add_argument("--out", help="also write the summary JSON here")
    args = parser.parse_args()
    if args.started is None:
        args.started = time.time()
    summary = Workload(args).run()
    text = json.dumps(summary, indent=2)
    print(text)
    if args.out:
        with open(args.out, "w") as handle:
            handle.write(text + "\n")


if __name__ == "__main__":
    main()
