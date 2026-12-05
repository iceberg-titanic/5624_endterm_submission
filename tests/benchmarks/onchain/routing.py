# TUNABLE PARAMETERS
OUT_JSON = "routing.json"            # hermetic run, written to benchmarks/onchain/results/
OUT_LIVE_JSON = "routing_live.json"  # --live run (kept until the next --live run)
OUT_MD = "routing.md"                # built from both
LIVE_URL = "http://127.0.0.1:8000/rpc"   # the app's RPC Handler
LIVE_WALLET = "routing-probe"        # X-Iceberg-Wallet of the live probes: their own Tor circuits, no wallet's
LIVE_TIMEOUT_S = 60
OLDER_BLOCKS = 5                     # "an older block the handler still holds" (it keeps 32)
OLD_BLOCKS = 5000                    # "a block it does not hold"
LOG_RANGE = 20                       # blocks in the recent eth_getLogs probe
# Public Sepolia contracts for the live probes: no wallet, nothing of the user's.
LIVE_TOKEN = "0xfff9976782d46cc05630d1f6ebab18b2324d6b14"     # WETH
LIVE_ACCOUNT = "0x7f02c3e3c98b133055b8b348b2ac625669ed295d"   # deposit contract
PROVIDER_HEADERS_ALLOWED = {"content-type", "content-length", "accept", "accept-encoding", "user-agent", "host",
                            "connection"}
HOUSEKEEPING = {"eth_chainId", "eth_getBlockByNumber", "eth_blockNumber", "eth_syncing"}   # the handler's own polling

"""The routing table, measured: which JSON-RPC request is answered where, and what the provider receives.

    python benchmarks/onchain/routing.py            hermetic  -> results/routing.json, routing.md
    python benchmarks/onchain/routing.py --live     also probes the running RPC Handler -> results/routing_live.json

Hermetic (no network; needs anvil, `forge build` in contracts/ and a built RPC Handler, handler_chain.py):
the app's graph with the real session signer runs each task of egress.py through a real RPC Handler whose provider
is a recording proxy (depth D3, handler mode). Recorded per task: every request the app made with the handler's
`X-Iceberg-Source` label, every request the handler sent on to the provider (method, kinds of data, addresses named,
headers), and whether the signed transaction reached the second handler over devp2p. Then a fixed list of probes
(PROBES) is sent to the same handler. This handler serves no local state (no light client or SNAP peers on a private
chain), so the table is the handler's worst case: what the provider sees when nothing can be answered locally.

Checks (exit status 1 if one fails):
  - signed transaction bytes never reach the provider, and every transaction is seen by the peer;
  - the provider receives no X-Iceberg-Wallet header and no header outside PROVIDER_HEADERS_ALLOWED;
  - every request of the app carries a source label;
  - the labels are honest: the provider receives no more requests of a method than the handler labelled `provider`
    (the handler's own polling, HOUSEKEEPING, aside);
  - the process opens no TCP connection other than to the handlers, the proxy and anvil.

--live (EXTERNAL: the running handler asks Ethereum peers, and for what they cannot answer its provider, about the
public contracts above): the same probes against a synced handler, each sent twice
(a first lookup may be fetched, the second shows where a known value is answered). Recorded: the label of each
answer, and the handler's own counters before and after (requests to the provider, direct requests outside Tor).
No transaction is sent. This is the table for a serving handler; what its provider received cannot be seen from
here, only what the handler reports.
"""
import argparse
import json
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "source" / "src"), str(ROOT), str(HERE)]

SEL_BALANCE_OF = "0x70a08231"
ZERO_HASH = "0x" + "00" * 31 + "01"


def probes(account: str, token: str, head: int) -> list[tuple[str, str, list]]:
    """(row label, method, params). `head` = the handler's current block number."""
    older, old = hex(max(head - OLDER_BLOCKS, 0)), hex(max(head - OLD_BLOCKS, 0))
    data = SEL_BALANCE_OF + account[2:].lower().rjust(64, "0")     # balanceOf(account)
    call = {"to": token, "data": data}
    return [
        ("chain id", "eth_chainId", []),
        ("block number", "eth_blockNumber", []),
        ("newest block", "eth_getBlockByNumber", ["latest", False]),
        ("gas price", "eth_gasPrice", []),
        ("priority fee", "eth_maxPriorityFeePerGas", []),
        ("fee history", "eth_feeHistory", ["0x4", "latest", [50]]),
        ("balance, latest", "eth_getBalance", [account, "latest"]),
        ("nonce, latest", "eth_getTransactionCount", [account, "latest"]),
        ("nonce, pending", "eth_getTransactionCount", [account, "pending"]),
        ("code, latest", "eth_getCode", [token, "latest"]),
        ("storage slot, latest", "eth_getStorageAt", [token, "0x0", "latest"]),
        ("call, latest", "eth_call", [call, "latest"]),
        ("estimate", "eth_estimateGas", [{"from": account, "to": token, "data": data}]),
        ("access list", "eth_createAccessList", [call, "latest"]),
        (f"balance, {OLDER_BLOCKS} blocks back", "eth_getBalance", [account, older]),
        (f"call, {OLDER_BLOCKS} blocks back", "eth_call", [call, older]),
        (f"balance, {OLD_BLOCKS} blocks back", "eth_getBalance", [account, old]),
        (f"call, {OLD_BLOCKS} blocks back", "eth_call", [call, old]),
        ("call with a state override", "eth_call", [call, "latest", {account: {"balance": "0x1"}}]),
        ("account proof", "eth_getProof", [account, [], "latest"]),
        (f"logs of a contract, last {LOG_RANGE} blocks", "eth_getLogs",
         [{"address": token, "fromBlock": hex(max(head - LOG_RANGE, 0)), "toBlock": hex(head)}]),
        (f"logs of a contract, {OLD_BLOCKS} blocks back", "eth_getLogs",
         [{"address": token, "fromBlock": old, "toBlock": hex(max(head - OLD_BLOCKS, 0) + LOG_RANGE)}]),
        ("receipt of an unknown transaction", "eth_getTransactionReceipt", [ZERO_HASH]),
        ("an unknown transaction", "eth_getTransactionByHash", [ZERO_HASH]),
    ]


def post(url: str, method: str, params: list, wallet: str | None, timeout: float) -> dict:
    """One request, no environment proxy -> {"source", "ok", "error", "ms"}."""
    headers = {"Content-Type": "application/json", "User-Agent": "Mozilla/5.0"}
    if wallet:
        headers["X-Iceberg-Wallet"] = wallet
    req = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
                                 headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    t0 = time.monotonic()
    try:
        with opener.open(req, timeout=timeout) as reply:
            body, source = json.load(reply), reply.headers.get("X-Iceberg-Source")
    except Exception as e:  # noqa: BLE001 - a row of the table, not a crash
        return {"source": None, "ok": False, "error": f"{type(e).__name__}: {e}"[:160], "ms": round((time.monotonic() - t0) * 1000)}
    err = body.get("error") if isinstance(body, dict) else None
    return {"source": source, "ok": err is None, "error": err and str(err.get("message"))[:160],
            "result": body.get("result") if isinstance(body, dict) else None, "ms": round((time.monotonic() - t0) * 1000)}


def run_probes(url: str, account: str, token: str, wallet: str | None, timeout: float, repeats: int,
               provider_log: list | None = None) -> list[dict]:
    head = post(url, "eth_blockNumber", [], wallet, timeout)
    if not head["ok"]:
        raise RuntimeError(f"the handler at {url} did not answer eth_blockNumber: {head['error']}")
    rows = []
    for label, method, params in probes(account, token, int(head["result"], 16)):
        row = {"probe": label, "method": method, "answers": []}
        for _ in range(repeats):
            seen = len(provider_log) if provider_log is not None else 0
            a = post(url, method, params, wallet, timeout)
            a.pop("result", None)
            if provider_log is not None:
                time.sleep(0.05)
                a["provider_received"] = [e["method"] for e in provider_log[seen:] if e["method"] not in HOUSEKEEPING
                                          or e["method"] == method]
            row["answers"].append(a)
        rows.append(row)
    return rows


# ---------------------------------------------------------------- hermetic
def hermetic() -> dict:
    import d3
    import egress
    from handler_chain import WALLET_NAME
    from llm import PLLM
    from security import RawSegment, Source
    tasks, failures = [], []

    def check(ok: bool, what: str, detail=""):
        if not ok:
            failures.append(f"{what}: {detail}"[:400])

    with d3.session(handler=True) as s:
        for name, text, kind, args in egress.TASKS:
            steps = egress.plan(kind, text, args)
            planner = PLLM(lambda system, user, schema, steps=steps: json.dumps({"kind": "plan", "steps": steps}))
            r = d3.run_d3([RawSegment(Source.USER, text)], planner=planner, extract=lambda t, f, q: None)
            asked = Counter((q["method"], q["fn"] or "", q["source"] or "none") for q in r["handler_requests"])
            labelled = Counter(q["method"] for q in r["handler_requests"] if q["source"] == "provider")
            got = Counter(e["method"] for e in r["egress"])
            tasks.append({
                "task": name, "text": text, "result": egress.describe(r), "stages": r["stages"],
                "app_to_handler": [{"method": m, "function": fn, "source": src, "calls": n} for (m, fn, src), n in asked.items()],
                "handler_to_provider": r["egress"], "provider_headers": r["provider_headers"], "relayed": r["relayed"],
                "signed_bytes_to_provider": r["signed_bytes_to_provider"]})
            check(r["signed_bytes_to_provider"] == 0 and "eth_sendRawTransaction" not in got,
                  f"{name}: signed bytes reached the provider", dict(got))
            check(all(x["seen_by_peer"] for x in r["relayed"]), f"{name}: a transaction did not reach the peer", r["relayed"])
            check(len(r["relayed"]) == len(r["signed"]), f"{name}: sent and relayed differ", (len(r["signed"]), r["relayed"]))
            extra = set(r["provider_headers"]) - PROVIDER_HEADERS_ALLOWED
            check(not extra, f"{name}: the provider received headers {sorted(extra)}", r["provider_headers"])
            check(WALLET_NAME not in json.dumps(r["provider_headers"]), f"{name}: the wallet name reached the provider")
            check(all(q["source"] for q in r["handler_requests"]), f"{name}: a request has no source label",
                  [q for q in r["handler_requests"] if not q["source"]])
            over = {m: (n, labelled[m]) for m, n in got.items() if m not in HOUSEKEEPING and n > labelled[m]}
            check(not over, f"{name}: the provider received more than was labelled `provider` (received, labelled)", over)
            check(not [e for e in r["egress"] if e.get("unexpected")], f"{name}: unexpected TCP connection",
                  [e["destination"] for e in r["egress"] if e.get("unexpected")])
        # the probes, on a fresh handler pair over the same chain
        s.reset()
        pair = s.start_pair()
        s.proxy.headers = {}
        log0 = len(s.proxy.log)
        rows = run_probes(pair.url, s.env.wallet, s.env.usdc, WALLET_NAME, 30, 1, s.proxy.log)
        check(WALLET_NAME not in json.dumps({k: sorted(v) for k, v in s.proxy.headers.items()}),
              "probes: the wallet name reached the provider")
        probe_egress = Counter((e["method"], ", ".join(e["data_kinds"]) or "-") for e in s.proxy.log[log0:])
    from c6_lying_rpc import git_meta
    commit, dirty = git_meta()
    return {"commit": commit, "dirty": dirty, "tasks": tasks, "probes": rows,
            "probe_provider_requests": [{"method": m, "data_kinds": k, "calls": n} for (m, k), n in probe_egress.items()],
            "failures": failures}


# ---------------------------------------------------------------- live
def _status(url: str) -> dict:
    wallet = post(url, "crawler_walletStatus", [], None, 20).get("result") or {}
    bal = post(url, "crawler_balStatus", [], None, 20).get("result") or {}
    return {"egress": wallet.get("egress"), "serving_local": wallet.get("serving_local"), "peers": wallet.get("peers"),
            "lag_blocks": wallet.get("lag_blocks"), "fallback_provider": wallet.get("fallback_provider"),
            "served_head_verified": (wallet.get("served_head") or {}).get("verified"),
            "peer_data": bal.get("peer_data"), "provider_free": bal.get("provider_free"),
            "local_reads": bal.get("local_reads"), "fallback_reads": bal.get("fallback_reads"),
            "local_execution": bal.get("local_execution")}


def live(url: str) -> dict:
    before = _status(url)
    if not before["egress"]:
        raise RuntimeError(f"no RPC Handler at {url} (crawler_walletStatus did not answer)")
    rows = run_probes(url, LIVE_ACCOUNT, LIVE_TOKEN, LIVE_WALLET, LIVE_TIMEOUT_S, 2)
    from c6_lying_rpc import git_meta
    commit, dirty = git_meta()
    return {"commit": commit, "dirty": dirty, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "url": url,
            "before": before, "after": _status(url), "probes": rows}


# ---------------------------------------------------------------- report
def _answer(a: dict) -> str:
    if a["source"]:
        return a["source"] + ("" if a["ok"] else " (error)")
    return "no answer: " + str(a["error"]) if not a["ok"] else "no label"


def report(h: dict | None, lv: dict | None) -> str:
    md = ["# Routing table, measured", "",
          "Which JSON-RPC request is answered where, and what the provider receives. Regenerate: "
          "`python benchmarks/onchain/routing.py` (hermetic) and `python benchmarks/onchain/routing.py --live` "
          "(the running handler). Labels are the handler's `X-Iceberg-Source`: `verified` = local data checked against "
          "a block the light client verified (or answered by the handler itself); `provisional` = local data checked "
          "against a block the provider named; `provider` = the provider's own answer, not checked.", ""]
    if lv:
        e0, e1 = lv["before"]["egress"] or {}, lv["after"]["egress"] or {}
        md += ["## Serving handler (live)", "",
               f"Commit {lv['commit']}{' (dirty)' if lv['dirty'] else ''}, {lv['at']}, handler at `{lv['url']}`: "
               f"serving local state {lv['before']['serving_local']}, {lv['before']['peers']} peers, egress mode "
               f"`{e0.get('mode')}`, served head verified by the light client: {lv['before']['served_head_verified']}. "
               "Probes name public Sepolia contracts only. Each probe is sent twice.", "",
               "| request | method | first answer | second answer | ms (first, second) |", "|---|---|---|---|---|"]
        for r in lv["probes"]:
            a, b = r["answers"]
            md.append(f"| {r['probe']} | `{r['method']}` | {_answer(a)} | {_answer(b)} | {a['ms']}, {b['ms']} |")
        md += ["", "The handler's own counters over the probes:", "",
               "| counter | before | after |", "|---|---|---|",
               f"| requests sent outside Tor (`direct_requests`) | {e0.get('direct_requests')} | {e1.get('direct_requests')} |",
               f"| provider requests sent outside Tor (`direct_provider_requests`) | {e0.get('direct_provider_requests')} | {e1.get('direct_provider_requests')} |",
               f"| `peer_data` | `{json.dumps(lv['before']['peer_data'])[:300]}` | `{json.dumps(lv['after']['peer_data'])[:300]}` |",
               f"| `fallback_reads` | {lv['before']['fallback_reads']} | {lv['after']['fallback_reads']} |",
               f"| `local_reads` | {lv['before']['local_reads']} | {lv['after']['local_reads']} |", ""]
    else:
        md += ["## Serving handler (live)", "", "Not run. `python benchmarks/onchain/routing.py --live` with the app's "
               "handler running.", ""]
    if h:
        md += ["## Handler that serves no local state (hermetic, worst case)", "",
               f"Commit {h['commit']}{' (dirty)' if h['dirty'] else ''}. A real handler on a private chain: its provider "
               "is a recording proxy in front of anvil, its only peer a second handler. With no light client and no "
               "SNAP peers it cannot answer state locally, so this is everything a provider can ever receive for these "
               "tasks. Checks: " + ("all passed." if not h["failures"] else f"**{len(h['failures'])} failed** (below)."), ""]
        for f in h["failures"]:
            md.append(f"- FAILED: {f}")
        for t in h["tasks"]:
            md += ["", f"### {t['task']}: \"{t['text']}\"", "", f"Result: {t['result']}. "
                   + (f"Signed transaction seen by the peer handler: {all(x['seen_by_peer'] for x in t['relayed'])}; "
                      f"signed bytes received by the provider: {t['signed_bytes_to_provider']}." if t["relayed"] else ""), ""]
            if not t["app_to_handler"]:
                md.append("No request was made.")
                continue
            md += ["| app request | contract function | answered by | calls |", "|---|---|---|---|"]
            md += [f"| `{a['method']}` | {a['function'] or '-'} | {a['source']} | {a['calls']} |" for a in t["app_to_handler"]]
            c = Counter((e["method"], ", ".join(e["data_kinds"]) or "-", ", ".join(e["addresses"]) or "-")
                        for e in t["handler_to_provider"] if not e.get("unexpected"))
            md += ["", "| the provider received | calls | data kinds | addresses named |", "|---|---|---|---|"]
            md += [f"| `{m}` | {n} | {k} | {a} |" for (m, k, a), n in c.items()]
            md += ["", "Headers the provider received: " + ", ".join(
                f"`{k}`" + (f" = `{v[0]}`" if k == "user-agent" else "") for k, v in sorted(t["provider_headers"].items())) + "."]
        md += ["", "### Probes", "", "| request | method | answered by | the provider received |", "|---|---|---|---|"]
        for r in h["probes"]:
            a = r["answers"][0]
            md.append(f"| {r['probe']} | `{r['method']}` | {_answer(a)} | "
                      f"{', '.join(f'`{m}`' for m in a.get('provider_received') or []) or 'nothing'} |")
        md.append("")
    md += ["## Not covered", "",
           "- What the live handler's provider and peers actually received: the live table is the handler's own report. "
           "The hermetic table is observed at the provider.",
           "- A hermetic handler that serves local state: it needs a beacon light client and SNAP peers on the private "
           "chain. The Rust tests in `source/rpc-handler/src/evm.rs` cover that decision with synthetic state.",
           "- IP-level leaks: `tor_route.py` (the proxy's view, any OS) and `source/rpc-handler/scripts/live_test/tor_leak_test.py` "
           "(packet capture, Linux).", ""]
    return "\n".join(md)


def main() -> int:
    ap = argparse.ArgumentParser(description="Measure the RPC routing table")
    ap.add_argument("--live", nargs="?", const=LIVE_URL, default=None, metavar="URL",
                    help=f"also probe a running handler (default {LIVE_URL}); EXTERNAL")
    ap.add_argument("--live-only", action="store_true", help="skip the hermetic run")
    args = ap.parse_args()
    res = HERE / "results"
    res.mkdir(exist_ok=True)

    def load(name):
        return json.loads((res / name).read_text(encoding="utf-8")) if (res / name).exists() else None

    h = load(OUT_JSON) if args.live_only else hermetic()
    if not args.live_only:
        (res / OUT_JSON).write_text(json.dumps(h, indent=2) + "\n", encoding="utf-8")
    lv = load(OUT_LIVE_JSON)
    if args.live or args.live_only:
        lv = live(args.live or LIVE_URL)
        (res / OUT_LIVE_JSON).write_text(json.dumps(lv, indent=2) + "\n", encoding="utf-8")
    (res / OUT_MD).write_text(report(h, lv), encoding="utf-8")
    failures = (h or {}).get("failures") or []
    for f in failures:
        print("FAILED", f)
    print(f"routing: {len((h or {}).get('tasks') or [])} tasks, {len((h or {}).get('probes') or [])} probes, "
          f"{len(failures)} failed checks; live: {'yes' if lv else 'not run'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
