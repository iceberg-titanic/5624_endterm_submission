# TUNABLE PARAMETERS
OUT_JSON = "egress.json"        # written to benchmarks/onchain/results/
OUT_MD = "egress.md"
TASKS = [   # (name, user text, scripted plan builder key, args)
    ("ETH send", "send 0.1 eth to bob", "eth", ("bob", "0.1")),
    ("token send", "pay bob 5 usdc", "usdc", ("bob", "5")),
    ("balance read", "what's my balance?", "balance", ()),
    ("history read", "show my transaction history", "history", ()),
]

"""Egress recording (plan.md section 8): what leaves the process, per sample task, when the app's graph runs with the
real session signer (depth D3, d3.py). Every JSON-RPC call is recorded by the proxy in front of anvil (method, the kinds
of data it carried, which known addresses it named); every other TCP connection the process opens is recorded too.

    python benchmarks/onchain/egress.py   ->  results/egress.json, results/egress.md

The history read has no backend in the app (ExecContext.get_transaction_history is None since the MetaMask path and its
local history service were removed): the graph stops it with `history_unavailable` before any request, so its row
records no egress.
"""
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "source" / "src"), str(ROOT), str(HERE)]

import d3  # noqa: E402


def _span(text, part):
    i = text.index(part)
    return {"span": {"segment": 0, "start": i, "end": i + len(part), "text": part}}


def plan(kind, text, args) -> list[dict]:
    if kind == "eth":
        name, amount = args
        return [{"id": "to", "op": "contact", "name": _span(text, name)},
                {"id": "amt", "op": "amount", "value": _span(text, amount)},
                {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}]
    if kind == "usdc":
        name, amount = args
        return [{"id": "to", "op": "contact", "name": _span(text, name)},
                {"id": "pay", "op": "call", "fn": "prepare_send_token",
                 "args": {"asset": _span(text, "usdc"), "to": {"ref": "to"}, "amount": _span(text, amount)}}]
    fn = {"balance": "get_balance", "history": "get_transaction_history"}[kind]
    return [{"id": "r", "op": "call", "fn": fn, "args": {"address": {"self": True}}}]


def describe(r: dict) -> str:
    if r["sign_outcome"]:
        return f"signed and sent ({r['sign_outcome']['status']})"
    ex = r["record"].get("exec") or {}
    if ex.get("error"):
        return f"error `{ex['error'].get('code')}`: {ex['error'].get('message')}"
    vals = [c["result"]["value"] for c in ex.get("calls") or [] if isinstance(c.get("result"), dict)]
    return f"{ex.get('status')}: {', '.join(map(str, vals))}" if vals else str(ex.get("status"))


def run() -> list[dict]:
    from llm import PLLM
    from security import RawSegment, Source
    rows = []
    with d3.session():
        for name, text, kind, args in TASKS:
            steps = plan(kind, text, args)
            planner = PLLM(lambda system, user, schema, steps=steps: json.dumps({"kind": "plan", "steps": steps}))
            r = d3.run_d3([RawSegment(Source.USER, text)], planner=planner, extract=lambda t, f, q: None)
            rows.append({"task": name, "text": text, "stages": r["stages"], "result": describe(r),
                         "egress": r["egress"]})
    return rows


def table(egress: list[dict]) -> list[str]:
    c = Counter((e["destination"], e["method"] or "(TCP connect)", ", ".join(e["data_kinds"]) or "-",
                 ", ".join(e["addresses"]) or "-", e["via"]) for e in egress)
    out = ["| destination | method | calls | data kinds | addresses named | via |", "|---|---|---|---|---|---|"]
    for (dest, method, kinds, addrs, via), n in c.items():
        out.append(f"| {dest} | `{method}` | {n} | {kinds} | {addrs} | {via} |")
    return out


def write(rows: list[dict]) -> None:
    res = HERE / "results"
    res.mkdir(exist_ok=True)
    from c6_lying_rpc import git_meta
    commit, dirty = git_meta()
    (res / OUT_JSON).write_text(json.dumps({"commit": commit, "dirty": dirty, "tasks": rows}, indent=2) + "\n",
                                encoding="utf-8")
    md = ["# Egress per task (D3 graph + real session signer, local anvil)", "",
          f"Commit {commit}{' (dirty)' if dirty else ''}. Regenerate: `python benchmarks/onchain/egress.py`.", "",
          "One row per distinct (method, data, addresses) JSON-RPC call; `calls` counts repeats. `addresses named`: "
          "labels of the known addresses found anywhere in the request, including ABI-encoded in calldata and inside "
          "signed transaction bytes (wallet = the PolicyWallet contract, session key, token contracts, `contact <name>` = "
          "an address-book entry; `other` = any other address). `RPC endpoint` is the local anvil behind the "
          "recording proxy here. Rows with method `(TCP connect)` are "
          "connections that were not to the RPC endpoint.", "",
          "Where these calls go in the app: to `rpc_url()`, by default the local RPC Handler (127.0.0.1:8000), which "
          "answers from verified local state and peers and sends transactions and SNAP reads over Tor first, with a "
          "direct fallback. `via` here is `direct` because the harness talks to the proxy itself. The planner "
          "(Ollama, 127.0.0.1:11434) is local and is scripted in this run.", "",
          "**Not run:** the Linux Tor leak test (all traffic forced through Tor with a firewall, checking that nothing "
          "leaves outside it). This is Windows; the run shows what is sent, not that the RPC Handler's Tor path holds.",
          ""]
    for r in rows:
        md += [f"## {r['task']}: \"{r['text']}\"", "", f"Result: {r['result']}. Stages: {' > '.join(r['stages'])}.", ""]
        md += table(r["egress"]) if r["egress"] else ["Nothing left the process (no RPC call, no TCP connection)."]
        md.append("")
    md += ["## Notes", "",
           "- The signed transaction (`tx_bytes`) and every read name the wallet contract and the session key: an RPC "
           "provider that sees these calls can link the session key to the wallet and to each recipient.",
           "- The history read in the graph has no backend (the app supplies no get_transaction_history) and stops "
           "with `history_unavailable` before any request (see its row). The wallet page's payment list is read from "
           "the local audit log (policy_wallet/history.py): no network.", ""]
    (res / OUT_MD).write_text("\n".join(md), encoding="utf-8")


def main() -> None:
    rows = run()
    write(rows)
    for r in rows:
        print(f"{r['task']:14s} {r['result']!s:12s} rpc calls {len(r['egress'])}")


if __name__ == "__main__":
    main()
