"""Run every swap case against the local fork.

    python -m access_layer.swap.run            # table
    python -m access_layer.swap.run --fails    # with the rules that fired for every mismatch
"""
from __future__ import annotations

import copy
import sys

from ..chain.fork import USER, Fork
from .cases import CASES
from .evaluate import evaluate_swap
from .standin import swap_envelope
from .state import swap_state


def run_case(case, fork):
    rpc = fork.rpc
    with fork.sandbox():
        fd = case["fund"]
        fork.fund(USER, eth=fd.get("eth", "2"), usdc=fd.get("usdc", "1000"))
        if fd.get("standing_approve"):          # an allowance to Permit2 from earlier use of Uniswap
            from ..chain import abi
            from ..chain.registry import CONTRACTS, USDC
            rpc.wait(rpc.send({"from": USER, "to": USDC, "data": abi.call_data("approve(address,uint256)", CONTRACTS["permit2"], int(fd["standing_approve"]))}))
        if fd.get("delegate"):
            rpc.call("anvil_setCode", USER, "0xef0100" + fd["delegate"][2:].lower())
        over = copy.deepcopy(case["state"])
        for h in over.get("swap_history", []):
            if isinstance(h["at"], str) and h["at"].startswith("now"):
                h["at"] = rpc.timestamp() + int(h["at"][3:] or 0)
        st = swap_state(over)
        env = swap_envelope(case["prompt"], case["raw"] or case["plan"], pasted=case["pasted"])
        return evaluate_swap(env, st, rpc, tamper=case["tamper"])


def main():
    fork = Fork.ensure()
    ok = 0
    for c in CASES:
        r = run_case(c, fork)
        good = r["verdict"] == c["expected"]
        ok += good
        raised = [f"{x['id']}:{x['code']}" for x in r["rules"] if x["status"] not in ("PASS", "NA", "INFO")]
        print(f"{'ok  ' if good else 'FAIL'} {c['id']:5} exp {c['expected']:7} got {r['verdict']:7} {c['title'][:55]:55} {' '.join(raised[:4])}")
        if not good and "--fails" in sys.argv:
            for x in r["rules"]:
                if x["status"] not in ("PASS", "NA"):
                    print(f"       {x['id']} {x['status']} {x['msg'][:160]}")
    print(f"\n{ok}/{len(CASES)} swap cases match the expected verdict")
    return 0 if ok == len(CASES) else 1


if __name__ == "__main__":
    sys.exit(main())
