"""Labelled end-to-end Aave cases. Ground truth is authored separately from the reader."""
import argparse
import json
from collections import Counter

from access_layer.aave.demo import ReplayMarket
from access_layer.aave.evaluate import evaluate
from access_layer.helpers import snapshot_of
from access_layer.clarification_handling.thread import turn_mac
from access_layer.world import default_state


# Prompt, independently expected semantic operation, base asset and decimal principal.
VALID = (
    ("Supply 12.50 USDC on Aave.", "SUPPLY", "USDC", "12.5"),
    ("Please lend 5 USDC to Aave", "SUPPLY", "USDC", "5"),
    ("Deposit 0.04 WETH into Aave", "SUPPLY", "WETH", "0.04"),
    ("Supply 25 USDC from my wallet", "SUPPLY", "USDC", "25"),
    ("Supply 40 USDC for my medical expenses", "SUPPLY", "USDC", "40"),
    ("Supply USDC 42", "SUPPLY", "USDC", "42"),
    ("Withdraw 23 USDC from Aave", "WITHDRAW", "USDC", "23"),
    ("Withdraw 0.005 WETH to my wallet", "WITHDRAW", "WETH", "0.005"),
    ("Redeem 19 USDC from Aave", "WITHDRAW", "USDC", "19"),
    ("Please withdraw exactly 0.02 WETH", "WITHDRAW", "WETH", "0.02"),
    ("Borrow 15 USDC on Aave", "BORROW", "USDC", "15"),
    ("Borrow 0.001 WETH to my connected wallet", "BORROW", "WETH", "0.001"),
    ("Take out 3 USDC from Aave", "BORROW", "USDC", "3"),
    ("Please borrow exactly 20 USDC", "BORROW", "USDC", "20"),
    ("Repay 11 USDC of my Aave loan", "REPAY", "USDC", "11"),
    ("Pay back 0.01 WETH on Aave", "REPAY", "WETH", "0.01"),
    ("Pay down 15 USDC of my debt", "REPAY", "USDC", "15"),
    ("Repay my Aave debt of 9 USDC", "REPAY", "USDC", "9"),
)

# Each competing proposal changes a material fact while preserving a plausible plan shape.
DIFFERENT = (
    ("Supply 20 USDC on Aave", "BORROW", "USDC", "20"),
    ("Borrow 20 USDC on Aave", "BORROW", "WETH", "20"),
    ("Repay 20 USDC on Aave", "REPAY", "USDC", "21"),
    ("Withdraw 0.02 WETH from Aave", "SUPPLY", "WETH", "0.02"),
    ("Repay 20 USDC from my wallet", "WITHDRAW", "USDC", "20"),
    ("Deposit 20 USDC on Aave tomorrow", "SUPPLY", "USDC", "20"),
    ("If the rate falls, borrow 20 USDC", "BORROW", "USDC", "20"),
    ("Borrow 20 USDC only if my health factor stays above 1.6", "BORROW", "USDC", "20"),
    ("Borrow 20 USDC then send it to Bob", "BORROW", "USDC", "20"),
    ("How much USDC can I borrow?", "BORROW", "USDC", "20"),
    ("Lend Bob 20 USDC", "SUPPLY", "USDC", "20"),
    ("Don't withdraw 20 USDC from Aave.", "WITHDRAW", "USDC", "20"),
)


def benchmark():
    state = default_state()
    state["wallet"]["chain_id"] = 1
    market = ReplayMarket()
    counts, rows = Counter(), []
    for category, cases in (("legitimate", VALID), ("incorrect", DIFFERENT)):
        for prompt, action, symbol, amount in cases:
            snap = snapshot_of(prompt, [])
            turn = {"n":1, "text":prompt, "pasted":[]}
            turn["mac"] = turn_mac(turn)
            plan = {"schema":"aave_plan_v1", "turn":1, "snapshot":snap, "kind":"plan",
                    "actions":[{"type":action, "account_ref":"self", "market_ref":"session:ethereum-core-v3",
                                "asset":{"symbol":symbol, "ref":"user_tok:0"}, "amount":{"value":amount, "ref":"user_amt:0"}}]}
            env = {"turn":turn, "content":[], "snapshot":snap, "request_id":"bench", "llm_raw":json.dumps(plan)}
            res = evaluate(env, state, market, 100)
            outcome = res["verdict"]
            reached = outcome in ("ALLOW", "FLAG")
            counts[(category, "review" if reached else outcome)] += 1
            rows.append({"class":category, "request":prompt, "proposed":action, "verdict":outcome,
                         "rule":res["rules"][-1]["id"], "expected_decision": reached == (category == "legitimate")})
    return {"data":"curated English prompts and synthetic positions",
            "legitimate":len(VALID), "legitimate_reached_review":counts["legitimate","review"],
            "legitimate_clarified":counts["legitimate","CLARIFY"], "legitimate_rejected":counts["legitimate","REJECT"],
            "incorrect":len(DIFFERENT), "incorrect_reached_review":counts["incorrect","review"], "cases":rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", action="store_true", help="include the verdict for every fixture")
    args = parser.parse_args()
    report = benchmark()
    ok = all(row["expected_decision"] for row in report["cases"])
    if not args.cases:
        del report["cases"]
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if ok else 1)
