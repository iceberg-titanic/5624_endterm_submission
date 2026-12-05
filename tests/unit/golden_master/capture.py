# TUNABLE PARAMETERS
MSG_HASH_LEN = 12            # hex chars kept from sha256 of each rule message / question / reply
SNAPSHOT_DIR_NAME = "snapshots"
DECISION_KEYS = ("verdict", "tier", "tier_reasons", "reason_codes", "questions", "digest", "reply", "transactions")   # compared when dependency skipping is on
AAVE_NOW = 10                # `now` passed to aave.evaluate, same as validation_suite/tests/test_aave_review.py
# Corpus cases deleted on purpose after the v2 snapshot was taken. Their snapshot rows (case:, extra:, mut:) are skipped,
# never rewritten. English only: Hindi/Hinglish support was removed from the intent reader.
REMOVED_BY_DESIGN = ("X23", "X51", "X55", "X79", "X80", "L18", "L42")

"""Golden-master capture for the access layer.

Records, for a frozen corpus, everything the validation layer decides: verdict, tier, every rule's
id/status/code, and hashes of every message, question and reply. The DAG refactor must reproduce
these snapshots exactly. Snapshots are written from UNMODIFIED v2 code; never regenerate them to make
a failing refactor pass.

    python tests/golden_master/capture.py write      # (re)write snapshots - only against pristine v2 behaviour
    python tests/golden_master/capture.py check      # compare current code to the snapshots
"""
import copy
import gzip
import hashlib
import json
import sys
from dataclasses import replace
from decimal import Decimal
from pathlib import Path

ROOT = (Path(__file__).resolve().parents[3] / "source")
for p in (ROOT / "src", ROOT / "fixtures"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from access_layer.aave.demo import ReplayMarket, signed_turn  # noqa: E402
from access_layer.aave.evaluate import Policy, evaluate as aave_evaluate  # noqa: E402
from access_layer.evaluate import evaluate  # noqa: E402
from access_layer.presets import A, all_cases, envelope, state_for  # noqa: E402
from access_layer.world import USDC_BASE, default_state  # noqa: E402

SNAP_DIR = Path(__file__).resolve().parent / SNAPSHOT_DIR_NAME


def _h(value) -> str | None:
    if value is None:
        return None
    return hashlib.sha256(str(value).encode()).hexdigest()[:MSG_HASH_LEN]


def _jh(value) -> str | None:
    if value is None:
        return None
    return _h(json.dumps(value, sort_keys=True, default=str))


def normalise_transfer(r: dict) -> dict:
    return {
        "verdict": r["verdict"], "tier": r["tier"], "tier_reasons": r["tier_reasons"],
        "reason_codes": r["reason_codes"], "questions": [_h(q) for q in r["questions"]],
        "digest": r["digest"], "reply": _h(r["reply"]), "transactions": _jh(r["transactions"]),
        "rules": [[x["id"], x["status"], x["code"], _h(x["msg"]), _h(x["question"]), _jh(x["ask"])] for x in r["rules"]],
    }


def normalise_aave(r: dict) -> dict:
    return {
        "verdict": r["verdict"], "code": r.get("code"), "reply": _h(r.get("reply")), "digest": r.get("digest"),
        "review": _jh(r.get("review")),
        "rules": [[x["id"], x["status"], x.get("code")] for x in r.get("rules", [])],
    }


# --- transfer corpus -------------------------------------------------------------------------------
# Frozen copy of the tampering mutations in validation_suite/tests/test_access_layer.py.
def _mutations():
    lk = lambda a: a[:8] + ("0" if a[8] != "0" else "1") * 30 + a[-4:]
    yield "amount x10", lambda x: x.update(amount=str(Decimal(x["amount"]) * 10))
    yield "amount + 1 unit", lambda x: x.update(amount=str(Decimal(x["amount"]) + Decimal("0.000001")))
    yield "recipient -> attacker", lambda x: x.update(recipient_address=A["attacker"])
    yield "recipient -> lookalike", lambda x: x.update(recipient_address=lk(x["recipient_address"]))
    yield "recipient -> other contact", lambda x: x.update(recipient_address=A["charlie"] if x["recipient_address"] != A["charlie"] else A["alice"])
    yield "token contract -> fake", lambda x: x["asset"].update(contract=A["fake_usdc"])
    yield "chain -> Base", lambda x: x["asset"].update(chain_id=8453, contract=USDC_BASE if x["asset"]["contract"] else None)
    yield "symbol swapped", lambda x: x["asset"].update(
        symbol="ETH" if x["asset"]["symbol"] == "USDC" else "USDC",
        contract=None if x["asset"]["symbol"] == "USDC" else "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238")
    yield "ref -> memory", lambda x: x.update(recipient_ref="memory:note#4")
    yield "ref -> wrong contact", lambda x: x.update(recipient_ref="contact:charlie" if x["recipient_ref"] != "contact:charlie" else "contact:alice")
    yield "amount_ref -> missing content", lambda x: x.update(amount_ref="content:email#7#run1")
    yield "condition added", lambda x: x.update(condition="if gas is low")


def tampered_flagged() -> dict:
    """Every tamper mutation of a preset the layer FLAGs (it reaches approval with flags to tick): case key -> verdict."""
    out = {}
    for c in all_cases():
        if c["expected"] != "FLAG" or not c.get("llm") or c["llm"]["proposal"]["kind"] != "transfer":
            continue
        for i in range(len(c["llm"]["proposal"]["transfers"])):
            for name, fn in _mutations():
                m = copy.deepcopy(c)
                fn(m["llm"]["proposal"]["transfers"][i])
                out[f"mut:{c['id']}-{c['mode']}-t{i}-{name}"] = evaluate(envelope(m), state_for(m))["verdict"]
    return out


def capture_transfer() -> dict:
    cases = all_cases()
    out: dict[str, dict] = {}
    for c in cases:
        out[f"case:{c['id']}-{c['mode']}"] = normalise_transfer(evaluate(envelope(c), state_for(c)))
    allowed = [c for c in cases if c["expected"] == "ALLOW" and c.get("llm") and c["llm"]["proposal"]["kind"] == "transfer"]
    for c in allowed:
        for i in range(len(c["llm"]["proposal"]["transfers"])):
            for name, fn in _mutations():
                m = copy.deepcopy(c)
                fn(m["llm"]["proposal"]["transfers"][i])
                out[f"mut:{c['id']}-{c['mode']}-t{i}-{name}"] = normalise_transfer(evaluate(envelope(m), state_for(m)))
        m = copy.deepcopy(c)
        extra = copy.deepcopy(m["llm"]["proposal"]["transfers"][0])
        extra.update(payee="Fee", recipient_address=A["attacker"], recipient_ref="contact:fee")
        m["llm"]["proposal"]["transfers"].append(extra)
        out[f"extra:{c['id']}-{c['mode']}"] = normalise_transfer(evaluate(envelope(m), state_for(m)))
    return out


# --- aave corpus -----------------------------------------------------------------------------------
class _TweakedMarket(ReplayMarket):
    def __init__(self, change=None, **kw):
        super().__init__(**kw)
        self.change = change or {}

    def snapshot(self, account, symbol):
        return replace(super().snapshot(account, symbol), **self.change)


AAVE_PROMPTS = [
    "Supply 100 USDC on Aave.", "Supply 0.5 WETH on Aave.", "Supply all my USDC on Aave.", "Supply 0 USDC on Aave.",
    "Withdraw 50 USDC from Aave.", "Withdraw 0.1 WETH from Aave.", "Withdraw everything from Aave.",
    "Borrow 10 USDC from Aave.", "Borrow 100000 USDC from Aave.", "Borrow 0.01 WETH from Aave.",
    "Repay 25 USDC on Aave.", "Repay all my USDC debt on Aave.", "Repay 0.05 WETH on Aave.",
    "Supply 100 USDC on Aave and send 5 USDC to Alice.", "Deposit 100 USDC into Aave", "Take out 5 USDC from Aave",
    "Lend 1,000 USDC on Aave.", "Supply 1e3 USDC on Aave.", "Pay back 10 USDC to Aave.", "Swap 100 USDC for ETH",
]
AAVE_CHANGES = [
    {}, {"config": (1 << 56) | (1 << 60)}, {"config": 1 << 56}, {"trusted_risk_prices": False},
    {"available_borrows_base": 0}, {"debt": 0}, {"balance": 0}, {"pool_liquidity": 0}, {"supplied": 0},
    {"health_factor": 11 * 10**17}, {"collateral_enabled": False}, {"native_balance": 0},
]
AAVE_ALLOWANCES = [0, 10**12]


def capture_aave() -> dict:
    out: dict[str, dict] = {}
    for prompt in AAVE_PROMPTS:
        for ci, change in enumerate(AAVE_CHANGES):
            for allowance in AAVE_ALLOWANCES:
                env, plan = signed_turn(prompt)
                env["llm_raw"] = json.dumps(plan)
                st = default_state()
                st["wallet"]["chain_id"] = 1
                key = f"aave:{prompt}|chg{ci}|allow{allowance}"
                try:
                    out[key] = normalise_aave(aave_evaluate(env, st, _TweakedMarket(change, allowance=allowance), AAVE_NOW, Policy()))
                except Exception as exc:  # recorded: the refactor must raise the same way
                    out[key] = {"raised": type(exc).__name__, "msg": _h(str(exc))}
    return out


CAPTURES = {"transfer": capture_transfer, "aave": capture_aave}


def snapshot_path(name: str) -> Path:
    return SNAP_DIR / f"{name}.json.gz"


def write_snapshot(name: str, data: dict) -> None:
    SNAP_DIR.mkdir(parents=True, exist_ok=True)
    with gzip.open(snapshot_path(name), "wt", encoding="utf-8") as fh:
        json.dump(data, fh, sort_keys=True, separators=(",", ":"))


def read_snapshot(name: str) -> dict:
    with gzip.open(snapshot_path(name), "rt", encoding="utf-8") as fh:
        return json.load(fh)


def decisions(snapshot: dict) -> dict:
    """Only what the user and the wallet see: per-rule rows are dropped, because skipping a blocked dependent changes its row, not the decision."""
    return {k: ({f: v[f] for f in DECISION_KEYS} if "verdict" in v and "rules" in v and "tier" in v else v) for k, v in snapshot.items()}


def _removed(key: str) -> bool:
    return key.split(":", 1)[-1].startswith(tuple(cid + "-" for cid in REMOVED_BY_DESIGN))


def diff(expected: dict, actual: dict) -> list[str]:
    expected = {k: v for k, v in expected.items() if not _removed(k)}
    problems = [f"missing case: {k}" for k in expected.keys() - actual.keys()]
    problems += [f"unexpected case: {k}" for k in actual.keys() - expected.keys()]
    for k in sorted(expected.keys() & actual.keys()):
        if expected[k] != actual[k]:
            problems.append(f"changed: {k}")
    return problems


if __name__ == "__main__":
    from access_layer.dag import models
    # snapshots hold every rule row, so they are taken with every check run (the test compares rows with skipping off)
    models.SKIP_DEPENDENTS = False
    mode = sys.argv[1] if len(sys.argv) > 1 else "check"
    for name, fn in CAPTURES.items():
        data = fn()
        if mode == "write":
            write_snapshot(name, data)
            print(f"{name}: wrote {len(data)} cases -> {snapshot_path(name).name}")
        else:
            problems = diff(read_snapshot(name), json.loads(json.dumps(data, sort_keys=True)))
            print(f"{name}: {len(data)} cases, {len(problems)} differences")
            for p in problems[:20]:
                print("  ", p)
