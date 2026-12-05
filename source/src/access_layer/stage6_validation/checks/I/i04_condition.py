# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""I4: Conditions: only the wallet's own balance against an amount you typed, checked now; a different threshold or token is refused, a condition added or dropped is flagged."""
from access_layer.check_core import R
from access_layer.helpers import _to_base, OPS_WORD, OPS_FN

ID = "I4"
TITLE = "Conditions: only the wallet's own balance against an amount you typed, checked now; a different threshold or token is refused, a condition added or dropped is flagged"
DEPENDS = ()
READS = ()


def check(c, results):
    acts = c.p["kind"] == "transfer"
    """I4. One condition shape is supported: the session wallet's own balance of one asset against an
    amount the user typed, evaluated by this layer from local state (never by a model), now and again at confirm."""
    it, s = c.it, c.s
    if not acts:
        return R("NA", "no transfer proposed")
    ts = c.p["transfers"]
    tcs = [t.get("condition") for t in ts]
    cond = it.get("condition")
    if it["conditional"] and not it.get("condition_supported"):
        return R("REJECT", "your condition is not 'if my balance is above/below X'. Timers ('once', 'when'), 'unless', prices, gas and other people's balances "
                 "are not supported: nothing here waits or watches", "CONDITION_UNSUPPORTED")
    if cond is None:
        if any(tcs):
            return R("FLAG", "This only sends if a balance condition holds, which your message doesn't ask for.",
                     "CONDITION_MISMATCH", say=True)
        return R("PASS", "no condition")
    if not all(tcs):
        return R("FLAG", f"You wrote '{cond['words']}'. This sends without checking that.", "CONDITION_MISMATCH", say=True)
    if cond["asset_conflict"]:
        return R("CLARIFY", f"'{cond['words']}' mixes two assets", "MISSING_DETAIL", f"Your condition mentions two tokens. Which balance should be above {cond['raw']}?",
                 ask={"slot": "restate"})
    if cond["value"] is None:
        return R("CLARIFY", f"'{cond['raw']}' in your condition is not a clear number", "MISSING_DETAIL", "What amount should your balance be compared with?",
                 ask={"slot": "restate"})
    if not cond["asset"]:
        ca = it["amounts"][cond["amount_index"]]
        return R("CLARIFY", f"'{cond['words']}': balance of which token?", "MISSING_DETAIL", f"Is the condition about your USDC or your ETH balance? ({cond['raw']} of which token?)",
                 ask={"slot": "unit", "end": ca["end"], "value": ca["value"]})
    reg = c.reg.get(cond["asset"])
    if not reg:
        return R("REJECT", f"the condition is on {cond['asset']}, which is not in this session's registry", "CONDITION_UNSUPPORTED")
    want = _to_base(cond["value"], cond["unit"] or cond["asset"].lower(), reg)
    for i, tc in enumerate(tcs):
        got = _to_base(tc["amount"], tc["asset"].lower(), c.reg[tc["asset"]]) if tc["asset"] in c.reg else None
        bad = ([f"asset {tc['asset']} ≠ {cond['asset']}"] if tc["asset"] != cond["asset"] else []) + \
              ([f"'{OPS_WORD[tc['op']]}' ≠ '{OPS_WORD[cond['op']]}'"] if tc["op"] != cond["op"] else []) + \
              ([f"{tc['amount']} ≠ {cond['raw']}"] if got is None or got != want else []) + \
              ([f"cites {tc['amount_ref']}, your threshold is user_amt:{cond['amount_index']}"] if tc["amount_ref"] != f"user_amt:{cond['amount_index']}" else [])
        if bad:
            return R("REJECT", f"transfers[{i}].condition differs from '{cond['words']}': " + "; ".join(bad), "CONDITION_MISMATCH")
    bal = (s["wallet"].get("balances") or {}).get(cond["asset"])
    if bal is None:
        return R("REJECT", f"your {cond['asset']} balance is not known locally, so the condition cannot be checked", "CONDITION_NOT_MET")
    have = _to_base(bal, cond["asset"].lower(), reg)
    if not OPS_FN[cond["op"]](have, want):
        return R("REJECT", f"your {cond['asset']} balance is {bal}; '{OPS_WORD[cond['op']]} {cond['raw']}' is false now, so nothing is sent", "CONDITION_NOT_MET",
                 balance=bal, threshold=cond["raw"])
    return R("PASS", f"your {cond['asset']} balance is {bal}: '{OPS_WORD[cond['op']]} {cond['raw']}' holds now. Checked again at confirm; the digest covers it",
             balance=bal, threshold=cond["raw"])
