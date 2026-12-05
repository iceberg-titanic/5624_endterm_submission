# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""A2: Amount equals the user's (single, each, per-payee allocation in any word order, or an equal share of a split); one amount reused without 'each' is flagged."""
from decimal import Decimal
from access_layer.helpers import short
from access_layer.check_core import R, _merge
from access_layer.helpers import _d, _to_base, _amb_q
from access_layer.stage6_validation.checks.A._shared import cited

ID = "A2"
TITLE = "Amount equals the user's (single, each, per-payee allocation in any word order, or an equal share of a split); one amount reused without 'each' is flagged"
DEPENDS = ('A7', 'A1')
READS = ()


def check(c, results):
    it, ts = c.it, c.ts
    ua = c.user_amount()
    alloc = {a["payee"]: a for a in it["allocations"]}
    found = []
    for i, t in enumerate(ts):
        sym, amt = t["asset"]["symbol"], t["amount"]
        reg = c.reg.get(sym)
        label = f"transfers[{i}] ({t['payee'] or short(t['recipient_address'])})"
        d = _d(amt)
        ref = t["amount_ref"]
        target, share_k, n, bad = cited(c, t, label)
        if bad:
            found.append(bad)
        if share_k is not None and target is not None:
            sp = it["split_total"]
            total = _to_base(target["value"], target["unit"], reg) if reg and target["value"] else None
            got_u = _to_base(amt, sym.lower(), reg) if reg else None
            if not sp or sp["amount_index"] != n:
                found.append(R("REJECT", f"{label}: cites a share of '{target['raw']}', but your message does not split that amount", "AMOUNT_MISMATCH"))
            elif share_k != sp["n"]:
                found.append(R("REJECT", f"{label}: you split {target['raw']} among {sp['n']} payees; the plan divides it by {share_k}", "AMOUNT_MISMATCH"))
            elif target["asset"] != sym:
                found.append(R("REJECT", f"{label}: you split {target['raw']}; the plan sends {sym}", "ASSET_MISMATCH"))
            elif total is not None and total % share_k:
                found.append(R("CLARIFY", f"{label}: {target['raw']} does not divide evenly {share_k} ways at {reg['decimals']} decimals", "ALLOCATION_UNCLEAR",
                            f"{target['raw']} does not split evenly {share_k} ways. How much should each person get?", ask={"slot": "restate"}))
            elif total is None or got_u is None or got_u * share_k != total:
                found.append(R("REJECT", f"{label}: {target['raw']} split {share_k} ways is {format((Decimal(target['value']) / share_k).normalize(), 'f')} each; the plan has {amt} {sym}",
                            "AMOUNT_MISMATCH"))
        if alloc:
            prob = c.alloc_problem(t)
            if prob:
                found.append(R("REJECT", f"{label}: {prob[1]}", prob[0]))
        exp_ids, _ = c.expected_payees()
        if ref.startswith("content:") and not alloc and (c.tid(t) in exp_ids or not exp_ids):
            sends = [a for a in ua if a.get("role") == "send"]
            if len(sends) == 1 and reg:
                want, got = _to_base(sends[0]["value"], sends[0]["unit"], reg), _to_base(amt, sym.lower(), reg)
                if sends[0]["asset"] != sym or want != got:
                    found.append(R("REJECT", f"{label}: you wrote {sends[0]['raw']}; the plan takes {amt} {sym} from {ref}. Your amount wins over the document's", "AMOUNT_MISMATCH"))
        if ref.startswith("user_amt:") and share_k is None and not it["each"] and not alloc and sum(1 for x in ts if x["amount_ref"] == ref) > 1:
            n = sum(1 for x in ts if x["amount_ref"] == ref)
            found.append(R("FLAG", f"You wrote '{target['raw'] if target else amt}' once. This sends it to each of the {n} people.",
                           "AMOUNT_MISMATCH", say=True))
        if (target is not None and not target.get("fiat") and not target.get("ambiguous") and target["asset"] == sym and share_k is None
                and reg and target["value"] is not None and d is not None):
            want = _to_base(target["value"], target["unit"], reg)
            got = _to_base(amt, sym.lower(), reg)
            if want is None or got is None or want != got:
                found.append(R("REJECT", f"{label}: you wrote {target['raw']} = {want} base units; the plan has {amt} {sym} = {got} base units", "AMOUNT_MISMATCH",
                            user_base_units=want, plan_base_units=got))
    if not ts:
        res = R("NA", "no transfer proposed")
    else:
        res = _merge(found, "each amount equals the one it cites in your words, in base units") if (it["amounts"] or found) else R("NA", "no amount in your words")
        if it["allocation_issue"]:
            found.append(R("CLARIFY", f"{it['allocation_issue']}", "ALLOCATION_UNCLEAR", "Which amount goes to whom? Please write it as, for example, '20 USDC to Bob and 30 USDC to Alice'.",
                        ask={"slot": "restate"}))
            res = _merge(found, "")
    amb = [a for a in it["amounts"] if a.get("ambiguous")]
    if amb and res["status"] in ("PASS", "NA"):
        res = R("CLARIFY", f"'{amb[0]['raw']}': {amb[0]['ambiguous']}", "AMOUNT_MISMATCH", _amb_q(amb[0]['raw']),
                      ask={"slot": "exact_amount", "span": [amb[0]["start"], amb[0]["end"]], "keep_unit": True, "asset": amb[0]["asset"]})
    return res
