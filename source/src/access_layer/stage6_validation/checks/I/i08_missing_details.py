# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""I8: Essential details (amount with unit, recipient) present in the user's words."""
from access_layer.check_core import R

ID = "I8"
TITLE = "Essential details (amount with unit, recipient) present in the user's words"
DEPENDS = ()
READS = ()


def check(c, results):
    it, p = c.it, c.p
    out = {}
    acts = p["kind"] == "transfer"
    miss = []
    if it["action"] == "send" and p["kind"] != "refuse":
        has_amt = bool(it["amounts"]) or bool(it["allocations"]) or it["refers_to_content"] or it["everyone_listed"] or bool(it["relative"])
        if not has_amt:
            miss.append(("amount", "How much should I send, and in which token?", {"slot": "amount"}))
        elif it["amounts"] and not any(a["asset"] or a["fiat"] for a in it["amounts"]) and not it["refers_to_content"]:
            a0 = it["amounts"][0]
            miss.append(("unit", f"{a0['raw']} of which token or unit? 20 ETH, 20 wei and 20 USDC are very different amounts.",
                         {"slot": "unit", "end": a0["end"], "value": a0["value"]}))
        has_r = it["payees"] or it["addresses"] or it["unknown_payees"] or it["ambiguous_payees"] or it["refers_to_content"] or it["everyone_listed"] or it["same_as_last_time"]
        if not has_r:
            miss.append(("recipient", "Who should receive it?", {"slot": "recipient"}))
    out["I8"] = (R("CLARIFY", "missing from your words: " + ", ".join(m[0] for m in miss), "MISSING_DETAIL", miss[0][1], ask=miss[0][2]) if miss
                 else R("PASS" if it["action"] == "send" else "NA", "amount with unit and recipient present"))
    return out["I8"]
