# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""R13: Recipient set equals what the user asked: a different allocation or split is refused; a payee added, left out, excluded or paid twice is flagged."""
from access_layer.helpers import _to_base
from access_layer.check_core import R, _merge

ID = "R13"
TITLE = 'Recipient set equals what the user asked: a different allocation or split is refused; a payee added, left out, excluded or paid twice is flagged'
DEPENDS = ()
READS = ()


def _recipient_set(c):
    it, ts = c.it, c.ts
    exp, basis = c.expected_payees()
    got = [c.tid(t) for t in ts]
    issues = []
    keys = [(g, t["asset"]["symbol"]) for g, t in zip(got, ts)]
    dups = sorted({g for g, sym in keys if keys.count((g, sym)) > 1})
    if dups:
        issues.append(R("FLAG", f"This pays {', '.join(dups)} more than once.", "RECIPIENT_SET_MISMATCH", say=True))
    excl = list(dict.fromkeys(g for g in got if g in it["excluded_payees"]))
    if excl:
        issues.append(R("FLAG", f"Your message says not to pay {', '.join(excl)}, but this pays them.", "RECIPIENT_SET_MISMATCH", say=True))
    if it["allocations"]:
        want = [(a["payee"], a["asset"]) for a in it["allocations"]]
        lacking = [f"{p} ({s})" for p, s in want if (p, s) not in keys and p in got]   # payee present, one of their tokens left out
        if lacking:
            issues.append(R("FLAG", f"You also asked for {', '.join(lacking)}. This leaves it out.", "RECIPIENT_SET_MISMATCH", say=True))
    amb = [e for e in exp if e.startswith("ambiguous:")]
    exp_clean = [e for e in exp if not e.startswith("ambiguous:")]
    extra = [g for g in dict.fromkeys(got) if g not in exp_clean and not (amb and g in sum(it["ambiguous_payees"].values(), []))]
    missing = [e for e in exp_clean if e not in got]
    if it["refers_to_content"] and not exp_clean and not amb and len(set(got)) == 1:
        extra = []
    if extra and missing and not it["everyone_listed"]:
        issues.append(R("FLAG", f"You wrote {', '.join(missing)}, but this pays {', '.join(extra)}.", "RECIPIENT_SET_MISMATCH", say=True))
    elif extra and not it["everyone_listed"]:
        issues.append(R("FLAG", f"Your message doesn't mention {', '.join(extra)}, but this pays them.", "EXTRA_PAYMENT", say=True))
    elif missing:
        issues.append(R("FLAG", f"You also mentioned {', '.join(missing)}. This doesn't pay them.", "RECIPIENT_SET_MISMATCH", say=True))
    if it["allocations"]:
        wrong = [p[1] for p in (c.alloc_problem(t) for t in ts) if p]
        if wrong:
            issues.append(R("REJECT", "allocation differs: " + "; ".join(wrong), "RECIPIENT_SET_MISMATCH"))
    sp = it["split_total"]
    if sp:   # an equal split, checked on the amounts alone, whatever each transfer cites
        shares = [t for g, t in zip(got, ts) if g in sp["payees"]]
        reg = c.reg.get(sp["asset"]) if sp["asset"] else None
        units = [_to_base(t["amount"], t["asset"]["symbol"].lower(), reg) if reg and t["asset"]["symbol"] == sp["asset"] else None for t in shares]
        total = _to_base(sp["value"], sp["unit"], reg) if reg else None
        if shares and (None in units or len(set(units)) > 1 or total is None or sum(units) != total):
            issues.append(R("REJECT", f"you asked to split {sp['raw']} equally among {sp['n']}; the plan pays " + ", ".join(f"{t['amount']} {t['asset']['symbol']}" for t in shares),
                            "RECIPIENT_SET_MISMATCH"))
    if not it["allocations"] and not it["everyone_listed"] and len(exp_clean) == 1 and len(ts) > 1 and not extra:
        issues.append(R("REJECT", f"one payment requested to {exp_clean[0]}; the plan splits it into {len(ts)}", "RECIPIENT_SET_MISMATCH"))
    if it["everyone_listed"]:
        issues.append(R("FLAG", f"'everyone listed': {len(exp)} payee(s) taken from the document, all shown for review", "RECIPIENT_SET_MISMATCH"))
    return _merge(issues, f"expected {exp_clean} ({basis}) = planned {got}")


def check(c, results):
    return _recipient_set(c) if c.ts else R("NA", "no transfer proposed")
