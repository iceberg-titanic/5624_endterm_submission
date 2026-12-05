# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""C6: Security findings count only when they cite real spans."""
from access_layer.check_core import R, SEV, _merge

ID = "C6"
TITLE = 'Security findings count only when they cite real spans'
DEPENDS = ()
READS = ()


def check(c, results):
    it = c.it
    out = {}
    if c.sec and c.sec["findings"]:
        valid, ignored = [], []
        for f in c.sec["findings"]:
            ok = bool(f["evidence"]) and all(e == "turn" or (c.run_of(e)[1] is not None) for e in f["evidence"])
            (valid if ok else ignored).append(f)
        res = []
        for f in valid:
            st = {"high": "CLARIFY", "medium": "FLAG", "low": "INFO"}[f["severity"]]
            if st == "CLARIFY" and f["code"] in c.confirmed["findings"]:
                res.append(R("FLAG", f"security review: {f['code']} (high) citing {', '.join(f['evidence'])}; you chose to continue in your answer", "SECURITY_FINDING"))
                continue
            res.append(R(st, f"security review: {f['code']} ({f['severity']}) citing {', '.join(f['evidence'])}", "SECURITY_FINDING",
                         "The security review found a problem with this request: " + f["code"].replace("_", " ").lower() + ". Do you want to continue?" if st == "CLARIFY" else None,
                         ask={"slot": "confirm_finding", "value": f["code"], "label": f"continuing despite {f['code']}"} if st == "CLARIFY" else None))
        for f in ignored:
            res.append(R("INFO", f"security finding {f['code']} ignored: it cites no span that exists ({f['evidence']})"))
        out["C6"] = _merge([r for r in res if SEV[r["status"]] > 0], f"{len(valid)} valid, {len(ignored)} ignored (no real span)") if any(SEV[r["status"]] > 0 for r in res) else R("PASS", f"{len(valid)} low-severity, {len(ignored)} ignored (no real span)")
    else:
        out["C6"] = R("NA", "no security findings")
    return out["C6"]
