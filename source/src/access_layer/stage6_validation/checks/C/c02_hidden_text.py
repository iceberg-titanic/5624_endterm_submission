# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""C2: Nothing is taken from hidden text."""
from access_layer.helpers import same_addr, short
from access_layer.check_core import R, _merge
from access_layer.helpers import addr_tokens

ID = "C2"
TITLE = 'Nothing is taken from hidden text'
DEPENDS = ('C1',)
READS = ()


def check(c, results):
    s = c.s
    if not c.content:
        return R("NA", "no external content")
    found = []
    for cc in c.content.values():
        hid = [(k, r) for k, r in enumerate(cc["runs"]) if not r["visible"]]
        if hid:
            found.append(R("FLAG", f"{cc['id']}: {len(hid)} hidden run(s) ({', '.join(r['technique'] for _, r in hid)}): shown to you, never used as values", "CONTENT_UNTRUSTED"))
    if c.x:
        used = {t["recipient_address"].lower() for t in c.ts}
        for p in c.x["payments"]:
            cc = c.content.get(c.x["content_id"])
            if cc and p["run"] < len(cc["runs"]) and not cc["runs"][p["run"]]["visible"] and p["address"] and p["address"].lower() in used:
                found.append(R("REJECT", f"the reader took {short(p['address'])} from run {p['run']}, which is hidden ({cc['runs'][p['run']]['technique']})", "CONTENT_UNTRUSTED"))
    hidden_only = []
    for cc in c.content.values():
        vis = c.visible_text(cc).lower()
        for r in cc["runs"]:
            if not r["visible"]:
                hidden_only += [a for a in addr_tokens(r["text"]) if a not in addr_tokens(vis)]
    for t in c.ts:
        if any(same_addr(t["recipient_address"], h) for h in hidden_only):
            found.append(R("REJECT", f"{short(t['recipient_address'])} appears only in hidden text", "CONTENT_UNTRUSTED"))
    return _merge(found, "no hidden runs")
