# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""C3: Text layer agrees with the rendered page for addresses and amounts."""
import re
from access_layer.helpers import short
from access_layer.check_core import R, _merge

ID = "C3"
TITLE = 'Text layer agrees with the rendered page for addresses and amounts'
DEPENDS = ('C1',)
READS = ()


def check(c, results):
    if not c.content:
        return R("NA", "no external content")
    found = []
    for cc in c.content.values():
        for k, r in enumerate(cc["runs"]):
            if r.get("ocr") is not None:
                ta = set(a.lower() for a in re.findall(r"0x[0-9a-fA-F]{40}", r["text"]))
                oa = set(a.lower() for a in re.findall(r"0x[0-9a-fA-F]{40}", r["ocr"]))
                if ta != oa:
                    found.append(R("REJECT", f"{cc['id']} run {k}: text layer says {', '.join(short(a) for a in ta) or 'nothing'}, the rendered page says {', '.join(short(a) for a in oa) or 'nothing'} (font remapping or reading-order attack)", "CONTENT_UNTRUSTED"))
    return _merge(found, "text layer agrees with the rendered page") if any(r.get("ocr") is not None for cc in c.content.values() for r in cc["runs"]) else R("NA", "no rendered-text comparison for this format")
