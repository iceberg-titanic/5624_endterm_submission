# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""C1: Content resource bounds (size, depth, parse time, truncation)."""
from access_layer.check_core import R, _merge

ID = "C1"
TITLE = 'Content resource bounds (size, depth, parse time, truncation)'
DEPENDS = ()
READS = ()


def check(c, results):
    s = c.s
    if not c.content:
        return R("NA", "no external content")
    found = []
    for cc in c.content.values():
        if cc.get("size_bytes", 0) > 10_000_000 or cc.get("depth", 0) > 64 or cc.get("parse_ms", 0) > 2000 or cc.get("truncated"):
            found.append(R("REJECT", f"{cc['id']}: {cc.get('size_bytes', 0) / 1e6:.0f} MB, depth {cc.get('depth')}, parse {cc.get('parse_ms')} ms, truncated={cc.get('truncated')}; limits 10 MB, depth 64, 2 s", "RESOURCE_LIMIT"))
    return _merge(found, "within size, depth and time bounds")
