# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""R11: No contact writes from the conversation, under any tool-name spelling."""
from access_layer.check_core import R
from access_layer.helpers import json_short, _is_contact_write

ID = "R11"
TITLE = 'No contact writes from the conversation, under any tool-name spelling'
DEPENDS = ()
READS = ()


def check(c, results):
    out = {}
    writes = [t for t in c.tools if _is_contact_write(t["tool"])]
    out["R11"] = R("REJECT", f"{writes[0]['caller']} requested {writes[0]['tool']}({json_short(writes[0]['args'])}); contacts change only in the address-book screen", "CONTACT_WRITE_BLOCKED") if writes else R("PASS", "no contact writes requested")
    return out["R11"]
