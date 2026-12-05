# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""P3: Policy integrity (MAC)."""
from access_layer.helpers import mac
from access_layer.world import SESSION_KEY
from access_layer.check_core import R

ID = "P3"
TITLE = 'Policy integrity (MAC)'
DEPENDS = ()
READS = ()


def check(c, results):
    s = c.s
    out = {}
    pol = s["policy"]
    ok_pol = True if s.get("in_process") else mac(SESSION_KEY, pol) == s["policy_mac"]
    out["P3"] = R("PASS", "policy verified") if ok_pol else R("REJECT", "spending policy changed outside settings (MAC mismatch)", "POLICY_TAMPERED")
    return out["P3"]
