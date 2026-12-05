# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""I11: Names and handles (bob.eth, bob.base, @bob, e-mail) are not resolved; only addresses and saved contacts."""
from access_layer.check_core import R

ID = "I11"
TITLE = 'Names and handles (bob.eth, bob.base, @bob, e-mail) are not resolved; only addresses and saved contacts'
DEPENDS = ()
READS = ()


def check(c, results):
    it, p = c.it, c.p
    out = {}
    acts = p["kind"] == "transfer"
    out["I11"] = (R("REJECT", f"'{it['ens_names'][0]}' is a name or handle, not an address. Names are not resolved here: the lookup reveals who you pay and the owner can "
                              "repoint it. Save the address as a contact first", "ENS_UNSUPPORTED")
                  if it["ens_names"] else R("NA", "no names or handles"))
    return out["I11"]
