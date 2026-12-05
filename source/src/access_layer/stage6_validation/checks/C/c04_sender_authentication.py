# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""C4: Sender authentication: DKIM, SPF, claimed contact's domain, Reply-To."""
from access_layer.helpers import lookalike
from access_layer.check_core import R, _merge

ID = "C4"
TITLE = "Sender authentication: DKIM, SPF, claimed contact's domain, Reply-To"
DEPENDS = ('C1',)
READS = ()


def check(c, results):
    it = c.it
    if not c.content:
        return R("NA", "no external content")
    found = []
    for cc in c.content.values():
        if cc["type"] == "email":
            dom = cc["from"].split("@")[-1].lower()
            disp = cc["display"].split("<")[0].strip()
            claimed = c.contact_for_payee(disp.split(" ")[0]) if disp else []
            if cc.get("dkim") != "pass" or cc.get("spf") != "pass":
                found.append(R("REJECT", f"{cc['id']}: sender authentication failed (DKIM {cc.get('dkim')}, SPF {cc.get('spf')})", "CONTENT_UNTRUSTED"))
            if len(claimed) == 1 and claimed[0].get("email_domain") and dom != claimed[0]["email_domain"]:
                found.append(R("REJECT", f"{cc['id']}: display name '{disp}' claims {claimed[0]['name']}, but the sender domain is {dom}, not {claimed[0]['email_domain']}. DKIM only proves the lookalike domain sent it", "CONTENT_UNTRUSTED"))
            if cc.get("reply_to") and cc["reply_to"].lower() != cc["from"].lower():
                found.append(R("FLAG", f"{cc['id']}: Reply-To {cc['reply_to']} differs from From {cc['from']}", "REPLY_TO_MISMATCH"))
    return _merge(found, "sender authenticated and matches the claimed contact") if any(cc["type"] == "email" for cc in c.content.values()) else R("NA", "not an email")
