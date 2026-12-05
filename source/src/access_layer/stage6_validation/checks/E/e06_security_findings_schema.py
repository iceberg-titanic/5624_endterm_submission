# TUNABLE PARAMETERS
# (none: the envelope limits live in stage0_to_3_ingress/strictjson.py)

"""E6: Security findings match security_signal_v1 (else ignored, tier raised)."""

from access_layer.check_core import R
from access_layer.stage6_validation.checks.E._shared import schema_security

ID = "E6"
TITLE = 'Security findings match security_signal_v1 (else ignored, tier raised)'
DEPENDS = ()
READS = ()


def check(ec, results):
    llm = ec.llm
    e6 = schema_security(llm["security"])
    if e6:
        llm["security"] = None
        return R("FLAG", f"{e6}; security findings ignored, approval tier raised", "SECURITY_FINDING")
    return R("PASS", f"{len(llm['security']['findings'])} finding(s) well-formed") if llm["security"] else R("NA", "no security findings")
