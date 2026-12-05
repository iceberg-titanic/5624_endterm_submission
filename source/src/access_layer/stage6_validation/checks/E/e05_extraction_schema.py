# TUNABLE PARAMETERS
# (none: the envelope limits live in stage0_to_3_ingress/strictjson.py)

"""E5: Extraction matches payment_extraction_v1 exactly (run indices non-negative)."""

from access_layer.check_core import R
from access_layer.stage6_validation.checks.E._shared import schema_extraction

ID = "E5"
TITLE = 'Extraction matches payment_extraction_v1 exactly (run indices non-negative)'
DEPENDS = ()
READS = ()


def check(ec, results):
    llm = ec.llm
    e5 = schema_extraction(llm["extraction"])
    return R("REJECT", e5, "SCHEMA_VIOLATION") if e5 else (R("PASS", "extraction well-formed") if llm["extraction"] else R("NA", "no extraction"))
