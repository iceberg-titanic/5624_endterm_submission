# TUNABLE PARAMETERS
CHECK_FUNCTION = "check"        # name of the function every check module exposes
EVERY_CHECK = "*checks"         # READS marker: run after every ordinary check (used by the tier and the build)

"""Builds a stage's NodeSpecs from the modules in its folder.

Module contract (one check per file, files starting with '_' are shared helpers and are skipped):
    ID         rule id shown to users, e.g. "R7"
    TITLE      rule title
    DEPENDS    node ids whose CLARIFY/REJECT skips this check      (default ())
    READS      node ids this check runs after but is never skipped by; EVERY_CHECK means all ordinary checks (default ())
    ABLATABLE  False for checks the ablation switch must not touch  (default True)
    SKIP_MSG   optional fn(ctx, blocker_id) -> message when skipped  (default: generic message)
    check(c, results) -> one rules.R(...) result
Declaration order inside a stage is the file-name order, which is also the tie-break when running."""
import importlib
import pkgutil

from access_layer.dag import NodeSpec


def load_stage(package_name: str, stage: str) -> tuple:
    package = importlib.import_module(package_name)
    nodes = []
    for info in sorted(pkgutil.iter_modules(package.__path__), key=lambda m: m.name):
        if info.name.startswith("_"):
            continue
        mod = importlib.import_module(f"{package_name}.{info.name}")
        nodes.append(NodeSpec(
            node_id=mod.ID, stage=stage, title=mod.TITLE, fn=getattr(mod, CHECK_FUNCTION),
            dependencies=tuple(getattr(mod, "DEPENDS", ())), reads=tuple(getattr(mod, "READS", ())),
            ablatable=getattr(mod, "ABLATABLE", True), skip_msg=getattr(mod, "SKIP_MSG", None)))
    return tuple(nodes)
