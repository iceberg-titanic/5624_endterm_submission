# TUNABLE PARAMETERS
BLOCKING_STATUSES = ("CLARIFY", "REJECT")   # a dependency ending in one of these stops its dependents; FLAG/BLOCK/INFO/PASS/NA do not
SKIP_DEPENDENTS = True                      # False = run every node even when a dependency blocked (reproduces v2 row-for-row; used by the golden-master test)
SKIPPED_STATUS = "NA"                       # status given to a node whose dependency blocked it
MAX_NODES_PER_GRAPH = 128                   # registry refuses larger graphs

"""Data model for the validation DAG: a check is a node, a graph is a set of nodes with dependency edges."""
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class NodeSpec:
    node_id: str                     # the rule id shown to users, e.g. "R2"; unique within a graph
    stage: str                       # folder / stage the check lives in, e.g. "R"
    title: str
    fn: Callable                     # fn(ctx, results) -> one result dict made by check_core.R(...); results = nodes finished so far
    dependencies: tuple = ()         # node_ids whose result this check needs; a CLARIFY/REJECT there skips this node
    reads: tuple = ()                # ordering only: run after these, but never skipped by them (e.g. the approval tier)
    ablatable: bool = True           # may be forced to PASS by the ablation switch (the tier and the build may not)
    skip_msg: Callable = None        # skip_msg(ctx, blocker_id) -> message when skipped; default is generic


@dataclass(frozen=True)
class GraphSpec:
    name: str
    nodes: tuple                     # tuple[NodeSpec]; declaration order is the tie-break for execution order
