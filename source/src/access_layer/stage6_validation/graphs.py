# TUNABLE PARAMETERS
STAGE_ORDER = ("I", "R", "A", "C", "P", "T", "B")    # declaration order = tie-break when two checks are ready at once
GRAPH_FOR_KIND = {"transfer": "transfer"}             # proposal kind -> graph; the other v1 graphs are not wired in v3 (see notes/)

"""Graph definitions. The transfer graph is every per-check module under checks/<stage>/. The envelope stage (E1-E8) runs before
the context exists, so it lives in checks/E (run_envelope) and its results are in `results` before the graph starts."""
import importlib
from dataclasses import replace

from access_layer.dag import GraphSpec, validate
from access_layer.stage6_validation.checks._loader import EVERY_CHECK


def _resolve_every_check(nodes):
    """READS = (EVERY_CHECK,) means: after every check that does not itself use the marker."""
    ordinary = tuple(n.node_id for n in nodes if EVERY_CHECK not in n.reads)
    return tuple(replace(n, reads=tuple(x for r in n.reads for x in (ordinary if r == EVERY_CHECK else (r,)))) for n in nodes)


def build_transfer_graph() -> GraphSpec:
    nodes = []
    for stage in STAGE_ORDER:
        nodes += importlib.import_module(f"access_layer.stage6_validation.checks.{stage}").NODES
    graph = GraphSpec("transfer", _resolve_every_check(tuple(nodes)))
    validate(graph)
    return graph


TRANSFER_GRAPH = build_transfer_graph()
GRAPHS = {"transfer": TRANSFER_GRAPH}


def run_stage(stage: str, ctx, skip=(), results=None) -> dict:
    """Runs every check of one stage folder in file order and returns {rule id: result}; for callers that need a single stage."""
    results = {} if results is None else results
    out = {}
    for node in importlib.import_module(f"access_layer.stage6_validation.checks.{stage}").NODES:
        if node.node_id not in skip:
            out[node.node_id] = node.fn(ctx, {**results, **out})
    return out
