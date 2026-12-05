# TUNABLE PARAMETERS
# (blocking statuses and the skip switch live in models.py: BLOCKING_STATUSES, SKIPPED_STATUS, SKIP_DEPENDENTS)

"""Sequential DAG runner. Every node whose dependencies did not block runs, so independent branches always
report; only dependents of a CLARIFY/REJECT node are skipped. A node that raises propagates the exception:
the caller (evaluate) fails closed."""
from . import models
from .models import BLOCKING_STATUSES, SKIPPED_STATUS, GraphSpec
from .registry import order


def run_graph(graph: GraphSpec, ctx, results: dict, make_result, disabled=frozenset()) -> dict:
    """Runs the graph's nodes in dependency order, writing each node's result into `results` (also returned).
    make_result is check_core.R, passed in so the dag package stays free of access-layer imports.
    disabled: node ids forced to PASS after they run (ablation studies only; nodes marked ablatable=False ignore it)."""
    for node in order(graph):
        blocker = next((d for d in node.dependencies if results[d]["status"] in BLOCKING_STATUSES), None) if models.SKIP_DEPENDENTS else None
        if blocker:
            msg = node.skip_msg(ctx, blocker) if node.skip_msg else f"not evaluated: {blocker} must be resolved first"
            results[node.node_id] = make_result(SKIPPED_STATUS, msg)
        else:
            results[node.node_id] = node.fn(ctx, results)
        if node.node_id in disabled and node.ablatable:
            results[node.node_id] = make_result("PASS", "disabled (ablation)")
    return results
