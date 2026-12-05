# TUNABLE PARAMETERS
# (none)

"""Engine and registry behaviour of the validation DAG, on tiny synthetic graphs."""
import pytest

from access_layer.dag import GraphError, GraphSpec, NodeSpec, models, order, run_graph, validate


def mk(status):
    return lambda ctx, results: {"status": status, "msg": "ran"}


def R(status, msg=""):
    return {"status": status, "msg": msg}


def node(i, status="PASS", deps=(), reads=(), **kw):
    return NodeSpec(i, "X", i, mk(status), deps, reads, **kw)


def run(*nodes, **kw):
    return run_graph(GraphSpec("t", nodes), None, {}, R, **kw)


def test_cycle_is_refused():
    with pytest.raises(GraphError, match="cycle"):
        validate(GraphSpec("t", (node("A", deps=("B",)), node("B", deps=("A",)))))


def test_unknown_dependency_is_refused():
    with pytest.raises(GraphError, match="unknown"):
        validate(GraphSpec("t", (node("A", deps=("Z",)),)))


def test_unknown_reads_is_refused():
    with pytest.raises(GraphError, match="unknown"):
        validate(GraphSpec("t", (node("A", reads=("Z",)),)))


def test_duplicate_ids_are_refused():
    with pytest.raises(GraphError, match="duplicate"):
        validate(GraphSpec("t", (node("A"), node("A"))))


def test_order_respects_edges_and_breaks_ties_by_declaration():
    g = GraphSpec("t", (node("C", deps=("A",)), node("A"), node("B")))
    assert [n.node_id for n in order(g)] == ["A", "B", "C"]


def test_reject_and_clarify_skip_dependents_only():
    for status in ("REJECT", "CLARIFY"):
        out = run(node("A", status), node("B", deps=("A",)), node("C"))
        assert out["B"]["status"] == models.SKIPPED_STATUS and "A must be resolved" in out["B"]["msg"]
        assert out["C"]["msg"] == "ran"


@pytest.mark.parametrize("status", ["FLAG", "BLOCK", "INFO", "PASS", "NA"])
def test_non_blocking_statuses_do_not_skip(status):
    assert run(node("A", status), node("B", deps=("A",)))["B"]["msg"] == "ran"


def test_reads_orders_but_never_skips():
    out = run(node("B", reads=("A",)), node("A", "REJECT"))
    assert list(out) == ["A", "B"] and out["B"]["msg"] == "ran"


def test_skip_is_not_transitive():
    """A skipped node is NA, which does not block; a grandchild lists every blocker it cares about as a direct dependency."""
    out = run(node("A", "REJECT"), node("B", deps=("A",)), node("C", deps=("B",)))
    assert out["B"]["status"] == models.SKIPPED_STATUS and out["C"]["msg"] == "ran"


def test_custom_skip_message():
    out = run(node("A", "REJECT"), node("B", deps=("A",), skip_msg=lambda c, b: f"custom {b}"))
    assert out["B"]["msg"] == "custom A"


def test_skip_switch_off_runs_everything(monkeypatch):
    monkeypatch.setattr(models, "SKIP_DEPENDENTS", False)
    assert run(node("A", "REJECT"), node("B", deps=("A",)))["B"]["msg"] == "ran"


def test_ablation_forces_pass_but_spares_unablatable_nodes():
    out = run(node("A", "REJECT"), node("T", "REJECT", ablatable=False), disabled={"A", "T"})
    assert out["A"]["status"] == "PASS" and out["T"]["status"] == "REJECT"


def test_ablated_blocker_does_not_skip_dependents():
    assert run(node("A", "REJECT"), node("B", deps=("A",)), disabled={"A"})["B"]["msg"] == "ran"


def test_exception_in_a_node_propagates():
    def boom(ctx, results):
        raise RuntimeError("x")
    with pytest.raises(RuntimeError):
        run_graph(GraphSpec("t", (NodeSpec("A", "X", "A", boom),)), None, {}, R)


def test_real_transfer_graph_is_valid_and_every_check_is_present():
    from access_layer.stage6_validation.graphs import TRANSFER_GRAPH
    validate(TRANSFER_GRAPH)
    ids = {n.node_id for n in TRANSFER_GRAPH.nodes}
    assert {"I1", "R2", "A2", "C1", "P5", "T5", "B3"} <= ids


def test_checks_log_lists_every_check():
    from pathlib import Path
    import access_layer.stage6_validation.checks as pkg
    from access_layer.stage6_validation.graphs import TRANSFER_GRAPH
    log = (Path(pkg.__file__).parent / "CHECKS.md").read_text(encoding="utf-8")
    missing = [n.node_id for n in TRANSFER_GRAPH.nodes if f"| {n.node_id} |" not in log]
    assert not missing, f"CHECKS.md is out of date, missing {missing}"
