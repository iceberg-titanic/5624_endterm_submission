# TUNABLE PARAMETERS
# (limits live in models.py: MAX_NODES_PER_GRAPH)

"""Graph validation and topological ordering. A malformed graph is a programming error, refused at import."""
from .models import MAX_NODES_PER_GRAPH, GraphSpec


class GraphError(ValueError):
    pass


def validate(graph: GraphSpec) -> None:
    ids = [n.node_id for n in graph.nodes]
    if len(ids) != len(set(ids)):
        raise GraphError(f"{graph.name}: duplicate node ids")
    if len(ids) > MAX_NODES_PER_GRAPH:
        raise GraphError(f"{graph.name}: {len(ids)} nodes exceeds {MAX_NODES_PER_GRAPH}")
    known = set(ids)
    for n in graph.nodes:
        missing = [d for d in (*n.dependencies, *n.reads) if d not in known]
        if missing:
            raise GraphError(f"{graph.name}: {n.node_id} depends on unknown {missing}")
    order(graph)  # raises on a cycle


def order(graph: GraphSpec) -> list:
    """Kahn's algorithm; among ready nodes, declaration order wins, so the order is deterministic."""
    pos = {n.node_id: i for i, n in enumerate(graph.nodes)}
    by_id = {n.node_id: n for n in graph.nodes}
    pending = {n.node_id: set(n.dependencies) | set(n.reads) for n in graph.nodes}
    done, out = set(), []
    while pending:
        ready = sorted((i for i, d in pending.items() if d <= done), key=pos.__getitem__)
        if not ready:
            raise GraphError(f"{graph.name}: dependency cycle among {sorted(pending)}")
        for i in ready:
            out.append(by_id[i])
            done.add(i)
            del pending[i]
    return out
