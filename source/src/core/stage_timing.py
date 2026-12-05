# TUNABLE PARAMETERS
ROUND_MS = 2     # decimals kept per stage

"""Stage timings: wraps a graph node so the milliseconds it took are merged into state["stage_timings"], which
agent.runlog.build_record() persists. A node that raises (e.g. langgraph's interrupt()) records nothing."""

import functools
import time
from collections.abc import Callable


def timed(name: str, node: Callable) -> Callable:
    @functools.wraps(node)
    def wrapper(state, *args, **kwargs):
        t0 = time.perf_counter()
        out = node(state, *args, **kwargs)
        if isinstance(out, dict):
            ms = round((time.perf_counter() - t0) * 1000, ROUND_MS)
            prior = state.get("stage_timings") if hasattr(state, "get") else None
            out = {**out, "stage_timings": {**(prior or {}), **(out.get("stage_timings") or {}), name: ms}}
        return out
    return wrapper
