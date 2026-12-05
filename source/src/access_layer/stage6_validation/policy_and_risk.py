# TUNABLE PARAMETERS
# (none)

"""Stage 6 policy & risk limit checks (P1-P4, swap oracle limits, Aave risk/fees)."""
from access_layer.aave.evaluate import Policy as AavePolicy
from access_layer.stage6_validation.graphs import run_stage

__all__ = ["AavePolicy", "evaluate_policy_and_risk"]


def evaluate_policy_and_risk(ctx) -> dict:
    """Run the deterministic policy checks (checks/P, without the approval tier) on an access-layer context."""
    return run_stage("P", ctx, skip=("P5",))
