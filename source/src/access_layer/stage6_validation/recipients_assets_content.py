# TUNABLE PARAMETERS
# (none)

"""Stage 6 recipient, asset, and content validation (checks/R, checks/A, checks/C)."""
from access_layer.stage6_validation.graphs import run_stage

__all__ = ["evaluate_recipients_assets_content"]


def evaluate_recipients_assets_content(ctx) -> dict:
    """Run recipient, asset/amount and content checks on an access-layer context (no dependency skipping: each check alone)."""
    return {**run_stage("R", ctx), **run_stage("A", ctx), **run_stage("C", ctx)}
