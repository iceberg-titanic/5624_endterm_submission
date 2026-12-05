"""Stage 6 transaction build, independent calldata decode, and simulation (B1-B3, G01-G12, A03-A05)."""
from access_layer.aave.calls import build_calls, validate_calls
from access_layer.stage6_validation.checks.B._shared import build as build_native_tx, decode_calldata, erc20_calldata
from access_layer.swap.decode import decode_tx as decode_swap_tx

__all__ = [
    "build_and_verify_tx",
    "build_calls",
    "build_native_tx",
    "decode_calldata",
    "decode_swap_tx",
    "erc20_calldata",
    "validate_calls",
]


def build_and_verify_tx(ctx, flag_codes, request_id):
    """Build deterministic transactions and verify decoded bytes match intent."""
    return build_native_tx(ctx, flag_codes, request_id)
