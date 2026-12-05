# TUNABLE PARAMETERS
HF_DISPLAY_DECIMALS = 2            # health factors shown to the user ("1.87")
USD_DISPLAY_DECIMALS = 2           # Aave's base currency is USD with 8 decimals; shown with this many

"""Aave V3 reads and arithmetic for the PolicyWallet's lending (contracts/src/PolicyWallet.sol supply/withdraw/
borrow/repay). Pure functions over values the signer reads through its RPC: no network access here, no keys.

What the contract enforces on its own (and this module only explains in advance): session limits on supply and
borrow, the health-factor floor after a session-key borrow or withdraw, exact approvals reset to 0, the wallet as
the only owner of the position. What only Aave enforces and this module checks before preparing, so the user gets a
sentence instead of a revert: reserve active/frozen/paused, borrowing enabled, supply and borrow caps, liquidity,
the wallet's supply, debt and balance.

Ported from access_layer/aave/market.py (_eligible, the reserve configuration bits) for Aave's own Sepolia market.
"""

from decimal import Decimal

WAD = 10 ** 18
MAX_UINT = 2 ** 256 - 1
BASE_DECIMALS = 8                  # Aave oracle base currency (USD), 8 decimals

# ReserveConfiguration bit layout (aave-v3-core ReserveConfiguration.sol)
_ACTIVE, _FROZEN, _BORROWING, _PAUSED = 56, 57, 58, 60
_BORROW_CAP_SHIFT, _SUPPLY_CAP_SHIFT, _CAP_BITS = 80, 116, 36

# Aave V3 string error codes (Errors.sol, v3.0/v3.1, the version on Sepolia) -> what the user reads
AAVE_ERRORS = {
    "26": "the amount is not valid for Aave",
    "27": "Aave has this market turned off",
    "28": "Aave has frozen this market (no new supply or borrowing)",
    "29": "Aave has paused this market",
    "30": "Aave does not allow borrowing this token",
    "32": "the wallet has less supplied than that",
    "34": "the wallet has no collateral supplied",
    "35": "this would put the position below Aave's liquidation point",
    "36": "the collateral cannot cover a loan that large",
    "39": "the wallet has no debt in this token",
    "43": "the wallet has nothing supplied in this asset",
    "50": "Aave's borrow cap for this token is reached",
    "51": "Aave's supply cap for this asset is full (no one can supply more right now)",
    "57": "the collateral's loan-to-value would be exceeded",
}
ACTIONS = ("supply", "withdraw", "borrow", "repay")
ACTION_CODES = {"supply": 0, "withdraw": 1, "borrow": 2, "repay": 3}


def aave_reason(revert_data: str | None) -> str | None:
    """Error(string) revert data from the pool ('0x08c379a0' + ABI string) -> a sentence, or None."""
    if not isinstance(revert_data, str) or not revert_data.lower().startswith("0x08c379a0"):
        return None
    try:
        from eth_abi import decode
        code = decode(["string"], bytes.fromhex(revert_data[10:]))[0]
    except Exception:  # noqa: BLE001 - not a well-formed Error(string)
        return None
    return AAVE_ERRORS.get(code.strip(), f"Aave refused it (error {code.strip()[:20]})")


def show_hf(wad: int | None) -> str | None:
    """1.874e18 -> '1.87', 1.5e18 -> '1.5'; None (no debt: Aave reports max uint) -> None."""
    if wad is None or wad >= MAX_UINT // 2:
        return None
    q = (Decimal(wad) / WAD).quantize(Decimal(1).scaleb(-HF_DISPLAY_DECIMALS))
    return f"{q.normalize():f}" if q else "0"


def show_usd(base: int) -> str:
    q = Decimal(base) / 10 ** BASE_DECIMALS
    return f"{q.quantize(Decimal(1).scaleb(-USD_DISPLAY_DECIMALS)):f}"


def position(account_data: tuple) -> dict:
    """getUserAccountData -> the view the UI and the planner's read tool show. USD amounts as strings."""
    collateral, debt, available, threshold_bps, ltv_bps, hf = account_data
    return {"collateral_usd": show_usd(collateral), "debt_usd": show_usd(debt),
            "available_borrow_usd": show_usd(available), "ltv_pct": f"{ltv_bps / 100:g}",
            "liquidation_threshold_pct": f"{threshold_bps / 100:g}",
            "health_factor": show_hf(hf) if debt else None}


def _base(units: int, decimals: int, price: int) -> int:
    """Token units -> base currency (USD, 8 decimals) at the oracle price (base per 1 whole token)."""
    return units * price // 10 ** decimals


def health_after(account_data: tuple, action: str, units: int, decimals: int, price: int) -> int | None:
    """Estimated health factor (1e18 = 1.0) after the action, or None when no debt would remain.

    Aave: HF = collateral x average liquidation threshold / debt. The estimate keeps today's average threshold,
    which is exact while the position has one collateral asset (ETH here); the contract checks the real value."""
    collateral, debt, _, threshold_bps, _, _ = account_data
    amount = _base(units, decimals, price)
    if action == "borrow":
        debt += amount
    elif action == "repay":
        debt = max(0, debt - amount)
    elif action == "withdraw":
        collateral = max(0, collateral - amount)
    elif action == "supply":
        collateral += amount
    if debt == 0:
        return None
    return collateral * threshold_bps * WAD // (10_000 * debt)


def max_borrow_at(account_data: tuple, floor: int, decimals: int, price: int) -> int:
    """Largest borrow (token units) that keeps the estimated health factor at or above `floor`, capped by what Aave
    itself lends against the collateral (available borrows, which uses LTV, not the liquidation threshold)."""
    collateral, debt, available, threshold_bps, _, _ = account_data
    if price <= 0 or floor <= 0:
        return 0
    room = collateral * threshold_bps * WAD // (10_000 * floor) - debt
    room = min(max(0, room), available)
    return room * 10 ** decimals // price


def max_withdraw_at(account_data: tuple, floor: int, decimals: int, price: int) -> int | None:
    """Largest collateral withdrawal (token units) that keeps the estimated health factor at or above `floor`;
    None when there is no debt (everything can be withdrawn)."""
    collateral, debt, _, threshold_bps, _, _ = account_data
    if debt == 0:
        return None
    if price <= 0 or threshold_bps == 0:
        return 0
    keep = floor * debt * 10_000 // (threshold_bps * WAD) + 1
    return max(0, collateral - keep) * 10 ** decimals // price


def reserve_problem(action: str, config: int, decimals: int, units: int, total_supplied: int,
                    total_debt: int) -> str | None:
    """Aave's own reserve checks, before preparing anything: a sentence for the user, or None."""
    if not config >> _ACTIVE & 1:
        return AAVE_ERRORS["27"]
    if config >> _PAUSED & 1:
        return AAVE_ERRORS["29"]
    if action in ("supply", "borrow"):
        if config >> _FROZEN & 1:
            return AAVE_ERRORS["28"]
        supply = action == "supply"
        cap = (config >> (_SUPPLY_CAP_SHIFT if supply else _BORROW_CAP_SHIFT)) & ((1 << _CAP_BITS) - 1)
        if cap and units + (total_supplied if supply else total_debt) > cap * 10 ** decimals:
            return AAVE_ERRORS["51" if supply else "50"]
    if action == "borrow" and not config >> _BORROWING & 1:
        return AAVE_ERRORS["30"]
    return None
