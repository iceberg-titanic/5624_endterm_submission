# TUNABLE PARAMETERS
REGISTRY_FILES = {11155111: "assets.sepolia.json"}   # chain id -> file under wallet/
DEFAULT_SLIPPAGE_BPS = 50          # a swap's minimum output is the quote minus this (0.5%)
MAX_SLIPPAGE_BPS = 300             # largest slippage limit the signer builds (3%)

"""Tokens, the swap venue and the lending venue a PolicyWallet may use, per chain (wallet/assets.<chain>.json).

The registry is a local file shipped with the app: token addresses and decimals, the Uniswap v3 router, quoter and
the pool fee, and the Aave pool with the tokens it lends. Nothing here comes from a model or from the network. The
contract itself only accepts tokens, a router, pool fee tiers and a lending pool the owner set on-chain; this file is
what the app offers and what the signer expects.

ETH is not a token here: it is spelled "ETH" and maps to address(0) in PolicyWallet.swap() and supply()/withdraw().

Lending tokens live in their own namespace (`lending.borrow`): on Sepolia, Aave lists its own test USDC, a different
contract from the Circle USDC under `tokens`. "USDC" in a lending action means the lending one; everywhere else the
`tokens` one. Their balances are shown apart, under a different name (LendingToken.label).
"""

import json
from dataclasses import dataclass
from pathlib import Path

import app_paths

from eth_utils import is_address, to_checksum_address

ZERO = "0x" + "0" * 40
_DIR = app_paths.app("wallet")


@dataclass(frozen=True)
class Token:
    symbol: str
    address: str
    decimals: int


@dataclass(frozen=True)
class Lending:
    """An Aave V3 pool: the WETH it lists (ETH is supplied as that), the tokens the app borrows from it, its price
    oracle (health-factor estimates) and, on a testnet, the faucet that mints its test tokens."""
    pool: str
    oracle: str
    weth: Token
    borrow: dict            # SYMBOL -> Token (the pool's own tokens)
    faucet: str | None

    def token(self, symbol: str) -> Token:
        t = self.borrow.get(str(symbol).strip().upper())
        if t is None:
            raise ValueError(f"{symbol!r} cannot be borrowed here (only: {', '.join(sorted(self.borrow)) or 'nothing'})")
        return t

    def label(self, symbol: str) -> str:
        """How the app names a lending token, so it is never mistaken for the payment token of the same symbol."""
        return f"{symbol.upper()} (Aave test)" if self.faucet else f"{symbol.upper()} (Aave)"


@dataclass(frozen=True)
class Registry:
    chain_id: int
    tokens: dict            # SYMBOL -> Token
    router: str | None      # SwapRouter02
    quoter: str | None      # QuoterV2
    fee: int                # the pool fee tier the app uses for every pair (the owner pins it on-chain)
    lending: Lending | None = None

    @property
    def weth(self) -> Token | None:
        return self.tokens.get("WETH")

    def token(self, symbol: str) -> Token:
        t = self.tokens.get(str(symbol).strip().upper())
        if t is None:
            raise ValueError(f"{symbol!r} is not a supported token on this chain "
                             f"(supported: {', '.join(sorted(self.tokens))})")
        return t

    def by_address(self, address: str) -> Token | None:
        a = str(address).lower()
        return next((t for t in self.tokens.values() if t.address.lower() == a), None)

    def onchain(self, symbol: str) -> str:
        """The address PolicyWallet.swap() takes for an asset: address(0) for ETH, else the token address."""
        return ZERO if symbol.upper() == "ETH" else self.token(symbol).address

    def pool_side(self, symbol: str) -> str:
        """The token the pool trades for an asset (ETH trades as WETH)."""
        if symbol.upper() == "ETH":
            if self.weth is None:
                raise ValueError("this chain's registry has no WETH, so ETH cannot be swapped")
            return self.weth.address
        return self.token(symbol).address


def _addr(v) -> str | None:
    return to_checksum_address(v) if isinstance(v, str) and is_address(v) else None


def _token(sym: str, t) -> Token:
    a, d = _addr((t or {}).get("address")) if isinstance(t, dict) else None, (t or {}).get("decimals") if isinstance(t, dict) else None
    if a is None or not isinstance(d, int) or isinstance(d, bool) or not 0 <= d <= 36 or sym.upper() == "ETH":
        raise ValueError(f"bad registry entry for {sym}")
    return Token(sym.upper(), a, d)


def _lending(raw) -> Lending | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("bad lending section in the registry")
    pool, oracle = _addr(raw.get("pool")), _addr(raw.get("oracle"))
    faucet = raw.get("faucet")
    if pool is None or oracle is None or (faucet is not None and _addr(faucet) is None):
        raise ValueError("the registry's lending section needs a pool and an oracle address")
    borrow = {sym.upper(): _token(sym, t) for sym, t in (raw.get("borrow") or {}).items()}
    return Lending(pool, oracle, _token("WETH", raw.get("weth")), borrow, _addr(faucet) if faucet else None)


def parse(chain_id: int, raw: dict) -> Registry:
    if raw.get("chainId") != chain_id:
        raise ValueError(f"asset registry is for chain {raw.get('chainId')}, not {chain_id}")
    tokens = {sym.upper(): _token(sym, t) for sym, t in (raw.get("tokens") or {}).items()}
    swap = raw.get("swap") or {}
    fee = swap.get("fee", 0)
    if not isinstance(fee, int) or isinstance(fee, bool) or not 0 <= fee < 2 ** 24:
        raise ValueError("bad pool fee in the registry")
    return Registry(chain_id, tokens, _addr(swap.get("router")), _addr(swap.get("quoter")), fee, _lending(raw.get("lending")))


_CACHE: dict[int, Registry | None] = {}


def for_chain(chain_id: int) -> Registry | None:
    """The registry for a chain, or None when the app ships none (e.g. a local Anvil chain)."""
    if chain_id not in _CACHE:
        name = REGISTRY_FILES.get(chain_id)
        _CACHE[chain_id] = parse(chain_id, json.loads((_DIR / name).read_text(encoding="utf-8"))) if name else None
    return _CACHE[chain_id]


def set_for_chain(chain_id: int, registry: Registry | None) -> None:
    """Tests (an Anvil chain with its own mock tokens and router)."""
    _CACHE[chain_id] = registry


def to_units(text: str, decimals: int) -> int:
    """'1.5' -> 1500000 for 6 decimals. Plain decimals only; more fraction digits than the token has is refused."""
    s = str(text).strip()
    whole, _, frac = s.partition(".")
    if not whole.isdigit() or (frac and not frac.isdigit()) or len(whole) > 30:
        raise ValueError("enter the amount as a plain decimal number, e.g. 1.5")
    frac = frac.rstrip("0")
    if len(frac) > decimals:
        raise ValueError(f"at most {decimals} decimal places for this token")
    value = int(whole) * 10 ** decimals + int(frac.ljust(decimals, "0") or "0")
    if value <= 0:
        raise ValueError("the amount must be greater than zero")
    return value


def show(units: int, decimals: int) -> str:
    whole, frac = divmod(int(units), 10 ** decimals)
    f = str(frac).zfill(decimals).rstrip("0") if decimals else ""
    return f"{whole}.{f}" if f else str(whole)
