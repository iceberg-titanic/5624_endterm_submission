"""Validated transactions and the sealed approval ticket the TransactionSecurityModule mints.

Security invariant: an ApprovedTransaction can only be minted by TransactionSecurityModule after rulebook
validation; a tampered or directly constructed ticket fails closed with TransactionError.
"""

# TUNABLE PARAMETERS
MAX_DATA_HEX_BYTES = 65536

import hashlib
import json
from dataclasses import dataclass, field

from core import Address, Wei

__all__ = [
    "ApprovedTransaction",
    "TransactionError",
    "ValidatedTransaction",
]

_SECURITY_SEAL = object()


class TransactionError(RuntimeError):
    """A transaction ticket is missing, forged or tampered with (fails closed)."""


@dataclass(frozen=True)
class ValidatedTransaction:
    """Immutable transaction payload validated by TransactionSecurityModule."""

    to: Address
    value_wei: Wei
    chain_id: int
    data: str = "0x"

    def __post_init__(self) -> None:
        if type(self.to) is not Address:
            raise ValueError("to must be an Address")
        if type(self.value_wei) is not Wei or (self.value_wei.value == 0 and self.data == "0x"):
            raise ValueError("a native transfer requires a positive Wei value")
        if type(self.chain_id) is not int or self.chain_id <= 0:
            raise ValueError("chain_id must be a positive int")
        if not isinstance(self.data, str) or not self.data.startswith("0x") or len(self.data) % 2 != 0:
            raise ValueError("data must be a 0x-prefixed even-length hex string")
        if len(self.data) > 2 + 2 * MAX_DATA_HEX_BYTES:
            raise ValueError("data exceeds maximum allowed size")
        try:
            bytes.fromhex(self.data[2:])
        except ValueError:
            raise ValueError("data contains non-hex characters") from None

    def digest(self) -> str:
        """Canonical SHA-256 digest binding all transaction fields to prevent TOCTOU tampering."""
        canonical = json.dumps(
            {
                "to": str(self.to).lower(),
                "value_wei": str(self.value_wei.value),
                "chain_id": self.chain_id,
                "data": self.data.lower(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def rpc_params(self) -> dict[str, str]:
        """The transaction fields as a JSON-RPC transaction object (kept in the run record)."""
        return {
            "to": str(self.to),
            "value": hex(self.value_wei.value),
            "chainId": hex(self.chain_id),
            "data": self.data,
        }


@dataclass(frozen=True)
class ApprovedTransaction:
    """Unforgeable capability token minted only by TransactionSecurityModule after policy approval."""

    tx: ValidatedTransaction
    tx_digest: str
    approved_at: float
    _seal: object = field(repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._seal is not _SECURITY_SEAL:
            raise TransactionError("ApprovedTransaction cannot be constructed directly outside TransactionSecurityModule")
        if not isinstance(self.tx, ValidatedTransaction) or self.tx_digest != self.tx.digest():
            raise TransactionError("ApprovedTransaction digest mismatch")

    def verify(self) -> None:
        if self._seal is not _SECURITY_SEAL or self.tx_digest != self.tx.digest():
            raise TransactionError("invalid or tampered ApprovedTransaction")


def _mint_approved_transaction(tx: ValidatedTransaction, approved_at: float) -> ApprovedTransaction:
    """Internal factory for TransactionSecurityModule only."""
    return ApprovedTransaction(tx=tx, tx_digest=tx.digest(), approved_at=approved_at, _seal=_SECURITY_SEAL)
