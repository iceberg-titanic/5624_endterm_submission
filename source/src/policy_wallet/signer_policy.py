"""The signer's OWN rules (pv branch signer/policy.ts). It does not trust the agent's checks.

signer_policy.json:
    {"chainId": 11155111, "maxEthPerTx": "0.05", "dailyLimitEth": "0.1",
     "privateRecipients": {"bob": "pv1..."}}          # private payments: name -> pv1 vault address

These limits sit IN FRONT of PolicyWallet's on-chain limits. Keep them equal or stricter.
Public recipients are not listed here: the contract's on-chain allowlist decides who can be paid, and the name
shown on the approval screen comes from the address book (agent.wallet_stub). A "recipients" key left in an
older file is ignored.
"""

# TUNABLE PARAMETERS
MAX_NAME_LEN = 40
DEFAULT_POLICY = {
    "chainId": 11155111,
    "maxEthPerTx": "0.05",
    "dailyLimitEth": "0.1",
    "privateRecipients": {},
}
OPTIONAL_KEYS = frozenset({"sessionExpiresAt"})
LEGACY_KEYS = frozenset({"recipients"})   # accepted in old files and ignored (the signer allowlist was removed)

import json

import at_rest
import re
import time
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path


from .config import ALLOWED_CHAIN_IDS

_PV1 = re.compile(r"pv1[0-9a-f]{128}")
_NAME = re.compile(r"[a-z][a-z0-9 _-]{0,%d}" % (MAX_NAME_LEN - 1))


class PolicyFileError(Exception):
    pass


def is_vault_address(s: object) -> bool:
    return isinstance(s, str) and _PV1.fullmatch(s) is not None


def eth_to_wei(text: str) -> int:
    if not isinstance(text, str) or not re.fullmatch(r"[0-9]+(\.[0-9]{1,18})?", text):
        raise PolicyFileError(f"{text!r} is not a plain decimal ETH amount")
    try:
        return int(Decimal(text) * 10 ** 18)
    except InvalidOperation:
        raise PolicyFileError(f"{text!r} is not a number") from None


def wei_to_eth(wei: int) -> str:
    s = format(Decimal(wei) / Decimal(10 ** 18), "f")
    return s.rstrip("0").rstrip(".") if "." in s else s


@dataclass(frozen=True)
class SignerPolicy:
    chain_id: int
    max_wei_per_tx: int
    daily_limit_wei: int
    private_recipients: dict[str, str]  # lowercase name -> pv1 address
    session_expires_at: int | None = None

    @classmethod
    def load(cls, path: Path) -> "SignerPolicy":
        try:
            raw = json.loads(at_rest.read_text(path))
        except (OSError, ValueError) as e:
            raise PolicyFileError(f"cannot read {path}: {type(e).__name__}") from None
        if not isinstance(raw, dict) or set(raw) - set(DEFAULT_POLICY) - LEGACY_KEYS - OPTIONAL_KEYS:
            raise PolicyFileError("signer policy has unknown fields")
        chain = raw.get("chainId")
        if chain not in ALLOWED_CHAIN_IDS:
            raise PolicyFileError(f"chainId must be one of {sorted(ALLOWED_CHAIN_IDS)}")
        private = {}
        for name, pv1 in (raw.get("privateRecipients") or {}).items():
            if not _NAME.fullmatch(str(name).lower()) or not is_vault_address(pv1):
                raise PolicyFileError(f"bad private recipient entry {name!r}")
            private[name.lower()] = pv1
        expires_at = raw.get("sessionExpiresAt")
        if expires_at is not None and (not isinstance(expires_at, int) or isinstance(expires_at, bool) or expires_at < 0):
            raise PolicyFileError("sessionExpiresAt must be a non-negative integer")
        return cls(chain, eth_to_wei(raw.get("maxEthPerTx", "0")), eth_to_wei(raw.get("dailyLimitEth", "0")),
                   private, expires_at)

    def check_expiry(self, now: int | None = None) -> tuple[bool, str]:
        """(ok, reason) against the local signer's recorded session expiry."""
        t = int(time.time()) if now is None else now
        if self.session_expires_at is not None and t >= self.session_expires_at:
            return False, "Nothing was sent: this wallet's session key has expired. Renew it in Admin."
        return True, ""

    def check_send(self, value_wei: int, chain_id: int, spent_today_wei: int, now: int | None = None) -> tuple[bool, str]:
        """(ok, reason). Who may be paid is the contract's on-chain allowlist, checked by the signer separately."""
        ok, why = self.check_expiry(now)
        if not ok:
            return False, why
        if chain_id != self.chain_id:
            return False, f"Nothing was sent: this wallet only signs on chain {self.chain_id}, not chain {chain_id}."
        if value_wei <= 0:
            return False, "Nothing was sent: the amount must be more than zero."
        if value_wei > self.max_wei_per_tx:
            return False, (f"Nothing was sent: this is over your per-payment limit of {wei_to_eth(self.max_wei_per_tx)} ETH.")
        if spent_today_wei + value_wei > self.daily_limit_wei:
            return False, (f"Nothing was sent: this is over your daily limit of {wei_to_eth(self.daily_limit_wei)} ETH "
                           f"({wei_to_eth(max(0, self.daily_limit_wei - spent_today_wei))} ETH left today).")
        return True, ""


def write_default_if_missing(path: Path) -> bool:
    if path.exists():
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(DEFAULT_POLICY, indent=2), encoding="utf-8")
    return True
