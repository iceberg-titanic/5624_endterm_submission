# TUNABLE PARAMETERS
from pathlib import Path

import app_paths

ADDRESS_BOOK_PATH = app_paths.app("fixtures", "dummydata", "contacts.json")   # shipped demo book; read-only
WALLET_BOOK_FILE = "contacts.json"        # a wallet's own address book, in its profile folder
MAX_CONTACTS = 200                        # per address book; an edit past this is refused
STUB_OWN_ADDRESS = "0x1111111111111111111111111111111111111111"
STUB_OWN_BALANCE_WEI = 2 * 10 ** 18       # balance reported for the wallet's own address
STUB_OTHER_BALANCE_WEI = 5 * 10 ** 18     # balance reported for every other address
CONTACT_NAME_PATTERN = r"[A-Za-z][A-Za-z0-9 _-]{0,63}"

"""Stand-in wallet for the demo pipeline. No chain, no keys, nothing is ever broadcast.

get_balance returns a fixed balance; send_transaction only records what WOULD be sent. The address
book is read from a local JSON file (trusted: typed by the wallet owner, never filled from content):
the active PolicyWallet's own book (<profile folder>/contacts.json) when it has one, else the shared
demo book at ADDRESS_BOOK_PATH. The first edit of a wallet's book starts from what it showed until then.

The book also records when each contact was added or its address changed ("changed_at"), for the gate's
cooling-period check (R12). A contact saved before dates were recorded gets the file's modification time:
the file was last written at or after every entry in it, so that time is never earlier than the real one.
"""

import json

import at_rest
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from core import Address, Wei, parse_address


def book_path(folder: Path | None = None) -> Path:
    """The book a wallet uses: its own file when it exists, else the shared demo book.
    `folder` is a wallet's profile folder; None means the active wallet (policy_wallet.config.home())."""
    if folder is None:
        from policy_wallet.config import home
        folder = home()
    own = Path(folder) / WALLET_BOOK_FILE
    return own if own.is_file() else ADDRESS_BOOK_PATH


def _validated(raw: object) -> dict[str, Address]:
    from security import validated_engine
    gg = validated_engine()
    if not isinstance(raw, dict):
        raise ValueError("contacts must be a mapping")
    if len(raw) > MAX_CONTACTS:
        raise ValueError(f"at most {MAX_CONTACTS} contacts per address book")
    skeletons = set()
    for name in raw:
        if not isinstance(name, str) or name != name.strip() or not re.fullmatch(CONTACT_NAME_PATTERN, name):
            raise ValueError("contact names must use the configured ASCII identifier profile")
        key = gg.skeleton(name).casefold()
        if key in skeletons:
            raise ValueError("confusable or case-insensitive contact-name collision")
        skeletons.add(key)
    return {name: parse_address(addr) for name, addr in raw.items()}


def load_address_book(path: Path | None = None) -> dict[str, Address]:
    def unique_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate address-book key")
            result[key] = value
        return result
    path = book_path() if path is None else path
    return _validated(json.loads(at_rest.read_text(path), object_pairs_hook=unique_keys)["contacts"])


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _dates_by_name(path: Path, book: dict[str, Address]) -> dict[str, str]:
    """name -> when it was added or its address last changed. Undated entries get the file's mtime."""
    raw = json.loads(at_rest.read_text(path)).get("changed_at")
    raw = raw if isinstance(raw, dict) else {}
    mtime = datetime.fromtimestamp(Path(path).stat().st_mtime, timezone.utc).replace(microsecond=0)
    fallback = mtime.isoformat().replace("+00:00", "Z")
    out = {}
    for name in book:
        v = raw.get(name)
        try:
            ok = isinstance(v, str) and datetime.fromisoformat(v.replace("Z", "+00:00")).tzinfo is not None
        except ValueError:
            ok = False
        out[name] = v if ok else fallback
    return out


def load_contact_dates(path: Path | None = None) -> dict[str, str]:
    """lowercase address -> ISO time it was added or last changed in the book (see the module docstring)."""
    path = book_path() if path is None else path
    book = load_address_book(path)
    return {str(book[n]).lower(): d for n, d in _dates_by_name(path, book).items()}


def _save_book(folder: Path, book: dict[str, Address], before: Path) -> None:
    """Write the wallet's own book. A contact keeps its date if its address is unchanged, else it gets now."""
    old = load_address_book(before)
    old_dates = _dates_by_name(before, old)
    now = _now()
    dates = {n: old_dates[n] if n in old and old[n] == a else now for n, a in book.items()}
    target = Path(folder) / WALLET_BOOK_FILE
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(at_rest.seal_for(target, json.dumps({"contacts": {n: str(a) for n, a in book.items()},
                                                       "changed_at": dates}, indent=2)), encoding="utf-8")
    os.replace(tmp, target)


def add_contact(folder: Path, name: str, address: str) -> dict[str, Address]:
    """Add one contact to the wallet's own book (created from what the wallet showed until now).
    Refuses what check_new_contact refuses. Returns the new book."""
    before = book_path(folder)
    new = check_new_contact(load_address_book(before), name, address)
    _save_book(folder, new, before)
    return new


def check_new_contact(book: dict[str, Address], name: str, address: str) -> dict[str, Address]:
    """`book` with the contact added, nothing written. Refuses a bad name, a name that collides with or looks like
    an existing one, a bad address, an address already saved under another name, and a full book."""
    name = name.strip() if isinstance(name, str) else ""
    text = address.strip() if isinstance(address, str) else ""
    try:
        addr = parse_address(text)
    except ValueError:
        raise ValueError("An address is 0x followed by 40 hex characters.") from None
    if text[2:] != text[2:].lower() and text[2:] != text[2:].upper():
        from eth_utils import is_checksum_address
        if not is_checksum_address(text):   # mixed case carries an EIP-55 checksum: a typo breaks it
            raise ValueError("The address's upper/lower case does not match its checksum: check it for a typo.")
    same = next((n for n, a in book.items() if a == addr), None)
    if same is not None:
        raise ValueError(f"That address is already saved as {same!r}.")
    if name in book:   # the dict merge below would silently repoint an existing contact to the new address
        raise ValueError(f"{name!r} is already in the book. Remove it first if its address changed.")
    try:
        new = _validated({**{n: str(a) for n, a in book.items()}, name: str(addr)})
    except ValueError as e:
        if "identifier profile" in str(e):
            raise ValueError("A name starts with a letter and has at most 64 letters, digits, spaces, _ or -.") from None
        if "collision" in str(e):
            raise ValueError(f"{name!r} is the same as, or looks like, a name already in the book.") from None
        raise ValueError(str(e).capitalize() + ".") from None
    return new


def remove_contact(folder: Path, name: str) -> dict[str, Address]:
    before = book_path(folder)
    book = load_address_book(before)
    if name not in book:
        raise ValueError("No such contact.")
    del book[name]
    _save_book(folder, book, before)
    return book


@dataclass
class StubWallet:
    own_address: Address = field(default_factory=lambda: parse_address(STUB_OWN_ADDRESS))
    contacts: dict[str, Address] = field(default_factory=lambda: load_address_book())
    contact_dates: dict[str, str] = field(default_factory=lambda: load_contact_dates())   # address -> changed_at
    would_send: list[tuple[Address, Wei]] = field(default_factory=list)

    def get_balance(self, address: Address) -> Wei:
        return Wei(STUB_OWN_BALANCE_WEI if address == self.own_address else STUB_OTHER_BALANCE_WEI)

    def send_transaction(self, to: Address, amount: Wei) -> str:
        self.would_send.append((to, amount))
        return f"NOT SENT (stub): {amount} to {to}"
