"""Rule persistence for the signer: one JSON file, written atomically BEFORE a confirmed change goes live.

    {"format": 4, "version": <int>, "rules": [<rule in canonical condition-language JSON>, ...], "sha256": "<hex>"}

Rules are stored in canonical form (addresses only, amounts in wei; see conditions.Cond.to_json), so
they re-parse without the address book and keep the same ids.

Loading fails closed: a malformed file raises StoreError and the signer refuses to start (rather than
starting with no rules / guessing). Format 2 (rules had "action": "allow" | "deny") is migrated only if
every rule is a deny: dropping "action" then keeps the meaning. An allow rule has no deny-only
equivalent, so such a file is refused. Format 1 is refused.

The sha256 covers format + version + rules (canonical JSON). It catches accidental damage that still parses
as JSON (a flipped digit in an amount). It does NOT stop a deliberate edit: whoever can edit the file can
recompute it. Formats 2 and 3 carry no checksum; they load as before and are rewritten as 4 on the next save.

Writes: unique temp file in the same folder -> flush + fsync -> os.replace (retried a few times: on
Windows antivirus, the indexer or an editor can hold the file for a moment). The previous rules.json is
kept as rules.json.bak, but only if it was still valid (a damaged file never overwrites a good backup).
A load error names the .bak when one exists. A missing rules.json is an error once the signer has been set up (`python -m
signer init` creates it): "no rules" means every send is allowed, so a vanished file must not mean that.
Only one signer may use signer_data/ at a time (InstanceLock).

Not tamper-proof: any process running as the same OS user can edit this file. It detects corruption,
not a deliberate edit. A separate OS user (or a keyed MAC held by the signer) would be needed for that.
"""

# TUNABLE PARAMETERS
from pathlib import Path

import app_paths

RULES_PATH = app_paths.data("signer_data", "rules.json")
LOCK_PATH = RULES_PATH.parent / "signer.lock"
FORMAT = 4                      # written format; 2 and 3 are still read (no checksum)
BACKUP_SUFFIX = ".bak"          # the previous rules.json is kept as rules.json.bak
REPLACE_RETRIES = 5             # os.replace can fail briefly on Windows while another program has the file open
REPLACE_RETRY_DELAY_S = 0.05

import hashlib
import json

import at_rest
import os
import shutil
import sys
import tempfile
import time

from .conditions import make_resolver
from .rules import PolicyError, Rule, parse_rule


class StoreError(RuntimeError):
    """A signer data file exists but cannot be trusted. The signer must not start."""


def load(path: Path = RULES_PATH, must_exist: bool = False) -> tuple[tuple[Rule, ...], int]:
    """(rules, version). A missing file means no rules yet, unless must_exist (the signer process sets it);
    anything else wrong raises StoreError."""
    if not path.exists():
        if must_exist:
            raise StoreError(f"{path} is missing. If this is the first run, create it with `python -m signing init`; "
                             "otherwise restore it (see the .bak next to it). Starting without it would mean "
                             "no rules, i.e. every send allowed.")
        return (), 0
    try:
        return _load(path)
    except StoreError as e:
        bak = path.with_name(path.name + BACKUP_SUFFIX)
        if bak.exists():
            raise StoreError(f"{e}\n  A backup of the previous rules exists: {bak}. If it holds the rules you "
                             f"expect (it may be older), copy it over {path.name} and restart.") from None
        raise


def _load(path: Path) -> tuple[tuple[Rule, ...], int]:
    data = read_json(path)
    fmt = data.get("format") if isinstance(data, dict) else None
    if fmt == 2 and isinstance(data.get("rules"), list):
        data, fmt = _from_format_2(path, data), 3
    keys = {"format", "version", "rules"} | ({"sha256"} if fmt == 4 else set())
    if fmt not in (3, 4) or set(data) != keys:
        raise StoreError(f"{path}: expected {{'format': {FORMAT}, 'version', 'rules', 'sha256'}} "
                         "(format-1 files from before the condition language are not migrated)")
    if type(data["version"]) is not int or data["version"] < 0 or not isinstance(data["rules"], list):
        raise StoreError(f"{path}: bad version or rules")
    if fmt == 4 and data["sha256"] != _digest(data["version"], data["rules"]):
        raise StoreError(f"{path}: checksum mismatch: the file was changed or damaged outside the signer")
    no_contacts = make_resolver({})
    try:
        rules = tuple(parse_rule(d, f"{path.name}: rules[{i}]", no_contacts) for i, d in enumerate(data["rules"]))
    except PolicyError as e:
        raise StoreError(str(e)) from None
    if len(set(rules)) != len(rules):
        raise StoreError(f"{path}: duplicate rule")
    return rules, data["version"]


def _from_format_2(path: Path, data: dict) -> dict:
    rules = []
    for i, r in enumerate(data["rules"]):
        if not isinstance(r, dict) or r.get("action") != "deny":
            raise StoreError(f"{path}: rules[{i}] is not a deny rule; format-2 allow rules cannot be migrated "
                             "to deny-only rules. Move the file away and add the rules again.")
        rules.append({k: v for k, v in r.items() if k != "action"})
    return {**data, "format": 3, "rules": rules}


def _digest(version: int, rules_json: list) -> str:
    body = json.dumps({"format": FORMAT, "version": version, "rules": rules_json}, sort_keys=True,
                      separators=(",", ":"))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _document(rules_json: list, version: int) -> dict:
    return {"format": FORMAT, "version": version, "rules": rules_json, "sha256": _digest(version, rules_json)}


def _is_valid(path: Path) -> bool:
    if not path.exists():
        return False
    try:
        _load(path)
    except StoreError:
        return False
    return True


def save(rules: tuple[Rule, ...], version: int, path: Path = RULES_PATH) -> None:
    # back up the current file only if it is still good: never replace a good .bak with a damaged file
    write_json(path, _document([r.to_json() for r in rules], version), backup=_is_valid(path))


def init(path: Path = RULES_PATH) -> None:
    """First-run setup: an empty rulebook at version 0. Refuses to overwrite an existing file."""
    if path.exists():
        raise StoreError(f"{path} already exists; not overwriting it")
    write_json(path, _document([], 0))


def read_json(path: Path) -> object:
    try:
        return json.loads(at_rest.read_text(path))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise StoreError(f"cannot read {path}: {e}") from None


def write_json(path: Path, data: object, backup: bool = False) -> None:
    """Crash-safe write. Raises OSError if it cannot finish; the old file is then still intact."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")   # unique per writer
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(at_rest.seal_for(path, json.dumps(data, indent=1)))
            f.flush()
            os.fsync(f.fileno())                 # data on disk before the name points at it
        if backup and path.exists():
            try:
                shutil.copy2(path, path.with_name(path.name + BACKUP_SUFFIX))
            except OSError:
                pass                              # a failed backup must not block the save
        _replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _replace(tmp: str, path: Path) -> None:
    """os.replace is atomic on one volume: a crash leaves the old file or the new one, never half."""
    for attempt in range(REPLACE_RETRIES):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if attempt == REPLACE_RETRIES - 1:
                raise
            time.sleep(REPLACE_RETRY_DELAY_S)


class InstanceLock:
    """Exclusive OS lock on signer_data/signer.lock for the life of the process: two signers on the same
    files would each enforce their own rules and overwrite each other's saves. The OS drops the lock if
    the process dies, so a crash leaves no stale lock."""

    def __init__(self, path: Path = LOCK_PATH):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._f = open(path, "a+b")
        try:
            self._f.seek(0)
            _flock(self._f, lock=True)
        except OSError:
            self._f.close()
            raise StoreError(f"another signer is already using {path.parent}; stop it first") from None

    def release(self) -> None:
        try:
            self._f.seek(0)
            _flock(self._f, lock=False)
        finally:
            self._f.close()


def _flock(f, lock: bool) -> None:
    if sys.platform == "win32":
        import msvcrt
        msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK if lock else msvcrt.LK_UNLCK, 1)
    else:
        import fcntl
        fcntl.flock(f.fileno(), (fcntl.LOCK_EX | fcntl.LOCK_NB) if lock else fcntl.LOCK_UN)
