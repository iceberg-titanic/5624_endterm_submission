"""Send ledger: what the signer has sent recently, for the `system.spent_24h` condition.

    {"format": 2, "last_seq": <int>, "sends": [[<unix time float>, "<wei>", <seq int>], ...]}

Only the signer writes it, after an allowed send_eth. Entries older than WINDOW_S are pruned on write.
Every send gets the next sequence number (1, 2, 3, ...), and the header keeps the last one. On load the
stored numbers must be consecutive and the last must equal last_seq, so entries removed from the middle or
the end of the file are noticed. A fully pruned or emptied file cannot be told apart from a fresh one.
Format 1 files (no sequence numbers) are read and numbered 1..n; the next write is format 2.

Loading fails closed: a corrupt ledger raises StoreError and the signer refuses to start, because
starting with an empty ledger would reset every daily limit. The same goes for a MISSING ledger once
`python -m signing init` has been run: the signer refuses to start, and init recreates it EMPTY (the owner
has then chosen to restart the daily totals from 0).

Clock: timestamps are wall-clock. A clock that went BACKWARDS is visible (clock_note): the totals then
count old sends longer than 24 h, which is stricter, never looser. A clock that jumped FORWARDS makes old
sends age out early (looser) and cannot be detected without an external time source.

Same caveat as rules.json: any process running as the same OS user can edit or delete it.
"""

# TUNABLE PARAMETERS
from pathlib import Path

import app_paths

LEDGER_PATH = app_paths.data("signer_data", "sent_log.json")
WINDOW_S = 24 * 3600
FORMAT = 2

from core import Wei

from .store import StoreError, read_json, write_json

Entry = tuple[float, int, int]      # (unix time, wei, sequence number)


class Ledger:
    def __init__(self, path: Path | None = None):
        self.path = path                        # None: in memory only (tests, in-process use)
        self._entries: list[Entry] = []
        self.last_seq = 0
        if path is not None and path.exists():
            self._entries, self.last_seq = _parse(read_json(path), path)

    @property
    def sends(self) -> list[tuple[float, int]]:
        return [(ts, v) for ts, v, _ in self._entries]

    def spent_since(self, t: float) -> Wei:
        return Wei(sum(v for ts, v, _ in self._entries if ts > t))

    def record(self, t: float, amount: Wei) -> None:
        """Write first, count second: if the write raises OSError, this send is not in the total."""
        seq = self.last_seq + 1
        entries = [e for e in self._entries if e[0] > t - WINDOW_S] + [(t, amount.value, seq)]
        if self.path is not None:
            write_json(self.path, _document(entries, seq))
        self._entries, self.last_seq = entries, seq

    def clock_note(self, now: float) -> str | None:
        """A readable warning if the timestamps show the clock went backwards, else None."""
        if not self._entries:
            return None
        newest = max(ts for ts, _, _ in self._entries)
        if now < newest:
            return (f"the system clock is {newest - now:.0f}s behind the newest recorded send; daily totals "
                    "will count sends for longer than 24 h until it catches up (stricter, not looser)")
        if any(b[0] < a[0] for a, b in zip(self._entries, self._entries[1:])):
            return "the system clock went backwards between two recorded sends; check the clock"
        return None


def init(path: Path = LEDGER_PATH) -> None:
    """Create an EMPTY ledger. Refuses to overwrite one."""
    if path.exists():
        raise StoreError(f"{path} already exists; not overwriting it")
    write_json(path, _document([], 0))


def _document(entries: list[Entry], last_seq: int) -> dict:
    return {"format": FORMAT, "last_seq": last_seq, "sends": [[ts, str(v), seq] for ts, v, seq in entries]}


def _parse(data: object, path: Path) -> tuple[list[Entry], int]:
    if isinstance(data, dict) and data.get("format") == 1 and set(data) == {"format", "sends"} \
            and isinstance(data["sends"], list):                       # old file: number the entries 1..n
        entries = [(*_entry(e, 2, path), i) for i, e in enumerate(data["sends"], 1)]
        return entries, len(entries)
    if not isinstance(data, dict) or set(data) != {"format", "last_seq", "sends"} or data["format"] != FORMAT \
            or type(data["last_seq"]) is not int or data["last_seq"] < 0 or not isinstance(data["sends"], list):
        raise StoreError(f"{path}: expected {{'format': {FORMAT}, 'last_seq', 'sends': [...]}}")
    entries = []
    for e in data["sends"]:
        ts, v = _entry(e, 3, path)
        if type(e[2]) is not int:
            raise StoreError(f"{path}: bad entry {e!r}")
        entries.append((ts, v, e[2]))
    seqs = [seq for _, _, seq in entries]
    if any(b != a + 1 for a, b in zip(seqs, seqs[1:])) or (seqs and seqs[-1] != data["last_seq"]):
        raise StoreError(f"{path}: send entries are missing or out of order (sequence numbers do not line up)")
    return entries, data["last_seq"]


def _entry(e: object, width: int, path: Path) -> tuple[float, int]:
    ok = isinstance(e, list) and len(e) == width and type(e[0]) in (int, float) and isinstance(e[1], str) \
        and e[1].isdigit()
    if not ok:
        raise StoreError(f"{path}: bad entry {e!r}")
    return float(e[0]), int(e[1], 10)
