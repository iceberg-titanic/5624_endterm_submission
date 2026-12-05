"""Health check of the signer's data files, for the UI to run at start and after every prompt.

    problems()  -> [] when rules.json and sent_log.json are present and valid, else one readable line each.

Read-only and separate from the signer process: the running signer keeps enforcing the rules it already holds
in memory, so a problem here means "the next start would refuse" (or a file was damaged behind its back), not
that enforcement has changed. The signer writes both files with an atomic replace, so a read never sees half a
file; on Windows the replace can make a read fail for a moment, so a failed read is retried once.
"""

# TUNABLE PARAMETERS
RETRY_DELAY_S = 0.2

import time

from . import store
from .ledger import LEDGER_PATH, Ledger


def problems(rules_path=store.RULES_PATH, ledger_path=LEDGER_PATH, now: float | None = None) -> list[str]:
    out = []
    for attempt in (1, 2):
        out = _check(rules_path, ledger_path, time.time() if now is None else now)
        if not any("cannot read" in line for line in out) or attempt == 2:
            break
        time.sleep(RETRY_DELAY_S)
    return out


def _check(rules_path, ledger_path, now: float) -> list[str]:
    out = []
    try:
        store.load(rules_path, must_exist=True)
    except store.StoreError as e:
        out.append(f"{rules_path.name}: {e}")
    if not ledger_path.exists():
        out.append(f"{ledger_path.name} is missing: the daily totals are gone. Run `python -m signing init` "
                   "to recreate it EMPTY (totals restart from 0).")
    else:
        try:
            note = Ledger(ledger_path).clock_note(now)
        except store.StoreError as e:
            out.append(f"{ledger_path.name}: {e}")
        else:
            if note:
                out.append(f"{ledger_path.name}: {note}")
    return out
