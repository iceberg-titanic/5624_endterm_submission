"""Data initialization CLI for the in-process Transaction Security Module.

    python -m signing init   creates signer_data/rules.json (empty, version 0) and
                            signer_data/sent_log.json (empty) if missing; never overwrites.

The signer is now an in-process TransactionSecurityModule invoked directly by the
deterministic interpreter and UI; there is no standalone localhost server.
"""

import sys

from . import store
from .ledger import LEDGER_PATH, init as init_ledger


def _init() -> int:
    """Create the data files that are missing; leave existing ones alone."""
    made = []
    try:
        lock = store.InstanceLock()
        try:
            if not store.RULES_PATH.exists():
                store.init(store.RULES_PATH)
                made.append(f"{store.RULES_PATH} (no rules yet: every send is allowed until you add a block rule)")
            if not LEDGER_PATH.exists():
                existed = bool(made) or store.RULES_PATH.exists()
                init_ledger(LEDGER_PATH)
                made.append(f"{LEDGER_PATH} (EMPTY: daily totals restart from 0)" if existed else str(LEDGER_PATH))
        finally:
            lock.release()
    except store.StoreError as e:
        print(f"init failed: {e}", file=sys.stderr)
        return 1
    print("created: " + "; ".join(made) if made else "already set up; nothing to do")
    return 0


def main() -> int:
    if sys.argv[1:] == ["init"]:
        return _init()
    print(
        "The standalone localhost signer server has been removed.\n"
        "The TransactionSecurityModule now runs in-process inside the interpreter/UI.\n"
        "Use `python -m signing init` to initialize signer_data/ if needed.",
        file=sys.stderr,
    )
    return 2 if sys.argv[1:] else 0


if __name__ == "__main__":
    sys.exit(main())
