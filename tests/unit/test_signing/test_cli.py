"""Tests for signing/__main__.py (CLI init, main).

Scenario ids (CLI1, CLI2, ...) refer to notes/cli_scenarios.md.
"""

import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from signing.__main__ import _init, main
from signing import store
from signing.ledger import LEDGER_PATH, init as init_ledger


# ---- main --------------------------------------------------------------------------

def test_main_no_args():
    """CLI1: no args prints usage and returns 0 (empty argv is falsy)."""
    with patch.object(sys, "argv", ["signing"]):
        result = main()
    assert result == 0


def test_main_unknown_command():
    """CLI2: unknown command prints usage and returns 2."""
    with patch.object(sys, "argv", ["signing", "unknown"]):
        result = main()
    assert result == 2


def test_main_init_command():
    """CLI3: init command triggers _init."""
    with patch.object(sys, "argv", ["signing", "init"]):
        with patch("signing.__main__._init") as mock_init:
            mock_init.return_value = 0
            result = main()
    assert result == 0


# ---- _init --------------------------------------------------------------------------

def test_init_creates_missing_files():
    """CLI4: _init creates missing data files."""
    with patch("signing.__main__.store.InstanceLock") as mock_lock_cls:
        mock_lock = mock_lock_cls.return_value
        mock_lock.release = lambda: None

        # Patch store.init and ledger.init to use temp paths
        import signing.store as store_mod
        import signing.ledger as ledger_mod
        from signing.__main__ import store as main_store, LEDGER_PATH as main_ledger

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_rules = Path(tmpdir) / "rules.json"
            tmp_ledger = Path(tmpdir) / "sent_log.json"

            # Patch at the module level where __main__ imported them
            main_store.RULES_PATH = tmp_rules
            # LEDGER_PATH is imported directly, need to patch in __main__ namespace
            import signing.__main__ as main_mod
            main_mod.LEDGER_PATH = tmp_ledger

            try:
                result = _init()
                assert result == 0
                assert tmp_rules.exists()
                assert tmp_ledger.exists()
            finally:
                main_store.RULES_PATH = store.RULES_PATH
                main_mod.LEDGER_PATH = LEDGER_PATH


def test_init_noop_when_exists():
    """CLI5: _init does nothing when files already exist."""
    with patch("signing.__main__.store.InstanceLock") as mock_lock_cls:
        mock_lock = mock_lock_cls.return_value
        mock_lock.release = lambda: None

        import signing.store as store_mod
        import signing.ledger as ledger_mod
        import signing.__main__ as main_mod

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_rules = Path(tmpdir) / "rules.json"
            tmp_ledger = Path(tmpdir) / "sent_log.json"

            # Create both files first
            store_mod.RULES_PATH = tmp_rules
            main_mod.LEDGER_PATH = tmp_ledger

            store.init(tmp_rules)
            init_ledger(tmp_ledger)

            try:
                # Capture stdout
                from io import StringIO
                import sys
                old_stdout = sys.stdout
                sys.stdout = StringIO()

                try:
                    result = _init()
                    assert result == 0
                    output = sys.stdout.getvalue()
                    assert "nothing to do" in output.lower() or "already set up" in output.lower()
                finally:
                    sys.stdout = old_stdout
            finally:
                store_mod.RULES_PATH = store.RULES_PATH
                main_mod.LEDGER_PATH = LEDGER_PATH


def test_init_handles_store_error():
    """CLI6: StoreError prints error and returns 1."""
    with patch("signing.__main__.store.InstanceLock") as mock_lock_cls:
        mock_lock = mock_lock_cls.return_value
        mock_lock.release = lambda: None

        import signing.store as store_mod
        import signing.ledger as ledger_mod

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_rules = Path(tmpdir) / "rules.json"
            tmp_ledger = Path(tmpdir) / "sent_log.json"

            store_mod.RULES_PATH = tmp_rules
            ledger_mod.LEDGER_PATH = tmp_ledger

            # Make init raise StoreError
            original_init = store_mod.init
            store_mod.init = lambda path: (_ for _ in ()).throw(store_mod.StoreError("lock failed"))

            try:
                import sys
                from io import StringIO
                old_stderr = sys.stderr
                sys.stderr = StringIO()

                try:
                    result = _init()
                    assert result == 1
                    error_output = sys.stderr.getvalue()
                    assert "failed" in error_output.lower()
                finally:
                    sys.stderr = old_stderr

                store_mod.init = original_init
            finally:
                store_mod.RULES_PATH = store.RULES_PATH
                ledger_mod.LEDGER_PATH = LEDGER_PATH