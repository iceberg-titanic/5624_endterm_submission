

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT.parent / "src"), str(ROOT)]


def pytest_configure(config):
    config.addinivalue_line("markers", "fork: needs the local anvil mainnet fork (started automatically if anvil is installed)")
