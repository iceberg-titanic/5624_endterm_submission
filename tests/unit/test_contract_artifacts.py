"""The app deploys committed contract artifacts (contracts/artifacts/*.json) and never compiles. These checks
fail when a contract source changes without its artifact being rebuilt (python contracts/build_artifact.py)."""

# TUNABLE PARAMETERS
MIN_BYTECODE_BYTES = 1000          # a real PolicyWallet is ~9.6 KB; anything tiny is a broken artifact

import hashlib
import json
from pathlib import Path

import pytest

ROOT = (Path(__file__).resolve().parents[2] / "source")
ARTIFACTS = sorted((ROOT / "contracts" / "artifacts").glob("*.json"))


def test_policy_wallet_artifact_is_shipped():
    assert ROOT / "contracts" / "artifacts" / "PolicyWallet.json" in ARTIFACTS


@pytest.mark.parametrize("path", ARTIFACTS, ids=lambda p: p.stem)
def test_artifact_matches_its_source(path):
    a = json.loads(path.read_text(encoding="utf-8"))
    source = (ROOT / a["source"]).read_text(encoding="utf-8")
    assert hashlib.sha256(source.encode("utf-8")).hexdigest() == a["source_sha256"], (
        f"{a['source']} changed: rebuild with `python contracts/build_artifact.py <solc {a['compiler']['solc']}>`")
    pragma = next(l for l in source.splitlines() if l.startswith("pragma solidity"))
    assert a["compiler"]["solc"] in pragma


@pytest.mark.parametrize("path", ARTIFACTS, ids=lambda p: p.stem)
def test_artifact_bytecode_is_well_formed(path):
    a = json.loads(path.read_text(encoding="utf-8"))
    for key in ("bytecode", "deployedBytecode"):
        code = a[key]
        assert code.startswith("0x") and len(bytes.fromhex(code[2:])) >= MIN_BYTECODE_BYTES


def test_admin_deploys_from_the_shipped_artifact():
    from iceberg_engine import admin
    a = json.loads((ROOT / "contracts" / "artifacts" / "PolicyWallet.json").read_text(encoding="utf-8"))
    assert admin.BYTECODE_SOURCES[0] == "contracts/artifacts/PolicyWallet.json"
    assert admin._bytecode() == a["bytecode"].lower()
