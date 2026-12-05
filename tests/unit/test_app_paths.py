# TUNABLE PARAMETERS
SUBPROCESS_TIMEOUT_S = 120

"""app_paths: a checkout keeps every path in the repo; an installed app reads shipped files from the app root and
writes only under the data root."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import app_paths

REPO = (Path(__file__).resolve().parent.parent.parent / "source")
SRC = REPO / "src"

# Module constants are computed at import, so the env case runs in a fresh interpreter.
PROBE = r"""
import json, agent.runlog, llm.client, agent.wallet_stub, signing.ledger, signing.store, policy_wallet.config
import policy_wallet.assets, iceberg_engine.admin, iceberg_engine.chain_details, iceberg_engine.gmail, llm.cloud
import security.prompt_guard
print(json.dumps({
    "runs": str(agent.runlog.RUNS_DIR), "serve_log": str(llm.client.SERVE_LOG_DIR),
    "rules": str(signing.store.RULES_PATH), "lock": str(signing.store.LOCK_PATH), "ledger": str(signing.ledger.LEDGER_PATH),
    "session": str(policy_wallet.config.root()), "book": str(agent.wallet_stub.ADDRESS_BOOK_PATH),
    "wallet": str(policy_wallet.config.REPO_ROOT), "assets": str(policy_wallet.assets._DIR),
    "admin": str(iceberg_engine.admin.REPO_ROOT), "builds": str(iceberg_engine.chain_details.BUILDS[0]),
    "gmail_app": str(iceberg_engine.gmail.REPO_ROOT), "gmail_data": str(iceberg_engine.gmail.DATA_ROOT),
    "device": str(llm.cloud.DEVICE_SCRIPT), "guard": str(security.prompt_guard.MODEL_DIR),
}))
"""

WRITES = ("runs", "serve_log", "rules", "lock", "ledger", "session", "gmail_data")
READS = ("book", "wallet", "assets", "admin", "builds", "gmail_app", "device")


def _probe(env_extra: dict[str, str]) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in (app_paths.ENV_APP_ROOT, app_paths.ENV_DATA_DIR, "ICEBERG_SESSION_ROOT")}
    env.update(env_extra)
    out = subprocess.run([sys.executable, "-c", PROBE], cwd=SRC, env=env, capture_output=True, text=True,
                         timeout=SUBPROCESS_TIMEOUT_S)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_checkout_keeps_everything_in_the_repo(monkeypatch):
    monkeypatch.delenv(app_paths.ENV_APP_ROOT, raising=False)
    monkeypatch.delenv(app_paths.ENV_DATA_DIR, raising=False)
    assert app_paths.app_root() == REPO
    assert app_paths.data_root() == REPO
    assert not app_paths.installed()


def test_installed_writes_only_to_the_data_dir(tmp_path):
    data = tmp_path / "data"
    got = _probe({app_paths.ENV_APP_ROOT: str(REPO), app_paths.ENV_DATA_DIR: str(data)})
    for key in WRITES:
        assert Path(got[key]).is_relative_to(data), (key, got[key])
    for key in READS:
        assert Path(got[key]).is_relative_to(REPO), (key, got[key])
    assert Path(got["book"]).is_file()      # the shipped address book is still found


def test_checkout_probe_matches_old_paths():
    got = _probe({})
    assert Path(got["runs"]) == REPO / "runs"
    assert Path(got["rules"]) == REPO / "signer_data" / "rules.json"
    assert Path(got["ledger"]) == REPO / "signer_data" / "sent_log.json"
    assert Path(got["session"]) == REPO / "signer_data" / "policy_wallet"
    assert Path(got["guard"]) == REPO / "models" / "Llama-Prompt-Guard-2-86M"


def test_relative_root_is_refused(monkeypatch):
    monkeypatch.setenv(app_paths.ENV_DATA_DIR, "relative/dir")
    with pytest.raises(RuntimeError, match="absolute"):
        app_paths.data_root()


def test_model_prefers_the_data_dir_copy(monkeypatch, tmp_path):
    app, data = tmp_path / "app", tmp_path / "data"
    (app / "models" / "m").mkdir(parents=True)
    monkeypatch.setenv(app_paths.ENV_APP_ROOT, str(app))
    monkeypatch.setenv(app_paths.ENV_DATA_DIR, str(data))
    assert app_paths.model("m") == app / "models" / "m"          # full installer: shipped copy
    (data / "models" / "m").mkdir(parents=True)
    assert app_paths.model("m") == data / "models" / "m"         # small installer: downloaded pack


def test_node_bin_uses_the_bundled_node(monkeypatch, tmp_path):
    node = tmp_path / "node.exe"
    monkeypatch.setenv(app_paths.ENV_NODE_BIN, str(node))
    assert app_paths.node_bin() is None                           # set but missing: no silent fallback to PATH
    node.write_bytes(b"")
    assert app_paths.node_bin() == str(node)
