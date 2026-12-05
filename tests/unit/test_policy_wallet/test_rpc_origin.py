"""Where the RPC comes from, and what the admin panel's Reset falls back to (it deletes only the account's own file)."""

import json

import pytest

from policy_wallet import config

ACCOUNT = "0x" + "ab" * 20


@pytest.fixture
def root(tmp_path, monkeypatch):
    monkeypatch.setenv("ICEBERG_SESSION_ROOT", str(tmp_path))
    monkeypatch.delenv("POLICY_WALLET_RPC_URL", raising=False)
    monkeypatch.setattr(config, "rpc_scope", lambda: ACCOUNT)
    return tmp_path


def _shared(root, url):
    (root / config.RPC_FILE).write_text(json.dumps({"url": url}), encoding="utf-8")


def test_nothing_set_is_the_local_handler(root):
    assert (config.rpc_origin(), config.rpc_origin_after_reset()) == ("default", "default")


def test_own_choice_resets_to_the_env_var_not_the_local_handler(root, monkeypatch):
    monkeypatch.setenv("POLICY_WALLET_RPC_URL", "https://env.example")
    config.save_rpc_url("https://own.example")
    assert (config.rpc_origin(), config.rpc_origin_after_reset()) == ("own", "env")
    config.save_rpc_url(None)
    assert config.rpc_origin() == "env" and config.rpc_url() == "https://env.example"


def test_the_shared_file_survives_a_logged_in_reset(root):
    _shared(root, "https://shared.example")
    assert config.rpc_origin() == "shared"
    config.save_rpc_url("https://own.example")
    assert config.rpc_origin_after_reset() == "shared"
    config.save_rpc_url(None)
    assert config.rpc_origin() == "shared" and (root / config.RPC_FILE).exists()


def test_logged_out_reset_deletes_the_shared_file(root, monkeypatch):
    monkeypatch.setattr(config, "rpc_scope", lambda: None)
    _shared(root, "https://shared.example")
    assert (config.rpc_origin(), config.rpc_origin_after_reset()) == ("shared", "default")
    config.save_rpc_url(None)
    assert config.rpc_origin() == "default"
