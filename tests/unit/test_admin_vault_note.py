"""Admin shows the note size of the vault a wallet uses: read once per vault (denomination is immutable), and a
failed read is not cached."""

# TUNABLE PARAMETERS
VAULT = "0x4Ad9b8c3e0baf22f4a8e27b521b59aca5d0bca63"

from iceberg_engine import admin


class Err(Exception):
    pass


class Rpc:
    RpcError = Err


class Reader:
    def __init__(self, fail=False):
        self.calls, self.fail = 0, fail

    def read_many(self, to, *reads):
        self.calls += 1
        if self.fail:
            raise Err("down")
        return [(10 ** 16,)]


def test_note_is_read_once_per_vault(monkeypatch):
    monkeypatch.setattr(admin, "_VAULT_NOTES", {})
    r = Reader()
    assert admin._vault_note(r, Rpc, VAULT) == 10 ** 16
    assert admin._vault_note(r, Rpc, VAULT.lower()) == 10 ** 16
    assert r.calls == 1


def test_failed_read_is_retried_next_time(monkeypatch):
    monkeypatch.setattr(admin, "_VAULT_NOTES", {})
    assert admin._vault_note(Reader(fail=True), Rpc, VAULT) is None
    assert admin._vault_note(Reader(), Rpc, VAULT) == 10 ** 16
