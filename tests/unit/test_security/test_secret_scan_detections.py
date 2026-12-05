"""secret_scan: numbered seed phrases, trailing key wording, API keys, keystore JSON, wordlist fail-closed,
and the payment-text cases that must stay unflagged. All values are fake."""

import json

import pytest

from security import RawSegment, Source, sanitize, secret_scan

KEY = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"   # a well-known test key, not a real wallet
TX = "0x" + "ab" * 32
ADDR = "0x" + "52908400098527886e0f7030069857d2e4169ee7"
WORDS = "abandon ability able about above absent absorb abstract absurd abuse access accident".split()
FAKE_ALCHEMY = "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56"
FAKE_INFURA = "0123456789abcdef0123456789abcdef"
KEYSTORE = {
    "version": 3, "id": "00000000-0000-0000-0000-000000000000", "address": "1" * 40,
    "crypto": {"cipher": "aes-128-ctr", "ciphertext": "ab" * 32, "cipherparams": {"iv": "00" * 16},
               "kdf": "scrypt", "kdfparams": {"dklen": 32, "n": 8192, "p": 1, "r": 8, "salt": "00" * 32},
               "mac": "cd" * 32},
}


def kinds(text):
    return {k for _, _, k in secret_scan.find(text)}


def fixed_point(text):
    once = secret_scan.redact(text)
    assert secret_scan.redact(once) == once
    return once


@pytest.mark.parametrize("text", [
    " ".join(f"{i}. {w}" for i, w in enumerate(WORDS, 1)),
    "\n".join(f"{i}) {w}" for i, w in enumerate(WORDS, 1)),
    " ".join(f"{i} {w}" for i, w in enumerate(WORDS, 1)),
    "my seed:\n" + "\n".join(f"{i}.\t{w}" for i, w in enumerate(WORDS * 2, 1)),   # 24 words, two-digit numbers
])
def test_numbered_mnemonic_is_flagged(text):
    assert kinds(text) == {"mnemonic"}
    assert "abandon" not in fixed_point(text) and "accident" not in fixed_point(text)


@pytest.mark.parametrize("text", [
    f"0x{KEY} is my private key",
    f"0x{KEY} - my seed",
    f"0x{KEY} — my secret key",
    f"0x{KEY} (signing key)",
    f"{KEY} — my seed/secret key",
    f"seed: 0x{KEY}",
])
def test_key_with_trailing_or_leading_keyword_is_flagged(text):
    assert kinds(text) == {"private_key"}
    assert KEY not in fixed_point(text)


@pytest.mark.parametrize("text, secret", [
    ("sk-or-v1-" + "a1" * 32, "a1" * 32),
    ("use sk-proj-AbCdEf1234567890GhIjKl for the planner", "AbCdEf1234567890GhIjKl"),
    ("OPENAI=sk-AbCdEf1234567890GhIjKlMn", "AbCdEf1234567890GhIjKlMn"),
    (f"my alchemy key is {FAKE_ALCHEMY}", FAKE_ALCHEMY),
    (f"https://eth-mainnet.g.alchemy.com/v2/{FAKE_ALCHEMY}", FAKE_ALCHEMY),
    (f"infura project id: {FAKE_INFURA}", FAKE_INFURA),
    ("API key = Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2", "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2"),
])
def test_api_keys_are_flagged(text, secret):
    assert kinds(text) == {"api_key"}
    assert secret not in fixed_point(text)


def test_keystore_json_is_flagged_as_keystore():
    for text in (json.dumps(KEYSTORE), json.dumps(KEYSTORE, indent=2), str(KEYSTORE),
                 json.dumps(KEYSTORE)[:-40]):   # pretty-printed, Python repr, truncated paste
        assert kinds(text) == {"keystore"}, text
        out = fixed_point(text)
        assert "cd" * 32 not in out and "ab" * 32 not in out


def test_keystore_ciphertext_that_is_not_64_hex_is_still_flagged():
    store = json.loads(json.dumps(KEYSTORE))
    store["crypto"]["ciphertext"] = "ab" * 20
    store["crypto"]["mac"] = "cd" * 20
    assert kinds("here is my wallet file " + json.dumps(store)) == {"keystore"}


@pytest.mark.parametrize("text", [
    f"send 0.1 ETH to {ADDR} tx {TX}",
    f"tx {TX}, keep your private key safe",
    f"tx {TX} is confirmed",
    "0x" + KEY,                                                  # deliberate: bare 0x+64-hex reads as a tx hash
    f"my infura dashboard shows {ADDR}",
    f"alchemy says tx {TX} is pending",
    "where do I put my api key?",
    "the alchemy docs are at https://docs.alchemy.com/reference/api-overview",
    "sk-learn is a library",
    "I have 2 apples and 3 bananas, pay 1 ETH for 12 items",
    'the config has {"ciphertext": "hello"} only',
    "the mac address: aa:bb:cc",
])
def test_normal_text_is_not_flagged(text):
    assert secret_scan.find(text) == []


def test_ingress_rejects_new_kinds_without_echoing_them():
    for secret, word in [("sk-or-v1-" + "a1" * 32, "an API key"), (json.dumps(KEYSTORE), "a wallet keystore file"),
                         (" ".join(f"{i}. {w}" for i, w in enumerate(WORDS, 1)), "a seed phrase")]:
        result = sanitize([RawSegment(Source.USER, "send 1 ETH to bob"), RawSegment(Source.PASTED, secret)])
        assert result.decision == "reject"
        f = next(f for f in result.findings if f.code == "secret_in_input")
        assert word in f.detail and "a1a1" not in f.detail and "abandon" not in f.detail


def test_missing_wordlist_fails_closed_at_ingress(monkeypatch, caplog):
    monkeypatch.setattr(secret_scan, "_bip39", lambda: frozenset())
    result = sanitize([RawSegment(Source.USER, "send 1 ETH to bob")])
    assert result.decision == "reject"
    assert any(f.code == "secret_scan_unavailable" for f in result.findings)
    assert secret_scan.redact(f"key {KEY}") == "key [REDACTED:private_key]"   # logs still redact keys


def test_missing_wordlist_is_logged(monkeypatch, caplog):
    import importlib.resources as resources

    def boom(_):
        raise ModuleNotFoundError("eth_account.hdaccount")

    secret_scan._bip39.cache_clear()
    monkeypatch.setattr(resources, "files", boom)
    try:
        with caplog.at_level("ERROR", logger=secret_scan.__name__):
            assert secret_scan._bip39() == frozenset()
        assert "BIP-39 wordlist not found" in caplog.text
    finally:
        monkeypatch.undo()
        secret_scan._bip39.cache_clear()
    assert len(secret_scan._bip39()) == 2048
