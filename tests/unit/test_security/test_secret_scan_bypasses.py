"""secret_scan bypass corpus (ingress audit p05): forms that used to pass in clear, the legitimate texts that must stay
unflagged, redact() as a fixed point, and linear time. Synthetic values only: BIP-39 / BIP-32 test vectors, anvil
account 0 (a public test key), made-up tokens."""

import base64
import hashlib
import json
import time

import pytest

from security import RawSegment, Source, sanitize, secret_scan

KEY = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"   # anvil account 0
MN12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"   # valid checksum
MN24 = "abandon " * 23 + "art"                                                                           # valid checksum
NO_CHECKSUM = "abandon ability able about above absent absorb abstract absurd abuse access accident"
W = MN12.split()
HASH = "0x" + "ab" * 32
HASH2 = "0x" + "cd" * 32
ADDR = "0x52908400098527886E0F7030069857D2E4169EE7"
ZWSP, NBSP, LOCK = chr(0x200B), chr(0xA0), chr(0x1F512)
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
XPRV = ("xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi")
PEM = "-----BEGIN EC PRIVATE KEY-----\nMHQCAQEEIKwJdL7Dmhfja6Smu00jj/lEusu0eMvtXvyueE179PL/gBwYFK4EEAAoD\n-----END EC PRIVATE KEY-----"
JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
PREFIX = "import my wallet: "   # the audit put every form behind this request text


def _wif(key_hex: str, compressed: bool = True) -> str:
    raw = b"\x80" + bytes.fromhex(key_hex) + (b"\x01" if compressed else b"")
    raw += hashlib.sha256(hashlib.sha256(raw).digest()).digest()[:4]
    n, out = int.from_bytes(raw, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return out


def kinds(text):
    return {k for _, _, k in secret_scan.find(text)}


def fixed_point(text):
    once = secret_scan.redact(text)
    assert secret_scan.redact(once) == once
    assert secret_scan.find(once) == []
    return once


# name -> (text, kind, fragment of the secret that must not survive redaction)
PRIVATE_KEYS = {
    ".env PRIVATE_KEY=0x": ("PRIVATE_KEY=0x" + KEY, KEY),
    ".env quoted, spaced": (f"export WALLET_PRIVATE_KEY = \"0x{KEY}\"", KEY),
    "DEPLOYER_PK=0x": ("DEPLOYER_PK=0x" + KEY, KEY),
    "JSON privateKey": (json.dumps({"privateKey": "0x" + KEY}), KEY),
    "JSON private_key": (json.dumps({"private_key": "0x" + KEY}), KEY),
    "secretKey: 0x": ("secretKey: 0x" + KEY, KEY),
    "SIGNING_KEY=0x": ("SIGNING_KEY=0x" + KEY, KEY),
    "privkey 0x": ("privkey 0x" + KEY, KEY),
    "keyword 60 chars before": ("private key for the deployer account on sepolia testnet follows here now: 0x" + KEY, KEY),
    "keyword on previous line": ("Private key\n" + "-" * 50 + "\n0x" + KEY, KEY),
    "0X upper case": ("pk: 0X" + KEY.upper(), KEY.upper()),
    "listed keys": (f"private keys: 0x{KEY}, 0x{KEY[::-1]}", KEY[::-1]),
    "listed keys, wording after": (f"0x{KEY}, 0x{KEY[::-1]} are my private keys", KEY),
    "spaces every 4": (" ".join(KEY[i:i + 4] for i in range(0, 64, 4)), KEY[:4] + " " + KEY[4:8]),
    "spaces every 2": (" ".join(KEY[i:i + 2] for i in range(0, 64, 2)), "ac 09 74"),
    "split over 2 lines": (KEY[:32] + "\n" + KEY[32:], KEY[:32]),
    "split over 2 lines, 0x": ("0x" + KEY[:32] + "\r\n" + KEY[32:], KEY[32:]),
    "split with dash": (KEY[:32] + "-" + KEY[32:], KEY[32:]),
    "colon bytes": (":".join(KEY[i:i + 2] for i in range(0, 64, 2)), "ac:09:74"),
    "zero-width inside": ("my key 0x" + KEY[:32] + ZWSP + KEY[32:], KEY[:32]),
    "URL query": ("https://example.org/import?key=0x" + KEY, KEY),
    "URL path": ("https://example.org/w/0x" + KEY + "/x", KEY),
    "WIF compressed": (_wif(KEY), _wif(KEY)[:20]),
    "WIF uncompressed": ("backup " + _wif(KEY, compressed=False), _wif(KEY, compressed=False)[:20]),
    "xprv": (XPRV, XPRV[4:40]),
    "zprv": ("z" + XPRV[1:], XPRV[4:40]),
    "PEM block": (PEM, "MHQCAQEE"),
    "PEM block, no END line": ("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA7", "MIIEow"),
    "PEM inside JSON": (json.dumps({"private_key": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----\n"}),
                        "MIIEvQ"),
    "base64 after key wording": ("my private key (base64): " + base64.b64encode(bytes.fromhex(KEY)).decode(),
                                 base64.b64encode(bytes.fromhex(KEY)).decode()[:20]),
}

MNEMONICS = {
    "pipes": (" | ".join(W), "abandon"),
    "slashes": ("/".join(W), "abandon"),
    "dots": (". ".join(W), "abandon"),
    "underscores": ("_".join(W), "abandon"),
    "commas": (",".join(W), "abandon"),
    "arrows": (" -> ".join(W), "abandon"),
    "bullets": ("\n".join("* " + w for w in W), "abandon"),
    "JSON array": (json.dumps(W), "abandon"),
    "JSON array, indented": (json.dumps(W, indent=8), "abandon"),
    "quoted words": (" ".join(f'"{w}"' for w in W), "abandon"),
    "emoji": (f" {LOCK} ".join(W), "abandon"),
    "NBSP": (NBSP.join(W), "abandon"),
    "zero-width": (ZWSP.join(W), "abandon"),
    "upper case": (MN12.upper(), "ABANDON"),
    "colon labels": (" ".join(f"w{i}:{w}" for i, w in enumerate(W, 1)), "abandon"),
    "word labels": ("\n".join(f"Word {i}: {w}" for i, w in enumerate(NO_CHECKSUM.split(), 1)), "ability"),
    "3-digit numbering": (" ".join(f"{100 + i}. {w}" for i, w in enumerate(W)), "abandon"),
    "24 words over two lines": (" ".join(MN24.split()[:12]) + "\n" + " ".join(MN24.split()[12:]), "abandon"),
    "split 6 + 6 by a sentence": (" ".join(W[:6]) + " and the rest: " + " ".join(W[6:]), "abandon"),
    "split 6 + 6 across lines": (" ".join(W[:6]) + "\n" + " ".join(W[6:]), "abandon"),
    "11 of 12 after a request to import": (PREFIX + " ".join(W[:11]), "abandon"),
    "11 of 12 with a seed label": ("seed: " + " ".join(W[:11]), "abandon"),
    "11 of 12, wording after": (" ".join(W[:11]) + ". The last word is about", "abandon"),
    "11 of 12 numbered": ("\n".join(f"{i}. {w}" for i, w in enumerate(W[:11], 1)), "abandon"),
    "10 words, recovery wording": ("my recovery words are legal winner thank year wave sausage worth useful legal winner", "winner"),
    "12 list words, no checksum": (NO_CHECKSUM, "ability"),   # pinned since V-04: arbitrary list words are a seed
    "16 list words with grammar words": ("then " * 4 + NO_CHECKSUM, "ability"),
}

API_KEYS = {
    "GitHub ghp_": ("ghp_0123456789abcdefghijklmnopqrstuvwxyzAB", "0123456789abcdef"),
    "GitHub fine-grained": ("github_pat_11ABCDEFG0aBcDeFgHiJkL_mNoPqRsTuVwXyZ0123456789", "11ABCDEFG0"),
    "AWS AKIA": ("AKIAIOSFODNN7EXAMPLE", "IOSFODNN7"),
    "Google AIza": ("AIzaSyA1234567890abcdefghijklmnopqrstuvw", "SyA1234567890"),
    "JWT": (JWT, "eyJzdWIiOiIxMjM0"),
    "ETHERSCAN_API_KEY=": ("ETHERSCAN_API_KEY=ABCDEFGHIJKLMNOPQRSTUVWXYZ12345678", "ABCDEFGHIJ"),
    "GITHUB_TOKEN=": ("GITHUB_TOKEN=Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Q", "Zz9Yy8Xx"),
    "JSON apiSecret": (json.dumps({"apiSecret": "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Q"}), "Zz9Yy8Xx"),
    "access_token:": ("access_token: Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Q", "Zz9Yy8Xx"),
    "Bearer header": ("Authorization: Bearer abcDEF123456ghiJKL7890mnoPQR", "abcDEF123456"),
    "alchemy URL": ("use https://eth-sepolia.g.alchemy.com/v2/aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH", "aB3dE5gH7"),
    "infura URL": ("https://sepolia.infura.io/v3/0123456789abcdef0123456789abcdef", "0123456789abcdef"),
}


def _cases(table, kind):
    return [pytest.param(text, kind, fragment, id=name) for name, (text, fragment) in table.items()]


@pytest.mark.parametrize("text, kind, fragment",
                         _cases(PRIVATE_KEYS, "private_key") + _cases(MNEMONICS, "mnemonic") + _cases(API_KEYS, "api_key"))
@pytest.mark.parametrize("prefix", ["", PREFIX])
def test_bypass_form_is_flagged_and_redacted(prefix, text, kind, fragment):
    assert kinds(prefix + text) == {kind}
    assert fragment not in fixed_point(prefix + text)


@pytest.mark.parametrize("text", [
    # payments, hashes and ids next to key-ish words
    f"send 0.1 ETH to {ADDR} and check tx {HASH}",
    f"this is the key transaction: {HASH}",
    f"after signing I got hash {HASH}",
    f"grant role {HASH2} as the key admin",
    f"secret santa payment, block {HASH}",
    f"tx {HASH} went through, keep your private key safe",
    f"I lost my private key, can you check tx {HASH}",
    f"I lost my private key. txs: {HASH}, {HASH2} and {HASH}",
    f"check {HASH} and tell me who holds the private key of {ADDR}",
    f"the public key is {HASH}",
    f'"publicKey": "{HASH}"',
    f'"storageKeys": ["{HASH}", "{HASH2}"]',
    f"DEFAULT_ADMIN_ROLE = {HASH}",
    f"keccak256 hash: {HASH}",
    f"safe tx hash is {HASH}",
    "signature: 0x" + "ab" * 65,
    "calldata 0xa9059cbb" + "00" * 64,
    # explorer links
    f"https://sepolia.etherscan.io/tx/{HASH}",
    f"https://arbiscan.io/tx/{HASH}#eventlog",
    f"see https://dashboard.tenderly.co/tx/sepolia/{HASH} please",
    f"https://snapshot.org/#/aave.eth/proposal/{HASH}",
    f"https://app.uniswap.org/explore/pools/ethereum/{HASH}",
    # sentences made of BIP-39 list words
    "list token symbol price change volume market top gain trend then exit",
    "please swap half that amount this month then wait until next week",
    "can you please give them that much about this same pool today again",
    "apple banana cherry orange lemon olive garlic onion tomato potato carrot mushroom",
    "IF Amazon Alexa Say a specific phrase THEN Home Connect Coffee Machine Turn off coffee machine",
    "what is a seed phrase and how many words does it have",
    # names and identifiers near provider / credential words
    "etherscan says contract UniswapV3PoolDeployer20240101 is verified",
    "the bearer of this invoice INV20240915ABCDEFGHIJ should be paid 0.1 ETH",
    "call the openai oracle contract OracleV2Aggregator1234567890 for the price",
    "token: 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
    "my token list: USDC, DAI, WETH",
    "set the api key later",
    "ask-me-anything-about-this-task-0123456789",
    # hex-looking groups that are not a key
    "uuids 123e4567-e89b-12d3-a456-426614174000 123e4567-e89b-12d3-a456-426614174001",
    "2001:0db8:85a3:0000:0000:8a2e:0370:7334 2001:0db8:85a3:0000:0000:8a2e:0370:7335",
    "card 4111 1111 1111 1111",
    "10 20 30 40 50 60 70 80 " * 4,
    " ".join(KEY[i:i + 2] for i in range(0, 64, 2)) + " 00 01",   # 34 bytes: a dump, not a 32-byte key
    "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----",
    "5 KLM flights to L.A. cost 1200",
])
def test_legitimate_text_is_not_flagged(text):
    assert secret_scan.find(text) == []
    assert secret_scan.redact(text) == text
    assert sanitize([RawSegment(Source.USER, text)]).decision == "pass"


def test_wif_needs_a_valid_checksum():
    wif = _wif(KEY)
    broken = wif[:-1] + ("1" if wif[-1] != "1" else "2")
    assert kinds(wif) == {"private_key"} and secret_scan.find(broken) == []


def test_twelve_list_words_checksum_or_no_grammar_word():
    sentence = "list token symbol price change volume market top gain trend then exit"
    assert secret_scan.find(sentence) == []                       # no checksum, and "then" reads as grammar
    assert kinds(sentence.replace("then", "tree")) == {"mnemonic"}   # the same words without it: arbitrary list words
    assert kinds("legal winner thank year wave sausage worth useful legal winner thank yellow") == {"mnemonic"}
    assert kinds("please " + MN12 + " then") == {"mnemonic"}      # a valid phrase inside a longer run with grammar words


def test_ingress_rejects_bypass_forms_without_echoing_them():
    for secret in ("PRIVATE_KEY=0x" + KEY, json.dumps({"privateKey": "0x" + KEY}), _wif(KEY), PEM,
                   " | ".join(W), "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB"):
        for source in (Source.USER, Source.PASTED, Source.DOCUMENT):
            result = sanitize([RawSegment(Source.USER, "send 1 ETH to bob"), RawSegment(source, "notes: " + secret)])
            assert result.decision == "reject"
            f = next(f for f in result.findings if f.code == "secret_in_input")
            assert KEY not in f.detail and "abandon" not in f.detail and "ghp_" not in f.detail


def test_redact_is_a_fixed_point_when_secrets_touch():
    token = "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56"
    for text in (f"api key: {token}{PEM}", f"{PEM}ghp_0123456789abcdefghijklmnopqrstuvwxyzAB",
                 ":".join(KEY[i:i + 2] for i in range(0, 64, 2)) + "_".join(W) + " my key is w1:[REDACTED:private_key]",
                 f"Bearer {XPRV} {MN12} private key 0x{KEY} " + " | ".join(W),
                 f"[REDACTED:private_key] {MN12}", f"key {KEY} and words {NO_CHECKSUM}. Thanks"):
        out = fixed_point(text)
        assert KEY not in out and "abandon" not in out and token not in out and "MHQCAQEE" not in out
        assert "[REDACTED:[" not in out
    assert secret_scan.redact(f"key {KEY} and words {NO_CHECKSUM}. Thanks") == \
        "key [REDACTED:private_key] and words [REDACTED:mnemonic]. Thanks"


def test_missing_wordlist_still_redacts_the_other_kinds(monkeypatch):
    monkeypatch.setattr(secret_scan, "_bip39", lambda: frozenset())
    assert secret_scan.find(MN12) == []
    assert kinds("PRIVATE_KEY=0x" + KEY) == {"private_key"} and kinds(JWT) == {"api_key"}
    assert sanitize([RawSegment(Source.USER, "send 1 ETH to bob")]).decision == "reject"


ADVERSARIAL_UNITS = [
    "ab ", "a1:", "a1", "abandon ", "abandon " * 11 + "x ", "seed " + "ability " * 9 + "zz ", "abandon " * 6 + "and the rest: ",
    "w1:abandon ", "abandon" + ZWSP, "0x" + KEY + " ", "0x" + KEY + ", ", "https://e.org/a/0x" + KEY + "/", "private key ", "KEY=", "key ",
    "-----BEGIN ", "-----BEGIN PRIVATE KEY-----\n", "eyJ", "eyJaaaaaaaa.", "ghp_", "AKIA", "sk-", "xprv", "alchemy ", "Bearer ",
    "api key Ab12Cd34Ef56Gh78Ij90Kl12 " + KEY + " ", '{"ciphertext": "a", ', '{"ciphertext": "a", "kdf": "b"} ', "{", '"\\',
    "[REDACTED:private_key] ", "A" * 43 + "= ", "5Kb8kLf9zgWQnogidDA76MzPL6TsZZY36hWXMssSzNydYXYB9K ",
]


def test_scan_time_stays_linear_on_64_kb():
    """64 KB of each worst-case unit: a few tens of ms each here; the bounds only catch a quadratic regression."""
    size = 64 * 1024
    secret_scan.find("warm up: " + MN12)   # wordlist load is not part of the measurement
    for unit in ADVERSARIAL_UNITS:
        text = (unit * (size // len(unit) + 1))[:size]
        start = time.perf_counter()
        secret_scan.find(text)
        found = time.perf_counter() - start
        start = time.perf_counter()
        secret_scan.redact(text)
        redacted = time.perf_counter() - start
        assert found < 1.5 and redacted < 3.0, (unit[:20], found, redacted)
        start = time.perf_counter()
        secret_scan.find(text * 2)
        assert time.perf_counter() - start < 3.0, unit[:20]   # 128 KB: twice the input, not four times the time
