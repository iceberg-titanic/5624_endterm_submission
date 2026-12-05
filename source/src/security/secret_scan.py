# TUNABLE PARAMETERS
TIER = 5
MIN_MNEMONIC_WORDS = 12        # shortest BIP-39 phrase; a run this long is a seed unless it reads as a sentence (see below)
MNEMONIC_SIZES = (12, 15, 18, 21, 24)   # BIP-39 phrase lengths (the checksum is defined for these only)
MNEMONIC_BARE_RUN_WORDS = 16   # a run this long is a seed whatever it reads like (fixture prose, 6.9M chars: longest run is 9)
MNEMONIC_PARTIAL_WORDS = 10    # a run this long is a seed when seed wording is near or the words are delimiter-separated
# A 12..15 word run with no valid checksum, no seed wording and no delimiters is left alone when it holds one of these:
# list words that are grammar, so the run reads as a sentence ("list token symbol price ... trend then exit").
MNEMONIC_GRAMMAR_WORDS = frozenset({
    "again", "all", "almost", "already", "also", "any", "because", "before", "between", "can", "during", "either", "have",
    "into", "just", "more", "much", "must", "never", "now", "often", "once", "only", "other", "please", "same", "since",
    "still", "such", "that", "then", "there", "they", "this", "until", "very", "what", "when", "where", "will", "you"})
MNEMONIC_GAP_CHARS = 24        # most non-letter characters between two words of one run (numbering, quotes, indentation)
MNEMONIC_CONTEXT_CHARS = 64    # how far before / after a run seed wording counts
MNEMONIC_BRIDGE_CHARS = 48     # two runs this close are also tried as one phrase split by a sentence (checksum required)
MNEMONIC_STRUCTURED_SHARE = 0.8   # share of gaps that must be delimiters (not plain spaces / commas) for a "delimited" run
KEY_CONTEXT_CHARS = 48         # how far before a 0x-prefixed 64-hex token a single key word ("key", "pk", "secret") counts
KEY_FAR_CONTEXT_CHARS = 160    # how far before it an explicit phrase ("private key", "privkey", "secretKey") counts
URL_CONTEXT_CHARS = 300        # how far back the start of the URL around a 0x-prefixed token is looked for
FLAG_HEX64_IN_URL = True       # a 0x+64-hex in a URL is a key unless the URL names a hash (URL_HASH_LABELS); False: by wording only
HEX_GROUP_SIZES = (2, 4, 8, 16, 32)   # group sizes of a key written in pieces ("ac09 74be ..", "ac:09:..", two 32-hex lines)
HEX_SEP_CHARS = 6              # longest separator between two such groups
API_KEY_CONTEXT_CHARS = 40     # how far after an "api key" / "alchemy" / "infura" keyword its key may start
API_KEY_MIN_CHARS = 20         # shortest token read as a keyword-introduced API key (Alchemy keys / Infura ids are 32)
SK_KEY_MIN_CHARS = 20          # shortest body after "sk-" read as an OpenAI / OpenRouter / Anthropic-style key
PREFIX_KEY_MIN_CHARS = 30      # shortest body after "ghp_" / "github_pat_" / "AIza" read as a token
XPRV_MIN_CHARS = 60            # shortest base58 body after "xprv" read as an extended private key (a full one is 107)
REDACTION = "[REDACTED:{kind}]"
REDACT_MAX_PASSES = 6          # redact() rescans its own output until nothing is found; this only bounds a pathological input
# One key word within KEY_CONTEXT_CHARS before a 0x token makes it a private key ...
KEY_WORDS = frozenset({"private", "priv", "secret", "signing", "pk", "sk", "privkey", "key", "seed",
                       "privatekey", "secretkey", "signingkey"})
# ... an explicit one counts within KEY_FAR_CONTEXT_CHARS: these, or a KEY_QUALIFIERS word directly followed by "key".
KEY_COMPOUNDS = frozenset({"privkey", "privatekey", "secretkey", "signingkey"})
KEY_QUALIFIERS = frozenset({"private", "priv", "secret", "signing"})
KEY_NEGATORS = frozenset({"public", "pub", "storage", "slot", "verification", "verifying", "viewing"})   # "<word> key" is no secret
# The word right before a 0x token names what it is; these name a hash / id, so key wording further back does not apply.
HASH_LABELS = frozenset({
    "tx", "txn", "txid", "txhash", "transaction", "transactions", "hash", "hashes", "blockhash", "block", "role", "topic",
    "topics", "slot", "root", "digest", "salt", "proof", "leaf", "namehash", "bytes", "sha", "keccak", "checksum",
    "commitment", "nullifier", "event", "log", "logs", "receipt", "uid", "calldata", "merkle", "pubkey", "public"})
LABEL_FILLERS = frozenset({"is", "was", "are", "of", "id", "no", "number", "with", "at"})   # skipped when reading that label
# Any of these anywhere in a URL before the token (also any "...scan" host) marks the token as a hash / id.
URL_HASH_LABELS = HASH_LABELS | frozenset({
    "proposal", "proposals", "pool", "pools", "msg", "message", "messages", "attestation", "schema", "op", "userop",
    "order", "orders", "batch", "explorer", "blockscout", "tenderly", "snapshot", "search"})

"""Secret detection for ingress (tier 5) and for anything written to disk (runlog).

Kinds:
  private_key  - a bare 64-hex token;
               - a 0x-prefixed one with key wording before it ("pk: 0x..", "PRIVATE_KEY=0x..", {"privateKey": "0x.."};
                 identifiers are split at "_" and camelCase) or right after it ("0x.. is my private key"), or inside a URL
                 that does not name a hash. A 0x-prefixed 64-hex token alone is NOT flagged (the usual form of a
                 transaction hash / storage slot), nor is one whose own label names a hash ("the key transaction: 0x..",
                 "role 0x.. as the key admin");
               - 64 hex digits written in equal pieces ("ac09 74be ..", "ac:09:..", two 32-hex lines);
               - a WIF key (base58check verified), an xprv/yprv/zprv/tprv extended key, a PEM private-key block,
                 the base64 of 32 bytes after key wording.
  mnemonic     a run of BIP-39 English words (eth_account's local copy) separated by anything but letters (spaces,
               numbering, "|", "/", "_", quotes, bullets, emoji, NBSP, zero-width):
               - MNEMONIC_BARE_RUN_WORDS or more;
               - MIN_MNEMONIC_WORDS or more holding a checksum-valid phrase, or holding no grammar word
                 (MNEMONIC_GRAMMAR_WORDS: a 12-word sentence of list words is not a seed, 12 arbitrary list words are);
               - MNEMONIC_PARTIAL_WORDS or more with seed wording near, or delimiter-separated (11 of 12 words);
               - two close runs that join into a checksum-valid phrase (a phrase split by a sentence).
  api_key      "sk-..." keys, tokens with a fixed prefix (ghp_, github_pat_, AKIA, AIza, JWT, xox?-, glpat-), the value
               of a NAME_KEY / NAME_SECRET / NAME_TOKEN assignment, or a long letters+digits token shortly after an
               explicit keyword ("api key", "access token"). A provider name ("alchemy", "etherscan") or "bearer" only
               counts when the token is attached to it (same URL, "Bearer <token>", or a key/id/token word in between).
  keystore     a Web3 keystore JSON object ("ciphertext" plus "kdf"/"kdfparams"/"cipherparams"/"mac").

Not covered (raw text only): encoded secrets (base64 / hex / rot13 of a phrase, a key as a decimal number or in
fullwidth digits - the confusables tier rejects those at ingress), other BIP-39 languages, word prefixes, typo'd or
filler-interleaved phrases, passwords.

If the BIP-39 list cannot be loaded, mnemonic detection cannot work: this is logged as an error, and run() (ingress)
rejects every input instead of letting seed phrases through. redact() keeps redacting the other kinds.

Detection only; never sends anything anywhere. Findings never echo the secret.
"""

import base64
import binascii
import hashlib
import logging
import re
from bisect import bisect_left, bisect_right
from functools import cache

_log = logging.getLogger(__name__)

_INVISIBLE = "\u00a0\u200b\u200c\u200d\u2060\ufeff"   # NBSP and zero-width characters used as separators
_HEX64 = re.compile(r"(0[xX])?([0-9a-fA-F]{64})")
_HEX_ONLY = re.compile(r"[0-9a-fA-F]+")
_ALNUM_TOKEN = re.compile(r"[0-9A-Za-z]+")
_HEX_SEP = re.compile(r"[ \t%s]*(?:[:\-_.,|]|\r?\n)?[ \t%s]*" % (_INVISIBLE, _INVISIBLE))
_LIST_SEP = re.compile(r"""[\s,;|/&"'\[\]]{0,8}(?:(?:and|or)\s{1,3})?["']?""")   # between two 0x tokens of one list
# Identifier pieces: "PRIVATE_KEY" -> PRIVATE, KEY; "privateKey" -> private, Key; "DEPLOYER_PK" -> DEPLOYER, PK.
_SEGMENT = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
# Key wording right after a 0x token: "0x.. is my private key", "0x.. - my seed", "0x.. (signing key)". Anchored at the
# token so ordinary text further on ("tx 0x.., keep your private key safe") does not count.
_TRAILING_KEY = re.compile(
    r"(?i)[ \t\"'`)\]]*(?:[-\u2013\u2014:=,(|]+[ \t]*)?(?:(?:is|was|are|as)[ \t]+)?"
    r"(?:(?:my|the|your|our|his|her|their|a|an|this|that|wallet|account|metamask|eth|ethereum|old|new)[ \t]+)*"
    r"(?:private|priv|secret|signing|seed|privkey|pk|key)\b")
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_VALUE = {c: i for i, c in enumerate(_B58)}
_WIF = re.compile(r"(?<![0-9A-Za-z])[5KL9c][%s]{50,51}(?![0-9A-Za-z])" % _B58)
_XPRV = re.compile(r"(?<![0-9A-Za-z])[xyztuvYZUV]prv[%s]{%d,}" % (_B58, XPRV_MIN_CHARS))
_PEM_BEGIN = re.compile(r"-----BEGIN (?:[A-Z0-9]+ ){0,4}PRIVATE KEY(?: BLOCK)?-----")
_PEM_END = re.compile(r"-----END (?:[A-Z0-9]+ ){0,4}PRIVATE KEY(?: BLOCK)?-----")
_B64_KEY = re.compile(r"(?<![A-Za-z0-9+/=_-])(?:[A-Za-z0-9+/]{43}=|[A-Za-z0-9_-]{43}=?)(?![A-Za-z0-9+/=_-])")
_WORD = re.compile(r"[A-Za-z]+")
_ASCII_ALNUM = re.compile(r"[0-9A-Za-z]")
_PLAIN_GAP = re.compile(r"[ \r\n]*[,;]?[ \r\n]*")   # how words follow each other in a sentence or a comma list
_SEED_WORDS = re.compile(
    r"(?i)seed|mnemonic|recover|restor|phrase|secret|bip[ -]?39|back[ -]?up"
    r"|(?<![a-z])(?:words?|import(?:ing|ed|s)?)(?![a-z])")
_SK_KEY = re.compile(r"(?<![\w-])sk-[A-Za-z0-9_-]{%d,}" % SK_KEY_MIN_CHARS)
_PREFIX_KEY = re.compile(
    r"(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{%(n)d,}|github_pat_[A-Za-z0-9_]{%(n)d,}|AIza[0-9A-Za-z_-]{%(n)d,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Za-z])"
    r"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r"|xox[abeoprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})"
    % {"n": PREFIX_KEY_MIN_CHARS})
# group 1: explicit credential wording; group 2: "bearer"; group 3: a provider name (see _api_keys).
_API_KEYWORD = re.compile(
    r"(?i)(?<!REDACTED:)(?<![A-Za-z0-9])(?:(api[ _-]?keys?|apikey|api[ _-]?token|access[ _-]?token|auth[ _-]?token)"
    r"|(bearer)|(alchemy|infura|quicknode|etherscan|openrouter|openai|anthropic))(?![A-Za-z0-9])")
_CREDENTIAL_WORD = re.compile(r"(?i)(?<![a-z])(?:keys?|tokens?|secret|id|credentials?)(?![a-z])")
# NAME_KEY=value, "apiSecret": "value", ACCESS_TOKEN: value ("token" only as part of a longer name: "token: X" names a coin).
_ASSIGN = re.compile(r"""(?i)(?:key|secret|(?<=[a-z0-9_.\-])token)s?["']?[ \t]{0,2}(?:=>|[:=])[ \t]{0,2}["'`]?""")
# A key-like token; a 0x-hex value (address, tx hash) is never read as an API key.
_API_TOKEN = re.compile(r"(?<![\w-])(?!0[xX][0-9a-fA-F]+(?![\w-]))[A-Za-z0-9_-]{%d,}(?![\w-])" % API_KEY_MIN_CHARS)
_KEYSTORE_FIELD = re.compile(r"""(?i)(["'])(ciphertext|cipherparams|kdfparams|kdf|mac)\1\s*:""")
_MARKER = "[REDACTED:"

Span = tuple[int, int, str]


@cache
def _bip39() -> frozenset[str]:
    try:
        from importlib.resources import files
        text = files("eth_account.hdaccount").joinpath("wordlist/english.txt").read_text(encoding="utf-8")
    except Exception:  # noqa: BLE001 - package layout changed
        _log.error("secret_scan: BIP-39 wordlist not found; seed phrases cannot be detected, ingress rejects all input")
        return frozenset()
    words = frozenset(w.strip() for w in text.split() if w.strip())
    if len(words) != 2048:
        _log.error("secret_scan: BIP-39 wordlist has %d words, not 2048; ingress rejects all input", len(words))
        return frozenset()
    return words


@cache
def _word_index(words: frozenset[str]) -> dict[str, int]:
    """word -> its 11-bit value. The English list is alphabetical, so the value is the rank."""
    return {w: i for i, w in enumerate(sorted(words))}


def find(text: str) -> list[Span]:
    """(start, end, kind) for every secret-looking span, in order."""
    if not isinstance(text, str) or not text:
        return []
    mnemonics = _mnemonics(text)
    firm = _merged([(a, b, "private_key") for a, b in _encoded_keys(text)])   # WIF / xprv / PEM: win over api_key
    in_firm = _overlap_test(firm)
    api = [s for s in _api_keys(text) if not in_firm(s)]
    in_api = _overlap_test(api)
    hexes = [(a, b, "private_key") for a, b in _hex_keys(text, mnemonics) + _b64_keys(text)]
    out = [s for s in hexes if not in_api(s) and not in_firm(s)]   # "api key: <64 hex>" is an api_key
    out += firm + api + [(a, b, "private_key") for a, b in _split_hex_keys(text)]
    out += [(a, b, "mnemonic") for a, b in mnemonics]
    stores = _keystores(text)
    store_starts = [a for a, _, _ in stores]
    out = [s for s in out if not ((i := bisect_right(store_starts, s[0])) and s[1] <= stores[i - 1][1])] + stores
    return sorted(out)


def _merged(spans: list[Span]) -> list[Span]:
    """Sorted, with overlapping spans joined (the first one's kind)."""
    out: list[Span] = []
    for span in sorted(set(spans)):
        if not out or span[0] >= out[-1][1]:
            out.append(span)
        elif span[1] > out[-1][1]:
            out[-1] = (out[-1][0], span[1], out[-1][2])
    return out


def _overlap_test(others: list[Span]):
    """span -> whether it overlaps one of `others` (sorted and disjoint); a bisection, so find() stays linear."""
    starts = [a for a, _, _ in others]

    def overlaps(span: Span) -> bool:
        i = bisect_right(starts, span[0])
        return bool(i and others[i - 1][1] > span[0]) or (i < len(others) and others[i][0] < span[1])
    return overlaps


def _before(text: str, start: int, size: int) -> str:
    """The size characters before start, cut after the last redaction marker: replacing a secret by its marker shortens
    the text, and must not pull an earlier keyword into range (redact() has to be a fixed point)."""
    window = text[max(0, start - size):start]
    cut = window.rfind(_MARKER)
    if cut != -1:
        close = window.find("]", cut)
        window = window[close + 1:] if close != -1 else ""
    return window


def _after(text: str, end: int, size: int) -> str:
    window = text[end:end + size + len(_MARKER)]
    cut = window.find(_MARKER)
    return window[:size] if cut == -1 else window[:cut]


# ---------------------------------------------------------------- private keys

def _segments(window: str) -> list[tuple[str, int]]:
    return [(m.group().lower(), m.end()) for m in _SEGMENT.finditer(window)]


def _is_label(word: str, labels: frozenset[str]) -> bool:
    return word in labels or (word.endswith("s") and word[:-1] in labels) or (word.endswith("es") and word[:-2] in labels)


def _names_a_hash(segments: list[tuple[str, int]]) -> bool:
    """The token's own label ("tx 0x..", "hashes: 0x..", "hash is 0x..", "ROLE = 0x..") says it is a hash or an id."""
    label = next((s for s, _ in reversed(segments) if s not in LABEL_FILLERS), "")
    return _is_label(label, HASH_LABELS)


def _key_wording(segments: list[tuple[str, int]], size: int) -> bool:
    """Key wording in a window of `size` characters that ends at the token: an explicit phrase anywhere in it, or a
    single key word in its last KEY_CONTEXT_CHARS."""
    near = size - KEY_CONTEXT_CHARS
    for i, (seg, end) in enumerate(segments):
        previous = segments[i - 1][0] if i else ""
        if seg in KEY_COMPOUNDS or (seg in ("key", "keys") and previous in KEY_QUALIFIERS):
            return True
        if end > near and seg in KEY_WORDS and not (seg == "key" and previous in KEY_NEGATORS):
            return True
    return False


def _in_plain_url(text: str, start: int) -> bool:
    """The token sits in a URL whose earlier part does not name a hash (an explorer link does: /tx/, /block/, ...scan)."""
    chunk = _before(text, start, URL_CONTEXT_CHARS).split()[-1:] if start and not text[start - 1].isspace() else []
    if not chunk or "://" not in chunk[0]:
        return False
    return not any(_is_label(seg, URL_HASH_LABELS) or seg.endswith("scan") for seg, _ in _segments(chunk[0]))


def _hex_keys(text: str, mnemonics: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Whole 64-hex tokens: bare ones always; 0x-prefixed ones by their wording or URL. 0x tokens listed together
    ("private keys: 0x.., 0x..", "txs: 0x.., 0x.. and 0x..", "0x.., 0x.. are my keys") share one verdict."""
    out: list[tuple[int, int]] = []
    starts, ends = {a for a, _ in mnemonics}, {b for _, b in mnemonics}
    list_end, flagged, vetoed = -1, False, False   # the current list of 0x tokens
    waiting: list[tuple[int, int]] = []            # its members so far, while it is not flagged
    for m in _HEX64.finditer(text):
        a, b = m.start(), m.end()
        # a key glued to a mnemonic ("<64 hex>abandon abandon ...") has a letter next to it: the mnemonic's span is its boundary
        if a and _ASCII_ALNUM.match(text[a - 1]) and a not in ends:
            continue
        if b < len(text) and _ASCII_ALNUM.match(text[b]) and b not in starts:
            continue
        if m.group(1) is None:
            out.append((a, b))
            continue
        if not (list_end != -1 and a - list_end <= 16 and _LIST_SEP.fullmatch(text, list_end, a)):   # a new list
            window = _before(text, a, KEY_FAR_CONTEXT_CHARS)
            segments = _segments(window)
            vetoed = _names_a_hash(segments)
            flagged = not vetoed and (_key_wording(segments, len(window)) or (FLAG_HEX64_IN_URL and _in_plain_url(text, a)))
            waiting = []
        if not flagged and not vetoed and _TRAILING_KEY.match(text, b):
            flagged = True
            out += waiting
        list_end = b
        (out if flagged else waiting).append((a, b))
    return out


def _split_hex_keys(text: str) -> list[tuple[int, int]]:
    """Exactly 64 hex digits written as equal groups with the same separator between them (space, ":", "-", "_", ".",
    NBSP, zero-width; a line break may stand in for it). The run must be exactly 64 digits long and mix letters and
    digits: longer dumps, number tables, two UUIDs and two IPv6 addresses on one line do not qualify."""
    out: list[tuple[int, int]] = []
    start = first = end = count = size = 0   # first: where the digits begin (after an optional 0x)
    separator = ""

    def close() -> None:
        if count * size == 64 and count > 1:
            digits = "".join(_HEX_ONLY.findall(text[first:end]))
            if not digits.isdigit() and not digits.isalpha():
                out.append((start, end))

    for m in _ALNUM_TOKEN.finditer(text):
        a, b = m.span()
        prefixed = b - a > 2 and text[a] == "0" and text[a + 1] in "xX"
        body = a + 2 if prefixed else a
        hexy = b - body in HEX_GROUP_SIZES and _HEX_ONLY.fullmatch(text, body, b) is not None
        if (hexy and count and not prefixed and b - body == size and a - end <= HEX_SEP_CHARS
                and _HEX_SEP.fullmatch(text, end, a)):
            gap = text[end:a]
            if "\n" in gap or not separator or gap == separator:
                separator = separator if "\n" in gap else gap
                count, end = count + 1, b
                continue
        close()
        start, first, end, count, size, separator = a, body, b, int(hexy), b - body, ""
    close()
    return out


def _b64_keys(text: str) -> list[tuple[int, int]]:
    """The base64 (standard or URL-safe) of exactly 32 bytes with key wording before it."""
    out: list[tuple[int, int]] = []
    for m in _B64_KEY.finditer(text):
        token = m.group().rstrip("=")
        if not _key_like(token):
            continue
        try:
            raw = base64.b64decode(token.replace("-", "+").replace("_", "/") + "=", validate=True)
        except (binascii.Error, ValueError):
            continue
        window = _before(text, m.start(), KEY_FAR_CONTEXT_CHARS)
        segments = _segments(window)
        if len(raw) == 32 and not _names_a_hash(segments) and _key_wording(segments, len(window)):
            out.append((m.start(), m.end()))
    return out


def _wif_ok(token: str) -> bool:
    """base58check of a Bitcoin-style WIF private key (mainnet 0x80 / testnet 0xEF, with or without compression byte)."""
    n = 0
    for c in token:
        n = n * 58 + _B58_VALUE[c]
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return (len(raw) in (37, 38) and raw[0] in (0x80, 0xEF)
            and hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] == raw[-4:])


def _encoded_keys(text: str) -> list[tuple[int, int]]:
    """WIF keys (checksum verified), extended private keys (xprv...), PEM private-key blocks. A PEM block with no END
    line (a truncated paste) runs to the end of the text."""
    out = [m.span() for m in _WIF.finditer(text) if _wif_ok(m.group())]
    out += [m.span() for m in _XPRV.finditer(text)]
    pos = 0
    while (begin := _PEM_BEGIN.search(text, pos)) is not None:
        close = _PEM_END.search(text, begin.end())
        pos = close.end() if close else len(text)
        out.append((begin.start(), pos))
    return out


# ---------------------------------------------------------------- seed phrases

def _checksum_ok(values: list[int]) -> bool:
    """BIP-39: the last len/3 bits are the first bits of sha256(entropy)."""
    n = len(values)
    bits, v = n // 3, 0
    for value in values:
        v = v << 11 | value
    digest = hashlib.sha256((v >> bits).to_bytes(n * 4 // 3, "big")).digest()
    return digest[0] >> (8 - bits) == v & ((1 << bits) - 1)


def _word_runs(text: str, index: dict[str, int]) -> list[tuple[list[tuple[int, int, int]], int]]:
    """Runs of list words with nothing but non-letters between them, as ([(start, end, value)], delimiter gaps).
    A short label glued to a number ("w1:", "1st") is part of the gap; any other word ends the run."""
    runs: list[tuple[list[tuple[int, int, int]], int]] = []
    run: list[tuple[int, int, int]] = []
    delimited = labels = marker_end = 0
    n = len(text)
    for m in _WORD.finditer(text):
        a, b = m.span()
        value = index.get(m.group().lower())
        if a and text.startswith(_MARKER, a - 1):   # "[REDACTED:private_key]": "private", "key" are
            marker_end = max(text.find("]", b, b + 32), b)   # list words, but not part of any phrase
        if value is None or a < marker_end:
            if (run and a >= marker_end and b - a <= 4
                    and ((a and "0" <= text[a - 1] <= "9") or (b < n and "0" <= text[b] <= "9"))):
                labels += 1
                continue
            if run:
                runs.append((run, delimited))
            run, delimited, labels = [], 0, 0
            continue
        if run:
            gap = text[run[-1][1]:a]
            if (len(gap) <= MNEMONIC_GAP_CHARS and labels <= 1
                    and (gap.isascii() or not any(c.isalpha() for c in gap))):
                delimited += _PLAIN_GAP.fullmatch(gap) is None
                run.append((a, b, value))
                labels = 0
                continue
            runs.append((run, delimited))
        run, delimited, labels = [(a, b, value)], 0, 0
    if run:
        runs.append((run, delimited))
    return runs


def _is_seed(text: str, run: list[tuple[int, int, int]], delimited: int) -> bool:
    n = len(run)
    if n >= MNEMONIC_BARE_RUN_WORDS:
        return True
    if n < MNEMONIC_PARTIAL_WORDS:
        return False
    start, end = run[0][0], run[-1][1]
    if n >= MIN_MNEMONIC_WORDS:
        values = [v for _, _, v in run]
        if any(_checksum_ok(values[i:i + size]) for size in MNEMONIC_SIZES for i in range(n - size + 1)):
            return True
        if not any(text[a:b].lower() in MNEMONIC_GRAMMAR_WORDS for a, b, _ in run):
            return True
    if delimited >= MNEMONIC_STRUCTURED_SHARE * (n - 1):
        return True
    # Seed wording before or after the run. "seed", "phrase", "secret" are list words themselves, so a label can be the
    # run's own first words: that counts only when ":" / "=" sets it apart ("seed phrase: abandon ...").
    label = text[start:run[2][0]]
    return bool(_SEED_WORDS.search(_before(text, start, MNEMONIC_CONTEXT_CHARS))
                or _SEED_WORDS.search(_after(text, end, MNEMONIC_CONTEXT_CHARS))
                or ((":" in label or "=" in label) and _SEED_WORDS.search(label)))


def _bridges(text: str, first: list[tuple[int, int, int]], second: list[tuple[int, int, int]]) -> bool:
    """Two close runs that hold one checksum-valid phrase between them ("<6 words> and the rest: <6 words>")."""
    gap = text[first[-1][1]:second[0][0]]
    if len(gap) > MNEMONIC_BRIDGE_CHARS or _MARKER in gap or len(first) + len(second) < MIN_MNEMONIC_WORDS:
        return False
    left = [v for _, _, v in first[-(MNEMONIC_SIZES[-1] - 1):]]
    joined = left + [v for _, _, v in second[:MNEMONIC_SIZES[-1] - 1]]
    split = len(left)
    return any(_checksum_ok(joined[i:i + size]) for size in MNEMONIC_SIZES
               for i in range(max(0, split - size + 1), min(split - 1, len(joined) - size) + 1))


def _mnemonics(text: str) -> list[tuple[int, int]]:
    words = _bip39()
    if not words:
        return []
    runs = _word_runs(text, _word_index(words))
    spans = [(run[0][0], run[-1][1]) for run, delimited in runs if _is_seed(text, run, delimited)]
    spans += [(a[0][0], b[-1][1]) for (a, _), (b, _) in zip(runs, runs[1:]) if _bridges(text, a, b)]
    out: list[tuple[int, int]] = []
    for a, b in sorted(spans):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


# ---------------------------------------------------------------- API keys

def _key_like(token: str) -> bool:
    return any(c.isdigit() for c in token) and any(c.isalpha() for c in token)


def _attached(keyword: re.Match[str], between: str) -> bool:
    """Whether the token after a keyword belongs to it. Explicit wording ("api key") always; "bearer" only directly
    ("Bearer <token>"); a provider name only inside one URL / assignment or with a key / id / token word in between."""
    if keyword.group(1):
        return True
    if keyword.group(2):
        return between.strip(" \t:=\"'") == ""
    return not any(c.isspace() for c in between) or _CREDENTIAL_WORD.search(between) is not None


def _api_keys(text: str) -> list[Span]:
    out = [(m.start(), m.end(), "api_key") for m in _SK_KEY.finditer(text) if _key_like(m.group()[3:])]
    out += [(m.start(), m.end(), "api_key") for m in _PREFIX_KEY.finditer(text)]
    for m in _ASSIGN.finditer(text):
        tok = _API_TOKEN.match(text, m.end())
        if tok and _key_like(tok.group()) and not _HEX64.fullmatch(tok.group()):   # 64 hex: left to the private-key rule
            out.append((tok.start(), tok.end(), "api_key"))
    tokens = [m for m in _API_TOKEN.finditer(text) if _key_like(m.group())]   # one pass; each keyword bisects into it
    token_starts = [m.start() for m in tokens]
    for kw in _API_KEYWORD.finditer(text):
        i = bisect_left(token_starts, kw.end())
        if i == len(tokens):
            break
        tok = tokens[i]
        between = text[kw.end():tok.start()]
        if len(between) > API_KEY_CONTEXT_CHARS or _MARKER in between or not _attached(kw, between):
            continue   # out of range, a marker in between (redact() has to be a fixed point), or not this keyword's token
        out.append((tok.start(), tok.end(), "api_key"))
    return _merged(out)


# ---------------------------------------------------------------- keystore files

def _close(text: str, start: int) -> int | None:
    """Index after the brace matching text[start] == "{", skipping quoted strings; None if unbalanced."""
    depth, quote, i = 0, None, start
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def _keystores(text: str) -> list[Span]:
    """The JSON object around each "ciphertext" field that also has a kdf / kdfparams / cipherparams / mac field.
    Unbalanced braces (a truncated paste) run to the end of the text."""
    out: list[Span] = []
    fields = list(_KEYSTORE_FIELD.finditer(text))
    companions = [f.start() for f in fields if f[2].lower() != "ciphertext"]
    if not companions:
        return out
    pos = 0
    for c in fields:
        if c.start() < pos or c[2].lower() != "ciphertext":
            continue
        brace = text.rfind("{", pos, c.start())
        start = c.start() if brace == -1 else brace
        end = (_close(text, start) if brace != -1 else None) or len(text)
        i = bisect_left(companions, start)
        if i < len(companions) and companions[i] < end:
            out.append((start, end, "keystore"))
            pos = end
        elif end == len(text):
            break   # no companion field anywhere after this one: later ciphertext fields cannot qualify either
    return out


def redact(text: str) -> str:
    """text with every secret span replaced by a fixed marker (overlapping spans become one marker).
    The output is scanned again until nothing is found: a secret glued to another one ("<token>-----BEGIN ...") only
    gets its boundary once its neighbour is a marker, and redact(redact(x)) == redact(x) has to hold."""
    for _ in range(REDACT_MAX_PASSES):
        spans = find(text)
        if not spans:
            break
        parts, last = [], 0
        for start, end, kind in spans:
            if start < last:
                last = max(last, end)
                continue
            parts.append(text[last:start])
            parts.append(REDACTION.format(kind=kind))
            last = end
        parts.append(text[last:])
        text = "".join(parts)
    return text


_KIND_TEXT = {"private_key": "a private key", "mnemonic": "a seed phrase", "api_key": "an API key",
              "keystore": "a wallet keystore file"}


def run(index: int, text: str) -> list:
    """Tier 5 admission: a secret in any segment rejects the request before any model or log sees it."""
    from .models import Finding, Severity
    if not _bip39():   # fail closed: without the wordlist a pasted seed phrase would pass unseen
        return [Finding(TIER, "secret_scan_unavailable", Severity.REJECT, index,
                        "the seed-phrase check is unavailable (BIP-39 wordlist missing), so input is not accepted")]
    kinds = sorted({kind for _, _, kind in find(text)})
    if not kinds:
        return []
    what = " and ".join(_KIND_TEXT[k] for k in kinds)
    return [Finding(TIER, "secret_in_input", Severity.REJECT, index,
                    f"input looks like it contains {what}; remove it. Never type or paste wallet secrets here")]
