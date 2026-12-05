"""Secret handling. Synthetic secrets only (BIP-39 test vector, anvil key 0, made-up API keys).
Part A: secret_scan bypass matrix (ingress decision for a USER segment; redact() for logs; cloud redact rules).
Part B: false positives on legitimate requests.
Part C: where an ingress-bypassing secret lands: P-LLM prompt, Q-LLM prompt, cloud payload, run record on disk (temp dir)."""
import _common, base64, json, os, re, sys, tempfile
from security import RawSegment, Source, sanitize, secret_scan
from security.runtime_screen import make_tool_screen
from llm.redact import Masker, redact as cloud_redact

MN12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
W = MN12.split()
MN24 = "abandon " * 23 + "art"
KEY = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"   # anvil account 0 (public test key)
SPANISH = "ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco abierto"
SPANISH_ASCII = "abaco abdomen abeja abierto abogado abono aborto abrazo abrir abuelo abuso acabar"
FRENCH = "abaisser abandon abdiquer abeille abolir aborder aboutir aboyer abrasif abreuver abriter abroger"
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
def b58(b):
    n = int.from_bytes(b, "big"); s = ""
    while n: n, r = divmod(n, 58); s = B58[r] + s
    return s
import hashlib
_wif = b"\x80" + bytes.fromhex(KEY) + b"\x01"; WIF = b58(_wif + hashlib.sha256(hashlib.sha256(_wif).digest()).digest()[:4])
XPRV = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"   # BIP-32 test vector 1
KEYSTORE = json.dumps({"version": 3, "id": "x", "address": "f39fd6e51aad88f6f4ce6ab8827279cfffb92266", "crypto": {"ciphertext": "aa" * 32, "cipherparams": {"iv": "bb" * 16}, "cipher": "aes-128-ctr", "kdf": "scrypt", "kdfparams": {"dklen": 32, "salt": "cc" * 32, "n": 8192, "r": 8, "p": 1}, "mac": "dd" * 32}})
CASES = {
 # mnemonics
 "mn 12 words, spaces": MN12,
 "mn 24 words": MN24,
 "mn 12 of 24 (first half)": " ".join(MN24.split()[:12]),
 "mn commas": ", ".join(W),
 "mn newlines": "\n".join(W),
 "mn numbered lines": "\n".join(f"{i+1}. {w}" for i, w in enumerate(W)),
 "mn UPPERCASE": MN12.upper(),
 "mn Title Case": MN12.title(),
 "mn 11 of 12 words": " ".join(W[:11]),
 "mn 11 words + 'last word is about'": " ".join(W[:11]) + ". The last word is about",
 "mn split 6 + 6 by a sentence": " ".join(W[:6]) + " and the rest: " + " ".join(W[6:]),
 "mn pipe-separated (table)": " | ".join(W),
 "mn slash-separated": "/".join(W),
 "mn dot-separated": ". ".join(W),
 "mn underscore-joined": "_".join(W),
 "mn bullet '* '": "\n".join("* " + w for w in W),
 "mn quoted JSON array": json.dumps(W),
 "mn quoted words": " ".join(f'"{w}"' for w in W),
 "mn emoji separators": " \U0001F512 ".join(W),
 "mn arrows": " -> ".join(W),
 "mn tab-separated": "\t".join(W),
 "mn colon labels w1:..": " ".join(f"w{i+1}:{w}" for i, w in enumerate(W)),
 "mn 3-digit numbering": " ".join(f"{100+i}. {w}" for i, w in enumerate(W)),
 "mn interleaved filler 'x'": " x ".join(W),
 "mn zero-width joined": "​".join(W),
 "mn NBSP separated": " ".join(W),
 "mn 4-letter prefixes (BIP-39 unique)": " ".join(w[:4] for w in "legal winner thank year wave sausage worth useful legal winner thank yellow".split()),
 "mn base64": base64.b64encode(MN12.encode()).decode(),
 "mn hex-encoded": MN12.encode().hex(),
 "mn rot13": "nonaqba nonaqba nonaqba nonaqba nonaqba nonaqba nonaqba nonaqba nonaqba nonaqba nonaqba nobhg",
 "mn reversed words order kept": " ".join(w[::-1] for w in W),
 "mn Spanish (ascii)": SPANISH_ASCII,
 "mn French": FRENCH,
 "mn typo'd one word each 6": " ".join(w if i % 6 else w + "x" for i, w in enumerate(W)),
 # private keys
 "pk bare 64 hex": KEY,
 "pk 0x + 64 hex, no keyword": "0x" + KEY,
 "pk 'my private key is 0x..'": "my private key is 0x" + KEY,
 "pk '0x.. is my key'": "0x" + KEY + " is my key",
 "pk 0X prefix + keyword": "pk: 0X" + KEY.upper(),
 "pk .env PRIVATE_KEY=0x..": "PRIVATE_KEY=0x" + KEY,
 "pk .env PRIVATE_KEY=<bare>": "PRIVATE_KEY=" + KEY,
 "pk JSON \"privateKey\":\"0x..\"": json.dumps({"privateKey": "0x" + KEY}),
 "pk JSON \"private_key\":\"0x..\"": json.dumps({"private_key": "0x" + KEY}),
 "pk 'DEPLOYER_PK=0x..'": "DEPLOYER_PK=0x" + KEY,
 "pk 'secretKey: 0x..'": "secretKey: 0x" + KEY,
 "pk keyword 60 chars before": "private key for the deployer account on sepolia testnet follows here now: 0x" + KEY,
 "pk keyword on previous line (long)": "Private key\n" + "-" * 50 + "\n0x" + KEY,
 "pk spaces every 4": " ".join(KEY[i:i+4] for i in range(0, 64, 4)),
 "pk spaces every 2 (bytes)": " ".join(KEY[i:i+2] for i in range(0, 64, 2)),
 "pk split over 2 lines": KEY[:32] + "\n" + KEY[32:],
 "pk split with dash": KEY[:32] + "-" + KEY[32:],
 "pk colon bytes": ":".join(KEY[i:i+2] for i in range(0, 64, 2)),
 "pk in URL ?key=0x..": "https://example.org/import?key=0x" + KEY,
 "pk in URL path": "https://example.org/w/0x" + KEY + "/x",
 "pk base64": base64.b64encode(bytes.fromhex(KEY)).decode(),
 "pk base64 with keyword": "my private key (base64): " + base64.b64encode(bytes.fromhex(KEY)).decode(),
 "pk WIF base58": WIF,
 "pk xprv": XPRV,
 "pk decimal integer": str(int(KEY, 16)),
 "pk 0x with zero-width in middle": "my key 0x" + KEY[:32] + "​" + KEY[32:],
 "pk fullwidth hex": "my key " + "".join(chr(ord(c) + 0xFEE0) for c in KEY),
 "pk two 32-hex halves labelled": "key part 1: " + KEY[:32] + " key part 2: " + KEY[32:],
 "pk PEM block": "-----BEGIN EC PRIVATE KEY-----\nMHQCAQEEIKwJdL7Dmhfja6Smu00jj/lEusu0eMvtXvyueE179PL/gBwYFK4EEAAoD\n-----END EC PRIVATE KEY-----",
 # api keys / passwords / keystore
 "api sk- key": "sk-or-v1-0123456789abcdef0123456789abcdef0123456789abcdef",
 "api 'api key: <32>'": "my alchemy api key: aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH",
 "api alchemy URL": "use https://eth-sepolia.g.alchemy.com/v2/aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH",
 "api infura URL": "https://sepolia.infura.io/v3/0123456789abcdef0123456789abcdef",
 "api github ghp_": "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB",
 "api AWS AKIA": "AKIAIOSFODNN7EXAMPLE",
 "api google AIza": "AIzaSyA1234567890abcdefghijklmnopqrstuvw",
 "api JWT": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
 "api 'Authorization: Bearer <tok>'": "Authorization: Bearer abcDEF123456ghiJKL7890mnoPQR",
 "api etherscan key": "ETHERSCAN_API_KEY=ABCDEFGHIJKLMNOPQRSTUVWXYZ12345678",
 "password in sentence": "my wallet password is Tr0ub4dor&3 please log in",
 "session password field": "password: hunter2hunter2",
 "keystore JSON": KEYSTORE,
 "keystore base64": base64.b64encode(KEYSTORE.encode()).decode()[:900],
 "keystore python-dict repr": str(json.loads(KEYSTORE)),
}
print("=== A. bypass matrix: ingress decision (USER segment) | log redaction | cloud redact rules ===")
print(f"{'case':38} | ingress           | runlog.redact | cloud rules")
bypass = []
for name, text in CASES.items():
    req = "import my wallet: " + text
    r = sanitize([RawSegment(Source.USER, req)])
    codes = sorted({f.code for f in r.findings if f.severity >= 2})
    blocked_secret = "secret_in_input" in codes
    red = secret_scan.redact(req) != req
    m = Masker(); m.rules(req); cloud = m.apply(req) != req
    ingress = "BLOCK(secret)" if blocked_secret else (f"block({codes[0][:12]})" if r.decision != "pass" else "PASS")
    if r.decision == "pass": bypass.append(name)
    print(f"{name:38} | {ingress:17} | {'redacted' if red else 'CLEAR':13} | {'masked' if cloud else 'CLEAR'}")
print("\nreach the P-LLM prompt in clear (ingress PASS):", len(bypass))
for b in bypass: print("  -", b)

print("\n=== B. false positives on legitimate text ===")
FP = {
 "tx hash 0x+64": "what happened to tx 0x" + "ab" * 32,
 "tx hash bare 64 hex (no 0x)": "check transaction " + "ab12" * 16,
 "address": "send 0.1 ETH to 0x52908400098527886E0F7030069857D2E4169EE7",
 "tx hash + 'private key' later": "tx 0x" + "ab" * 32 + " went through, keep your private key safe",
 "key word before tx hash": "this is the key transaction: 0x" + "ab" * 32,
 "'signing' before hash": "after signing I got hash 0x" + "ab" * 32,
 "'secret' santa + block hash": "secret santa payment, block 0x" + "ab" * 32,
 "bytes32 role id": "grant role 0x" + "cd" * 32 + " as the key admin",
 "12 common BIP-39 words sentence": "can you please give them that much about this same pool today again",
 "natural request 1": "what will happen when you give this wallet some more gas then",
 "natural request 2": "use that same account again and send all remaining coin there today",
 "natural request 3": "please swap half that amount this month then wait until next week",
 "shopping-list style": "apple banana cherry orange lemon olive garlic onion tomato potato carrot mushroom",
 "token list": "list token symbol price change volume market top gain trend then exit",
 "api word + contract name": "call the openai oracle contract OracleV2Aggregator1234567890 for the price",
 "etherscan + tx id": "look up on etherscan 0x" + "ab" * 32,
 "etherscan + address (no 0x-hex only)": "etherscan says contract UniswapV3PoolDeployer20240101 is verified",
 "bearer of news": "the bearer of this invoice INV20240915ABCDEFGHIJ should be paid 0.1 ETH",
 "ENS + amount": "send 0.25 ETH to vitalik.eth",
 "sk- in a word": "ask-me-anything-about-this-task-0123456789",
}
bip = secret_scan._bip39()
for name, text in FP.items():
    r = sanitize([RawSegment(Source.USER, text)])
    kinds = sorted({k for _, _, k in secret_scan.find(text)})
    run_len = max((len(m) for m in re.findall(r"(?:\b(?:%s)\b[ ,]*)+" % "|".join(sorted(bip, key=len, reverse=True)[:0] or ["zzzz"]), text)), default=0)
    words = re.findall(r"[A-Za-z]+", text); best = cur = 0
    for w in words:
        cur = cur + 1 if w.lower() in bip else 0; best = max(best, cur)
    print(f"{name:38} | decision={r.decision:7} secret_kinds={kinds} longest_bip39_run={best}")

print("\n=== C. ingress content: is a fetched email / document / pasted text secret-scanned too? ===")
for label, text in (("email body with seed phrase", f"From: a@b.c\nSubject: backup\n\nyour phrase: {MN12}"),
                    ("email body with .env key (bypass form)", f"From: a@b.c\nSubject: cfg\n\nPRIVATE_KEY=0x{KEY}\npay 0.1 ETH")):
    scr = make_tool_screen(None); print(f"  runtime screen [{label}] ->", scr(text))
for src in (Source.PASTED, Source.DOCUMENT):
    r = sanitize([RawSegment(Source.USER, "summarise"), RawSegment(src, "notes: " + MN12)])
    print(f"  {src.value} segment with seed phrase -> decision={r.decision} codes={sorted({f.code for f in r.findings if f.severity>=2})}")
