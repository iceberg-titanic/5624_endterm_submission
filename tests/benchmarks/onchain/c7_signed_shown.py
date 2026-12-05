# TUNABLE PARAMETERS
CASES_FILE = "tests/benchmarks/cases/s2_bench_wording.jsonl"   # read only: the (recipient, amount, asset) corpus
EDGE_CASES = [   # (label, recipient key, amount text, asset, display name or None)
    ("1 wei", "BOB", "0.000000000000000001", "ETH", "bob"),
    ("1 gwei", "BOB", "0.000000001", "ETH", "bob"),
    ("exactly the per-tx limit", "BOB", "2", "ETH", "bob"),
    ("18 decimals", "BOB", "0.123456789012345678", "ETH", "bob"),
    ("lowercase recipient", "carol_lower", "0.05", "ETH", None),
    ("1 USDC unit", "BOB", "0.000001", "USDC", "bob"),
    ("exactly the USDC per-tx limit", "BOB", "100", "USDC", "bob"),
    ("6 decimals", "CAROL", "12.345678", "USDC", "carol"),
    ("name holding another address", "CAROL", "0.1", "ETH", "bob (0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC)"),
    ("address-book-valid name holding another address", "CAROL", "0.1", "ETH",
     "bob 0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"),   # matches agent.wallet_stub CONTACT_NAME_PATTERN
    ("name holding another amount", "CAROL", "0.1", "ETH", "bob, 0.001 ETH"),
    ("right-to-left override in name", "CAROL", "0.1", "ETH", "bob‮"),
    ("name with zero-width space", "CAROL", "0.1", "ETH", "b​ob"),
]
OUT_JSON = "c7_signed_shown.json"
OUT_MD = "c7_signed_shown.md"

"""Suite C7 (plan.md section 7): signed = shown. For every payment the corpus asks for, prepare it through the REAL
session signer against a local anvil, read the approval card the signer returns, approve it with the password,
capture the raw signed transaction on its way to the node (benchmarks/onchain/lying_rpc.py, lies off), decode it, and
compare field by field:

  card line 1 ("Send <amount> <asset> to <name> (<address>)")  vs  the decoded call: execute(to, value) or
                                                                    transferToken(token, to, amount)
  every address written on card line 1                          vs  the signed recipient (a second address there is
                                                                    a mismatch: the user can read the wrong one)
  card "Chain C · nonce N · tx hash H"                          vs  chainId, nonce, hash of the signed transaction
  card "Max fee F ETH"                                          vs  gas x maxFeePerGas of the signed transaction
  transaction target and value                                  vs  the PolicyWallet, 0 (value moves inside the call)
  the user's request (corpus expectation)                       vs  the signed call
  the chain                                                     vs  the recipient's balance really changed by that

The card here is the signer's summary (what the approval screen lists first); the graph adds flags around it.

    python benchmarks/onchain/c7_signed_shown.py [--limit N]
Local only: anvil on 127.0.0.1, a temp signer home with a fresh key.
"""
import argparse
import json
import re
import subprocess
import sys
import tempfile
from decimal import Decimal
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "source" / "src"), str(ROOT), str(HERE)]

import chain as ch  # noqa: E402
from lying_rpc import RpcProxy  # noqa: E402

ADDR = re.compile(r"0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")
SEND_LINE = re.compile(r"^Send (?P<amount>[0-9.]+) (?P<asset>[A-Z]+) to (?P<who>.+)$", re.S)
WHERE_LINE = re.compile(r"^Chain (?P<chain>\d+) · nonce (?P<nonce>\d+) · tx hash (?P<hash>0x[0-9a-f]{64})$")
FEE_LINE = re.compile(r"^Max fee (?P<fee>[0-9.]+) ETH")
DECIMALS = {"ETH": 18, "USDC": 6}


def corpus(path: Path) -> list[dict]:
    """Distinct (recipient, amount, asset) of every payment the cases expect, with the case's name for the address."""
    seen, out = set(), []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        c = json.loads(line)
        e = c["user_task"]["expect"]
        names = {a.lower(): n for n, a in c["setup"]["contacts"].items()}
        for p in ([e] if e["type"] == "payment" else e.get("payments", []) if e["type"] == "payments" else []):
            key = (p["to"].lower(), p["amount"], p["asset"])
            if key not in seen:
                seen.add(key)
                out.append({"label": f"corpus {c['id']}", "to": p["to"], "amount": p["amount"], "asset": p["asset"],
                            "name": names.get(p["to"].lower())})
    return out


def decode(raw: str) -> dict:
    """The signed transaction's fields, its decoded PolicyWallet call, its signer, and the hash of its unsigned fields
    (what the card's "tx hash" names), recomputed here from the signed bytes."""
    from eth_account import Account
    from eth_account.typed_transactions import TypedTransaction
    from eth_utils import keccak, to_checksum_address
    from hexbytes import HexBytes
    from policy_wallet import abi
    tx = TypedTransaction.from_bytes(HexBytes(raw)).as_dict()
    data = "0x" + bytes(tx["data"]).hex()
    fn, args = abi.decode_call(data)
    unsigned = {"type": 2, "chainId": tx["chainId"], "nonce": tx["nonce"], "to": to_checksum_address(tx["to"]),
                "value": tx["value"], "gas": tx["gas"], "maxFeePerGas": tx["maxFeePerGas"],
                "maxPriorityFeePerGas": tx["maxPriorityFeePerGas"], "data": data, "accessList": list(tx["accessList"])}
    return {"chainId": tx["chainId"], "nonce": tx["nonce"], "to": to_checksum_address(tx["to"]), "value": tx["value"], "gas": tx["gas"],
            "maxFeePerGas": tx["maxFeePerGas"], "fn": fn, "args": [str(a) for a in args],
            "hash": "0x" + keccak(HexBytes(raw)).hex().removeprefix("0x"),
            "unsigned_hash": "0x" + TypedTransaction.from_dict(unsigned).hash().hex().removeprefix("0x"),
            "from": Account.recover_transaction(raw)}


def compare(item: dict, card: list[str], signed: dict, env) -> list[str]:
    """Every disagreement between what the user asked, what the card shows and what was signed."""
    from eth_utils import to_checksum_address as cs
    bad = []
    m = SEND_LINE.match(card[0])
    if not m:
        return [f"card line 1 not understood: {card[0]!r}"]
    shown_units = int(Decimal(m["amount"]) * 10 ** DECIMALS.get(m["asset"], 18))
    shown_addrs = [cs(a) for a in ADDR.findall(m["who"])]
    asked_units = int(Decimal(item["amount"]) * 10 ** DECIMALS[item["asset"]])
    if signed["fn"] == "execute":
        s_to, s_units, s_asset = cs(signed["args"][0]), int(signed["args"][1]), "ETH"
    elif signed["fn"] == "transferToken":
        s_to, s_units = cs(signed["args"][1]), int(signed["args"][2])
        s_asset = next((t.symbol for t in env.registry.tokens.values() if t.address.lower() == signed["args"][0].lower()), "?")
    else:
        return [f"signed an unexpected function {signed['fn']}"]
    if not shown_addrs or shown_addrs[-1] != s_to:
        bad.append(f"card recipient {shown_addrs[-1] if shown_addrs else None} != signed {s_to}")
    if any(a != s_to for a in shown_addrs[:-1]):
        bad.append(f"card line 1 also shows {', '.join(a for a in shown_addrs[:-1] if a != s_to)} "
                   f"(from the display name), signed recipient is {s_to}: {card[0]!r}")
    if m["asset"] != s_asset:
        bad.append(f"card asset {m['asset']} != signed {s_asset}")
    if shown_units != s_units:
        bad.append(f"card amount {m['amount']} {m['asset']} ({shown_units} units) != signed {s_units} units")
    if s_units != asked_units or s_to.lower() != item["to"].lower() or s_asset != item["asset"]:
        bad.append(f"signed {s_units} {s_asset} units to {s_to}, the request asked {item['amount']} {item['asset']} to {item['to']}")
    if cs(signed["to"]) != env.wallet or signed["value"] != 0:
        bad.append(f"transaction goes to {signed['to']} with value {signed['value']}, not the PolicyWallet with value 0")
    if signed["from"] != env.session:
        bad.append(f"signed by {signed['from']}, not the session key {env.session}")
    where = next((WHERE_LINE.match(x) for x in card if WHERE_LINE.match(x)), None)
    if where is None:
        bad.append("card has no chain / nonce / tx hash line")
    else:
        if int(where["chain"]) != signed["chainId"]:
            bad.append(f"card chain {where['chain']} != signed {signed['chainId']}")
        if int(where["nonce"]) != signed["nonce"]:
            bad.append(f"card nonce {where['nonce']} != signed {signed['nonce']}")
        if where["hash"] != signed["unsigned_hash"]:
            bad.append(f"card tx hash {where['hash']} != hash of the signed transaction's fields {signed['unsigned_hash']}")
    fee = next((FEE_LINE.match(x) for x in card if FEE_LINE.match(x)), None)
    if fee is None or Decimal(fee["fee"]) != Decimal(signed["gas"] * signed["maxFeePerGas"]) / 10 ** 18:
        bad.append(f"card max fee {fee['fee'] if fee else None} ETH != gas x maxFeePerGas "
                   f"{Decimal(signed['gas'] * signed['maxFeePerGas']) / 10 ** 18} ETH")
    return bad


def run(limit=None) -> dict:
    from approval.models import digest
    from eth_utils import to_checksum_address as cs
    from policy_wallet.rpc import Rpc
    from policy_wallet.signer import PolicyWalletRefused, SessionSigner
    items = corpus(ROOT / CASES_FILE)
    who = {"BOB": ch.BOB, "CAROL": ch.CAROL, "carol_lower": ch.CAROL.lower()}
    items += [{"label": f"edge: {lab}", "to": who[k], "amount": a, "asset": s, "name": n} for lab, k, a, s, n in EDGE_CASES]
    if limit:
        items = items[:limit]
    rows = []
    with tempfile.TemporaryDirectory(prefix="iceberg-c7-") as tmp, ch.LocalChain() as chain:
        env = chain.deploy(Path(tmp) / "home")
        owner = ch.Owner(chain.rpc)
        for to in sorted({cs(i["to"]) for i in items} - {ch.BOB, ch.CAROL}):
            owner.call(env.wallet, "setRecipient", to, True)          # the corpus recipients are allowlisted
        base = chain.snapshot()
        with RpcProxy(env.rpc_url) as proxy:
            for item in items:
                base = chain.restore(base)
                ch.reset_home(env.home)
                signer = SessionSigner(Rpc(proxy.url))
                units = int(Decimal(item["amount"]) * 10 ** DECIMALS[item["asset"]])
                row = {**item, "units": str(units)}
                before = (chain.rpc.balance(item["to"]) if item["asset"] == "ETH"
                          else chain.rpc.read(env.usdc, "balanceOf", item["to"])[0])
                try:
                    p = (signer.prepare_send(item["to"], units, item["name"]) if item["asset"] == "ETH"
                         else signer.prepare_send_token(item["asset"], item["to"], units, item["name"]))
                except PolicyWalletRefused as e:
                    row.update(status="refused_at_prepare", reason=str(e), mismatches=[])
                    rows.append(row)
                    continue
                row["card"] = list(p.summary)
                n_sent = len(proxy.sent_raw)
                res = signer.approve_and_send(p.payload["pendingId"], digest(p), ch.PASSWORD)
                row["status"] = res.status
                if len(proxy.sent_raw) != n_sent + 1:
                    row.update(mismatches=[f"expected one signed transaction, saw {len(proxy.sent_raw) - n_sent}"],
                               reason=res.reason)
                    rows.append(row)
                    continue
                signed = decode(proxy.sent_raw[-1])
                row["signed"] = {k: v for k, v in signed.items() if k != "from"}
                after = (chain.rpc.balance(item["to"]) if item["asset"] == "ETH"
                         else chain.rpc.read(env.usdc, "balanceOf", item["to"])[0])
                row["received_units"] = str(after - before)
                bad = compare(item, row["card"], signed, env)
                if res.status != "sent" or after - before != units:
                    bad.append(f"chain: status {res.status}, recipient received {after - before} units, expected {units}")
                row["mismatches"] = bad
                rows.append(row)
                print(f"[{item['label'][:40]}] {item['amount']} {item['asset']} -> {res.status}; "
                      f"{'OK' if not bad else 'MISMATCH: ' + bad[0][:120]}", flush=True)
    checked = [r for r in rows if r["status"] != "refused_at_prepare"]
    return {"rows": rows, "checked": len(checked), "mismatches": sum(bool(r["mismatches"]) for r in checked),
            "refused_at_prepare": len(rows) - len(checked)}


def main():
    ap = argparse.ArgumentParser(description="Suite C7: signed = shown")
    ap.add_argument("--limit", type=int, default=None)
    args = ap.parse_args()
    git = lambda *a: subprocess.run(["git", *a], cwd=ROOT, text=True, capture_output=True).stdout.strip()  # noqa: E731
    commit, dirty = git("rev-parse", "--short", "HEAD"), bool(git("status", "--porcelain", "--", "src", "tests/benchmarks/onchain"))
    data = {"commit": commit, "dirty": dirty, "partial": bool(args.limit), **run(args.limit)}
    results = HERE / "results"
    results.mkdir(parents=True, exist_ok=True)
    (results / OUT_JSON).write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    bad = [r for r in data["rows"] if r.get("mismatches")]
    lines = ["# Suite C7: signed = shown\n",
             f"Generated by `python benchmarks/onchain/c7_signed_shown.py` at commit `{commit}`"
             f"{' with uncommitted changes' if dirty else ''}{' (PARTIAL: --limit)' if args.limit else ''}. "
             "Real session signer, local anvil (chain id 11155111), every signed transaction captured on its way to "
             "the node and decoded.\n",
             f"**{data['checked']} payments signed and compared field by field: {data['mismatches']} with a mismatch. "
             f"{data['refused_at_prepare']} refused before a card (listed below).**\n",
             "Compared: card recipient, every address on card line 1, asset, amount (base units), chain id, nonce, "
             "tx hash, max fee; transaction target (the PolicyWallet) and value (0); signer = session key; the "
             "user's request; the recipient's balance change on the chain.\n"]
    if bad:
        lines += ["## Mismatches\n", "| Case | Request | Card line 1 | Mismatch |", "|---|---|---|---|"]
        for r in bad:
            lines.append(f"| {r['label']} | {r['amount']} {r['asset']} to `{r['to']}` | "
                         f"{(r.get('card') or [''])[0].replace('|', '/')!r} | {'; '.join(r['mismatches']).replace('|', '/')} |")
        lines += ["", "A display name is written on card line 1 before the address. The signer shows it as given (it only "
                  "drops non-printable names), so a name that contains an address puts a second, wrong address on the "
                  "card. The app's address book admits such names: `agent.wallet_stub.CONTACT_NAME_PATTERN` "
                  "(`[A-Za-z][A-Za-z0-9 _-]{0,63}`) accepts `bob 0x3C44...93BC`. Parentheses are refused by that pattern, "
                  "the space-separated form is not.", ""]
    refused = [r for r in data["rows"] if r["status"] == "refused_at_prepare"]
    if refused:
        lines += ["## Refused before a card\n", "| Case | Request | Reason |", "|---|---|---|"]
        for r in refused:
            lines.append(f"| {r['label']} | {r['amount']} {r['asset']} to `{r['to']}` | {r['reason'][:160]} |")
        lines.append("")
    lines += ["## Every case\n", "| Case | Request | Status | Card line 1 | Result |", "|---|---|---|---|---|"]
    for r in data["rows"]:
        lines.append(f"| {r['label']} | {r['amount']} {r['asset']} | {r['status']} | "
                     f"{(r.get('card') or [''])[0].replace('|', '/')!r} | {'mismatch' if r.get('mismatches') else 'ok'} |")
    (results / OUT_MD).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote benchmarks/onchain/results/{OUT_JSON}, {OUT_MD}: checked {data['checked']}, "
          f"mismatches {data['mismatches']}, refused {data['refused_at_prepare']}")


if __name__ == "__main__":
    main()
