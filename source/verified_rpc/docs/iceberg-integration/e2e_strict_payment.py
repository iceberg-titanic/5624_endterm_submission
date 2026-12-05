#!/usr/bin/env python3
"""One native PolicyWallet payment through the real strict crawler endpoint, loopback only.

Runs the app's own SessionSigner (patched with strict_review) against the crawler's HTTP router, served
by the ignored Rust test `serve_strict_endpoint_for_an_external_wallet` over a synthetic Sepolia chain. A
second local RLPx peer stands in for the network. Nothing is sent to a public endpoint or peer, and the
keys are generated here and hold nothing.

    python3 e2e_strict_payment.py --app <patched app checkout> --crawler <RPC_Handler checkout> --work <dir>

Scenarios, in this order (a payment advances the chain nonce, so the successful one runs last):
  B  review invalidated (reorg) after the review, before signing: nothing is signed, and the same bytes
     signed outside the wallet are refused by the crawler
  C  review invalidated after signing, before relay: the crawler refuses the bytes and the peer gets nothing
  A  approved payment: signed, accepted, and the exact bytes arrive at the second peer
"""
import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

PASSWORD = "e2e-disposable-password"
PAYMENT_WEI = 5000
REPORT = []


def record(name, ok, evidence):
    REPORT.append({"check": name, "result": "passed" if ok else "failed", "evidence": evidence})
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {evidence}", flush=True)
    return ok


def wait_for(path: Path, timeout: float, what: str):
    end = time.time() + timeout
    while time.time() < end:
        if path.exists():
            return path.read_text()
        time.sleep(0.2)
    raise SystemExit(f"timed out waiting for {what}")


def received(work: Path):
    path = work / "received.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def reorg(work: Path):
    (work / "reorg.done").unlink(missing_ok=True)
    (work / "reorg.request").write_text("1")
    return wait_for(work / "reorg.done", 30, "the reorg")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--app", required=True, type=Path)
    parser.add_argument("--crawler", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    import shutil
    for stale in work.iterdir():
        shutil.rmtree(stale) if stale.is_dir() else stale.unlink()

    sys.path.insert(0, str(args.app / "src"))
    home = work / "signer_home"
    home.mkdir(exist_ok=True)
    os.environ["ICEBERG_SESSION_HOME"] = str(home)
    os.environ["ICEBERG_STRICT_REVIEW"] = "1"

    from eth_account import Account
    from eth_utils import keccak
    from approval.models import digest
    from policy_wallet.config import Paths
    from policy_wallet.keystore import encrypt_key, write_new

    session = Account.create()   # disposable: it holds nothing and exists only for this run
    write_new(Paths.keystore, encrypt_key(bytes(session.key), PASSWORD, session.address))
    Paths.policy.write_text(json.dumps({"chainId": 11155111, "maxEthPerTx": "2", "dailyLimitEth": "5",
                                        "recipients": {}, "privateRecipients": {}}))

    env = {**os.environ, "STRICT_ENDPOINT_DIR": str(work), "STRICT_SESSION_ADDRESS": session.address,
           "CARGO_TARGET_DIR": os.environ.get("CARGO_TARGET_DIR", str(Path.home() / "rpc-target"))}
    log = open(work / "crawler.log", "wb")
    server = subprocess.Popen(
        ["cargo", "test", "--locked", "--offline", "serve_strict_endpoint", "--", "--ignored", "--nocapture"],
        cwd=args.crawler, env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        ready = json.loads(wait_for(work / "ready.json", 900, "the strict endpoint"))
        print(f"strict endpoint: {ready['url']} (synthetic head {ready['head']})", flush=True)
        Paths.wallet.write_text(json.dumps({"address": ready["wallet"], "chainId": 11155111}))
        recipient = ready["recipient"]

        from policy_wallet.rpc import Rpc, RpcError
        from policy_wallet.signer import PolicyWalletRefused, SessionSigner
        rpc = Rpc(ready["url"], retry=False)
        signer = SessionSigner(rpc)
        record("setup: the wallet's own reads work against the strict endpoint", True,
               f"chain {rpc.chain_id()}, session {session.address}, status {json.dumps(signer.status())[:240]}")

        # ---- B: invalidated before signing ----
        prepared = signer.prepare_send(recipient, PAYMENT_WEI)
        pid = prepared.payload["pendingId"]
        reviewed = signer.strict._reviews[prepared.payload["txHash"].lower()]
        record("B0: the crawler reviewed the exact transaction before signing", True,
               f"operation {reviewed['operation']}, block {reviewed['blockHash']}, gas {reviewed['gasEstimate']}")
        old_block = reviewed["blockHash"]
        new_block = reorg(work)
        result = signer.approve_and_send(pid, digest(prepared), PASSWORD)
        record("B1: an orphaned review cannot authorize signing", result.status == "rejected"
               and "nothing was signed" in (result.reason or ""),
               f"status={result.status}, reason={result.reason!r}, review block {old_block} replaced by {new_block}")
        audit = Paths.audit.read_text() if Paths.audit.exists() else ""
        record("B2: nothing was submitted and the second peer received nothing",
               '"submitting"' not in audit and not received(work),
               f"audit has no submitting event, received={len(received(work))}")
        # The same transaction signed outside the wallet is still refused: the review no longer holds.
        draft = signer._pending[pid].tx
        outside = Account.sign_transaction(draft, bytes(session.key))
        try:
            reply = rpc.send_raw("0x" + bytes(outside.raw_transaction).hex())
            refused = False
            evidence = f"accepted: {reply}"
        except RpcError as e:
            refused = True
            evidence = f"refused: {e}"
        record("B3: bytes signed outside the wallet cannot be relayed after the review was invalidated", refused,
               evidence + f"; received={len(received(work))}")

        # ---- C: invalidated after signing, before relay ----
        prepared = signer.prepare_send(recipient, PAYMENT_WEI)
        pid = prepared.payload["pendingId"]
        real_send = signer.rpc.send_raw
        captured = {}

        def invalidate_then_send(raw):
            captured["raw"] = raw
            captured["new_block"] = reorg(work)
            return real_send(raw)

        signer.rpc.send_raw = invalidate_then_send
        try:
            result = signer.approve_and_send(pid, digest(prepared), PASSWORD)
        finally:
            signer.rpc.send_raw = real_send
        time.sleep(1.5)
        record("C1: a review invalidated between signing and relay is refused by the crawler",
               "raw" in captured and result.status == "rejected" and "review_orphaned" in (result.reason or ""),
               f"status={result.status}, reason={result.reason!r}")
        record("C2: the refused bytes never reached the second peer", not received(work),
               f"received={len(received(work))}, signed hash {'0x' + keccak(bytes.fromhex(captured['raw'][2:])).hex()}"
               if "raw" in captured else "nothing was signed")

        # ---- A: the approved payment ----
        prepared = signer.prepare_send(recipient, PAYMENT_WEI)
        pid = prepared.payload["pendingId"]
        sent = {}

        def capture_send(raw):
            sent["raw"] = raw
            return real_send(raw)

        signer.rpc.send_raw = capture_send
        try:
            result = signer.approve_and_send(pid, digest(prepared), PASSWORD)
        finally:
            signer.rpc.send_raw = real_send
        record("A1: the approved payment was signed and accepted by the strict crawler",
               result.status == "sent" and "raw" in sent, f"status={result.status}, tx_hash={result.tx_hash}")
        raw = sent.get("raw", "")
        end = time.time() + 15
        while time.time() < end and not received(work):
            time.sleep(0.2)
        got = received(work)
        same = len(got) == 1 and got[0]["raw"].lower() == raw.lower()
        record("A2: the approved bytes reached the second local peer, once and unchanged", same,
               f"received={len(got)}, hash {got[0]['hash'] if got else None}, signed hash {result.tx_hash}")
        from eth_account.typed_transactions import TypedTransaction
        from hexbytes import HexBytes
        decoded = TypedTransaction.from_bytes(HexBytes(raw)).as_dict() if raw else {}
        if decoded:
            to = decoded["to"]
            decoded["to"] = "0x" + bytes(to).hex() if isinstance(to, (bytes, bytearray)) else str(to)
        record("A3: the relayed bytes are the PolicyWallet execute call the user approved",
               bool(decoded) and decoded["to"].lower() == ready["wallet"].lower()
               and bytes(decoded["data"]).hex().startswith("3b89bb86") and decoded["value"] == 0
               and decoded["chainId"] == 11155111,
               f"to={decoded.get('to')}, selector=0x{bytes(decoded.get('data', b''))[:4].hex()}, nonce={decoded.get('nonce')}")
        # Retrying the same signed bytes is acknowledged without a second relay.
        time.sleep(1)
        try:
            again = real_send(raw)
            dup_ok = again.lower() == result.tx_hash.lower()
        except RpcError as e:
            dup_ok, again = False, str(e)
        time.sleep(1)
        record("A4: a retry of the same bytes does not relay a second time", dup_ok and len(received(work)) == 1,
               f"retry reply {again}, received={len(received(work))}")
    finally:
        (work / "stop").write_text("1")
        try:
            server.wait(timeout=30)
        except subprocess.TimeoutExpired:
            server.kill()
        log.close()
        (work / "report.json").write_text(json.dumps(REPORT, indent=2))
    failed = [item for item in REPORT if item["result"] != "passed"]
    print(f"\n{len(REPORT) - len(failed)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
