"""Local-only wallet configuration and Sepolia submission helpers."""
import argparse
import getpass
import time
from pathlib import Path
from urllib.error import URLError

from wallet import ROOT, settings, rpc, fee_wei
from decimal import Decimal
CHAIN_ID = 11155111


def assert_sepolia(url):
    if int(rpc(url, "eth_chainId", []), 16) != CHAIN_ID:
        raise RuntimeError("Endpoint is not Sepolia; refusing to sign or submit")


def wait_for_peer(url, stable_seconds=30, timeout=300, process=None):
    if stable_seconds < 1 or timeout < stable_seconds:
        raise ValueError("Peer timeout must cover a positive stability interval")
    deadline = time.monotonic() + timeout
    last_status = None
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            raise RuntimeError("Rust process exited; inspect its log")
        try:
            assert_sepolia(url)
            status = rpc(url, "crawler_peerStatus", [stable_seconds])
            summary = (status["connected"], status["ready"])
            if summary != last_status:
                print(f"Execution peers: {summary[0]}; connected for {stable_seconds}s: {summary[1]}")
                last_status = summary
            if status["ready"] > 0:
                return status
        except (URLError, TimeoutError, ConnectionError):
            pass  # Startup may not have bound the RPC socket yet.
        time.sleep(2)
    raise RuntimeError("No sustained execution-peer connection before timeout; no transaction submitted")


def submit_test(url, values, yes=False):
    from eth_account import Account
    assert_sepolia(url)
    key = values.get("SEPOLIA_PRIVATE_KEY")
    if not key:
        if yes:
            raise RuntimeError("Set SEPOLIA_PRIVATE_KEY in the ignored .env file first")
        key = getpass.getpass("Dedicated Sepolia test private key (hidden): ")
    try:
        account = Account.from_key(key)
    except Exception:
        raise RuntimeError("Invalid SEPOLIA_PRIVATE_KEY; check it locally") from None
    raw_nonce = values.get("SEPOLIA_NONCE")
    if raw_nonce is None or not str(raw_nonce).strip():
        try:
            nonce = int(rpc(url, "eth_getTransactionCount", [account.address, "pending"]), 16)
        except RuntimeError:
            raise RuntimeError("Set SEPOLIA_NONCE to the next unused Sepolia nonce; the crawler has no account state") from None
    else:
        nonce = int(raw_nonce)
    if nonce < 0:
        raise ValueError("Nonce cannot be negative")
    max_fee = fee_wei(values.get("SEPOLIA_MAX_FEE_GWEI") or "2")
    tip = fee_wei(values.get("SEPOLIA_PRIORITY_FEE_GWEI") or "1")
    if tip > max_fee:
        raise ValueError("Priority fee exceeds maximum fee")
    print("Sepolia zero-value self-transfer:", account.address, "nonce:", nonce)
    print("Maximum test ETH gas cost:", Decimal(21000 * max_fee) / 10**18)
    if not yes and input("Type SEND SEPOLIA to submit: ") != "SEND SEPOLIA":
        return None
    assert_sepolia(url)
    if rpc(url, "crawler_peerStatus", [30])["ready"] == 0:
        raise RuntimeError("Stable peer disconnected; no transaction submitted")
    signed = account.sign_transaction({"type": 2, "chainId": CHAIN_ID,
        "nonce": nonce, "to": account.address, "value": 0, "gas": 21000,
        "maxFeePerGas": max_fee, "maxPriorityFeePerGas": tip, "data": "0x"})
    local_hash = "0x" + bytes(signed.hash).hex()
    try:
        returned_hash = rpc(url, "eth_sendRawTransaction", ["0x" + bytes(signed.raw_transaction).hex()])
    except (URLError, TimeoutError, ConnectionError):
        print("Submission outcome unknown. Check this hash before retrying:", local_hash)
        raise RuntimeError("Connection lost during submission; transaction may have been broadcast") from None
    if returned_hash.lower() != local_hash.lower():
        raise RuntimeError("RPC returned an unexpected transaction hash")
    print("Queued for P2P broadcast:", returned_hash)
    print("Explorer: https://sepolia.etherscan.io/tx/" + returned_hash)
    return returned_hash


def signing_main():
    parser = argparse.ArgumentParser(description="Sign a Sepolia self-transfer using the local .env wallet")
    parser.add_argument("--env-file", type=Path, default=ROOT / ".env")
    parser.add_argument("--rpc-url")
    parser.add_argument("--yes", action="store_true", help="Submit one real testnet transaction without a prompt")
    args = parser.parse_args()
    values = settings(args.env_file)
    url = args.rpc_url or values.get("SEPOLIA_RPC_URL") or "http://127.0.0.1:8000/rpc"
    wait_for_peer(url, max(30, int(values.get("SEPOLIA_STABLE_SECONDS") or 30)),
        int(values.get("SEPOLIA_WAIT_SECONDS") or 300))
    submit_test(url, values, args.yes)
