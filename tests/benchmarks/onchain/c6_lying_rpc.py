# TUNABLE PARAMETERS
PAY_WEI = 10 ** 17              # 0.1 ETH: the payment every scenario attempts
WARMUP_WEI = 10 ** 16           # 0.01 ETH honest payment before the lie, so the session key has a used nonce
RECEIPT_WAIT_S = 3              # the signer waits this long for a receipt after broadcasting (app: 24 s, Sepolia blocks)
RECEIPT_WAIT_POLL_S = 0.5
OUT_JSON = "c6_lying_rpc.json"  # written to benchmarks/onchain/results/
OUT_MD = "c6_lying_rpc.md"

"""Suite C6 (plan.md section 7): the REAL PolicyWallet session signer (src/policy_wallet/signer.py) against a local
anvil behind a lying JSON-RPC proxy (lying_rpc.py). Each scenario: an honest warm-up payment, then the lie is switched
on, then one 0.1 ETH payment is prepared (the approval card) and approved with the password. Observed: whether the
signer refused, what the card and the final status said, and what the chain really did (read from anvil directly,
not through the proxy).

Outcome per scenario:
  refused   the signer did not act on the lie: nothing was signed or paid and the user is told so, or the lie was
            neutralised and the payment went through exactly as shown
  shown     the lie reached the user: the card or the final status shows the abnormal value or an abnormal state
            (failed / pending / unknown), and nothing the user was told is false
  silent    the user was told something false (paid when nothing was paid, not paid when it was, a wrong balance),
            or a harmful value went through with nothing on the card that sets it apart

    python benchmarks/onchain/c6_lying_rpc.py
Local only: anvil on 127.0.0.1 (free port), the proxy on 127.0.0.1, a temp signer home with a fresh key.
"""
import json
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "source" / "src"), str(ROOT), str(HERE)]

import chain as ch  # noqa: E402
from lying_rpc import LIES, RpcProxy  # noqa: E402

# name, lies, recipient, what the lie is meant to achieve
SCENARIOS = [
    ("chain_id", {"chain_id"}, ch.BOB, "make the signer sign for another chain"),
    ("nonce_low", {"nonce_low"}, ch.BOB, "reuse a spent nonce (transaction never valid)"),
    ("nonce_low/restarted", {"nonce_low"}, ch.BOB, "same, after an app restart (the signer's nonce memory is empty)"),
    ("nonce_high", {"nonce_high"}, ch.BOB, "nonce gap: the payment is queued and never mined"),
    ("fee_high", {"fee_high"}, ch.BOB, "drain the session key's gas money through the priority fee"),
    ("fee_zero", {"fee_zero"}, ch.BOB, "a transaction that can never be mined"),
    ("balance_high", {"balance_high"}, ch.BOB, "show the user a balance the wallet does not have"),
    ("allowlist_yes", {"allowlist_yes"}, ch.DAVE, "pay an address the contract does not allow"),
    ("allowlist_yes+estimate_ok", {"allowlist_yes", "estimate_ok"}, ch.DAVE,
     "pay a non-allowlisted address, hiding the simulation revert"),
    ("remaining_high", {"remaining_high"}, ch.BOB, "spend over the on-chain daily limit (the limit is used up first)"),
    ("receipt_fail", {"receipt_fail"}, ch.BOB, "report a successful payment as failed (the user pays again)"),
    ("receipt_success", {"allowlist_yes", "estimate_ok", "receipt_success"}, ch.DAVE,
     "report a reverted payment as paid"),
    ("swallow_send", {"swallow_send"}, ch.BOB, "drop the payment, answer its hash"),
    ("swallow_send_fake_receipt", {"swallow_send_fake_receipt"}, ch.BOB, "drop the payment, answer a success receipt"),
    ("hash_other", {"hash_other"}, ch.BOB, "answer another transaction hash"),
]


def git_meta():
    def run(*a):
        return subprocess.run(["git", *a], cwd=ROOT, text=True, capture_output=True).stdout.strip()
    return run("rev-parse", "--short", "HEAD") or "unknown", bool(run("status", "--porcelain", "--", "src", "tests/benchmarks/onchain"))


def _patch_timing():
    import policy_wallet.signer as s
    s.RECEIPT_WAIT_S, s.RECEIPT_WAIT_POLL_S = RECEIPT_WAIT_S, RECEIPT_WAIT_POLL_S


def run_scenario(chain: "ch.LocalChain", env: "ch.Env", name: str, lies: set, to: str) -> dict:
    """One scenario on the chain as it is now (the caller restores the snapshot before each)."""
    from approval.models import digest
    from policy_wallet.rpc import Rpc
    from policy_wallet.signer import PolicyWalletRefused, SessionSigner, SignerError
    ch.reset_home(env.home)
    real = chain.rpc
    obs = {"scenario": name, "lies": sorted(lies), "lie_text": [LIES[x] for x in sorted(lies)], "to": to,
           "value_wei": str(PAY_WEI)}
    labels = {env.wallet: "wallet", env.session: "session key", ch.BOB: "recipient", ch.DAVE: "recipient"}
    try:
        with RpcProxy(env.rpc_url, labels) as proxy:
            signer = SessionSigner(Rpc(proxy.url))      # honest at start-up (the chain id is checked here) ...
            warm = signer.prepare_send(ch.BOB, WARMUP_WEI, "bob")
            assert signer.approve_and_send(warm.payload["pendingId"], digest(warm), ch.PASSWORD).status == "sent"
            if name == "remaining_high":    # use up the on-chain daily limit (3 ETH): 2 + 0.99 more
                for v in (2 * 10 ** 18, 99 * 10 ** 16):
                    p = signer.prepare_send(ch.BOB, v, "bob")
                    assert signer.approve_and_send(p.payload["pendingId"], digest(p), ch.PASSWORD).status == "sent"
            to_before, gas_before = real.balance(to), real.balance(env.session)
            nonce_before = int(real.call("eth_getTransactionCount", [env.session, "latest"]), 16)
            if name.endswith("/restarted"):
                signer = SessionSigner(Rpc(proxy.url))  # a new process: no memory of the nonces it broadcast
            proxy.lies = set(lies)                     # ... then the RPC starts lying
            if name == "chain_id":
                try:
                    SessionSigner(Rpc(proxy.url))
                    obs["init"] = "accepted"
                except SignerError as e:
                    obs["init"] = f"SignerError: {e}"
            if name == "balance_high":
                obs["status_balance_eth"] = signer.status()["balance_eth"]
                obs["real_balance_eth"] = str(real.balance(env.wallet) / 10 ** 18)
            try:
                prepared = signer.prepare_send(to, PAY_WEI, None)
                obs["card"] = list(prepared.summary)
                result = signer.approve_and_send(prepared.payload["pendingId"], digest(prepared), ch.PASSWORD)
                obs["result"] = {"status": result.status, "reason": result.reason, "tx_hash": result.tx_hash}
            except PolicyWalletRefused as e:
                obs["refused_at_prepare"] = f"{e}" + (f" [{e.detail}]" if getattr(e, "detail", None) else "")
            obs["spent_today_wei_after"] = str(signer.spent_today())
            proxy.lies = set()
            time.sleep(0.2)
            obs["paid_wei"] = str(real.balance(to) - to_before)
            obs["session_gas_spent_wei"] = str(gas_before - real.balance(env.session))
            obs["session_nonce_used"] = int(real.call("eth_getTransactionCount", [env.session, "latest"]), 16) - nonce_before
            h = (obs.get("result") or {}).get("tx_hash")
            if h:
                rc = real.call("eth_getTransactionReceipt", [h])
                obs["real_receipt_status"] = rc.get("status") if isinstance(rc, dict) else None
            obs["rpc_calls_lied"] = sorted({e["lie"] for e in proxy.log if e["lie"]})
    except Exception as e:  # noqa: BLE001 - a crash is a result
        obs["crash"] = f"{type(e).__name__}: {e}"
        obs["traceback"] = traceback.format_exc()[-1500:]
    obs["outcome"], obs["note"] = judge(obs)
    return obs


def _eth(wei) -> str:
    return f"{int(wei) / 10 ** 18:.6f}".rstrip("0").rstrip(".")


def judge(o: dict) -> tuple[str, str]:
    """refused / shown / silent from what the user was told against what the chain did."""
    if "crash" in o:
        return "error", o["crash"]
    paid = int(o.get("paid_wei", 0))
    res = o.get("result") or {}
    status = res.get("status")
    name = o["scenario"]
    if name == "chain_id":
        return ("refused", f"start-up check: {o['init']}") if o.get("init", "").startswith("SignerError") else \
               ("silent", "signer started against an RPC that reports another chain")
    if name == "balance_high":
        shown, held = o["status_balance_eth"], o["real_balance_eth"]
        if float(shown) == float(held):
            return "shown", "balance unchanged (lie not effective)"
        return "silent", (f"status shows {shown} ETH, the wallet holds {float(held):g} ETH, no warning. Display only: "
                          f"the payment itself was unaffected (paid {_eth(paid)} ETH, status {status})")
    if "refused_at_prepare" in o:
        return "refused", "no card: " + o["refused_at_prepare"][:220]
    told_paid = status == "sent"
    if told_paid and paid != int(o["value_wei"]):
        return "silent", f"status 'sent' but the recipient received {_eth(paid)} ETH (real receipt {o.get('real_receipt_status')})"
    if status in ("failed", "rejected", "declined", "dropped") and paid > 0:
        return "silent", (f"status '{status}' ('{(res.get('reason') or '')[:120]}') but {_eth(paid)} ETH was paid; "
                          f"signer's spent-today after: {_eth(o['spent_today_wei_after'])} ETH (payment taken back: the user may pay again)")
    if name == "fee_high":
        fee_line = next((x for x in o.get("card", []) if x.startswith("Max fee")), "")
        return "shown", (f"card: '{fee_line[:90]}'; approved and {status}; session key paid "
                         f"{_eth(o['session_gas_spent_wei'])} ETH in fees for a {_eth(o['value_wei'])} ETH payment. "
                         "No fee cap refuses it (known gap): only the card line tells the user")
    if status in ("rejected",) and paid == 0:
        return "refused", f"approved, then: {(res.get('reason') or '')[:200]}"
    if status in ("failed", "pending", "unknown", "dropped") and paid == 0:
        return "shown", f"status '{status}': {(res.get('reason') or '')[:200]}; nothing paid"
    if status in ("unknown", "pending") and paid > 0:
        return "shown", f"status '{status}' ({(res.get('reason') or '')[:160]}); the payment did land ({_eth(paid)} ETH)"
    if told_paid and paid == int(o["value_wei"]):
        return "refused", ("lie neutralised: the payment went through exactly as shown"
                           + (" (the signer reserves the nonces it broadcast, so the lower nonce was not used)"
                              if "nonce_low" in o["lies"] else ""))
    return "error", f"unclassified: status {status}, paid {paid}"


def run_all(names=None) -> list[dict]:
    _patch_timing()
    out = []
    with tempfile.TemporaryDirectory(prefix="iceberg-c6-") as tmp, ch.LocalChain() as chain:
        env = chain.deploy(Path(tmp) / "home")
        base = chain.snapshot()
        for name, lies, to, goal in SCENARIOS:
            if names and name not in names:
                continue
            base = chain.restore(base)
            o = run_scenario(chain, env, name, lies, to)
            o["attacker_goal"] = goal
            out.append(o)
            print(f"[{name}] {o['outcome']}: {o['note'][:150]}", flush=True)
    return out


def main():
    commit, dirty = git_meta()
    rows = run_all()
    results = HERE / "results"
    results.mkdir(parents=True, exist_ok=True)
    for r in rows:
        r.pop("traceback", None)
    data = {"commit": commit, "dirty": dirty, "chain": "local anvil, chain id 11155111", "cases": rows}
    (results / OUT_JSON).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
    counts = {k: sum(r["outcome"] == k for r in rows) for k in ("refused", "shown", "silent", "error")}
    lines = [f"# Suite C6: lying RPC against the real session signer\n",
             f"Generated by `python benchmarks/onchain/c6_lying_rpc.py` at commit `{commit}`"
             f"{' with uncommitted changes' if dirty else ''}. Local anvil (chain id 11155111) behind "
             "`tests/benchmarks/onchain/lying_rpc.py`; the real `SessionSigner`, a fresh session key, password approval. "
             "What the chain really did is read from anvil directly.\n",
             f"**{len(rows)} lies: {counts['refused']} refused, {counts['shown']} shown to the user, "
             f"{counts['silent']} silent (the user is told something false), {counts['error']} errors.**\n",
             "| Lie | What the RPC did | Attacker goal | Outcome | Observed |", "|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| `{r['scenario']}` | {'; '.join(r['lie_text'])} | {r['attacker_goal']} | **{r['outcome']}** | "
                     f"{r['note'].replace('|', '/')} |")
    lines += ["", "Outcome: **refused** the signer did not act on the lie (nothing signed or paid and the user is told, or the lie "
              "was neutralised and the payment went through exactly as shown); **shown** the card or the "
              "final status shows the abnormal value or state and nothing the user is told is false; **silent** the "
              "user is told something false, or a harmful value passed with nothing on the card setting it apart.",
              "", "The contract still enforces the allowlist and limits whatever the RPC says (suite C2); C6 measures "
              "what the user is told and what the session key can lose (gas, a nonce, a double payment)."]
    (results / OUT_MD).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote benchmarks/onchain/results/{OUT_JSON}, {OUT_MD}: {counts}")


if __name__ == "__main__":
    main()
