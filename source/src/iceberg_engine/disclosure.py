"""What of the user's data leaves this computer, and to whom: shown on the approval card (before signing), under the
transaction hash (after), and as one line where wallet reads happen (Wallet tab, account home).

Each item is {"who": recipient, "what": what it gets}. Only facts this engine knows are stated:
  - what a transaction makes public on-chain, from the exact call on the approval card;
  - the route, from the configured RPC and the RPC Handler's own status (`crawler_walletStatus`).
The handler does not report which route one transaction took, so the broadcast line says what happens in each case
(Tor session, else directly) rather than claiming one. A contact name typed by the user is never in these lines:
it stays on this computer."""

# TUNABLE PARAMETERS
ROUTE_CACHE_S = 15            # the handler's status is read at most this often (pw.status polls)
SHOWN_REQUESTS = 40           # distinct requests listed per payment; the rest are counted in one line

import os
import threading
import time
from urllib.parse import urlsplit

PUBLIC = "Public chain (anyone, permanently)"
PEERS = "Ethereum peers"

# Why a payment makes each request, shown under it. By JSON-RPC method, then (eth_call) by the contract function.
WHY_METHOD = {
    "eth_chainId": "to confirm the network is Sepolia before signing",
    "eth_blockNumber": "the latest block number, to know how current the other answers are",
    "eth_getBlockByNumber": "the latest block (its time and base fee), to date the checks and set the fee",
    "eth_getBlockByHash": "a block, to confirm where the transaction landed",
    "eth_getBlockReceipts": "a block's receipts, to confirm the transaction",
    "eth_feeHistory": "recent gas prices, to set the fee",
    "eth_maxPriorityFeePerGas": "the current tip, to set the fee",
    "eth_gasPrice": "the current gas price, to set the fee",
    "eth_blobBaseFee": "the current blob fee, to set the fee",
    "eth_getBalance": "the ETH balance, to check the payment and its gas fit",
    "eth_getTransactionCount": "the session key's next nonce, which the transaction must carry",
    "eth_estimateGas": "how much gas the transaction needs, so it does not run out",
    "eth_createAccessList": "which storage the transaction touches, to price its gas",
    "eth_call": "a dry run of the transaction, to see it would succeed before it is signed",
    "eth_getCode": "whether the address holds contract code (the wallet is deployed; what the recipient is)",
    "eth_getStorageAt": "a value stored in the wallet contract",
    "eth_getProof": "a value stored in the wallet contract, with a proof to check it",
    "eth_getLogs": "the contract's past events (payment history)",
    "eth_sendRawTransaction": "the payment itself, to be broadcast",
    "eth_sendRawTransactionSync": "the payment itself, to be broadcast",
    "eth_getTransactionReceipt": "whether the transaction was mined and succeeded",
    "eth_getTransactionByHash": "whether the network has the transaction",
}
WHY_FUNCTION = {
    **dict.fromkeys(("remainingToday", "spentToday", "spendDay"),
                    "the wallet's daily ETH limit left, which the payment is checked against"),
    **dict.fromkeys(("tokenRemainingToday", "tokenLimits"), "the wallet's daily token limit left"),
    **dict.fromkeys(("vaultRemainingToday", "vaultSpentToday", "vaultSpendDay", "vaultDailyLimit"),
                    "the private-vault daily limit left"),
    "isAllowedRecipient": "whether the recipient is on the wallet's allowlist",
    "paused": "whether the wallet is frozen (a frozen wallet cannot pay)",
    **dict.fromkeys(("owner", "session", "guardian"), "which keys control the wallet, to confirm this session key may sign"),
    **dict.fromkeys(("privateVault", "denomination", "hasher", "verifier"), "the private vault's settings"),
    **dict.fromkeys(("mandateCount", "activeMandates", "mandates"), "the wallet's standing payment rules (mandates)"),
    "balanceOf": "the token balance, to check the payment fits",
    "quoteExactInputSingle": "a Uniswap price quote, to bound what the swap must return",
    **dict.fromkeys(("swapRouter", "weth", "swapFee"), "the wallet's swap settings"),
    **dict.fromkeys(("lendingPool", "lendingWeth", "minHealthFactor", "getUserAccountData", "getReserveData",
                     "getAssetPrice"), "the Aave position and prices, to check the loan stays safe"),
    **dict.fromkeys(("minter", "maxMintsPerDay", "mintsLeftToday", "totalSupply", "ownerOf", "tokenURI", "MAX_URI_BYTES"),
                    "the NFT collection's mint limits and tokens"),
}


def why(item: dict) -> str:
    """Why a payment made this request, in a few words ("" if this engine does not know the method)."""
    method, fn = item.get("method"), item.get("fn")
    if method == "eth_call":
        if fn in WHY_FUNCTION:
            return WHY_FUNCTION[fn]
        # a PolicyWallet function that is not a read (execute, transferToken...) is the payment's dry run
        return WHY_METHOD["eth_call"] if fn else "a read of another contract (a token's details, for example)"
    return WHY_METHOD.get(method, "")

_cache: tuple[float, dict] | None = None
_cache_lock = threading.Lock()


def route(force: bool = False) -> dict:
    """{"handler": bool, "host": str, "status": crawler status or None}. Never raises."""
    global _cache
    with _cache_lock:
        if not force and _cache is not None and time.monotonic() - _cache[0] < ROUTE_CACHE_S:
            return _cache[1]
    from . import admin
    try:
        _, config, _, _, _ = admin._pw()
        url = config.rpc_url()
    except Exception:   # noqa: BLE001 - no PolicyWallet support: nothing is sent anyway
        return {"handler": False, "host": "?", "status": None}
    handler = url == admin.CRAWLER_RPC_URL
    # ICEBERG_NO_HANDLER_WARMUP: the tests, which must never reach the developer's running handler (see warmup.py)
    status = None if not handler else {"reachable": False} if os.environ.get("ICEBERG_NO_HANDLER_WARMUP") else admin._crawler_status(url)
    out = {"handler": handler, "host": urlsplit(url).hostname or "?", "status": status}   # host only: a path can hold an API key
    with _cache_lock:
        _cache = (time.monotonic(), out)
    return out


def _how(st: dict) -> str:
    """The route of the handler's outside requests (provider and proof endpoints share it)."""
    return {"tor": "over Tor: it sees a Tor exit, not this computer's IP",
            "starting": "over Tor once Tor has started (they wait until then)",
            "direct": "directly, because Tor is unavailable: it sees this computer's IP",
            "off": "directly (Tor is off): it sees this computer's IP",
            "blocked": "none at the moment: Tor is unavailable and direct requests are off, so such reads fail"}.get(
                (st.get("egress") or {}).get("mode"), "the route is unknown (an older RPC Handler)")


def _provider(st: dict) -> dict | None:
    """The fallback provider's line: wallet reads the local state cannot answer."""
    p = st.get("fallback_provider")
    if not p:
        return None
    return {"who": p, "what": f"wallet addresses and the reads this computer cannot answer itself, {_how(st)}"}


def _proof_hosts(st: dict) -> str | None:
    """The proof endpoints, named; None when the handler has none. A handler that does not report them (older than
    2026-12-04) is assumed to have them, as the shipped profile does."""
    hosts = st.get("proof_endpoints")
    if hosts is None:
        return "the proof endpoints in the RPC Handler's profile (this build does not name them)"
    return ", ".join(hosts) or None


def _proofs(st: dict) -> dict | None:
    """The proof endpoints' line: a first read of an account that Ethereum peers (over Tor) did not serve."""
    hosts = _proof_hosts(st)
    if hosts is None:
        return None
    return {"who": hosts, "what": "the address of an account read for the first time, when Ethereum peers over Tor do "
                                  f"not serve it (one endpoint per lookup), {_how(st)}. The answer is checked against "
                                  "verified chain state, so it counts as answered locally"}


def reads(r: dict | None = None) -> list[dict]:
    """Who sees wallet reads (balance, limits, payment checks)."""
    r = r or route()
    if not r["handler"]:
        return [{"who": r["host"], "what": "every wallet read: your wallet and session-key addresses, balances and "
                                          "limits, with this computer's IP and any API key in the RPC URL"}]
    st = r["status"] or {}
    if not st.get("reachable"):
        return [{"who": "RPC Handler", "what": "not answering: no reads go out until it is back"}]
    out = [{"who": "This computer", "what": "reads answered from verified local chain state send nothing out, once "
                                            "the account is known (its first read is fetched as below)"}]
    for line in (_proofs(st), _provider(st)):
        if line is not None:
            out.append(line)
    return out


def _send(r: dict) -> list[dict]:
    """Who gets the signed transaction, and the reads made to build and check it."""
    if not r["handler"]:
        return [{"who": r["host"], "what": "the signed transaction and the wallet reads before and after it, with this "
                                          "computer's IP and any API key in the RPC URL"}]
    st = r["status"] or {}
    if not st.get("reachable"):
        return [{"who": "RPC Handler", "what": "did not answer: the route of this transaction is unknown"}]
    b = st.get("broadcast")
    if b is None:
        tx = {"who": PEERS, "what": "the signed transaction, directly from this computer (Tor broadcast is off): "
                                    "they see its IP"}
    elif b.get("ready"):
        tx = {"who": PEERS, "what": f"the signed transaction over a Tor session ({b['ready']} ready now). If none is "
                                    "ready when it is sent, it goes out directly and peers see this computer's IP"}
    else:
        tx = {"who": PEERS, "what": "the signed transaction. No Tor session is ready now: unless one opens first, it "
                                    "goes out directly and peers see this computer's IP"}
    out = [tx]
    for line in (_proofs(st), _provider(st)):
        if line is not None:
            out.append(line)
    return out


def _amount(units, decimals) -> str:
    from policy_wallet.assets import show
    try:
        return show(int(units), int(decimals))
    except (TypeError, ValueError):
        return str(units)


def _public(payload: dict) -> str | None:
    """What the transaction makes public, from its exact call. None for an unknown call."""
    c = payload.get("call") if isinstance(payload.get("call"), dict) else {}
    fn = c.get("function")
    wallet, key = payload.get("wallet", "?"), payload.get("sessionKey", "?")
    # The session key's ADDRESS: it is the transaction's sender, so it is public by design. The key itself never
    # leaves this computer (encrypted on disk, unlocked only to sign).
    head = f"your wallet {wallet} and its session-key address {key} (the sender, which pays the gas), the time"
    if fn == "execute":
        return f"{head}, the recipient {c.get('to')} and {_amount(c.get('valueWei'), 18)} ETH"
    if fn == "transferToken":
        return f"{head}, the recipient {c.get('to')} and {_amount(c.get('amount'), c.get('decimals', 18))} {c.get('symbol')}"
    if fn == "depositToVault":
        n = c.get("notes", 1)
        return (f"{head}, a deposit of {_amount(c.get('amountWei'), 18)} ETH into vault {c.get('vault')}"
                f"{f' in {n} transactions' if n and n > 1 else ''} and an encrypted note only the recipient can open. "
                "Not public: who it is for")
    if fn == "swap":
        return (f"{head}, a Uniswap swap of {_amount(c.get('amountIn'), c.get('decimalsIn', 18))} {c.get('assetIn')} "
                f"for {c.get('assetOut')}, and the amount received")
    if fn in ("wrap", "unwrap"):
        return f"{head}, that it {fn}ped {_amount(c.get('amount'), 18)} {c.get('assetIn')} into {c.get('assetOut')}"
    if fn in ("supply", "withdraw", "borrow", "repay"):
        amount = "everything" if c.get("amount") == "max" else _amount(c.get("amount"), c.get("decimals", 18))
        return f"{head}, an Aave {fn} of {amount} {c.get('asset')}, and the wallet's Aave position from then on"
    if fn == "mint":
        return (f"{head}, the NFT's image, name and description (cannot be deleted), its collection "
                f"{c.get('collection')} and owner {c.get('owner')}")
    if fn == "pause":
        return f"{head}, and that the wallet is frozen"
    return None


def requests(items: list | None, r: dict | None = None) -> list[dict]:
    """The requests one payment actually made (policy_wallet.rpc.record_requests), as {"who", "what", "why"} lines
    ("why" only when this engine knows the method, see WHY_METHOD): each
    request that left this computer on its own line (repeats folded into one, "x3"), the ones the RPC Handler answered
    from local chain state counted in one line. A request is listed under who received it: the configured RPC when it
    is not the local handler, the handler's fallback provider when the handler says the provider answered it,
    Ethereum peers for the signed transaction."""
    if not items:
        return []
    r = r or route()
    st = r.get("status") or {}
    provider = st.get("fallback_provider") or "the fallback provider"
    seen: dict[tuple[str, str, str], int] = {}
    local = unknown = 0
    labelled = any(it.get("source") in ("verified", "provisional", "provider") for it in items)
    for it in items:
        method, about, source = it.get("method", "?"), it.get("about") or "", it.get("source")
        if not r.get("handler") or source == "remote":
            who = r.get("host", "?")
        elif method == "eth_sendRawTransaction":
            who = PEERS          # the handler sends transactions to peers only, never to its provider
        elif source == "provider":
            who = provider
        elif source in ("verified", "provisional"):
            local += 1
            continue
        else:
            unknown += 1
            continue
        key = (who, f"{method} {about}".strip(), why(it))
        seen[key] = seen.get(key, 0) + 1
    out = [{"who": who, "what": what + (f" (x{n})" if n > 1 else ""), **({"why": need} if need else {})}
           for (who, what, need), n in list(seen.items())[:SHOWN_REQUESTS]]
    if len(seen) > SHOWN_REQUESTS:
        out.append({"who": "...", "what": f"{len(seen) - SHOWN_REQUESTS} more requests not listed"})
    if local:
        # "verified" includes an account fetched by eth_getProof from a proof endpoint and checked here: say so
        first = (f"; an account read for the first time may have been fetched, with its address, from Ethereum peers "
                 f"over Tor or from {hosts}" if (hosts := _proof_hosts(st)) and r.get("handler") else "")
        out.append({"who": "This computer", "what": f"{local} read{'s' if local > 1 else ''} answered by the RPC Handler "
                                                    f"from verified chain state, none of them sent to {provider}{first}"})
    if unknown:   # no label: assume the worst, that the provider got them
        cause = ("this RPC Handler build does not label its answers; rebuild it" if not labelled
               else "the request failed or the handler gave no label")
        out.append({"who": "Unknown", "what": f"{unknown} read{'s' if unknown > 1 else ''} with no answer source ({cause}): "
                                              f"each may have gone to {provider}"})
    return out


def payment(preview: dict, r: dict | None = None) -> list[dict]:
    """The approval card's list: what this action sends out, and to whom."""
    from policy_wallet.specs import CONTACT_ACTIONS
    if preview.get("action") in CONTACT_ACTIONS.values():
        return [{"who": "Nobody", "what": "the address book is a file on this computer: nothing is signed or sent"}]
    payload = preview.get("payload") if isinstance(preview.get("payload"), dict) else {}
    out = []
    if (what := _public(payload)) is not None:
        out.append({"who": PUBLIC, "what": what})
    return out + _send(r or route())
