"""Differential functional test: crawler (provider-free) vs an isolated reference node.

Every local request is pinned to the crawler's served block number; the same
request goes to the reference at that block. Reference calls are made only by
this harness and are counted separately. Writes one JSON line per check.
"""
import json, sys, time, urllib.request

LOCAL = "http://127.0.0.1:8010/rpc"
REFERENCE = "https://ethereum-sepolia-rpc.publicnode.com"
OUT = sys.argv[1]
ROUND = sys.argv[2] if len(sys.argv) > 2 else "1"
ref_calls = 0

WETH = "0xfff9976782d46cc05630d1f6ebab18b2324d6b14"
USDC = "0x1c7d4b196cb0c7b01d743fbc6116a902379c7238"
UNI_FACTORY = "0x0227628f3f023bb0b980b67d528571c95c6dac1c"
UNI_QUOTER_V2 = "0xed1f6473345f45b75f8179591dd5ba1888cf2fb3"
UNI_ROUTER02 = "0x3bfa4769fb09eefc5a80d6e87c3b9c650f7ae48e"
AAVE_POOL = "0x6ae43d3271ff6888e7fc43fd7321a503ff738951"
AAVE_PROVIDER = "0x012bac54348c0e635dcac9d5fb99f06f24136c9a"
ABSENT = "0x1234567890abcdef1234567890abcdef12345678"
ZERO = "0x0000000000000000000000000000000000000000"


def rpc(url, method, params, timeout=40):
    body = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()
    req = urllib.request.Request(url, body, {"Content-Type": "application/json", "User-Agent": "conformance-harness"})
    started = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            reply = json.load(r)
    except Exception as e:
        reply = {"error": {"code": "transport", "message": repr(e)}}
    return reply, round((time.monotonic() - started) * 1000)


def local(method, params, timeout=40):
    return rpc(LOCAL, method, params, timeout)


def reference(method, params):
    global ref_calls
    ref_calls += 1
    return rpc(REFERENCE, method, params)


def pad(address):
    return address[2:].lower().rjust(64, "0")


waited_s = 0.0


def served(wait=30):
    """The served block; waits up to `wait` s for serving (time is recorded)."""
    global waited_s
    started = time.monotonic()
    while True:
        status, _ = local("crawler_balStatus", [])
        result = status.get("result") or {}
        head = result.get("served_head") if result.get("serving_local") else None
        if head:
            waited_s += time.monotonic() - started
            return head["number"]
        if time.monotonic() - started >= wait:
            waited_s += time.monotonic() - started
            return None
        time.sleep(2)


def norm(value):
    if isinstance(value, str):
        return value.lower()
    if isinstance(value, list):
        return [norm(v) for v in value]
    if isinstance(value, dict):
        return {k: norm(v) for k, v in value.items()}
    return value


results = []


def check(name, method, params_at, compare="exact", ref_params_at=None, tolerance=0.0):
    """params_at(block_hex) -> params. Retries once if the head moved."""
    for attempt in range(3):
        number = served()
        if number is None:
            row = dict(name=name, method=method, outcome="not_serving")
            break
        tag = hex(number)
        lres, lms = local(method, params_at(tag))
        err = (lres.get("error") or {}).get("message", "")
        if "other_block" in err or ("head" in err and "moved" in err):
            continue
        row = dict(name=name, method=method, block=number, local_ms=lms,
                   local=lres.get("result"), local_error=lres.get("error"))
        if compare != "none":
            rres, rms = reference(method, (ref_params_at or params_at)(tag))
            row.update(reference=rres.get("result"), reference_error=rres.get("error"), reference_ms=rms)
            if row["local_error"] is not None:
                row["outcome"] = "local_error"
            elif row["reference_error"] is not None:
                row["outcome"] = "reference_error"
            elif compare == "exact":
                row["outcome"] = "match" if norm(row["local"]) == norm(row["reference"]) else "MISMATCH"
            elif compare == "gas":
                a, b = int(row["local"], 16), int(row["reference"], 16)
                row["outcome"] = "match" if abs(a - b) <= max(b * tolerance, 0) else "MISMATCH"
                row["diff"] = a - b
            elif callable(compare):
                row["outcome"] = compare(row["local"], row["reference"])
        else:
            row["outcome"] = "ok" if row["local_error"] is None else "local_error"
        break
    else:
        row = dict(name=name, method=method, outcome="head_moved_3x")
    row["round"] = ROUND
    results.append(row)
    print(json.dumps({k: (str(v)[:160] if k in ("local", "reference", "local_error", "reference_error") else v)
                      for k, v in row.items()}), flush=True)
    return row


def call(to, data, frm=None, value=None):
    obj = {"to": to, "data": data}
    if frm: obj["from"] = frm
    if value: obj["value"] = value
    return obj


# --- discover live accounts from the served block --------------------------------
number = served(120)
sender, tx_hash, found_via = ZERO, None, None
for back in range(6):
    if number is None:
        break
    for source, fn in (("local", local), ("reference", reference)):
        block, _ = fn("eth_getBlockByNumber", [hex(number - back), True])
        txs = ((block.get("result") or {}).get("transactions") or [])
        eoa = [tx for tx in txs if tx.get("from") and tx.get("type") in ("0x0", "0x2")]
        if eoa:
            sender, tx_hash, found_via = eoa[0]["from"], eoa[0]["hash"], f"{source}@-{back}"
            break
    if found_via:
        break
print(json.dumps({"served": number, "sender": sender, "tx": tx_hash, "found_via": found_via}), flush=True)

# --- reads ---------------------------------------------------------------------
for name, address in [("weth", WETH), ("zero", ZERO), ("absent", ABSENT), ("sender", sender)]:
    check(f"balance_{name}", "eth_getBalance", lambda t, a=address: [a, t])
    check(f"nonce_{name}", "eth_getTransactionCount", lambda t, a=address: [a, t])
for name, address in [("weth", WETH), ("uni_router", UNI_ROUTER02), ("aave_pool", AAVE_POOL), ("absent", ABSENT)]:
    check(f"code_{name}", "eth_getCode", lambda t, a=address: [a, t])
for slot in ["0x0", "0x1", "0x2", "0x3", "0x12345"]:
    check(f"storage_weth_{slot}", "eth_getStorageAt", lambda t, s=slot: [WETH, s, t])
check("storage_absent_account", "eth_getStorageAt", lambda t: [ABSENT, "0x0", t])

# --- calls ------------------------------------------------------------------------
for name, data in [("name", "0x06fdde03"), ("symbol", "0x95d89b41"), ("decimals", "0x313ce567"),
                   ("totalSupply", "0x18160ddd"), ("balanceOf_sender", "0x70a08231" + pad(sender))]:
    check(f"call_weth_{name}", "eth_call", lambda t, d=data: [call(WETH, d), t])
pool_row = check("call_uni_getPool", "eth_call",
                 lambda t: [call(UNI_FACTORY, "0x1698ee82" + pad(WETH) + pad(USDC) + "bb8".rjust(64, "0")), t])
pool = None
if isinstance(pool_row.get("local"), str) and len(pool_row["local"]) >= 66:
    pool = "0x" + pool_row["local"][-40:]
if pool and int(pool, 16):
    check("call_uni_pool_slot0", "eth_call", lambda t: [call(pool, "0x3850c7bd"), t])
    check("call_uni_pool_liquidity", "eth_call", lambda t: [call(pool, "0x1a686502"), t])
# QuoterV2.quoteExactInputSingle((WETH, USDC, 0.01 ether, 3000, 0)): deep dependency chain.
quote = ("0xc6a5026a" + pad(WETH) + pad(USDC) + hex(10**16)[2:].rjust(64, "0") + "bb8".rjust(64, "0") + "0" * 64)
check("call_uni_quote_weth_usdc", "eth_call", lambda t: [call(UNI_QUOTER_V2, quote), t])
check("call_aave_getReservesList", "eth_call", lambda t: [call(AAVE_POOL, "0xd1946dbc"), t])
check("call_aave_getReserveData_weth", "eth_call", lambda t: [call(AAVE_POOL, "0x35ea6a75" + pad(WETH)), t])
check("call_aave_userAccountData", "eth_call", lambda t: [call(AAVE_POOL, "0xbf92857c" + pad(sender)), t])
check("call_absent_contract", "eth_call", lambda t: [call(ABSENT, "0x06fdde03"), t])
check("call_revert_weth_withdraw_too_much", "eth_call",
      lambda t: [call(WETH, "0x2e1a7d4d" + "f" * 64, frm=ABSENT), t])

# --- estimates and access lists ----------------------------------------------------
check("estimate_eth_transfer", "eth_estimateGas", lambda t: [{"from": sender, "to": ABSENT, "value": "0x1"}, t], compare="gas", tolerance=0.016)
check("estimate_weth_deposit", "eth_estimateGas", lambda t: [{"from": sender, "to": WETH, "value": "0x1", "data": "0xd0e30db0"}, t], compare="gas", tolerance=0.016)
check("estimate_quote", "eth_estimateGas", lambda t: [call(UNI_QUOTER_V2, quote, frm=sender), t], compare="gas", tolerance=0.016)
check("access_list_weth_deposit", "eth_createAccessList",
      lambda t: [{"from": sender, "to": WETH, "value": "0x1", "data": "0xd0e30db0"}, t])

# --- proofs, fees, blocks, logs, receipts ------------------------------------------
check("proof_weth", "eth_getProof", lambda t: [WETH, ["0x0", "0x3"], t])
check("proof_absent", "eth_getProof", lambda t: [ABSENT, ["0x0"], t])
check("fee_history_5_rewards", "eth_feeHistory", lambda t: ["0x5", t, [10, 50, 90]])
check("fee_history_20", "eth_feeHistory", lambda t: ["0x14", t, []])
check("block_served", "eth_getBlockByNumber", lambda t: [t, False],
      compare=lambda l, r: "match" if l and r and l.get("hash") == r.get("hash") else "MISMATCH")
transfer = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
check("logs_weth_transfer_3_blocks", "eth_getLogs",
      lambda t: [{"fromBlock": hex(int(t, 16) - 2), "toBlock": t, "address": WETH, "topics": [transfer]}])
check("logs_all_1_block", "eth_getLogs", lambda t: [{"fromBlock": t, "toBlock": t}],
      compare=lambda l, r: "match" if isinstance(l, list) and isinstance(r, list) and len(l) == len(r) else "MISMATCH")
if tx_hash:
    check("receipt_recent", "eth_getTransactionReceipt", lambda t: [tx_hash],
          compare=lambda l, r: "match" if l and r and all(norm(l.get(k)) == norm(r.get(k)) for k in
                                ("status", "gasUsed", "cumulativeGasUsed", "blockHash", "logsBloom")) else "MISMATCH")
for method in ["eth_blockNumber", "eth_chainId", "eth_syncing", "eth_gasPrice", "eth_maxPriorityFeePerGas"]:
    check(method, method, lambda t: [], compare="none")
check("prefetch", "crawler_prefetch", lambda t: [[UNI_ROUTER02, AAVE_POOL, AAVE_PROVIDER], {"storage": True}], compare="none")
check("preload_small", "crawler_preloadStorage", lambda t: [AAVE_PROVIDER], compare="none")

with open(OUT, "a") as out:
    for row in results:
        out.write(json.dumps(row) + "\n")
summary = {}
for row in results:
    summary[row["outcome"]] = summary.get(row["outcome"], 0) + 1
print(json.dumps({"round": ROUND, "summary": summary, "reference_calls": ref_calls,
                  "waited_for_serving_s": round(waited_s, 1)}), flush=True)
