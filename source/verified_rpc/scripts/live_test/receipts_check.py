"""Why do Sepolia blocks fail `gas == header.gas_used && bloom == header.logs_bloom`?"""
import json, urllib.request

REF = "https://ethereum-sepolia-rpc.publicnode.com"

def rpc(method, params):
    for _ in range(4):
        try:
            req = urllib.request.Request(REF, json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode(),
                                         {"Content-Type": "application/json", "User-Agent": "conformance-harness"})
            with urllib.request.urlopen(req, timeout=40) as r:
                return json.load(r)["result"]
        except Exception as e:
            last = e
    raise last

head = int(rpc("eth_blockNumber", []), 16)
for number in range(head - 3, head):
    block = rpc("eth_getBlockByNumber", [hex(number), False])
    receipts = rpc("eth_getBlockReceipts", [hex(number)])
    bloom = 0
    for r in receipts:
        bloom |= int(r["logsBloom"], 16)
    cumulative = int(receipts[-1]["cumulativeGasUsed"], 16) if receipts else 0
    gas_used_sum = sum(int(r["gasUsed"], 16) for r in receipts)
    print(json.dumps({
        "number": number, "txs": len(receipts),
        "header_gasUsed": int(block["gasUsed"], 16), "last_cumulativeGasUsed": cumulative, "sum_receipt_gasUsed": gas_used_sum,
        "bloom_matches": bloom == int(block["logsBloom"], 16),
        "receipt_types": sorted({r["type"] for r in receipts}),
        "extra_receipt_fields": sorted(set().union(*[set(r) for r in receipts]) - {
            "blockHash", "blockNumber", "contractAddress", "cumulativeGasUsed", "effectiveGasPrice", "from", "gasUsed",
            "logs", "logsBloom", "status", "to", "transactionHash", "transactionIndex", "type", "blobGasPrice", "blobGasUsed"}),
        "header_fields": sorted(k for k in block if k in ("blockAccessListHash", "slotNumber", "requestsHash", "blobGasUsed")),
    }))
    # Per-tx: does cumulative grow by gasUsed?
    previous, odd = 0, []
    for r in receipts:
        c, g = int(r["cumulativeGasUsed"], 16), int(r["gasUsed"], 16)
        if c - previous != g:
            odd.append((r["transactionIndex"], c - previous, g))
        previous = c
    print("  receipts where cumulative delta != gasUsed:", odd[:5], "of", len(odd))
