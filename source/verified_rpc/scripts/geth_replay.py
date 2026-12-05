#!/usr/bin/env python3
"""Replays the crawler's reviewed executions in Geth's `evm t8n` over the same state and compares.

Producing the inputs (writes pre-state, block environment, transaction and the crawler's own results):

    REPLAY_EXPORT_DIR=/tmp/replay cargo test --locked --offline

Replaying (the evm binary comes from a pinned geth-alltools release, kept outside the repo):

    python3 scripts/geth_replay.py /tmp/replay --evm ~/geth/geth-alltools-linux-amd64-1.17.10-1df30b18/evm

Per case it compares status, gas used and the listed post-state balances and storage. Where the case
is signed by a public fixture key (so the gas limit can be varied) it also checks the crawler's gas
estimate: the transaction must succeed in Geth at the estimate, and the smallest gas limit that
succeeds in Geth (a bisection) is reported next to it. An estimate below that minimum is a mismatch;
one above it is reported as conservative. Exit status is non-zero on any mismatch.
"""
import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

# Geth runs these after every block; none touches the transaction under test, so inert stubs stand in.
SYSTEM_CONTRACTS = (
    "0x00000961ef480eb55e80d19ad83579a64c007002",
    "0x0000bbddc7ce488642fb579f8b00f3a590007251",
    "0x0000bff46984e3725691fa540a8c7589300d8282",
    "0x000064d678505ad48f8ccb093bc65613800e8282",
)


def rlp_string(data: bytes) -> bytes:
    if len(data) == 1 and data[0] < 0x80:
        return data
    return length_prefix(len(data), 0x80) + data


def rlp_list(items: list[bytes]) -> bytes:
    body = b"".join(items)
    return length_prefix(len(body), 0xC0) + body


def length_prefix(length: int, offset: int) -> bytes:
    if length < 56:
        return bytes([offset + length])
    size = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(size)]) + size


def run_t8n(evm: str, case_dir: Path, fork: str, gas_limit: int | None = None) -> dict:
    with tempfile.TemporaryDirectory() as scratch:
        scratch = Path(scratch)
        env = json.loads((case_dir / "env.json").read_text())
        env.setdefault("withdrawals", [])
        (scratch / "env.json").write_text(json.dumps(env))
        alloc = json.loads((case_dir / "alloc.json").read_text())
        for contract in SYSTEM_CONTRACTS:
            alloc.setdefault(contract, {"balance": "0x0", "nonce": "0x1", "code": "0x00", "storage": {}})
        (scratch / "alloc.json").write_text(json.dumps(alloc))
        if (case_dir / "txs.json").exists():
            txs = json.loads((case_dir / "txs.json").read_text())
            for tx in txs:
                # t8n signs with `secretKey`, but still parses a signature: placeholders are overwritten.
                tx.update({"v": "0x0", "r": "0x0", "s": "0x0"})
            if gas_limit is not None:
                txs[0]["gas"] = hex(gas_limit)
            txs_path = scratch / "txs.json"
            txs_path.write_text(json.dumps(txs))
        else:
            raw = bytes.fromhex(json.loads((case_dir / "txs.rlp.json").read_text()).removeprefix("0x"))
            txs_path = scratch / "txs.rlp"
            txs_path.write_text(json.dumps("0x" + rlp_list([rlp_string(raw)]).hex()))
        command = [
            evm, "t8n",
            "--input.alloc", str(scratch / "alloc.json"),
            "--input.env", str(scratch / "env.json"),
            "--input.txs", str(txs_path),
            "--state.fork", fork, "--state.chainid", "11155111",
            "--output.result", "stdout", "--output.alloc", "stdout", "--output.body", "",
        ]
        done = subprocess.run(command, capture_output=True, text=True, timeout=120)
    if done.returncode != 0:
        raise RuntimeError(f"t8n failed ({done.returncode}): {done.stderr.strip()[:500]}")
    return json.loads(done.stdout)


def outcome(output: dict):
    """(status, gas used) of the single transaction, or None when Geth rejected it."""
    if output["result"].get("rejected"):
        return None
    receipt = output["result"]["receipts"][0]
    return int(receipt["status"], 16), int(receipt["gasUsed"], 16)


def minimal_gas(evm: str, case_dir: Path, fork: str, high: int) -> int | None:
    """The smallest gas limit with which the transaction succeeds in Geth."""
    def succeeds(limit: int) -> bool:
        try:
            result = outcome(run_t8n(evm, case_dir, fork, limit))
        except RuntimeError:
            return False
        return result is not None and result[0] == 1

    if not succeeds(high):
        return None
    low = 21_000 - 1
    while high - low > 1:
        middle = (low + high) // 2
        if succeeds(middle):
            high = middle
        else:
            low = middle
    return high


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--evm", required=True)
    parser.add_argument("--fork", default="Amsterdam")
    args = parser.parse_args()
    failures = 0
    for case_dir in sorted(p for p in args.directory.iterdir() if (p / "crawler.json").exists()):
        crawler = json.loads((case_dir / "crawler.json").read_text())
        notes, problems = [], []
        try:
            output = run_t8n(args.evm, case_dir, args.fork)
        except RuntimeError as error:
            print(f"{case_dir.name}: NOT REPLAYED: {error}")
            failures += 1
            continue
        got = outcome(output)
        if got is None:
            print(f"{case_dir.name}: MISMATCH, geth rejected the transaction: {output['result']['rejected']}")
            failures += 1
            continue
        status, gas = got
        if status != crawler["status"]:
            problems.append(f"status geth={status} crawler={crawler['status']}")
        if gas != crawler["gasUsed"]:
            problems.append(f"gasUsed geth={gas} crawler={crawler['gasUsed']}")
        alloc = {key.lower(): value for key, value in output["alloc"].items()}
        for address, expected in crawler["balances"].items():
            have = int(alloc.get(address.lower(), {}).get("balance", "0x0"), 16)
            if have != int(expected, 16):
                problems.append(f"balance of {address} geth={have:#x} crawler={expected}")
        for key, expected in crawler["slots"].items():
            address, slot = key.split(":")
            storage = {int(k, 16): int(v, 16) for k, v in alloc.get(address.lower(), {}).get("storage", {}).items()}
            have = storage.get(int(slot, 16), 0)
            if have != int(expected, 16):
                problems.append(f"slot {slot} of {address} geth={have:#x} crawler={expected}")
        if crawler.get("estimate") is not None:
            if (case_dir / "txs.json").exists():
                estimate = crawler["estimate"]
                at_estimate = None
                try:
                    at_estimate = outcome(run_t8n(args.evm, case_dir, args.fork, estimate))
                except RuntimeError:
                    pass
                minimum = minimal_gas(args.evm, case_dir, args.fork, max(estimate, gas) * 2)
                if at_estimate is None or at_estimate[0] != 1:
                    problems.append(f"the crawler's estimate {estimate} does not succeed in geth")
                if minimum is None:
                    problems.append("geth finds no gas limit that succeeds")
                elif estimate < minimum:
                    problems.append(f"estimate {estimate} is below geth's minimum {minimum}")
                elif estimate == minimum:
                    notes.append(f"estimate {estimate} equals geth's minimal gas limit")
                else:
                    notes.append(f"estimate {estimate} is {estimate - minimum} above geth's minimal gas limit {minimum} (conservative)")
            else:
                notes.append(f"estimate {crawler['estimate']} not compared: bytes carry a captured signature, so the gas limit cannot be varied")
        verdict = "MISMATCH " + "; ".join(problems) if problems else "match"
        print(f"{case_dir.name}: {verdict} (status {status}, gas {gas}, fork {args.fork}) {'; '.join(notes)}")
        failures += bool(problems)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
