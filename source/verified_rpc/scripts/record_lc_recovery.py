# TUNABLE PARAMETERS
BEACON = "https://lodestar-sepolia.chainsafe.io"   # the declared consensus endpoint (test tooling only)
SLOTS_PER_EPOCH, EPOCHS_PER_PERIOD = 32, 256
RECENT = (1429, 230)       # (period, epoch in period) of the checkpoint inside the age limit
OLD = (1426, 240)          # (period, epoch in period) of a checkpoint about four periods old
FIRST_PERIOD, PERIODS = 1426, 5

"""Validation tooling only: records real Sepolia light-client objects (bootstraps for two past finalized checkpoints,
period updates, the current finality and optimistic updates) as test fixtures for offline-recovery tests.

    python3 -I scripts/record_lc_recovery.py src/testdata/lc_recovery
"""
import json
import sys
import time
import urllib.request
from pathlib import Path


def get(path):
    for attempt in range(4):
        try:
            req = urllib.request.Request(BEACON + path, headers={"Accept": "application/json", "User-Agent": "lc-fixture"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            time.sleep(2 + attempt * 3)
    raise SystemExit(f"failed: {path}")


def checkpoint(period, epoch):
    """The checkpoint block root of that epoch: the block at its first slot, or the last one before it."""
    slot = (period * EPOCHS_PER_PERIOD + epoch) * SLOTS_PER_EPOCH
    for s in range(slot, slot - 32, -1):
        header = get(f"/eth/v1/beacon/headers/{s}")
        if header:
            return slot, s, header["data"]["root"]
    raise SystemExit(f"no block near slot {slot}")


def main():
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    meta = {"source": BEACON, "recorded_unix": int(time.time())}
    for name, (period, epoch) in (("recent", RECENT), ("old", OLD)):
        epoch_slot, block_slot, root = checkpoint(period, epoch)
        boot = get(f"/eth/v1/beacon/light_client/bootstrap/{root}")
        if boot is None:
            raise SystemExit(f"endpoint serves no bootstrap for {root} (slot {block_slot})")
        (out / f"bootstrap_{name}.json").write_text(json.dumps(boot, separators=(",", ":")))
        meta[f"checkpoint_{name}"] = {"root": root, "epoch_slot": epoch_slot, "block_slot": block_slot}
        print(name, root, block_slot, boot["data"]["header"]["beacon"]["slot"])
    updates = get(f"/eth/v1/beacon/light_client/updates?start_period={FIRST_PERIOD}&count={PERIODS}")
    for u in updates:
        slot = int(u["data"]["attested_header"]["beacon"]["slot"])
        period = slot // (SLOTS_PER_EPOCH * EPOCHS_PER_PERIOD)
        (out / f"update_{period}.json").write_text(json.dumps(u, separators=(",", ":")))
        bits = bytes.fromhex(u["data"]["sync_aggregate"]["sync_committee_bits"][2:])
        print("update", period, "attested", slot, "signature", u["data"]["signature_slot"],
              "finalized", u["data"]["finalized_header"]["beacon"]["slot"], "participation", sum(bin(b).count("1") for b in bits))
    finality = get("/eth/v1/beacon/light_client/finality_update")
    optimistic = get("/eth/v1/beacon/light_client/optimistic_update")
    (out / "finality.json").write_text(json.dumps(finality, separators=(",", ":")))
    (out / "optimistic.json").write_text(json.dumps(optimistic, separators=(",", ":")))
    fin_slot = int(finality["data"]["finalized_header"]["beacon"]["slot"])
    canonical = get(f"/eth/v1/beacon/headers/{fin_slot}")
    meta["finality"] = {"finalized_slot": fin_slot, "signature_slot": int(finality["data"]["signature_slot"]),
                        "canonical_root_at_finalized_slot": canonical["data"]["root"] if canonical else None}
    meta["optimistic"] = {"attested_slot": int(optimistic["data"]["attested_header"]["beacon"]["slot"]),
                          "signature_slot": int(optimistic["data"]["signature_slot"])}
    (out / "recorded.json").write_text(json.dumps(meta, indent=2))
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
