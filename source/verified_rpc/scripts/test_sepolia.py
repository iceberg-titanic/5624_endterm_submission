"""Run a Sepolia crawler and verify a sustained peer; optionally send one test."""
import argparse
from pathlib import Path
import time
import tomllib
from crawler_process import ROOT, running_crawler, rust_environment
from sepolia_tools import settings, submit_test, wait_for_peer


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--broadcast", action="store_true")
    parser.add_argument("--no-build", action="store_true")
    parser.add_argument("--env-file", type=Path, default=ROOT / ".env")
    args = parser.parse_args()
    values = settings(args.env_file)
    if args.broadcast and not values.get("SEPOLIA_PRIVATE_KEY"):
        raise RuntimeError("Fill SEPOLIA_PRIVATE_KEY in .env locally first")
    config = ROOT / "config.sepolia.toml"
    if tomllib.loads(config.read_text())["chain"] != "sepolia":
        raise RuntimeError("Test configuration must select Sepolia")
    with running_crawler(config, args.no_build) as (url, process):
        wait_for_peer(url, max(30, int(values.get("SEPOLIA_STABLE_SECONDS") or 30)),
            int(values.get("SEPOLIA_WAIT_SECONDS") or 300), process)
        print("Sustained Sepolia connection verified")
        if args.broadcast:
            submit_test(url, values, yes=True)
            print("Keeping P2P alive for 10 seconds to flush queued sends")
            time.sleep(10)
            print("Broadcast queued; inclusion has not been confirmed")
        else:
            print("Connection test only; no transaction submitted")


if __name__ == "__main__":
    main()
