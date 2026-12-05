# TUNABLE PARAMETERS
SOLC_VERSION = "0.8.24"            # must match `pragma solidity` and foundry.toml solc_version
SOLC_SHA256 = {                    # accepted solc 0.8.24 binaries (SHA-256 of the file)
    "fb03a29a517452b9f12bcf459ef37d0a543765bb3bbc911e70a87d6a37c30d5f": "solc-static-linux v0.8.24",
    # Windows build as Foundry's svm installs it (0.8.24+commit.e11b9ed9.Windows.msvc). Not matched against a
    # published list: accepted because it reproduced the Linux-built artifact byte for byte (2026-11-26).
    "580ee56b61bbcaad953117e1e4a0874d90e6af5cb4ce4359571d7da25f6620e9": "solc-windows v0.8.24 (svm)",
}
OPTIMIZER_RUNS = 200               # foundry.toml optimizer_runs
EVM_VERSION = "cancun"             # pinned (foundry.toml evm_version) so output does not depend on a default
CONTRACTS = ("PolicyWallet", "IcebergNFT", "PrivateVault")   # contracts/src/<name>.sol -> contracts/artifacts/<name>.json

"""Compile the shipped contracts with a pinned solc and write the artifacts the app deploys from.

    python contracts/build_artifact.py /path/to/solc

The app never compiles: the Admin page deploys `contracts/artifacts/PolicyWallet.json` (bytecode + ABI).
Run this only after changing a contract. tests/test_contract_artifacts.py fails while an artifact's recorded
source hash differs from the source, so a stale artifact cannot ship. Anyone can reproduce the bytecode with
the recorded compiler and settings (the solc binary's SHA-256 is checked before it is used).
"""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def settings() -> dict:
    return {"optimizer": {"enabled": True, "runs": OPTIMIZER_RUNS}, "evmVersion": EVM_VERSION,
            "outputSelection": {"*": {"*": ["abi", "evm.bytecode.object", "evm.deployedBytecode.object"]}}}


def main(solc: str) -> None:
    digest = sha256(Path(solc))
    if digest not in SOLC_SHA256:
        sys.exit(f"{solc} is not a pinned solc {SOLC_VERSION} binary (SHA-256 {digest}); refusing to compile")
    out_dir = HERE / "artifacts"
    out_dir.mkdir(exist_ok=True)
    for name in CONTRACTS:
        rel = f"src/{name}.sol"
        source = (HERE / rel).read_text(encoding="utf-8")
        req = {"language": "Solidity", "sources": {rel: {"content": source}}, "settings": settings()}
        res = json.loads(subprocess.run([solc, "--standard-json"], input=json.dumps(req), capture_output=True,
                                        text=True, check=True).stdout)
        errors = [e for e in res.get("errors", []) if e.get("severity") == "error"]
        if errors:
            sys.exit("\n".join(e["formattedMessage"] for e in errors))
        c = res["contracts"][rel][name]
        artifact = {
            "contract": name,
            "source": f"contracts/{rel}",
            "source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
            "compiler": {"solc": SOLC_VERSION, "solc_binary": SOLC_SHA256[digest], "solc_sha256": digest,
                         "settings": settings()},
            "abi": c["abi"],
            "bytecode": "0x" + c["evm"]["bytecode"]["object"],
            "deployedBytecode": "0x" + c["evm"]["deployedBytecode"]["object"],
        }
        (out_dir / f"{name}.json").write_text(json.dumps(artifact, indent=1) + "\n", encoding="utf-8")
        print(f"{name}: {len(artifact['bytecode']) // 2 - 1} bytes -> contracts/artifacts/{name}.json")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
