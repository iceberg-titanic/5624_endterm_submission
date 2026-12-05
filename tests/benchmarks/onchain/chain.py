# TUNABLE PARAMETERS
CHAIN_ID = 11155111            # anvil runs with the Sepolia chain id: Stage 6 and the signer know Sepolia, not 31337
PASSWORD = "onchain-bench-password"   # synthetic session-key password (the keystore lives in a temp folder)
OWNER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"   # anvil #0 (public test key)
BOB = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"      # anvil #2: allowlisted on-chain
CAROL = "0x90F79bf6EB2c4f870365E785982E1f101E93b906"    # anvil #3: allowlisted on-chain
DAVE = "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65"     # anvil #4: NOT allowlisted
ETH_PER_TX = 2 * 10 ** 18      # on-chain session limits
ETH_DAILY = 3 * 10 ** 18
SIGNER_POLICY = {"maxEthPerTx": "2", "dailyLimitEth": "5", "privateRecipients": {}}   # off-chain signer limits
USDC_PER_TX, USDC_DAILY = 100 * 10 ** 6, 300 * 10 ** 6
WALLET_ETH = 10 * 10 ** 18     # funded into the PolicyWallet
WALLET_USDC = 500 * 10 ** 6
SESSION_GAS_ETH = 10 ** 18     # gas money for the session key
USDC_PER_ETH = 2000            # mock router price
SWAP_FEE = 3000
ANVIL_START_TRIES = 100        # x 0.1 s

"""A local anvil chain with a PolicyWallet set up the way a user's wallet is: owner = anvil #0, a fresh session key in
an encrypted keystore in a temp signer home, bob and carol allowlisted on-chain, ETH and mock USDC limits, mock WETH,
a SwapRouter02-shaped router and quoter (contracts/test/PolicyWalletTokens.t.sol).

Shared by suites C6 (lying RPC), C7 (signed = shown), depth D3 (benchmarks/onchain/d3.py) and the egress recording.
Nothing leaves the machine: anvil listens on 127.0.0.1 on a free port, with no fork URL. Needs anvil and `forge build`
in contracts/ (contracts/out/). `available()` says whether both exist.

    with LocalChain() as ch:
        env = ch.deploy(home)          # home: a temp folder; ICEBERG_SESSION_HOME is pointed at it
        snap = ch.snapshot(); ...; ch.revert(snap)
"""
import json
import os
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "source" / "contracts" / "out"
MOCKS = OUT / "PolicyWalletTokens.t.sol"
ANVIL = shutil.which("anvil") or str(Path.home() / ".foundry" / "bin" / ("anvil.exe" if os.name == "nt" else "anvil"))
E18, E6 = 10 ** 18, 10 ** 6


def available() -> tuple[bool, str]:
    if not Path(ANVIL).exists():
        return False, "anvil not found (Foundry)"
    for need in (OUT / "PolicyWallet.sol" / "PolicyWallet.json", MOCKS / "MockToken.json", MOCKS / "MockQuoter.json"):
        if not need.exists():
            return False, f"run `forge build` in contracts/ ({need.relative_to(ROOT).as_posix()} missing)"
    return True, ""


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Owner:
    """The wallet OWNER (on Sepolia this is MetaMask). Sends straight to anvil, never through a proxy under test."""

    def __init__(self, rpc, chain_id=CHAIN_ID, key=OWNER_KEY):
        from eth_account import Account
        self.rpc, self.chain_id, self.acct = rpc, chain_id, Account.from_key(key)

    def send(self, to, data="0x", value=0, gas=8_000_000):
        tx = {"type": 2, "chainId": self.chain_id, "nonce": self.rpc.nonce(self.acct.address), "to": to,
              "value": value, "gas": gas, "maxFeePerGas": 10 ** 11, "maxPriorityFeePerGas": 10 ** 9, "data": data}
        if to is None:
            del tx["to"]
        r = self.rpc.wait_receipt(self.rpc.send_raw("0x" + bytes(self.acct.sign_transaction(tx).raw_transaction).hex()))
        if r["status"] != "0x1":
            raise RuntimeError(f"owner transaction failed: {r}")
        return r

    def deploy(self, artifact: Path, ctor: tuple[list, list] | None = None) -> str:
        from eth_abi import encode
        bytecode = json.loads(artifact.read_text(encoding="utf-8"))["bytecode"]["object"]
        args = encode(ctor[0], ctor[1]).hex() if ctor else ""
        return self.send(None, bytecode + args)["contractAddress"]

    def call(self, to, name, *args):
        from policy_wallet import abi
        return self.send(to, abi.encode_call(name, *args))

    def raw_call(self, to, sig, types, *args):
        from eth_abi import encode
        from eth_utils import keccak
        return self.send(to, "0x" + keccak(text=sig)[:4].hex() + encode(types, list(args)).hex())


def bare_ctor(owner: str) -> tuple[list, list]:
    """PolicyWallet constructor arguments for a wallet with nothing set up (set up afterwards by the owner)."""
    from iceberg_engine.admin import SETUP_TYPES
    z = "0x" + "0" * 40
    return SETUP_TYPES, [owner, z, 0, 0, 0, [], 0, z, 0, [], (z, z, [], z, z, 0)]


@dataclass
class Env:
    rpc_url: str
    home: Path
    wallet: str
    session: str
    owner: str
    usdc: str
    weth: str
    router: str
    quoter: str
    registry: object


class LocalChain:
    def __init__(self, chain_id: int = CHAIN_ID):
        self.chain_id, self.proc, self.port, self.rpc = chain_id, None, None, None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self):
        ok, why = available()
        if not ok:
            raise RuntimeError(why)
        self.port = free_port()
        self.proc = subprocess.Popen([ANVIL, "--port", str(self.port), "--chain-id", str(self.chain_id), "--silent"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        from policy_wallet.rpc import Rpc
        self.rpc = Rpc(self.url)
        for _ in range(ANVIL_START_TRIES):
            try:
                self.rpc.chain_id()
                return self
            except Exception:  # noqa: BLE001 - not up yet
                time.sleep(0.1)
        self.__exit__(None, None, None)
        raise RuntimeError("anvil did not start")

    def __exit__(self, *exc):
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            self.proc = None

    def snapshot(self) -> str:
        return self.rpc.call("evm_snapshot", [])

    def revert(self, snap: str) -> None:
        if self.rpc.call("evm_revert", [snap]) is not True:
            raise RuntimeError(f"evm_revert({snap}) failed")

    def restore(self, snap: str) -> str:
        """Back to `snap`. anvil deletes a snapshot when it is reverted to, so a new one of the same state is taken
        and returned: use it for the next restore."""
        self.revert(snap)
        return self.snapshot()

    def deploy(self, home: Path, *, eth_per_tx: int = ETH_PER_TX, eth_daily: int = ETH_DAILY,
               wallet_eth: int = WALLET_ETH, wallet_usdc: int = WALLET_USDC, usdc_per_tx: int = USDC_PER_TX,
               usdc_daily: int = USDC_DAILY, signer_policy: dict | None = None) -> Env:
        """Session key + signer files in `home` (ICEBERG_SESSION_HOME is set to it), PolicyWallet and mocks on-chain,
        the mock asset registry registered for this chain id. The keyword arguments override the module's limits and
        balances (depth D3 matches the stub signer's)."""
        from eth_account import Account
        from eth_utils import to_checksum_address
        from policy_wallet import assets
        from policy_wallet.config import Paths
        from policy_wallet.keystore import encrypt_key, write_new

        home = Path(home)
        home.mkdir(parents=True, exist_ok=True)
        os.environ["ICEBERG_SESSION_HOME"] = str(home)
        session = Account.create()
        write_new(Paths.keystore, encrypt_key(bytes(session.key), PASSWORD, session.address))
        Paths.policy.write_text(json.dumps({"chainId": self.chain_id, **(signer_policy or SIGNER_POLICY)}), encoding="utf-8")
        owner = Owner(self.rpc, self.chain_id)
        cs = to_checksum_address
        wallet = cs(owner.deploy(OUT / "PolicyWallet.sol" / "PolicyWallet.json", bare_ctor(owner.acct.address)))
        usdc = cs(owner.deploy(MOCKS / "MockToken.json", (["uint8"], [6])))
        weth = cs(owner.deploy(MOCKS / "MockWETH.json"))
        router = cs(owner.deploy(MOCKS / "MockRouter.json"))
        quoter = cs(owner.deploy(MOCKS / "MockQuoter.json", (["address"], [router])))
        a4 = ["address", "address", "uint256", "uint256"]
        owner.raw_call(router, "setRate(address,address,uint256,uint256)", a4, weth, usdc, USDC_PER_ETH * E6, E18)
        owner.raw_call(router, "setRate(address,address,uint256,uint256)", a4, usdc, weth, E18, USDC_PER_ETH * E6)
        owner.raw_call(usdc, "mint(address,uint256)", ["address", "uint256"], router, 1_000_000 * E6)
        owner.raw_call(usdc, "mint(address,uint256)", ["address", "uint256"], wallet, wallet_usdc)
        owner.raw_call(weth, "mint(address,uint256)", ["address", "uint256"], router, 5 * E18)
        owner.send(weth, value=5 * E18)
        owner.call(wallet, "setRecipient", BOB, True)
        owner.call(wallet, "setRecipient", CAROL, True)
        owner.call(wallet, "setSession", session.address, int(time.time()) + 30 * 86400, eth_per_tx, eth_daily)
        owner.call(wallet, "setTokenLimits", usdc, usdc_per_tx, usdc_daily)
        owner.call(wallet, "setSwapRouter", router, weth)
        owner.call(wallet, "setSwapPair", weth, usdc, SWAP_FEE)
        owner.send(wallet, value=wallet_eth)
        owner.send(session.address, value=SESSION_GAS_ETH)
        Paths.wallet.write_text(json.dumps({"address": wallet, "chainId": self.chain_id}), encoding="utf-8")
        reg = assets.Registry(self.chain_id, {"USDC": assets.Token("USDC", usdc, 6), "WETH": assets.Token("WETH", weth, 18)},
                              router, quoter, SWAP_FEE)
        assets.set_for_chain(self.chain_id, reg)
        return Env(self.url, home, wallet, cs(session.address), owner.acct.address, usdc, weth, router, quoter, reg)


SIGNER_FILES = ("session_keystore.json", "signer_policy.json", "wallet.json")


def reset_home(home: Path) -> None:
    """Back to the state right after deploy(): only the keystore, the policy and the wallet file. The spend ledger,
    the audit log and any freeze switch of an earlier case are removed (the chain itself is reset with revert())."""
    for p in Path(home).iterdir():
        if p.name not in SIGNER_FILES:
            if p.is_dir():
                shutil.rmtree(p, ignore_errors=True)
            else:
                p.unlink(missing_ok=True)
