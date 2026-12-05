"""Receiving private payments (policy_wallet/receive.py, SessionSigner.receive_private) on a local chain (anvil).

The vault's hasher and verifier are the ones deployed by the private-vault project on Sepolia (their runtime code is
saved in vault_code.json and put on anvil with anvil_setCode); the vault itself is this repo's PrivateVault, and the
proofs are made with wallet/vault/withdraw.wasm + withdraw_final.zkey. So this checks the whole chain: a note built by
the sender code is found by the receiver, proved, and accepted by the real verifier.

Needs anvil, `forge build` in contracts/, Node and `npm --prefix wallet ci`. Skips otherwise.
"""

# TUNABLE PARAMETERS
NOTE_WEI = 10 ** 17      # the Sepolia vault's note size (0.1 ETH)

import json
from pathlib import Path

import pytest
from eth_utils import to_checksum_address

from .test_session_signer import ANVIL, OUT, PASSWORD, ROOT, Owner, chain, make_signer, setup  # noqa: F401 (fixtures)

pytestmark = pytest.mark.skipif(
    not Path(ANVIL).exists() or not (OUT / "PrivateVault.sol" / "PrivateVault.json").exists()
    or not (ROOT / "wallet" / "node_modules" / "snarkjs").exists(),
    reason="needs anvil, `forge build` in contracts/, node and `npm --prefix wallet ci`",
)
CODE = json.loads((Path(__file__).parent / "vault_code.json").read_text())
HASHER, VERIFIER = "0x" + "11" * 20, "0x" + "22" * 20


@pytest.fixture()
def vault(setup, monkeypatch):  # noqa: F811
    from policy_wallet import receive
    rpc, owner = setup["rpc"], setup["owner"]
    rpc.call("anvil_setCode", [HASHER, CODE["hasher"]])
    rpc.call("anvil_setCode", [VERIFIER, CODE["verifier"]])
    address = to_checksum_address(owner.deploy(OUT / "PrivateVault.sol" / "PrivateVault.json", (["address", "address", "uint256"], [HASHER, VERIFIER, NOTE_WEI])))
    info = {"address": address, "denomination": NOTE_WEI, "from_block": 0}
    monkeypatch.setattr(receive, "vault_info", lambda chain_id: info)
    monkeypatch.setattr(receive, "known_vaults", lambda chain_id: [info])
    return {**setup, "vault": address}


def pay_into_vault(v, pv1: str, times: int = 1) -> None:
    """What the sender side does: a note for `pv1` (note.py), deposited by anyone."""
    from policy_wallet.note import build_note
    from eth_abi import encode
    from eth_utils import keccak
    sender = Owner(v["rpc"])
    for _ in range(times):
        commitment, ciphertext = build_note(pv1, NOTE_WEI)
        data = "0x" + (keccak(text="deposit(uint256,bytes)")[:4] + encode(["uint256", "bytes"], [commitment, ciphertext])).hex()
        sender.send(v["vault"], data, value=NOTE_WEI, gas=3_000_000)


def my_pv1(v) -> str:
    from policy_wallet import receive
    return receive.pv1_of(bytes(v["session"].key))


def test_nothing_for_you_is_a_normal_answer(vault):
    signer = make_signer(vault["rpc"])
    assert signer.receive_private(PASSWORD, dry=True)["status"] == "nothing"          # empty vault
    from policy_wallet.note import test_keys
    pay_into_vault(vault, test_keys()["pv1"])
    res = signer.receive_private(PASSWORD, dry=True)                                  # a note, but for someone else
    assert res["status"] == "nothing" and res["deposits"] == 1 and res["found"] == 0


def test_a_note_is_found_proved_and_paid_into_the_wallet_once(vault):
    rpc, signer = vault["rpc"], make_signer(vault["rpc"])
    pay_into_vault(vault, my_pv1(vault))
    found = signer.receive_private(PASSWORD, dry=True)
    assert found["status"] == "found" and found["unspent"] == 1
    before = rpc.balance(vault["wallet"])
    res = signer.receive_private(PASSWORD)
    assert res["status"] == "received", res
    assert rpc.balance(vault["wallet"]) - before == NOTE_WEI          # into the PolicyWallet, nowhere else
    assert signer.receive_private(PASSWORD)["status"] == "all_spent"  # the nullifier is used: no second payout


def test_wrong_password_and_empty_gas_are_reported_not_raised(vault):
    signer = make_signer(vault["rpc"])
    assert signer.receive_private("wrong-password")["status"] == "bad_password"
    pay_into_vault(vault, my_pv1(vault))
    key = vault["session"]   # the session key has no ETH for gas
    vault["rpc"].call("anvil_setBalance", [key.address, "0x0"])
    assert make_signer(vault["rpc"]).receive_private(PASSWORD)["status"] == "no_gas"


def test_several_notes_are_all_paid_up_to_the_limit_per_click(vault):
    from policy_wallet import receive
    rpc, signer = vault["rpc"], make_signer(vault["rpc"])
    pay_into_vault(vault, my_pv1(vault), times=receive.MAX_NOTES_PER_RECEIVE + 1)
    first = signer.receive_private(PASSWORD)
    assert first["status"] == "partial" and len(first["sent"]) == receive.MAX_NOTES_PER_RECEIVE
    second = signer.receive_private(PASSWORD)
    assert second["status"] == "received" and len(second["sent"]) == 1


# ---------------------------------------------------------------- several vaults (a new note size)

SMALL_NOTE_WEI = 10 ** 16   # a 0.01 ETH vault (docs/TRUSTED_SETUP.md)


def _deposit(v, vault_address: str, pv1: str, amount: int) -> None:
    from eth_abi import encode
    from eth_utils import keccak
    from policy_wallet.note import build_note
    commitment, ciphertext = build_note(pv1, amount)
    data = "0x" + (keccak(text="deposit(uint256,bytes)")[:4] + encode(["uint256", "bytes"], [commitment, ciphertext])).hex()
    Owner(v["rpc"]).send(vault_address, data, value=amount, gas=3_000_000)


def test_notes_in_two_vaults_of_different_sizes_are_all_received(vault, monkeypatch):
    from policy_wallet import receive
    rpc = vault["rpc"]
    small = to_checksum_address(vault["owner"].deploy(OUT / "PrivateVault.sol" / "PrivateVault.json",
                                                      (["address", "address", "uint256"], [HASHER, VERIFIER, SMALL_NOTE_WEI])))
    vaults = [{"address": small, "denomination": SMALL_NOTE_WEI, "from_block": 0},
              {"address": vault["vault"], "denomination": NOTE_WEI, "from_block": 0}]
    monkeypatch.setattr(receive, "known_vaults", lambda chain_id: vaults)
    pv1 = my_pv1(vault)
    _deposit(vault, small, pv1, SMALL_NOTE_WEI)
    _deposit(vault, vault["vault"], pv1, NOTE_WEI)
    signer = make_signer(rpc)
    found = signer.receive_private(PASSWORD, dry=True)
    assert found["status"] == "found" and found["unspent"] == 2 and found["unspent_wei"] == str(NOTE_WEI + SMALL_NOTE_WEI)
    before = rpc.balance(vault["wallet"])
    res = signer.receive_private(PASSWORD)
    assert res["status"] == "received" and len(res["sent"]) == 2, res
    assert res["received_wei"] == str(NOTE_WEI + SMALL_NOTE_WEI)
    assert rpc.balance(vault["wallet"]) - before == NOTE_WEI + SMALL_NOTE_WEI


def test_vault_check_accepts_only_this_repos_vault_with_the_shared_parts(setup, monkeypatch):  # noqa: F811
    """What Admin runs before "set vault": a contract that only looks like a vault (a mock, or the real code with
    another verifier) is refused."""
    from iceberg_engine import EngineError, admin
    from policy_wallet import receive
    rpc, owner = setup["rpc"], setup["owner"]
    rpc.call("anvil_setCode", [HASHER, CODE["hasher"]])
    rpc.call("anvil_setCode", [VERIFIER, CODE["verifier"]])
    h, v = to_checksum_address(HASHER), to_checksum_address(VERIFIER)
    monkeypatch.setattr(receive, "shared_parts", lambda chain_id: {"hasher": h, "verifier": v})
    good = owner.send(None, admin._vault_creation(h, v, SMALL_NOTE_WEI))["contractAddress"]
    assert admin._check_vault(rpc, good, 31337) == {"address": to_checksum_address(good), "denomination": SMALL_NOTE_WEI}
    other = owner.send(None, admin._vault_creation(h, "0x" + "33" * 20, SMALL_NOTE_WEI))["contractAddress"]
    with pytest.raises(EngineError, match="not the shared ones"):
        admin._check_vault(rpc, other, 31337)
    # A newer deployment: its own hasher and verifier addresses, same code as the shared ones. Accepted.
    h2, v2 = to_checksum_address("0x" + "44" * 20), to_checksum_address("0x" + "55" * 20)
    rpc.call("anvil_setCode", [h2, CODE["hasher"]])
    rpc.call("anvil_setCode", [v2, CODE["verifier"]])
    newer = owner.send(None, admin._vault_creation(h2, v2, SMALL_NOTE_WEI // 10))["contractAddress"]
    assert admin._check_vault(rpc, newer, 31337)["denomination"] == SMALL_NOTE_WEI // 10
    mock = owner.deploy(OUT / "PolicyWallet.t.sol" / "MockVault.json", (["uint256"], [SMALL_NOTE_WEI]))
    with pytest.raises(EngineError):
        admin._check_vault(rpc, mock, 31337)
    # A vault compiled from the same source on another machine differs only in solc's metadata hash: accepted.
    code = rpc.call("eth_getCode", [good, "latest"])
    n = (int(code[-4:], 16) + 2) * 2
    meta = code[-n:]
    flipped = meta[:20] + ("0" if meta[20] != "0" else "1") + meta[21:]   # inside the ipfs hash
    rpc.call("anvil_setCode", [good, code[:-n] + flipped])
    assert admin._check_vault(rpc, good, 31337)["denomination"] == SMALL_NOTE_WEI
    # One changed byte in the executable part: refused.
    body = code[:-n]
    rpc.call("anvil_setCode", [good, body[:-2] + ("00" if body[-2:] != "00" else "01") + meta])
    with pytest.raises(EngineError):
        admin._check_vault(rpc, good, 31337)


def test_without_metadata_strips_only_a_well_formed_solc_trailer():
    from iceberg_engine.admin import _without_metadata
    trailer = "a2" + "ab" * 4 + "0005"          # 5-byte CBOR map, then its length
    assert _without_metadata("0x6080" + trailer) == "6080"
    assert _without_metadata("0x6080ffff") == "6080ffff"      # length larger than the code: kept whole
    assert _without_metadata("0x60806040" + "ff0003") == "60806040ff0003"   # not a CBOR map: kept whole


def test_registry_lists_the_current_vault_then_the_previous_ones(tmp_path, monkeypatch):
    from policy_wallet import receive
    path = tmp_path / receive.VAULT_FILE
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"hasher": "0x" + "11" * 20, "verifier": "0x" + "22" * 20, "vault": "0x" + "bb" * 20,
                                "denomination": str(SMALL_NOTE_WEI), "fromBlock": "9",
                                "previous": [{"vault": "0x" + "aa" * 20, "denomination": str(NOTE_WEI), "fromBlock": "5"},
                                             {"vault": "0x" + "bb" * 20, "denomination": "1", "fromBlock": "1"},
                                             {"broken": True}]}))
    monkeypatch.setattr(receive, "REPO_ROOT", tmp_path)
    chain = receive.VAULT_CHAIN_ID
    assert [(v["address"].lower(), v["denomination"], v["from_block"]) for v in receive.known_vaults(chain)] == [
        ("0x" + "bb" * 20, SMALL_NOTE_WEI, 9), ("0x" + "aa" * 20, NOTE_WEI, 5)]      # each once, broken one skipped
    assert receive.vault_info(chain)["denomination"] == SMALL_NOTE_WEI
    assert receive.known_vaults(31337) == []
