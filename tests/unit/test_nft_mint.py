"""NFT mint: image cleaning and token URI (policy_wallet.nft), the engine's nft_image channel, the planner schema,
and an anvil end-to-end mint through the session signer into IcebergNFT (skips without anvil / node fixtures)."""

# TUNABLE PARAMETERS
BIG_SIDE = (1600, 1000)          # noisy photo that must be shrunk to fit MAX_URI_BYTES

import base64
import io
import json
import time
from pathlib import Path

import pytest
from PIL import Image

from policy_wallet import abi, nft

ROOT = (Path(__file__).resolve().parents[2] / "source")
ARTIFACT = ROOT / "contracts" / "artifacts" / "IcebergNFT.json"


def _png(size=(64, 64), color=(200, 30, 30, 255)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGBA", size, color).save(buf, "PNG")
    return buf.getvalue()


def _noisy_jpeg_with_exif() -> bytes:
    import os
    img = Image.frombytes("RGB", BIG_SIDE, os.urandom(BIG_SIDE[0] * BIG_SIDE[1] * 3))
    exif = Image.Exif()
    exif[0x8825] = {2: (12.0, 34.0, 56.0)}      # GPSInfo
    exif[0x010F] = "SecretCamera"               # Make
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=75, exif=exif.tobytes())
    return buf.getvalue()


# ---------------------------------------------------------------- policy_wallet.nft

def test_build_strips_exif_and_fits():
    raw = _noisy_jpeg_with_exif()
    assert b"SecretCamera" in raw
    image, uri, name, desc = nft.build(raw, "  Sunset   Cat ", "my cat")
    assert len(uri) <= nft.MAX_URI_BYTES and name == "Sunset Cat" and desc == "my cat"
    assert b"SecretCamera" not in image.data and not Image.open(io.BytesIO(image.data)).getexif()
    info = nft.describe_uri(uri)
    assert info["image"] == image.data and info["image_sha256"] == image.sha256
    assert max(info["width"], info["height"]) <= max(nft.SIDES)


def test_build_is_deterministic_and_png_kept():
    a = nft.build(_png(), "A", "")
    b = nft.build(_png(), "A", "")
    assert a[1] == b[1]
    assert nft.describe_uri(a[1])["mime"] == "image/png"


def test_build_rejects_bad_input():
    with pytest.raises(nft.NftContentError):
        nft.build(b"not an image", "A", "")
    with pytest.raises(nft.NftContentError):
        nft.build(_png(), "", "")                       # name required
    with pytest.raises(nft.NftContentError):
        nft.build(_png(), "x" * (nft.MAX_NAME_CHARS + 1), "")


def _rewrite(uri: bytes, **change) -> bytes:
    meta = nft.parse_token_uri(uri)
    meta.update(change)
    body = json.dumps(meta, sort_keys=True, separators=(",", ":")).encode()
    return b"data:application/json;base64," + base64.b64encode(body)


def test_describe_uri_rejects_tampering():
    _, uri, _, _ = nft.build(_png(), "A", "d")
    with pytest.raises(nft.NftContentError):
        nft.describe_uri(_rewrite(uri, extra="x"))                     # unknown key
    exif = Image.Exif()
    exif[0x010F] = "Cam"
    buf = io.BytesIO()
    Image.new("RGB", (8, 8)).save(buf, "JPEG", exif=exif.tobytes())
    jpeg = buf.getvalue()
    for data, mime in ((jpeg, "jpeg"), (_png() + b"hidden", "png")):     # EXIF segment / bytes after IEND
        with pytest.raises(nft.NftContentError, match="metadata or extra bytes"):
            nft.describe_uri(_rewrite(uri, image=f"data:image/{mime};base64," + base64.b64encode(data).decode()))
    clean = nft._encode(Image.new("RGB", (8, 8)), 8)[1][1]               # Pillow JPEG without metadata: accepted
    nft.describe_uri(_rewrite(uri, image="data:image/jpeg;base64," + base64.b64encode(clean).decode()))
    with pytest.raises(nft.NftContentError):
        nft.describe_uri(_rewrite(uri, image="data:image/svg+xml;base64,PHN2Zy8+"))
    with pytest.raises(nft.NftContentError):
        nft.describe_uri(b"https://example.com/1.json")


def test_mint_calldata_roundtrip():
    _, uri, _, _ = nft.build(_png(), "A", "")
    name, (back,) = abi.decode_call(abi.encode_call("mint", uri))
    assert name == "mint" and bytes(back) == uri


# ---------------------------------------------------------------- engine channel

def test_engine_nft_image_validation():
    from iceberg_engine import EngineError, MAX_NFT_IMAGE_BYTES, _nft_image
    assert _nft_image({}) is None
    png = _png()
    assert _nft_image({"nft_image": {"name": "a.png", "content_b64": base64.b64encode(png).decode()}}) == png
    for bad in ("x", {"name": "a"}, {"content_b64": "!!!"}, {"content_b64": ""},
                {"content_b64": "A" * (MAX_NFT_IMAGE_BYTES * 2)}):
        with pytest.raises(EngineError):
            _nft_image({"nft_image": bad})


# ---------------------------------------------------------------- planner

def test_planner_mint_tool_is_routed_only():
    from llm import planner
    from core.tool_specs import OPTIONAL_ASSET_ARGS
    assert OPTIONAL_ASSET_ARGS["prepare_mint_nft"] == frozenset({"description"})
    assert planner.MODULE_TOOLS["nft.policy_wallet"] == ("prepare_mint_nft",)
    assert "nft.policy_wallet" in planner.ROUTED_ONLY_MODULES["policy_wallet"]
    assert planner.modules_for("policy_wallet", ("nft",))[-1] == "nft.policy_wallet"
    assert "nft.policy_wallet" not in planner.modules_for("policy_wallet", ("other",))
    assert "prepare_mint_nft" not in json.dumps(planner.plan_json_schema(wallet_mode="policy_wallet"))


# ---------------------------------------------------------------- anvil end to end

from tests.unit.test_policy_wallet.test_session_signer import (PASSWORD, approve, chain, make_signer,  # noqa: E402,F401
                                                          setup)


def _deploy_collection(s, minter, cap=5):
    from eth_abi import encode
    code = json.loads(ARTIFACT.read_text())["bytecode"]
    code = code["object"] if isinstance(code, dict) else code
    args = encode(["address", "address", "string", "string", "uint32"],
                  [s["owner"].acct.address, minter, "Iceberg", "ICE", cap])
    return s["owner"].send(None, code + args.hex(), gas=6_000_000)["contractAddress"]


def _record(address, chain_id=31337):
    from policy_wallet.config import Paths
    Paths.nft.write_text(json.dumps({"address": address, "chainId": chain_id}))


def test_mint_end_to_end(setup):
    s = setup
    from eth_utils import to_checksum_address
    collection = to_checksum_address(_deploy_collection(s, s["session"].address))
    _record(collection)
    signer = make_signer(s["rpc"])
    image, uri, _, _ = nft.build(_noisy_jpeg_with_exif(), "Sunset Cat", "my cat")
    prepared = signer.prepare_mint_nft(uri)
    call = prepared.payload["call"]
    assert call["function"] == "mint" and call["tokenId"] == 1 and call["imageSha256"] == image.sha256
    assert call["owner"] == s["owner"].acct.address and prepared.action == "policy_wallet_mint_nft"
    out = approve(signer, prepared)
    assert out
    (owner_of,), (token_uri,) = s["rpc"].read_many(collection, ("ownerOf", 1), ("tokenURI", 1))
    assert owner_of == s["owner"].acct.address
    assert (token_uri.encode() if isinstance(token_uri, str) else bytes(token_uri)) == uri


def test_mint_refused_when_minter_or_owner_wrong(setup):
    s = setup
    from eth_account import Account
    from policy_wallet.signer import PolicyWalletRefused
    _record(_deploy_collection(s, Account.create().address))           # another minter
    with pytest.raises(PolicyWalletRefused, match="not allowed to mint"):
        make_signer(s["rpc"]).prepare_mint_nft(nft.build(_png(), "A", "")[1])


def test_mint_refused_without_collection(setup):
    from policy_wallet.signer import PolicyWalletRefused
    with pytest.raises(PolicyWalletRefused, match="no NFT collection"):
        make_signer(setup["rpc"]).prepare_mint_nft(nft.build(_png(), "A", "")[1])


# ---------------------------------------------------------------- spending rules: system.nft_mints_24h

OWNER = "0x" + "22" * 20


def _rules(*rules):
    from fixtures.ui import rule_templates as rt
    from signing import PolicyEngine, TransactionSecurityModule
    from signing.ledger import Ledger
    sm = TransactionSecurityModule(PolicyEngine({}), nft_ledger=Ledger())
    for r in rules:
        sm.engine.commit(sm.engine.propose(rt.add_edit(r)))
    return sm


def test_no_mints_rule_blocks_mints_not_payments():
    from core import Wei, parse_address
    from fixtures.ui import rule_templates as rt
    sm = _rules(rt.nft_mints("0"))
    owner = parse_address(OWNER)
    assert not sm.check_nft_mint(owner)[0].allowed
    assert sm.engine.authorize(owner, Wei(10 ** 18)).allowed          # an ETH send has nft_mints_24h = 0
    assert "NFT mints in 24h incl. this one > 0" in sm.current_rules()[0]["description"]


def test_mint_count_rule_counts_the_ledger():
    from core import Wei, parse_address
    from fixtures.ui import rule_templates as rt
    sm = _rules(rt.nft_mints("2"))
    owner = parse_address(OWNER)
    assert sm.check_nft_mint(owner)[0].allowed
    sm.nft_ledger.record(sm.clock(), Wei(1))
    assert sm.check_nft_mint(owner)[0].allowed                        # 1 recorded + this one = 2
    sm.nft_ledger.record(sm.clock(), Wei(1))
    assert not sm.check_nft_mint(owner)[0].allowed


def test_recipient_rules_apply_to_the_owner_of_a_mint():
    from core import parse_address
    from fixtures.ui import rule_templates as rt
    sm = _rules(rt.block_recipient(rt.AN_ADDRESS, address=OWNER))
    assert not sm.check_nft_mint(parse_address(OWNER))[0].allowed


@pytest.mark.parametrize("bad", ["", "-1", "1.5", "abc", "9999999"])
def test_nft_mints_template_rejects_bad_counts(bad):
    from fixtures.ui import rule_templates as rt
    with pytest.raises(rt.TemplateError):
        rt.nft_mints(bad)


def test_signing_time_recheck_covers_mints():
    from types import SimpleNamespace
    from fixtures.ui import rule_templates as rt
    from policy_wallet.flow import make_send_authorizer
    sm = _rules(rt.nft_mints("0"))
    check = make_send_authorizer(SimpleNamespace(security_module=sm))
    prepared = SimpleNamespace(payload={"call": {"function": "mint", "owner": OWNER}})
    assert "spending rule" in check("nft", "0x" + "33" * 20, 0, sm.engine.chain_id, prepared)
    assert check("token", "0x" + "33" * 20, 0, sm.engine.chain_id, prepared) is None


def test_executor_cancels_a_mint_the_rules_deny():
    from types import SimpleNamespace
    from executor.node import policy_wallet_asset
    from fixtures.ui import rule_templates as rt
    cancelled = []
    prepared = SimpleNamespace(payload={"pendingId": "p1", "call": {"function": "mint", "owner": OWNER}})
    wallet = SimpleNamespace(asset_action=lambda n, a: prepared,
                             signer=SimpleNamespace(cancel=lambda pid, why: cancelled.append(pid)))
    rules = SimpleNamespace(security_module=_rules(rt.nft_mints("0")))
    with pytest.raises(ValueError, match="spending rule"):
        policy_wallet_asset(rules, wallet)("prepare_mint_nft", {"name": "A"})
    assert cancelled == ["p1"]
    rules = SimpleNamespace(security_module=_rules())
    assert policy_wallet_asset(rules, wallet)("prepare_mint_nft", {"name": "A"}) is prepared


# ---------------------------------------------------------------- admin: minter rotation

def test_admin_nft_minter_action_targets_the_collection(monkeypatch):
    from iceberg_engine import EngineError, admin
    info = {"chain_id": 31337, "wallet": "0x" + "44" * 20, "owner": OWNER, "label": "w",
            "session_address": "0x" + "55" * 20, "nft_collection": "0x" + "66" * 20}
    monkeypatch.setattr(admin, "_mine", lambda pid: info)
    title, lines, tx = admin._build("p", "nft_minter", {})
    assert tx["to"] == info["nft_collection"] and tx["owner"] == OWNER and not tx["deploy"]
    name, (key,) = abi.decode_call(tx["data"])
    assert name == "setMinter" and key.lower() == info["session_address"]
    monkeypatch.setattr(admin, "_mine", lambda pid: {**info, "nft_collection": None})
    with pytest.raises(EngineError, match="Deploy the NFT collection first"):
        admin._build("p", "nft_minter", {})


# ---------------------------------------------------------------- signer hard cap (anvil)

def test_signer_follows_the_on_chain_daily_cap(setup):
    from eth_utils import to_checksum_address
    from policy_wallet.signer import PolicyWalletRefused
    s = setup
    collection = to_checksum_address(_deploy_collection(s, s["session"].address, cap=1))
    _record(collection)
    signer = make_signer(s["rpc"])
    uri = nft.build(_png(), "A", "")[1]
    first = signer.prepare_mint_nft(uri)
    with pytest.raises(PolicyWalletRefused, match="no more mints today"):    # the one left is waiting for approval
        signer.prepare_mint_nft(uri)
    assert approve(signer, first).status == "sent"
    with pytest.raises(PolicyWalletRefused, match="no more mints today"):    # used on-chain
        signer.prepare_mint_nft(uri)
    s["owner"].send(collection, abi.encode_call("setMaxMintsPerDay", 2))    # the admin raises it on-chain
    assert signer.prepare_mint_nft(uri).payload["call"]["tokenId"] == 2


def test_admin_nft_cap_action(monkeypatch):
    from iceberg_engine import EngineError, admin
    info = {"chain_id": 31337, "wallet": "0x" + "44" * 20, "owner": OWNER, "label": "w",
            "session_address": "0x" + "55" * 20, "nft_collection": "0x" + "66" * 20}
    monkeypatch.setattr(admin, "_mine", lambda pid: info)
    _, lines, tx = admin._build("p", "nft_cap", {"max": 3})
    assert tx["to"] == info["nft_collection"] and abi.decode_call(tx["data"]) == ("setMaxMintsPerDay", (3,))
    assert "Turn minting off" in admin._build("p", "nft_cap", {"max": 0})[1][0]
    for bad in (-1, admin.NFT_MAX_CAP + 1, "3", True):
        with pytest.raises(EngineError):
            admin._build("p", "nft_cap", {"max": bad})
