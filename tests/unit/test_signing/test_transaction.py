"""Tests for signing/transaction.py (ValidatedTransaction and the sealed ApprovedTransaction).

Scenario ids (MM1, MM2, ...) refer to notes/metamask_scenarios.md, where these cases were first listed.
"""

from signing.transaction import (
    ApprovedTransaction,
    TransactionError,
    ValidatedTransaction,
    _mint_approved_transaction,
    _SECURITY_SEAL,
)
from core import Address, Wei


# ---- ValidatedTransaction --------------------------------------------------------------

def test_validated_tx_valid():
    """MM1: valid transaction."""
    addr = Address("0x52908400098527886E0F7030069857D2E4169EE7")
    tx = ValidatedTransaction(
        to=addr,
        value_wei=Wei(10**18),
        chain_id=1,
    )
    assert str(tx.to).lower() == "0x52908400098527886e0f7030069857d2e4169ee7"
    assert tx.value_wei.value == 10**18
    assert tx.chain_id == 1


def test_validated_tx_default_data():
    """MM2: default data is '0x'."""
    tx = ValidatedTransaction(
        to=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
        value_wei=Wei(10**18),
        chain_id=1,
    )
    assert tx.data == "0x"


def test_validated_tx_with_data():
    """MM3: transaction with calldata."""
    tx = ValidatedTransaction(
        to=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
        value_wei=Wei(10**18),
        chain_id=1,
        data="0xabcd1234",
    )
    assert tx.data == "0xabcd1234"


def test_validated_tx_invalid_to():
    """MM4: non-Address to rejected."""
    try:
        ValidatedTransaction(to="not_an_address", value_wei=Wei(10**18), chain_id=1)
        assert False
    except ValueError:
        pass


def test_validated_tx_zero_value():
    """MM5: zero value rejected."""
    try:
        ValidatedTransaction(
            to=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
            value_wei=Wei(0),
            chain_id=1,
        )
        assert False
    except ValueError:
        pass


def test_validated_tx_negative_value():
    """MM6: negative value rejected."""
    try:
        ValidatedTransaction(
            to=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
            value_wei=Wei(-1),
            chain_id=1,
        )
        assert False
    except ValueError:
        pass


def test_validated_tx_zero_chain_id():
    """MM7: zero chain_id rejected."""
    try:
        ValidatedTransaction(
            to=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
            value_wei=Wei(10**18),
            chain_id=0,
        )
        assert False
    except ValueError:
        pass


def test_validated_tx_negative_chain_id():
    """MM8: negative chain_id rejected."""
    try:
        ValidatedTransaction(
            to=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
            value_wei=Wei(10**18),
            chain_id=-1,
        )
        assert False
    except ValueError:
        pass


def test_validated_tx_invalid_data_format():
    """MM9: data not starting with 0x rejected."""
    try:
        ValidatedTransaction(
            to=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
            value_wei=Wei(10**18),
            chain_id=1,
            data="abcd",
        )
        assert False
    except ValueError:
        pass


def test_validated_tx_odd_length_data():
    """MM10: odd-length hex data rejected."""
    try:
        ValidatedTransaction(
            to=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
            value_wei=Wei(10**18),
            chain_id=1,
            data="0xabc",
        )
        assert False
    except ValueError:
        pass


def test_validated_tx_non_hex_data():
    """MM11: non-hex characters in data rejected."""
    try:
        ValidatedTransaction(
            to=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
            value_wei=Wei(10**18),
            chain_id=1,
            data="0xgggg",
        )
        assert False
    except ValueError:
        pass


def test_validated_tx_too_large_data():
    """MM12: data exceeding MAX_DATA_HEX_BYTES rejected."""
    from signing.transaction import MAX_DATA_HEX_BYTES
    try:
        ValidatedTransaction(
            to=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
            value_wei=Wei(10**18),
            chain_id=1,
            data="0x" + "ff" * (MAX_DATA_HEX_BYTES + 1),
        )
        assert False
    except ValueError:
        pass


def test_validated_tx_frozen():
    """MM13: ValidatedTransaction is frozen."""
    tx = ValidatedTransaction(
        to=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
        value_wei=Wei(10**18),
        chain_id=1,
    )
    from dataclasses import fields
    assert hasattr(tx, "__dataclass_params__")
    assert tx.__dataclass_params__.frozen


def test_validated_tx_digest():
    """MM14: digest is a 64-char hex string."""
    tx = ValidatedTransaction(
        to=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
        value_wei=Wei(10**18),
        chain_id=1,
    )
    digest = tx.digest()
    assert len(digest) == 64
    int(digest, 16)  # valid hex


def test_validated_tx_digest_deterministic():
    """MM15: digest is deterministic."""
    tx1 = ValidatedTransaction(
        to=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
        value_wei=Wei(10**18),
        chain_id=1,
    )
    tx2 = ValidatedTransaction(
        to=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
        value_wei=Wei(10**18),
        chain_id=1,
    )
    assert tx1.digest() == tx2.digest()


def test_validated_tx_rpc_params():
    """MM16: rpc_params returns correct EIP-1193 format."""
    addr = Address("0x52908400098527886E0F7030069857D2E4169EE7")
    tx = ValidatedTransaction(
        to=addr,
        value_wei=Wei(10**18),
        chain_id=1,
        data="0xabcd",
    )
    params = tx.rpc_params()
    assert params["to"].lower() == "0x52908400098527886e0f7030069857d2e4169ee7"
    assert params["value"] == "0xde0b6b3a7640000"
    assert params["chainId"] == "0x1"
    assert params["data"] == "0xabcd"


# ---- ApprovedTransaction ---------------------------------------------------------------

def test_approved_tx_minted():
    """MM17: minted ApprovedTransaction is valid."""
    tx = ValidatedTransaction(
        to=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
        value_wei=Wei(10**18),
        chain_id=1,
    )
    approved = _mint_approved_transaction(tx, 1000.0)
    assert approved.tx is tx
    assert approved.approved_at == 1000.0
    approved.verify()


def test_approved_tx_digest_match():
    """MM18: ApprovedTransaction digest matches tx.digest()."""
    tx = ValidatedTransaction(
        to=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
        value_wei=Wei(10**18),
        chain_id=1,
    )
    approved = _mint_approved_transaction(tx, 1000.0)
    assert approved.tx_digest == tx.digest()


def test_approved_tx_cannot_construct_directly():
    """MM19: direct construction without seal fails."""
    tx = ValidatedTransaction(
        to=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
        value_wei=Wei(10**18),
        chain_id=1,
    )
    try:
        ApprovedTransaction(tx=tx, tx_digest=tx.digest(), approved_at=1000.0, _seal=object())
        assert False
    except TransactionError:
        pass


def test_approved_tx_digest_mismatch():
    """MM20: digest mismatch rejected."""
    tx = ValidatedTransaction(
        to=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
        value_wei=Wei(10**18),
        chain_id=1,
    )
    try:
        ApprovedTransaction(
            tx=tx, tx_digest="wrong_digest", approved_at=1000.0, _seal=_SECURITY_SEAL
        )
        assert False
    except TransactionError:
        pass


def test_approved_tx_tampered():
    """MM21: tampered ApprovedTransaction fails verify."""
    tx = ValidatedTransaction(
        to=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
        value_wei=Wei(10**18),
        chain_id=1,
    )
    approved = _mint_approved_transaction(tx, 1000.0)
    # Tamper with digest by constructing directly with wrong seal
    try:
        ApprovedTransaction(tx=tx, tx_digest="tampered", approved_at=1000.0, _seal=object())
        assert False
    except TransactionError:
        pass


def test_approved_tx_frozen():
    """MM22: ApprovedTransaction is frozen."""
    tx = ValidatedTransaction(
        to=Address("0x52908400098527886E0F7030069857D2E4169EE7"),
        value_wei=Wei(10**18),
        chain_id=1,
    )
    approved = _mint_approved_transaction(tx, 1000.0)
    assert approved.__dataclass_params__.frozen


def test_all_exports():
    from signing import transaction
    assert set(transaction.__all__) == {"ApprovedTransaction", "TransactionError", "ValidatedTransaction"}
