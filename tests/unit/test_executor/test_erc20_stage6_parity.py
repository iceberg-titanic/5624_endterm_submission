"""BUG-019: an ERC-20 send (prepare_send_token) gets the same Stage 6 + advisory review as an ETH send
(PolicyWallet mode: the token goes to the signer only after that review)."""

from types import SimpleNamespace

import pytest

from approval.models import PreparedAction
from approval.request import build_request
from bridge import CedarConnector
from core import Address, Segment, Source, Wei
from executor import make_interpret_node
from executor.models import ExecContext
from executor.tools import call as call_tool
from llm.direct_plans import asset_plan
from signing import PolicyEngine, TransactionSecurityModule
from signing.contract_actions import CHAIN_ID, ContractAction, TOKENS

ME = Address("0x" + "11" * 20)
BOB = Address("0x5290840009852788" + "6e0f7030069857d2e4169ee7")
ELSE = "0x9f2a4c41d7e8b3a5c6d1e0f9a8b7c6d5e4f30211"
VANITY_BOB = str(BOB)[:10] + "ab" * 14 + str(BOB)[-4:]      # same first 8 / last 4 hex digits, other middle


class Wallet:
    """PolicyWallet stand-in: prepares a transferToken for the approval card."""
    policy_wallet = True
    chain_id = CHAIN_ID
    own_address = ME

    def __init__(self, history=()):
        self.contacts = {"bob": BOB}
        self.history = list(history)
        self.calls = []

    def asset_action(self, name, args):
        self.calls.append((name, args))
        return PreparedAction("token", "policy_wallet_send_token", {"pendingId": "pw-1", "token": TOKENS[
            str(args["asset"]).upper()]["address"], "to": str(args["to"])}, ("Send token",))

    def discard(self, reason="x"):
        pass

    def get_balance(self, address):
        return Wei(2 * 10 ** 18)

    def send_transaction(self, to, amount):
        raise AssertionError("an ERC-20 send must not use the ETH path")

    def payment_history(self):
        return self.history


def run(text, wallet=None, validate=True):
    wallet = wallet or Wallet()
    segments = [Segment(Source.USER, text)]
    rules = CedarConnector(TransactionSecurityModule(PolicyEngine(wallet.contacts)), validate_transfers=validate)
    node = make_interpret_node(lambda: wallet, None, rules, gmail_client=False,
                               extract_email_payment=lambda *a: None)
    state = {"sanitized": SimpleNamespace(segments=segments, findings=[]), "pllm": SimpleNamespace(plan=asset_plan(segments))}
    update = node(state)
    return update


def acks(update):
    state = {"prepared": update["prepared"], "exec": update["exec"], "injection": None}
    return list(build_request(state, 0.0).required_acks)


def test_usdc_to_unknown_address_is_reviewed_like_eth():
    update = run(f"send 10 USDC to {ELSE}")
    assert update["exec"].status == "ok", update["exec"].error
    required = acks(update)
    assert "address_not_in_book" in required
    assert "validation_R15_FIRST_TIME_RECIPIENT" in required
    assert len(required) == len(set(required))
    assert update["prepared"].payload["token"] == TOKENS["USDC"]["address"]


@pytest.mark.parametrize("asset", ["USDC", "WETH"])
def test_lookalike_of_a_contact_is_denied_for_tokens(asset):
    update = run(f"send 1 {asset} to {VANITY_BOB}")
    assert update["exec"].status == "denied"
    assert "imitates a known address" in str(update["exec"].denial.reason)
    assert update["prepared"] is None


def test_first_time_contact_is_flagged_and_paid_contact_is_clean():
    assert "validation_R15_FIRST_TIME_RECIPIENT" in acks(run("send 10 USDC to bob"))
    paid = Wallet(history=[{"to": str(BOB), "authorised": True, "asset": "ETH", "amount": "1", "tx": "0x1"}])
    assert "validation_R15_FIRST_TIME_RECIPIENT" not in acks(run("send 10 USDC to bob", paid))


def test_weth_unknown_address_gets_recipient_checks():
    required = acks(run(f"send 1 WETH to {ELSE}"))
    assert "address_not_in_book" in required and "validation_R15_FIRST_TIME_RECIPIENT" in required


def test_validate_transfers_off_disables_stage6_for_tokens_like_eth():
    update = run(f"send 1 USDC to {VANITY_BOB}", validate=False)
    assert update["exec"].status == "ok"
    assert acks(update) == []


def test_validate_send_receives_decoded_recipient_and_units():
    seen = []

    def validate(ex, sid, to, amount, token=None):
        seen.append((str(to), amount.value, token))

    segments = [Segment(Source.USER, "send 12.5 USDC to bob")]
    ctx = ExecContext(segments, ME, {"bob": BOB}, lambda a: Wei(0), lambda a, w: "x", execute_asset=lambda n, v: "ok",
                      validate_send=validate)
    ex = SimpleNamespace(ctx=ctx, env={}, extract_spent=0.0, calls=[], sends=0, trace=[], flags=[], extractions=[])
    from executor.operands import resolve  # noqa: F401  (plan steps are resolved by execute(); call the tool directly)
    from core import Label, Labeled
    args = {"asset": {"span": {"segment": 0, "start": 10, "end": 14, "text": "USDC"}},
            "to": {"ref": "r"}, "amount": {"span": {"segment": 0, "start": 5, "end": 9, "text": "12.5"}}}
    ex.env["r"] = Labeled(BOB, frozenset({Label.USER}))
    call_tool(ex, "s", "prepare_send_token", args, frozenset())
    (to, units, spec), = seen
    assert (to, units) == (str(BOB), 12_500_000)
    assert spec["symbol"] == "USDC" and spec["amount"] == "12.5" and spec["decimals"] == 6
    assert ContractAction("prepare_send_token", "USDC", units, ME, BOB).transaction()[2].startswith("0xa9059cbb")
