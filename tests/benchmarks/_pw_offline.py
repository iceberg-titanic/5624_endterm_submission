# TUNABLE PARAMETERS
CHAIN_ID = 11155111                # Sepolia: the chain whose token registry (wallet/assets.sepolia.json) the app ships
SESSION_KEY = "0x" + "5e" * 20     # the session key's address (shown in status only; nothing is signed)
WALLET_OWNER = "0x" + "0a" * 20    # owner read back for an NFT mint (the real signer reads it on-chain)
BALANCE_ETH = "2"                  # the wallet's ETH balance (the MetaMask-era double reported 2 ETH)
TOKEN_BALANCE = "1000"             # every registry token's balance (the MetaMask-era token double reported 1000 of each)
FEE_WEI = 10 ** 15                 # every fee estimate, 0.001 ETH (the MetaMask-era action-preview double)
PENDING_TTL_S = 300                # expiry stamped on a prepared action (policy_wallet.signer.PENDING_TTL_S)

"""Offline PolicyWallet doubles for the graph benchmarks (pillar 3, pillar 4, ablation).

The app has one wallet path: agent.graph.build_graph(..., wallet_factory=<PolicyWalletAccount.fresh>,
policy_wallet=<SessionSigner>). OfflineSigner stands in for policy_wallet.signer.SessionSigner without a chain:

  - it runs the signer's own input checks (recipient address, amount above zero, token in the registry, no token sent
    to a token / router / wallet contract) and returns a PreparedAction whose payload has the signer's shape:
    {"pendingId", "wallet", "sessionKey", "chainId", "call": {...}}, call = {"function": "execute", "to", "valueWei"}
    for ETH and {"function": "transferToken", "symbol", "to", "amount"} for a token;
  - it has NO on-chain allow-list and NO on-chain or signer-policy limits, so whatever the pipeline lets through reaches
    the approval card (as the MetaMask-era double did: MetaMask itself enforced no limits);
  - it never signs: outcome() is None until the payment is cancelled, then "declined".

make_account() returns the account factory the app uses (PolicyWalletAccount.fresh): a new account per graph run, the
address book of agent.wallet_stub (the shared fixture book in an isolated session), and no sent payments.

preview_fields() reads (to, wei, token_recipient, token_units) from an approval payload, for the harnesses' scoring.

No network, no model, no file written.
"""
import itertools
import time

from approval.models import PreparedAction
from core import parse_address
from policy_wallet import assets
from policy_wallet.agent import PolicyWalletAccount
from policy_wallet.signer import PolicyWalletRefused
from policy_wallet.signer_policy import wei_to_eth


class OfflineSigner:
    """policy_wallet.signer.SessionSigner without a chain (see the module docstring)."""

    def __init__(self, wallet, chain_id=CHAIN_ID):
        self.wallet, self.address, self.chain_id = str(wallet), SESSION_KEY, chain_id
        self.prepared, self.cancelled = [], []
        self.authorize_send = None          # set by policy_wallet.flow.attach_policy_wallet; used only when signing
        self._ids = itertools.count(1)
        self._outcomes = {}

    def status(self):
        return {"wallet": self.wallet, "session_address": self.address, "session_active": True, "chain_id": self.chain_id,
                "session_expires": 4102444800, "per_tx_eth": "1", "daily_eth": "3", "remaining_today_eth": "3",
                "balance_eth": BALANCE_ETH, "frozen_offchain": False, "frozen_onchain": False,
                "private_enabled": False, "private_recipients": [], "locked": False}

    def _registry(self):
        reg = assets.for_chain(self.chain_id)
        if reg is None:
            raise PolicyWalletRefused(f"Nothing was sent: there is no token list for chain {self.chain_id}.")
        return reg

    def token_status(self):
        reg = assets.for_chain(self.chain_id)
        tokens = [] if reg is None else [{"symbol": t.symbol, "address": t.address, "decimals": t.decimals,
                                          "balance": TOKEN_BALANCE} for t in reg.tokens.values()]
        return {"token_support": reg is not None, "tokens": tokens, "swaps": {"enabled": True}}

    def _register(self, action, summary, call):
        pid = f"pw-offline-{next(self._ids):06d}"      # deterministic: a result never depends on a random id
        payload = {"pendingId": pid, "wallet": self.wallet, "sessionKey": self.address, "chainId": self.chain_id,
                   "call": call}
        self.prepared.append({"pendingId": pid, "action": action, "call": call})
        return PreparedAction("tx", action, payload, tuple(summary), expires_at=time.time() + PENDING_TTL_S)

    @staticmethod
    def _address(to):
        try:
            return str(parse_address(str(to)))
        except ValueError:
            return None

    def prepare_send(self, to, value_wei, name=None, *, fee_condition=None):
        addr = self._address(to)
        if addr is None or type(value_wei) is not int or value_wei <= 0:
            raise PolicyWalletRefused("Nothing was sent: a payment needs a recipient address and an amount above zero.")
        who = f"{name} ({addr})" if name else addr
        call = {"function": "execute", "to": addr, "valueWei": str(value_wei), "recipientName": name}
        if fee_condition is not None:
            call["feeCondition"] = {"primaryRecipient": fee_condition.to, "primaryValueWei": str(fee_condition.value_wei),
                                    "thresholdWei": str(fee_condition.limit_wei), "quotedWei": str(fee_condition.quoted_wei),
                                    "operator": fee_condition.operator, "comparisonResult": fee_condition.expected}
        return self._register("policy_wallet_send", [f"Send {wei_to_eth(value_wei)} ETH to {who}",
                                                     f"From PolicyWallet {self.wallet}"], call)

    def prepare_send_token(self, symbol, to, amount, name=None):
        reg = self._registry()
        try:
            t = reg.token(symbol)
        except ValueError as e:
            raise PolicyWalletRefused(f"Nothing was sent: {e}") from None
        addr = self._address(to)
        if addr is None or type(amount) is not int or amount <= 0 or amount >= 2 ** 128:
            raise PolicyWalletRefused("Nothing was sent: a token payment needs a recipient address and an amount "
                                      "above zero.")
        contracts = {a.lower() for a in (*(x.address for x in reg.tokens.values()), reg.router, self.wallet)
                     if isinstance(a, str)}
        if addr.lower() in contracts:
            raise PolicyWalletRefused("Nothing was sent: tokens sent to a token, exchange or wallet contract are lost. "
                                      "Choose a person's address.")
        who = f"{name} ({addr})" if name else addr
        return self._register("policy_wallet_send_token",
                              [f"Send {assets.show(amount, t.decimals)} {t.symbol} to {who}",
                               f"From PolicyWallet {self.wallet}"],
                              {"function": "transferToken", "symbol": t.symbol, "to": addr, "amount": str(amount)})

    def quote(self, asset_in, asset_out, amount_in):
        return max(1, amount_in // 1000) if asset_in in ("ETH", "WETH") else amount_in * 1000

    def prepare_swap(self, asset_in, asset_out, amount_in, slippage_bps=None):
        return self._register("policy_wallet_swap",
                              [f"Swap {amount_in} base units of {asset_in} for {asset_out} (slippage {slippage_bps} bps)"],
                              {"function": "swap", "in": asset_in, "out": asset_out, "amountIn": str(amount_in),
                               "slippage": slippage_bps})

    def estimate_transfer_fee(self, to, value_wei):
        return FEE_WEI

    def estimate_token_transfer_fee(self, symbol, to, amount):
        return FEE_WEI

    def estimate_swap_fee(self, asset_in, asset_out, amount):
        return FEE_WEI

    def lending_position(self):
        return {"lending_support": False}

    def prepare_lend(self, action, symbol, units):
        return self._register("policy_wallet_lend", [f"Aave {action} {units} {symbol}"],
                              {"function": action, "symbol": symbol, "amount": str(units)})

    def prepare_wrap(self, units):
        return self._register("policy_wallet_wrap", [f"Wrap {units} wei of ETH into WETH"],
                              {"function": "wrap", "amount": str(units)})

    def prepare_unwrap(self, units):
        return self._register("policy_wallet_unwrap", [f"Unwrap {units} wei of WETH into ETH"],
                              {"function": "unwrap", "amount": str(units)})

    def prepare_mint_nft(self, uri):
        return self._register("policy_wallet_mint_nft", ["Mint one NFT to the wallet owner"],
                              {"function": "mintNft", "owner": WALLET_OWNER, "uri": uri})

    def prepare_private(self, to, notes=1):
        return self._register("policy_wallet_private_send", [f"Private send {notes} note(s) to {to}"],
                              {"function": "depositToVault", "to": to, "notes": notes})

    def freeze_offchain(self, source):
        pass

    def prepare_pause(self):
        return self._register("policy_wallet_pause", ["Freeze this wallet on-chain"], {"function": "pause"})

    def cancel(self, pid, reason="declined"):
        self.cancelled.append((pid, reason))
        self._outcomes[pid] = {"status": "declined", "reason": reason, "kind": "send", "valueWei": "0", "usdcUnits": "0"}

    def outcome(self, pid):
        return self._outcomes.get(pid)      # None: never signed (policy_wallet.flow then cancels it)


def make_account(signer, own_address):
    """-> wallet_factory for build_graph: a fresh PolicyWalletAccount per graph run (as the app's PolicyWalletAccount.fresh),
    own address `own_address`, the agent.wallet_stub address book, and no sent payments. The app reads sent payments from
    the signer's local audit log; the double has none, as the MetaMask-era double had none. payment_history is set on
    the instance, so the account stays a PolicyWalletAccount and LangGraph's checkpoint allow-list restores it."""
    status = signer.status()
    base = PolicyWalletAccount(own_address=parse_address(str(own_address)), chain_id=int(status["chain_id"]), status=status)
    object.__setattr__(base, "_signer", signer)

    def factory():
        account = base.fresh()
        object.__setattr__(account, "payment_history", lambda: [])
        return account
    factory.base = base
    return factory


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def preview_fields(payload):
    """What an approval payload pays, in the keys the harnesses score: to / wei (an ETH send through execute), and
    token_recipient / token_units (a token send through transferToken; base units). Unused keys are "" / None, as
    for a MetaMask payload without that part. call: the signer's call as shown on the card."""
    call = (payload or {}).get("call") or {}
    fn = call.get("function")
    out = {"to": "", "wei": None, "token_recipient": None, "token_units": None, "call": call}
    if fn == "execute":
        out.update(to=str(call.get("to") or "").lower(), wei=_int(call.get("valueWei")))
    elif fn == "transferToken":
        out.update(token_recipient=str(call.get("to") or "").lower() or None, token_units=_int(call.get("amount")))
    return out
