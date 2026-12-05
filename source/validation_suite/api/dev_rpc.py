"""Standalone replay wallet for the local Anvil fork."""
from urllib.parse import urlsplit
from access_layer.chain.rpc import RPC, RPCError


class AnvilWalletRPC(RPC):
    def ensure_local_wallet(self):
        if urlsplit(self.url).hostname not in {"localhost", "127.0.0.1", "::1"}:
            raise RPCError("The development wallet requires loopback Anvil.")
        if "anvil" not in str(self.call("web3_clientVersion")).lower():
            raise RPCError("The development wallet requires Anvil.")

    def send(self, tx):
        self.ensure_local_wallet()
        wire = {k: hex(v) if type(v) is int else v for k, v in tx.items() if v is not None}
        return self.call("eth_sendTransaction", wire, timeout=self.WALLET_TIMEOUT)

    def sign_typed(self, addr, typed):
        self.ensure_local_wallet()
        return self.call("eth_signTypedData_v4", addr, typed)
