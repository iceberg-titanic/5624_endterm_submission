"""A fork and public Ethereum can share chain ID 1. Bind the wallet to the reviewed node."""
import re


def binding(market):
    rpc = getattr(market, "rpc", None)
    if rpc is None:
        return {"kind": "offline"}
    client = rpc.call("web3_clientVersion")
    if isinstance(client, str) and "anvil" in client.lower():
        meta = rpc.call("anvil_metadata")
        instance = meta["instanceId"]
        if not isinstance(instance, str) or not re.fullmatch(r"0x[0-9a-fA-F]{64}", instance):
            raise ValueError("Invalid fork instance identifier")
        return {"kind": "anvil", "instance": instance.lower()}
    return {"kind": "ethereum"}
