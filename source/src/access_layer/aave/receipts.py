"""Match the protocol event emitted for the reviewed operation (Aave V3 IPool)."""
from access_layer.helpers import keccak256
from .calls import POOL, TOKENS
from .evaluate import DecisionError

EVENTS = {role: "0x" + keccak256(signature.encode()).hex() for role, signature in {
    "approve": "Approval(address,address,uint256)",
    "supply": "Supply(address,address,address,uint256,uint16)",
    "withdraw": "Withdraw(address,address,address,uint256)",
    "borrow": "Borrow(address,address,address,uint256,uint8,uint256,uint16)",
    "repay": "Repay(address,address,address,uint256,bool)",
}.items()}


def verify_event(receipt, decoded):
    role, units = decoded["role"], decoded["units"]
    owner = int(decoded["owner"], 16)
    token = TOKENS[decoded["asset"]]["address"].lower()
    target = token if role == "approve" else POOL.lower()
    events = [log for log in receipt.get("logs", []) if not log.get("removed") and
              log.get("address", "").lower() == target and log.get("topics", [])[:1] == [EVENTS[role]]]
    if len(events) != 1:
        raise DecisionError("RECEIPT_EFFECT_MISSING", "The canonical receipt lacks the expected unique protocol event.")
    log = events[0]
    topics = [int(t, 16) for t in log["topics"][1:]]
    data = log["data"][2:]
    words = [int(data[start:start + 64], 16) for start in range(0, len(data), 64)]
    reserve = int(token, 16)
    if role == "approve":
        ok = topics == [owner, int(POOL, 16)] and words == [units]
    elif role == "withdraw":
        ok = topics == [reserve, owner, owner] and words == [units]
    elif role == "repay":
        ok = topics == [reserve, owner, owner] and words == [units, 0]
    elif role == "supply":
        ok = topics == [reserve, owner, 0] and words == [owner, units]
    else:
        ok = topics == [reserve, owner, 0] and len(words) == 4 and words[:3] == [owner, units, 2]
    if not ok or len(data) != 64 * len(words):
        raise DecisionError("RECEIPT_EFFECT_MISMATCH", "The mined event differs from the reviewed lending operation.")
