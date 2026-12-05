"""Chain-independent local wallet settings, JSON-RPC and fee utilities."""
import json
import os
from decimal import Decimal
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]

def settings(path=None):
    from dotenv import dotenv_values
    values = dotenv_values(path or ROOT / ".env", interpolate=False)
    return {**values, **os.environ}


def rpc(url, method, params, *, source=None):
    request = Request(url, data=json.dumps({"jsonrpc": "2.0", "id": 1,
        "method": method, "params": params}).encode(),
        headers={"Content-Type": "application/json", **({'X-Crawler-Source':source} if source else {})})
    with urlopen(request, timeout=10) as response:
        result = json.load(response)
    if "error" in result:
        raise RuntimeError(result["error"].get("message", "RPC error"))
    return result["result"]


def fee_wei(value):
    number = Decimal(value) * 10**9
    if not number.is_finite() or number <= 0 or number != number.to_integral_value():
        raise ValueError("Fee must be positive gwei with at most nine decimal places")
    return int(number)
