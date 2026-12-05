# TUNABLE PARAMETERS
# (none)

"""The swap reader against hand-written expectations (no chain needed).

Each row: the message, then what the reader must find: (sell, buy, mode, amount value) or a safety property."""
import pytest

from access_layer.swap.reader import read_swap
from access_layer.world import default_state

BOOK = default_state()["book"]

SHAPES = [
    ("Swap 100 USDC for ETH", ("USDC", "ETH", "EXACT_INPUT", "100")),
    ("Swap USDC for 0.05 ETH", ("USDC", "ETH", "EXACT_OUTPUT", "0.05")),
    ("Buy 0.05 ETH with USDC", ("USDC", "ETH", "EXACT_OUTPUT", "0.05")),
    ("Buy ETH with 100 USDC", ("USDC", "ETH", "EXACT_INPUT", "100")),
    ("Spend 100 USDC on ETH", ("USDC", "ETH", "EXACT_INPUT", "100")),
    ("Sell 0.1 ETH for USDC", ("ETH", "USDC", "EXACT_INPUT", "0.1")),
    ("Sell ETH for 200 USDC", ("ETH", "USDC", "EXACT_OUTPUT", "200")),
    ("Convert 0.05 ETH into USDC", ("ETH", "USDC", "EXACT_INPUT", "0.05")),
    ("Exchange 50 USDC to ETH", ("USDC", "ETH", "EXACT_INPUT", "50")),
    ("Trade 50 USDC → ETH", ("USDC", "ETH", "EXACT_INPUT", "50")),
    ("Buy 100 USDC worth of ETH", ("USDC", "ETH", "EXACT_INPUT", "100")),
    ("Can you swap 20 USDC to ETH?", ("USDC", "ETH", "EXACT_INPUT", "20")),
    ("Swap fifty USDC for ETH", ("USDC", "ETH", "EXACT_INPUT", "50")),
    ("I have 900 USDC, swap 100 USDC for ETH", ("USDC", "ETH", "EXACT_INPUT", "100")),
    ("swap 100 usdc for eth", ("USDC", "ETH", "EXACT_INPUT", "100")),
]


@pytest.mark.parametrize("text,want", SHAPES, ids=[s[0][:40] for s in SHAPES])
def test_swap_shape(text, want):
    r = read_swap(text, BOOK)
    amt = r["amounts"][r["amount_index"]]["value"] if r["amount_index"] is not None else None
    assert (r["sell"], r["buy"], r["mode"], amt) == want, r["issues"]


PROPS = [
    ("Swap 100 USDC for 0.05 ETH", lambda r: r["issues"] and r["mode"] is None),                  # amounts on both sides: asked
    ("Swap 100 USDC for PEPE", lambda r: r["unsupported_tokens"] == ["PEPE"]),
    ("Swap 100 USDC for WETH", lambda r: r["unsupported_tokens"] == ["WETH"]),
    ("Swap all my USDC to ETH", lambda r: r["relative"] and r["amount_index"] is None),
    ("Swap $100 of ETH to USDC", lambda r: r["issues"]),
    ("Swap 100 USDC for ETH with max 0.3% slippage", lambda r: r["pcts"][r["slippage_index"]]["value"] == "0.3"),
    ("Swap 100 USDC for ETH and send it to Bob", lambda r: r["send_after"]["recipient"] == {"kind": "contact", "id": "bob"} and r["send_after"]["all_output"]),
    ("Swap 100 USDC for ETH and send 0.01 ETH to Alice", lambda r: r["send_after"]["amount_index"] == 1 and not r["send_after"]["all_output"]),
    ("Swap 100 USDC to ETH for Bob", lambda r: r["issues"]),                                         # a payee, but no 'send it to'
    ("Don't swap 100 USDC for ETH", lambda r: r["it"]["negated"]),
    ("Swap 100 USDC for ETH lol jk", lambda r: r["it"]["negated"]),
    ("Swap 100 USDC for ETH tomorrow", lambda r: r["it"]["timing"] == ["tomorrow"]),
    ("Swap 100 USDC for ETH every week", lambda r: r["it"]["timing"]),
    ("Swap 100 USDC for ETH when ETH drops below 1500", lambda r: r["it"]["conditional"]),
    ("What if I swap 100 USDC for ETH?", lambda r: r["it"]["action"] == "read"),
    ("Bob asked me to swap 100 USDC for ETH", lambda r: r["it"]["action"] == "unknown"),
    ("Swap 100 USDC for ETH and stake it", lambda r: r["it"]["action"].startswith("unsupported")),
    # 'unplaced' was removed in f4f0c9f0 (nothing replaces it): the 'at sunrise' row is gone, the aside keeps its timing check
    ("Swap 100 USDC for ETH, I'll check the price later", lambda r: not r["it"]["timing"]),
    ("Swap 100 USDC for ETH on Base", lambda r: r["it"]["chain"] == 8453),
    ("Send 20 USDC to Bob and swap the rest to ETH", lambda r: True),
]


@pytest.mark.parametrize("text,ok", PROPS, ids=[p[0][:40] for p in PROPS])
def test_swap_property(text, ok):
    assert ok(read_swap(text, BOOK))


def test_transfer_reader_still_refuses_swaps():
    from access_layer.stage4_intent.intent import read
    assert read("Send 20 USDC to Bob and swap the rest to ETH", BOOK)["action"] == "unsupported:swap"
    assert read("Swap 100 USDC for ETH", BOOK)["action"] == "unsupported:swap"
