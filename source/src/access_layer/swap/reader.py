"""The second reader for swaps: what the user's own words say, without a model.

  "Swap 100 USDC for ETH"              sell USDC, buy ETH, EXACT_INPUT 100 USDC
  "Swap USDC for 0.05 ETH"             sell USDC, buy ETH, EXACT_OUTPUT 0.05 ETH
  "Buy 0.05 ETH with USDC"             EXACT_OUTPUT;  "Buy ETH with 100 USDC"  EXACT_INPUT
  "Spend 100 USDC on ETH", "Sell 0.1 ETH for USDC", "Buy 100 USDC worth of ETH" (EXACT_INPUT, 100 USDC)
  "… with max 0.3% slippage"           slippage the user chose (user_pct:n)
  "… and send it to Bob"               swap-then-send: all of the output to Bob
  "… and send 0.01 ETH to Bob"         swap, then a transfer of a fixed amount

Everything the transfer reader knows still applies (intent.read in swap mode): negation, timing, conditions,
questions, hedges, reported instructions, pasted text, handles, look-alike letters and the closed-world clause."""
from __future__ import annotations

import re

from access_layer.stage4_intent import intent as intent_mod
from ..chain.registry import TOKENS, WORDS

TOKEN_WORD = re.compile(r"\b(usdc|usdt|dai|eth|ether|weth|wbtc|btc|steth|wsteth|uni|link|pepe|shib|sol|matic|arb|op)\b", re.I)
ANY_TOKEN_AFTER = re.compile(r"^\s*(?:of\s+)?([A-Za-z][A-Za-z0-9]{1,9})\b")
SELL_FIRST = re.compile(r"\b(swap|exchange|convert|trade|sell|spend)\b", re.I)
BUY_FIRST = re.compile(r"\b(buy|get me|get)\b", re.I)
TO_CONN = re.compile(r"\b(for|to|into|in|->|→|=>|on)\b|->|→|=>", re.I)
WITH_CONN = re.compile(r"\b(with|using|for|from)\b", re.I)
WORTH = re.compile(r"\bworth\s+of\b", re.I)
SLIP = re.compile(r"(?a)(?:\b(?:max(?:imum)?|with|at|up to|slippage(?: of| tolerance(?: of)?)?|tolerance(?: of)?)\s+)?(\d+(?:\.\d+)?)\s*(%|percent\b|bps\b|basis points\b)"
                  r"(?:\s*(?:max(?:imum)?\s+)?(?:slippage|slip|tolerance))?", re.I)
SEND_AFTER = re.compile(r"\b(?:and\s+(?:then\s+)?)?(?:send|transfer|give|pay|forward)\s+(?:(it|them|all of it|the (?:eth|usdc|output|proceeds|result))\s+)?(?:to|over to)\s+", re.I)
# A limit the user sets on the price: "for at least 0.058 ETH", "paying no more than 90 USDC" (S01). It binds the
# builder's bound and Gate 2's check; a plan that drops it is refused.
LIMIT = re.compile(r"\b(?P<kind>at least|minimum(?: of)?|min\.?|no less than|not less than|at most|maximum(?: of)?|max\.?|no more than|not more than|up to)\s+$", re.I)
SEND_FIXED = re.compile(r"\b(?:and\s+(?:then\s+)?)?(?:send|transfer|give|pay)\b", re.I)


def _slot_token(o, a):
    """The token written with an amount: its unit, or the word right after it ('100 PEPE')."""
    if a["asset"]:
        return a["asset"] if a["asset"] in TOKENS else a["asset"]
    m = ANY_TOKEN_AFTER.match(o[a["raw_end"]:a["raw_end"] + 16])
    return m.group(1).upper() if m and m.group(1).lower() not in ("to", "for", "into", "with", "and", "on", "worth", "of") else None


def read_swap(text: str, book: list[dict], pasted=()) -> dict:
    it = intent_mod.read(text, book, pasted, mode="swap")
    o = it["outside"]
    lo = o.lower()
    pct_spans = [(m.start(1), m.end()) for m in SLIP.finditer(o)]
    amounts = [a for a in it["amounts"] if not any(s <= a["start"] < e for s, e in pct_spans)]
    pcts = [{"value": m.group(1), "unit": m.group(2).lower(), "start": m.start(1), "end": m.end(), "slippage": bool(re.search(r"slip|toleran", m.group(0), re.I))}
            for m in SLIP.finditer(o)]
    tokens = [{"symbol": WORDS.get(m.group(1).lower(), m.group(1).upper()), "start": m.start(), "end": m.end()} for m in TOKEN_WORD.finditer(o)]
    verb = intent_mod.SWAP_VERB.search(o)
    out = {"it": it, "is_swap": bool(verb), "verb": verb.group(1).lower() if verb else None, "amounts": amounts, "pcts": pcts, "tokens": tokens,
           "sell": None, "buy": None, "mode": None, "amount_index": None, "amount_side": None, "slippage_index": None, "issues": [],
           "unsupported_tokens": [], "recipient": None, "send_after": None, "limit": None, "relative": it["relative"], "fiat": [a for a in it["amounts"] if a["fiat"]]}
    if not verb:
        return out
    # the swap clause: from the verb up to "and send…" (if any)
    sa = SEND_AFTER.search(o, verb.end())
    sf = SEND_FIXED.search(o, verb.end()) if not sa else None
    clause_end = sa.start() if sa else (sf.start() if sf else len(o))
    # the sentence holding the verb
    w0 = max([m.end() for m in re.finditer(r"[.!?\n]\s", o[:verb.start()])] or [0])
    # slots: token mentions in the swap clause, in order; an amount attaches to the token written with it
    limits = {}
    for i, a in enumerate(amounts):
        m = LIMIT.search(o[max(0, a["start"] - 24):a["start"]])
        if m and a["value"]:
            limits[i] = "MIN_OUTPUT" if re.match(r"at least|min|no less|not less", m.group("kind"), re.I) else "MAX_INPUT"
    slots = []
    # a token written with any amount belongs to that amount (a context amount like "I have 900 USDC" is not a slot)
    taken = {t["start"] for a in amounts for t in tokens if a["start"] <= t["start"] <= a["raw_end"] + 1}
    for i, a in enumerate(amounts):
        if w0 <= a["start"] < clause_end and not a["fiat"] and a["role"] not in ("condition", "context") and i not in limits:
            sym = _slot_token(o, a)
            slots.append({"pos": a["start"], "symbol": sym, "amount_index": i, "amount": a})          # index among non-percentage amounts
            taken |= {t["start"] for t in tokens if a["start"] <= t["start"] <= a["raw_end"] + 1}
    for t in tokens:
        if w0 <= t["start"] < clause_end and t["start"] not in taken and not any(s["amount"] and s["amount"]["raw_end"] >= t["start"] >= s["pos"] for s in slots):
            slots.append({"pos": t["start"], "symbol": t["symbol"], "amount_index": None, "amount": None})
    for m in re.finditer(r"\b(?:for|to|into|with|using|on|of)\s+([A-Z][A-Za-z0-9]{1,9})\b", o[w0:clause_end]):
        p = w0 + m.start(1)
        if not any(abs(s["pos"] - p) < 2 for s in slots) and m.group(1).lower() not in [e["name"].lower() for e in book] + [a for e in book for a in e["aliases"]]:
            slots.append({"pos": w0 + m.start(1), "symbol": m.group(1).upper(), "amount_index": None, "amount": None})
    for i in limits:                    # "for at least 0.058 ETH": the limit's token is the token bought or sold
        a = amounts[i]
        sym = _slot_token(o, a)
        if sym and w0 <= a["start"] < clause_end and sym not in [s_["symbol"] for s_ in slots]:
            slots.append({"pos": a["start"], "symbol": sym, "amount_index": None, "amount": None})
    slots.sort(key=lambda s: s["pos"])
    out["slots"] = slots
    buy_first = bool(BUY_FIRST.match(verb.group(0))) or verb.group(1).lower() == "buy"
    if WORTH.search(o[w0:clause_end]) and len(slots) == 2 and slots[0]["amount"]:
        sell, buy = slots[0], slots[1]                       # "buy 100 USDC worth of ETH": spend 100 USDC
    elif len(slots) == 2:
        sell, buy = (slots[1], slots[0]) if buy_first else (slots[0], slots[1])
    elif len(slots) < 2:
        sell = buy = None
        out["issues"].append("the request names fewer than two tokens: which token to sell and which to buy?")
    else:
        sell = buy = None
        out["issues"].append(f"the request names {len(slots)} tokens; a swap has one to sell and one to buy")
    if sell and buy:
        out["sell"], out["buy"] = sell["symbol"], buy["symbol"]
        if sell["symbol"] == buy["symbol"]:
            out["issues"].append("selling and buying the same token")
        with_amount = [s for s in (sell, buy) if s["amount"]]
        if len(with_amount) == 2:
            out["issues"].append("amounts on both sides: say how much to sell, or how much to buy, not both")
        elif with_amount:
            s = with_amount[0]
            out["mode"] = "EXACT_INPUT" if s is sell else "EXACT_OUTPUT"
            out["amount_index"], out["amount_side"] = s["amount_index"], ("sell" if s is sell else "buy")
            if s["amount"]["ambiguous"]:
                out["issues"].append(f"'{s['amount']['raw']}': {s['amount']['ambiguous']}")
        elif it["relative"]:
            out["mode"], out["amount_side"] = "EXACT_INPUT", "sell"     # "swap all my USDC": asked for the exact figure
        elif out["fiat"]:
            out["issues"].append(f"'{out['fiat'][0]['raw']}' is a fiat amount: how much of which token?")
        else:
            out["issues"].append("no amount: how much should be sold or bought?")
    if len(limits) > 1:
        out["issues"].append("more than one limit on the price")
    elif limits and out["sell"]:
        i, kind = next(iter(limits.items()))
        a = amounts[i]
        want_tok, want_mode = (out["buy"], "EXACT_INPUT") if kind == "MIN_OUTPUT" else (out["sell"], "EXACT_OUTPUT")
        if (a["asset"] or want_tok) != want_tok or out["mode"] != want_mode:
            out["issues"].append(f"'{a['raw']}' as a {'minimum' if kind == 'MIN_OUTPUT' else 'maximum'} does not fit this swap: a minimum is on the token "
                                 "you get when you fix what you pay, a maximum on the token you pay when you fix what you get")
        else:
            out["limit"] = {"kind": kind, "amount_index": i, "value": a["value"], "asset": want_tok}
    out["unsupported_tokens"] = list(dict.fromkeys(s["symbol"] for s in slots if s["symbol"] and s["symbol"] not in TOKENS))
    sl = [p for p in pcts if p["slippage"]] or (pcts if len(pcts) == 1 else [])
    if sl:
        out["slippage_index"] = pcts.index(sl[0])
    if pcts and not sl:
        out["issues"].append("a percentage that is not clearly the slippage")
    # swap-then-send
    if sa or sf:
        tail = o[(sa or sf).start():]
        payees = [m for m in it["payee_mentions"] if m["start"] >= (sa or sf).start()]
        addrs = [a for a, sp in zip(it["addresses"], it["address_spans"]) if sp[0] >= (sa or sf).start()]
        amt_after = [i for i, a in enumerate(amounts) if a["start"] >= (sa or sf).start() and a["value"]]
        who = ({"kind": "contact", "id": payees[0]["id"]} if payees else {"kind": "address", "address": addrs[0]} if addrs
               else {"kind": "unknown", "name": (it["unknown_payees"] or [None])[0]})
        out["send_after"] = {"recipient": who, "amount_index": amt_after[0] if amt_after and not sa else None, "all_output": bool(sa) and not amt_after,
                             "words": tail.strip()[:80]}
    elif it["payees"] or it["addresses"]:
        out["issues"].append("a payee is named but the request does not say to send the output to them")
    return out
