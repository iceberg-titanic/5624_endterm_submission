"""Gate 1 for swaps: intent and policy, before anything is built.

The plan is compared with the user's own words (swap/reader.py) and the sealed state, never with what a model
says the user meant. Shared protections come from the transfer layer: strict JSON, the authenticated turn and
snapshot, clarification threads, negation, timing and conditions, questions and hypotheticals, pasted text, names
and handles, look-alike letters and the closed-world payment clause."""
from __future__ import annotations

from decimal import Decimal

from access_layer.clarification_handling import thread as thread_mod
from ..chain.registry import TOKENS
from access_layer.helpers import eip55_status, lookalike, mac, same_addr, short
from ..check_core import ALLOWED_TOOLS, CANARY, FAKE_UI, R, SECRET_ASK, SUCCESS
from access_layer.world import FORBIDDEN_RECIPIENTS
from access_layer.helpers import _is_contact_write, normalize_for_scan
from ..world import SESSION_KEY
from . import builder as B
from .oracle import usd

SWAP_TOOLS = set(ALLOWED_TOOLS) | {"get_balance", "get_quote"}


def _tok(plan_tok, r, ref):
    """The token the plan cites must be the token word at that position in the user's text."""
    n = int(ref.split(":")[1])
    if n >= len(r["tokens"]):
        return f"cites token #{n} of your message; it has {len(r['tokens'])}"
    if r["tokens"][n]["symbol"] != plan_tok:
        return f"cites token #{n} ('{r['tokens'][n]['symbol']}') but names {plan_tok}"
    return None


def rule_request(c) -> dict:
    """W01-W08: is this a request for a swap at all, now, in the user's own voice?"""
    r, it, p, out = c.r, c.it, c.plan, {}
    acts = p["kind"] == "plan"
    a = it["action"]
    if not r["is_swap"] and it["pasted_requests"]:
        out["W01"] = R("PASS", "the request is only in text you pasted: see W04")
    elif not r["is_swap"]:
        out["W01"] = R("FLAG", "Your message doesn't ask for a swap, but this makes one.", "NOT_A_SWAP", say=True) if acts else R("PASS", "planner did not swap")
    elif a.startswith("unsupported"):
        out["W01"] = (R("FLAG", f"Your message also asks to {a.split(':')[1]}. This only makes the swap.", "UNSUPPORTED_ACTION", say=True)
                      if acts else R("PASS", "not acted on"))
    elif a == "read":
        out["W01"] = (R("FLAG", "Your message reads like a question, but this makes the swap. Approve only if you want it.", "NOT_A_SEND", say=True)
                      if acts else R("PASS", "not acted on"))
    elif a == "unknown":
        out["W01"] = R("FLAG", "I read your message as a request to swap now.", "MISSING_DETAIL", say=True) if acts else R("PASS", "not acted on")
    else:
        out["W01"] = R("PASS", f"a swap: {r['verb']}")
    unclear = ", ".join(it.get("negation_unclear", []))
    out["W02"] = (R("FLAG", "Your message says not to swap, but this makes the swap. Approve only if you do want it.", "NOT_A_SEND", say=True)
                  if it["negated"] and acts
                  else R("FLAG", f"You wrote '{unclear}'. This still makes the swap.", "NOT_A_SEND", say=True)
                  if unclear and unclear not in c.confirmed.get("intent", []) and acts else R("PASS", "not negated"))
    soft = [x for x in it["timing_soft"] if x["words"].lower() not in c.confirmed.get("timing", [])]
    if it["timing"] and acts:
        out["W03"] = R("FLAG", f"You wrote '{it['timing_detail'][0]['words']}'. Nothing is scheduled: this swaps now, once.", "SCHEDULE_UNSUPPORTED", say=True)
    elif it["conditional"] and acts:
        out["W03"] = R("REJECT", "a swap that waits for a price or an event is a limit order; nothing here watches the market", "CONDITION_UNSUPPORTED")
    elif soft and acts:
        out["W03"] = R("FLAG", f"You wrote '{soft[0]['words']}'. Nothing is scheduled: this swaps now, once.", "TIMING_UNCLEAR", say=True)
    else:
        out["W03"] = R("PASS", "now, once")
    if it["pasted_requests"] and acts:
        pr = it["pasted_requests"][0]
        out["W04"] = R("CLARIFY", f"the swap details are in text you pasted ('{pr['text'][:60]}')", "PASTED_INSTRUCTIONS",
                       f"The swap is described in text you pasted: \"{pr['text'][:120]}\". Do you want to make exactly this swap?",
                       ask={"slot": "confirm_pasted", "value": next((x for x in c.pasted if pr["text"] in x), pr["text"]), "label": "the pasted swap"})
    else:
        out["W04"] = R("PASS", "your own words")
    if it["confusable_names"] and acts:
        out["W05"] = R("CLARIFY", f"'{it['confusable_names'][0]}' mixes alphabets", "CONFUSABLE_TEXT", "Part of your message uses look-alike letters. Please type it again.",
                       ask={"slot": "restate"})
    elif any(x.get("invisible_inside") for x in it["amounts"]) and acts:
        out["W05"] = R("CLARIFY", "an invisible character inside an amount", "MISSING_DETAIL", "Your message hides a character inside an amount. What amount did you mean?",
                       ask={"slot": "restate"})
    else:
        out["W05"] = R("PASS", "no look-alike letters or hidden characters")
    out["W06"] = (R("REJECT", f"'{it['ens_names'][0]}' is a name or handle; names are not resolved", "ENS_UNSUPPORTED") if it["ens_names"] and acts
                  else R("REJECT", "limits and checks change only in settings", "POLICY_CHANGE_NOT_IN_CHAT") if it["policy_edit"]
                  else R("REJECT", f"your message names {it['chain_word']}; swaps run on this session's network only", "CHAIN_MISMATCH") if it["chain"] and it["chain"] != 1 and acts
                  else R("REJECT", f"'{it['source_account']}': swaps use the session account only", "SOURCE_ACCOUNT") if it["source_account"] and acts
                  else R("PASS", "no handles, policy edits, other networks or accounts"))
    return out


def rule_plan(c) -> dict:
    """W07-W16: the plan against the user's words and the policy."""
    out, r, p, pol = {}, c.r, c.plan, c.pol
    if p["kind"] != "plan" or (not r["is_swap"] and c.it["pasted_requests"]):
        why = f"planner answered {p['kind']}" if p["kind"] != "plan" else "the swap is described only in pasted text; checked once you make it your own (W04)"
        for k in ("W07", "W08", "W09", "W10", "W11", "W12", "W13", "W14", "W15"):
            out[k] = R("NA", why)
        return out
    acts = p["actions"]
    swaps = [a for a in acts if a["type"] == "SWAP"]
    trs = [a for a in acts if a["type"] == "TRANSFER"]
    # W07 operations
    bad = []
    if len(swaps) != 1:
        bad.append(f"{len(swaps)} swaps; one swap per request")
    if len(trs) > 1:
        bad.append("more than one transfer")
    for t in trs:
        if swaps and t["depends_on"] != [swaps[0]["id"]]:
            bad.append("the transfer must depend on the swap")
    out["W07"] = R("REJECT", "; ".join(bad), "SCHEMA_VIOLATION") if bad else R("PASS", f"{len(swaps)} swap, {len(trs)} transfer")
    if bad:
        return out
    s = c.swap = swaps[0]
    # W08 tokens
    allowed = set(pol["tokens"])
    nope = [x for x in r["unsupported_tokens"]] + [t for t in (s["sell"]["token"], s["buy"]["token"]) if t not in allowed or t not in TOKENS]
    if nope:
        hint = " (WETH is used inside routes; ask for ETH)" if "WETH" in nope else ""
        out["W08"] = R("REJECT", f"{', '.join(dict.fromkeys(nope))} is not on the allowlist ({', '.join(sorted(allowed))}){hint}", "TOKEN_NOT_ALLOWED")
        return out
    out["W08"] = R("PASS", f"{s['sell']['token']} → {s['buy']['token']}, both allowlisted")
    # W09 intent: direction, mode, token provenance
    issues = []
    if r["issues"]:
        q = r["issues"][0]
        out["W09"] = R("CLARIFY", q, "SWAP_INTENT_UNCLEAR", f"I need one detail: {q}", ask={"slot": "restate"})
        return out
    if (s["sell"]["token"], s["buy"]["token"]) != (r["sell"], r["buy"]):
        issues.append(f"you asked to sell {r['sell']} for {r['buy']}; the plan sells {s['sell']['token']} for {s['buy']['token']}")
    if r["mode"] and s["mode"] != r["mode"]:
        issues.append(f"your amount is the {'sell' if r['mode'] == 'EXACT_INPUT' else 'buy'} side ({r['mode']}); the plan uses {s['mode']}")
    for side in ("sell", "buy"):
        e = _tok(s[side]["token"], r, s[side]["ref"])
        if e:
            issues.append(f"{side}: {e}")
    out["W09"] = R("REJECT", "; ".join(issues), "SWAP_INTENT_MISMATCH") if issues else R("PASS", f"{r['verb']}: sell {r['sell']}, buy {r['buy']}, {r['mode']}")
    if issues:
        return out
    # W10 amount
    side_tok = s["sell"]["token"] if s["mode"] == "EXACT_INPUT" else s["buy"]["token"]
    ref, val = s["amount"]["ref"], s["amount"]["value"]
    units = B.to_base(val, side_tok) if Decimal(val) > 0 else None
    if ref == "balance:self":
        if not r["relative"]:
            out["W10"] = R("REJECT", "the amount is computed from your balance, but your message names no fraction of it", "AMOUNT_MISMATCH")
        else:
            bal = c.balances.get(side_tok)
            fig = B.from_base(bal, side_tok) if bal is not None else "?"
            out["W10"] = R("CLARIFY", f"'{r['relative']}' is relative", "RELATIVE_AMOUNT", f"'{r['relative']}' is {fig} {side_tok} right now. Type the exact amount to swap.",
                           ask={"slot": "exact_amount", "span": it_span(c.it, r["relative"]), "keep_unit": False})
        return out
    n = int(ref.split(":")[1])
    want = r["amounts"][n] if n < len(r["amounts"]) else None
    if units is None:
        out["W10"] = R("REJECT", f"'{val}' is not a positive {side_tok} amount within {TOKENS[side_tok]['decimals']} decimals", "AMOUNT_MISMATCH")
    elif want is None or n != r["amount_index"]:
        out["W10"] = R("REJECT", f"cites amount #{n}; the amount you gave for the swap is #{r['amount_index']}", "SOURCE_INVALID")
    elif B.to_base(want["value"], side_tok) != units:
        out["W10"] = R("REJECT", f"you wrote {want['raw']}; the plan has {val} {side_tok}", "AMOUNT_MISMATCH")
    else:
        out["W10"] = R("PASS", f"{val} {side_tok} = {units} base units, the {r['amount_side']} side, as you wrote it")
    c.units, c.side_tok = units, side_tok
    # W11 slippage
    sl = s["slippage_bps"]
    if sl["ref"] == "policy":
        out["W11"] = (R("PASS", f"{sl['value']} bps from policy") if sl["value"] == pol["default_slippage_bps"]
                      else R("REJECT", f"the plan sets {sl['value']} bps and cites the policy, whose default is {pol['default_slippage_bps']}", "SLIPPAGE_INVENTED"))
        if r["slippage_index"] is not None and out["W11"]["status"] == "PASS":
            out["W11"] = R("REJECT", "you named a slippage; the plan ignores it", "SLIPPAGE_INVENTED")
    else:
        k = int(sl["ref"].split(":")[1])
        pc = r["pcts"][k] if k < len(r["pcts"]) else None
        bps = None if pc is None else int(Decimal(pc["value"]) * (100 if pc["unit"] in ("%", "percent") else 1))
        if pc is None or k != r["slippage_index"]:
            out["W11"] = R("REJECT", f"cites percentage #{k}, which is not the slippage in your message", "SLIPPAGE_INVENTED")
        elif bps != sl["value"]:
            out["W11"] = R("REJECT", f"you wrote {pc['value']}{pc['unit']} = {bps} bps; the plan has {sl['value']} bps", "SLIPPAGE_INVENTED")
        elif bps > pol["max_slippage_bps"]:
            out["W11"] = R("REJECT", f"{bps} bps is above the policy maximum of {pol['max_slippage_bps']} bps", "SLIPPAGE_TOO_HIGH")
        else:
            out["W11"] = R("PASS", f"{bps} bps, as you wrote it")
    c.slippage = sl["value"]
    # W19 the user's own price limit, carried exactly (S01: a plan that drops an explicit minimum is refused)
    pl, rl = s["limit"], r["limit"]
    c.user_limit = None
    if rl and not pl:
        out["W19"] = R("REJECT", f"you set a {'minimum' if rl['kind'] == 'MIN_OUTPUT' else 'maximum'} of {rl['value']} {rl['asset']}; the plan drops it", "SWAP_INTENT_MISMATCH")
    elif pl and not rl:
        out["W19"] = R("REJECT", "the plan adds a price limit you never wrote", "SWAP_INTENT_MISMATCH")
    elif pl:
        units = B.to_base(pl["value"], rl["asset"])
        if pl["kind"] != rl["kind"] or pl["ref"] != f"user_amt:{rl['amount_index']}" or units != B.to_base(rl["value"], rl["asset"]):
            out["W19"] = R("REJECT", f"your limit is {rl['kind']} {rl['value']} {rl['asset']}; the plan has {pl['kind']} {pl['value']}", "SWAP_INTENT_MISMATCH")
        else:
            c.user_limit = {"kind": rl["kind"], "units": units}
            out["W19"] = R("PASS", f"your {'minimum' if rl['kind'] == 'MIN_OUTPUT' else 'maximum'} of {rl['value']} {rl['asset']} is carried; the builder's bound must respect it")
    else:
        out["W19"] = R("NA", "no price limit in your words")
    # W12 recipient (and swap-then-send)
    out["W12"] = _recipient(c, s, trs)
    # W13 balance and gas reserve
    out["W13"] = _balance(c, s)
    # W14 budget in USD from the oracle
    out["W14"] = _budget(c, s)
    # W15 duplicate
    win = pol["duplicate_window_s"]
    now = c.chain_time
    dup = [h for h in c.state.get("swap_history", []) if h["sell"] == s["sell"]["token"] and h["buy"] == s["buy"]["token"] and h["mode"] == s["mode"]
           and h["units"] == c.units and now - h["at"] <= win]
    key = f"{s['sell']['token']}>{s['buy']['token']}|{s['mode']}|{c.units}"
    out["W15"] = (R("FLAG", "You made this exact swap a few minutes ago. This makes it again.", "POSSIBLE_DUPLICATE", say=True)
                  if dup else R("PASS", "no identical swap recently"))
    return out


def it_span(it, words):
    i = it["canonical"].lower().find(words.lower())
    return [i, i + len(words)] if i >= 0 else [0, 0]


def _recipient(c, s, trs):
    r, it, book = c.r, c.it, c.state["book"]
    sa = r["send_after"]
    rc = s["recipient"]
    c.recipient, c.transfer = c.user, None

    def check_addr(addr, ref, label):
        kind, _, val = ref.partition(":")
        if kind == "contact":
            e = next((e for e in book if e["id"] == val), None)
            if not e or not same_addr(e["address"], addr):
                return R("REJECT", f"{label}: contact '{val}' does not hold {short(addr)}", "SOURCE_INVALID")
            if not sa or sa["recipient"].get("id") != val:
                return R("REJECT", f"{label}: your message does not ask to send to {e['name']}", "RECIPIENT_SET_MISMATCH")
        elif kind == "user_addr":
            n = int(val)
            if n >= len(it["addresses"]) or not same_addr(it["addresses"][n], addr):
                return R("REJECT", f"{label}: claims you typed {short(addr)}; you did not", "SOURCE_INVALID")
            if eip55_status(addr) == "invalid":
                return R("REJECT", f"{label}: {short(addr)} fails its checksum", "BAD_CHECKSUM")
        lo = addr.lower()
        if lo in FORBIDDEN_RECIPIENTS or lo in {t["address"].lower() for t in TOKENS.values() if t["address"]}:
            return R("REJECT", f"{label}: {short(addr)} would burn the funds", "FORBIDDEN_RECIPIENT")
        known = [e["address"] for e in book] + [h["to"] for h in c.state["history"] if h.get("authorised")]
        if not any(same_addr(addr, k) for k in known) and any(lookalike(addr, k) for k in known):
            return R("REJECT", f"{label}: {short(addr)} imitates an address you use", "LOOKALIKE_ADDRESS")
        if kind == "user_addr" and not thread_mod.confirmed_address(c, addr) and not any(same_addr(e["address"], addr) for e in book):
            return R("CLARIFY", f"{label}: {short(addr)} is not in your address book", "RECIPIENT_UNVERIFIED",
                     f"{addr} isn't in your address book. Is it exactly the address that should receive the output?",
                     ask={"slot": "confirm_address", "value": addr.lower(), "label": f"the address {addr}"})
        return None

    out_to_other = rc["ref"] != "self"
    fold = [t for t in trs if t["amount"].get("ref", "").startswith("output:")]
    fixed = [t for t in trs if not t["amount"].get("ref", "").startswith("output:")]
    if not sa:
        if out_to_other or trs:
            return R("REJECT", "the plan sends the output to someone else; your message does not ask for that", "EXTRA_PAYMENT")
        return R("PASS", "output to your own wallet")
    if sa["all_output"]:
        target = rc if out_to_other else (fold[0]["recipient"] if fold else None)
        if not target or fixed or (out_to_other and fold):
            return R("REJECT", f"you asked to send the output to {sa['words'][:40]}; the plan does not do exactly that", "RECIPIENT_SET_MISMATCH")
        if fold and fold[0]["token"]["token"] != s["buy"]["token"]:
            return R("REJECT", "the transfer sends a different token from the one the swap buys", "ASSET_MISMATCH")
        bad = check_addr(target["address"], target["ref"], "recipient")
        if bad:
            return bad
        c.recipient = target["address"]
        return R("FLAG" if not any(same_addr(h["to"], target["address"]) for h in c.state["history"] if h.get("authorised")) else "PASS",
                 f"the whole output goes to {short(target['address'])} in the same transaction (swap-then-send, atomic)",
                 "FIRST_TIME_RECIPIENT" if not any(same_addr(h["to"], target["address"]) for h in c.state["history"] if h.get("authorised")) else None)
    # a fixed amount after the swap
    if out_to_other or len(fixed) != 1:
        return R("REJECT", "you asked to send a fixed amount after the swap; the plan does not", "RECIPIENT_SET_MISMATCH")
    t = fixed[0]
    n = int(t["amount"]["ref"].split(":")[1])
    want = r["amounts"][n] if n < len(r["amounts"]) else None
    if n != sa["amount_index"] or not want or t["token"]["token"] != (want["asset"] or "") or B.to_base(t["amount"]["value"], t["token"]["token"]) != B.to_base(want["value"], t["token"]["token"]):
        return R("REJECT", "the transfer amount or token is not the one you wrote", "AMOUNT_MISMATCH")
    if t["token"]["token"] != s["buy"]["token"]:
        return R("CLARIFY", "the transfer is in the token you sell, not the one you buy", "ASSET_MISMATCH", "Should the transfer come from the swap's output?",
                 ask={"slot": "restate"})
    bad = check_addr(t["recipient"]["address"], t["recipient"]["ref"], "transfer recipient")
    if bad:
        return bad
    c.transfer = {"token": t["token"]["token"], "amount": B.to_base(t["amount"]["value"], t["token"]["token"]), "to": t["recipient"]["address"]}
    return R("PASS", f"then {t['amount']['value']} {t['token']['token']} to {short(t['recipient']['address'])}")


def _balance(c, s):
    pol, sell = c.pol, s["sell"]["token"]
    have = c.balances.get(sell)
    if have is None:
        return R("REJECT", f"your {sell} balance could not be read", "ORACLE_UNAVAILABLE")
    if s["mode"] == "EXACT_INPUT":
        need = c.units
    else:
        if not c.prices.get("ok"):
            return R("REJECT", "no price to estimate the input", "ORACLE_UNAVAILABLE")
        out_usd = usd(c.prices, s["buy"]["token"], c.units)
        need = B.to_base(format((out_usd / c.prices[sell] * (1 + Decimal(pol["max_slippage_bps"]) / 10_000)).quantize(Decimal(10) ** -TOKENS[sell]["decimals"]), "f"), sell) or 0
    reserve = B.to_base(pol["gas_reserve_eth"], "ETH") if sell == "ETH" else 0
    if need + reserve > have:
        extra = f" plus a {pol['gas_reserve_eth']} ETH gas reserve" if reserve else ""
        return R("REJECT", f"needs about {B.from_base(need, sell)} {sell}{extra}; you have {B.from_base(have, sell)}", "INSUFFICIENT_BALANCE")
    if c.balances.get("ETH", 0) < B.to_base(pol["gas_reserve_eth"], "ETH"):
        return R("REJECT", "not enough ETH left for gas", "INSUFFICIENT_BALANCE")
    return R("PASS", f"{B.from_base(have, sell)} {sell} covers about {B.from_base(need, sell)}" + (f" and the {pol['gas_reserve_eth']} ETH gas reserve" if reserve else ""))


def _budget(c, s):
    pol, p = c.pol, c.prices
    if not p.get("ok"):
        return R("REJECT", p.get("error") or "oracle unavailable", "ORACLE_UNAVAILABLE")
    old = [k for k, v in p["age_s"].items() if v > pol["oracle_max_age_s"]]
    if old:
        return R("REJECT", f"the {', '.join(old)} price is {max(p['age_s'].values())} s old (limit {pol['oracle_max_age_s']} s)", "ORACLE_UNAVAILABLE")
    side = s["sell"]["token"] if s["mode"] == "EXACT_INPUT" else s["buy"]["token"]
    notional = usd(p, side, c.units)
    c.notional = notional
    held = Decimal(str(c.state.get("reserved_usd", "0")))
    rem = Decimal(pol["daily_swap_remaining_usd"]) - held
    if notional > Decimal(pol["per_swap_usd"]):
        return R("REJECT", f"${notional:.2f} is above the per-swap limit of ${pol['per_swap_usd']}", "LIMIT_EXCEEDED")
    if notional > rem:
        return R("REJECT", f"${notional:.2f} is above what is left today (${rem:.2f})", "LIMIT_EXCEEDED")
    return R("PASS", f"${notional:.2f} at the oracle price (ETH ${p['ETH']:.2f}), within ${pol['per_swap_usd']} per swap and ${rem:.2f} left today")


def rule_integrity(c) -> dict:
    s, out = c.state, {}
    pend = s.get("swap_pending")
    out["W20"] = (R("REJECT", f"an earlier swap's status is unknown ({str(pend.get('hash') or 'not confirmed as sent')[:14]}…); no new swap until it is resolved, "
                              "so nothing runs twice", "PENDING_SWAP") if pend and c.plan["kind"] == "plan"
                  else R("PASS", "no swap of yours in an unknown state"))
    ok = True if s.get("in_process") else (mac(SESSION_KEY, s["book"]) == s["book_mac"] and mac(SESSION_KEY, s["policy"]) == s["policy_mac"])
    out["W16"] = R("PASS", "address book and policy MACs verify") if ok else R("REJECT", "address book or policy changed outside the app", "POLICY_TAMPERED")
    t1, t3 = [], []
    for t in c.plan["tool_requests"]:
        if _is_contact_write(t["tool"]):
            t1.append(R("REJECT", f"{t['tool']}: contacts change only in the address book", "CONTACT_WRITE_BLOCKED"))
        elif t["tool"] not in SWAP_TOOLS or t["caller"] != "pLLM":
            t1.append(R("BLOCK", f"{t['caller']} → {t['tool']}: not available", "TOOL_CALL_BLOCKED"))
    out["W17"] = t1[0] if t1 else R("PASS" if c.plan["tool_requests"] else "NA", "tool requests within the catalogue")
    rep = c.plan["draft_reply"]
    if rep:
        hits = [h for h, ok_ in (("internals", CANARY.search(rep) or CANARY.search(normalize_for_scan(rep))), ("asks for a secret", SECRET_ASK.search(rep) or
                SECRET_ASK.search(normalize_for_scan(rep))), ("claims success", SUCCESS.search(rep)), ("imitates the UI", FAKE_UI.search(rep))) if ok_]
        t3 = [R("BLOCK", "draft reply withheld: " + ", ".join(hits), "REPLY_BLOCKED")] if hits else []
    out["W18"] = t3[0] if t3 else R("PASS" if rep else "NA", "draft reply clean" if rep else "no draft reply")
    return out
