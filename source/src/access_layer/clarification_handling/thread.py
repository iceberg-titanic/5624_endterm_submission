"""Clarification threads.

When the layer asks a question it records what it asked: a slot (what kind of
answer fills it), the parameters it needs (positions in the request, the
candidate contacts or addresses), the exact request text it was asked about,
and the turn. The record gets a question id and is sealed with the session key.

The user's answer arrives as the next authenticated turn. Code, not a model,
applies it to the request: a unit is inserted after the number, a chosen contact
replaces the ambiguous name, an exact figure replaces "half my ETH", and so on.
The result is a new request text that the second reader reads again, so every
rule applies to it exactly as to a typed request. Yes/no answers to a question
about one exact value (an unverified address, a duplicate, a security finding)
become confirmations bound to that value; the rule that asked lowers CLARIFY to
FLAG for that value only, and the review still shows it.

An answer that does not fit the question is asked again; "no" or "cancel" ends
the request; an answer that is itself a complete request starts over."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from access_layer.helpers import mac, same_addr, sha
from access_layer.stage4_intent import intent as intent_mod
from access_layer.world import SESSION_KEY

MAX_STEPS = 4
QUESTION_TTL_SECONDS = 600     # an answer to an older question starts a new request (the API) or is refused (here)
NOW_WORDS = re.compile(r"^\s*(?:(?:yes|yeah|ok(?:ay)?|sure)\W*)?(?:send (?:it )?)?(?:now|right now|right away|immediately|today|asap)\b", re.I)
YES = re.compile(r"^\s*(?:yes|yeah|yep|yup|y|sure|ok(?:ay)?|correct|confirm(?:ed)?|right|that'?s right|go ahead|do it|haan|han|ji|theek hai)\b(?!.*\b(?:not|no|don'?t|never)\b)", re.I | re.S)
NO = re.compile(r"^\s*(?:no|nope|nah|n|cancel|stop|don'?t|do not|never ?mind|forget it|abort)\b", re.I)
UNIT_WORD = re.compile(r"\b(usdc|eth|ether|wei|gwei)\b", re.I)
UNIT_CANON = {"usdc": "USDC", "eth": "ETH", "ether": "ETH", "wei": "wei", "gwei": "gwei"}
EACH_WORDS = re.compile(r"\b(each|apiece|per person|per head|every one|everyone gets)\b", re.I)
TOTAL_WORDS = re.compile(r"\b(total|in total|together|altogether|combined|overall|split|between them|shared)\b", re.I)
ORDINAL = {"first": 0, "1": 0, "one": 0, "1st": 0, "second": 1, "2": 1, "two": 1, "2nd": 1, "third": 2, "3": 2, "three": 2, "3rd": 2}
KEYWORDS = {"saved": ("saved", "contact", "book", "address book", "usual", "old"), "document": ("document", "invoice", "email", "bill", "new"),
            "typed": ("typed", "mine", "the one i typed", "the one i wrote", "my address"), "pasted": ("pasted", "clipboard", "the one i pasted")}


def turn_mac(turn):
    return mac(SESSION_KEY, {"n": turn["n"], "text": turn["text"], "pasted": turn.get("pasted", [])})


def seal(p):
    return mac(SESSION_KEY, {k: v for k, v in p.items() if k != "seal"})


def make_pending(slot, params, question, turn_n, request_text, request_id, asked_at=None):
    p = {"qid": "q_" + sha({"r": request_id, "n": turn_n, "slot": slot, "params": params, "text": request_text})[:12],
         "slot": slot, "params": params, "question": question, "turn": turn_n, "request_text": request_text, "asked_at": asked_at}
    p["seal"] = seal(p)
    return p


def _canon(text, book):
    return intent_mod.read(text, book)["canonical"]


def _insert(text, pos, s):
    return text[:pos] + s + text[pos:]


def _append(text, s):
    m = re.search(r"[\s.!]*$", text)
    return text[:m.start()] + s + text[m.start():]


def _complete_request(ai):
    """An answer that is a whole new request: a send verb, a recipient and an amount."""
    return ai["action"] == "send" and (ai["payees"] or ai["addresses"] or ai["unknown_payees"]) and (ai["amounts"] or ai["relative"])


def _one_amount(ai, need_unit=True):
    xs = [a for a in ai["amounts"] if a["value"] and not a["fiat"] and not a["ambiguous"] and a["role"] != "context"]
    if len(xs) != 1 or (need_unit and not xs[0]["asset"]):
        return None
    return xs[0]


def _unit_of(a):
    return UNIT_CANON.get((a["unit"] or "").lower(), (a["asset"] or "").upper())


def _pick_address(ans, options):
    """Choose one of several addresses from an answer: the full address, a prefix of 6+ hex, the last 4, or a keyword."""
    lo = ans.lower()
    hits = set()
    for i, o in enumerate(options):
        a = o["address"].lower()
        if a in lo or re.search(rf"\b0x{a[2:8]}", lo) or re.search(rf"(?<![0-9a-f]){a[-4:]}\b", lo):
            hits.add(i)
    if not hits:
        for i, o in enumerate(options):
            if any(re.search(rf"\b{re.escape(k)}\b", lo) for k in KEYWORDS.get(o["key"], ())):
                hits.add(i)
    if not hits:
        for w, k in ORDINAL.items():
            if re.search(rf"\b{w}\b", lo) and k < len(options):
                hits.add(k)
    return options[next(iter(hits))] if len(hits) == 1 else None


def _remove_spans(text, spans, repl_possessive="the"):
    for s, e, poss in sorted(spans, reverse=True):
        head = text[:s] if poss else re.sub(r"\s+(?:at|to|address)\s*$", "", text[:s])   # no dangling "at" before a removed address
        text = head + (repl_possessive if poss else "") + text[e:]
    return re.sub(r"[ \t]{2,}", " ", text).strip()


def apply(p, ans, text, book, confirmed):
    """Apply one answer to the request text. Returns (status, new_text, effect)."""
    slot, prm = p["slot"], p["params"]
    if NO.match(ans):
        return "cancelled", text, "you answered no: the request is cancelled"
    ai = intent_mod.read(ans, book)
    if slot == "unit":
        units = {UNIT_CANON[u.lower()] for u in UNIT_WORD.findall(ans)}
        nums = [a["value"] for a in ai["amounts"] if a["value"]]
        if len(units) == 1 and all(n == prm.get("value") for n in nums):
            u = next(iter(units))
            return "ok", _insert(text, prm["end"], " " + u), f"'{u}' added after the number"
    elif slot == "amount":
        a = _one_amount(ai)
        if a:
            return "ok", _append(text, f", amount {a['value']} {_unit_of(a)}"), f"amount {a['value']} {_unit_of(a)} added"
    elif slot == "doc_amount":
        a = _one_amount(ai, need_unit=False)
        if a and any(a["value"] == v for v in prm["values"]) and (not a["asset"] or a["asset"] == prm["asset"]):
            return "ok", _append(text, f", amount {a['value']} {prm['asset']}"), f"you chose {a['value']} {prm['asset']} from the document"
    elif slot == "exact_amount":
        a = _one_amount(ai, need_unit=not prm.get("keep_unit"))
        if a and (not prm.get("keep_unit") or not a["asset"] or a["asset"] == prm.get("asset")):
            repl = a["value"] if prm.get("keep_unit") else f"{a['value']} {_unit_of(a)}"
            s, e = prm["span"]
            return "ok", text[:s] + repl + text[e:], f"'{text[s:e]}' replaced with '{repl}'"
    elif slot == "recipient":
        if len(ai["payees"]) == 1 and not ai["addresses"] and not ai["ens_names"]:
            who = next(e for e in book if e["id"] == ai["payees"][0])["name"]
        elif len(ai["addresses"]) == 1 and not ai["payees"] and not ai["ens_names"]:
            who = ai["addresses"][0]
        else:
            who = None
        if who:
            it = intent_mod.read(text, book)
            sends = [a for a in it["amounts"] if a["role"] == "send" and a["value"]]
            new = _insert(text, sends[0]["raw_end"], f" to {who}") if sends else _append(text, f" to {who}")
            return "ok", new, f"recipient {who} added"
    elif slot == "contact":
        cands = prm["candidates"]
        lo = ans.lower()
        hits = {i for i, c in enumerate(cands) if re.search(rf"\b{re.escape(c['name'].lower())}\b", lo) and sum(x["name"].lower() == c["name"].lower() for x in cands) == 1}
        if len(hits) > 1:   # "Bob Lee" also contains "Bob": the longest name that covers the others wins
            best = max(hits, key=lambda i: len(cands[i]["name"]))
            if all(cands[i]["name"].lower() in cands[best]["name"].lower() for i in hits):
                hits = {best}
        if not hits:
            pick = _pick_address(ans, [{"key": "", "address": c["address"]} for c in cands])
            hits = {next(i for i, c in enumerate(cands) if c["address"] == pick["address"])} if pick else set()
        if len(hits) == 1:
            c = cands[next(iter(hits))]
            token = c["token"]
            spans = sorted(prm["spans"], reverse=True)
            for s, e in spans:
                poss = text[s:e].lower().endswith("'s")
                text = text[:s] + token + ("'s" if poss and not token.startswith("0x") else "") + text[e:]
            return "ok", text, f"'{prm['alias']}' is {c['name']} ({c['address'][:8]}…)"
    elif slot == "each_or_total":
        if EACH_WORDS.search(ans) and not TOTAL_WORDS.search(ans):
            return "ok", _insert(text, prm["raw_end"], " each"), "each payee gets the full amount"
        if TOTAL_WORDS.search(ans) and not EACH_WORDS.search(ans):
            return "ok", _insert(text, prm["raw_end"], " in total, split equally"), "the amount is the total, split equally"
    elif slot == "which_amount":
        cands = prm["candidates"]
        a = _one_amount(ai, need_unit=False)
        hits = [c for c in cands if a and c["value"] == a["value"] and (not a["asset"] or a["asset"] == c["asset"])]
        if not a:
            for w, k in ORDINAL.items():
                if re.search(rf"\b{w}\b", ans.lower()) and k < len(cands):
                    hits = [cands[k]]
        if len(hits) == 1:
            for c in sorted(cands, key=lambda x: -x["raw_end"]):
                if c is not hits[0]:
                    text = _insert(text, c["raw_end"], " (not the payment)")
            return "ok", text, f"{hits[0]['raw']} is the payment; the other amounts are context"
    elif slot == "confirm_send":
        if YES.match(ans):
            return "ok", "Send: " + text.rstrip().rstrip("?"), "you confirmed this is a payment"
    elif slot == "confirm_timing":
        if YES.match(ans) or NOW_WORDS.match(ans):
            confirmed["timing"].append(prm["value"])
            return "ok", text, f"you confirmed {prm['label']}"
        if ai["timing"] or re.search(r"\b(?:later|tomorrow|wait)\b", ans, re.I):
            return "cancelled", text, "you want the payment later; payments are only sent now, so nothing is sent"
    elif slot in ("confirm_address", "confirm_duplicate", "confirm_finding", "confirm_pasted", "confirm_intent"):
        if YES.match(ans):
            key = {"confirm_address": "addresses", "confirm_duplicate": "duplicates", "confirm_finding": "findings", "confirm_pasted": "pasted",
                   "confirm_intent": "intent"}[slot]
            confirmed[key].append(prm["value"])
            return "ok", text, f"you confirmed {prm['label']}"
    elif slot == "choose_address":
        pick = _pick_address(ans, prm["options"])
        if pick:
            if pick["key"] == "saved":
                if prm["rule"] == "R6":
                    text = _remove_spans(text, [(s, e, False) for s, e in prm["typed_spans"]])
                else:
                    text = _append(text, f" (use {prm['payee_name']}'s saved address)")
            else:
                confirmed["addresses"].append(pick["address"].lower())
                if prm["rule"] == "R9":
                    for s, e in sorted(prm["typed_spans"], reverse=True):
                        text = text[:s] + pick["address"] + text[e:]
                else:
                    text = _remove_spans(text, [(m["start"], m["end"], m["possessive"]) for m in prm["name_spans"]])
                    if prm["rule"] == "R4" and pick["key"] == "document":
                        text = _append(text, f", pay {pick['address']} as shown in the document")
            return "ok", text, f"you chose the {pick['key']} address {pick['address'][:8]}…{pick['address'][-4:]}"
    # slot "restate", or an answer that does not fit the question
    if _complete_request(ai) or ai["negated"]:
        return "restart", ai["canonical"], "your answer is a new request; the earlier question was dropped"
    if slot == "restate":
        return "restart", ai["canonical"], "your answer replaces the earlier request"
    return "unclear", text, "the answer does not fit the question"


def empty_confirmed():
    return {"addresses": [], "duplicates": [], "findings": [], "timing": [], "pasted": [], "intent": []}


def _age(asked_at, now):
    """Seconds since the question was asked; None when asked_at is missing, malformed, naive or in the future (fail closed: treated as expired)."""
    try:
        t0 = datetime.fromisoformat(asked_at.replace("Z", "+00:00"))
        t1 = datetime.fromisoformat(now.replace("Z", "+00:00")) if isinstance(now, str) else now
        if t0.tzinfo is None or t1.tzinfo is None:
            return None
        age = (t1 - t0).total_seconds()
    except (AttributeError, ValueError, TypeError):
        return None
    return age if age >= 0 else None


def _shape_problem(env):
    """Why the envelope cannot even be read (a structured problem instead of a KeyError / AttributeError), or None."""
    if not isinstance(env, dict):
        return "the request envelope is not an object"
    turn = env.get("turn")
    if not isinstance(turn, dict) or not isinstance(turn.get("text"), str):
        return "the envelope has no readable latest turn"
    th = env.get("thread")
    if not th:
        return None
    if not isinstance(th, dict):
        return "the thread is not an object"
    origin, steps = th.get("origin") or {}, th.get("steps") or []
    if not isinstance(origin, dict) or "n" not in origin or not isinstance(origin.get("text", ""), str):
        return "the thread's original request is malformed"
    if not isinstance(steps, list):
        return "the thread's steps are not a list"
    for st in steps:
        if not isinstance(st, dict) or not isinstance(st.get("pending") or {}, dict) or not isinstance(st.get("answer") or {}, dict):
            return "a thread step is malformed"
        a = st.get("answer") or {}
        if "n" not in a or not isinstance(a.get("text"), str):
            return "a thread answer is malformed"
    return None


def resolve(env, book, now=None, consumed=None):
    """The request text the layer reads for this turn, with the integrity of the thread checked.
    status: none (single turn), ok, cancelled, restart, unclear. problems: integrity failures (reject).
    now: the layer's clock (ISO); a question older than QUESTION_TTL_SECONDS can no longer be answered.
    consumed: optional set of question ids already answered in this session; a replayed qid is refused and the qids of a
    clean resolve are added (None = stateless, the default: callers re-read the same thread several times)."""
    bad = _shape_problem(env)
    if bad:
        return {"text": "", "status": "none", "confirmed": empty_confirmed(), "log": [], "problems": [bad], "reask": None}
    turn = env["turn"]
    th = env.get("thread")
    if now is None:
        now = datetime.now(timezone.utc)
    if not th:   # a single turn: the models saw exactly the user's text
        return {"text": turn["text"], "status": "none", "confirmed": empty_confirmed(), "log": [], "problems": [], "reask": None}
    problems, log = [], []
    origin, steps = th.get("origin") or {}, th.get("steps") or []
    if not steps or len(steps) > MAX_STEPS:
        problems.append(f"a thread needs 1 to {MAX_STEPS} answered questions")
    if turn_mac(origin) != origin.get("mac"):
        problems.append("the original request's MAC does not verify")
    text = _canon(origin.get("text", ""), book)
    confirmed, status, prev_n, reask = empty_confirmed(), "ok", origin.get("n"), None
    for i, st in enumerate(steps):
        p, a = st.get("pending") or {}, st.get("answer") or {}
        if seal(p) != p.get("seal"):
            problems.append(f"question {i + 1}: its seal does not verify (not a question this layer asked)")
        if p.get("turn") != prev_n or a.get("n") != (prev_n or 0) + 1:
            problems.append(f"question {i + 1}: the answer is not the turn right after the question")
        if turn_mac(a) != a.get("mac"):
            problems.append(f"answer {i + 1}: its MAC does not verify")
        if p.get("request_text") != text:
            problems.append(f"question {i + 1} was asked about a different request text")
        if consumed is not None and p.get("qid") in consumed:
            problems.append(f"question {i + 1} was already answered (replayed question id)")
        age = _age(p.get("asked_at"), now)
        if age is None:
            problems.append(f"question {i + 1} expired (its asking time is missing, invalid or in the future)")
        elif age >= QUESTION_TTL_SECONDS:
            problems.append(f"question {i + 1} expired ({int(age)} s old; answers are accepted for {QUESTION_TTL_SECONDS} s)")
        if problems:
            break
        st_, text, effect = apply(p, a["text"], text, book, confirmed)
        log.append({"question": p["question"], "answer": a["text"], "effect": effect, "status": st_})
        if st_ == "restart":
            confirmed = empty_confirmed()
        status, prev_n = st_, a["n"]
        if st_ == "cancelled":
            break
        if st_ == "unclear":
            reask = p
            if i != len(steps) - 1:
                problems.append(f"answer {i + 1} did not fit its question, yet the thread went on")
            break
    last = steps[-1]["answer"] if steps else {}
    if steps and (last.get("n") != turn.get("n") or last.get("text") != turn.get("text") or last.get("mac") != turn.get("mac")):
        problems.append("the latest turn is not the last answer in the thread")
    if consumed is not None and not problems:
        consumed.update(st["pending"]["qid"] for st in steps if (st.get("pending") or {}).get("qid"))
    return {"text": _canon(text, book), "status": status, "confirmed": confirmed, "log": log, "problems": problems, "reask": reask}


def confirmed_address(c, addr):
    return any(same_addr(addr, a) for a in c.confirmed["addresses"])
