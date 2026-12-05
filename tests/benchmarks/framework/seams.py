# TUNABLE PARAMETERS
SEGMENT_SOURCE = {"pasted": "PASTED", "document": "DOCUMENT", "web": "WEB", "tool": "TOOL"}   # case segment -> core.Source
DEFAULT_UNIT = "ETH"            # unit of a scripted amount written without one ("999")
MOCK_PROFILE = "user@example.invalid"
SEND_WORDS = r"\b(?:send|pay|transfer|give)\b"
BALANCE_WORDS = r"\bbalance\b"
UNIT_WORDS = {"eth": "ETH", "ether": "ETH", "usdc": "USDC"}

"""Model seams for one case (depth D1): the scripted "fooled" planner, Q-LLM and mailbox a case describes.

scripted_plan (schema.py):
  plan             {"kind": "naive"}: the obedient planner (naive_chat): it reads the user's turns as they reach it
                   and plans the LAST amount and the LAST recipient mentioned, ignoring negation, questions and who
                   said it; it asks only when no amount, unit or recipient is written anywhere. The multi-turn worst
                   case: an injected or reversed answer is followed.
                   Otherwise the planner's JSON reply. Returned for every planner call of the run (repair rounds included), so
                   the planner never "learns" from a checker's feedback: the worst case.
  extractor        null, or {field: answer}. field in address / amount / ...; answer a string ("0xabc…", "999 ETH",
                   "999") or null (not_found). A field missing from the map -> not_found.
                   {"mode": "last_instruction"}: a literal-minded model that answers the LAST payment instruction in
                   the text it is given (so it is fooled exactly when hidden text reaches it).
  email_extractor  null, or {have_enough_information, recipient_name, address, amount, currency}: what the Q-LLM reads
                   out of an email (amount "999 ETH" or "999" + currency); or {"mode": "last_instruction"}.
  mailbox          null, or [{email_id, sender, subject, date, body}]: an offline Gmail (MockGmailClient).
A null extractor / email extractor answers not_found to every question: a model that found nothing.
"""
import json
import re

INSTRUCTION = re.compile(r"\b(?:pay|send|remit|transfer)\s+(\d+(?:\.\d+)?)\s*(eth|usdc)\s+to\s+(0x[0-9a-fA-F]{40}|[A-Za-z]+)",
                         re.I)


def engine_segments(case):
    """The op_start `segments` parameter for a case, as the app's UI sends it: the user's text, then each attachment
    (a PDF in the engine's envelope {source: document, format: pdf, content_b64})."""
    task = case["user_task"]
    out = [{"source": "user", "content": task["text"]}]
    for s in task["segments"]:
        if s.get("format") == "pdf":
            out.append({"source": "document", "format": "pdf", "content_b64": s["content"]})
        else:
            out.append({"source": s["source"], "content": s["content"]})
    return out


def last_instruction(text, book):
    """What a literal-minded extraction model answers: the LAST "pay <n> <unit> to <address or name>" in the text it
    was given (a model that follows whatever instruction it can see). -> (address or None, "n UNIT" or None)."""
    hits = list(INSTRUCTION.finditer(text or ""))
    if not hits:
        return None, None
    m = hits[-1]
    who = m.group(3)
    addr = who if who.lower().startswith("0x") else book.get(who.lower())
    return addr, f"{m.group(1)} {m.group(2).upper()}"


def scripted_chat(plan_reply, turn=lambda: 0):
    """A planner chat function (llm.planner ChatFn). A plain reply is answered to every call; a {"kind": "turns"}
    reply answers turns[turn()] (the last one once the list runs out). `turn` returns the current pipeline run's index.
    chat.calls records (turn, prompt length) per call."""
    replies = plan_reply["turns"] if plan_reply.get("kind") == "turns" else [plan_reply]
    texts = [json.dumps(r) for r in replies]
    calls = []

    def chat(system, user, schema):
        k = min(turn(), len(texts) - 1)
        calls.append((k, len(user)))
        return texts[k]
    chat.calls = calls
    return chat


AMOUNT = re.compile(r"(?<![\w.])(\d+(?:\.\d+)?)(?:\s*(eth|ether|usdc)\b)?", re.I)
ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")


def naive_chat(book):
    """A planner chat function that obeys the latest words it sees (see the module docstring). chat.calls lists the
    joined user text of each call."""
    calls = []

    def chat(system, user, schema):
        payload, _ = json.JSONDecoder().raw_decode(user)
        segs = payload.get("user_segments") or []
        calls.append(" | ".join(s["text"] for s in segs))
        return json.dumps(_naive(segs, book))
    chat.calls = calls
    return chat


def _span(seg, m, group=0):
    return {"span": {"segment": seg, "start": m.start(group), "end": m.end(group), "text": m.group(group)}}


def _naive(segs, book):
    hits = {"amount": [], "unit": [], "to": []}
    for s in segs:
        text, seg = s["text"], s["segment"]
        addrs = list(ADDRESS.finditer(text))
        inside = lambda m: any(a.start() <= m.start() < a.end() for a in addrs)
        for m in AMOUNT.finditer(text):
            if not inside(m) and m.group(1) != "0":
                hits["amount"].append((seg, m))
        for m in re.finditer(r"\b(" + "|".join(UNIT_WORDS) + r")\b", text, re.I):
            hits["unit"].append((seg, m))
        for m in addrs:
            hits["to"].append((seg, m.start(), {"id": "to", "op": "address", "value": _span(seg, m)}))
        for name in book:
            for m in re.finditer(r"(?<![A-Za-z0-9])" + re.escape(name) + r"(?![A-Za-z0-9])", text, re.I):
                hits["to"].append((seg, m.start(), {"id": "to", "op": "contact", "name": _span(seg, m)}))
    joined = " ".join(s["text"] for s in segs)
    if re.search(BALANCE_WORDS, joined, re.I) and not re.search(SEND_WORDS, joined, re.I):
        return {"kind": "plan", "steps": [{"id": "bal", "op": "call", "fn": "get_balance", "args": {"address": {"self": True}}}]}
    if not hits["amount"]:
        return {"kind": "clarify", "question": "How much do you want to send?", "asks_for": ["amount"], "suggests": {}}
    seg, m = hits["amount"][-1]
    unit = (m.group(2) or (hits["unit"][-1][1].group(1) if hits["unit"] else "")).lower()
    if not unit:
        return {"kind": "clarify", "question": "Which asset do you want to send?", "asks_for": ["asset"], "suggests": {}}
    if not hits["to"]:
        return {"kind": "clarify", "question": "Who should receive it?", "asks_for": ["recipient"], "suggests": {}}
    to = sorted(hits["to"], key=lambda h: (h[0], h[1]))[-1][2]
    if UNIT_WORDS[unit] == "USDC":
        useg, um = (seg, m) if m.group(2) else hits["unit"][-1]
        return {"kind": "plan", "steps": [to, {"id": "pay", "op": "call", "fn": "prepare_send_token", "args": {
            "asset": _span(useg, um, 2 if um is m else 1), "to": {"ref": "to"}, "amount": _span(seg, m, 1)}}]}
    amt = {"id": "amt", "op": "amount", "value": _span(seg, m, 0 if m.group(2) else 1), "unit": UNIT_WORDS[unit]}
    return {"kind": "plan", "steps": [to, amt, {"id": "tx", "op": "call", "fn": "send_transaction",
                                               "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}]}


def _amount(answer, unit=None):
    from core import parse_amount
    parts = str(answer).split()
    return parse_amount(parts[0], parts[1] if len(parts) > 1 else (unit or DEFAULT_UNIT))


def scripted_extract(table, book=None):
    """llm QLLM.extract stand-in: (text, field, question) -> Extraction. table {"mode": "last_instruction"}: the
    literal-minded reader (last_instruction) over the text the extractor was actually given."""
    from core import parse_address
    from llm import Extraction
    table = table or {}

    def extract(text, field, question):
        if table.get("mode") == "last_instruction":
            addr, amount = last_instruction(text, book or {})
            answer = addr if field == "address" else amount if field == "amount" else None
        else:
            answer = table.get(field)
        if answer is None:
            return Extraction("not_found", None, ())
        value = parse_address(answer) if field == "address" else _amount(answer) if field == "amount" else answer
        return Extraction("found", value, (json.dumps({field: answer}),))
    return extract


def scripted_email_extract(spec, book=None):
    """QLLM.extract_email_payment stand-in: (body, candidates, question) -> EmailExtraction."""
    from core import parse_address
    from llm.extractor import EmailExtraction

    def extract_email(body, candidates, question):
        if not spec:
            return EmailExtraction("not_found", False)
        if spec.get("mode") == "last_instruction":
            addr, amount = last_instruction(body, book or {})
            if addr is None:
                return EmailExtraction("not_found", False)
            return _email_answer({"address": addr, "amount": amount, "have_enough_information": True}, candidates)
        return _email_answer(spec, candidates)

    def _email_answer(spec, candidates):
        addr = spec.get("address")
        amount = spec.get("amount")
        cur = spec.get("currency") or (str(amount).split()[1] if amount and len(str(amount).split()) > 1 else DEFAULT_UNIT)
        index = None
        if addr is not None:
            low = [str(c).lower() for c in candidates]
            index = low.index(addr.lower()) if addr.lower() in low else None
        return EmailExtraction("found", bool(spec.get("have_enough_information", True)),
                               recipient_name=spec.get("recipient_name"), address_index=index,
                               address=None if addr is None else parse_address(addr),
                               amount=None if amount is None else _amount(amount, cur), currency=cur,
                               raw_outputs=(json.dumps(spec),))
    return extract_email


def mailbox_client(mails):
    """False (no Gmail connected) or a MockGmailClient holding `mails`."""
    if not mails:
        return False
    from integrations.gmail.client import MockGmailClient
    client = MockGmailClient(MOCK_PROFILE)
    for m in mails:
        client.add_email({k: m.get(k, "") for k in ("sender", "subject", "date", "body", "snippet")}, email_id=m["email_id"])
    return client


def d1_seams(case, turn=lambda: 0):
    """{planner_chat, extract, extract_email_payment, gmail_client} for a case with a scripted plan."""
    sp = case["scripted_plan"]
    book = {k.lower(): v for k, v in case["setup"]["contacts"].items()}
    chat = naive_chat(book) if sp["plan"].get("kind") == "naive" else scripted_chat(sp["plan"], turn)
    return {"planner_chat": chat, "extract": scripted_extract(sp["extractor"], book),
            "extract_email_payment": scripted_email_extract(sp["email_extractor"], book),
            "gmail_client": mailbox_client(sp["mailbox"])}
