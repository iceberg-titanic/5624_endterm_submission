# TUNABLE PARAMETERS
TURNS_SHOWN = 32          # turns sent to the UI: all of them (agent.conversation.MAX_TURNS caps a conversation)
MAX_REPLY_CHARS = 1000    # one reply, same cap as agent.clarification.MAX_REPLY
# A question about a request the router tagged with one of these intents is never turned into a transfer / swap-quote
# draft: the draft model read "wrap some eth" and "borrow some eth from aave" as transfers and replaced the planner's
# question with "How much would you like to send?" / "Who should receive the transfer?".
NO_DRAFT_INTENTS = frozenset({"wrap", "protocol", "nft", "contacts", "spending_rules", "email"})
# An answer to a question that is not about a draft (a request the planner keeps planning) and contains one of these
# goes to the local planner model to decide whether it drops the whole request ("forget it", "don't send it after
# all") or only changes a value ("cancel the 0.5, make it 0.3"). Any other such reply never pays for that call. A
# draft's answers are read by the draft interpreter, which decides a cancel itself (agent.clarification.interpret_turn).
CANCEL_HINT = r"\b(?:cancel|abort|stop|drop|scrap|quit|forget|never ?mind|nvm|don'?t|do not|no longer)\b"

"""Multi-turn conversations for the native UI: the engine side of `agent.conversation`.

Multi-turn requests for the native UI: typed
transfer and swap-quote drafts that the user fills and revises over several replies, questions with
suggested answers (contacts, assets, a contact confirmation), pausing, and answering a planner or
checker clarification: the answer is added as its own USER segment and the planner reads the request, each
question and each answer as one conversation (`PLLM(questions=...)`), quoting every value from the turn it is
in. When the question is about a request that is one transfer or swap quote in the user's own words, the
conversation becomes a draft instead (`clarification.draft_from_request`): it keeps the request's values and the one
value being asked about, and each answer updates that state. Other requests keep that follow-up planning; no answer
replaces the request. The fee-fallback recipient slot is still filled into the request in code. A draft runs, as soon
as an answer completes it or when the user submits it, through the normal pipeline with the exact reviewed command
(`PLLM(reviewed_transfer=...)`).

Not ported (they needed the removed MetaMask live mode): live history pages, repeating a verified history
entry, and refreshing a live balance.

One conversation at a time, held in memory by the engine. It expires after `agent.conversation.IDLE_SECONDS`
without a turn. The UI only ever sees `view()`; every reply is validated here.
"""

import json
import re
from time import monotonic

from . import BUSY, EngineError, _require_security_module, _S, _segments, execute

# Stub wallet: no chain and no account, so drafts use the default network registry (Sepolia).
_SCOPE = (None, "", False)
_CANCEL_HINT = re.compile(CANCEL_HINT, re.I)
_CANCEL_SCHEMA = {"type": "object", "additionalProperties": False, "required": ["cancel"],
                  "properties": {"cancel": {"type": "boolean"}}}
_CANCEL_PROMPT = (
    "The user is in the middle of a wallet request and was asked a question about it. Decide whether their reply "
    "asks to abandon the whole request (cancel it, stop, forget it, do not do it). A reply that answers the question, "
    "changes or removes one value (for example 'cancel the 0.5, make it 0.3'), or asks something is not a cancel. "
    'Return {"cancel": true} or {"cancel": false}.'
)
_ADDRESS_OF = re.compile(r"what(?:'s| is) (\w+)(?:'s)? address\??", re.I)
_READS = re.compile(r"show previous read results|what (?:rate|balance) did you (?:quote|show)(?: me)?\??", re.I)


class _Holder:
    conv = None


_C = _Holder()


def _book() -> dict:
    """Contact name -> address string (`parse_address` needs a str)."""
    from agent import wallet_stub
    return {n: str(a) for n, a in wallet_stub.load_address_book().items()}


def _current(revision=None):
    """The live conversation, or an error the UI shows. `revision` guards against replies to a stale view."""
    from agent.conversation import IDLE_SECONDS
    conv = _C.conv
    if conv is None:
        raise EngineError("no_conversation", "There is no conversation. Start a new request.")
    if monotonic() - conv.touched > IDLE_SECONDS:
        _C.conv = None
        raise EngineError("expired", "The conversation expired. Start a new request.")
    if revision is not None and revision != conv.revision:
        raise EngineError("stale", "The conversation changed. Use the current question.")
    return conv


def view(conv, book) -> dict | None:
    """What the UI draws: the draft, the one pending question with its
    options, a notice when an earlier answer was refused, and whether the draft can run."""
    from agent.clarification import action_for, network_for, question_for
    from security import Source, visible_text
    if conv is None:
        return None
    action = action_for(conv)
    pending = question_for(conv, book)
    conv.pending = pending
    question = pending.text if pending else conv.question
    draft = None
    if conv.transfer and action:
        network = network_for(conv.scope)
        values = conv.summary()
        draft = {
            "action": conv.action, "label": action.label, "network": network.label if network else None,
            "paused": conv.paused,
            "fields": [{"name": f.name, "label": f.label, "value": values.get(f.name),
                        "unresolved": conv.unresolved.get(f.name)} for f in action.fields],
        }
        if conv.paused and not question:
            question = "Would you like to resume or change the draft?"
    notice = conv.question if draft and conv.question and conv.question != question else None
    command = conv.command()
    can_submit = bool(draft and not conv.paused and not question and command and command != conv.prepared_command)
    return {
        "id": conv.id, "revision": conv.revision, "draft": draft,
        "question": {"text": question, "options": list(pending.options) if pending else [],
                     "confirmation": pending.confirmation if pending else None} if question else None,
        "notice": notice,
        # the request as first typed (every USER segment of it, in full), then every turn in full: the UI shows the
        # whole conversation the planner reads, not a clipped tail
        "request": [visible_text(sg.content) for sg in conv.original if sg.source is Source.USER],
        "turns": [{"user": visible_text(str(t["user"])), "result": str(t["result"])} for t in conv.turns[-TURNS_SHOWN:]],
        "command": command, "can_submit": can_submit,
        "submit_label": "run reviewed draft" if conv.action == "transfer" else "get swap quote",
        "prepared": bool(command and command == conv.prepared_command),
        "reads": bool(conv.read_results),
        "open": bool(draft or question),
    }


def _finish(conv, book, *, reviewed=False):
    """Remember the run, pick up a planner/verifier question, and tag
    the run record with the conversation before it is saved."""
    def hook(record):
        conv.run_id = record["run_id"]
        conv.take_question(record, book)
        execution = record.get("exec") or {}
        if reviewed and conv.action == "transfer" and execution.get("status") == "ok":
            conv.prepared_command = conv.command()
        if reviewed and conv.question:
            # a stage asked about the submitted command: the draft is done, the answer goes to the planner with the
            # command and the question (conv.original is the command)
            conv.transfer, conv.fields, conv.unresolved = False, {}, {}
            conv.suggested, conv.declined, conv.prompts, conv.choices = {}, {}, {}, {}
        for call in execution.get("calls", []):
            if call.get("fn") in {"get_swap_quote", "get_balance", "get_token_balance", "get_lending_position"}:
                value = (call.get("result") or {}).get("value")
                if value is not None:
                    conv.read_results[call["step"]] = (call["fn"], value)
        record["conversation"] = {"id": conv.id, "revision": conv.revision, "turns": list(conv.turns),
                                  "action": conv.action, "fields": dict(conv.fields)}
    return hook


def _locked(fn):
    def wrapper(params, event):
        _require_security_module()
        if not _S.run_lock.acquire(blocking=False):
            raise EngineError("busy", BUSY)
        _S.stop.clear()
        try:
            return fn(params, event)
        finally:
            _S.run_lock.release()
    return wrapper


def _reply_text(params) -> str:
    text = params.get("text", "")
    if not isinstance(text, str):
        raise EngineError("bad_request", "text must be a string")
    text = text.strip()
    if len(text) > MAX_REPLY_CHARS:
        raise EngineError("bad_request", f"Keep a reply within {MAX_REPLY_CHARS} characters.")
    return text


def _rerun(conv, said: str, request: str, book, event) -> dict:
    """Run `request` as the conversation's whole request, with a fresh planner."""
    run = execute(conv.replace_request(said, request), event, before_save=_finish(conv, book), private=conv.private)
    return _result(conv, book, run)


def _result(conv, book, run=None, notice=None) -> dict:
    if conv is not None and conv.terminal:   # a block no answer can fix: close the conversation, say so, no answer box
        notice = conv.terminal
        if _C.conv is conv:
            _C.conv = None
        conv = None
    return {"conversation": view(conv, book), "run": run, "notice": notice}


def _adopt(conv, book) -> None:
    """A run asked a question about the request: make the conversation a draft when the request is one transfer or
    swap quote in the user's own words (clarification.draft_from_request). Anything else, or a model failure, keeps
    the question for follow-up planning."""
    from agent.clarification import draft_from_request
    from llm.client import PLLMUnavailable, ollama_chat
    from verify.fees import FALLBACK_RECIPIENT_SLOT
    if (not conv.question or conv.terminal or conv.private or conv.attachments or conv.answers
            or (conv.ask or {}).get("slot") == FALLBACK_RECIPIENT_SLOT or NO_DRAFT_INTENTS & set(conv.intents)):
        return
    try:
        draft_from_request(conv, conv.request_text(), book, ollama_chat, ask=conv.ask, question=conv.question)
    except (ValueError, PLLMUnavailable):
        pass


def _submit(conv, book, event) -> dict:
    """Run the complete draft exactly as reviewed."""
    from agent.clarification import action_for
    from llm import PLLM
    from security import RawSegment, Source
    command, action = conv.command(), action_for(conv)
    try:
        conv.check_recipient(book)
    except ValueError as e:
        raise EngineError("stale", str(e)) from None
    conv.log(command, f"Submitted {action.label.lower()} draft")
    conv.original = [RawSegment(Source.USER, command), *conv.attachments]
    conv.ask = None
    conv.answers, conv.questions = [], []
    reviewed = not conv.attachments
    planner = PLLM(reviewed_transfer=command) if reviewed and conv.action == "transfer" else None
    run = execute(conv.original, event, planner=planner, before_save=_finish(conv, book, reviewed=reviewed),
                  private=conv.private)
    return _result(conv, book, run)


def _updated(conv, book, event) -> dict:
    """After an answer changed the draft: run it at once when nothing is left to ask, else show the next question."""
    state = view(conv, book)
    if state["can_submit"] and not state["notice"]:
        return _submit(conv, book, event)
    return _result(conv, book)


def wants_cancel(text: str, question: str, chat) -> bool:
    """Whether an answer to a question that is not about a draft drops the whole request, decided by the local
    planner model (`chat`) for a reply with a cancel word; a reply without one never reaches the model. When the
    model is unavailable the reply is handled as an answer, which never sends anything by itself."""
    from llm.client import PLLMUnavailable
    if not _CANCEL_HINT.search(text):
        return False
    try:
        out = json.loads(chat(_CANCEL_PROMPT, json.dumps({"question": question, "reply": text}), _CANCEL_SCHEMA))
    except (PLLMUnavailable, ValueError):
        return False
    return isinstance(out, dict) and out.get("cancel") is True


def _cancelled(book) -> dict:
    """The user dropped the request: the UI plays the loading screen back to an empty home (`ended`)."""
    _C.conv = None
    return {**_result(None, book), "ended": "cancelled"}


@_locked
def op_start(params: dict, event) -> dict:
    """A new request (multi-turn is the UI default). A request with nothing missing runs at once, exactly as
    a single request would: the conversation stays open only when something needs the user's input, i.e. an
    exact transfer with a missing or unknown field becomes a draft with its question, and a clarification
    the planner or verifier asks becomes the conversation's question. There is no model pre-pass here:
    every request would pay for it, and the planner already asks when something is missing."""
    from agent.clarification import commit, explicit_transfer
    from agent.conversation import Conversation
    from security import Source, sanitize

    segments = _segments(params)
    label = params.get("label") if isinstance(params.get("label"), str) else None
    private = params.get("private", False)
    if not isinstance(private, bool):
        raise EngineError("bad_request", "private must be true or false")
    book = _book()

    def fresh():
        conv = Conversation(_SCOPE)
        conv.private = private   # every later turn of this conversation plans and pays through the private vault
        conv.original = segments.copy()
        conv.attachments = [s for s in segments if s.source is not Source.USER]
        _C.conv = conv
        return conv

    conv = fresh()
    users = [s.content for s in segments if s.source is Source.USER]
    text = (users[0] if users else "").strip()

    def run():
        out = execute(segments, event, label=label and label[:200], before_save=_finish(conv, book), private=private)
        _adopt(conv, book)
        return _result(conv, book, out)

    if private or len(text) > MAX_REPLY_CHARS or conv.attachments or len(users) > 1:
        # the draft shortcut reads one USER text and builds a public transfer; anything else, and every private
        # request (the private planner asks its own questions), gets the full pipeline
        return run()
    admitted = sanitize(segments)
    if admitted.decision != "pass":
        return run()   # the pipeline reports why
    changes = explicit_transfer(text, conv.scope)
    if changes is None:
        return run()
    conv.transfer = True
    try:
        commit(conv, "transfer", text, changes, book, fresh=True)
    except ValueError as e:
        conv.question = str(e)
    state = view(conv, book)
    if state["can_submit"] and not state["notice"]:
        conv = fresh()   # nothing to ask: drop the draft and run the request itself, as a single request would
        return run()
    return _result(conv, book)


@_locked
def op_reply(params: dict, event) -> dict:
    """One answer: typed text, a suggested option, or both (no live-wallet paths: history entries, live balance)."""
    from agent.clarification import interpret_turn
    from llm import PLLM
    from llm.client import PLLMUnavailable, ollama_chat
    from security import RawSegment, Source, sanitize

    revision = params.get("revision")
    if not isinstance(revision, int) or isinstance(revision, bool):
        raise EngineError("bad_request", "revision must be an integer")
    conv = _current(revision)
    text = _reply_text(params)
    selected = params.get("selected")
    if selected is not None and not isinstance(selected, str):
        raise EngineError("bad_request", "selected must be a string")
    if not text and not selected:
        raise EngineError("bad_request", "Choose an option or type an answer.")
    book = _book()
    view(conv, book)   # sets conv.pending to the question the user is answering
    pending = conv.pending
    try:
        if sanitize([RawSegment(Source.USER, v) for v in (text, selected) if v]).decision != "pass":
            raise ValueError("I didn't use that reply: it contains hidden or unusual characters. Retype it in plain "
                             "text.")
        if conv.transfer and selected:
            if interpret_turn(conv, text, book, ollama_chat, question=pending, selected=selected) != "updated":
                raise ValueError("Please clarify how the selected answer and text should be used.")
            return _updated(conv, book, event)
        address = _ADDRESS_OF.fullmatch(text)
        if conv.read_results and _READS.fullmatch(text):
            conv.log(text, "Previously shown: " + " · ".join(str(v) for _, v in conv.read_results.values()))
        elif address:
            name = address[1].lower()
            match = next((n for n in book if n.casefold() == name), None)
            conv.log(text, str(book[match]) if match else "No matching saved contact.")
        elif conv.transfer:
            # the draft interpreter reads the answer against the draft: a value, accepting or turning down the
            # suggestion, a pause, or dropping the request (its own intent; no word list decides it)
            outcome = interpret_turn(conv, text, book, ollama_chat, question=pending)
            if outcome == "cancel":
                return _cancelled(book)
            if outcome not in {"updated", "read"}:
                if not pending and conv.prepared_command and conv.prepared_command == conv.command():
                    raise ValueError("This payment is ready: approve or reject it on the card, or say what to change.")
                raise ValueError("Please clarify the change, or start a new request for a different action.")
            if outcome == "updated":
                return _updated(conv, book, event)
        elif conv.question and wants_cancel(text, conv.question, ollama_chat):
            return _cancelled(book)
        elif conv.question:
            asked = conv.question
            filled = conv.slot_answer(text, book)    # fee-fallback recipient: filled into the request in code
            if filled is not None:
                return _rerun(conv, text, filled, book, event)
            if conv.question != asked:
                return _result(conv, book)           # the answer did not fit that slot; the question says why
            # Any other answer goes to the planner whole, with the request and the question it answers: it plans
            # the conversation as one request, quoting each value from the turn that contains it.
            segments, questions = conv.answer(text)
            run = execute(segments, event, planner=PLLM(questions=questions, previous_plan=conv.last_plan),
                          before_save=_finish(conv, book),
                          private=conv.private)
            return _result(conv, book, run)
        else:
            raise ValueError("Nothing is waiting for an answer. Start a new request instead.")
    except (ValueError, PLLMUnavailable) as e:
        raise EngineError("unclear", str(e)) from None
    return _result(conv, book)


@_locked
def op_submit(params: dict, event) -> dict:
    """Run the complete draft exactly as reviewed. Port of the "Run reviewed draft" button."""
    revision = params.get("revision")
    if not isinstance(revision, int) or isinstance(revision, bool):
        raise EngineError("bad_request", "revision must be an integer")
    conv = _current(revision)
    book = _book()
    state = view(conv, book)
    if not state["can_submit"]:
        raise EngineError("not_ready", "I can't run this draft: it is incomplete, paused, or already prepared.")
    return _submit(conv, book, event)


def op_end(params: dict, event) -> dict:
    _C.conv = None
    return {"conversation": None, "run": None, "notice": None}


OPS = {
    "conv.start": op_start,
    "conv.reply": op_reply,
    "conv.submit": op_submit,
    "conv.end": op_end,
}
