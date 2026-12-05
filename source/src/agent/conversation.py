"""Session-local transfer drafts and immutable references to displayed history."""
from __future__ import annotations

# TUNABLE PARAMETERS
IDLE_SECONDS = 600
NO_SLOT_CODES = frozenset({"tool_not_requested", "negated_read", "unknown_tool", "mixed_send", "plan_too_large"})
# checker blocks that no typed value can fix (no missing amount / recipient to merge an answer into): the user
# rephrases the request instead of answering a question (BUG-020)
RETYPE_HINT = " Please rephrase your request and send it again."
MAX_TURNS = 32
MAX_PAGES = 8
# The question for one blocked field of a checked step, given the fields that were fine ({field: value}).
# "{to}" is the recipient that was fine, when there is one.
FIELD_QUESTIONS = {
    "Amount": ("How much should go to {to}? Type the amount with its unit.", "How much should be sent? Type the amount with its unit."),
    "Recipient": ("Who should receive it? Type a contact name or a 0x address.",) * 2,
    "Asset": ("Which asset should be sent?",) * 2,
}
FIELD_QUESTION_OTHER = "What should the {field} be?"
QUOTE_CHARS = 80               # longest answer quoted back when it could not be used

import re
from copy import deepcopy
from dataclasses import dataclass, field
from uuid import uuid4
from time import monotonic

from core import RawSegment, Source, parse_address
from signing.contract_actions import display_amount
from .clarification import Question, action_for, network_for
@dataclass
class Conversation:
    scope: tuple
    id: str = field(default_factory=lambda: uuid4().hex)
    revision: int = 0
    turns: list = field(default_factory=list)
    fields: dict = field(default_factory=dict)
    pages: dict = field(default_factory=dict)
    selected: tuple | None = None
    question: str = ""
    touched: float = field(default_factory=monotonic)
    paused: bool = False
    attachments: list = field(default_factory=list)
    original: list = field(default_factory=list)
    run_id: str | None = None
    transfer: bool = False
    action: str = "transfer"
    unresolved: dict = field(default_factory=dict)
    suggested: dict = field(default_factory=dict)   # field -> the one value a stage suggested for an unresolved value
    declined: dict = field(default_factory=dict)    # field -> suggestions the user turned down (never offered again)
    prompts: dict = field(default_factory=dict)     # field -> the question the asking stage put about that value
    choices: dict = field(default_factory=dict)     # field -> the options that stage offered (e.g. two contacts)
    pending: Question | None = None
    prepared_command: str | None = None
    ask: dict | None = None        # what the pending planner question asks for (agent.answer_merge.Ask)
    read_results: dict = field(default_factory=dict)
    history_limit: int | None = None
    terminal: str = ""             # a checker block with no fillable slot: shown as the final reply, no answer box
    answers: list = field(default_factory=list)     # the user's answers, each its own USER segment after `original`
    questions: list = field(default_factory=list)   # (segment index of an answer, the question it answers), for the planner
    private: bool = False          # started in private mode: every turn runs with the private planner and vault
    focus: str = ""                # the targeted question for the value still missing ("How much should go to acc1?"):
                                   # asked again, with the answer quoted, when an answer could not be used
    last_plan: dict | None = None  # the plan the checker blocked when it asked: the planner edits it with the answer
    intents: tuple = ()            # the router's intents for the run that asked (llm.planner.INTENT_MODULES)

    def log(self, user, result):
        if len(self.turns) >= MAX_TURNS:
            raise ValueError("Start a new conversation to continue.")
        self.turns.append({"turn": len(self.turns) + 1, "user": user, "result": result})
        self.revision += 1
        self.touched = monotonic()

    def summary(self):
        return {k: v["value"] for k, v in self.fields.items()}

    def command(self):
        action = action_for(self)
        return action.command(self.summary()) if action and not self.unresolved else None

    def check_recipient(self, book):
        field = self.fields.get("recipient", {})
        if "address" in field and str(parse_address(book.get(field["value"], field["value"]))) != field["address"]:
            raise ValueError("The saved contact changed. Select the recipient again.")

    def remember(self, key, page):
        if key not in self.pages:
            if len(self.pages) >= MAX_PAGES:
                del self.pages[next(iter(self.pages))]
            self.pages[key] = deepcopy(page)

    def use_transfer(self, verified, key, index, reply):
        row = self.pages[key]["items"][index]
        if verified["hash"].lower() != row["hash"].lower() or verified["to"].lower() != row["to"].lower():
            raise ValueError("The selected history entry no longer matches the transaction.")
        raw = verified["amountRaw"]
        network = network_for(self.scope)
        asset = network.resolve(verified["asset"]) if network else None
        if asset is None or verified["decimals"] != asset.decimals or not re.fullmatch(r"[1-9][0-9]{0,77}", raw):
            raise ValueError("The verified transfer returned an unsupported asset or amount.")
        if raw != row.get("amountRaw", row.get("valueWei")):
            raise ValueError("The displayed amount differs from the verified transfer.")
        amount = display_amount(int(raw), asset.symbol).split()[0]
        values = dict(amount=amount, asset=verified["asset"], recipient=verified["to"])
        self.log(reply, "Draft from verified outgoing transfer")
        self.fields = {k: {"value": v, "page": key, "row": index+1, "hash": row["hash"]} for k,v in values.items()}
        self.transfer = True
        self.action = "transfer"
        self.unresolved = {}
        self.prepared_command = None
        self.paused = False

    # ---------------------------------------------------------------- answering a clarification
    def request_text(self) -> str:
        """The request's one USER text ("" when it has several)."""
        users = [s.content for s in self.original if s.source is Source.USER]
        return users[0] if len(users) == 1 and isinstance(users[0], str) else ""

    def take_question(self, record: dict, book=()) -> None:
        """Pick up the question a finished run asks, from its run record. A planner question carries the fields
        it asks for; a checker or interpreter question names none. Every question is answered the same way: the
        answer goes to the planner with the request and the question (`answer`), never as a replacement request."""
        planner = record.get("pllm") or {}
        checker = record.get("verify") or {}
        review = record.get("interpreter") or {}
        self.question, self.ask, self.terminal = "", None, ""
        self.intents = tuple(planner.get("intents") or ())
        codes = {i.get("code") for i in checker.get("issues") or ()}
        plan = planner.get("plan")
        if checker.get("status") == "clarify" and isinstance(plan, dict) and plan.get("steps") and field_question(checker):
            self.last_plan = plan   # a plan the checker read and blocked on one value: the answer changes that value
        elif not self.questions:
            self.last_plan = None   # a new request: no earlier plan to edit
        fee_question = False   # a question that may be the fee-fallback recipient slot (filled in code)
        if checker.get("status") == "clarify" and checker.get("message") and codes and codes <= NO_SLOT_CODES:
            self.terminal = checker["message"].rstrip() + RETYPE_HINT   # nothing to fill: do not wait for an answer
        elif checker.get("status") == "clarify" and checker.get("message"):
            focus = field_question(checker)
            if focus:
                # the checker read the request: say what it kept and ask for the one value that blocked it
                self.focus = focus
                self.question = f"{checker['message'].rstrip()} {focus}"
                self.ask = {"blocked": blocked_field(checker).lower()}   # the value a draft keeps open
            elif self.questions and self.focus:
                # an answer that broke the plan (nothing left to check): keep the question it was answering, so
                # the user sees the earlier turns were kept and what is still needed
                self.question, self.ask = self._again(), {}
            else:
                self.question, self.ask = checker["message"], {}
            fee_question = "fee_input_required" in codes
        elif planner.get("kind") == "clarify" and planner.get("message"):
            self.question, self.ask = planner["message"], planner.get("ask") or {}
            fee_question = self.ask.get("asks_for") == ["recipient"]
        elif review.get("verdict") == "CLARIFY" and review.get("reply"):
            # Stage 6's slot ({"slot": "exact_amount", ...}): what it asks about, for a draft to keep open
            self.question, self.ask, fee_question = review["reply"], dict(review.get("ask") or {}), True
        if self.question and fee_question:
            from verify.fees import FALLBACK_RECIPIENT_QUESTION, FALLBACK_RECIPIENT_SLOT, fallback_amount_end
            if fallback_amount_end(self.request_text(), book) is not None:
                self.question = FALLBACK_RECIPIENT_QUESTION
                self.ask = {"slot": FALLBACK_RECIPIENT_SLOT}

    def _again(self) -> str:
        said = " ".join(self.answers[-1].content.split()) if self.answers else ""
        if len(said) > QUOTE_CHARS:
            said = said[:QUOTE_CHARS - 1] + "…"
        return f"I couldn't use your answer “{said}”, so nothing was sent. {self.focus}"

    def slot_answer(self, answer: str, book) -> str | None:
        """The fee-fallback recipient slot ("pay X if the fee is low, else Y"): the request with the recipient filled
        in, in code. None when no such slot is open, or when the answer does not fit it (the question then says why)."""
        from .answer_merge import NotMerged
        from verify.fees import FALLBACK_RECIPIENT_SLOT, fallback_amount_end, fill_fallback_recipient
        if (self.ask or {}).get("slot") != FALLBACK_RECIPIENT_SLOT:
            return None
        original = self.request_text()
        end = fallback_amount_end(original, book)
        if end is None:
            return None
        try:
            return fill_fallback_recipient(original, answer, book, end)
        except NotMerged as exc:
            self.log(answer, str(exc))
            self.question = str(exc)
            return None

    def answer(self, said: str) -> tuple[list, tuple]:
        """Add the user's answer to the pending question as its own USER segment. Returns the segments to run
        (the request, its attachments, every answer so far) and the (answer segment, question) pairs: the planner
        reads them as one conversation (llm.planner.follow_up_input) and quotes each value from the turn it is in.
        Used when the request is not one transfer / swap quote a draft can hold (clarification.draft_from_request)."""
        self.log(said, "Answered: " + self.question)
        index = len(self.original) + len(self.answers)
        self.questions.append((index, self.question))
        self.answers.append(RawSegment(Source.USER, said))
        self.question, self.ask = "", None
        return [*self.original, *self.answers], tuple(self.questions)

    def replace_request(self, said: str, request: str) -> list:
        """Make `request` the whole request (attachments stay in place) and return the segments to run. Any
        draft is dropped: the request runs through the full pipeline with a fresh planner."""
        self.log(said, f"Running: {request}")
        segment = RawSegment(Source.USER, request)
        users = [i for i, s in enumerate(self.original) if s.source is Source.USER]
        self.original = ([segment if i == users[0] else s for i, s in enumerate(self.original)] if len(users) == 1
                         else [segment, *self.attachments])
        self.question, self.ask = "", None
        self.transfer, self.fields, self.unresolved, self.pending = False, {}, {}, None
        self.suggested, self.declined, self.prompts, self.choices = {}, {}, {}, {}
        self.answers, self.questions, self.focus, self.last_plan = [], [], "", None
        return self.original


def _blocked(checker: dict):
    """(the one field the checker blocked, the fields it accepted) for the first step with exactly one blocked
    field, from its per-field grounding rows; None when there is none."""
    for step in checker.get("grounding") or ():
        rows = step.get("rows") or ()
        blocked = [r.get("field") for r in rows if r.get("status") == "block"]
        if len(blocked) == 1 and isinstance(blocked[0], str):
            return blocked[0], {r.get("field"): r.get("value") for r in rows if r.get("status") == "ok"}
    return None


def blocked_field(checker: dict) -> str:
    """The field label ("Amount", "Recipient", ...) field_question asks about; "" when there is none."""
    found = _blocked(checker)
    return found[0] if found else ""


def field_question(checker: dict) -> str:
    """The question for the one field the checker blocked in a step whose other fields it accepted
    ("How much should go to acc1?"). "" when no step has exactly one blocked field (nothing was grounded, or
    several values are wrong: the checker's own message is asked then)."""
    found = _blocked(checker)
    if not found:
        return ""
    field, ok = found
    to = ok.get("Recipient")
    with_to, without = FIELD_QUESTIONS.get(field, (FIELD_QUESTION_OTHER,) * 2)
    template = with_to if isinstance(to, str) and to else without
    return template.format(to=to, field=field.lower())
