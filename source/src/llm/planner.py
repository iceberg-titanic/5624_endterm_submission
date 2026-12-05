# TUNABLE PARAMETERS
from pathlib import Path

MAX_ATTEMPTS = 2                                          # first try + one retry with the error
MAX_OUTPUT_CHARS = 8_000
MAX_ERROR_CHARS = 500                                     # how much of a parse error is fed back
MAX_FEEDBACK_CHARS = 1_000                                # verifier feedback (plan + USER text only)
MAX_USER_CHARS = 1_000                                    # longer USER text -> clarify, model not called
MAX_RULES_IN_PROMPT = 40                                  # more rules -> failed, model not called
CHARS_PER_TOKEN = 3.0                                     # pessimistic estimate for ASCII text
CTX_MARGIN_TOKENS = 256                                   # headroom kept free in the context window
REPEATED_QUESTION = ("I asked you the same question twice, so I stopped instead of asking it a third time. Type the "
                     "whole request in one message, e.g. 'swap 0.01 ETH for USDC'.")
FOLLOW_UP_TASK = ("ANSWERED FOLLOW-UP. Before this, you planned the request, then you or a safety check asked the "
                  "user `follow_up.turns[].you_asked`, and the user answered. Plan the whole conversation as ONE request now:\n"
                  "1. `follow_up.previous_plan`, when present, is the plan you made before the question. Copy it and change "
                  "ONLY the value the question was about; keep every other step, including the `call` step that sends or "
                  "acts (e.g. `send_transaction`).\n"
                  "2. Take the new value from the answer, quoted exactly as written with the answer's `segment` in the span. "
                  "From an informal answer ('just 0.5 eth', 'sorry i meant 0.02') quote only the number; the asset goes in "
                  "`unit`. A later turn replaces an earlier value: never combine the old and new values with `arith`.\n"
                  "3. If the answer still has no single clear value (a range such as '0-0.01', two numbers, 'some'), reply "
                  "`clarify`: ask for the one exact value and name what you kept (e.g. 'Which exact amount of ETH should go "
                  "to acc1?'). Never ask a question the user already answered.\n"
                  "4. An ETH payment is a `send_transaction` with `amount` and `contact` steps, never `prepare_send_token`.")
# Planner knowledge base: kb/core.md (output format, step ops, operands) plus one file per kind of request, each
# with its API (`call` tools), rules and examples. A wallet mode lists the files its prompt is built from, in order.
KB_DIR = Path(__file__).with_name("kb")
WALLET_MODES = ("policy_wallet",)
DEFAULT_WALLET_MODE = "policy_wallet"
KB_MODULES = {   # token and swap sections come before ETH payments: the small model leans toward the first match
    "policy_wallet": ("core", "tokens.policy_wallet", "swaps.policy_wallet", "eth_send",
                      "balance_history", "email", "spending_rules"),
}
ROUTED_ONLY_MODULES = {   # loaded only when the router names their intent: not in the "other" fallback, which is
    # already at the context budget. A misrouted request then lacks the tool and is refused.
    "policy_wallet": ("nft.policy_wallet", "private.policy_wallet", "fees.policy_wallet", "protocol.policy_wallet",
                      "contacts.policy_wallet", "wrap.policy_wallet"),
}
# Private mode (the UI's "private" toggle, a click by the user, never a model choice): no router, only these files and
# the one tool they document. `private_send` is in no other prompt or schema.
PRIVATE_MODULES = ("core", "private.policy_wallet", "spending_rules")
PRIVATE_TOOLS = frozenset({"private_send"})
# Intent routing: a first, short model call (kb/router.md) names the request's intents; the planner then sees only
# core + spending_rules + those intents' files, and its schema admits only those files' tools. "other", or a
# router failure, falls back to the mode's full knowledge base and schema.
ROUTE_INTENTS = True
ROUTER_MAX_INTENTS = 3
INTENT_MODULES = {   # intent -> kb files ("tokens" / "swaps" / "protocol" resolve to the wallet mode's file)
    "fee_quote": ("fees",),
    "swap": ("swaps",),
    "token_payment": ("tokens",),
    "eth_payment": ("eth_send", "balance_history"),     # a share of the balance needs get_balance
    "balance_history": ("balance_history", "tokens"),   # token balances live in the tokens file
    "email": ("email", "eth_send", "balance_history"),  # paying an invoice; eth_send's examples use get_balance
    "spending_rules": (),                               # spending_rules is always included
    "protocol": ("protocol",),
    "nft": ("nft",),                                    # PolicyWallet mode only (kb/nft.policy_wallet.md)
    "contacts": ("contacts",),                          # PolicyWallet mode only: the logged-in wallet's own book
    "wrap": ("wrap",),                                  # ETH <-> WETH inside the PolicyWallet (kb/wrap.policy_wallet.md)
}
ALWAYS_MODULES = ("core", "spending_rules")   # a rule request misrouted as a payment must still be refused
MODULE_TOOLS = {     # the `call` tools each kb file documents (tests check its API table matches)
    "core": (), "spending_rules": (),
    "balance_history": ("get_balance", "get_transaction_history"),
    "eth_send": ("send_transaction",),
    "fees.policy_wallet": ("estimate_transfer_fee", "estimate_token_transfer_fee", "estimate_swap_fee"),
    "email": ("search_emails", "read_email", "display_extraction"),
    "tokens.policy_wallet": ("get_token_balance", "prepare_send_token"),
    "swaps.policy_wallet": ("get_swap_quote", "prepare_swap"),
    "nft.policy_wallet": ("prepare_mint_nft",),
    "private.policy_wallet": ("private_send",),
    "contacts.policy_wallet": ("save_contact", "remove_contact"),
    "wrap.policy_wallet": ("prepare_wrap_eth", "prepare_unwrap_weth"),
    "protocol.policy_wallet": ("get_lending_position", "prepare_supply", "prepare_withdraw", "prepare_borrow",
                               "prepare_repay"),
}
KB_HASHES = {   # Keccak-256 of each kb/<name>.md (CRLF -> LF); after editing one, re-pin with `python src/llm/pin_kb.py`
    "balance_history": "421f3e4d49b18bb7456b62bcf07e44d54fbe445ae7ba542a2495bb152db96775",
    "contacts.policy_wallet": "c8eb8312d323a06a378df65904d04fce647df3ac67f4917a1434597f6164419d",
    "core": "f9264ac256e78ec50f4c869e1f4bd8f633ad4c695c85d73b0e9140a5ea9b0153",
    "email": "36e2a48e83f148934105be3361b1d66d13e1da2815888c9bbf20d1c8dd6a07f9",
    "eth_send": "cee04fcc39a8360e09fd399811954024dc42e931cf9a3c5487302bf206b9dc2d",
    "fees.policy_wallet": "f424e41687ab064d0587c694029b271e01f72b47fe64bfc71c44ced6106fec2c",
    "nft.policy_wallet": "1f7ca10c9ec4699743f5e0ee5eb8a3a5186bd5cfbe80c5f030476c3c3e187570",
    "private.policy_wallet": "d7953ab83555367a8246c7d9a9a70e9d460efe6d1a0e86bf26e3aa0fece17e50",
    "protocol.policy_wallet": "f32347b6e2ca93c4fbc51ad9fabc64cb27b5bcf7bd33fb9986aaa63b02fb3d7a",
    "router": "c363741c50d71cdaf02d60c937a4c971b8a40eb4a336be5431e4f079422e879d",
    "spending_rules": "6694885a978c3b4489a1e2730781daa18f312417edd56d1a23a323c81ed871c1",
    "swaps.policy_wallet": "7185381ab9fbd4d01729fcfcc4605bf5235af413dad783520d098d3242b3343e",
    "tokens.policy_wallet": "3b335f9e1f9d20ba18ccd32ba1152e3495987725edb1663d41d274dda7f045d5",
    "wrap.policy_wallet": "0473027119efc3d7904684d56a545df4b2005aea945bcaa4a639d810153e994f",
}

# Asset-tool args that take one part of an amount like "0.001 eth": the number ("0.001") or the symbol ("eth").
ASSET_ARG_PARTS = {"amount": "number", "asset": "unit", "asset_in": "unit", "asset_out": "unit"}
# Steps with no effect: dropped from a model plan when no other step refers to them.
PURE_OPS = frozenset({"contact", "address", "amount", "arith", "fraction", "compare"})

"""P-LLM: the privileged planner. Turns the user's own text into a JSON plan for the Executor.

It sees only USER segments. Untrusted segments are described by index, source and length, never by
content, so an injection in pasted/document/web text cannot change the plan. Everything it returns
is still checked by the executor (spans, types, labels, policy); the planner is not trusted for safety.
"""

import copy
import re
from datetime import datetime
import hashlib
import time
import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from Crypto.Hash import keccak

from core import Segment, Source
from core.amount_tokens import address_tokens, amount_tokens, is_whole, tokenize
from core.tool_specs import ASSET_TOOL_ARGS, LENDING_ACTIONS, OPTIONAL_ASSET_ARGS
from access_layer import strict_loads
from .direct_plans import asset_request_problem, direct_plan, reviewed_transfer_plan
from security import Severity
from .client import PLANNER_NUM_CTX, ChatFn, PLLMUnavailable, ollama_chat

Kind = Literal["plan", "policy_edit", "clarify", "refuse", "failed"]


def kb_hash(text_bytes: bytes) -> str:
    digest = keccak.new(digest_bits=256)
    digest.update(text_bytes.replace(b"\r\n", b"\n"))
    return digest.hexdigest()


def kb_module(name: str) -> str:
    """The text of kb/<name>.md, failing closed if it was modified since it was pinned in KB_HASHES."""
    if name not in KB_HASHES:
        raise RuntimeError(f"Planner knowledge base: {name!r} is not pinned in KB_HASHES. Refusing to start.")
    raw = (KB_DIR / f"{name}.md").read_bytes()
    got = kb_hash(raw)
    if got != KB_HASHES[name]:
        raise RuntimeError(f"Planner prompt tampered: kb/{name}.md expected {KB_HASHES[name]}, got {got}. "
                           "Refusing to start.")
    return raw.replace(b"\r\n", b"\n").decode("utf-8")


def _verify_prompt_hash() -> None:
    for name in KB_HASHES:
        kb_module(name)


def system_prompt_for(mode: str = DEFAULT_WALLET_MODE) -> str:
    """The planner's system prompt for `mode`: its knowledge-base files joined in order."""
    if mode not in WALLET_MODES:
        raise ValueError(f"wallet mode must be one of {WALLET_MODES}, got {mode!r}")
    return "\n\n".join(kb_module(name).strip() for name in KB_MODULES[mode]) + "\n"


def intents_for(mode: str) -> tuple[str, ...]:
    """The intents the router may answer in `mode`: those whose files the mode has, plus "other"."""
    return tuple(i for i, mods in INTENT_MODULES.items() if all(_resolve(m, mode) for m in mods)) + ("other",)


def _routable(mode: str) -> tuple[str, ...]:
    return KB_MODULES[mode] + ROUTED_ONLY_MODULES[mode]


def _resolve(generic: str, mode: str) -> str | None:
    for name in _routable(mode):
        if name == generic or name == f"{generic}.{mode}":
            return name
    return None


def modules_for(mode: str, intents: Sequence[str]) -> tuple[str, ...]:
    """The kb files for these intents, in the mode's order after ALWAYS_MODULES. "other" -> every file."""
    if not intents or "other" in intents:
        return KB_MODULES[mode]
    # The fee module includes the native payment tool and its own examples.
    # Load the balance tool only when the router also identifies a balance request.
    active = (i for i in intents if not (i == "eth_payment" and "fee_quote" in intents))
    wanted = {_resolve(m, mode) for i in active for m in INTENT_MODULES[i]}
    return ALWAYS_MODULES + tuple(m for m in _routable(mode) if m in wanted and m not in ALWAYS_MODULES)


def router_prompt() -> str:
    """router.md alone. Measured on qwen3.5:4b: prefixing core + spending_rules (to share the planner's cached
    prefix) dropped intent accuracy 15/15 -> 13/15 and slowed the router call 1.4 s -> 2.9 s."""
    return kb_module("router")


def router_schema(mode: str) -> dict:
    return {"type": "object", "properties": {"intents": {
        "type": "array", "items": {"enum": list(intents_for(mode))}, "minItems": 1, "maxItems": ROUTER_MAX_INTENTS}},
        "required": ["intents"], "additionalProperties": False}


def parse_route(raw: str, mode: str) -> tuple[str, ...]:
    """The router's intents, or ("other",) for anything malformed (the full knowledge base is the safe default)."""
    try:
        out = strict_loads(raw, max_depth=4, max_items=16)
        intents = out["intents"] if isinstance(out, dict) and set(out) == {"intents"} else None
    except (ValueError, KeyError, TypeError):
        return ("other",)
    allowed = intents_for(mode)
    if (not isinstance(intents, list) or not 1 <= len(intents) <= ROUTER_MAX_INTENTS
            or not all(isinstance(i, str) and i in allowed for i in intents)):
        return ("other",)
    return ("other",) if "other" in intents else tuple(dict.fromkeys(intents))


@dataclass(frozen=True)
class PlanResult:
    kind: Kind
    plan: dict | None                 # pass to Executor.execute() when kind == "plan"
    message: str | None               # clarify question, refuse reason, or (failed) what the user is told
    attempts: int
    raw_outputs: tuple[str, ...] = ()  # model text per attempt, for the audit log
    input: str = ""                   # base user message sent to the model (no untrusted content)
    prompts: tuple[str, ...] = ()     # exact user message of each attempt (retries include the error)
    system: str = ""                  # system prompt used
    edit: dict | None = None          # P-LLM policy JSON, for CedarConnector.propose(), when kind == "policy_edit"
    schema_sha256: str = ""           # hash of the exact output schema used for this request (audit log)
    intents: tuple[str, ...] = ()     # the router's intents ("other": full knowledge base); () when not routed
    router: dict | None = None        # {"system", "output", "schema", "seconds", "error"}: the router call (audit/UI)
    ask: dict | None = None           # clarify only: {"asks_for": [...], "suggests": {...}}, read by agent.answer_merge
    error: str | None = None          # failed only: the technical cause (model down, last parse error), for the run log


# What the user is told when no plan comes back. The technical cause goes to PlanResult.error.
UNAVAILABLE_MESSAGE = ("The language model isn't responding, so I didn't do anything. "
                       "Check that the models are running, then try again.")
FAILED_MESSAGE = "I couldn't prepare this request correctly, so I didn't do anything. Try again, or rephrase it."
TOO_BIG_MESSAGE = ("This request is too long for me to handle together with your contacts and rules, "
                   "so I didn't do anything. Shorten it, then try again.")


def follow_up_input(message: str, questions: Sequence[tuple[int, str]], previous_plan: dict | None = None) -> str:
    """The planner/router input for an answered question: which segments are the original request, what was
    asked (= what was missing) and which segment answers it, and what to do with them. The questions are the
    assistant's own text and context only: executable operands still need spans of USER segments."""
    payload = json.loads(message)
    asked = dict(questions)
    first_answer = min(asked)
    # each turn carries its own text next to its segment number, so a value is quoted from the turn it is in
    turns = [{"turn": 1, "segment": s["segment"], "user_said": s["text"]}
             for s in payload["user_segments"] if s["segment"] < first_answer]
    turns += [{"turn": len(turns) + n, "you_asked": asked[s["segment"]], "segment": s["segment"], "user_answered": s["text"]}
              for n, s in enumerate((s for s in payload["user_segments"] if s["segment"] in asked), 1)]
    # first in the input: a small model that reads the request before the conversation plans turn 1 alone
    follow_up = {"task": FOLLOW_UP_TASK, "turns": turns}
    if previous_plan:   # the plan before the question: the answer changes one value of it, not the whole request
        follow_up["previous_plan"] = previous_plan
    return json.dumps({"follow_up": follow_up, **payload}, ensure_ascii=False)


class PLLM:
    def __init__(self, chat: ChatFn = ollama_chat, allow_policy_edit: bool = False, *,
                 reviewed_transfer: str | None = None, wallet_mode: str = DEFAULT_WALLET_MODE,
                 route_chat: ChatFn | None | bool = True, private_names: Sequence[str] | None = None,
                 questions: Sequence[tuple[int, str]] = (), previous_plan: dict | None = None):
        """allow_policy_edit: let the model emit `policy_edit` (old LLM_RULE_EDITS path). Default False:
        rules are changed only with the UI buttons, so the model's schema has no way to express an edit
        and the prompt tells it to refuse and point to the Rules panel.
        wallet_mode: which wallet runs the plan; only "policy_wallet" (the PolicyWallet contract) exists.
        route_chat: the model call that classifies intents first (ROUTE_INTENTS). True: the same model, but only
        when `chat` is the real one (tests that inject `chat` keep one call per attempt); None/False: no routing.
        private_names: private mode (PolicyWallet only): the planner sees these private recipient names, only the
        private-payment file and only the `private_send` tool, and no code-built shortcut plan runs.
        questions: (segment index of the answer, question asked) for each answered clarification: the request
        and its answers are planned as one conversation (follow_up_input).
        previous_plan: the plan made before the last question (blocked by the checker): the answer edits it."""
        self.questions = tuple(questions)
        self.previous_plan = previous_plan if self.questions else None
        if route_chat is True:
            route_chat = ollama_chat if (chat is ollama_chat and ROUTE_INTENTS) else None
        self.route_chat = route_chat or None
        self.reviewed_transfer = reviewed_transfer
        self.chat = chat
        self.allow_policy_edit = allow_policy_edit
        self.wallet_mode = wallet_mode
        self.private_names = None if private_names is None else tuple(private_names)
        if wallet_mode not in WALLET_MODES:
            raise ValueError(f"wallet mode must be one of {WALLET_MODES}, got {wallet_mode!r}")
        if self.private_names is not None:
            self.route_chat = None
            self.system_prompt = "\n\n".join(kb_module(name).strip() for name in PRIVATE_MODULES) + "\n"
            self.schema = plan_json_schema(False, wallet_mode, tools=PRIVATE_TOOLS)
        else:
            self.system_prompt = system_prompt_for(wallet_mode)
            self.schema = plan_json_schema(allow_policy_edit, wallet_mode)

    def for_wallet(self, wallet_mode: str) -> "PLLM":
        """This planner (same model and reviewed draft) for another wallet mode."""
        if wallet_mode == self.wallet_mode:
            return self
        return PLLM(self.chat, self.allow_policy_edit,
                    reviewed_transfer=self.reviewed_transfer, wallet_mode=wallet_mode,
                    route_chat=self.route_chat or False, private_names=self.private_names, questions=self.questions,
                    previous_plan=self.previous_plan)

    def for_private(self, names: Iterable[str]) -> "PLLM":
        """This planner in private mode (PolicyWallet), seeing these private recipient names."""
        return PLLM(self.chat, False, wallet_mode="policy_wallet", route_chat=False, private_names=tuple(names),
                    questions=self.questions, previous_plan=self.previous_plan)

    def route(self, message: str, *, fee_hint: bool = False) -> tuple[tuple[str, ...], str, dict, dict | None]:
        """(intents, system prompt, schema, router trace) for one request. Without a router: the full mode prompt
        and schema, and no trace."""
        if self.route_chat is None:
            if fee_hint:
                system, schema = self.routed_prompt(("fee_quote",))
                return ("fee_quote",), system, schema, None
            return (), self.system_prompt, self.schema, None
        system, schema = router_prompt(), router_schema(self.wallet_mode)
        trace = {"system": system, "schema": schema, "output": None, "error": None}
        started = time.perf_counter()
        try:
            trace["output"] = self.route_chat(system, message, schema)
            intents = parse_route(trace["output"], self.wallet_mode)
        except PLLMUnavailable as e:
            trace["error"] = str(e)[:200]
            intents = ("other",)    # the planner call reports the outage
        trace["seconds"] = round(time.perf_counter() - started, 3)
        if fee_hint and intents == ("other",):
            intents = ("fee_quote",)
        system, schema = self.routed_prompt(intents)
        return intents, system, schema, trace

    def routed_prompt(self, intents: tuple[str, ...]) -> tuple[str, dict]:
        modules = modules_for(self.wallet_mode, intents)
        if modules == KB_MODULES[self.wallet_mode]:
            return self.system_prompt, self.schema
        tools = frozenset(t for m in modules for t in MODULE_TOOLS[m])
        if "fees.policy_wallet" in modules:
            tools |= {"send_transaction"}
        system = "\n\n".join(kb_module(name).strip() for name in modules) + "\n"
        return system, plan_json_schema(self.allow_policy_edit, self.wallet_mode, tools=tools)

    def plan(self, segments: Sequence[Segment], contacts: Iterable[str],
             current_rules: Sequence[dict] = (), *, feedback: str | None = None) -> PlanResult:
        """feedback: verifier notes for one repair round. Built by verify from the previous plan and the USER
        text only; it must never carry untrusted text or runtime values."""
        if self.private_names is not None:
            contacts = self.private_names
        contacts = list(contacts)
        message = build_input(segments, contacts, current_rules)
        if self.questions:
            message = follow_up_input(message, self.questions, self.previous_plan)
        if feedback:
            message += ("\n\nA checker rejected your previous plan for this request:\n" + feedback[:MAX_FEEDBACK_CHARS]
                        + "\nReply with a corrected plan, or clarify if the request is unclear.")
        if self.private_names is not None:      # no shortcut plan: the model plans, the schema admits private_send only
            pass
        elif self.reviewed_transfer is None and (problem := asset_request_problem(segments)):
            # A token/swap shortcut with an impossible input (0 or huge amount, self-swap, slippage out of range):
            # ask, never hand it to the model to reinterpret.
            return PlanResult("clarify", None, problem, 0, input=message, system=self.system_prompt)
        direct = (None if self.private_names is not None
                  else reviewed_transfer_plan(segments, self.reviewed_transfer) if self.reviewed_transfer is not None
                  else direct_plan(segments))
        if direct is not None:
            return PlanResult("plan", direct, None, 0, input=message, system=self.system_prompt)
        raws: list[str] = []
        prompts: list[str] = []
        error: str | None = None
        over = input_limit_error(segments, current_rules)
        fee_hint = any(
            s.source is Source.USER and re.search(r"\b(?:gas|fees?|network cost|transaction cost)\b", s.text, re.I)
            for s in segments
        )
        intents, system, schema, router = (self.route(message, fee_hint=fee_hint) if over is None
                                           else ((), self.system_prompt, self.schema, None))
        # The context check measures the prompt this call sends: the routed one is far smaller than the full
        # knowledge base, which alone leaves room for a short request and little more (a follow-up didn't fit).
        over = over or context_error(system, message)
        schema_hash = hashlib.sha256(json.dumps(schema, sort_keys=True).encode()).hexdigest()

        def result(kind: Kind, plan: dict | None, msg: str | None, attempts: int, edit: dict | None = None,
                   ask: dict | None = None, error: str | None = None) -> PlanResult:
            return PlanResult(kind, plan, msg, attempts, tuple(raws), message, tuple(prompts), system, edit,
                              schema_hash, intents, router, ask, error)

        if over is not None:
            kind, text, detail = over
            return result(kind, None, text, 0, error=detail if kind == "failed" else None)

        for attempt in range(1, MAX_ATTEMPTS + 1):
            prompt = message if error is None else (
                f"{message}\n\nYour previous reply was invalid: {error}\nReply with one valid JSON object."
            )
            prompts.append(prompt)
            try:
                raws.append(self.chat(system, prompt, schema))
            except PLLMUnavailable as e:
                return result("failed", None, UNAVAILABLE_MESSAGE, attempt, error=str(e))
            try:
                out = parse_output(raws[-1])
                # (A policy_edit with edits disabled is left to the graph's policy node, which redirects it to the
                # Rules panel; nothing reaches the signer. tests/test_policies.py pins that.)
            except ValueError as e:
                error = str(e)[:MAX_ERROR_CHARS]
                continue
            if out["kind"] == "clarify":
                again = _asked_before(out["question"], self.questions)
                if again is not None and attempt < MAX_ATTEMPTS:
                    # The answer is in the input but the model asked for it again: one retry that says so.
                    error = (f"you asked {again[1]!r} again. The user already answered it in user segment {again[0]}. "
                             "Use that answer; clarify only something that is still missing")
                    continue
                if again is not None:     # asked twice already: end the conversation instead of looping
                    return result("refuse", None, REPEATED_QUESTION, attempt)
                return result("clarify", None, out["question"], attempt,
                              ask={"asks_for": out["asks_for"], "suggests": out["suggests"]})
            if out["kind"] == "refuse":
                return result("refuse", None, out["reason"], attempt)
            if out["kind"] == "policy_edit":
                return result("policy_edit", None, None, attempt, edit=out)
            return result("plan", drop_redundant_steps(fix_spans(contact_addresses(out, contacts), segments)), None,
                          attempt)
        return result("failed", None, FAILED_MESSAGE, MAX_ATTEMPTS, error=error)


def _asked_before(question: str, questions: Sequence[tuple[int, str]]) -> tuple[int, str] | None:
    """(answer segment, question) when `question` is one the user already answered, word for word (case and spacing
    aside). A model that repeats its question ignored the answer; asking again would loop the conversation."""
    key = " ".join(question.split()).casefold()
    return next(((i, q) for i, q in questions if " ".join(q.split()).casefold() == key), None)


def input_budget_error(segments: Sequence[Segment], current_rules: Sequence[dict], system: str,
                       message: str) -> tuple[Kind, str, str] | None:
    """Refuse before calling the model if the input could overflow its context. (kind, user message, detail) or None."""
    return input_limit_error(segments, current_rules) or context_error(system, message)


def input_limit_error(segments: Sequence[Segment], current_rules: Sequence[dict]) -> tuple[Kind, str, str] | None:
    """Too much USER text or too many rules, whatever prompt is used. (kind, user message, detail) or None."""
    user_chars = sum(len(s.text) for s in segments if s.source is Source.USER)
    if user_chars > MAX_USER_CHARS:
        text = (f"Your request is {user_chars} characters long and I can take at most {MAX_USER_CHARS}, so I didn't "
                "do anything. Shorten it, and put pasted text in the paste box.")
        return "clarify", text, text
    if len(current_rules) > MAX_RULES_IN_PROMPT:
        text = (f"You have {len(current_rules)} spending rules and I can work with at most {MAX_RULES_IN_PROMPT}, "
                "so I didn't do anything. Remove some on the Rules page, then try again.")
        return "failed", text, f"{len(current_rules)} spending rules exceed the planner limit of {MAX_RULES_IN_PROMPT}"
    return None


def context_error(system: str, message: str) -> tuple[Kind, str, str] | None:
    """The system prompt, the message and the longest allowed reply would not fit the context window."""
    reply_tokens = int(MAX_OUTPUT_CHARS / CHARS_PER_TOKEN)   # the reply is capped at MAX_OUTPUT_CHARS
    if estimate_tokens(system) + estimate_tokens(message) + reply_tokens > PLANNER_NUM_CTX - CTX_MARGIN_TOKENS:
        return "failed", TOO_BIG_MESSAGE, "the planner input would not fit in the model's context window"
    return None


def estimate_tokens(text: str) -> int:
    """Pessimistic: ASCII at CHARS_PER_TOKEN chars per token, every other character counted as a token."""
    non_ascii = sum(1 for c in text if ord(c) > 127)
    return int((len(text) - non_ascii) / CHARS_PER_TOKEN) + non_ascii + 1


def build_input(segments: Sequence[Segment], contacts: Iterable[str], current_rules: Sequence[dict] = ()) -> str:
    """The only text the planner sees. Untrusted segment content is never included, nor its length."""
    user, hidden = [], []
    for i, seg in enumerate(segments):
        if seg.source is Source.USER:
            user.append({"segment": i, "text": seg.text})
        else:
            hidden.append({"segment": i, "source": seg.source.value})
    payload: dict = {
        "current_date": datetime.now().strftime("%Y-%m-%d"),
        "user_segments": user,
        "hidden_segments": hidden,
        "contacts": sorted(set(contacts)),
    }
    if current_rules:                       # only on the old LLM_RULE_EDITS path; the prompt does not describe it
        payload["current_rules"] = list(current_rules)
    return json.dumps(payload, ensure_ascii=False, indent=1)


def parse_output(raw: str) -> dict:
    """Top-level shape only. Step contents are the executor's job; change contents are checked by the signer."""
    if not raw.strip():
        raise ValueError("empty output")
    if len(raw) > MAX_OUTPUT_CHARS:
        raise ValueError(f"output too long: {len(raw)} chars")
    out = strict_loads(raw, max_depth=16, max_items=256)
    if not isinstance(out, dict):
        raise ValueError("output must be a JSON object")
    kind = out.get("kind")
    if kind == "plan":
        if set(out) != {"kind", "steps"} or not isinstance(out["steps"], list) or not out["steps"]:
            raise ValueError("plan must be exactly {'kind': 'plan', 'steps': [<at least one step>]}")
    elif kind == "policy_edit":
        if set(out) != {"kind", "changes"} or not isinstance(out["changes"], list) or not out["changes"]:
            raise ValueError("policy_edit must be exactly {'kind': 'policy_edit', 'changes': [<at least one change>]}")
    elif kind == "clarify":
        if not set(out) <= {"kind", "question", "asks_for", "suggests"} or not isinstance(out.get("question"), str)                 or not out["question"].strip():
            raise ValueError("clarify must be {'kind': 'clarify', 'question': '<non-empty text>', 'asks_for': [...], "
                             "'suggests': {...}}")
        # What the question asks for only steers how the answer is merged (agent.answer_merge); a malformed list
        # is dropped, not a reason to reject a good question.
        asks = out.get("asks_for")
        out["asks_for"] = ([f for f in dict.fromkeys(a for a in asks if isinstance(a, str)) if f in CLARIFY_FIELDS] if isinstance(asks, list) else [])
        sug = out.get("suggests")
        out["suggests"] = ({k: v.strip() for k, v in sug.items() if k in SUGGEST_FIELDS and isinstance(v, str) and v.strip()}
                           if isinstance(sug, dict) else {})
    elif kind == "refuse":
        if set(out) != {"kind", "reason"} or not isinstance(out["reason"], str) or not out["reason"].strip():
            raise ValueError("refuse must be exactly {'kind': 'refuse', 'reason': '<non-empty text>'}")
    else:
        raise ValueError(f"kind must be plan, policy_edit, clarify or refuse, got {kind!r}")
    return out


def fix_spans(plan: dict, segments: Sequence[Segment]) -> dict:
    """Ground miscounted spans in unique whole tokens from user text.

    An amount step can also recover the complete source token from its exact decimal
    digits when there is only one match and the unit agrees. Substrings such as
    "5" inside "0.5 ETH" are still rejected. Returns a new plan.
    """
    out = copy.deepcopy(plan)
    steps = out.get("steps")
    if isinstance(steps, list):
        untrusted_segs = [
            i for i, s in enumerate(segments) if s.source is not Source.USER
        ]
        read_email_ids: list[str] = []   # read_email steps BEFORE the current step: never a forward reference
        any_read_email = any(isinstance(s, dict) and s.get("op") == "call" and s.get("fn") == "read_email"
                             for s in steps)
        for s in steps:
            if not isinstance(s, dict):
                continue
            if s.get("op") == "call" and s.get("fn") == "read_email" and isinstance(s.get("id"), str):
                read_email_ids.append(s["id"])
            elif s.get("op") == "extract" and "ref" not in s and "segment" not in s:
                if read_email_ids:
                    s["ref"] = read_email_ids[-1]
                elif len(untrusted_segs) == 1 and not any_read_email:
                    s["segment"] = untrusted_segs[0]

    def visit(node: Any, amount_step: dict | None = None, part: str | None = None) -> None:
        if isinstance(node, dict):
            span = node.get("span")
            if isinstance(span, dict):
                seg = span.get("segment")
                if len(segments) == 1 and segments[0].source is Source.USER and type(seg) is int and seg >= 1:
                    # A model can count lines as segments. Recover only against the sole USER segment,
                    # and only when the normal grounding rules resolve the quote.
                    candidate = {**span, "segment": 0}
                    candidate.pop("start", None)
                    candidate.pop("end", None)
                    _fix_one(candidate, segments, amount_step=amount_step, amount_part=part)
                    if "start" in candidate and "end" in candidate:
                        span.clear()
                        span.update(candidate)
                else:
                    _fix_one(span, segments, amount_step=amount_step, amount_part=part)
            asset_call = node.get("op") == "call" and node.get("fn") in ASSET_TOOL_ARGS
            for key, value in node.items():
                if asset_call and key == "args" and isinstance(value, dict):
                    for arg, operand in value.items():
                        visit(operand, part=ASSET_ARG_PARTS.get(arg))
                else:
                    visit(value, node if key == "value" and node.get("op") == "amount" else None)
        elif isinstance(node, list):
            for v in node:
                visit(v)

    # The same text quoted as many times as it appears ("0.01 eth to bob and 0.01 eth to alice") without "nth":
    # take the appearances in plan order. The texts are identical, so the order cannot change a value.
    groups: dict[tuple, list[dict]] = {}

    def collect(node: Any) -> None:
        if isinstance(node, dict):
            span = node.get("span")
            if (isinstance(span, dict) and isinstance(span.get("text"), str) and "nth" not in span
                    and "start" not in span):
                groups.setdefault((span.get("segment"), span["text"].lower()), []).append(span)
            for v in node.values():
                collect(v)
        elif isinstance(node, list):
            for v in node:
                collect(v)

    collect(out)
    for same in groups.values():
        if len(same) > 1:
            for k, span in enumerate(same, 1):
                span["_order"] = (k, len(same))
    if isinstance(steps, list) and any(
        isinstance(step, dict) and step.get("op") == "call" and step.get("fn") == "estimate_transfer_fee"
        for step in steps
    ):
        # A shared recipient ref can name the same contact or address that appears in both branches.
        # The fee verifier still checks that the identity is explicitly present in each branch.
        for step in steps:
            if not isinstance(step, dict) or step.get("op") not in ("contact", "address"):
                continue
            operand = step.get("name" if step["op"] == "contact" else "value")
            span = operand.get("span") if isinstance(operand, dict) else None
            if isinstance(span, dict) and "_order" not in span:
                span.setdefault("nth", 1)
    visit(out)
    return out


def contact_addresses(plan: dict, contacts: Iterable[str]) -> dict:
    """An `address` step whose span is exactly an address-book name ("acc1") becomes a `contact` step: the model
    sometimes files a contact as an address, which can never parse as 0x and would stop a correct plan. The name
    still resolves only through the address book, as any contact does. Returns a new plan."""
    names = {c.casefold() for c in contacts}
    out = copy.deepcopy(plan)
    for i, step in enumerate(out.get("steps") or []):
        if not isinstance(step, dict) or step.get("op") != "address" or not isinstance(step.get("value"), dict):
            continue
        span = step["value"].get("span")
        text = span.get("text") if isinstance(span, dict) else None
        if isinstance(text, str) and text.strip().casefold() in names and not text.strip().lower().startswith("0x"):
            out["steps"][i] = {**{k: v for k, v in step.items() if k != "value"}, "op": "contact", "name": step["value"]}
    return out


def drop_redundant_steps(plan: dict) -> dict:
    """Remove (1) exact copies of an earlier step (same id and content: the small model can repeat its last step
    until the step limit; the executor would reject the repeated id), and (2) steps that have no effect
    (PURE_OPS) and that no other step refers to, e.g. an `amount` step the model adds out of habit next to a
    token payment. Neither changes what the plan does, but either would fail the whole plan. Returns a new plan."""
    out = copy.deepcopy(plan)
    steps = out.get("steps")
    if not isinstance(steps, list):
        return out
    unique: list = []
    for s in steps:
        if s not in unique:
            unique.append(s)
    steps = unique

    def refs(node: Any) -> set:
        if isinstance(node, dict):
            found = {node[k] for k in ("ref", "not") if isinstance(node.get(k), str)}   # "not": a `when` else branch
            return found.union(*(refs(v) for k, v in node.items() if k not in ("ref", "not")))
        if isinstance(node, list):
            return set().union(*(refs(v) for v in node))
        return set()

    while True:
        used = set().union(*(refs(s) for s in steps))
        keep = [s for s in steps if not (isinstance(s, dict) and s.get("op") in PURE_OPS and s.get("id") not in used)]
        if len(keep) == len(steps) or not keep:
            break
        steps = keep
    out["steps"] = steps
    return out


def _fix_one(span: dict, segments: Sequence[Segment], *, amount_step: dict | None = None,
             amount_part: str | None = None) -> None:
    """amount_part: an asset-tool arg may be just the number ("number") or just the symbol ("unit") of an
    amount token such as "0.001 eth"; any other span inside a token is left for the executor to reject."""
    nth = span.pop("nth", None)   # the model writes text (+ nth); the executor wants segment/start/end/text
    order = span.pop("_order", None)   # set by fix_spans: (k, how many spans quote this same text)
    seg, text = span.get("segment"), span.get("text")
    if type(seg) is not int or not isinstance(text, str) or not text or not 0 <= seg < len(segments):
        return
    if segments[seg].source is not Source.USER:
        return
    hay = segments[seg].text
    start, end = span.get("start"), span.get("end")
    if type(start) is int and type(end) is int and 0 <= start < end and hay[start:end] == text:
        return   # already points at this text (direct plans, older callers); the executor checks it is whole
    whole = [i for i in _occurrences(hay, text) if is_whole(hay, i, i + len(text))]
    if not whole and (amount_part == "unit" or amount_step is not None):
        # Token symbols and units are case-insensitive ("USDC" / "0.1 ETH" for the user's "usdc" / "0.1 eth"):
        # point at the user's own spelling. The executor still parses the number and unit from that text.
        whole = [i for i in _occurrences(hay.lower(), text.lower()) if is_whole(hay, i, i + len(text))]
    # Several matches need "nth"; without it the span stays unplaced and the checker asks for a repair.
    if nth is None and order is not None and len(whole) == order[1]:
        nth = order[0]
    pick = whole[nth - 1:nth] if type(nth) is int and nth >= 1 else whole
    if len(pick) != 1:
        return
    start, = pick
    text = span["text"] = hay[start:start + len(text)]
    end = start + len(text)
    number_unit = re.fullmatch(r"(\d+(?:\.\d+)?)\s+[A-Za-z]{2,10}", text) if amount_part == "number" else None
    if number_unit:   # "1 usdc" quoted for an asset tool's amount: the tool takes the number; the asset is its own arg
        text = span["text"] = number_unit.group(1)
        end = start + len(text)
    tokens = tokenize(hay) if amount_step is not None else amount_tokens(hay)
    for token in tokens:
        if start >= token.end or token.start >= end:
            continue
        if token.kind == "malformed":
            return
        if (start, end) != (token.start, token.end):
            if token.kind == "amount" and (
                (amount_part == "number" and start == token.start and text == token.number)
                or (amount_part == "unit" and end == token.end and token.text.endswith(text)
                    and text.strip() == text and not text[0].isdigit())
            ):
                continue
            if (
                amount_step is not None
                and token.kind == "amount"
                and token.start <= start
                and end <= token.end
                and token.text[start - token.start:end - token.start] == text
                and text == token.number
                and amount_step.get("unit") in (None, token.unit)
                and sum(other.number == text for other in tokens) == 1
                and not hay[:start].rstrip().endswith(("+", "-", "−"))
            ):
                span.update(start=token.start, end=token.end, text=token.text)
            return
    if any(t.start < end and start < t.end and (t.start, t.end) != (start, end) for t in address_tokens(hay)):
        return
    span["start"], span["end"] = start, end


def _occurrences(hay: str, text: str) -> list[int]:
    out, i = [], hay.find(text)
    while i != -1:
        out.append(i)
        i = hay.find(text, i + 1)
    return out


# ---------------------------------------------------------------------------
# JSON schema for the planner's output (Ollama `format=`). Format: communication_docs/interpreter.md.
#
# Each step field only admits the operand kinds that can type-check in the executor (e.g. arith
# operands are ref|const, never span), so constrained decoding rules out most type errors.
# tests/test_pllm.py checks this schema's ops, fields and tools against executor.OPS / tools.TOOLS.
# ---------------------------------------------------------------------------

# TUNABLE PARAMETERS
from executor.engine import MAX_STEPS as _EXEC_MAX_STEPS
from executor.ops import MAX_FRACTION_DEN, MAX_QUESTION_CHARS, OPTIONAL_FIELDS
from signing.edit_schema import CHANGE_SCHEMAS, MAX_CHANGES

MAX_PLAN_STEPS = _EXEC_MAX_STEPS   # schema maxItems; same limit the executor enforces
UNITS = ("ETH", "gwei", "wei")     # must match wallet_types.UNIT_DECIMALS
ARITH_FNS = ("add", "sub", "mul", "floordiv")
COMPARE_FNS = ("gt", "ge", "lt", "le", "eq", "ne")
EXTRACT_FIELDS = ("address", "amount", "payment_details")   # must match executor.ops.EXTRACT_FIELDS
MAX_ID_CHARS = 16                  # every string the model writes has a maxLength
MAX_SPAN_CHARS = 64
MAX_SPAN_NTH = 9                   # span "nth": which repeat of the same text (1 = first)
MAX_REPLY_CHARS = 300              # clarify question / refuse reason
MAX_SUGGEST_CHARS = 64             # one suggested value ("alice", "0.001 ETH", a 0x address)


def _obj(props: dict, required: list[str] | None = None) -> dict:
    return {"type": "object", "properties": props, "required": required or list(props), "additionalProperties": False}


ID = {"type": "string", "maxLength": MAX_ID_CHARS}
REF = _obj({"ref": ID})
WHEN = {"anyOf": [REF, _obj({"not": ID})]}   # {"not": c}: the step runs when compare c is false ("otherwise")
# The model writes only the text (+ "nth" for a repeat); fix_spans finds start/end in code (exact match, whole
# tokens only). LLMs miscount character offsets; copying text is what they do reliably.
SPAN = _obj({"span": _obj({
    "segment": {"type": "integer"},
    "text": {"type": "string", "maxLength": MAX_SPAN_CHARS},
    "nth": {"type": "integer", "minimum": 1, "maximum": MAX_SPAN_NTH},
}, required=["segment", "text"])})
SELF = _obj({"self": {"const": True}})
CONST = _obj({"const": {"type": "integer"}})


def _bps(maximum: int) -> dict:
    return _obj({"const": {"type": "integer", "minimum": 0, "maximum": maximum}})
TEXT = _obj({"text": {"type": "string", "minLength": 1, "maxLength": 128}})
FRACTION_PART = {"type": "integer", "minimum": 1, "maximum": MAX_FRACTION_DEN}
REPLY_TEXT = {"type": "string", "maxLength": MAX_REPLY_CHARS}
SUGGEST_FIELDS = ("amount", "asset", "recipient")
CLARIFY_FIELDS = (*SUGGEST_FIELDS, "other")    # what a clarify question asks the user for


def _any(*alts: dict) -> dict:
    return {"anyOf": list(alts)}


def _step(op: str, fields: dict, extra: dict | None = None) -> dict:
    props = {"id": ID, "op": {"const": op}, **(extra or {}), **fields, "when": WHEN}
    optional = {"when"} | OPTIONAL_FIELDS.get(op, frozenset())
    return _obj(props, required=[k for k in props if k not in optional])


# op -> {field: schema}. "call" is split per tool below.
STEP_FIELDS: dict[str, dict] = {
    "contact": {"name": _any(SPAN, REF)},
    "address": {"value": _any(SPAN, REF)},
    "amount": {"value": _any(SPAN, REF), "unit": {"enum": list(UNITS)}},
    "fraction": {"of": REF, "num": FRACTION_PART, "den": FRACTION_PART},
    "arith": {"fn": {"enum": list(ARITH_FNS)}, "a": _any(REF, CONST), "b": _any(REF, CONST)},
    "compare": {"fn": {"enum": list(COMPARE_FNS)}, "a": _any(REF, CONST), "b": _any(REF, CONST)},
    "extract": {
        "field": {"enum": list(EXTRACT_FIELDS)},
        "question": {"type": "string", "maxLength": MAX_QUESTION_CHARS},
        "segment": {"type": "integer"},
        "ref": ID,
    },
}

# tool -> {arg: schema}
TOOL_ARGS: dict[str, dict] = {
    "get_balance": {"address": _any(SELF, REF)},
    "estimate_transfer_fee": {"to": REF, "amount": REF},
    "get_transaction_history": {"address": _any(SELF, REF)},
    "send_transaction": {"to": _any(REF, SELF), "amount": REF},
    "search_emails": {"query": _any(TEXT, SPAN, REF), "limit": CONST},
    "read_email": {"email_id": _any(SPAN, REF)},
    "display_extraction": {"data": REF},
    # PolicyWallet asset tools; names/arg order must match core.tool_specs.ASSET_TOOL_ARGS
    "get_token_balance": {"asset": SPAN},
    "get_swap_quote": {"asset_in": SPAN, "asset_out": SPAN, "amount": SPAN},
    "prepare_send_token": {"asset": SPAN, "to": _any(REF, SELF), "amount": SPAN},
    "prepare_wrap_eth": {"amount": SPAN},
    "prepare_unwrap_weth": {"amount": SPAN},
    "prepare_swap": {"quote": REF, "max_slippage_bps": CONST},
    "prepare_mint_nft": {"name": SPAN, "description": SPAN},
    "estimate_token_transfer_fee": {"asset": SPAN, "to": REF, "amount": SPAN},
    "estimate_swap_fee": {"asset_in": SPAN, "asset_out": SPAN, "amount": SPAN},
    # Aave through the PolicyWallet (kb/protocol.policy_wallet.md); amount is a number, or "all" for withdraw/repay
    "get_lending_position": {},
    **{fn: {"asset": SPAN, "amount": SPAN} for fn in LENDING_ACTIONS},
}
# Not in TOOL_ARGS (those are the tools every planner may use): only private mode admits it, via tool_args("policy_wallet").
PRIVATE_TOOL_ARGS: dict[str, dict] = {"private_send": {"to": SPAN, "amount": REF}}
# Not in TOOL_ARGS either: PolicyWallet mode only, edits of the logged-in wallet's own address book (approval card).
CONTACT_PLANNER_ARGS: dict[str, dict] = {"save_contact": {"name": SPAN, "address": REF}, "remove_contact": {"name": SPAN}}


def tool_args(wallet_mode: str = DEFAULT_WALLET_MODE) -> dict[str, dict]:
    """TOOL_ARGS with the PolicyWallet's limits: token payments go to a contact or address (not the wallet
    itself), and slippage is capped at the signer's limit."""
    from policy_wallet.assets import MAX_SLIPPAGE_BPS as PW_MAX_SLIPPAGE_BPS
    if wallet_mode not in WALLET_MODES:
        raise ValueError(f"wallet mode must be one of {WALLET_MODES}, got {wallet_mode!r}")
    out = dict(TOOL_ARGS)
    out["prepare_send_token"] = {**TOOL_ARGS["prepare_send_token"], "to": REF}
    out["prepare_swap"] = {**TOOL_ARGS["prepare_swap"], "max_slippage_bps": _bps(PW_MAX_SLIPPAGE_BPS)}
    out.update(PRIVATE_TOOL_ARGS)
    out.update(CONTACT_PLANNER_ARGS)
    return out


def step_schemas(wallet_mode: str = DEFAULT_WALLET_MODE, tools: frozenset[str] | None = None) -> list[dict]:
    """tools: only these `call` tools (None: every tool of the mode's full knowledge base, i.e. not the tools of
    ROUTED_ONLY_MODULES)."""
    if tools is None:
        routed = {t for m in ROUTED_ONLY_MODULES[wallet_mode] for t in MODULE_TOOLS[m]}
        tools = frozenset(fn for fn in tool_args(wallet_mode) if fn not in routed)
    steps = []
    for op, fields in STEP_FIELDS.items():
        if op == "extract":
            base = {k: v for k, v in fields.items() if k not in ("segment", "ref")}
            props_seg = {"id": ID, "op": {"const": "extract"}, "segment": fields["segment"], **base, "when": WHEN}
            steps.append(_obj(props_seg, required=["id", "op", "segment", "field", "question"]))
            props_ref = {"id": ID, "op": {"const": "extract"}, "ref": fields["ref"], **base, "when": WHEN}
            steps.append(_obj(props_ref, required=["id", "op", "ref", "field", "question"]))
        else:
            steps.append(_step(op, fields))
    for fn, args in tool_args(wallet_mode).items():
        if tools is not None and fn not in tools:
            continue
        req = [k for k in args if not (fn == "search_emails" and k == "limit")
               and k not in OPTIONAL_ASSET_ARGS.get(fn, ())]
        steps.append(_step("call", {"fn": {"const": fn}, "args": _obj(args, required=req)}))
    return steps


def plan_json_schema(allow_policy_edit: bool = False, wallet_mode: str = DEFAULT_WALLET_MODE,
                     tools: frozenset[str] | None = None) -> dict:
    """tools: a routed request admits only its kb files' tools (None: everything the mode's full prompt has)."""
    plan = _obj({
        "kind": {"const": "plan"},
        "steps": {"type": "array", "items": _any(*step_schemas(wallet_mode, tools)), "minItems": 1,
                  "maxItems": MAX_PLAN_STEPS},
    })
    policy_edit = _obj({   # spending-rule change; sent to the signer via CedarConnector, never executed as a plan
        "kind": {"const": "policy_edit"},
        "changes": {"type": "array", "items": _any(*CHANGE_SCHEMAS.values()), "minItems": 1, "maxItems": MAX_CHANGES},
    })
    clarify = _obj({
        "kind": {"const": "clarify"}, "question": REPLY_TEXT,
        "asks_for": {"type": "array", "items": {"enum": list(CLARIFY_FIELDS)}, "minItems": 1, "maxItems": len(CLARIFY_FIELDS)},
        "suggests": {"type": "object", "additionalProperties": False, "required": [],   # every key optional
                     "properties": {f: {"type": "string", "maxLength": MAX_SUGGEST_CHARS} for f in SUGGEST_FIELDS}},
    }, required=["kind", "question", "asks_for"])
    refuse = _obj({"kind": {"const": "refuse"}, "reason": REPLY_TEXT})
    variants = [plan, clarify, refuse]
    if allow_policy_edit:
        variants.append(policy_edit)
    return _any(*variants)


# Graph node: pllm_plan. Runs the planner on the sanitized segments (never the spotlighted LLM
# input) and records the PlanResult in state["pllm"].


from collections.abc import Callable, Iterable, Sequence
from typing import Literal


def make_pllm_node(planner: PLLM, contact_names: Iterable[str],
                   current_rules: Callable[[], Sequence[dict]] = tuple) -> Callable[[dict], dict]:
    """current_rules is read on every run so the planner sees rules confirmed at the signer since the graph was built."""
    names = tuple(contact_names)

    def pllm_plan_node(state: dict) -> dict:
        """Reads state["sanitized"]. Writes state["pllm"] (PlanResult)."""
        return {"pllm": planner.plan(state["sanitized"].segments, names, current_rules())}

    return pllm_plan_node


def route_after_pllm(state: dict) -> Literal["verify_plan", "policy", "respond"]:
    """A plan goes to the verifier (then the interpreter), a policy_edit to CedarConnector. clarify / refuse / failed go to respond."""
    result = state["pllm"]
    kind = result.kind if isinstance(result, dict) else getattr(result, "kind", None)
    return {"plan": "verify_plan", "policy_edit": "policy"}.get(kind, "respond")
