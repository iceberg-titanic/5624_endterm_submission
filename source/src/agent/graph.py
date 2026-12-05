# TUNABLE PARAMETERS

"""The LangGraph pipeline.

    sanitize -> injection_guard -> prompt_guard -> pllm_plan -> verify_plan -> interpret | policy | respond

prompt_guard: local classifier scores each untrusted segment (state["prompt_guard"]); interpret refuses
Q-LLM extraction from flagged or unscanned segments. The planner never sees the scores.
pllm_plan: the P-LLM writes a JSON plan from USER text only (state["pllm"]).
verify_plan: checks an ETH plan's effects against what the USER text asks for before anything runs
(state["verify"]); a mismatch asks the user instead (one repair round first for fixable issues). Plans for the
wallet asset/history tools are built by code and pass through.
interpret: the Executor runs that plan with labels + policy, calling the Q-LLM for extract steps. Without a
PolicyWallet (tests, offline runs) every send_transaction goes through the in-process TransactionSecurityModule
and is simulated. With one (policy_wallet=, see policy_wallet.flow) request_approval -> approve -> pw_sign follow
interpret: a prepared wallet action pauses for explicit approval and the password before the signer signs it.
policy: a policy_edit goes through CedarConnector.propose() to TransactionSecurityModule (state["policy"]).
"""

from collections.abc import Callable, Sequence
from typing import Any, TypedDict

from core import no_tracing
from core.stage_timing import timed

no_tracing.disable()   # before LangGraph runs anything: no run is ever uploaded to LangSmith (core/no_tracing.py)

from langgraph.graph import END, START, StateGraph  # noqa: E402

from bridge import CedarConnector, make_policy_node
from bridge import node as bridge_node
from executor import ExtractFn, make_interpret_node
from llm import PLLM, QLLM, make_pllm_node, route_after_pllm
from security import PromptGuard, RawSegment, injection_guard_node, make_prompt_guard_node, route_after_sanitize, sanitize_node, startup_check
from signing import PolicyEngine, TransactionSecurityModule
from verify.node import make_verify_node, route_after_verify

from .wallet_stub import StubWallet


class State(TypedDict, total=False):
    raw_input: list[RawSegment]
    sanitized: Any
    injection: Any
    prompt_guard: Any
    pllm: Any
    exec: Any
    verify: Any
    wallet_review: dict
    policy: Any
    wallet: Any
    stopped_at: str
    # PolicyWallet mode only (policy_wallet.flow); pw_result: public outcome of the signer, never the password
    prepared: Any
    approval_request: Any
    approval: Any
    pw_result: dict | None
    # per-node milliseconds (core.stage_timing.timed), persisted by agent.runlog
    stage_timings: dict


# Modules whose dataclasses/enums may appear in checkpointed state (PolicyWallet mode). LangGraph's msgpack
# serializer only restores allow-listed classes. Checkpoints stay in process memory.
_STATE_MODULES = (
    "core.labels", "core.types", "core.segments", "executor.models", "executor.check",
    "security.models", "security.guard", "security.prompt_guard", "llm.planner", "approval.models",
    "bridge.connector", "bridge.node", "agent.wallet_stub",
    "verify.checks", "verify.effects", "verify.issues", "verify.trace",
)


def _stub(name: str):
    def node(state: State) -> dict:
        return {"stopped_at": name}
    return node


def build_graph(
    planner: PLLM | None = None,
    extract: ExtractFn | None = None,
    wallet_factory: Callable[[], StubWallet] = StubWallet,
    connector: CedarConnector | None = None,
    prompt_guard: PromptGuard | None = None,
    *,
    policy_wallet=None,
    gmail_client: Any | None = None,
    extract_email_payment: Any | None = None,
):
    """prompt_guard: default PromptGuard() loads the local model on first untrusted segment.
    connector: CedarConnector(TransactionSecurityModule(...)).
    Default: a fresh in-process TransactionSecurityModule with no rules (every send allowed).
    policy_wallet: a policy_wallet.signer.SessionSigner. wallet_factory must then return a PolicyWalletAccount
    using it; a prepared PolicyWallet transaction pauses for approval and the password (policy_wallet.flow)."""
    startup_check()
    contacts = wallet_factory().contacts
    contact_names = sorted(contacts)
    connector = connector or CedarConnector(TransactionSecurityModule(PolicyEngine(contacts)), validate_transfers=True)
    g = StateGraph(State)
    g.add_node("sanitize", timed("sanitize", sanitize_node))
    g.add_node("injection_guard", timed("injection_guard", injection_guard_node))
    prompt_guard = prompt_guard or PromptGuard()
    g.add_node("prompt_guard", timed("prompt_guard", make_prompt_guard_node(prompt_guard)))
    planner = planner or PLLM()
    if policy_wallet is not None and hasattr(planner, "for_wallet"):   # test doubles may not have it
        planner = planner.for_wallet("policy_wallet")
    current_rules = connector.current_rules if bridge_node.LLM_RULE_EDITS else tuple
    g.add_node("pllm_plan", timed("pllm_plan", make_pllm_node(planner, contact_names, current_rules)))
    g.add_node("verify_plan", timed("verify_plan", make_verify_node(planner, contacts, current_rules)))

    qllm = None
    if extract is None or extract_email_payment is None:
        qllm = QLLM()
    default_extract = extract or qllm.extract
    default_extract_email = extract_email_payment or qllm.extract_email_payment

    g.add_node("interpret", timed("interpret", make_interpret_node(wallet_factory, default_extract, connector,
                                                                   gmail_client=gmail_client,
                                                                   extract_email_payment=default_extract_email,
                                                                   prompt_guard=prompt_guard)))
    g.add_node("policy", timed("policy", make_policy_node(connector)))
    g.add_node("respond", _stub("respond"))
    g.add_edge(START, "sanitize")
    g.add_conditional_edges("sanitize", route_after_sanitize, ["injection_guard", "respond"])
    g.add_edge("injection_guard", "prompt_guard")
    g.add_edge("prompt_guard", "pllm_plan")
    g.add_conditional_edges("pllm_plan", route_after_pllm, ["verify_plan", "policy", "respond"])
    g.add_conditional_edges("verify_plan", route_after_verify, ["interpret", "respond"])
    checkpointer = None
    if policy_wallet is not None:
        from policy_wallet.flow import attach_policy_wallet   # lazy: the plain graph does not load the signer
        checkpointer = attach_policy_wallet(g, connector, policy_wallet, _STATE_MODULES)
    else:
        g.add_edge("interpret", END)
    g.add_edge("policy", END)
    g.add_edge("respond", END)
    return g.compile(checkpointer=checkpointer)


def run(
    segments: Sequence[RawSegment],
    planner: PLLM | None = None,
    extract: ExtractFn | None = None,
    wallet_factory: Callable[[], StubWallet] = StubWallet,
    connector: CedarConnector | None = None,
    prompt_guard: PromptGuard | None = None,
    *,
    gmail_client: Any | None = None,
    extract_email_payment: Any | None = None,
) -> State:
    return build_graph(
        planner, extract, wallet_factory, connector, prompt_guard,
        gmail_client=gmail_client,
        extract_email_payment=extract_email_payment,
    ).invoke({"raw_input": list(segments)})
