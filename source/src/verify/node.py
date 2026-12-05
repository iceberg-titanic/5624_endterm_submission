# TUNABLE PARAMETERS
REPAIR_ROUNDS = 1        # CaMeLoT-style [paper]: at most one repair round, feedback from plan + USER text only

"""Graph node: verify_plan. Runs between pllm_plan and interpret.

Reads state["pllm"].plan and state["sanitized"]. Writes state["verify"] (VerifyResult) and, after a
repair round, the repaired state["pllm"]. A plan goes to interpret only if status == "ok".
status "reject" (a span into a hidden segment) gets the same single repair round; if the repaired plan still
does it, the request stops with no question to the user.

Repair: if every issue is repairable, the planner is called once more with feedback built by
checks.repair_feedback() from the plan and the USER text. The repaired plan is verified again; any
issue then -> clarify. Negation, questions, untrusted values, ambiguity are never repaired: they go
straight to clarify, so a retry cannot talk its way past them.
"""

import dataclasses
from collections.abc import Callable, Mapping, Sequence
from typing import Literal

from core import Address
from llm import PLLM

from .checks import VerifyResult, repair_feedback, verify


def make_verify_node(planner: PLLM, contacts: Mapping[str, Address],
                     current_rules: Callable[[], Sequence[dict]] = tuple,
                     repair_rounds: int = REPAIR_ROUNDS) -> Callable[[dict], dict]:
    names = tuple(sorted(contacts))
    policy_wallet = getattr(planner, "wallet_mode", None) == "policy_wallet"
    follow_up = bool(getattr(planner, "questions", ()))   # the request includes answers to earlier questions

    def verify_plan_node(state: dict) -> dict:
        segments = state["sanitized"].segments
        result = verify(state["pllm"].plan, segments, contacts, last_chance=repair_rounds <= 0,
                        policy_wallet=policy_wallet, follow_up=follow_up)
        rounds = 0
        update: dict = {}
        while result.status != "ok" and result.repairable and rounds < repair_rounds:
            rounds += 1
            retry = planner.plan(segments, names, current_rules(), feedback=repair_feedback(result.issues))
            update["pllm"] = retry
            if retry.kind != "plan":
                msg = retry.message if retry.kind == "clarify" and retry.message else result.message
                result = dataclasses.replace(result, message=msg, repaired=True, first_issues=result.issues)
                break
            first = result.issues
            result = dataclasses.replace(verify(retry.plan, segments, contacts, last_chance=True,
                                                policy_wallet=policy_wallet, follow_up=follow_up), repaired=True,
                                         first_issues=first)
        if result.plan is not None:
            # Layer 1a corrected span offsets: the executor must run the corrected plan, not the planner's.
            update["pllm"] = dataclasses.replace(update.get("pllm", state["pllm"]), plan=result.plan)
        update["verify"] = result
        update["stopped_at"] = "verify_plan"
        return update

    return verify_plan_node


def route_after_verify(state: dict) -> Literal["interpret", "respond"]:
    v: VerifyResult = state["verify"]
    return "interpret" if v.status == "ok" and state["pllm"].kind == "plan" else "respond"
