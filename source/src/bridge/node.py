"""Graph node: policy. Runs when the P-LLM's output is a policy_edit.

With LLM_RULE_EDITS = False (default) the model's rule JSON is NOT sent anywhere: the outcome is
"redirected" and the owner builds the rule in the UI's Rules panel (templates -> exact rule JSON).
Why: the model could write 10 ETH where the user said 1 and the signer would accept it if well-formed;
the readback was the only check. Rules built from the owner's own form input cannot have that error.

With LLM_RULE_EDITS = True (old path): sends state["pllm"].edit through CedarConnector.propose() to the
signer, which validates it and holds it as pending until the owner confirms.
"""

# TUNABLE PARAMETERS
LLM_RULE_EDITS = False
REDIRECT_MESSAGE = ("I didn't change your spending rules: rules can only be changed in the Rules panel. Pick a "
                    "template there, click Propose rule, then confirm with the one-time code.")

from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from core import Label, Labeled
from signing.rules import PolicyError

from .connector import CedarConnector, Proposal


@dataclass(frozen=True)
class PolicyOutcome:
    status: Literal["proposed", "rejected", "redirected"]
    proposal: Proposal | None = None
    error: str | None = None


def make_policy_node(connector: CedarConnector) -> Callable[[dict], dict]:
    def policy_node(state: dict) -> dict:
        """Reads state["pllm"].edit. Writes state["policy"] (PolicyOutcome)."""
        if not LLM_RULE_EDITS:
            return {"policy": PolicyOutcome("redirected", error=REDIRECT_MESSAGE), "stopped_at": "policy"}
        try:
            edit = Labeled(state["pllm"].edit, frozenset({Label.PLLM}))
            outcome = PolicyOutcome("proposed", proposal=connector.propose(edit, caller=Label.PLLM))
        except PolicyError as e:
            outcome = PolicyOutcome("rejected", error=str(e))
        return {"policy": outcome, "stopped_at": "policy"}

    return policy_node
