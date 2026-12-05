"""One verifier finding. Two texts, written by code:

- user_message: shown to the user when the agent asks for clarification.
- feedback: sent to the planner for the single repair round. Built ONLY from the plan (step ids, ops)
  and the USER text (token texts, clause texts, contact names). Never untrusted text, tool results,
  Q-LLM output, balances or execution errors: the verifier runs before execution and reads a view of
  the segments where untrusted text is blank (sketch.user_view).
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Issue:
    code: str
    step_id: str | None
    user_message: str
    feedback: str
    repairable: bool      # a planner retry with `feedback` may fix it
    critical: bool        # amount/recipient/structure: checked first, stops the remaining checks (Arbiter)
    blocking: bool = True   # False: a warning (T1/T2 amount oddities); recorded, the plan still runs
