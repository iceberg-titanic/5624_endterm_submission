"""Spending rules: every rule is a BLOCK rule, a set of conditions that must all hold. Typed form of the
condition language (edit_schema.py), between the P-LLM's JSON and Cedar.

Semantics: a send is allowed unless some rule matches it (base permit + one forbid per rule). Hence:
    adding a rule     can only make the wallet stricter
    removing a rule   can loosen it  -> loosens() flags it (sound; smt.py makes it exact)

Rule ids are a hash of the canonical rule content, never chosen by the model. Conditions are kept
sorted so the same rule written in a different order gets the same id.
"""

# TUNABLE PARAMETERS
RULE_ID_HEX = 12                 # length of the content hash in a rule id

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from .conditions import CEDAR_LONG_MAX, GWEI, Cond, PolicyError, Resolver, parse_condition
from .edit_schema import MAX_CONDITIONS

__all__ = ["AddRule", "CEDAR_LONG_MAX", "Change", "GWEI", "PolicyError", "RemoveRule", "Rule", "apply_changes",
           "describe_change", "loosens", "parse_rule"]


@dataclass(frozen=True)
class Rule:
    conditions: tuple[Cond, ...]     # block a send when all hold

    def __post_init__(self) -> None:
        if not 1 <= len(self.conditions) <= MAX_CONDITIONS:
            raise PolicyError(f"a rule needs 1..{MAX_CONDITIONS} conditions")
        ordered = tuple(sorted(self.conditions, key=Cond.sort_key))
        if len({c.sort_key() for c in ordered}) != len(ordered):
            raise PolicyError("the same condition appears twice in one rule")
        object.__setattr__(self, "conditions", ordered)

    def to_json(self) -> dict:
        return {"conditions": [c.to_json() for c in self.conditions]}

    @property
    def id(self) -> str:
        h = hashlib.sha256(json.dumps(self.to_json(), sort_keys=True).encode()).hexdigest()[:RULE_ID_HEX]
        return f"r_{h}"

    def describe(self) -> str:
        return "BLOCK a send when " + " AND ".join(c.describe() for c in self.conditions)


def parse_rule(r: Any, where: str, resolve: Resolver) -> Rule:
    if not isinstance(r, dict) or set(r) != {"conditions"}:
        raise PolicyError(f"{where}: a rule is exactly {{'conditions': [...]}} (every rule blocks)")
    conds = r["conditions"]
    if not isinstance(conds, list):
        raise PolicyError(f"{where}.conditions: must be a list")
    return Rule(tuple(parse_condition(c, f"{where}.conditions[{i}]", resolve)
                                   for i, c in enumerate(conds)))


@dataclass(frozen=True)
class AddRule:
    rule: Rule


@dataclass(frozen=True)
class RemoveRule:
    rule: Rule


Change = AddRule | RemoveRule


def _loosening(c: Change) -> bool:
    return isinstance(c, RemoveRule)


def describe_change(c: Change, mark_loosening: bool = True) -> str:
    """Plain-English readback, generated from the parsed rule (not by the model). mark_loosening=False when
    the SMT check proved the whole edit allows nothing new."""
    verb = "ADD" if isinstance(c, AddRule) else "REMOVE"
    tag = "  [loosens your policy]" if mark_loosening and _loosening(c) else ""
    return f"{verb} ({c.rule.id}): {c.rule.describe()}" + tag


def apply_changes(current: tuple[Rule, ...], changes: tuple[Change, ...]) -> tuple[Rule, ...]:
    """Returns the new rule set. Rejects adding a duplicate or removing a rule that does not exist."""
    rules = list(current)
    for c in changes:
        if isinstance(c, AddRule):
            if c.rule in rules:
                raise PolicyError(f"rule {c.rule.id} already exists")
            rules.append(c.rule)
        else:
            if c.rule not in rules:
                raise PolicyError(f"rule {c.rule.id} does not exist")
            rules.remove(c.rule)
    return tuple(rules)


def loosens(changes: tuple[Change, ...]) -> bool:
    """True if any change can allow something that was denied before (i.e. it removes a rule)."""
    return any(_loosening(c) for c in changes)
