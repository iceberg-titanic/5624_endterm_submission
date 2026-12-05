"""PolicyEngine: the owner's spending rules, enforced by Cedar inside the signer process.

    engine   = PolicyEngine(contacts)
    proposal = engine.propose(edit_json)        # P-LLM JSON -> parsed, Cedar-validated, SMT-checked Proposal
    engine.commit(proposal)                     # only after the owner confirms ON THE SIGNER (console)
    engine.authorize(to, amount, spent_24h_before=Wei(0), now=time.time())   # Verdict

Lives in the signer because the signer is the only path to the key: the agent cannot skip a check it
does not run. The engine knows nothing about provenance labels; those are checked agent-side.

edit_json is the condition language (edit_schema.py). Every rule is a block rule: it becomes one Cedar
`forbid` keyed by its rule id. One fixed `permit` (BASE_PERMIT_ID, not a rule, cannot be removed) allows
everything else, so with no rules every send is allowed. Cedar's `reasons` on a denial name the rules
that matched.

The signer, not the agent, computes every context value Cedar sees (CEDAR_SCHEMA): recipient, whether
it is a contact (signer's own address book), chain id (signer config), hour (signer clock), amounts as
ceil/floor gwei (see conditions.py), and the 24h total from the signer's own send ledger.
Fails closed: any parse, compile, validation or Cedar error -> rejected / not allowed.

propose() order: parse (parse_rule / Rule) -> apply_changes (candidate set, not live) -> validate (Cedar
compile + typecheck) -> smt.analyze (dead rule -> rejected; nothing sendable, rule with no effect,
exact loosening -> warnings appended to the readback as "WARNING: ..." lines).
"""

# TUNABLE PARAMETERS
MAX_SEND_WEI = 1000 * 10 ** 18    # built-in ceiling per send (1000 ETH) that holds even with an empty rulebook; owner rules only tighten it
CHAIN_ID = 11155111           # Sepolia; the chain this signer sends on
PRINCIPAL = 'User::"owner"'
RESOURCE = 'Wallet::"main"'
ACTION_ID = "send_transaction"
BASE_PERMIT_ID = "base_permit"   # the one permit; rule ids start with r_ so they cannot collide
DENIED_NO_RULE = "Nothing was sent: your spending rules did not allow this."   # Cedar denied without naming a rule
CEDAR_SCHEMA = """
entity User;
entity Wallet;
action send_transaction appliesTo {
  principal: User,
  resource: Wallet,
  context: {
    to: String, to_is_contact: Bool, chain_id: Long, hour_utc: Long,
    value_gwei_ceil: Long, value_gwei_floor: Long,
    spent_24h_gwei_ceil: Long, spent_24h_gwei_floor: Long,
    usdc_units: Long, usdc_spent_24h_units: Long, nft_mints_24h: Long,
    recipient_is_untrusted_email: Bool
  }
};
action search_emails appliesTo {
  principal: User,
  resource: Wallet,
  context: {
    authenticated: Bool
  }
};
action read_email appliesTo {
  principal: User,
  resource: Wallet,
  context: {
    authenticated: Bool
  }
};
"""

import json
import secrets
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import cedarpy

from core import Address, Wei, format_wei

from .conditions import CEDAR_LONG_MAX, GWEI, format_usdc, make_resolver, to_cedar
from .edit_schema import USDC_UNIT
from .edit_schema import MAX_CHANGES
from . import smt
from .rules import (AddRule, Change, PolicyError, RemoveRule, Rule, apply_changes, describe_change, parse_rule)


# Every call into cedarpy goes through this one lock. cedarpy is a community binding around a Rust library and
# its thread-safety is not documented; the signer now handles requests on several threads, so Cedar is used by
# one thread at a time. Leaf lock: nothing else is acquired while it is held, so it cannot deadlock. A Cedar
# call takes well under a millisecond; the slow SMT work is a separate process and does not use this lock.
_CEDAR_LOCK = threading.Lock()


def _policy_set(cedar_json: str) -> Any:
    with _CEDAR_LOCK:
        return cedarpy.PolicySet.from_json_str(cedar_json)


@dataclass(frozen=True)
class Verdict:
    allowed: bool
    reasons: tuple[str, ...]   # rule ids that blocked it (denied) / (BASE_PERMIT_ID,) (allowed)
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class Proposal:
    id: str                       # random; the owner types it at the signer console to confirm
    changes: tuple[Change, ...]
    new_rules: tuple[Rule, ...]   # full rule set if committed
    cedar_json: str               # validated Cedar policy set for new_rules
    readback: tuple[str, ...]     # code-generated lines shown to the owner (changes, then WARNING lines)
    loosens: bool                 # True -> warn the owner (stronger approval not built yet)
    base_version: int             # engine version this was built against
    warnings: tuple[str, ...] = ()   # SMT findings; also in readback


class PolicyEngine:
    def __init__(self, contacts: Mapping[str, Address], rules: tuple[Rule, ...] = (), version: int = 0,
                 chain_id: int = CHAIN_ID, smt_enabled: bool = smt.SMT_ENABLED):
        self.smt_enabled = smt_enabled
        self.contacts = dict(contacts)
        self._contact_addrs = frozenset(self.contacts.values())
        self._resolve = make_resolver(self.contacts)
        self.chain_id = chain_id
        self.rules = tuple(rules)
        self.version = version
        self.cedar_json = validate(self.rules)
        self._policy_set = _policy_set(self.cedar_json)

    # ---- edits ----

    def propose(self, edit_json: Any, snapshot: tuple[tuple[Rule, ...], int] | None = None) -> Proposal:
        """P-LLM JSON (dict or str) -> validated Proposal. Raises PolicyError; changes nothing.
        snapshot = (rules, version) to work from. The signer passes the pair it read under its lock, so this slow
        call never reads live state; default: the engine's current rules."""
        rules, version = snapshot if snapshot is not None else (self.rules, self.version)
        changes = self.parse(edit_json, rules)
        new_rules = apply_changes(rules, changes)
        cedar_json = validate(new_rules)
        a = smt.analyze(rules, new_rules, changes, chain_id=self.chain_id, schema=CEDAR_SCHEMA,
                        action_id=ACTION_ID, rule_body=rule_body, enabled=self.smt_enabled)
        readback = tuple(describe_change(c, a.loosens) for c in changes) + tuple(f"WARNING: {w}" for w in a.warnings)
        return Proposal(secrets.token_hex(4), changes, new_rules, cedar_json, readback, a.loosens, version,
                        a.warnings)

    def check_commit(self, proposal: Proposal) -> Any:
        """Everything that can fail when installing `proposal`, without changing anything. The signer calls
        this, saves the new rules to disk, and only then commit()s, so a failed save changes nothing."""
        if proposal.base_version != self.version:
            raise PolicyError("rules changed since this proposal was made; propose again")
        try:
            return _policy_set(proposal.cedar_json)
        except Exception as e:  # noqa: BLE001
            raise PolicyError(f"Cedar rejected the policy set: {type(e).__name__}: {e}") from e

    def commit(self, proposal: Proposal) -> None:
        """Install a confirmed proposal. Rejects one built against an older rule set. All checks run first,
        so either everything is swapped in or nothing is."""
        policy_set = self.check_commit(proposal)
        self.rules, self.cedar_json = proposal.new_rules, proposal.cedar_json
        self._policy_set = policy_set
        self.version += 1

    def parse(self, edit_json: Any, rules: tuple[Rule, ...] | None = None) -> tuple[Change, ...]:
        if isinstance(edit_json, str):
            try:
                edit_json = json.loads(edit_json)
            except json.JSONDecodeError as e:
                raise PolicyError(f"not valid JSON: {e}") from None
        if not isinstance(edit_json, dict) or edit_json.get("kind") != "policy_edit":
            raise PolicyError("expected {'kind': 'policy_edit', 'changes': [...]}")
        raw = edit_json.get("changes")
        if set(edit_json) != {"kind", "changes"} or not isinstance(raw, list) or not 1 <= len(raw) <= MAX_CHANGES:
            raise PolicyError(f"policy_edit must be exactly {{'kind', 'changes': [1..{MAX_CHANGES}]}}")
        by_id = {r.id: r for r in (self.rules if rules is None else rules)}
        out = tuple(self._change(c, f"changes[{i}]", by_id) for i, c in enumerate(raw))
        if len(set(out)) != len(out):
            raise PolicyError("the same change appears twice")
        return out

    def _change(self, c: Any, where: str, by_id: Mapping[str, Rule]) -> Change:
        if isinstance(c, dict) and c.get("op") == "add" and set(c) == {"op", "rule"}:
            return AddRule(parse_rule(c["rule"], f"{where}.rule", self._resolve))
        if isinstance(c, dict) and c.get("op") == "remove" and set(c) == {"op", "rule_id"}:
            rule = by_id.get(c["rule_id"]) if isinstance(c["rule_id"], str) else None
            if rule is None:
                raise PolicyError(f"{where}: rule_id {c['rule_id']!r} is not a current rule")
            return RemoveRule(rule)
        raise PolicyError(f"{where}: must be {{'op': 'add', 'rule': ..}} or {{'op': 'remove', 'rule_id': ..}}")

    # ---- enforcement ----

    def context(self, to: Address, amount: Wei, spent_24h_before: Wei, now: float,
                recipient_is_untrusted_email: bool = False, usdc_units: int = 0, usdc_spent_24h_before: int = 0,
                nft_mints_24h: int = 0) -> dict:
        """usdc_units: USDC given up by this action (a token send or swap; 0 for an ETH send), in base units.
        nft_mints_24h: for an NFT mint, mints in the last 24h including this one; 0 for every other action."""
        total = amount.value + spent_24h_before.value
        return {
            "to": str(to), "to_is_contact": to in self._contact_addrs, "chain_id": self.chain_id,
            "hour_utc": time.gmtime(now).tm_hour,
            "value_gwei_ceil": -(-amount.value // GWEI), "value_gwei_floor": amount.value // GWEI,
            "spent_24h_gwei_ceil": -(-total // GWEI), "spent_24h_gwei_floor": total // GWEI,
            "recipient_is_untrusted_email": bool(recipient_is_untrusted_email),
            "usdc_units": int(usdc_units), "usdc_spent_24h_units": int(usdc_units) + int(usdc_spent_24h_before),
            "nft_mints_24h": int(nft_mints_24h),
        }

    def authorize(self, to: Any, amount: Any, spent_24h_before: Any = Wei(0), now: float | None = None,
                  proposal: Proposal | None = None, recipient_is_untrusted_email: bool = False,
                  usdc_units: int = 0, usdc_spent_24h_before: int = 0, nft_mints_24h: int = 0) -> Verdict:
        """Would this send be allowed under the committed rules (or, dry run, under `proposal`'s rules)?
        Never raises."""
        if type(to) is not Address or type(amount) is not Wei or type(spent_24h_before) is not Wei:
            return Verdict(False, (), ("to must be an Address and amounts Wei",))
        if type(usdc_units) is not int or type(usdc_spent_24h_before) is not int or min(usdc_units, usdc_spent_24h_before) < 0:
            return Verdict(False, (), ("USDC amounts must be whole base units",))
        if type(nft_mints_24h) is not int or not 0 <= nft_mints_24h < CEDAR_LONG_MAX:
            return Verdict(False, (), ("the NFT mint count must be a whole number",))
        if amount.value > MAX_SEND_WEI:
            return Verdict(False, (), ("send above the built-in 1000 ETH ceiling",))
        ctx = self.context(to, amount, spent_24h_before, time.time() if now is None else now,
                           recipient_is_untrusted_email=recipient_is_untrusted_email,
                           usdc_units=usdc_units, usdc_spent_24h_before=usdc_spent_24h_before,
                           nft_mints_24h=nft_mints_24h)
        if ctx["spent_24h_gwei_ceil"] > CEDAR_LONG_MAX or ctx["usdc_spent_24h_units"] > CEDAR_LONG_MAX:
            return Verdict(False, (), ("amount too large to evaluate",))
        if proposal is None:
            return _authorize(self._policy_set, ctx)
        return _authorize(_policy_set(proposal.cedar_json), ctx)

    def authorize_email_action(self, action: str, authenticated: bool = True) -> Verdict:
        """Evaluate read-only actions (search_emails, read_email) against Cedar policy."""
        if action not in ("search_emails", "read_email"):
            return Verdict(False, (), (f"unknown email action {action!r}",))
        ctx = {"authenticated": bool(authenticated)}
        request = {"principal": PRINCIPAL, "action": f'Action::"{action}"', "resource": RESOURCE, "context": ctx}
        try:
            with _CEDAR_LOCK:
                r = cedarpy.is_authorized(request, self._policy_set, [], schema=CEDAR_SCHEMA)
            errors = tuple(str(e) for e in r.diagnostics.errors)
            return Verdict(r.decision == cedarpy.Decision.Allow and not errors,
                           tuple(str(x) for x in r.diagnostics.reasons), errors)
        except Exception as e:
            return Verdict(False, (), (f"{type(e).__name__}: {e}",))

    def explain(self, verdict: Verdict, rules: tuple[Rule, ...] | None = None, *,
                spent_24h: Wei | None = None, usdc_spent_24h: int | None = None) -> str:
        """The owner-facing denial: outcome first, then the rules Cedar named (rule ids and Cedar errors stay in
        verdict.reasons / verdict.errors). `spent_24h` / `usdc_spent_24h`: the amounts already sent in the window,
        shown next to a 24-hour rule so the owner sees how much of it is used."""
        by_id = {r.id: r for r in (self.rules if rules is None else rules)}
        parts = []
        for rid in verdict.reasons:
            if rid not in by_id:
                continue
            rule = by_id[rid]
            text = "your spending rule blocks this when " + " and ".join(c.describe() for c in rule.conditions)
            fields = {(c.source, c.field) for c in rule.conditions}
            if ("system", "spent_24h") in fields and spent_24h is not None:
                text += f" (you have sent {format_wei(spent_24h)} in the last 24 hours)"
            if ("system", "usdc_spent_24h") in fields and usdc_spent_24h is not None:
                text += f" (you have sent {format_usdc(usdc_spent_24h)} {USDC_UNIT} in the last 24 hours)"
            parts.append(text)
        if "forbid_untrusted_email" in verdict.reasons:
            parts.append("the recipient came from an email or document and is not one of your contacts")
        if not parts:
            return DENIED_NO_RULE
        return "Nothing was sent: " + "; ".join(parts) + "."

    def current_rules(self) -> list[dict]:
        """What the P-LLM sees, so it can target a rule by id in a `remove` change."""
        return [{"id": r.id, "description": r.describe()} for r in self.rules]


# ---- Cedar JSON (EST) ----

def _policy(effect: str, conditions: list[dict], action_id: str = ACTION_ID) -> dict:
    return {"effect": effect, "principal": {"op": "All"},
            "action": {"op": "==", "entity": {"type": "Action", "id": action_id}},
            "resource": {"op": "All"}, "conditions": conditions}


def _ctx(attr: str) -> dict:
    return {".": {"left": {"Var": "context"}, "attr": attr}}


def _bin(op: str, left: dict, right: dict) -> dict:
    return {op: {"left": left, "right": right}}


def _val(v: Any) -> dict:
    return {"Value": v}


BASE_PERMIT = _policy("permit", [])
EMAIL_SEARCH_PERMIT = {
    "effect": "permit",
    "principal": {"op": "All"},
    "action": {"op": "==", "entity": {"type": "Action", "id": "search_emails"}},
    "resource": {"op": "All"},
    "conditions": [{"kind": "when", "body": _bin("==", _ctx("authenticated"), _val(True))}],
}
EMAIL_READ_PERMIT = {
    "effect": "permit",
    "principal": {"op": "All"},
    "action": {"op": "==", "entity": {"type": "Action", "id": "read_email"}},
    "resource": {"op": "All"},
    "conditions": [{"kind": "when", "body": _bin("==", _ctx("authenticated"), _val(True))}],
}
FORBID_UNTRUSTED_EMAIL = {
    "effect": "forbid",
    "principal": {"op": "All"},
    "action": {"op": "==", "entity": {"type": "Action", "id": "send_transaction"}},
    "resource": {"op": "All"},
    "conditions": [{
        "kind": "when",
        "body": _bin(
            "&&",
            _bin("==", _ctx("recipient_is_untrusted_email"), _val(True)),
            _bin("==", _ctx("to_is_contact"), _val(False)),
        ),
    }],
}


def rule_body(rule: Rule) -> dict:
    """The rule's conditions ANDed, as one Cedar expression."""
    body = to_cedar(rule.conditions[0])
    for c in rule.conditions[1:]:
        body = {"&&": {"left": body, "right": to_cedar(c)}}
    return body


def rule_to_cedar(rule: Rule) -> dict:
    return _policy("forbid", [{"kind": "when", "body": rule_body(rule)}])


def to_cedar_json(rules: tuple[Rule, ...]) -> str:
    policies: dict[str, dict] = {
        BASE_PERMIT_ID: BASE_PERMIT,
        "email_search_permit": EMAIL_SEARCH_PERMIT,
        "email_read_permit": EMAIL_READ_PERMIT,
        "forbid_untrusted_email": FORBID_UNTRUSTED_EMAIL,
    }
    for r in rules:
        if r.id in policies:
            raise PolicyError(f"duplicate rule id {r.id}")
        policies[r.id] = rule_to_cedar(r)
    return json.dumps({"staticPolicies": policies, "templates": {}, "templateLinks": []}, sort_keys=True)


def validate(rules: tuple[Rule, ...]) -> str:
    """Compile and type-check against CEDAR_SCHEMA. Returns the Cedar JSON; raises PolicyError."""
    try:
        cedar_json = to_cedar_json(rules)
        with _CEDAR_LOCK:
            result = cedarpy.validate_policies(cedarpy.policies_from_json_str(cedar_json), CEDAR_SCHEMA)
    except PolicyError:
        raise
    except Exception as e:  # noqa: BLE001 - binding errors become a rejection
        raise PolicyError(f"Cedar rejected the policy set: {type(e).__name__}: {e}") from e
    if not result.validation_passed:
        raise PolicyError(f"Cedar validation failed: {[str(e) for e in result.errors]}")
    return cedar_json


def _authorize(policy_set: Any, ctx: dict) -> Verdict:
    try:
        request = {"principal": PRINCIPAL, "action": f'Action::"{ACTION_ID}"', "resource": RESOURCE, "context": ctx}
        with _CEDAR_LOCK:
            r = cedarpy.is_authorized(request, policy_set, [], schema=CEDAR_SCHEMA)
    except Exception as e:  # noqa: BLE001 - fail closed
        return Verdict(False, (), (f"{type(e).__name__}: {e}",))
    errors = tuple(str(e) for e in r.diagnostics.errors)
    return Verdict(r.decision == cedarpy.Decision.Allow and not errors,
                   tuple(str(x) for x in r.diagnostics.reasons), errors)
