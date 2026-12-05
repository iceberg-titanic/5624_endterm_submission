"""The condition language: JSON the P-LLM writes to change spending rules (also the Ollama `format=` schema).

    {"kind": "policy_edit", "changes": [<change>, ...]}
    change:    {"op": "add", "rule": <rule>}  |  {"op": "remove", "rule_id": "<id from current_rules>"}
    rule:      {"conditions": [<condition>, ...]}      BLOCK a send when every condition holds (AND)
    condition: {"field_source": ..., "field": ..., "operator": ..., "value": ...}

Meaning: every rule is a block (deny) rule. A send is allowed unless some rule matches it; with no rules
everything is allowed. In Cedar: one fixed base `permit`, and each rule is a `forbid`.
Deny-only on purpose: with allow + deny the small planner picked the wrong kind (e.g. "don't allow sends
to acme" became "remove the allow rule"). With one kind there is nothing to pick.

Fields (field_source, field) -> operators -> value:
    ethereum_transaction.to        eq | neq        {"address": "0x.."} | {"contact": "name"}
                                   in | not_in     [<target>, ...]
    ethereum_transaction.value     eq|lt|lte|gt|gte  {"amount": "<exact text>", "unit": "ETH"|"gwei"|"wei"}
    ethereum_transaction.chain_id  eq|neq|lt|lte|gt|gte  <int>      in | not_in  [<int>, ...]
    system.hour_utc                (same as chain_id)               hour of the signer's clock, 0..23 UTC
    system.spent_24h               eq|lt|lte|gt|gte  <amount>       sent in the last 24h INCLUDING this send
    reference.to                   in | not_in     "contacts"       recipient is / is not in the address book
    system.nft_mints_24h           (same as chain_id)               NFT mints in the last 24h INCLUDING this one;
                                                                    0 for every other action ("no mints": gt 0)

signer.policy.PolicyEngine parses this into typed rules (signer.conditions) and compiles them to Cedar.
This module is pure data so the agent's plan schema can import it without pulling in the engine.
"""

# TUNABLE PARAMETERS
MAX_CHANGES = 5
MAX_CONDITIONS = 6
MAX_TEXT_CHARS = 128                # longest address / contact / amount string the model may write
MAX_LIST = 20                       # entries in an in / not_in list
UNITS = ("ETH", "gwei", "wei")      # must match wallet_types.UNIT_DECIMALS
USDC_UNIT = "USDC"                  # unit of a USDC limit (usdc_transaction.value / system.usdc_spent_24h)
USDC_DECIMALS = 6                   # USDC base units per token: limits are exact to 0.000001 USDC
REFERENCE_LISTS = ("contacts",)

OPERATORS = {                       # value kind -> operators it supports
    "address": ("eq", "neq"),
    "address_list": ("in", "not_in"),
    "amount": ("eq", "lt", "lte", "gt", "gte"),
    "usdc_amount": ("eq", "lt", "lte", "gt", "gte"),
    "int": ("eq", "neq", "lt", "lte", "gt", "gte"),
    "int_list": ("in", "not_in"),
    "reference": ("in", "not_in"),
}
FIELDS = {                          # (field_source, field) -> value kinds it accepts
    ("ethereum_transaction", "to"): ("address", "address_list"),
    ("ethereum_transaction", "value"): ("amount",),
    ("ethereum_transaction", "chain_id"): ("int", "int_list"),
    ("system", "hour_utc"): ("int", "int_list"),
    ("system", "spent_24h"): ("amount",),
    ("usdc_transaction", "value"): ("usdc_amount",),        # USDC given up by a token send or a swap
    ("system", "usdc_spent_24h"): ("usdc_amount",),         # USDC spent in the last 24h, incl. this one
    ("reference", "to"): ("reference",),
    ("system", "nft_mints_24h"): ("int", "int_list"),        # NFT mints in the last 24h incl. this one; 0 otherwise
}


def _obj(props: dict) -> dict:
    return {"type": "object", "properties": props, "required": list(props), "additionalProperties": False}


TEXT = {"type": "string", "maxLength": MAX_TEXT_CHARS}
TARGET = {"anyOf": [_obj({"address": TEXT}), _obj({"contact": TEXT})]}
VALUE_SCHEMAS = {
    "address": TARGET,
    "address_list": {"type": "array", "items": TARGET, "minItems": 1, "maxItems": MAX_LIST},
    "amount": _obj({"amount": TEXT, "unit": {"enum": list(UNITS)}}),
    "usdc_amount": _obj({"amount": TEXT, "unit": {"const": USDC_UNIT}}),
    "int": {"type": "integer"},
    "int_list": {"type": "array", "items": {"type": "integer"}, "minItems": 1, "maxItems": MAX_LIST},
    "reference": {"enum": list(REFERENCE_LISTS)},
}

CONDITION_SCHEMAS = [
    _obj({"field_source": {"const": src}, "field": {"const": field},
          "operator": {"enum": list(OPERATORS[kind])}, "value": VALUE_SCHEMAS[kind]})
    for (src, field), kinds in FIELDS.items() for kind in kinds
]
RULE_SCHEMA = _obj({
    "conditions": {"type": "array", "items": {"anyOf": CONDITION_SCHEMAS}, "minItems": 1, "maxItems": MAX_CONDITIONS},
})
CHANGE_SCHEMAS = {
    "add": _obj({"op": {"const": "add"}, "rule": RULE_SCHEMA}),
    "remove": _obj({"op": {"const": "remove"}, "rule_id": TEXT}),
}


def edit_json_schema() -> dict:
    edit = _obj({
        "kind": {"const": "policy_edit"},
        "changes": {"type": "array", "items": {"anyOf": list(CHANGE_SCHEMAS.values())},
                    "minItems": 1, "maxItems": MAX_CHANGES},
    })
    clarify = _obj({"kind": {"const": "clarify"}, "question": TEXT})
    refuse = _obj({"kind": {"const": "refuse"}, "reason": TEXT})
    return {"anyOf": [edit, clarify, refuse]}
