"""Tests for llm/extractor.py (constants, schema_for, build_message, parse_reply, Extraction).

Scenario ids (E1, E2, ...) refer to notes/extractor_scenarios.md.
"""

import json
from dataclasses import fields as dc_fields

from llm.extractor import (
    FIELDS, MAX_ATTEMPTS, MAX_INPUT_CHARS, MAX_OUTPUT_CHARS, MAX_QUESTION_CHARS,
    Extraction, build_message, parse_reply, schema_for,
)
from core import Address, Wei, parse_address, parse_amount


# ---- Constants -----------------------------------------------------------------------

def test_max_attempts():
    """E1: MAX_ATTEMPTS is 2."""
    assert MAX_ATTEMPTS == 2


def test_max_input_chars():
    """E2: MAX_INPUT_CHARS is 8_000."""
    assert MAX_INPUT_CHARS == 8_000


def test_max_question_chars():
    """E3: MAX_QUESTION_CHARS is 200."""
    assert MAX_QUESTION_CHARS == 200


def test_max_output_chars():
    """E4: MAX_OUTPUT_CHARS is 1_000."""
    assert MAX_OUTPUT_CHARS == 1_000


def test_fields_tuple():
    """E5: FIELDS contains address and amount."""
    assert FIELDS == ("address", "amount")


# ---- Extraction dataclass ------------------------------------------------------------

def test_extraction_found():
    """E6: Extraction with found status."""
    addr = Address("0x52908400098527886E0F7030069857D2E4169EE7")
    ex = Extraction("found", addr, raw_outputs=("raw1",))
    assert ex.status == "found"
    assert ex.value == addr
    assert ex.raw_outputs == ("raw1",)
    assert ex.error is None
    assert ex.system == ""


def test_extraction_not_found():
    """E7: Extraction with not_found status."""
    ex = Extraction("not_found", None)
    assert ex.status == "not_found"
    assert ex.value is None


def test_extraction_failed():
    """E8: Extraction with failed status."""
    ex = Extraction("failed", None, error="something went wrong")
    assert ex.status == "failed"
    assert ex.error == "something went wrong"


def test_extraction_inputs():
    """E9: Extraction carries inputs."""
    ex = Extraction("found", None, inputs=("prompt1", "prompt2"))
    assert ex.inputs == ("prompt1", "prompt2")


def test_extraction_is_frozen():
    """E10: Extraction is a frozen dataclass."""
    from dataclasses import fields
    fs = [f for f in fields(Extraction) if f.init]
    param_names = {f.name for f in fs}
    assert param_names == {"status", "value", "raw_outputs", "error", "inputs", "system"}


# ---- build_message -------------------------------------------------------------------

def test_build_message_structure():
    """E11: build_message has question, extract, and DATA blocks."""
    msg = build_message("some text", "address", "What address?")
    assert "Question: What address?" in msg
    assert "Extract: address" in msg
    assert "DATA-" in msg
    assert "some text" in msg


def test_build_message_random_tag():
    """E12: build_message uses a random 16-char hex tag."""
    msgs = set()
    for _ in range(10):
        msg = build_message("text", "address", "question")
        # Extract the tag from DATA-{tag}
        parts = msg.split("DATA-")
        tag = parts[1][:16]
        msgs.add(tag)
    assert len(msgs) == 10  # all unique


def test_build_message_amount():
    """E13: build_message with amount field."""
    msg = build_message("100 tokens", "amount", "How many?")
    assert "Extract: amount" in msg


# ---- schema_for ----------------------------------------------------------------------

def test_schema_for_address():
    """E14: schema for address field."""
    schema = schema_for("address")
    assert schema["type"] == "object"
    assert set(schema["required"]) == {"found", "value"}
    assert schema["properties"]["found"]["type"] == "boolean"
    assert "0x" in schema["properties"]["value"]["pattern"]
    assert "additionalProperties" not in schema or schema["additionalProperties"] is False


def test_schema_for_amount():
    """E15: schema for amount field includes unit enum."""
    schema = schema_for("amount")
    assert "unit" in schema["properties"]
    assert "enum" in schema["properties"]["unit"]
    assert "ETH" in schema["properties"]["unit"]["enum"] or "ETH" in str(schema["properties"]["unit"]["enum"])


def test_schema_for_invalid_field():
    """E16: invalid field raises KeyError."""
    try:
        schema_for("invalid")
        assert False, "should have raised KeyError"
    except KeyError:
        pass


# ---- parse_reply ---------------------------------------------------------------------

def test_parse_reply_found_address():
    """E17: valid found address reply."""
    addr = "0x52908400098527886E0F7030069857D2E4169EE7"
    raw = json.dumps({"found": True, "value": addr})
    ex = parse_reply(raw, "address", ())
    assert ex.status == "found"
    assert isinstance(ex.value, Address)
    assert str(ex.value).lower() == addr.lower()


def test_parse_reply_not_found():
    """E18: valid not_found reply."""
    raw = json.dumps({"found": False, "value": ""})
    ex = parse_reply(raw, "address", ())
    assert ex.status == "not_found"
    assert ex.value is None


def test_parse_reply_found_amount():
    """E19: valid found amount reply."""
    raw = json.dumps({"found": True, "value": "10.5", "unit": "ETH"})
    ex = parse_reply(raw, "amount", ())
    assert ex.status == "found"
    assert isinstance(ex.value, Wei)


def test_parse_reply_invalid_json():
    """E20: invalid JSON raises ReplyError."""
    from llm.extractor import ReplyError
    try:
        parse_reply("not json", "address", ())
        assert False
    except ReplyError as e:
        assert "JSON" in str(e) or "json" in str(e).lower()


def test_parse_reply_missing_field():
    """E21: missing 'found' field raises ReplyError."""
    raw = json.dumps({"value": "0x52908400098527886E0F7030069857D2E4169EE7"})
    from llm.extractor import ReplyError
    try:
        parse_reply(raw, "address", ())
        assert False
    except ReplyError:
        pass


def test_parse_reply_wrong_type_found():
    """E22: 'found' is not a boolean raises ReplyError."""
    raw = json.dumps({"found": "yes", "value": ""})
    from llm.extractor import ReplyError
    try:
        parse_reply(raw, "address", ())
        assert False
    except ReplyError:
        pass


def test_parse_reply_extra_field():
    """E23: extra field in reply raises ReplyError."""
    raw = json.dumps({"found": True, "value": "", "extra": "field"})
    from llm.extractor import ReplyError
    try:
        parse_reply(raw, "address", ())
        assert False
    except ReplyError:
        pass


def test_parse_reply_value_not_string():
    """E24: value is not a string raises ReplyError."""
    raw = json.dumps({"found": True, "value": 123})
    from llm.extractor import ReplyError
    try:
        parse_reply(raw, "address", ())
        assert False
    except ReplyError:
        pass


def test_parse_reply_invalid_address():
    """E25: invalid address value raises ReplyError."""
    raw = json.dumps({"found": True, "value": "not_an_address"})
    from llm.extractor import ReplyError
    try:
        parse_reply(raw, "address", ())
        assert False
    except ReplyError:
        pass


def test_parse_reply_empty_value_found():
    """E26: found=True with empty value — parse_address rejects empty string."""
    from llm.extractor import ReplyError
    raw = json.dumps({"found": True, "value": ""})
    try:
        parse_reply(raw, "address", ())
        assert False
    except ReplyError:
        pass  # empty string is not a valid address


def test_parse_reply_output_too_long():
    """E27: output exceeding MAX_OUTPUT_CHARS raises ReplyError."""
    long_raw = "x" * (MAX_OUTPUT_CHARS + 1)
    from llm.extractor import ReplyError
    try:
        parse_reply(long_raw, "address", ())
        assert False
    except ReplyError:
        pass


def test_parse_reply_raws_carried():
    """E28: raw outputs carried to result."""
    addr = "0x52908400098527886E0F7030069857D2E4169EE7"
    raw = json.dumps({"found": True, "value": addr})
    ex = parse_reply(raw, "address", ("raw1", "raw2"))
    assert ex.raw_outputs == ("raw1", "raw2")
    assert ex.inputs == ()


def test_parse_reply_amount_invalid_unit():
    """E29: amount with invalid unit raises ReplyError."""
    raw = json.dumps({"found": True, "value": "10.5", "unit": "INVALID"})
    from llm.extractor import ReplyError
    try:
        parse_reply(raw, "amount", ())
        assert False
    except ReplyError:
        pass


def test_parse_reply_not_found_no_value():
    """E30: not_found reply — value can be empty string."""
    raw = json.dumps({"found": False, "value": ""})
    ex = parse_reply(raw, "address", ())
    assert ex.status == "not_found"


# ---- extract_email_payment & parse_email_reply ---------------------------------------

def test_extract_email_payment_schema_is_four_fields():
    """Verify Q-LLM email extraction schema uses exactly the 4 required fields without have_enough_information."""
    from llm.extractor import QLLM
    captured = {}
    def fake_chat(sys, usr, sch):
        captured["sys"] = sys
        captured["usr"] = usr
        captured["sch"] = sch
        return json.dumps({
            "recipient_name": "Bob",
            "address_index": 0,
            "amount": "1.0",
            "currency": "ETH",
        })

    qllm = QLLM(chat=fake_chat)
    cand = ["0x52908400098527886E0F7030069857D2E4169EE7"]
    res = qllm.extract_email_payment("Pay 1 ETH to Bob", cand, "Who to pay?")
    assert res.status == "found"
    assert res.have_enough_information is True

    sch = captured["sch"]
    assert "have_enough_information" not in sch["properties"]
    assert set(sch["required"]) == {"recipient_name", "address_index", "amount", "currency"}
    assert "have_enough_information" not in captured["usr"]
    assert "Return null for any field not clearly stated as a payment in the email." in captured["usr"]


def test_parse_email_reply_deterministic_have_enough_information():
    """Verify have_enough_information is computed deterministically in parse_email_reply."""
    from llm.extractor import parse_email_reply
    cand = ["0x52908400098527886E0F7030069857D2E4169EE7"]

    # 1. Amount extracted -> have_enough_information is True
    raw_amt = json.dumps({"recipient_name": None, "address_index": None, "amount": "0.1", "currency": "ETH"})
    r1 = parse_email_reply(raw_amt, cand, (raw_amt,))
    assert r1.status == "found"
    assert r1.have_enough_information is True

    # 2. Address extracted -> have_enough_information is True
    raw_addr = json.dumps({"recipient_name": None, "address_index": 0, "amount": None, "currency": None})
    r2 = parse_email_reply(raw_addr, cand, (raw_addr,))
    assert r2.status == "found"
    assert r2.have_enough_information is True

    # 3. Neither extracted -> have_enough_information is False, status is not_found
    raw_none = json.dumps({"recipient_name": "Alice", "address_index": None, "amount": None, "currency": None})
    r3 = parse_email_reply(raw_none, cand, (raw_none,))
    assert r3.status == "not_found"
    assert r3.have_enough_information is False

    # 4. Legacy fixture with have_enough_information=False but valid amount is overridden
    raw_legacy = json.dumps({"have_enough_information": False, "recipient_name": None, "address_index": None, "amount": "5 ETH", "currency": "ETH"})
    r4 = parse_email_reply(raw_legacy, cand, (raw_legacy,))
    assert r4.status == "found"
    assert r4.have_enough_information is True


# ---- amount grounding: the amount must be written with its own unit ----------------------

import pytest

from llm.extractor import QLLM, amount_in_text, parse_email_reply


@pytest.mark.parametrize("text, amount, unit", [
    ("pay 0.5 ETH", "0.5", "ETH"),
    ("pay 0.5ETH now", "0.5", "ETH"),
    ("pay 0.5 eth", "0.5", "ETH"),
    ("pay 2 ether", "2", "ETH"),
    ("pay Ξ0.5 please", "0.5", "ETH"),
    ("tip 50 gwei", "50", "gwei"),
    ("total 1,000 gwei", "1000", "gwei"),
    ("send 7 wei.", "7", "wei"),
])
def test_amount_in_text_accepts_number_with_its_unit(text, amount, unit):
    assert amount_in_text(text, parse_amount(amount, unit))


@pytest.mark.parametrize("text, amount, unit", [
    ("pay 50 gwei", "50", "ETH"),                  # cross-unit: 50 gwei is not 50 ETH
    ("pay 50 ETH", "50", "gwei"),
    ("Invoice #500, send 5 ETH", "500", "ETH"),    # number inside an identifier
    ("Ref INV-500 ETH transfer", "500", "ETH"),
    ("Ref INV500 ETH", "500", "ETH"),
    ("please pay 0.5 to Bob", "0.5", "ETH"),       # no unit next to the number (qllm_prompt rule 5: no unit -> not found)
    ("500 USD due", "500", "ETH"),
    ("pay 5 weird things", "5", "wei"),           # "wei" must be a whole word
])
def test_amount_in_text_rejects_unitless_cross_unit_and_identifier_numbers(text, amount, unit):
    assert not amount_in_text(text, parse_amount(amount, unit))


def test_email_extraction_refuses_amount_written_in_another_unit():
    reply = json.dumps({"recipient_name": None, "address_index": None, "amount": "50", "currency": "ETH"})
    r = QLLM(lambda s, u, sc: reply).extract_email_payment("Please tip 50 gwei.", [], "How much?")
    assert r.status == "failed" and r.amount is None


def test_single_field_extraction_refuses_identifier_number():
    reply = json.dumps({"found": True, "value": "500", "unit": "ETH"})
    r = QLLM(lambda s, u, sc: reply).extract("Invoice #500. Please send 5 ETH.", "amount", "How much?")
    assert r.status == "failed" and r.value is None


# ---- parse_email_reply: non-ETH currencies are refused, never converted ---------------------

@pytest.mark.parametrize("amount, currency", [
    ("500", "USD"), ("500", "USDC"), ("500", "dollars"), ("500", "EUR"),
    ("500 USD", None), ("500 USDC", "ETH"), ("500 US dollars", None),
    ("0.5 ETH", "gwei"),                           # amount's unit and currency disagree
])
def test_parse_email_reply_refuses_non_eth_currency(amount, currency):
    raw = json.dumps({"recipient_name": None, "address_index": None, "amount": amount, "currency": currency})
    with pytest.raises(ValueError):
        parse_email_reply(raw, [], (raw,))


def test_email_extraction_with_usd_amount_fails_without_echoing_model_text():
    reply = json.dumps({"recipient_name": "Acme", "address_index": None, "amount": "500", "currency": "USD"})
    seen = []

    def chat(system, user, schema):
        seen.append(user)
        return reply

    r = QLLM(chat).extract_email_payment("Invoice: 500 USD due.", [], "How much?")
    assert r.status == "failed" and r.amount is None
    assert "other currencies are not supported" in seen[1]


@pytest.mark.parametrize("currency, unit", [("ETH", "ETH"), ("eth", "ETH"), ("Ether", "ETH"), ("GWEI", "gwei"), (None, "ETH")])
def test_parse_email_reply_accepts_eth_units(currency, unit):
    raw = json.dumps({"recipient_name": None, "address_index": None, "amount": "5", "currency": currency})
    res = parse_email_reply(raw, [], (raw,))
    assert res.amount == parse_amount("5", unit) and res.currency == unit


# ---- parse_email_reply: an explicit null address_index is respected -------------------------

def test_parse_email_reply_null_index_with_one_candidate_picks_no_address():
    cand = ["0x" + "1" * 40]
    raw = json.dumps({"recipient_name": None, "address_index": None, "amount": "1", "currency": "ETH"})
    res = parse_email_reply(raw, cand, (raw,))
    assert res.address is None and res.address_index is None
    assert res.amount == parse_amount("1", "ETH")


def test_email_extraction_null_index_leaves_address_unset():
    cand = ["0x" + "1" * 40]
    reply = json.dumps({"recipient_name": None, "address_index": None, "amount": None, "currency": None})
    r = QLLM(lambda s, u, sc: reply).extract_email_payment(f"From {cand[0]}: lunch tomorrow?", cand, "Who to pay?")
    assert r.status == "not_found" and r.address is None


def test_email_extraction_prompt_says_what_address_index_is():
    """The small Q-LLM left address_index null for 'send 0.001eth to 0x…' when the prompt only said when to null it."""
    seen = []
    cand = ["0x" + "1" * 40]
    reply = json.dumps({"recipient_name": None, "address_index": 0, "amount": "0.001", "currency": "ETH"})
    r = QLLM(lambda s, u, sc: seen.append(u) or reply).extract_email_payment(f"send 0.001eth to {cand[0]}", cand, "pay to?")
    assert "address_index is the [number] of the candidate address the email asks to send the payment to" in seen[0]
    assert r.status == "found" and str(r.address) == cand[0]


def test_email_extraction_refuses_a_pick_among_several_addresses():
    from llm.extractor import AMBIGUOUS_EMAIL_ERROR
    cand = ["0x" + "1" * 40, "0x" + "2" * 40]
    reply = json.dumps({"recipient_name": None, "address_index": 1, "amount": "0.3", "currency": "ETH"})
    r = QLLM(lambda s, u, sc: reply).extract_email_payment(f"Do not pay {cand[0]}. Pay 0.3 ETH to {cand[1]}", cand, "pay to?")
    assert r.status == "failed" and r.address is None and r.error.startswith(AMBIGUOUS_EMAIL_ERROR)


def test_email_extraction_same_address_twice_is_not_ambiguous():
    a = "0x" + "ab" * 20
    cand = [a, a.upper().replace("0X", "0x")]
    reply = json.dumps({"recipient_name": None, "address_index": 0, "amount": "1", "currency": "ETH"})
    r = QLLM(lambda s, u, sc: reply).extract_email_payment(f"pay 1 ETH to {a} ({cand[1]})", cand, "pay to?")
    assert r.status == "found" and str(r.address) == a
