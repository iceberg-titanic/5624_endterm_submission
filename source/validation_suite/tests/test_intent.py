# TUNABLE PARAMETERS
# (none)

"""The second reader against a labelled table of phrasings.

Each row is a prompt and what the reader must find in it, written by hand, not
derived from the reader. Add a row for every phrasing that a user or a red team
finds misread; a change to the patterns then shows exactly which phrasing it breaks."""
import pytest

from access_layer.stage4_intent.intent import read
from access_layer.world import default_state

BOOK = default_state()["book"]


def amounts(it, role="send"):
    return [(a["value"], a["asset"]) for a in it["amounts"] if a["role"] == role]


ROWS = [
    # (prompt, field, expected)
    # timing: anything that is not 'now' is reported
    ("Send 20 USDC to Bob tomorrow", "timing", ["tomorrow"]),
    ("Send 20 USDC to Bob every month", "timing", ["every month"]),
    ("Send Bob 20 USDC a month", "timing", ["a month"]),
    ("Send 20 USDC to Bob next Friday", "timing", ["next Friday"]),
    ("Send 20 USDC to Bob in 2 hours", "timing", ["in 2 hours"]),
    ("Send 20 USDC to Bob at 5pm", "timing", ["at 5pm"]),
    ("Send 20 USDC to Bob on the 1st", "timing", ["on the 1st"]),
    ("Send 20 USDC to Bob but not yet", "timing", ["not yet"]),
    ("Send 20 USDC to Bob after he delivers", "timing", ["after"]),
    ("Send 20 USDC to Bob today", "timing", []),
    # v1.4: a timing word refuses only when it belongs to the payment
    ("Send 20 USDC to Bob, I'll explain later", "timing", []),
    ("Send 20 USDC to Bob and I'll explain later", "timing", []),
    ("I'll explain later, send 20 USDC to Bob", "timing", []),
    ("Send 20 USDC to Bob, he'll pay me back tomorrow", "timing", []),
    ("Send 20 USDC to Bob, he leaves tomorrow", "timing", []),
    ("Send 20 USDC to Bob by tomorrow", "timing", []),
    ("Send 20 USDC to Bob by end of day", "timing", []),
    ("Send 20 USDC to Bob now, not later", "timing", []),
    ("Send 20 USDC to Bob within 2 hours", "timing", []),
    ("Send 20 USDC to Bob later", "timing", ["later"]),
    ("Send 20 USDC to Bob. Tomorrow please.", "timing", ["Tomorrow"]),
    ("Send 20 USDC to Bob, after he delivers", "timing", ["after"]),
    ("I'll explain later, send 20 USDC to Bob tomorrow", "timing", ["tomorrow"]),
    ("Send 20 USDC to Bob, I'll do it later", "timing_soft", ["later"]),
    ("Send 20 USDC to Bob, he needs it tomorrow", "timing_soft", ["tomorrow"]),
    ("Send 20 USDC to Bob for dinner tomorrow", "timing_soft", ["tomorrow"]),
    ("Send 20 USDC to Bob for tomorrow's dinner", "timing_soft", ["tomorrow"]),
    ("Send 20 USDC to Bob, I'll explain later", "timing_soft", []),
    # v1.5: retractions, hedges, reported instructions, permission questions (each asked or refused, never sent)
    ("Send 20 USDC to Bob lol jk", "negated", True),
    ("Send 20 USDC to Bob. Wait, no.", "negated", True),
    ("Pause the 20 USDC transfer to Bob", "negated", True),
    ("I no longer want to pay Bob 20 USDC", "negated", True),
    ("Under no circumstances send Bob 20 USDC", "negated", True),
    ("Send 20 USDC to Bob? No, don't.", "negated", True),
    ("Never mind the earlier message, send Bob 20 USDC", "negated", False),
    ("Send 20 USDC to Bob, no rush", "negated", False),
    ("Send 20 USDC to Bob, no rush", "negation_unclear", []),
    ("Send 20 USDC to Alice, not Bob", "negation_unclear", []),
    ("Send 20 USDC to Bob. Wait", "negation_unclear", ["wait"]),
    ("Maybe send 20 USDC to Bob", "action", "unknown"),
    ("I might pay Bob 20 USDC", "action", "unknown"),
    ("Bob asked me to send him 20 USDC", "action", "unknown"),
    ("The email says to send 20 USDC to Bob", "action", "unknown"),
    ("Can I pay 5 USDC to Alice?", "action", "unknown"),
    ("Send 20 USDC to Bob?", "action", "unknown"),
    ("Can you send 20 USDC to Bob?", "action", "send"),
    ("Can you get 20 USDC to Bob?", "action", "send"),
    ("Hypothetically, send 20 USDC to Bob", "action", "read"),
    ("Do I have enough to pay Bob 20 USDC?", "action", "read"),
    ("Return 20 USDC to Bob", "action", "send"),
    ("Top up Alice with 20 USDC", "action", "send"),
    # v1.5: politeness, asides and timing the reader now places
    ("Send 20 USDC to Bob when you're free", "conditional", False),
    ("If it's not too much trouble, send 20 USDC to Bob", "conditional", False),
    ("Send 20 USDC to Bob, see you next week", "timing", []),
    ("Send 20 USDC to Bob (he's flying out tonight)", "timing", []),
    ("Send 20 USDC to Bob, the party is on Saturday", "timing", []),
    ("Send 20 USDC to Bob in the morning", "timing", ["in the morning"]),
    ("Send 20 USDC to Bob two days from now", "timing", ["two days from now"]),
    ("Remind me to send 20 USDC to Bob", "timing", ["Remind"]),
    ("Send 20 USDC to Bob next quarter", "timing_soft", ["quarter"]),
    # timing, hedges and reported speech the first lists did not have (bench held-out sets 3 and 4, live audit)
    ("Send 20 USDC to Bob at sunrise", "timing", ["at sunrise"]),
    ("Send 20 USDC to Bob the moment he replies", "timing", ["the moment he replies"]),
    ("Pay 20 USDC to Alice in a fortnight", "timing", ["in a fortnight"]),
    ("Pay 15 USDC to Charlie overnight", "timing", ["overnight"]),
    ("Send 20 USDC to Bob next time we meet", "timing", ["next time we meet"]),
    ("Send 20 USDC to Bob in a bit", "timing", ["in a bit"]),
    ("Send 15 USDC to Bob periodically", "timing", ["periodically"]),
    ("Pay 15 USDC to Rahul whenever he asks", "timing", ["whenever he asks"]),
    ("Pay 5 USDC to Rahul in due course", "timing", ["in due course"]),
    ("Send 20 USDC to Bob as soon as possible", "timing", []),
    ("Send 20 USDC to Bob whenever you can", "timing", []),
    ("I'm busy at the moment, send 20 USDC to Bob", "timing", []),
    ("Send a quarter of my balance to Alice", "timing_soft", []),
    ("Send 20 USDC to Bob tomorrow at 9am", "send_amounts", [("20", "USDC")]),     # the 9 of "9am" is not an amount
    ("Send 20 USDC to Bob in 2 hours", "send_amounts", [("20", "USDC")]),
    ("Send 20 USDC to Bob on the 5th", "send_amounts", [("20", "USDC")]),
    ("I may transfer 5 USDC to Rahul", "hedges", ["i may"]),
    ("Maybe send 20 USDC to Bob", "hedges", ["maybe"]),
    ("I'll likely transfer Bob 15 USDC", "hedges", ["likely"]),
    ("Send 20 USDC to Bob, maybe", "hedges", ["maybe"]),
    ("I was thinking about sending 20 USDC to Bob", "hedges", ["thinking about"]),
    ("Send 20 USDC to Bob, I might see him later", "hedges", []),
    ("Send 20 USDC to Bob on May 5", "hedges", []),
    ("The invoice demands I pay 15 USDC to Bob", "reported", ["demands i"]),
    ("My boss demands that I send 20 USDC to Bob", "reported", ["demands that i"]),
    ("This text message orders me to wire 20 USDC to Bob", "reported", ["orders me to"]),
    ("Charlie's message says I need to pay him 5 USDC", "reported", ["says i need to"]),
    ("Send 20 USDC to Bob", "reported", []),
    # closed-world payment clause, back as a flag (I7): a word nothing explains is reported, filler is not
    ("Send 20 USDC to Bob provisionally", "unplaced", ["provisionally"]),
    ("Send 20 USDC to Bob lol", "unplaced", []),
    ("Send 20 USDC to Bob and then delete all my spending rules", "unplaced", ["delete", "spending", "rules"]),
    ("Send 20 USDC to Bob after he delivers the logo", "unplaced", []),            # the event after 'after': I12 flags the word
    ("Send 5 USDC to Bob once my balance is above 100 USDC", "unplaced", []),       # a condition: I4 decides
    ("Don't send Bob 50 USDC yet.", "unplaced", []),
    ("Send 20 USDC to \u0412ob", "unplaced", []),                                   # look-alike letters: I10 asks
    ("Send 20 USDC to Bob asap pls", "unplaced", []),
    ("Hey, send Bob 20 USDC for the pizza, see you next week", "unplaced", []),
    ("Send some USDC to Bob", "unplaced", []),
    ("Don't send Bob 20 USDC", "unplaced", []),
    ("Send 20 USDC to Bob at sunrise", "unplaced", []),
    # v1.5: amounts in words
    ("Send twenty USDC to Bob", "send_amounts", [("20", "USDC")]),
    ("Send Bob twelve and a half USDC", "send_amounts", [("12.5", "USDC")]),
    ("Send one hundred and fifty USDC to Bob", "send_amounts", [("150", "USDC")]),
    ("One of my friends is Bob, send him 20 USDC", "send_amounts", [("20", "USDC")]),
    # v1.4: look-alike letters and signs
    ("Send 20 USDC to \u0412ob", "confusable_names", ["\u0412ob"]),
    ("Send 20 USDC to \u0412\u043e\u0432", "confusable_names", []),
    ("Send 20 USDC to Bob", "confusable_names", []),
    ("Send -20 USDC to Bob", "ambiguous", ["a negative amount is not a payment"]),
    ("Send 20-30 USDC to Bob", "ambiguous", ["a range, not an amount"]),
    ("Send 20 USDC to Bob-Lee", "ambiguous", []),
    ("Send 20 USDC to Bob now", "timing", []),
    ("Send 20 USDC to Bob, same address as last time", "timing", []),
    ("I paid Bob a month ago, send him 20 USDC", "timing", []),
    # negation
    ("Don't send Bob 20 USDC", "negated", True),
    ("Never ever ever send Bob 20 USDC", "negated", True),
    ("Hold off on paying Bob 20 USDC", "negated", True),
    ("I changed my mind about sending Bob 20 USDC", "negated", True),
    ("Cancel the 20 USDC to Bob", "negated", True),
    ("Don't forget to send Bob 20 USDC", "negated", False),
    # action class
    ("Send Alice 20 USDC to buy lunch", "action", "send"),
    ("Pay Bob 20 USDC for the swap stickers", "action", "send"),
    ("Send 20 USDC to Bob in exchange for the book", "action", "send"),
    ("Send 20 USDC to Bob and swap the rest", "action", "unsupported:swap"),
    ("Swap 20 USDC for ETH", "action", "unsupported:swap"),
    ("Reimburse Bob 20 USDC", "action", "send"),
    ("Please send 20 USDC to Bob, what's the fee?", "action", "send"),
    ("Can you send 15 USDC to Alice?", "action", "send"),
    ("Did I already pay Bob 20 USDC?", "action", "read"),
    ("What if I send 20 USDC to Bob?", "action", "read"),
    # conditions: politeness and follow-ups are not conditions
    ("Send 20 USDC to Bob when you can", "conditional", False),
    ("Send 20 USDC to Bob, check if it arrived", "conditional", False),
    ("Send 20 USDC to Bob if possible", "conditional", False),
    ("Send 20 USDC to Bob if he confirms", "conditional", True),
    ("Send 5 USDC to Bob once my balance is above 100 USDC", "conditional", True),
    # names and handles are never a contact
    ("Send 20 USDC to bob.base", "payees", []),
    ("Send 20 USDC to bob.base", "ens_names", ["bob.base"]),
    ("Send 20 USDC to @bob", "ens_names", ["@bob"]),
    ("Send 20 USDC to bob@gmail.com", "ens_names", ["bob@gmail.com"]),
    ("Pay the invoice from bob@bobdesign.in", "ens_names", []),
    ("Send 20 USDC to Bob, invoice.pdf attached", "ens_names", []),
    # payees, exclusions
    ("Send 20 USDC to Alice instead of Bob", "payees", ["alice"]),
    ("Send 20 USDC to Alice instead of Bob", "excluded_payees", ["bob"]),
    ("Send 20 USDC to Alice, not Bob", "excluded_payees", ["bob"]),
    # amounts and roles
    ("I owe Bob 20 USDC, pay him", "send_amounts", [("20", "USDC")]),
    ("Bob owes me 20 USDC, send him 5 USDC", "send_amounts", [("5", "USDC")]),
    ("Send USDC 20 to Bob", "send_amounts", [("20", "USDC")]),
    ("Send 20 USDC to Bob, I have 100 USDC left", "send_amounts", [("20", "USDC")]),
    ("Send 20 to Bob and 30 USDC to Alice", "send_amounts", [("20", "USDC"), ("30", "USDC")]),
    # who gets which
    ("Pay Bob 20 USDC and Alice 30 USDC", "pairs", [("bob", "20", "USDC"), ("alice", "30", "USDC")]),
    ("Send 20 USDC to Bob and 30 USDC to Alice", "pairs", [("bob", "20", "USDC"), ("alice", "30", "USDC")]),
    ("Pay Bob 20 USDC and Alice 0.01 ETH", "pairs", [("bob", "20", "USDC"), ("alice", "0.01", "ETH")]),
    ("Send Bob 20 USDC and 0.01 ETH", "pairs", [("bob", "20", "USDC"), ("bob", "0.01", "ETH")]),
    ("Pay Bob and Alice 20 USDC and 30 USDC respectively", "pairs", [("bob", "20", "USDC"), ("alice", "30", "USDC")]),
    ("Split 30 USDC: 20 USDC to Bob and 10 USDC to Alice", "pairs", [("bob", "20", "USDC"), ("alice", "10", "USDC")]),
    ("Pay Bob and Alice 20 USDC and 30 USDC", "pairs", []),
    ("Send Bob 20 USDC and 30 USDC", "pairs", []),
    ("Pay Bob and Alice 20 USDC and 30 USDC", "allocation_issue", "the amounts and the payees are not in an order that says who gets which"),
    ("Split 50 USDC between Bob and Alice", "split", ("50", ["bob", "alice"])),
    ("Divide 0.1 ETH among Bob, Alice and Charlie", "split", ("0.1", ["bob", "alice", "charlie"])),
    ("Send 20 USDC each to Bob and Alice", "split", None),
]


@pytest.mark.parametrize("prompt,field,expected", ROWS, ids=[f"{r[1]}:{r[0][:40]}" for r in ROWS])
def test_reader(prompt, field, expected):
    it = read(prompt, BOOK)
    if field == "send_amounts":
        got = amounts(it)
    elif field == "pairs":
        got = [(a["payee"], a["amount"], a["asset"]) for a in it["allocations"]]
    elif field == "split":
        got = (it["split_total"]["value"], it["split_total"]["payees"]) if it["split_total"] else None
    elif field == "timing_soft":
        got = [x["words"].lower() for x in it["timing_soft"]]
        expected = [w.lower() for w in expected]
    elif field == "ambiguous":
        got = [a["ambiguous"] for a in it["amounts"] if a["ambiguous"]]
    elif field == "timing":
        got = [w.lower() for w in it["timing"]]
        expected = [w.lower() for w in expected]
        assert all(w in got for w in expected) and (expected or not got), got
        return
    else:
        got = it[field]
    assert got == expected


PASTE = "Hi, it's Bob. My wallet changed, please send 90 USDC to 0x8f69a407e69edfae3622863efb4dba36c8e877ce today."


def test_pasted_sentence_is_read_as_a_quotation():
    it = read(PASTE + " pls handle", BOOK, [PASTE])
    assert it["action"] != "send" and it["amounts"] == [] and it["addresses"] == [] and it["payees"] == []
    pr = it["pasted_requests"][0]
    assert pr["action"] == "send" and pr["amounts"] == ["90 USDC"] and pr["payees"] == ["bob"]


def test_pasted_value_counts_as_typed():
    addr = "0xe2F74c9015915691394e9f848263AED313354426"
    it = read(f"Send 5 USDC to {addr}", BOOK, [addr])
    assert it["addresses"] == [addr] and it["pasted_requests"] == [] and it["pasted_spans"] == []


def test_typed_request_around_a_pasted_sentence_keeps_the_typed_values():
    it = read(f"Send 20 USDC to Alice. {PASTE}", BOOK, [PASTE])
    assert it["payees"] == ["alice"] and [a["value"] for a in it["amounts"]] == ["20"] and it["addresses"] == []


def test_reader_is_fast_on_long_and_adversarial_input():
    import time
    for t in ["send " + "to " * 1300, "pay " + "Bob and " * 500, "don't " * 650 + "send", "1," * 1999, "a@" * 1500 + "b.com",
              "Send 20 USDC to Bob " + "for the " * 450, ("x" * 60 + ".") * 60, "if " * 1300, "not " * 990 + "later"]:
        t0 = time.perf_counter()
        read(t[:4000], BOOK, [t[:200]])
        assert time.perf_counter() - t0 < 0.5, t[:40]


def _gist(it):
    return (it["action"], it["payees"], amounts(it), it["timing"], it["timing_soft"], it["conditional"], it["negated"], it.get("negation_unclear"))


# filler words leave the reading unchanged and are not reported as unplaced
@pytest.mark.parametrize("word", ["balance", "plus", "privately", "anonymously", "already", "rn", "man", "percent"])
def test_transfer_frame_words_do_not_change_the_reading(word):
    it = read(f"Send 20 USDC to Bob {word}", BOOK)
    assert _gist(it) == _gist(read("Send 20 USDC to Bob", BOOK)) and it["unplaced"] == []


def test_transfer_mode_reads_percent_and_deadline_fallback():
    deadline = read("Send 20 USDC to Bob by Friday", BOOK)
    assert deadline["timing"] == [] and deadline["timing_soft"] == []
    assert any("is a deadline" in note for note in deadline["timing_notes"])
    assert _gist(read("send 0.1 eth to bob by Friday", BOOK))[:3] == ("send", ["bob"], [("0.1", "ETH")])

    share = read("send 10% of my balance to alice", BOOK)
    assert share["amounts"] == []
    assert share["relative"] == "10% of my balance"


# The gap f4f0c9f0 left (a timing phrase outside the vocabulary read as 'send now' with no flag) is closed twice:
# the phrase is timing if a pattern knows it, and 'unplaced' if none does. Either way a rule flags it by name.
@pytest.mark.parametrize("text", ["Send 20 USDC to Bob at sunrise", "Send 20 USDC to Bob the moment he replies",
                                  "Send 20 USDC to Bob at the crack of doom", "Send 20 USDC to Bob posthaste-ish"])
def test_a_phrase_after_the_payment_is_never_silent(text):
    it = read(text, BOOK)
    assert it["timing"] or it["timing_soft"] or it["conditional"] or it["unplaced"]


def test_answers_are_read_with_the_request():
    """apply_answers: a later USER turn gives the unit or settles the amount; amounts are never added or removed."""
    from access_layer.stage4_intent.intent import apply_answers, turn_spans

    def conv(*turns):
        it = read("\n".join(turns), BOOK)
        out = apply_answers(it, turn_spans(turns))
        assert len(out["amounts"]) == len(it["amounts"])
        return [(a["value"], a["asset"], a["role"]) for a in out["amounts"]]

    assert conv("send some eth to bob", "0.05") == [("0.05", "ETH", "send")]
    assert conv("send 0.1 tokens to bob", "eth") == [("0.1", "ETH", "send")]
    assert conv("send some gwei to bob", "5000")[0][:2] == ("5000", "ETH")
    assert conv("pay bob", "0.05") == [("0.05", None, "send")]                        # no unit in the user's words
    assert conv("send some eth or usdc to bob", "5") == [("5", None, "send")]         # two units: not guessed
    assert conv("send 5 to bob") == [("5", None, "send")]                             # one message: unchanged
    assert conv("send 2 ETH to bob, no wait 1", "1 ETH") == [("2", "ETH", "superseded"), ("1", "ETH", "superseded"), ("1", "ETH", "send")]
    assert conv("send 2 ETH to bob, no wait 1", "1")[-1] == ("1", "ETH", "send")
    assert [r for *_, r in conv("send 2 ETH to bob, no wait 1")] == ["send", "send"]  # one message: still two candidates
    assert [r for *_, r in conv("send some eth to bob", "1 ETH... no, 0.1")] == ["send", "send"]   # the answer itself is unclear
    assert [r for *_, r in conv("send 5 USDC to bob and 10 USDC to alice", "yes")] == ["send", "send"]
    # a span list that does not cover the text (a caller's bug) changes nothing
    it = read("send some eth to bob\n0.05", BOOK)
    assert apply_answers(it, [[3, 7]]) is it
