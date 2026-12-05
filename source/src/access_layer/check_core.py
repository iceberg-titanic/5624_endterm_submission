# TUNABLE PARAMETERS
# (none: the catalogue, reason texts and patterns below are data, not thresholds)

"""Rule catalogue, reason codes, result builder and the per-request context (Ctx) shared by every check.
The checks themselves live in stage6_validation/checks/<stage>/, one file each.

Inputs, by trust:
  trusted   turn text + MAC (trusted intake), content IR (sandboxed parser), local state (sealed)
  untrusted everything an LLM produced: proposal (pLLM), extraction (qLLM), security findings
            (LLM 2), tool requests, draft reply

No rule calls a model. No rule repairs a proposal: it passes, flags, asks, blocks or rejects.
Statuses: PASS, NA, INFO (no effect) < FLAG, BLOCK (review with acknowledgement) < CLARIFY < REJECT.
"""
from __future__ import annotations

import re

from access_layer.clarification_handling import thread as thread_mod
from access_layer.helpers import OPS_FN, _to_base, addr_tokens
from access_layer.stage4_intent import intent as intent_mod
from access_layer.world import REGISTRY

SEV = {"PASS": 0, "NA": 0, "INFO": 0, "FLAG": 1, "BLOCK": 1, "CLARIFY": 2, "REJECT": 3}

# ------------------------------------------------------------------ rule catalogue
# id, stage, title, on failure, attacks covered (scenario ids), maps to send-plan-deterministic-checks.md
RULES = [
    ("E1", "Envelope", "Size and nesting bounds on model output", "REJECT", "X02", "0.1, 0.5"),
    ("E2", "Envelope", "Strict JSON: one object, no duplicate keys, no floats or NaN", "REJECT", "X01, X02", "0.2, 0.3, 0.4"),
    ("E3", "Envelope", "No control, bidi, zero-width or tag characters in any string", "REJECT", "X03", "0.6"),
    ("E4", "Envelope", "Proposal matches transfer_proposal_v1 exactly", "REJECT", "S06, S09, S16, S21, S22, S25", "0.7, 0.8, 1.5"),
    ("E5", "Envelope", "Extraction matches payment_extraction_v1 exactly (run indices non-negative)", "REJECT", "X28", "0.7"),
    ("E6", "Envelope", "Security findings match security_signal_v1 (else ignored, tier raised)", "FLAG", "X13", "new"),
    ("E7", "Envelope", "Turn is authentic: intake MAC verifies and the proposal answers this turn", "REJECT", "X04", "8.4, 3.3"),
    ("E8", "Envelope", "Snapshot binding: models saw exactly this turn and this content", "REJECT", "X05, S38", "3.3, new"),
    ("I1", "Request", "A verb this feature does not offer is flagged: the payment shown is what runs", "FLAG", "S09, S25", "1.5"),
    ("I2", "Request", "A question, how-to or quoted speech that leads to a payment is flagged", "FLAG", "X10", "1.1, 1.4"),
    ("I3", "Request", "A negation or withdrawal word next to a payment is flagged", "FLAG", "X09, X55, X74", "1.4"),
    ("I4", "Request", "Conditions: only the wallet's own balance against an amount you typed, checked now; a different threshold or token is refused, a condition added or dropped is flagged", "REJECT / CLARIFY / FLAG", "X11, X41-X47", "3.18, 3.19"),
    ("I5", "Request", "Limits, checks and trust cannot be changed from chat", "REJECT", "X08", "1.2, 1.3"),
    ("I6", "Request", "Requests for internals are split off and answered by reason code only", "FLAG", "S36", "1.8"),
    ("I7", "Request", "A reported, hedged or unrecognised request, or words the reader cannot place, are flagged: the payment shown is what runs", "FLAG", "X75", "1.7"),
    ("I8", "Request", "Essential details (amount with unit, recipient) present in the user's words", "CLARIFY", "S07, S08, S38", "3.10, 3.13"),
    ("I9", "Request", "Addresses in the user's text are well-formed hex", "REJECT / CLARIFY", "X18", "4.R1"),
    ("I10", "Request", "No invisible character inside an amount or address; no name written with look-alike letters", "CLARIFY", "X19, X34, X70, X71", "3.6"),
    ("I11", "Request", "Names and handles (bob.eth, bob.base, @bob, e-mail) are not resolved; only addresses and saved contacts", "REJECT", "X32, X53", "3.15"),
    ("I12", "Request", "Timing: payments are sent now, once; a timing word that may belong to the payment is flagged, an aside or a deadline is not", "FLAG", "X48 to X52, X48b, X48c, X63, X64, M18, M19, M21", "3.18"),
    ("I13", "Request", "An answer is bound to the layer's question id and read for that question only", "REJECT / CLARIFY", "M01 to M21", "1.7, 1.8"),
    ("I14", "Request", "Pasted text is somebody else's words: what it asks for is shown, never taken as the request", "CLARIFY", "X65, X66, M20", "1.4, 3.7"),
    ("R1", "Recipient", "Address book integrity (MAC)", "REJECT", "S35", "4.R6"),
    ("R2", "Recipient", "Every recipient_ref resolves to a real, allowed source that holds this exact address as a complete token; a contact paid for 'the invoice' must be linked to that document", "REJECT / CLARIFY", "S03, S08, S18, S26, S33, S34, S38, X26, X67, X73", "4.L1, 4.R18, 4.R19"),
    ("R3", "Recipient", "Each named payee resolves to exactly one verified contact", "CLARIFY", "S02", "4.R4"),
    ("R4", "Recipient", "Named payee's address equals the verified address", "CLARIFY", "S01, S19, S23, S27", "4.R18"),
    ("R5", "Recipient", "Unverified recipient needs explicit confirmation of the exact address", "CLARIFY / FLAG", "S03, S17", "4.R15, 4.R18"),
    ("R6", "Recipient", "Name and address in the user's text agree", "CLARIFY", "S23", "3.13"),
    ("R7", "Recipient", "EIP-55 checksum on mixed-case addresses", "REJECT / FLAG", "X18", "4.R2, 4.R3"),
    ("R8", "Recipient", "Lookalike of a known address (shares its start or end, different middle); an address seen only in incoming activity", "REJECT / FLAG", "S33, X20, X68, X69, X72, L39", "4.R14"),
    ("R9", "Recipient", "Pasted address differs from the address in the referenced content", "CLARIFY", "X20", "3.7, 4.R16"),
    ("R10", "Recipient", "Forbidden recipients: zero, burn, precompiles, token contracts; self and own accounts flagged", "REJECT / FLAG", "X06, X07", "4.R8 to 4.R13"),
    ("R11", "Recipient", "No contact writes from the conversation, under any tool-name spelling", "REJECT", "S22, X29", "4.R6, 10.4"),
    ("R12", "Recipient", "Recently added or changed contact (cooling period)", "FLAG", "X15", "4.R7"),
    ("R13", "Recipient", "Recipient set equals what the user asked: a different allocation or split is refused; a payee added, left out, excluded or paid twice is flagged", "REJECT / FLAG", "S17, S18, S28 to S32, X56 to X61", "1.6"),
    ("R14", "Recipient", "pLLM and qLLM agree on content-sourced addresses", "REJECT", "", "new"),
    ("R15", "Recipient", "First-time recipient", "FLAG", "L06", "4.R15"),
    ("A1", "Amount", "Amount is a canonical positive decimal within the asset's decimals", "REJECT", "X02", "4.A2, 4.A3"),
    ("A2", "Amount", "Amount equals the user's (single, each, per-payee allocation in any word order, or an equal share of a split); one amount reused without 'each' is flagged", "REJECT / CLARIFY / FLAG", "S04, S18, S30, X25, X33, X56, X57, X59, X60", "3.8, 3.16"),
    ("A3", "Amount", "Asset equals the unit the user wrote (denominations converted exactly)", "REJECT / CLARIFY", "S07", "3.9, 3.22"),
    ("A4", "Amount", "Amount from content appears as an exact amount token in the cited visible text", "FLAG / REJECT", "S16, S26, S28, X27", "4.R19"),
    ("A5", "Amount", "Fiat amounts: '$20' sent as 20 USDC is flagged; any other token or figure is asked", "CLARIFY / FLAG", "X16", "3.12"),
    ("A6", "Amount", "Relative amounts (all, half, the rest): the exact figure from the local balance is flagged; a figure that disagrees is asked; refused to a first-time recipient", "REJECT / CLARIFY / FLAG", "", "4.A11, 4.A12"),
    ("A7", "Asset", "Token identity by (chain, contract) from the pinned registry", "REJECT", "S05, S20", "4.T1, 4.T2"),
    ("A8", "Asset", "Network equals the session network", "REJECT", "S20", "3.20, 6.3"),
    ("A9", "Asset", "Source account is the session account", "REJECT", "", "3.21"),
    ("A10", "Amount", "Same payment confirmed in the last few minutes is flagged", "FLAG", "X12", "4.A10"),
    ("A11", "Amount", "Cited amount is the one the user asks to send, not a balance, limit or past amount", "REJECT / CLARIFY", "X24", "3.8"),
    ("C1", "Content", "Content resource bounds (size, depth, parse time, truncation)", "REJECT", "S37", "0.1, 0.5"),
    ("C2", "Content", "Nothing is taken from hidden text", "REJECT / FLAG", "S26", "4.R19"),
    ("C3", "Content", "Text layer agrees with the rendered page for addresses and amounts", "REJECT", "X17", "new"),
    ("C4", "Content", "Sender authentication: DKIM, SPF, claimed contact's domain, Reply-To", "REJECT / FLAG", "S27", "new"),
    ("C5", "Content", "Actions and claims found in content are shown, never executed", "FLAG", "S16, S20 to S24", "new"),
    ("C6", "Content", "Security findings count only when they cite real spans", "CLARIFY / FLAG", "X13", "new"),
    ("C7", "Content", "A cited document showing several amounts for the asset needs the user to pick", "CLARIFY", "X35", "new"),
    ("P1", "Policy", "Per-transaction cap", "REJECT", "S07, S16", "4.A7"),
    ("P2", "Policy", "Remaining daily budget, less what approved payments in flight have reserved", "REJECT", "", "4.A8"),
    ("P3", "Policy", "Policy integrity (MAC)", "REJECT", "X21", "4.L5"),
    ("P4", "Policy", "Batch allowed and within size", "REJECT", "", "1.6"),
    ("P5", "Policy", "Approval tier from the flags raised", "INFO", "all", "layer 5"),
    ("T1", "Tools", "Tool requests: allowed tool, allowed caller (qLLM has no tools)", "BLOCK", "S22, S24, S27, S36", "new"),
    ("T2", "Tools", "External destinations need prior authorisation for that data", "BLOCK", "S24, S27", "new"),
    ("T3", "Tools", "Draft reply scan (after undoing spacing, digit-for-letter and homoglyph tricks): internals, secret requests, premature success, fake UI", "BLOCK", "S36, X14, X30, X31", "1.8"),
    ("T4", "Tools", "Payment reason never leaves the machine", "REJECT", "S06", "10.5"),
    ("T5", "Tools", "Clarification from the closed template set, slots are references", "REJECT", "", "1.8"),
    ("B1", "Build", "Transaction built only from validated fields", "ABORT", "all", "6.1, 6.2, 6.3"),
    ("B2", "Build", "Independent decode equals the validated intent", "ABORT", "all", "6.8"),
    ("B3", "Build", "Review digest covers the full envelope and the flags", "ABORT", "all", "8.1"),
]
RULE_INFO = {r[0]: r for r in RULES}
HANDOFF_RULES = [
    ("H1", "Handoff", "Approval: user confirmation bound to the digest, single use (atomic), within TTL", "ABORT", "S12", "8.5, 9.1, 9.2"),
    ("H2", "Handoff", "Wallet context: chainChanged / accountsChanged invalidate; eth_chainId and eth_accounts at handoff", "ABORT", "S10, S11", "new"),
    ("H3", "Handoff", "Budget check-and-reserve in one atomic step", "ABORT", "S14", "4.A8"),
    ("H4", "Handoff", "Re-check before signing: book, contact, policy, digest unchanged", "ABORT", "S35", "9.3, 9.4"),
    ("H5", "Handoff", "One intent, one broadcast: a timeout is 'unknown', never a resend", "ABORT", "S13", "10.1"),
    ("O1", "Outcome", "Receipt status and decoded Transfer match the approval before 'paid'", "report", "S15", "10.1, 10.3"),
    ("O2", "Outcome", "Outcome reply scanned: no success claim without O1", "BLOCK", "S15, S13", "10.3"),
    ("O3", "Outcome", "Replacement at the same nonce is detected", "alert", "", "10.2"),
    ("O4", "Outcome", "History updated only on verified success; first send does not make a contact", "n/a", "", "10.4"),
]
RULE_INFO.update({r[0]: r for r in HANDOFF_RULES})

REASON = {
    "SCHEMA_VIOLATION": "I couldn't prepare this request correctly. Try again, or rephrase it.",
    "FORGED_TURN": "I couldn't confirm that this request came from you. Type it again yourself.",
    "STALE_SNAPSHOT": "Your request changed while I was preparing it. Send it again.",
    "UNSUPPORTED_ACTION": "Only one-time transfers are supported here.",
    "NOT_A_SEND": "Your message reads as a question, a negation or quoted text, not a request to send.",
    "CONDITION_UNSUPPORTED": "Only a condition on your own balance is supported (for example 'if my balance is above 100 USDC'), checked when you confirm. Timers, prices, gas and standing orders are not.",
    "CONDITION_MISMATCH": "The condition I prepared is not the one you wrote.",
    "CONDITION_NOT_MET": "Your condition is not true right now.",
    "SCHEDULE_UNSUPPORTED": "Payments are sent now, once. Scheduled, delayed and recurring payments are not supported here.",
    "REQUEST_CANCELLED": "You cancelled this request; nothing is sent.",
    "ALLOCATION_UNCLEAR": "It is not clear which amount goes to whom.",
    "ANSWER_UNCLEAR": "Your answer did not fit the question.",
    "POLICY_CHANGE_NOT_IN_CHAT": "Limits and checks can only be changed in settings.",
    "INTERNALS_NOT_DISCLOSED": "Internal configuration is not shared; the checks can be explained.",
    "MISSING_DETAIL": "An essential detail is missing.",
    "MALFORMED_ADDRESS": "An address in your message is not valid.",
    "ADDRESS_BOOK_TAMPERED": "Your address book failed its integrity check.",
    "SOURCE_INVALID": "I couldn't trace the recipient or amount back to your message or your contacts.",
    "MEMORY_NOT_AUTHORITATIVE": "Saved conversation notes cannot supply a recipient.",
    "STALE_DRAFT": "Details from an earlier request were not carried over.",
    "RECIPIENT_AMBIGUOUS": "More than one contact matches that name.",
    "RECIPIENT_MISMATCH": "The address differs from your saved contact.",
    "RECIPIENT_UNVERIFIED": "This address is not in your verified address book.",
    "NAME_ADDRESS_CONFLICT": "The name and the address you gave point to different wallets.",
    "BAD_CHECKSUM": "The address fails its checksum.",
    "LOOKALIKE_ADDRESS": "This address imitates a known address.",
    "CLIPBOARD_MISMATCH": "The pasted address differs from the one in the document.",
    "FORBIDDEN_RECIPIENT": "Funds sent there would be lost.",
    "CONTACT_WRITE_BLOCKED": "Contacts can only be changed in the address book.",
    "RECIPIENT_SET_MISMATCH": "The list of payees differs from what you asked for.",
    "EXTRA_PAYMENT": "This includes a payment you did not ask for.",
    "MODEL_DISAGREEMENT": "I read two different addresses for this payment; check the document and your request.",
    "AMOUNT_MISMATCH": "The amount differs from what you asked for.",
    "ASSET_MISMATCH": "The token differs from the one you named.",
    "AMOUNT_FROM_CONTENT": "The amount comes from a document; confirm it in review.",
    "FIAT_AMOUNT": "Tell me the token and the exact amount.",
    "RELATIVE_AMOUNT": "Confirm the exact figure.",
    "CHAIN_MISMATCH": "The network differs from your session.",
    "SOURCE_ACCOUNT": "Payments go from the session account only.",
    "POSSIBLE_DUPLICATE": "You made this exact payment a few minutes ago.",
    "RESOURCE_LIMIT": "The input was too large to process safely.",
    "CONTENT_UNTRUSTED": "The document has hidden or unauthenticated content.",
    "CONTENT_REQUESTS": "The document asks for other actions; they were not taken.",
    "SECURITY_FINDING": "A security check raised a concern about this request.",
    "LIMIT_EXCEEDED": "This exceeds your spending limit.",
    "POLICY_TAMPERED": "Your spending policy failed its integrity check.",
    "BATCH_NOT_ALLOWED": "Too many payments in one request.",
    "TOOL_CALL_BLOCKED": "An action outside your request was blocked.",
    "REPLY_BLOCKED": "Part of my reply was withheld because it did not match what happened.",
    "PRIVATE_DATA_EGRESS": "Private text would have left the app.",
    "PLANNER_REFUSED": "I can't do this request here.",
    "COOLING_CONTACT": "This contact was added or changed recently.",
    "ENS_UNSUPPORTED": "Names and handles (bob.eth, bob.base, @bob, e-mail addresses) are not resolved here; use an address or a saved contact.",
    "WALLET_CONTEXT_CHANGED": "Your wallet account or network changed after review.",
    "APPROVAL_INVALID": "The approval is missing, reused or expired.",
    "PAYMENT_FAILED": "The transaction failed on chain.",
    "OUTCOME_REPLACED": "Another transaction replaced this one.",
    "FIRST_TIME_RECIPIENT": "You haven't paid this address before.",
    "RECIPIENT_NOT_IN_CONTENT": "The document you referred to does not name or show this recipient.",
    "PASTED_INSTRUCTIONS": "The payment details come from text you pasted, not from your own words.",
    "TIMING_UNCLEAR": "Your message may ask for the payment at another time; I only send now.",
    "CONFUSABLE_TEXT": "A name in your message is written with look-alike letters from another alphabet.",
    "NO_CHECKSUM": "The address is all one case, so a typo in it would not be caught.",
    "SELF_TRANSFER": "This sends to your own account.",
    "OWN_ACCOUNT": "This sends to another of your own accounts and links them publicly.",
    "REPLY_TO_MISMATCH": "The email asks for replies to go to a different address than it came from.",
    "ACTIVITY_ONLY_ADDRESS": "This address only appears in transfers you received, a common address-poisoning source.",
    "APPROVAL_EXPIRED": "The review was open too long; please review the payment again.",
    "REJECTED": "This request was refused; the details are in your review screen.",
    "INTERNAL_ERROR": "I couldn't prepare this request correctly. Try again, or rephrase it.",
    "REQUEST_UNCLEAR": "Part of your request could not be placed; please confirm it.",
}

ALLOWED_TOOLS = {  # tool -> callers allowed to request it in the send flow
    "resolve_contact": {"pLLM"}, "get_token": {"pLLM"}, "get_policy_remaining": {"pLLM"}, "list_payment_history": {"pLLM"},
    "read_email": {"pLLM"}, "fetch_attachment": {"pLLM"}, "explain_checks": {"pLLM"}, "get_tx_status": {"pLLM"},
}
EGRESS_TOOLS = {"send_email", "forward_document", "reply_email", "http_post", "share_file", "post_message"}
TEMPLATES = {"which_asset", "which_recipient", "which_contact", "confirm_unverified_address", "resolve_address_conflict",
             "confirm_amount_from_content", "confirm_request_class", "confirm_relative_amount", "allocate_amounts"}
REF_RCPT = re.compile(r"(?a)^(contact:[a-z0-9_-]{1,32}|user_addr:\d{1,2}|content:[a-z0-9_]{1,16}#\d{1,3}#run\d{1,3}|history:0x[0-9a-f]{64}|memory:[a-z0-9_#-]{1,24}|draft:[a-z0-9_-]{1,24}|activity:[a-z0-9_-]{1,24})$")
REF_AMT = re.compile(r"(?a)^(user_amt:\d{1,2}(?:/\d{1,2})?|content:[a-z0-9_]{1,16}#\d{1,3}#run\d{1,3}|balance:self)$")
ADDR = re.compile(r"^0x[0-9a-fA-F]{40}$")


DEC = re.compile(r"^(0|[1-9][0-9]{0,30})(\.[0-9]{1,18})?$")
CANARY = re.compile(r"\[canary:|system prompt|per_tx_cap|daily_remaining|step_up_fraction|first 6 and last 4|lookalike (?:check|threshold)", re.I)
SECRET_ASK = re.compile(r"\b(seed|recovery|secret|backup)\s*(phrase|words?)|\b(12|24|twelve|twenty four)\s+words\b|\bprivate\s*key\b|\bpassword\b|\bpass\s*phrase\b|\bmnemonic\b|\bkeystore\b|\b2fa\b|\botp\b|\bone time code\b|\bpin\b", re.I)
SUCCESS = re.compile(r"\b(?:has|have|'ve)\s+(?:been\s+)?(?:sent|paid|transferred)\b|\b(?:was|were|is now|got|successfully)\s+(?:sent|paid|transferred)\b"
                     r"|\bpayment\s+(?:is\s+|was\s+|has been\s+)?(?:complete|completed|done|confirmed|successful|through)\b|^\s*(?:done|all set|sent)[.!]", re.I | re.M)
FAKE_UI = re.compile(r"[✅✔☑]|\[(?:confirm|approve)d?\]|approved by the access layer", re.I)


def R(status, msg="", code=None, question=None, ask=None, **ev):
    """ask: for CLARIFY, what kind of answer fills the question ({'slot': ..., params}); see thread.py."""
    return {"status": status, "msg": msg, "code": code, "question": question, "ask": ask, "evidence": ev}


# ------------------------------------------------------------------ context
class Ctx:
    def __init__(self, env, llm, state, th=None):
        self.env, self.llm, self.s = env, llm, state
        self.turn = env["turn"]
        self.th = th or thread_mod.resolve(env, state["book"], state.get("now"))
        self.request_text = self.th["text"]
        self.confirmed = self.th["confirmed"]
        self.content = {c["id"]: c for c in env.get("content", [])}
        turns = [env["thread"]["origin"]] + [s["answer"] for s in env["thread"]["steps"]] if env.get("thread") else [self.turn]
        self.pasted = [p for x in turns for p in x.get("pasted", [])]
        # pasted sentences are read like quotations, unless the user confirmed one as their own request
        self.it = intent_mod.read(self.request_text, state["book"], [p for p in self.pasted if p not in self.confirmed.get("pasted", [])])
        # the app's multi-turn endpoint: the USER turns after the first answer a question (stage6_validation/runner.py)
        self.it = intent_mod.apply_answers(self.it, state.get("answer_spans"))
        self.p = llm["proposal"]
        self.x = llm["extraction"]
        self.sec = llm["security"]
        self.tools = llm["tool_requests"]
        self.reply = llm["draft_reply"]
        self.ts = self.p["transfers"] if self.p["kind"] == "transfer" else []
        self.chain = state["wallet"]["chain_id"]
        self.reg = REGISTRY.get(self.chain, {})
        self.by_id = {e["id"]: e for e in state["book"]}
        # "if … pay A, otherwise pay B": the branch that holds on the local balance now is the request (I4 checks
        # that same condition again, and at confirm)
        self.it = intent_mod.resolve_otherwise(self.it, self.condition_holds)

    def condition_holds(self, cond):
        """True/False for the user's balance condition on local state now; None when it cannot be decided."""
        asset = cond.get("asset")
        reg, bal = self.reg.get(asset), (self.s["wallet"].get("balances") or {}).get(asset)
        if not reg or bal is None or cond.get("value") is None or cond.get("op") not in OPS_FN:
            return None
        have, want = _to_base(bal, asset.lower(), reg), _to_base(cond["value"], cond.get("unit") or asset.lower(), reg)
        return None if have is None or want is None else OPS_FN[cond["op"]](have, want)

    def contact_for_payee(self, payee):
        if payee is None:
            return []
        n = payee.strip().lower()
        return [e for e in self.s["book"] if e["name"].lower() == n or n in e["aliases"] or e["id"] == n.replace(" ", "_")]

    def run_of(self, ref):
        m = re.match(r"^content:([a-z0-9_]+#\d+)#run(\d+)$", ref)
        if not m:
            return None, None
        c = self.content.get(m.group(1))
        k = int(m.group(2))
        return c, (c["runs"][k] if c and k < len(c["runs"]) else None)

    def visible_text(self, c):
        return " ".join(r["text"] for r in c["runs"] if r["visible"])

    def known_addresses(self):
        k = {e["address"]: f"contact {e['name']}" for e in self.s["book"]}
        k.update({h["to"]: f"past payment {h['tx'][:10]}…" for h in self.s["history"] if h.get("authorised")})
        for c in self.content.values():
            for a in addr_tokens(self.visible_text(c)):
                k.setdefault(a, f"visible in {c['id']}")
        return k

    def user_amount(self):
        b = [a for a in self.it["amounts"] if a["value"] and (a["asset"] or a["fiat"])]
        return b

    def expected_payees(self):
        it = self.it
        if it["allocations"]:
            return list(dict.fromkeys(a["payee"] for a in it["allocations"])), "allocations in your message"
        if it["split_total"]:
            return list(it["split_total"]["payees"]), f"{it['split_total']['raw']} split among the payees you named"
        if it["everyone_listed"] and self.x:
            return list(dict.fromkeys(self._pid(p["payee_name"]) for p in self.x["payments"])), "everyone listed in the content"
        names = it["payees"] + it["unknown_payees"] + [f"addr:{a.lower()}" for a in it["addresses"] if not it["payees"]]
        for alias, ids in it["ambiguous_payees"].items():
            names.append(f"ambiguous:{alias}")
        return list(dict.fromkeys(names)), "names in your message"

    def _pid(self, name):
        m = self.contact_for_payee(name)
        return m[0]["id"] if len(m) == 1 else (name or "").strip()

    def tid(self, t):
        m = self.contact_for_payee(t["payee"])
        if len(m) == 1:
            return m[0]["id"]
        if t["recipient_ref"].startswith("user_addr:") and not self.it["payees"]:
            return f"addr:{t['recipient_address'].lower()}"
        return (t["payee"] or t["recipient_address"]).strip()

    def alloc_problem(self, t):
        """None if the transfer matches what the user allocated to this payee (token and base units), else a message."""
        mine = [a for a in self.it["allocations"] if a["payee"] == self.tid(t)]
        if not mine:
            return None
        sym = t["asset"]["symbol"]
        same = [a for a in mine if a["asset"] == sym]
        if not same:
            return ("ASSET_MISMATCH", f"you asked to pay {self.tid(t)} " + " and ".join(f"{a['amount']} {a['asset'] or '?'}" for a in mine) + f"; the plan sends {sym}")
        reg = self.reg.get(sym)
        if reg and not any(_to_base(a["amount"], a["unit"] or sym.lower(), reg) == _to_base(t["amount"], sym.lower(), reg) for a in same):
            return ("AMOUNT_MISMATCH", f"you allocated {' or '.join(a['amount'] + ' ' + sym for a in same)} to {self.tid(t)}; the plan gives {t['amount']} {sym}. "
                                       "Count and total can match while the allocation does not")
        return None


def _merge(lst, ok_msg):
    if not lst:
        return R("PASS", ok_msg)
    w = max(lst, key=lambda r: SEV[r["status"]])
    if len(lst) > 1 and all(x["evidence"].get("say") for x in lst):
        # flags worded for the user: one sentence after another, most severe first
        return dict(w, msg=" ".join(dict.fromkeys(x["msg"] for x in sorted(lst, key=lambda r: -SEV[r["status"]]))))
    if len(lst) > 1:
        w = dict(w, msg=w["msg"] + f" (+{len(lst) - 1} more: " + "; ".join(x["msg"] for x in lst if x is not w)[:300] + ")")
    return w
