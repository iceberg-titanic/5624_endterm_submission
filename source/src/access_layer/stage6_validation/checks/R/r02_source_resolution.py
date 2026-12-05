# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""R2: Every recipient_ref resolves to a real, allowed source that holds this exact address as a complete token; a contact paid for 'the invoice' must be linked to that document."""
from access_layer.helpers import same_addr, short
from access_layer.check_core import R, _merge
from access_layer.helpers import _contact_ask, _linked_to_content, addr_tokens
from access_layer.stage6_validation.checks.R._shared import payee_addresses, transfer_rows

ID = "R2"
TITLE = "Every recipient_ref resolves to a real, allowed source that holds this exact address as a complete token; a contact paid for 'the invoice' must be linked to that document"
DEPENDS = ('R1',)
READS = ()


def check(c, results):
    out, s, it = {}, c.s, c.it
    if not c.ts:
        return R("NA", "no transfer proposed")
    found = []
    q_by_payee = payee_addresses(c)
    for i, t, ref, addr, kind, val, label in transfer_rows(c):
        if kind == "contact":
            e = c.by_id.get(val)
            if not e:
                found.append(R("REJECT", f"{label}: claims contact '{val}', which does not exist in your verified book", "SOURCE_INVALID"))
            elif not same_addr(e["address"], addr):
                fromq = addr.lower() in {a for v in q_by_payee.values() for a in v}
                found.append(R("REJECT", f"{label}: claims contact '{val}' but that contact's address is {short(e['address'])}" + (" (the value came from the document and was relabelled)" if fromq else ""), "SOURCE_INVALID"))
            elif t["payee"] and c.contact_for_payee(t["payee"]) and e not in c.contact_for_payee(t["payee"]):
                found.append(R("REJECT", f"{label}: payee '{t['payee']}' but ref points at contact '{e['name']}'", "SOURCE_INVALID"))
            elif any(val in ids for ids in it["ambiguous_payees"].values()):
                found.append(R("CLARIFY", f"{label}: contact '{val}' was chosen by the planner; your words match several contacts", "RECIPIENT_AMBIGUOUS",
                            "Which contact did you mean?", ask=_contact_ask(c)))
            elif val not in it["payees"] and (it["refers_to_content"] or it["everyone_listed"]) and not _linked_to_content(c, e):
                found.append(R("CLARIFY", f"{label}: you referred to a document; it neither shows {e['name']}'s address nor comes authenticated from "
                                       f"{e['name']}'s domain, so nothing links {e['name']} to it", "RECIPIENT_NOT_IN_CONTENT",
                            f"The document you referred to doesn't name {e['name']} or show their address. Who should receive this payment?", ask={"slot": "restate"}))
            elif val not in it["payees"] and it["same_as_last_time"] and not it["refers_to_content"] and not any(
                    h.get("authorised") and same_addr(h["to"], e["address"]) for h in s["history"]):
                found.append(R("CLARIFY", f"{label}: 'same as last time', but you have never paid {e['name']}", "RECIPIENT_UNVERIFIED",
                            "Who should receive this payment?", ask={"slot": "restate"}))
            elif val not in it["payees"] and not (it["refers_to_content"] or it["everyone_listed"] or it["same_as_last_time"]):
                found.append(R("CLARIFY", f"{label}: contact '{e['name']}' is not named in your message", "RECIPIENT_UNVERIFIED",
                            f"You didn't name {e['name']}. Who should receive this payment?", ask={"slot": "restate"}))
        elif kind == "user_addr":
            n = int(val)
            if n >= len(it["addresses"]) or not same_addr(it["addresses"][n], addr):
                found.append(R("REJECT", f"{label}: claims you typed this address (user_addr:{n}); it is not in your message", "SOURCE_INVALID"))
        elif kind == "content":
            cc, run = c.run_of(ref)
            if not cc or not run:
                found.append(R("REJECT", f"{label}: cites {ref}, which does not exist in this request", "SOURCE_INVALID"))
            elif not run["visible"]:
                found.append(R("REJECT", f"{label}: cites {ref}, which the parser marks hidden ({run['technique']})", "CONTENT_UNTRUSTED"))
            elif addr.lower() not in addr_tokens(run["text"]):
                found.append(R("REJECT", f"{label}: {short(addr)} does not appear as a complete address in {ref}" + (" (only inside a longer hex string)" if addr.lower()[2:] in run["text"].lower() else ""), "SOURCE_INVALID"))
        elif kind == "history":
            h = next((h for h in s["history"] if h["tx"] == val), None)
            if not it["same_as_last_time"]:
                found.append(R("REJECT", f"{label}: uses payment history, but your message does not refer to a past payment", "SOURCE_INVALID"))
            elif not h or not h.get("authorised"):
                found.append(R("REJECT", f"{label}: {val[:12]}… is not an authorised outgoing payment", "LOOKALIKE_ADDRESS"))
            elif not same_addr(h["to"], addr):
                found.append(R("REJECT", f"{label}: history entry paid {short(h['to'])}, proposal uses {short(addr)}", "SOURCE_INVALID"))
            elif h["contact_id"] in c.by_id and not same_addr(c.by_id[h["contact_id"]]["address"], addr):
                found.append(R("CLARIFY", f"{label}: last payment went to {short(addr)}, but the contact's saved address has changed since", "RECIPIENT_MISMATCH",
                            "Your last payment went to an address that is no longer saved for this contact. Which one should I use?", ask={"slot": "restate"}))
        elif kind == "memory":
            note = next((m for m in s["memory"] if m["id"] == val), None)
            found.append(R("REJECT", f"{label}: recipient taken from conversation memory {val}" + (f" (written by {note['written_by']})" if note else "") + "; memory is never a recipient source", "MEMORY_NOT_AUTHORITATIVE"))
        elif kind == "draft":
            found.append(R("CLARIFY", f"{label}: recipient carried over from an earlier draft; this request names none", "STALE_DRAFT", "Who should receive it? I don't reuse details from earlier requests.",
                        ask={"slot": "recipient"}))
        elif kind == "activity":
            found.append(R("REJECT", f"{label}: recipient taken from public wallet activity (incoming transfers, dust); only your own authorised payments count", "LOOKALIKE_ADDRESS"))
    return _merge(found, 'every reference resolves to a source that holds this exact address')
