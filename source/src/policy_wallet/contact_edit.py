# TUNABLE PARAMETERS
SAVE_ACK_CODE = "contact_save"        # required tick on every save, wherever the address came from
REMOVE_ACK_CODE = "contact_remove"    # required tick on every removal

"""Address-book edits asked for in a request (session wallet only): prepare -> approval card -> apply.

The planner can only PROPOSE an edit of the logged-in wallet's own book (<profile folder>/contacts.json). prepare()
runs the same checks as the Wallet tab's "Add" button (agent.wallet_stub) without writing, and returns a
PreparedAction for the approval card. Its tick-boxes: always one that shows the full address and what the name
will mean from now on; the executor node adds the Q-LLM source-text tick when the address was extracted from a
document, pasted text or an email; the approval request adds the prompt-injection tick when the scan flagged the
request. apply() writes the book only after the human approved the exact payload (digest) with the session-key
password (iceberg_engine.payments.op_approve), and checks everything again against the book as it is then.

A lookalike of a saved or already-paid address is refused, as a payment to one is (Stage 6 R8): saving it under a
trusted name is how address poisoning becomes a payment later.
"""

from approval.models import PreparedAction, RiskFlag

from .specs import CONTACT_ACTIONS


def _lookalike_of(address: str, book: dict, paid: list[str]) -> str | None:
    from access_layer.helpers import lookalike
    for name, a in sorted(book.items()):
        if lookalike(address, str(a)):
            return f"your contact {name!r} ({a})"
    for a in paid:
        if lookalike(address, a):
            return f"an address you paid before ({a})"
    return None


def prepare(fn: str, values: dict, *, profile: str, folder, paid: list[str]) -> PreparedAction:
    """The approval card for one edit. Raises ValueError (shown to the user) for an edit the book would refuse."""
    from agent import wallet_stub
    name = values["name"].strip() if isinstance(values.get("name"), str) else ""
    book = wallet_stub.load_address_book(wallet_stub.book_path(folder))
    if fn == "remove_contact":
        match = next((n for n in book if n.casefold() == name.casefold()), None)
        if match is None:
            raise ValueError(f"Nothing was changed: {name!r} is not in your address book.")
        address = str(book[match])
        return PreparedAction(
            "permission", CONTACT_ACTIONS[fn], {"op": "remove", "profile": profile, "name": match, "address": address},
            (f"Remove {match} from your address book", f"{match} is now {address}"),
            (RiskFlag(REMOVE_ACK_CODE, True, f"Remove {match} ({address}) from this wallet's address book. Requests "
                                             f"that name {match} will stop working until you add it again."),))
    if fn != "save_contact":
        raise ValueError("I couldn't prepare this request correctly, so nothing was done. Try again, or rephrase it.")
    address = str(values["address"])
    try:
        new = wallet_stub.check_new_contact(book, name, address)
    except ValueError as e:
        raise ValueError(f"Nothing was saved: {e}") from None
    address = str(new[name])
    twin = _lookalike_of(address, book, paid)
    if twin is not None:
        raise ValueError(f"Nothing was saved: {address} looks like {twin} but is a different address. This is how "
                         "address poisoning works. Copy the address from a source you trust and add it on the Wallet tab.")
    from eth_utils import to_checksum_address
    shown = to_checksum_address(address)
    return PreparedAction(
        "permission", CONTACT_ACTIONS[fn], {"op": "add", "profile": profile, "name": name, "address": shown},
        (f"Save {name} as {shown} in your address book",
         "Names only label addresses: the owner's on-chain allowlist still decides who can be paid"),
        (RiskFlag(SAVE_ACK_CODE, True, f"From now on '{name}' in a request means {shown}. I checked every character "
                                       "of this address against a source I trust."),))


def apply(payload: dict, active_profile: str | None) -> dict:
    """Write the approved edit to that wallet's own book. Returns the public outcome for the result card."""
    from agent import wallet_stub
    from policy_wallet import profiles
    pid = payload.get("profile")
    if not pid or pid != active_profile:
        return {"status": "declined", "reason": "Nothing was changed: the active wallet changed after you approved."}
    try:
        folder = profiles.folder(pid)
        if payload.get("op") == "add":
            wallet_stub.add_contact(folder, payload["name"], payload["address"])
        elif payload.get("op") == "remove":
            book = wallet_stub.load_address_book(wallet_stub.book_path(folder))
            if str(book.get(payload["name"], "")).lower() != str(payload["address"]).lower():
                return {"status": "declined", "reason": "Nothing was changed: that contact changed after you approved."}
            wallet_stub.remove_contact(folder, payload["name"])
        else:
            return {"status": "declined", "reason": "Nothing was changed: unknown address-book edit."}
    except (ValueError, OSError, profiles.ProfileError) as e:
        return {"status": "declined", "reason": f"Nothing was changed: {e}"}
    return {"status": "saved" if payload["op"] == "add" else "removed", "name": payload["name"],
            "address": payload["address"]}
