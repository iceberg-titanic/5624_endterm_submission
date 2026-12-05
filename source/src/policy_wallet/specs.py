"""PolicyWallet tool names and arguments for the executor. Pure data: imports nothing.

These tools are NOT in the P-LLM schema. They run only from plans built by code (policy_wallet.plans.policy_plan)
out of the user's own words, and the executor refuses them in any other plan.
"""

# TUNABLE PARAMETERS
PW_TOOL_ARGS = {
    "private_send": ("to", "amount"),   # to: contact NAME (the signer maps it to a pv1 address); amount: one note
    "freeze_wallet": (),
    "get_wallet_limits": (),
}
PW_WRITE_TOOLS = frozenset({"private_send", "freeze_wallet"})
# Session address-book edits (kb/contacts.policy_wallet.md). Unlike the tools above these ARE planner tools; each
# becomes an approval card (policy_wallet.contact_edit) and nothing is written before the human approves it.
CONTACT_TOOL_ARGS = {
    "save_contact": ("name", "address"),
    "remove_contact": ("name",),
}
CONTACT_ACTIONS = {"save_contact": "policy_wallet_save_contact", "remove_contact": "policy_wallet_remove_contact"}
