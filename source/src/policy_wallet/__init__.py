"""PolicyWallet integration (from the pv branch): on-chain spending limits, private-vault payments, freeze.

Single process. Signer side (imports no other Iceberg package except approval.models):
    config, keystore, abi, rpc, signer_policy, note, signer, profiles (set up from the Admin panel; no CLI)
Agent side: agent (PolicyWalletAccount: PREPARES, never signs), flow (graph nodes: approval interrupt, then the
UI calls SessionSigner.approve_and_send with the password), plans (code-built plans, imports only core),
specs (tool names, pure data). Setup and design: README.md in this folder.
"""
