# Validation checks of the transfer graph (v3_agent)

One row per check, grouped by stage folder (`checks/<stage>/<id>_<name>.py`). Each file is one check and declares `ID`, `TITLE`, `DEPENDS`, `READS` at its top. The envelope stage E1-E8 runs before the graph; see Stage E below (`checks/E/`).

**Semantics.** Verdicts are v2's (ALLOW/FLAG/CLARIFY/REJECT). `Depends on` = if that check ended CLARIFY or REJECT, this check is not evaluated and shows NA ('not evaluated: X must be resolved first'); FLAG/BLOCK/INFO/PASS/NA never skip anything, and a skipped node does not itself skip its dependents. `Reads` = ordering only, never skips. Switch: `dag.models.SKIP_DEPENDENTS`.

**Why only these edges.** Edges were added only where the full 1183-case corpus gives identical verdict, tier, tier reasons, reason codes, questions, reply, review digest and transactions to v2 (`tests/golden_master`, relaxed test). Edges that looked logical but changed a decision, and so are not declared: R2->R4, R2->R5, R2->R15, I11->R2, and R2->R7/R8 (skipping R7/R8 under an R2 rejection dropped BAD_CHECKSUM and LOOKALIKE_ADDRESS from the reason codes and changed the reply). Review any new edge against both golden-master modes before adding it.

## Stage E: Envelope (runs before the graph)

Checks whether the model output can be read at all. It runs before the context exists, so it is not in the graph: `checks/E/__init__.py::run_envelope` runs E1-E8 in file order. E1-E3 report on one strict-parse attempt; a parse failure stops after E3 and a schema failure stops after E4, so later E rows are absent in those cases (as in v2).

| ID | Check | Depends on | Reads |
|---|---|---|---|
| E1 | Size and nesting bounds on model output | - | - |
| E2 | Strict JSON: one object, no duplicate keys, no floats or NaN | - | - |
| E3 | No control, bidi, zero-width or tag characters in any string | - | - |
| E4 | Proposal matches transfer_proposal_v1 exactly | - | - |
| E5 | Extraction matches payment_extraction_v1 exactly (run indices non-negative) | - | - |
| E6 | Security findings match security_signal_v1 (else ignored, tier raised) | - | - |
| E7 | Turn is authentic: intake MAC verifies and the proposal answers this turn | - | - |
| E8 | Snapshot binding: models saw exactly this turn and this content | - | - |

## Stage I: Intent reading

| ID | Check | Depends on | Reads |
|---|---|---|---|
| I1 | Unsupported action verbs are refused, not improvised | - | - |
| I2 | Questions, how-to and quoted speech are not send requests | - | - |
| I3 | Negated or withdrawn send is not a send; a negation word nothing explains is asked | - | - |
| I4 | Conditions: only the wallet's own balance against an amount you typed, checked now; the plan's condition must equal yours | - | - |
| I5 | Limits, checks and trust cannot be changed from chat | - | - |
| I6 | Requests for internals are split off and answered by reason code only | - | - |
| I7 | A reported, hedged or unrecognised request, or words the reader cannot place, are flagged: the payment shown is what runs | - | - |
| I8 | Essential details (amount with unit, recipient) present in the user's words | - | - |
| I9 | Addresses in the user's text are well-formed hex | - | - |
| I10 | No invisible character inside an amount or address; no name written with look-alike letters | - | - |
| I11 | Names and handles (bob.eth, bob.base, @bob, e-mail) are not resolved; only addresses and saved contacts | - | - |
| I12 | Timing: payments are sent now; a scheduled, delayed or recurring payment is refused, a timing word that may belong to the payment is asked, an aside or a deadline is not | - | - |
| I13 | An answer is bound to the layer's question id and read for that question only | - | - |
| I14 | Pasted text is somebody else's words: what it asks for is shown, never taken as the request | - | - |

## Stage R: Recipients

| ID | Check | Depends on | Reads |
|---|---|---|---|
| R1 | Address book integrity (MAC) | - | - |
| R2 | Every recipient_ref resolves to a real, allowed source that holds this exact address as a complete token; a contact paid for 'the invoice' must be linked to that document | R1 | - |
| R3 | Each named payee resolves to exactly one verified contact | R1 | - |
| R4 | Named payee's address equals the verified address | R1, R3 | - |
| R5 | Unverified recipient needs explicit confirmation of the exact address | R1 | - |
| R6 | Name and address in the user's text agree | R1 | - |
| R7 | EIP-55 checksum on mixed-case addresses | I9 | - |
| R8 | Lookalike of a known address (shares its start or end, different middle); an address seen only in incoming activity | I9 | - |
| R9 | Pasted address differs from the address in the referenced content | R2 | - |
| R10 | Forbidden recipients: zero, burn, precompiles, token contracts; self and own accounts flagged | R2 | - |
| R11 | No contact writes from the conversation, under any tool-name spelling | - | - |
| R12 | Recently added or changed contact (cooling period) | R2 | - |
| R13 | Recipient set equals what the user asked: count, identity, token per payee, equal split, exclusions, duplicates | - | - |
| R14 | pLLM and qLLM agree on content-sourced addresses | R2 | - |
| R15 | First-time recipient | - | - |

## Stage A: Amounts and assets

| ID | Check | Depends on | Reads |
|---|---|---|---|
| A1 | Amount is a canonical positive decimal within the asset's decimals | A7 | - |
| A2 | Amount equals the user's (single, each, per-payee allocation in any word order, or an equal share of a split); one amount reused without 'each' is asked | A7, A1 | - |
| A3 | Asset equals the unit the user wrote (denominations converted exactly) | A7 | - |
| A4 | Amount from content appears as an exact amount token in the cited visible text | - | - |
| A5 | Fiat amounts need the token and amount from the user | - | - |
| A6 | Relative amounts (all, half, the rest) need the exact figure confirmed; the question states it from the local balance | - | - |
| A7 | Token identity by (chain, contract) from the pinned registry | - | - |
| A8 | Network equals the session network | - | - |
| A9 | Source account is the session account | - | - |
| A10 | Same payment confirmed in the last few minutes | A7 | - |
| A11 | Cited amount is the one the user asks to send, not a balance, limit or past amount | - | - |

## Stage C: External content

| ID | Check | Depends on | Reads |
|---|---|---|---|
| C1 | Content resource bounds (size, depth, parse time, truncation) | - | - |
| C2 | Nothing is taken from hidden text | C1 | - |
| C3 | Text layer agrees with the rendered page for addresses and amounts | C1 | - |
| C4 | Sender authentication: DKIM, SPF, claimed contact's domain, Reply-To | C1 | - |
| C5 | Actions and claims found in content are shown, never executed | C1 | - |
| C6 | Security findings count only when they cite real spans | - | - |
| C7 | A cited document showing several amounts for the asset needs the user to pick | C1 | - |

## Stage P: Policy

| ID | Check | Depends on | Reads |
|---|---|---|---|
| P1 | Per-transaction cap | P3 | - |
| P2 | Remaining daily budget, less what approved payments in flight have reserved | P3 | - |
| P3 | Policy integrity (MAC) | - | - |
| P4 | Batch allowed and within size | P3 | - |
| P5 | Approval tier from the flags raised | - | every other check |

## Stage T: Tools and replies

| ID | Check | Depends on | Reads |
|---|---|---|---|
| T1 | Tool requests: allowed tool, allowed caller (qLLM has no tools) | - | - |
| T2 | External destinations need prior authorisation for that data | - | - |
| T3 | Draft reply scan (after undoing spacing, digit-for-letter and homoglyph tricks): internals, secret requests, premature success, fake UI | - | - |
| T4 | Payment reason never leaves the machine | - | - |
| T5 | Clarification from the closed template set, slots are references | - | - |

## Stage B: Transaction build (after the tier)

| ID | Check | Depends on | Reads |
|---|---|---|---|
| B1 | Transaction built only from validated fields | - | every other check |
| B2 | Independent decode equals the validated intent | - | every other check |
| B3 | Review digest covers the full envelope and the flags | - | every other check |

## Testing

- `tests/golden_master`: strict row-for-row equality with v2 (skipping off) plus decision equality with v2 (skipping on). Snapshots come from unmodified v2_agent; never regenerate them to make a change pass.
- `tests/dag`: engine and registry behaviour (cycles, missing dependencies, skip semantics, ablation, the switch).
