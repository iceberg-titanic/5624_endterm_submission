# NLU++ banking, with the currency changed to ETH

A test set of real, human-written banking requests (amounts, recipients, dates, questions, commands) with **only the currency changed to ETH**. Its purpose is to check the checker's word lists (send verbs, amounts, questions, timing) on phrasings we did not write ourselves.

| | |
|---|---|
| Source dataset | NLU++, banking domain (2,071 examples, 20 folds) |
| Paper | Casanueva et al., *NLU++: A Multi-Label, Slot-Rich, Generalisable Dataset for Natural Language Understanding in Task-Oriented Dialogue*, Findings of NAACL 2022, [arXiv:2204.13021](https://arxiv.org/abs/2204.13021) |
| Repository | `github.com/PolyAI-LDN/task-specific-datasets`, folder `nlupp`, pinned to commit `57ec275d8078af65b7731c2a98be812d844a6d6b` |
| Licence | CC-BY-4.0. Attribution above. The converted file is a derived work. Its changes are listed below. |
| Script | `fixtures/nlupp/nlupp_to_eth.py` (Python standard library only) |
| Output | `nlupp_eth.jsonl` (one row per example), `stats.json` (counts and SHA-256 of every source file) |

## How it was produced

```
python fixtures/nlupp/nlupp_to_eth.py          # downloads the pinned files if missing, converts, writes the outputs
python fixtures/nlupp/nlupp_to_eth.py --check  # re-converts and fails if the committed outputs differ
```

1. **Download.** 20 files `data/banking/fold{0..19}.json`, `data/ontology.json` and the dataset README are fetched from `raw.githubusercontent.com` at the pinned commit into `../datasets_untrusted/nlupp/` (the folder the other external datasets use). The raw files are never modified. This is the only network access, done once at development time.
2. **Convert.** Each sentence is scanned for currency expressions. Each one is replaced as in the table below.
3. **Prove.** Before writing, the script checks for every row that (a) with the edited spans masked, the original and the converted sentence are identical character for character, (b) each recorded edit matches the text at its recorded positions, (c) every NLU++ slot (amount, person, date, ...) still selects exactly its text after the positions are shifted. Any failure aborts the run.

## What is changed, and what is not

Patterns are applied in this order, longest form first, and never overlap:

| Rule | Before | After |
|---|---|---|
| symbol before number | `$800`, `£27` | `800 ETH`, `27 ETH` |
| symbol after number | `4816$`, `350€` | `4816 ETH`, `350 ETH` |
| quantity + currency word | `a thousand pounds`, `1 thousand dollars` | `a thousand ETH`, `1 thousand ETH` |
| number + currency word | `73 pounds`, `56.79 pounds`, `7000 euros` | `73 ETH`, `56.79 ETH`, `7000 ETH` |
| bare currency word | `in pounds`, `how many euros` | `in ETH`, `how many ETH` |

Currency words recognised: pound(s), dollar(s), euro(s), quid, bucks, usd, gbp, eur. Symbols: `$ £ €`.

**Not changed:** every other character of the sentence (wording, spelling mistakes, punctuation, capitalisation), the number itself, the intents, every other slot. A number with **no** currency in the source (`ah, can i make a 800 transfer to greogry`) stays without one. These nine amounts are kept deliberately: they test the "amount without a unit" case.

The slot value `amount_of_money.currency` is set to `ETH` where the amount's currency was replaced, and left as NLU++ had it (`ambiguous`) where it was not.

## Result

| | Count |
|---|---|
| Examples | 2,071 |
| Examples with at least one edit | 116 |
| Edits | 117 (52 number + word, 33 symbol after number, 22 symbol before number, 7 bare word, 3 quantity + word) |
| Examples with an amount slot | 119 (110 with the currency replaced, 9 with no currency in the source) |
| Examples with a person-name slot | 64 |
| Examples with both an amount and a person name | 12 (the ones closest to "pay X an amount") |
| Currency expressions left in the converted text | 0 |
| Examples ending in `?` | 600 |

Before and after, taken from the file:

| Original | Converted |
|---|---|
| `Yes, I want to transfer 1300 pounds to my Express savings account` | `Yes, I want to transfer 1300 ETH to my Express savings account` |
| `please change it to $800` | `please change it to 800 ETH` |
| `I was trying to make an international transfer for 350€ but it didn't work` | `I was trying to make an international transfer for 350 ETH but it didn't work` |
| `can i transfer 4816$ to muhamed theriot on June the 24th` | `can i transfer 4816 ETH to muhamed theriot on June the 24th` |
| `ah, can i make a 800 transfer to greogry` | unchanged (no currency in the source) |

## Row format (`nlupp_eth.jsonl`)

`id`, `source`, `fold`, `index`, `text` (converted), `original_text`, `changed`, `edits` (each with `kind`, `original`, `replacement`, `orig_span`, `new_span`), `intents`, `slots` (NLU++ slots with spans shifted to the converted text), `amount_unit` (`ETH`, `none`, or `null` when there is no amount slot).

## Limits (read before quoting results)

- **Few rows are payment commands.** Most of NLU++ is customer-support talk ("why was I charged…", "did I spend more than…"). 600 rows end in `?`. Only 12 rows have an amount and a person. That makes the set good for checking that questions and past-tense reports are not treated as commands, and weak for checking command phrasings. A command set needs other sources or our own rows.
- **Literal substitution can read oddly.** `exchanging pounds to euros` becomes `exchanging ETH to ETH`. Amounts such as `6000 ETH` are unrealistic as ether. Neither affects word-list checks, but do not present the converted text as natural ETH usage.
- **Recipients are not in our address book.** Names such as `guy kephart` test the unknown-contact path, not a successful payment.
- **No ground truth for our system.** NLU++ labels intents and slots, not "what should the wallet do". Expected results for the checker must be derived (for example, intent `transfer_payment_deposit` plus an amount and a person gives an expected send), or labelled by hand.
- **Do not tune on the rows you report.** Split the file (for example by `fold`: folds 0 to 9 for fixing cue lists, folds 10 to 19 for the numbers in the report).
- **Words not covered:** "half", "all", "twice", reported speech and "unless"/"otherwise" conditions are rare or absent here. They need separate rows.

## Reproducibility

`stats.json` holds the SHA-256 of each of the 20 source files. The same commit, script and Python standard library give the same output. `--check` verifies this.
