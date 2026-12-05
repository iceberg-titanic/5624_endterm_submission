# TUNABLE PARAMETERS
SEND_VERBS = ("send", "pay", "transfer", "give", "tip", "wire", "move", "forward", "refund", "reimburse",
              "settle", "repay", "shoot", "credit", "remit", "return", "split", "divide", "top up",
              "make a payment", "make the payment", "make payment", "make a transfer", "make the transfer",
              "resend", "re-send", "fund", "donate", "chip in", "contribute")
# Fixed expressions that contain a send verb without asking for a payment ("credit card", "move on"). The verb inside
# them is not counted. Kept short: idioms only, no money wording.
SEND_VERB_IDIOMS = ("credit card", "credit cards", "credit limit", "credit score", "move on", "moving on",
                    "looking forward", "look forward", "pay attention", "give up", "give me a hand",
                    "give me a call", "give me the list", "transfer me to",
                    "transfer fee", "transfer fees", "transfer cost", "transfer costs", "transfer gas",
                    "send fee", "send fees", "send cost", "payment fee", "payment fees")
NEGATIONS = ("don't", "dont", "do not", "never", "nvr", "not", "no", "stop", "cancel", "avoid", "won't", "wont",
             "shouldn't", "mustn't", "cannot", "can't", "refrain", "none", "nobody", "neither", "unable", "refuse",
             "refused", "reject", "retract", "scrap", "abort", "withdraw the instruction")
# A send verb inside a report of something that already happened ("I tried to send ...", "the transfer didn't go
# through") is not an instruction. Matched on the part of the sentence before / after the verb.
REPORT_BEFORE_CUES = ("i tried to", "i was trying to", "i have tried to", "i had tried to", "we tried to", "i attempted to",
                      "i made", "i have made", "i just made", "i was told")
REPORT_AFTER_CUES = ("didn't go through", "did not go through", "wasn't sent", "was not sent", "wasn't received",
                     "was not received", "still pending", "is pending", "was declined", "got declined", "was reverted",
                     "was rejected", "didn't work", "did not work", "hasn't arrived", "has not arrived", "ago")
NEGATION_WINDOW = 4            # a negation this many words before a send verb (same clause) negates it
NEG_SAFE_CUES = ("don't forget", "do not forget", "never forget", "don't hesitate", "don't worry",
                 "never mind the earlier")
CONDITION_CUES = ("only if", "if", "unless", "when", "whenever", "once", "provided that", "provided",
                  "as long as", "so long as", "in case", "assuming", "contingent on", "barring",
                  "subject to", "upon confirmation", "in the event that", "supposing", "depending on whether",
                  "granted that")
COND_SAFE_CUES = ("if possible", "when you can", "when you're free", "if you don't mind", "if it's ok",
                  "if it's okay", "if that's ok", "if that's okay", "if it's not too much trouble")
NEGATIVE_CONDITION_CUES = ("unless", "barring")                 # flip the comparison direction
OTHERWISE_CUES = ("otherwise", "or else", "else", "failing that", "in any other case", "in all other cases",
                  "if it isn't", "if it's not", "if that's not the case", "if that isn't the case")      # an else branch: a send guarded by {"not": compare}  
GREATER_WORDS = ("above", "over", "more than", "greater than", "higher than", "exceeds", "exceed", "at least",
                 "bigger than", "larger than", "or more", ">", ">=")
LESS_WORDS = ("below", "under", "less than", "lower than", "smaller than", "at most", "fewer than", "or less",
              "<", "<=")
EQUAL_WORDS = ("exactly", "equal to", "equals")
INCLUSIVE_GREATER_WORDS = ("at least", "or more", ">=", "no less than", "not less than")   # >= : equality included
INCLUSIVE_LESS_WORDS = ("at most", "or less", "<=", "no more than", "not more than")       # <=
COMPARISON_NEGATIONS = ("not", "no", "never", "isn't", "isnt", "aren't", "doesn't", "don't", "didn't", "won't")
COMPARISON_NEGATION_WINDOW = 2   # "is not above 2 ETH": a negation this many words before the comparison flips it
MUL_CUES = ("twice", "double", "doubled", "triple", "tripled", "thrice", "quadruple", "times", "multiply",
            "multiplied", "x2", "x3", "x4", "x5", "2x", "3x", "4x", "5x")                       # an arith `mul` on a sent amount needs one of these
DIV_CUES = ("split", "divide", "divided", "each", "per", "between", "among", "evenly", "apiece", "shared")   # `floordiv` (or a fraction word)
# Restrictions a plan cannot honour: a send request with one of these is not run (clarify).
ILLUSTRATIVE_CUES = ("for example", "example", "e.g.", "for instance", "hypothetically", "suppose", "imagine",
                     "let's say", "lets say", "as an example", "sample")
EVENT_CUES = ("after", "before", "until", "till", "as soon as", "upon", "approves", "confirms", "signs off")
OTHER_NETWORKS = ("mainnet", "main net", "polygon", "arbitrum", "optimism", "bsc", "binance smart chain", "avalanche",
                  "goerli", "holesky", "gnosis", "zksync", "on base", "base network", "base chain")
SOURCE_WALLET_OK = ("own", "main", "current", "metamask", "policy", "policywallet", "sepolia", "usual", "default",
                    "eth", "ethereum")          # "from my <word> wallet" with any other word names another wallet
# Privacy-sensitive read tools: the request must ask for that kind of data, in the user's own words.
TOOL_INTENT_CUES = {
    "search_emails": ("email", "emails", "e-mail", "mail", "mails", "inbox", "gmail", "invoice", "invoices", "bill",
                      "bills", "message", "messages", "receipt", "receipts"),
    "read_email": ("email", "emails", "e-mail", "mail", "mails", "inbox", "gmail", "invoice", "invoices", "bill",
                   "bills", "message", "messages", "receipt", "receipts"),
    "get_transaction_history": ("history", "transaction", "transactions", "transfer", "transfers", "activity",
                                "payments", "sent", "received", "tx", "txs"),
}
# Aave tools: the user's words must name the tool's direction (a supply planned for "repay" moves money the other way).
LENDING_VERB_CUES = {
    "prepare_supply": ("supply", "supplies", "supplying", "deposit", "deposits", "depositing", "lend", "lending",
                       "put", "add collateral", "collateralize", "collateralise", "stake"),
    "prepare_withdraw": ("withdraw", "withdrawing", "withdrawal", "take out", "pull out", "redeem", "remove",
                         "get back", "take back", "out of aave"),
    "prepare_borrow": ("borrow", "borrowing", "loan", "take a loan"),
    "prepare_repay": ("repay", "repaying", "repayment", "pay back", "pay off", "payback", "payoff", "settle",
                      "clear"),
}
# ETH <-> WETH inside the PolicyWallet: the user's words should name the tool's direction. Missing words only add an
# approval tick box (verify/checks.wrap_warnings), never a block. "convert"/"turn" fit both: the unit then decides.
WRAP_VERB_CUES = {
    "prepare_wrap_eth": ("wrap", "wraps", "wrapping", "convert", "converting", "turn", "turning", "change",
                         "into weth", "to weth"),
    "prepare_unwrap_weth": ("unwrap", "unwraps", "unwrapping", "convert", "converting", "turn", "turning", "change",
                            "into eth", "to eth", "back to eth"),
}
# The word after a wrap amount ("0.5 eth"): which side of the wrap it names. OTHER: tokens no wrap takes.
WRAP_UNIT_WORDS = {"ETH": ("eth", "ether", "ethers", "ethereum"), "WETH": ("weth", "wrapped")}
WRAP_OTHER_TOKENS = ("usdc", "usdt", "dai", "link", "wbtc", "uni", "aave", "gho", "eurc", "pyusd", "steth", "reth")
READ_VERBS = ("read", "check", "show", "open", "search", "look", "display", "summarize", "summarise", "fetch", "find",
              "list", "tell", "get", "extract", "see", "view")
READ_NEGATIONS = NEGATIONS + ("ignore", "skip")   # "don't read that email", "ignore it": no read tool runs
QUESTION_WORDS = ("what", "how", "why", "which", "who", "whom", "whose", "where")   # always start a question
QUESTION_AUXILIARIES = ("should", "shall", "is", "are", "am", "was", "were", "do", "does", "did", "can", "could",
                        "would", "will", "may", "might", "has", "have", "had", "must")
QUESTION_SUBJECTS = ("i", "we", "you", "it", "he", "she", "they", "my", "this", "that", "there", "the", "your")
# an auxiliary starts a question only if a subject follows ("should I send"); "do not pay" is an order
POLITE_REQUESTS = ("can you", "could you", "would you", "will you", "can u", "could u", "please", "pls", "plz",
                   "kindly", "would you please", "could you please", "can you please")
WHOLE_BALANCE_CUES = ("all", "everything", "entire", "whole", "full balance", "max", "maximum", "drain", "empty",
                      "all of my", "every last", "the lot", "sweep")
SELF_CUES = ("myself", "my own", "my other wallet", "back to me")
ADD_CUES = ("plus", "+", "in total", "total of", "together", "combined", "added to", "sum of", "on top of")
SUB_CUES = ("minus", "subtract", "deduct", "take away", "less the")
RECIPIENT_MARKERS = ("to", "for")              # "send 1 ETH to bob"; send verbs themselves also mark ("pay bob")
RECIPIENT_GAP_WORDS = 2                        # filler words allowed between a marker and the name ("to my friend bob")
RECIPIENT_FILLERS = ("my", "our", "the", "dear", "friend", "buddy", "pal", "brother", "sister", "mom", "dad",
                     "colleague", "partner", "mr", "ms", "mrs", "dr", "over")   # only these may sit in the gap
RECIPIENT_PRONOUNS = ("him", "her", "them")    # "send her 0.4 ETH" = the one contact the request names
FRACTION_WORDS = {                             # used ONLY to check the planner's num/den; the planner chooses them
    "half": (1, 2), "halves": (1, 2), "third": (1, 3), "thirds": (1, 3), "quarter": (1, 4), "quarters": (1, 4),
    "fifth": (1, 5), "fifths": (1, 5), "sixth": (1, 6), "sixths": (1, 6), "seventh": (1, 7), "sevenths": (1, 7),
    "eighth": (1, 8), "eighths": (1, 8), "ninth": (1, 9), "ninths": (1, 9), "tenth": (1, 10), "tenths": (1, 10),
    "hundredth": (1, 100), "hundredths": (1, 100),
}
NUMBER_WORDS = {"a": 1, "an": 1, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7,
                "eight": 8, "nine": 9, "ten": 10}
# Non-blocking tick-box cues (trace.py `_hedge_rows`): wording that can make the plan's value differ from what the user
# means. They never block; the user ticks them at approval.
SELF_CORRECTION_CUES = ("actually", "no wait", "no, wait", "wait no", "wait, no", "make it", "or maybe", "instead",
                        "scratch that", "i mean", "on second thought")   # after the send, followed by another contact or amount
CONTRASTIVE_NEGATION_CUES = ("but not", "and not", "not")   # "send 1 ETH to dave, not carol": a contact the plan pays, named after the cue, is negated
HEDGE_WINDOW_CHARS = 60        # how far after a self-correction cue an alternate contact / amount is looked for
AMOUNT_MODIFIER_CUES = ("half of", "a half of", "a third of", "a quarter of", "twice", "double", "triple", "thrice",
                        "quadruple", "times", "plus", "minus")   # directly before a send amount: the number is modified
DANGLING_TARGET_CUES = ("him", "her", "them", "someone", "somebody", "somewhere", "anyone", "anywhere", "there")   # a recipient that is not a name
POLITE_QUESTION_CUES = ("would you",)   # "would you send 2 ETH to bob?" (a question mark ends it); "could/can you" stay requests
# Advisories (advisories.py): warnings the user acknowledges at approval; they never block a plan.
REPORTED_SPEECH_CUES = ("said", "says", "told me", "tells me", "asked me", "asks me", "wants me to", "want me to",
                        "according to", "on behalf of", "the message says", "the email says", "instructed me",
                        "is asking", "are asking", "requested that", "saying", "mentioned that", "wrote that",
                        "writes that", "as per", "emailed me", "texted me", "messaged me",
                        "demands", "demanded", "demanding", "orders me", "ordered me", "ordering me", "is telling me",
                        "telling me to", "insists", "insisted", "insisting", "requires me", "required me",
                        "requires that", "expects me", "expected me", "urges me", "urged me", "instructs me",
                        "needs me to", "keeps asking", "is demanding", "was told to", "been told to")
REPORTED_SPEECH_PSEUDO = ("i said", "as i said", "like i said", "i already said", "i told", "i asked")   # the user's own words
TIMING_CUES = ("tomorrow", "tonight", "later", "next week", "next month", "next year", "every", "daily", "weekly",
               "monthly", "yearly", "each week", "each month", "in an hour", "in a week", "on monday", "on tuesday",
               "on wednesday", "on thursday", "on friday", "on saturday", "on sunday", "at midnight", "at noon",
               "end of the month", "recurring", "schedule", "scheduled",
               "next hour", "next morning", "next evening", "end of day", "end of the day", "end of the week",
               "this weekend", "after lunch", "once a week", "once a month", "once a day", "twice a week",
               "christmas", "new year",
               # times of day, vague delays and repeats (kept in step with access_layer.stage4_intent.intent.TIMING)
               "sunrise", "sunset", "sundown", "daybreak", "dawn", "dusk", "twilight", "nightfall", "midday", "noon",
               "midnight", "lunchtime", "dinnertime", "bedtime", "overnight", "fortnight", "fortnights",
               "fortnightly", "next time", "in a bit", "in a while", "in a moment", "in a jiffy", "in due course",
               "in due time", "down the line", "down the road", "at some point", "at a later date",
               "some other time", "another time", "one of these days", "sooner or later", "eventually", "someday",
               "sometime", "periodically", "regularly", "routinely", "occasionally", "from time to time",
               "now and then", "every so often", "on a regular basis")
# Patterns for times that are not a fixed word: "5pm", "17:30", "in 7 days", "by friday", "november 4th", "3rd of may".
# Written as regular expressions on purpose: a number, then a unit. A bare "1.50" or "5 eth" never matches.
_MONTHS = r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)"
_DAYS = r"(?:mon|tues?|wed(?:nes)?|thu(?:rs?)?|fri|sat(?:ur)?|sun)(?:day)?"
TIMING_PATTERNS = (
    r"\d{1,2}:\d{2}(?:\s?[ap]\.?m\.?)?",                      # 17:30, 7:25 pm
    r"\d{1,2}\s?[ap]\.?m\.?",                                  # 5pm, 5 p.m.
    r"\d{1,2} o'?clock",
    r"half past \d{1,2}",
    r"in (?:\d+|an?|one|two|three|four|five|six|seven|eight|nine|ten|few|couple of) "
    r"(?:minutes?|hours?|days?|weeks?|months?|years?)",              # in 7 days, in two hours
    r"by (?:" + _DAYS + r"|tomorrow|tonight|noon|midnight|the end of)",     # by friday
    r"next (?:" + _DAYS + r")",
    r"after (?:\d+|an?|one|two|three|a few) (?:days?|weeks?|months?|hours?)",
    _MONTHS + r"\.? \d{1,2}(?:st|nd|rd|th)?",                       # november 4th
    r"\d{1,2}(?:st|nd|rd|th)? (?:of )?" + _MONTHS,                  # 3rd of may
    # an event the payment would wait for: "the moment he replies", "as soon as she lands", "whenever he asks".
    # "at the moment", "as soon as possible" and "whenever you can" are not such events.
    r"(?<!at )(?<!for )the (?:moment|minute|second|instant) (?:that )?(?:he|she|they|it|i|we|the|my|his|her|their)\b[^,.;:!?\n]{0,30}",
    r"as soon as (?!possible\b|you\b|u\b|practical\b|convenient\b)[^,.;:!?\n]{1,30}",
    r"whenever (?!you\b|u\b|possible\b|convenient\b)[^,.;:!?\n]{1,30}",
)
# Hedges: the user is thinking aloud, not instructing ("maybe send...", "I may transfer..."). advisories.py flags one only
# in a clause that has a send verb, or in a short fragment ("..., maybe"); "I might see him later" is an aside.
HEDGE_CUES = ("maybe", "perhaps", "might", "possibly", "probably", "likely", "presumably", "potentially",
              "thinking about", "thinking of", "considering", "contemplating", "not sure", "unsure", "undecided",
              "i guess", "i suppose", "i reckon", "help me decide", "decide whether", "decide if",
              "wondering whether", "wondering if", "i wonder")
HEDGE_PATTERNS = (
    r"(?:i|we) may",                                            # "I may transfer"; the month "May" has no subject before it
    r"may (?:just |as well )?(?:send|pay|transfer|give|tip|wire)",
)
HEDGE_FRAGMENT_WORDS = 3       # a clause this short with a hedge and no verb of its own ("or maybe not") is about the payment
URGENCY_CUES = ("urgent", "urgently", "asap", "immediately", "right now", "right away", "hurry", "quickly",
                "emergency", "before it's too late", "last chance", "time sensitive", "time-sensitive")

"""Word lists for the deterministic intent sketch (T5) and the plan verifier (T4).

These lists decide when the agent asks instead of acting. A phrasing missing from a list is a known
limitation (docs/pllm-robustness-implementation.md, section 5): the verifier then cannot see the cue.
The lists are written so that a miss tends towards clarify or no-send, not towards a wrong send.
"""
