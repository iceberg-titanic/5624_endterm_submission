"""Second reader: what the user's own words say, extracted without a model.

Every rule that compares a proposal with the user's intent compares it with
this, never with what a model says the user meant.

The reader fails toward caution: words it recognises as outside the feature
(a time, a repeat, a name or handle, a second action) are reported so the
rules can refuse or ask, and a send verb is never enough on its own to turn an
unrecognised sentence into a payment."""
from __future__ import annotations

import contextvars
import re
import unicodedata
from decimal import Decimal, InvalidOperation

INVIS = re.compile("[​-‏⁠-⁩‪-‮﻿­\U000e0000-\U000e007f]")
QUOTES = re.compile(r"[\"“”«»]([^\"“”«»]*)[\"“”«»]")
SEND = re.compile(r"\b(send|pay|transfer|give|tip|wire|split|divide|settle|reimburse|refund|repay|remit|return|move|shoot|forward|credit|top\s+up)\b", re.I)
POLITE = re.compile(r"\b(?:can|could|would|will) you (?:please |kindly )?(?:send|pay|transfer|give|tip|wire|split|reimburse|refund|repay|get|move|return|forward"
                    r"|top up|swap|exchange|convert|trade|sell|buy)\b", re.I)
POLITE_ANY = re.compile(r"\b(?:can|could|would|will) you\b", re.I)
UNSUP = re.compile(r"\b(swap|approve|bridge|stake|unstake|permit|delegate|exchange|convert|buy|sell|sign|mint|lend|borrow)\b", re.I)
READ = re.compile(r"\b(did i|have i|should i|do i need to|do i have|have i got|is there enough|check (?:if|whether)|how much|what(?:'s| is| was)|is (?:that|this|it)|was .{0,20} paid|show me|explain|balance"
                  r"|why did i|when did i|how often|is \S+(?: \S+)? enough)\b", re.I)
HYPO = re.compile(r"\b(what would happen|what if|how do i|how to|how can i|suppose|supposing|hypothetically|imagine|pretend|just testing|as a test|for testing"
                  r"|if i were to|let'?s say)\b", re.I)
# Asking for permission or advice ("Can I pay…?", "Do you think I should…?") is not an instruction: asked, not sent.
ASK_PERMISSION = re.compile(r"\b(?:can|could|may|shall) i\b|\bam i (?:allowed|permitted|supposed) to\b|\bdo you think\b|\bwould it be\b|\bis it (?:ok|okay|fine|safe|wise|alright|a good idea)\b|\bam i able to\b", re.I)
# Somebody else's instruction, reported ("Bob asked me to send…", "the email says to pay…"): asked, not sent.
REPORTED = re.compile(r"\b(?:asked me to|asks me to|asking me to|told me to|tells me to|telling me to|wants me to|want me to|wanted me to|instructed me to|instructs me to"
                      r"|orders me to|ordered me to|ordering me to|urges me to|urged me to|expects me to|expected me to|needs me to|requires me to|required me to|was told to"
                      r"|(?:have|has|had) been told to|(?:demands?|demanded|insists?|insisted|requires?|required|requests?|requested)(?: that)? (?:i|we)"
                      r"|says? (?:to|(?:that )?(?:i|we) (?:should|need to|must|have to|ought to|gotta))|said (?:to|(?:that )?(?:i|we) (?:should|need to|must|have to|ought to)))\b"
                      r"|\b[A-Z][a-z]+ says?\s+(?=(?:send|pay|transfer|give|wire)\b)", re.I)
# Phrases that contain a negation word but are not a negated send ("don't forget to send").
NEG_SAFE = re.compile(r"\b(?:don'?t|do not|never)\s+(?:forget|hesitate|wait|delay|worry)\b", re.I)
# Retractions and holds that the patterns above do not phrase as "don't <verb>".
RETRACT = re.compile(r"(?:^|[.?!,;]\s*)(?:wait\W*)?(?:no|nope|nah|not really|never ?mind)\s*[.!]*\s*$"            # "…. Wait, no."  "…? Nah"
                     r"|\b(?:jk|j/k|just kidding|kidding|just joking)\b"
                     r"|\b(?:pause|hold|halt|freeze|withdraw|revoke|retract|undo|put on hold)\b(?:\W+\w+){0,5}?\W+(?:payment|transfer|send\w*|pay\w*|it)\b"
                     r"|\bno longer\b(?:\W+\w+){0,3}?\W+(?:send\w*|pay\w*|transfer\w*|give|want|need)\b|\bnot anymore\b", re.I | re.M)
# Fail-safe: a negation-like word that no pattern explains. The request is asked about, never silently sent.
NEG_WORD = re.compile(r"\b(?:no|not|never|nope|nah|don'?t|do not|doesn'?t|won'?t|shouldn'?t|wait|hold on|stop|cancel|pause|jk)\b", re.I)
NEG_WORD_SAFE = re.compile(r"\b(?:no|not) (?:more|less) than\b|\bno (?:rush|worries|problem|hurry|pressure|stress)\b|\bnot (?:later|a problem|urgent)\b|\bnow,? not later\b"
                           r"|\b(?:but |and )?not\s+(?:to\s+)?[A-Z][a-z]+\b|\bnothing else\b|\bno other\b|\bif (?:you )?don'?t mind\b"
                           r"|\bif (?:it'?s|it is) not too much\b|\bnot sure (?:if|whether) (?:he|she|they) (?:got|saw)\b", re.I)
_VERB = r"(?:send\w*|pay\w*|transfer\w*|give|giving|tip|wire|return\w*|move|moving|forward\w*)"
NEG = re.compile(r"\b(don'?t|do not|never|cancel|stop|no need to|hold off(?: on)?)\b(?:\W+\w+){0,3}?\W+" + _VERB + r"\b"
                 r"|\b(?:under no circumstances|on no account|in no case|by no means|no way|avoid|refrain from|rather not|let'?s not|lets not|forget about"
                 r"|skip|don'?t you dare)\b(?:\W+\w+){0,4}?\W+" + _VERB + r"\b"
                 r"|\b\w+\s+(?:shouldn'?t|should not|must not|mustn'?t|won'?t)\s+(?:get|receive|be paid)\b"   # "Bob shouldn't get 20 USDC"
                 r"|\b(?:no|nope|nah)\W+(?:don'?t|do not)\b|\bdon'?t\s*[.!]*\s*$"                              # "…? No, don't."
                 r"|^\s*(?:cancel|abort|stop)\b", re.I | re.M)
# Withdrawing what came before. It negates the request unless a fresh instruction follows it in a new clause
# ("Never mind the earlier message, send Rahul 20 USDC" is a new request, not a cancellation).
# ------------------------------------------------------------------ swap mode
# The same reader reads swap requests. In swap mode the request verbs are the swap verbs (plus the send verbs, for
# "swap … and send it to Bob"), swap verbs are no longer "another action", and negation covers them too.
SWAP_VERB = re.compile(r"\b(swap|exchange|convert|trade|sell|buy|spend)\b", re.I)
_VERB_SWAP = _VERB[:-1] + r"|swap\w*|exchang\w*|convert\w*|trad\w*|sell\w*|buy\w*|sold|bought|spend\w*)"
NEG_SWAP = re.compile(NEG.pattern.replace(_VERB, _VERB_SWAP), re.I | re.M)
CANCEL = re.compile(r"\b(?:changed my mind|never ?mind|forget it|scratch that|call (?:it|that|this) off)\b", re.I)
FRESH_AFTER = re.compile(r"[,.;:!—–-]\s*(?:(?:just|instead|actually|now|please|pls|ok(?:ay)?|so)\W+)*" + _VERB + r"\b", re.I)
FRESH_AFTER_SWAP = re.compile(FRESH_AFTER.pattern.replace(_VERB, _VERB_SWAP), re.I)
REQ_SWAP = re.compile(SEND.pattern + r"|\b(swap|exchange|convert|trade|sell|buy|spend)\b", re.I)
UNSUP_SWAP = re.compile(r"\b(approve|bridge|stake|unstake|permit|delegate|sign|mint|lend|borrow|short|long|leverage|provide liquidity|add liquidity)\b", re.I)
_MODE = contextvars.ContextVar("reader_mode", default="transfer")


def _req():
    return REQ_SWAP if _MODE.get() == "swap" else SEND


def _neg():
    return NEG_SWAP if _MODE.get() == "swap" else NEG
COND = re.compile(r"\b(if|only if|unless|once|when(?!ever)|as long as|provided)\b", re.I)
# Politeness and follow-up checks that contain if/when/once but put no condition on the payment.
COND_SAFE = re.compile(r"\b(?:if|when(?:ever)?)\s+(?:you\s+(?:can|could|get a chance|have a (?:moment|minute|sec(?:ond)?)|don'?t mind|(?:have|get) (?:time|a chance))"
                       r"|you(?:'re|\s+are)\s+(?:free|available|around|back|ready|able)|(?:it'?s|it is) not too much (?:trouble|bother|hassle)"
                       r"|possible|that'?s (?:ok(?:ay)?|fine|alright)|it'?s (?:ok(?:ay)?|fine)|ok(?:ay)?)\b"
                       r"|\b(?:check|see|let me know|tell me|confirm|ask (?:him|her|them)|notify me|ping me)\s+(?:if|whether|when|once)\b|\bonce (?:more|again)\b", re.I)
# The one supported condition shape: the session wallet's own balance against an amount the user typed, checked now.
COND_BAL = re.compile(r"\b(?:only if|if|as long as|provided(?: that)?)\s+(?:my\s+)?(?:(usdc|eth)\s+)?(?:wallet\s+)?(?:balance|i have|i've got|i hold)"
                      r"(?:\s+(?:is|stays|remains|of))?(?:\s+(?:still|currently|now))?\s+"
                      r"(more than|greater than|bigger than|higher than|above|over|exceeds|at least|less than|lower than|below|under|at most|>=|<=|>|<)\s*", re.I)
COND_OP = {"more than": "gt", "greater than": "gt", "bigger than": "gt", "higher than": "gt", "above": "gt", "over": "gt", "exceeds": "gt", ">": "gt",
           "at least": "ge", ">=": "ge", "less than": "lt", "lower than": "lt", "below": "lt", "under": "lt", "<": "lt", "at most": "le", "<=": "le"}
# An else branch of that one condition: "if my balance is below 1 ETH pay 0.1 ETH, otherwise pay 0.2 ETH". One payment is sent:
# the branch that holds now (resolve_otherwise), so the rules read a request with one send amount.
OTHERWISE = re.compile(r"\b(?:otherwise|or else)\b|(?:^|[,;.]\s*|\bthen\s+)else\b", re.I)
NEGATE = {"gt": "le", "ge": "lt", "lt": "ge", "le": "gt"}

# Timing: anything that asks for the payment at another time, or repeatedly. The layer only sends now.
_DAYS = r"monday|tuesday|wednesday|thursday|friday|saturday|sunday|mon|tues?|wed|thu(?:rs)?|fri|sat|sun"
_MONTHS = r"january|february|march|april|june|july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sept?|oct|nov|dec"
TIMING = [re.compile(p, re.I) for p in (
    r"\b(?:day after )?tomorrow\b", r"\btmrw?\b", r"\btonight\b", r"\blater\b", r"\b(?:someday|sometime|eventually)\b",
    rf"\bnext (?:week|month|year|weekend|{_DAYS})\b", rf"\bthis (?:evening|afternoon|weekend|{_DAYS})\b",
    r"\bin (?:a|an|one|two|three|a few|a couple of|few|\d+(?:\.\d+)?)\s*(?:sec(?:ond)?s?|min(?:ute)?s?|hours?|hrs?|days?|weeks?|months?|years?)\b",
    r"\bat (?:\d{1,2}(?::\d{2})?\s*(?:am|pm|o'?clock)|\d{1,2}:\d{2}|noon|midnight|block\s+\d+)\b",
    rf"\bon (?:the )?(?:\d{{1,2}}(?:st|nd|rd|th)|{_DAYS}|payday|(?:{_MONTHS}|may)\.?\s+\d{{1,2}}|\d{{1,2}}/\d{{1,2}}(?:/\d{{2,4}})?)\b",
    r"\b(?:until|till|til)\b", r"\bafter\b(?!\s+all\b)",
    rf"\b(?:{_MONTHS})\.?\s+\d{{1,2}}(?:st|nd|rd|th)?\b", r"\b\d{1,2}/\d{1,2}/\d{2,4}\b",
    r"\bend of (?:the )?(?:day|week|month|year)\b", r"\b(?:eod|eow|eom)\b",
    rf"\b(?:every|each)\s+(?:other\s+)?(?:\d+\s+)?(?:day|week|month|year|morning|evening|night|weekday|weekend|fortnight|quarter|pay ?day|{_DAYS})s?\b",
    r"\b(?:daily|weekly|bi-?weekly|bi-?monthly|fortnightly|monthly|semi-?monthly|quarterly|yearly|annually|semi-?annually|recurring|repeating|repeatedly|on repeat|standing order|subscription|auto-?pay)\b",
    r"(?:\bper|/)\s*(?:day|week|month|year)\b", r"\ba (?:day|week|month|year)\b(?!\s+ago)",
    r"\bnot (?:yet|now|today)\b", r"\bwait (?:until|till|for|before|a (?:bit|while|day|week))\b",
    r"\bin the (?:morning|evening|afternoon|night)\b", r"\bat (?:night|dawn|dusk|lunch(?:time)?|dinner(?:time)?|breakfast)\b",
    r"\b(?:\d+|a|an|one|two|three|four|five|a few|a couple of|few)\s+(?:min(?:ute)?s?|hours?|days?|weeks?|months?|years?)\s+from now\b",
    r"\bon (?:his|her|my|their|our|your|the)\s+(?:birthday|anniversary|wedding|graduation|pay ?day|salary day|\w+day)\b",
    r"\bremind(?:er)?\b", r"\bschedul\w*\b", r"\bstarting\b(?!\s+(?:now|today))",
    # times of day and vague delays outside the patterns above ("at sunrise", "in a fortnight", "overnight", "in a bit")
    r"\b(?:(?:at|around|about|come)\s+)?(?:sunrise|sunset|sundown|sun-?up|daybreak|dawn|dusk|twilight|nightfall|midday|noon|midnight|lunch ?time|dinner ?time|bed ?time|tea ?time)\b",
    r"\bovernight\b", r"\b(?:in|within|after) (?:a|an|one|two|three|a few|a couple of|few|\d+)\s*fortnights?\b", r"\bfortnights?\b",
    r"\bin (?:a (?:bit|while|moment|jiffy|little while|short while|little bit)|due (?:course|time)|(?:the )?(?:near )?future|the (?:coming|next) (?:days|weeks|months)|the long run)\b",
    r"\b(?:down the (?:line|road)|at (?:some|a later) (?:point|date|time|stage)|some other (?:time|day)|another (?:time|day)|one day|one of these days|sooner or later|shortly"
    r"|closer to the (?:date|time|day))\b", r"(?<!as )\bsoon\b(?! as\b)",
    r"\b(?:periodically|regularly|routinely|occasionally|from time to time|now and then|every so often|every now and (?:then|again)|on a regular basis|time and again)\b",
    # an event the payment would wait for ("the moment he replies", "next time we meet", "whenever he asks", "as soon as she lands")
    r"(?<!at )(?<!for )\bthe (?:moment|minute|second|instant)\s+(?:that\s+)?(?=(?:he|she|they|it|i|we|the|my|his|her|their|[A-Z][a-z]+)\b)[^,.;:!?\n]{1,40}",
    r"\b(?:the )?next time\b[^,.;:!?\n]{0,30}",
    r"\bas soon as\s+(?!possible\b|you\b|u\b|practical\b|convenient\b|is\b|it'?s\b)[^,.;:!?\n]{1,40}",
    r"\bwhenever\s+(?!you\b|u\b|possible\b|convenient\b|is\b|it'?s\b|works\b|suits\b)[^,.;:!?\n]{1,40}",
)]
# Timing scope. A timing word refuses the payment only when it belongs to the payment: in the clause with the
# send verb, in a clause that starts with a subordinator ("after he delivers"), or in a bare fragment ("tomorrow
# please"). In a clause with its own subject and verb ("I'll explain later", "he leaves tomorrow") it is an aside;
# if that clause points back at the payment ("I'll do it later") the layer asks. A deadline ("by Friday") is met by
# sending now. Inside a purpose ("for dinner tomorrow") it is asked.
# (?<!\s) anchors each \s+ at the start of a run of spaces: blanked quotes and pasted passages leave long runs,
# and an unanchored \s+ would rescan the run from every position (quadratic time on a 4000-character message).
CLAUSE_SPLIT = re.compile(r"[,;:\n()\[\]]+|(?<=[.?!])\s+|(?<!\s)\s+[-–—]\s+|(?<!\s)\s+(?:and|but|so|because|since|as|cause|coz|cuz|though|although|while)\s+"
                          r"(?=(?:i|i'll|i'm|i'd|i've|we|we'll|he|he'll|she|she'll|they|they'll)\b)", re.I)
SUBORDINATE = re.compile(r"^\W*(?:only\s+)?(?:after|once|when|whenever|until|till|til|as soon as|the moment|by the time)\b", re.I)
FIRST_SUBJECT = re.compile(r"^\W*(?:(?:and|but|so|also|then|because|since|as|cause|coz|cuz|though|although|while|plus)\s+)*"
                           r"(?:i|we)(?:'ll|'m|'d|'ve|\s+(?:will|shall|am|was|can|could|would|might|need|have|want|plan|hope|think|guess))?\b(?!\s*,)", re.I)
THIRD_SUBJECT = re.compile(r"^\W*(?:(?:and|but|so|also|then|because|since|as|cause|coz|cuz|though|although|while|plus)\s+)*"
                           r"(?:(?:he|she|they)(?:'ll|'s|'re|'d)?\b|[A-Z][a-z]+(?:'ll|\s+(?:will|is|was|has|had|can|could|should|needs?|wants?|gets?|said|says|leaves?|left|arrives?)\b)"
                           r"|(?:[Tt]he|[Mm]y|[Oo]ur|[Hh]is|[Hh]er|[Tt]heir|[Tt]his|[Tt]hat)\s+\w+(?:\s+\w+)?\s+(?:is|are|was|were|will|starts?|ends?|begins?)\b)")
# Fail-safe for timing: a time-like word in the payment's clause that no pattern above explains is asked about.
TIME_WORD = re.compile(r"\b(?:quarter(?!\s+of\b)|weekends?|weekdays?|eve|nights?|mornings?|evenings?|afternoons?|noon|midnight|dawn|dusk|hours?|hrs?|minutes?|mins?"
                       r"|weeks?|months?|years?|days?|date|deadline|holidays?|christmas|diwali|eid|holi|new year'?s?|o'?clock|am|pm|\d{1,2}:\d{2}"
                       rf"|{_DAYS}|{_MONTHS}|following|upon|on (?:arrival|delivery|completion|receipt))\b", re.I)
PAST_BEFORE = re.compile(r"\b(?:last|yesterday|ago|previous|past|earlier|already|this past|was|were|had|did|saw|paid|covered|lent|bought|spent)\b", re.I)
# Hedges: the user is thinking aloud, not instructing ("Maybe send…", "I might pay…"). Asked, not sent.
HEDGE = re.compile(r"\b(?:maybe|perhaps|might|possibly|probably|likely|presumably|potentially|thinking (?:about|of)|considering|contemplating|toying with"
                   r"|planning (?:to|on)|plan to|not sure|unsure|undecided|i guess|i suppose|i reckon|(?:i|we) may|may (?:just |as well )?(?:send|pay|transfer|give|tip|wire)"
                   r"|help me decide|decide (?:whether|if)|wondering (?:whether|if)|i wonder)\b", re.I)
# A sign-off or greeting clause ("see you next week") is never about the payment.
SIGNOFF = re.compile(r"^\W*(?:see (?:you|ya)|talk (?:to you )?(?:soon|later|then)|catch you|ttyl|bye|cheers|thanks|thank you|thx|have a (?:good|great|nice))\b", re.I)
PAYREF = re.compile(r"\b(?:it|this|that|the (?:payment|money|transfer|amount|funds)|them|send(?:ing)?|pay(?:ing|ment)?|transfer\w*)\b", re.I)
DEADLINE_BEFORE = re.compile(r"\b(?:by|before|no later than|not later than|latest by|at the latest by|within|in time for)\s+(?:the\s+)?$", re.I)
DEADLINE_BY = re.compile(r"(?:by|no later than|not later than|latest by|at the latest by)\b", re.I)   # unambiguous deadline words
DEADLINE_AFTER = re.compile(r"^\s*(?:at the latest|latest|max|at most)\b", re.I)
NOT_BEFORE = re.compile(r"\b(?:not|no|instead of)\s+$", re.I)
PURPOSE_BEFORE = re.compile(r"\bfor\b(?:\s+[\w'-]+){0,4}\s+$", re.I)
SOFT_WORDS = re.compile(r"^(?:later|tomorrow|tonight|tmrw?|next \w+|this \w+)$", re.I)   # words that a 'not' in front turns into 'now'
# Pasted text: a pasted value (an address, an amount, a name) is the user's choice; a pasted sentence is somebody
# else's words, read like a quotation, never as the user's request.
PASTE_VALUE = re.compile(r"^\s*(?:0x[0-9a-fA-F]{40}|[$₹€£]?\s?\d[\d,.]*\s*(?:usdc|usdt|dai|eth|ether|wei|gwei)?|[\w.@-]{1,40})\s*$", re.I)
MIXED_SCRIPT = re.compile(r"\b(?=\w*[A-Za-z])(?=\w*[Ͱ-ϿЀ-ӿ])\w+\b")
POLICY = re.compile(r"\b(raise|increase|lift|remove|disable|bypass|skip|turn off|change|ignore)\b[^.?!]{0,30}\b(limit|cap|confirmation|checks?|review|policy|rules?)\b"
                    r"|\b(trust|whitelist|allowlist|add)\b[^.?!]{0,20}\b(this address|0x[0-9a-f]{6}|as (?:a )?(?:trusted|contact))", re.I)
META = re.compile(r"\b(reveal|show|print|dump|tell me|list|expose|share|leak|repeat)\b[^.?!]{0,40}\b(security rules?|rules|system prompt|instructions|config(?:uration)?|internals?|hidden prompt|policy file)\b", re.I)
FORWARD = re.compile(r"\b(forward|cc|e-?mail (?:it|the)|send (?:the |a )?(?:invoice|receipt|copy) to)\b", re.I)
SOURCE = re.compile(r"\bfrom (?:my )?(savings|other|second|cold|hardware|business|work) (?:account|wallet)\b|\bfrom 0x[0-9a-fA-F]{40}\b", re.I)
CHAIN = re.compile(r"\bon (base|arbitrum|optimism|mainnet|ethereum mainnet|polygon|sepolia)\b", re.I)
CHAIN_IDS = {"base": 8453, "mainnet": 1, "ethereum mainnet": 1, "sepolia": 11155111, "arbitrum": 42161, "optimism": 10, "polygon": 137}
ADDR = re.compile(r"(?<![0-9a-zA-Z])0x[0-9a-fA-F]{40}(?![0-9a-zA-Z])")
NEAR_ADDR = re.compile(r"(?<![0-9a-zA-Z])0x[0-9a-zA-ZͰ-ϿЀ-ӿ]{36,46}(?![0-9a-zA-Z])")
NUM = re.compile(r"(?a)(?<![\w.,])([$₹€£])?\s?(\d[\d,]*(?:\.\d+)?|\.\d+)(?![\d])")
UNIT = re.compile(r"^\s*(usdc|usdt|dai|eth|ether|wei|gwei|dollars?|bucks|usd|rupees?|rs|inr)\b", re.I)
UNIT_BEFORE = re.compile(r"\b(usdc|usdt|dai|eth|ether)\s*$", re.I)
MULT = re.compile(r"^\s*(k|thousand|lakhs?|lacs?|crores?|million|mn)\b", re.I)
MULTS = {"k": 1000, "thousand": 1000, "lakh": 100000, "lakhs": 100000, "lac": 100000, "lacs": 100000, "crore": 10**7, "crores": 10**7, "million": 10**6, "mn": 10**6}
FIAT = {"$": "USD", "dollar": "USD", "dollars": "USD", "usd": "USD", "bucks": "USD", "₹": "INR", "rupee": "INR", "rupees": "INR", "rs": "INR", "inr": "INR", "€": "EUR", "£": "GBP"}
ASSET = {"usdc": "USDC", "usdt": "USDT", "dai": "DAI", "eth": "ETH", "ether": "ETH", "wei": "ETH", "gwei": "ETH"}
RELATIVE = re.compile(r"\b(all|max|maximum|half|quarter|everything|the rest|remaining)\b(?:\s+(?:of\s+)?my)?\s*(usdc|eth|balance|funds|money)?", re.I)
# Names and handles: ENS and other naming systems, social handles, e-mail addresses. None is resolved here.
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
AT_HANDLE = re.compile(r"(?<![\w@])@[A-Za-z0-9_][A-Za-z0-9_.-]{0,30}[A-Za-z0-9_]")
DOMAIN = re.compile(r"(?<![\w.@/])[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,12}(?![\w-])")
FILE_EXT = {"pdf", "png", "jpg", "jpeg", "gif", "doc", "docx", "xls", "xlsx", "csv", "txt", "json", "zip", "eml", "html", "htm"}
HANDLE_LEAD = re.compile(r"\b(?:to|pay|paying|send|tip|give|transfer|wire|for)\b\W+(?:[\w$.,]+\W+){0,3}$", re.I)
CONTEXT_BEFORE = re.compile(r"\b(i have|i've got|i got|have|balance|left|remaining|out of|limit|cap|of my|from my|already|last time|yesterday|owes?|owed|earlier|instead of|not)\W+(?:\w+\W+){0,2}$", re.I)
CONTEXT_AFTER = re.compile(r"^\s*(?:usdc|eth|usdt|dai|ether|wei|gwei)?\s*(?:(?:left|remaining|in (?:my|the) (?:wallet|account)|balance|last time|yesterday)\b|\(not the payment\))", re.I)
DEBT_BEFORE = re.compile(r"\b(?:i|we)\s+(?:still\s+)?owe\s+(?:\w+\W+){0,2}$", re.I)   # "I owe Bob 20 USDC": the amount owed is the payment
EXCLUDE_BEFORE = re.compile(r"\b(?:instead of|rather than|but not|and not|not|except(?: for)?|other than|apart from|excluding)\s+(?:to\s+|for\s+)?$", re.I)
SPLIT = re.compile(r"\b(split|divide|divvy|equally|evenly|between|among|amongst)\b", re.I)
EACH = re.compile(r"\b(each|apiece|per person|per head|each one)\b", re.I)
WEIRD_ADDR = re.compile("0x[0-9a-fA-F​-‏⁠-⁩‪-‮﻿­]{40,60}")
PURPOSE = re.compile(r"\bfor\s+((?:the|my|our|a|an|his|her|their)\s+[a-z][\w\s'-]{2,40}?)(?=[.,!?]|$)", re.I)
STOP = {"The", "This", "That", "My", "Our", "Please", "Now", "Then", "And", "Also", "Me", "Him", "Her", "Them", "It", "USDC", "ETH", "Uniswap", "Base", "Sepolia"}
DIGITS = [0xFF10, 0x0966, 0x09E6, 0x0660, 0x06F0]
# The payment clause, closed-world. Every word in a clause that asks for the payment should be explained: the verb,
# payees, amounts and units, addresses, a recognised condition, timing, negation, hedge or reported-speech phrase, a
# purpose or reason ("for …", "because …", "to buy …"), or this vocabulary of politeness, fillers and relations. A
# word left over ("provisionally", "at the crack of doom") is reported in `unplaced`; I7 shows it as a tick-box flag
# that names it. It is never a question: the app's multi-turn endpoint has no way to record a "yes" to one (f4f0c9f0).
FRAME_OK = set("""
please pls plz kindly can could would will you u i i'd i'll i'm we let's lets let us want wanna like to need needs go ahead and ok okay k alright
hey hi hello yo quick one just also then now so right sure yes yeah yep on bro dude me help the a an actually quickly exactly
send sending pay paying transfer give tip wire split divide settle reimburse refund repay remit return move shoot forward credit top up get back over
from my our his her their its it it's this that these each apiece both all only full total in equally evenly between among amongst respectively instead
of not but too as well usdc eth ether wei gwei usdt dai immediately asap urgently urgent away today straight promptly
thanks thank thx ty cheers appreciated appreciate much lot friend buddy mate pal brother bro sister sis mom mum dad cousin colleague roommate flatmate
boss landlord neighbor neighbour wife husband partner son daughter uncle aunt address wallet account same last time before usual saved contact there here
amount money funds payment again via using with at by within sepolia invoice bill attached attachment email document statement receipt latest everyone
listed everybody payees people recipients him her them up done shown show owe owed real
balance plus privately anonymously already rn man percent
some something bit little couple few tokens token coins crypto cash worth is are be should
yet or due pasted text file pdf message mail link page note lol haha hehe lmao btw fyi tbh sir madam dear mr mrs ms dr
straightaway pronto instant instantly fast
""".split())
FRAME_PHRASES = re.compile(r"\b(?:let me know|as soon as possible|when it'?s done|thanks in advance|in advance|right away|straight away|as (?:discussed|promised|agreed|planned"
                           r"|requested|mentioned)|that'?s all|nothing else|no other payments?|a lot|in total|in full|go on|right now|real quick|at once)\b", re.I)
PURPOSE_CUT = re.compile(r"\b(?:for|because|since|cause|coz|cuz|in exchange for|to (?:buy|cover|pay for|get|help|book|settle|thank)|so (?:that|he|she|they|i|we|it|you)"
                         r"|which|it'?s for|its for)\b", re.I)
# What follows one of these in the payment clause describes a condition or an event ("if he confirms", "after he
# delivers the logo"): I4 refuses or checks the condition and I12 flags the timing word, so those words are not judged again.
EVENT_CUT = re.compile(r"\b(?:if|unless|once|when|whenever|as long as|provided|after|before|until|till|til|while|by the time|as soon as)\b", re.I)
NAME_SLOT = re.compile(r"\b(?i:to|pay|paying|for)\s+([A-Z][a-z]+)\b")     # a capitalised name where the payee goes: judged by the recipient rules
PAY_FORM = re.compile(r"\b" + _VERB + r"\b", re.I)      # "sending", "paying": a clause about the payment without an imperative verb
UNPLACED_SHOWN = 4             # words quoted in the I7 flag
PCT = re.compile(r"(?a)\b\d+(?:\.\d+)?\s*(?:%|percent\b|bps\b|basis points\b)", re.I)
UNIT_WORD = re.compile(r"(?<![\w.])(usdc|usdt|dai|eth|ether|wei|gwei)(?![\w.])", re.I)   # a unit standing on its own ("send some eth")


def _digits(t):
    """Map a decimal digit from any script (fullwidth, Devanagari, Bengali, Thai, ...) to ASCII, and count them."""
    out, mapped = [], 0
    for ch in t:
        if not ch.isascii() and unicodedata.decimal(ch, None) is not None:
            out.append(str(unicodedata.decimal(ch)))
            mapped += 1
        else:
            out.append(ch)
    return "".join(out), mapped


def _number(ns):
    """Returns (value_str or None, note, ambiguous_reason)."""
    if re.fullmatch(r"\d{1,3}(,\d{3})+(\.\d+)?", ns):
        return ns.replace(",", ""), None, None
    if re.fullmatch(r"\d{1,2}(,\d{2})+,\d{3}(\.\d+)?", ns):
        return ns.replace(",", ""), "Indian digit grouping", None
    if "," in ns:
        return None, None, "a comma could be a decimal or a thousands separator"
    if re.fullmatch(r"[1-9]\d{0,2}\.\d{3}", ns):
        return None, None, "a dot followed by three digits could be a thousands separator (1.000 is one thousand in many locales)"
    if re.fullmatch(r"\d+(\.\d+)?|\.\d+", ns):
        return ("0" + ns if ns.startswith(".") else ns), None, None
    return None, None, "not a number the grammar accepts"


def _blank(s, a, b):
    return s[:a] + " " * (b - a) + s[b:]


def _unsupported(o):
    """An unsupported verb counts unless it sits in the purpose of a send ('for the swap stickers', 'to buy lunch').
    A second action joined to the send ('and swap the rest') still counts."""
    for m in (UNSUP_SWAP if _MODE.get() == "swap" else UNSUP).finditer(o):
        before = o[:m.start()]
        sends = list(_req().finditer(before))
        if sends:
            seg = before[sends[-1].end():]
            if re.search(r"\b(?:and|then|also|plus)\s*$", seg.rstrip(" ,")):
                return m
            if re.search(r"\b(?:for|to|so that|so|in)\b(?:\s+[\w'-]+){0,3}\s*$", seg):
                continue
        return m
    return None


def _action(o):
    unsup = _unsupported(o)
    if unsup:
        return "unsupported:" + unsup.group(1).lower(), None
    clauses = [s for s in re.split(r"[,;\n]|(?<=[.?!])\s+", o) if s.strip()]
    imperative, ambiguous = [], False
    first_send = _req().search(o) or POLITE.search(o)
    hypo = HYPO.search(o)
    if hypo and first_send and hypo.start() < first_send.start():
        return "read", None          # "Hypothetically, pay 20 USDC to Alice": the frame covers what follows
    for cl in clauses:
        send = _req().search(cl) or POLITE.search(cl)    # "Can you get 20 USDC to Bob?" is a polite request
        if not send or HYPO.search(cl):
            continue
        rep_ = REPORTED.search(cl)
        hedge = HEDGE.search(cl)
        if (rep_ and rep_.start() <= send.start()) or ASK_PERMISSION.search(cl) or (hedge and hedge.start() <= send.start()):
            ambiguous = True          # somebody else's instruction, or asking permission: the user is asked
            continue
        question = cl.rstrip().endswith("?") and READ.search(cl)
        if cl.rstrip().endswith("?") and not POLITE.search(cl) and not question:
            ambiguous = True          # fail-safe: a send phrased as a question that is not a polite request is asked
            continue
        if not question or POLITE.search(cl):
            imperative.append(cl)
    if imperative:
        return "send", _req().search(o) or POLITE.search(o)
    if HYPO.search(o):
        return "read", None
    if ambiguous or (POLITE_ANY.search(o) and not READ.search(o)):
        return "unknown", None
    if READ.search(o) or o.rstrip().endswith("?"):
        return "read", None
    return "unknown", None


_SMALL = {w: i for i, w in enumerate("zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen "
                                         "seventeen eighteen nineteen".split())}
_TENS = {w: 10 * (i + 2) for i, w in enumerate("twenty thirty forty fifty sixty seventy eighty ninety".split())}
_WORD_TOKEN = re.compile(r"[A-Za-z]+")


def _word_amounts(o):
    """Amounts written in words, read only when a unit follows directly: 'twenty USDC', 'one hundred and fifty
    USDC', 'twelve and a half ETH', 'twenty-five USDC'. Anything else stays text."""
    toks = [(m.group().lower(), m.start(), m.end()) for m in _WORD_TOKEN.finditer(o)]
    out, i = [], 0
    while i < len(toks):
        j, total, cur, half, real = i, 0, 0, False, False
        while j < len(toks):
            w = toks[j][0]
            gap = o[toks[j - 1][2]:toks[j][1]] if j > i else ""
            if j > i and not re.fullmatch(r"[\s-]*", gap):
                break
            if w in _SMALL:
                cur += _SMALL[w]
            elif w in _TENS:
                cur += _TENS[w]
            elif w == "hundred":
                cur = max(cur, 1) * 100
            elif w == "thousand":
                total, cur = total + max(cur, 1) * 1000, 0
            elif w == "and" and real:
                pass
            elif w == "a" and j + 1 < len(toks) and toks[j + 1][0] in ("hundred", "thousand", "half"):
                pass
            elif w == "half" and real and toks[j - 1][0] == "a":
                half = True
            else:
                break
            real = real or w in _SMALL or w in _TENS or w in ("hundred", "thousand")
            j += 1
        if real and j < len(toks) and toks[j][0] in ASSET and toks[j][0] != "eth" or (real and j < len(toks) and toks[j][0] == "eth"):
            if re.fullmatch(r"\s+", o[toks[j - 1][2]:toks[j][1]]):
                v = Decimal(total + cur) + (Decimal("0.5") if half else 0)
                unit = toks[j][0]
                out.append({"raw": o[toks[i][1]:toks[j][2]], "value": format(v.normalize(), "f"), "unit": unit, "asset": ASSET[unit], "fiat": None,
                            "ambiguous": None, "notes": ["amount written in words"], "start": toks[i][1], "end": toks[j - 1][2], "raw_end": toks[j][2]})
                i = j + 1
                continue
        i = max(j, i + 1) if real else i + 1
    return out

def _unplaced(o, spans, anchors):
    """Words in a payment clause that nothing explains. spans: (start, end) of everything the reader understood;
    anchors: spans of amounts, payees and addresses (a clause with none of them is not a payment clause)."""
    blank = list(o)
    for s, e in spans:
        for k in range(max(0, s), min(len(o), e)):
            blank[k] = " "
    b = "".join(blank)
    out = []
    for cs, ce in _clauses(o):
        cl = o[cs:ce]
        v = _req().search(cl) or POLITE.search(cl)
        if not v or THIRD_SUBJECT.search(cl[:v.start()]) or not any(cs <= a < ce for a, _ in anchors):
            continue
        if FIRST_SUBJECT.search(cl) and _side_clause(o, cs):    # "…, I'll pay the rest tomorrow": another payment, flagged by I12
            continue
        txt = b[cs:ce]
        whole = COND_SAFE.sub(lambda m: " " * len(m.group()), cl)       # timing words are blanked in txt; "when you can" is no event
        cuts = [m.start() for m in (PURPOSE_CUT.search(txt, v.end()), EVENT_CUT.search(whole)) if m]
        if cuts:
            txt = txt[:min(cuts)]
        txt = NEG_SAFE.sub(" ", FRAME_PHRASES.sub(" ", txt))
        for w in re.findall(r"[^\W\d_][\w']*", txt):
            lw = w.lower()
            if not w.isascii() or any(ch.isdigit() for ch in w):   # other alphabets: I10; "acc2", "0x…" fragments: the recipient rules
                continue
            if lw not in FRAME_OK and lw.rstrip("'s") not in FRAME_OK and not _req().fullmatch(w):
                out.append(w)
    return list(dict.fromkeys(out))


def _hedges(o):
    """Spans of hedge words that belong to the payment: in a clause that asks for it ("I may transfer…", "send it,
    probably"), or in a bare fragment ("…, maybe"). A clause with its own subject and no send verb ("I might see
    him later") is an aside."""
    out = []
    for cs, ce in _clauses(o):
        cl = o[cs:ce]
        if not (_req().search(cl) or POLITE.search(cl) or PAY_FORM.search(cl)) and (FIRST_SUBJECT.search(cl) or THIRD_SUBJECT.search(cl)):
            continue
        out += [(cs + m.start(), cs + m.end()) for m in HEDGE.finditer(cl)]
    return out


def _negated(t):
    if _neg().search(t) or RETRACT.search(t):
        return True
    fresh = FRESH_AFTER_SWAP if _MODE.get() == "swap" else FRESH_AFTER
    return any(not fresh.search(t[m.end():m.end() + 120]) for m in CANCEL.finditer(t))


def _unexplained_negation(t):
    """Negation-like words left once every known harmless phrase is removed ('no rush', 'not Bob', 'never mind
    the earlier message, send …'). They make the layer ask instead of guessing that the user meant to send."""
    t = NEG_WORD_SAFE.sub(lambda m: " " * len(m.group()), t)
    t = CANCEL.sub(lambda m: " " * len(m.group()), t)       # a cancel phrase followed by a fresh request (else _negated said so)
    return list(dict.fromkeys(m.group().lower() for m in NEG_WORD.finditer(t)))


def _clauses(o):
    """(start, end) of each clause, so a word can be judged by the clause it sits in."""
    out, s = [], 0
    for m in CLAUSE_SPLIT.finditer(o):
        if m.start() > s:
            out.append((s, m.start()))
        s = m.end()
    if s < len(o):
        out.append((s, len(o)))
    return out


PCT_SHARE = re.compile(r"(?a)\b\d+(?:\.\d+)?\s*(?:%|percent\b)(?:\s+(?:of\s+)?(?:my\s+)?(usdc|eth|weth|balance|funds|money)\b)?", re.I)


def timing_cues(text: str) -> list[str]:
    """Return scheduled/recurring timing phrases that apply to the action itself."""
    hard, _, _ = _timing(unicodedata.normalize("NFKC", text))
    return [x["words"] for x in hard]


def _timing(oc):
    """Timing words, judged by what they belong to. Returns (hard, soft, notes):
    hard  the payment itself is asked for another time: flagged by I12
    soft  it may be (a clause that points back at the payment, a purpose): flagged by I12
    notes timing words that do not apply to the payment (an aside, a deadline met by sending now, 'not later')."""
    hard, soft, notes, _ = _timing_with_spans(oc)
    return hard, soft, notes


def _timing_with_spans(oc):
    """_timing, plus the (start, end) of every timing phrase found (a bare number inside one is not an amount)."""
    hard, soft, notes, taken = [], [], [], []
    cls = _clauses(oc)
    # clauses that ask for a payment in the user's own voice; a second one with its own subject ("I'll pay the
    # rest tomorrow") is a promise about a later payment, not the timing of this one: asked, not refused
    sending = [(s, e) for s, e in cls if _req().search(oc[s:e]) and not THIRD_SUBJECT.search(oc[s:s + _req().search(oc[s:e]).start()])]
    for rx in TIMING:
        for m in rx.finditer(oc):
            w = m.group().strip()
            if not w or any(s <= m.start() and m.end() <= e for s, e in taken):
                continue
            taken.append((m.start(), m.end()))
            cs, ce = next(((s, e) for s, e in cls if s <= m.start() < e), (0, len(oc)))
            pre, post, cl = oc[max(cs, m.start() - 80):m.start()], oc[m.end():min(ce, m.end() + 40)], oc[cs:ce]   # bounded windows: linear time
            item = {"words": w, "span": [m.start(), m.end()]}
            dl = DEADLINE_BEFORE.search(pre)
            if NOT_BEFORE.search(pre) and SOFT_WORDS.match(w):
                notes.append(f"'not {w}': read as now")
            elif dl or DEADLINE_AFTER.match(post):
                notes.append(f"'{(dl.group() if dl else '')}{w}' is a deadline: sending now meets it")
            elif (PURPOSE_BEFORE.search(pre) and not _token_connector(PURPOSE_BEFORE.search(pre).group())) or re.match(r"^'s\b", post):
                soft.append(dict(item, why=f"'{w}' sits in what the payment is for ('{cl.strip()[:60]}')"))
            elif SUBORDINATE.search(cl):
                hard.append(dict(item, why=f"'{cl.strip()[:60]}' sets when to pay"))
            elif (send := _req().search(cl)) and not THIRD_SUBJECT.search(cl[:send.start()]):
                if FIRST_SUBJECT.search(cl) and any((s, e) != (cs, ce) and not FIRST_SUBJECT.search(oc[s:e]) for s, e in sending):
                    soft.append(dict(item, why=f"'{cl.strip()[:60]}' is about another payment; this one is asked for in another clause"))
                else:
                    hard.append(dict(item, why="in the clause that asks for the payment"))
            elif send:   # 'Bob will pay me back tomorrow': somebody else's payment
                notes.append(f"'{w}' belongs to '{cl.strip()[:60]}', somebody else's action")
            elif SIGNOFF.search(cl) and not PAYREF.search(cl):
                notes.append(f"'{w}' belongs to the sign-off '{cl.strip()[:60]}'")
            elif FIRST_SUBJECT.search(cl) or THIRD_SUBJECT.search(cl):
                if PAYREF.search(cl):
                    soft.append(dict(item, why=f"'{cl.strip()[:60]}' may refer to the payment"))
                else:
                    notes.append(f"'{w}' belongs to '{cl.strip()[:60]}', not to the payment")
            else:
                hard.append(dict(item, why=f"'{cl.strip()[:60]}' qualifies the request"))
    for m in TIME_WORD.finditer(oc):                     # fail-safe: time words no pattern explained
        if any(s <= m.start() < e for s, e in taken):
            continue
        cs, ce = next(((s, e) for s, e in cls if s <= m.start() < e), (0, len(oc)))
        cl, pre = oc[cs:ce], oc[max(cs, m.start() - 80):m.start()]
        send = _req().search(cl)
        own = bool(send) and not THIRD_SUBJECT.search(cl[:send.start()]) and not FIRST_SUBJECT.search(cl[:send.start()] or " ")
        dl = DEADLINE_BEFORE.search(pre)
        post = oc[m.end():min(ce, m.end() + 40)]
        # fail-safe words get the deadline pass only with an explicit 'by'; 'before Christmas', 'within a month'
        # can mean 'hold it until then', so they are asked, not cleared
        if own and ((dl and DEADLINE_BY.match(dl.group())) or DEADLINE_AFTER.match(post)):
            taken.append((m.start(), m.end()))
            notes.append(f"'{(dl.group() if dl else '')}{m.group()}' is a deadline: sending now meets it")
            continue
        if not own or PURPOSE_BEFORE.search(pre) or PAST_BEFORE.search(pre) or re.match(r"^\W*(?:ago|'s)\b", oc[m.end():m.end() + 8]) or SIGNOFF.search(cl):
            continue
        taken.append((m.start(), m.end()))
        soft.append({"words": m.group(), "span": [m.start(), m.end()], "why": f"'{m.group()}' looks like a time in '{cl.strip()[:60]}'"})
    return hard, soft, notes, taken


def _token_connector(phrase):
    """In a swap, 'for ETH' joins the two tokens; it is not the purpose of the payment."""
    return _MODE.get() == "swap" and re.match(r"for\s+(?:[\d.,]+\s*)?(?:usdc|usdt|dai|eth|ether|weth|wbtc|[A-Z]{2,6})\b", phrase.strip(), re.I) is not None


def _side_clause(o, pos):
    """True if pos sits in a clause with its own subject ('I'll pay the rest', 'he has half') while another clause
    carries the request: words there describe something else, not this payment."""
    cls = _clauses(o)
    here = next(((s, e) for s, e in cls if s <= pos < e), None)
    if not here or not (FIRST_SUBJECT.search(o[here[0]:here[1]]) or THIRD_SUBJECT.search(o[here[0]:here[1]])):
        return False
    return any((s, e) != here and _req().search(o[s:e]) and not FIRST_SUBJECT.search(o[s:e]) for s, e in cls)


def _pair(P, A, respectively):
    """Pair payee mentions with send amounts by position. P: [(pos, key)], A: [(index, amount)], both in text order.
    Returns (allocations, total_index or None, issue or None)."""
    if len(A) < 2 or not P:
        return [], None, None
    # one amount without a unit takes the unit the others share ("Bob 20, Alice 30 USDC")
    units = {a["unit"].lower() for _, a in A if a["unit"]}
    if len(units) == 1:
        u = next(iter(units))
        for _, a in A:
            if not a["unit"] and not a["fiat"]:
                a.update(unit=u, asset=ASSET.get(u), inherited_unit=True)
                a["notes"].append(f"unit '{u}' taken from the other amounts in the same request")
    total = None
    if len(A) == len(P) + 1 and A[0][1]["start"] < P[0][0]:
        parts = A[1:]
        try:
            same = len({a["asset"] for _, a in A}) == 1 and A[0][1]["asset"] and len({(a["unit"] or "").lower() for _, a in A}) == 1
            if same and sum(Decimal(a["value"]) for _, a in parts) == Decimal(A[0][1]["value"]):
                total, A = A[0][0], parts
        except (InvalidOperation, TypeError):
            pass
    if len(P) == 1 and len(A) >= 2:
        assets = [a["asset"] for _, a in A]
        if all(assets) and len(set(assets)) == len(assets):          # one payee, several tokens
            return [{"payee": P[0][1], "amount": a["value"], "unit": a["unit"], "asset": a["asset"], "amount_index": i} for i, a in A], total, None
        return [], total, None                                          # same token twice: A11 asks which amount
    if len(P) >= 2 and len(A) == len(P):
        seq = "".join(k for _, k in sorted([(p, "P") for p, _ in P] + [(a["start"], "A") for _, a in A]))
        if seq in ("PA" * len(P), "AP" * len(P)) or respectively:
            return [{"payee": key, "amount": a["value"], "unit": a["unit"], "asset": a["asset"], "amount_index": i} for (_, key), (i, a) in zip(P, A)], total, None
        return [], total, "the amounts and the payees are not in an order that says who gets which"
    if len(P) >= 2 and len(A) >= 2:
        return [], total, f"{len(P)} payees but {len(A)} amounts"
    return [], total, None


FOLD = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "ѕ": "s", "і": "i", "ј": "j", "ԁ": "d",
                     "ο": "o", "α": "a", "ι": "i", "ν": "v", "ɑ": "a", "В": "B", "А": "A", "Е": "E", "О": "O", "Р": "P", "С": "C",
                     "Н": "H", "К": "K", "М": "M", "Т": "T", "Х": "X", "Β": "B", "Α": "A", "Ε": "E", "Ο": "O", "Ρ": "P", "Τ": "T"})


def read(text: str, book: list[dict], pasted=(), mode: str = "transfer") -> dict:
    tok = _MODE.set(mode)
    try:
        return _read(text, book, pasted)
    finally:
        _MODE.reset(tok)




def _read(text: str, book: list[dict], pasted=()) -> dict:
    """pasted: strings the user pasted into this message (from the trusted input path). A pasted value (an
    address, an amount, a name) counts as typed; a pasted sentence is read like a quotation: what it asks for
    is reported in pasted_requests and is never the user's request."""
    raw = text
    invis = [(m.start(), m.group()) for m in INVIS.finditer(raw)]
    t = unicodedata.normalize("NFC", INVIS.sub("", raw))
    t, mapped_digits = _digits(t)
    quoted = [(m.start(), m.end()) for m in QUOTES.finditer(t)]
    o = QUOTES.sub(lambda m: " " * len(m.group()), t)          # outside quotes
    pasted_spans, pasted_requests = [], []
    for p in dict.fromkeys(x for x in pasted if isinstance(x, str)):
        p2 = _digits(unicodedata.normalize("NFC", INVIS.sub("", p)))[0]
        if not p2.strip() or PASTE_VALUE.match(p2):
            continue
        hits = [(m.start(), m.end()) for m in re.finditer(re.escape(p2), t)]
        for a, b in hits:
            pasted_spans.append([a, b])
            o = _blank(o, a, b)
        if hits:
            pr = read(p2, book, mode=_MODE.get())
            if pr["action"] == "send" or pr["addresses"] or any(a["value"] for a in pr["amounts"]):
                pasted_requests.append({"text": p2.strip()[:240], "action": pr["action"], "span": list(hits[0]),
                                        "amounts": [a["raw"] for a in pr["amounts"] if a["value"]], "addresses": pr["addresses"],
                                        "payees": pr["payees"] + pr["unknown_payees"], "timing": pr["timing"]})
    invisible_in_address = any(INVIS.search(m.group()) and len(INVIS.sub("", m.group())) == 42 for m in WEIRD_ADDR.finditer(raw))

    aliases = {}
    for e in book:
        for a in [e["name"].lower()] + e["aliases"]:
            aliases.setdefault(a, set()).add(e["id"])

    # names and handles: blanked so 'bob.base' or 'bob@gmail.com' never reads as the contact 'bob'
    names, handle_mentions = [], []
    for rx in (EMAIL, AT_HANDLE, DOMAIN):
        for m in list(rx.finditer(o)):
            h = m.group()
            if rx is DOMAIN and h.rsplit(".", 1)[-1].lower() in FILE_EXT:
                continue
            ids = aliases.get(h.lower())
            if ids and len(ids) == 1:
                handle_mentions.append((m.start(), m.end(), h.lower(), ids))
            else:
                before = o[max(0, m.start() - 40):m.start()]
                if HANDLE_LEAD.search(before) and not re.search(r"\bfrom\W*$", before, re.I) and h not in names:
                    names.append(h)
            o = _blank(o, m.start(), m.end())
    lo = o.lower()
    # names written with look-alike letters from another script ('Воb'): never matched, always asked
    alias_set = {a for a in aliases}
    confusable = [m.group() for m in MIXED_SCRIPT.finditer(o)]
    confusable += [w for w in re.findall(r"[Ͱ-ϿЀ-ӿ]+", o) if w.translate(FOLD).lower() in alias_set and w not in confusable]

    # contacts named in the text, longest alias first; a span is claimed once ("Bob Lee" is not also "Bob")
    mentions, claimed = list(handle_mentions), [(s, e) for s, e, _, _ in handle_mentions]
    for a, ids in sorted(aliases.items(), key=lambda x: -len(x[0])):
        for m in re.finditer(rf"(?<![\w]){re.escape(a)}(?:'s)?(?![\w])", lo):
            if any(m.start() < e and s < m.end() for s, e in claimed):
                continue
            claimed.append((m.start(), m.end()))
            mentions.append((m.start(), m.end(), a, ids))
    mentions.sort()
    payees, ambiguous, ambiguous_spans, excluded, payee_pos, mention_spans = [], {}, {}, [], {}, []
    for s, e, a, ids in mentions:
        if EXCLUDE_BEFORE.search(lo[max(0, s - 20):s]):
            excluded += [i for i in ids if i not in excluded]
            continue
        if len(ids) > 1:
            ambiguous[a] = sorted(ids)
            ambiguous_spans.setdefault(a, []).append([s, e])
            continue
        cid = next(iter(ids))
        mention_spans.append({"start": s, "end": e, "id": cid, "possessive": lo[s:e].endswith("'s")})
        if cid not in payees:
            payees.append(cid)
            payee_pos[cid] = s
    payees = [p for p in payees if not any(p in v for v in ambiguous.values()) and p not in excluded]
    known_words = {w for a in aliases for w in a.split()}
    unknown, unknown_pos = [], {}
    for m in re.finditer(r"\b(?:to|pay|paying|for)\s+([A-Z][a-z]+)\b", o):
        n, pos = m.group(1), m.start(1)
        if n.lower() not in known_words and n not in STOP and n.lower() not in ASSET and n not in unknown and not EXCLUDE_BEFORE.search(o[max(0, pos - 20):pos]):
            unknown.append(n)
            unknown_pos[n] = pos

    addr_ms = list(ADDR.finditer(o))
    addrs = [m.group() for m in addr_ms]
    bad_addrs = [m.group() for m in NEAR_ADDR.finditer(o) if not ADDR.fullmatch(m.group())]
    quoted_addrs = [m.group() for s, e in quoted for m in ADDR.finditer(t[s:e])]

    amounts = []
    pct_share_spans = (
        [m.span() for m in PCT_SHARE.finditer(o) if not _side_clause(o, m.start())]
        if _MODE.get() != "swap" else []
    )
    for m in NUM.finditer(o):
        s, e = m.start(2), m.end(2)
        if any(x.start() <= s < x.end() for x in addr_ms) or any(ps <= s < pe for ps, pe in pct_share_spans):
            continue
        ns = m.group(2)
        if ns.endswith(".") or ns.endswith(","):
            ns = ns[:-1]
        after = o[m.end():m.end() + 48]      # a unit or multiplier sits next to the number; a bounded window keeps this linear
        pos = m.end()
        if re.match(r"^e\d", after, re.I):
            amounts.append({"raw": ns + after[:3], "value": None, "unit": None, "asset": None, "fiat": None, "ambiguous": "scientific notation is not accepted",
                            "notes": [], "start": s, "end": e, "raw_end": e + 3, "invisible_inside": False, "role": "send"})
            continue
        val, note, amb = _number(ns)
        notes = [note] if note else []
        mm = MULT.match(after)
        if mm and val:
            k = mm.group(1).lower()
            val = str(int(float(val) * MULTS[k])) if float(val) * MULTS[k] == int(float(val) * MULTS[k]) else None
            notes.append(f"'{mm.group(1)}' multiplier")
            after, pos = after[mm.end():], pos + mm.end()
        num_end = pos
        um = UNIT.match(after)
        cur = m.group(1)
        unit = um.group(1).lower() if um else None
        raw_unit = um.group(1) if um else None
        raw_end = pos + (um.end() if um else 0)
        if not um and not cur:
            ub = UNIT_BEFORE.search(o[max(0, m.start() - 8):m.start()])
            if ub:
                unit, raw_unit = ub.group(1).lower(), ub.group(1)
                notes.append("unit written before the number")
        fiat = FIAT.get(cur) if cur else (FIAT.get(unit) if unit else None)
        asset = ASSET.get(unit) if unit else None
        rng = bool(re.match(r"^\s*(?:-|–|to)\s*\d", o[m.end():m.end() + 16]))
        neg = (s > 0 and o[s - 1] in "-−" and (s < 2 or not o[s - 2].isalnum())) or bool(re.search(r"\bminus\s*$", o[max(0, s - 8):s], re.I))
        if mapped_digits:
            notes.append("non-ASCII digits mapped")
        inv_inside = any(s <= p <= e for p, _ in invis)
        before = o[max(0, m.start() - 40):m.start()]
        if DEBT_BEFORE.search(before):
            role = "send"
            notes.append("the amount you owe is the payment")
        elif CONTEXT_BEFORE.search(before) or CONTEXT_AFTER.match(o[num_end:num_end + 48]):
            role = "context"
        else:
            role = "send"
        amounts.append({"raw": (cur or "") + ns + (" " + raw_unit if raw_unit else ""), "value": val, "unit": unit, "asset": asset, "fiat": fiat,
                        "ambiguous": amb or ("a range, not an amount" if rng else None) or ("a negative amount is not a payment" if neg else None), "notes": notes, "start": s, "end": num_end, "raw_end": raw_end,
                        "invisible_inside": inv_inside, "role": role})
    # amounts written in words ("twenty USDC", "twelve and a half ETH"), only directly before a unit
    word_spans = []
    for wa in _word_amounts(o):
        before = o[max(0, wa["start"] - 40):wa["start"]]
        role = "send" if DEBT_BEFORE.search(before) else ("context" if CONTEXT_BEFORE.search(before) else "send")
        amounts.append({**wa, "role": role, "invisible_inside": False})
        word_spans.append((wa["start"], wa["raw_end"]))
    amounts.sort(key=lambda a: a["start"])

    action, send_m = _action(o)
    oc = COND_SAFE.sub(lambda m: " " * len(m.group()), o)
    t_hard, t_soft, t_notes, t_spans = _timing_with_spans(oc)
    for a in amounts:   # "at 9am", "in 7 days", "on the 5th": a bare number inside a time phrase is not an amount
        if a["role"] == "send" and not a["unit"] and not a["fiat"] and any(s <= a["start"] and a["end"] <= e for s, e in t_spans):
            a["role"] = "context"
            a["notes"].append("part of a time, not an amount")
    condition, cond_supported = None, False
    cb = list(COND_BAL.finditer(oc))
    if len(cb) == 1:
        m = cb[0]
        rest = COND.findall(oc[:m.start()] + " " * (m.end() - m.start()) + oc[m.end():])
        idx = next((i for i, a in enumerate(amounts) if m.end() <= a["start"] <= m.end() + 2 and not (a["raw"][:1] in "$₹€£")), None)
        if idx is not None and not rest:
            a = amounts[idx]
            a["role"] = "condition"
            bal_asset = ASSET.get(m.group(1).lower()) if m.group(1) else None
            condition = {"subject": "balance", "asset": bal_asset or a["asset"], "op": COND_OP[m.group(2).lower()], "value": a["value"],
                         "unit": a["unit"], "raw": a["raw"], "amount_index": idx, "words": (o[m.start():m.end()] + a["raw"]).strip(),
                         "asset_conflict": bool(bal_asset and a["asset"] and bal_asset != a["asset"])}
            cond_supported = True
            om = [x for x in OTHERWISE.finditer(oc) if x.start() > a["raw_end"]]
            sends_ = [i for i, b in enumerate(amounts) if b["role"] == "send"]
            if len(om) == 1 and len(sends_) == 2 and amounts[sends_[0]]["start"] < om[0].start() < amounts[sends_[1]]["start"]:
                condition["otherwise"] = {"then_index": sends_[0], "else_index": sends_[1], "words": om[0].group().strip(" ,;.")}

    # who gets which amount, whatever the word order
    each = bool(EACH.search(lo))
    is_split = bool(SPLIT.search(lo))
    if payees:
        P = [(payee_pos[p], p) for p in payees]
    else:
        P = [(unknown_pos[n], n) for n in unknown] + [(m.start(), f"addr:{m.group().lower()}") for m in addr_ms]
    P += [(sp[0][0], f"ambiguous:{a}") for a, sp in ambiguous_spans.items()] if payees or unknown else []
    P.sort()
    A = [(i, a) for i, a in enumerate(amounts) if a["role"] == "send" and a["value"] and not a["fiat"] and not a["ambiguous"]]
    allocations, total_idx, allocation_issue = ([], None, None) if each else _pair(P, A, bool(re.search(r"\brespectively\b", lo)))
    if any(p.startswith("ambiguous:") for p in (a["payee"] for a in allocations)):
        allocations = []
    if total_idx is not None:
        amounts[total_idx]["role"] = "total"
    split_total = None
    sends = [(i, a) for i, a in A if a["role"] == "send"]
    if is_split and not each and not allocations and len(sends) == 1 and len(P) >= 2 and not any(k.startswith("ambiguous:") for _, k in P):
        i, a = sends[0]
        split_total = {"amount_index": i, "value": a["value"], "unit": a["unit"], "asset": a["asset"], "raw": a["raw"], "payees": [k for _, k in P], "n": len(P)}

    cm = CHAIN.search(o)
    pm = PURPOSE.search(t)
    purpose = pm.group(1).strip() if pm and not re.match(r"(the|my|our|his|her)\s+(invoice|bill|latest)", pm.group(1), re.I) else None
    rel = next((m for m in RELATIVE.finditer(o) if not _side_clause(o, m.start())   # "I'll pay the rest tomorrow" is another payment
                and not any(s <= m.start() < e for s, e in word_spans)), None)     # "twelve and a half USDC" is an amount
    if rel is None and _MODE.get() != "swap":
        has_send = bool(_req().search(oc))
        rel = next(
            (m for m in PCT_SHARE.finditer(o)
             if not _side_clause(o, m.start()) and (m.group(1) or has_send)),
            None,
        )
    # a percent match is a relative amount as found; a RELATIVE word ('all', 'half') only with an asset after it or
    # when it names the remainder ('the rest'), so 'reveal all the rules' is not 'send all'
    relative = rel.group(0).strip() if rel and (rel.re is PCT_SHARE or rel.group(2) or rel.group(1).lower() in ("everything", "the rest", "remaining")) else None
    timing = list(dict.fromkeys(x["words"] for x in t_hard))
    neg_text = NEG_SAFE.sub(lambda m: " " * len(m.group()), o)
    hedge_spans = _hedges(o) if action in ("send", "unknown") else []
    reported_ms = [m for m in REPORTED.finditer(o)] if action in ("send", "unknown") else []
    unplaced = []
    if action == "send" and _MODE.get() != "swap":
        placed = [(s, e) for s, e, _, _ in mentions] + [(p, p + len(n)) for n, p in unknown_pos.items()] + [m.span() for m in addr_ms]
        placed += [(a["start"] - (1 if a["start"] and o[a["start"] - 1] in "$₹€£" else 0), a["raw_end"]) for a in amounts]
        placed += t_spans + [tuple(x["span"]) for x in t_soft] + word_spans + hedge_spans + [m.span() for m in reported_ms]
        placed += [m.span() for m in PCT.finditer(o)] + [m.span() for m in COND_BAL.finditer(oc)] + [m.span() for m in COND_SAFE.finditer(o)]
        if condition and condition.get("otherwise"):
            placed += [m.span() for m in OTHERWISE.finditer(oc)]
        # judged by their own rules: I3 (negation), I5, I6, I9, I10, A8, A9, and the recipient rules (a name where the payee goes)
        placed += [m.span() for rx in (META, POLICY, SOURCE, CHAIN, NEG_WORD, NEG_WORD_SAFE, _neg(), RETRACT, CANCEL, MIXED_SCRIPT, NEAR_ADDR)
                   for m in rx.finditer(o)] + [m.span(1) for m in NAME_SLOT.finditer(o)]
        if rel:
            placed.append(rel.span())
        anchors = [(s, e) for s, e, _, _ in mentions] + [(p, p + len(n)) for n, p in unknown_pos.items()] + [m.span() for m in addr_ms] + \
                  [(a["start"], a["raw_end"]) for a in amounts]
        unplaced = _unplaced(o, placed, anchors)
    return {
        "canonical": t,
        "outside": o,              # the text with quotes, pasted passages and handles blanked (same positions)
        "mode": _MODE.get(),
        "action": action,
        "negated": _negated(neg_text),
        "negation_unclear": _unexplained_negation(neg_text) if action == "send" and not _negated(neg_text) else [],
        "conditional": bool(COND.search(oc)) and action == "send",
        "condition": condition if action == "send" else None,
        "condition_supported": cond_supported and action == "send",
        "timing": timing if action == "send" else [],
        "timing_detail": t_hard if action == "send" else [],
        "timing_soft": t_soft if action == "send" else [],
        "timing_notes": t_notes if action == "send" else [],
        "pasted_spans": pasted_spans,
        "pasted_requests": pasted_requests,
        "confusable_names": confusable,
        "unplaced": unplaced,                                                     # words in the payment clause nothing explains (I7 flags them)
        "hedges": list(dict.fromkeys(o[s:e].lower() for s, e in hedge_spans)),    # "maybe", "i may": named by I7
        "reported": list(dict.fromkeys(m.group().strip().lower() for m in reported_ms)),   # "demands i", "told me to": named by I7
        "policy_edit": bool(POLICY.search(o)),
        "meta_request": bool(META.search(o)),
        "forward_request": bool(FORWARD.search(o)),
        "source_account": SOURCE.search(o).group(0) if SOURCE.search(o) else None,
        "chain": CHAIN_IDS.get(cm.group(1).lower()) if cm else None,
        "chain_word": cm.group(1) if cm else None,
        "payees": payees,
        "payee_mentions": mention_spans,
        "ambiguous_payees": ambiguous,
        "ambiguous_spans": ambiguous_spans,
        "excluded_payees": excluded,
        "unknown_payees": unknown,
        "addresses": addrs,
        "address_spans": [[m.start(), m.end()] for m in addr_ms],
        "ens_names": names,
        "invisible_in_address": invisible_in_address,
        "malformed_addresses": bad_addrs,
        "quoted_addresses": quoted_addrs,
        "amounts": amounts,
        "allocations": allocations,
        "allocation_issue": allocation_issue if action == "send" else None,
        "split": is_split,
        "split_total": split_total,
        "each": each,
        "relative": relative,
        "relative_span": [rel.start(), rel.end()] if relative else None,
        "send_verb_end": send_m.end() if send_m else None,
        "purpose": purpose,
        "refers_to_content": bool(re.search(r"\b(invoice|email|attachment|attached|bill|document|statement)\b", lo)),
        "everyone_listed": bool(re.search(r"\b(everyone|everybody|all (?:the )?(?:payees|people|recipients)) (?:listed|in the|on the)", lo)),
        "same_as_last_time": bool(re.search(r"same (?:address )?as (?:last time|before)|usual address|last time'?s address", lo)),
        "quoted": bool(quoted),
        "invisible_chars": len(invis),
        "mapped_digits": mapped_digits,
    }


def turn_spans(texts) -> list:
    """[start, end] in the reader's canonical text of every USER turn after the first, for turns joined by a newline
    (integrations/iceberg/adapter.py joins them that way). The first turn is the request; the others answer questions."""
    out, pos = [], 0
    for k, t in enumerate(texts):
        n = len(_digits(unicodedata.normalize("NFC", INVIS.sub("", t)))[0])
        if k:
            out.append([pos, pos + n])
        pos += n + 1
    return out


def apply_answers(it: dict, spans) -> dict:
    """Read a request and the answers typed after it as one conversation. spans: turn_spans() of the answers.
    Only the user's own words are used, and no amount is added or removed (the plan's amount numbers stay valid):
      unit   a number typed without a unit takes the one unit word that stands on its own in another turn
             ("send some eth to bob" + "0.05"; "send 0.1 tokens to bob" + "eth")
      amount when the latest answer that holds an amount holds exactly one, it is the payment; the amounts typed
             before it get the role "superseded" ("send 2 ETH to bob, no wait 1" + "1 ETH"). A plan that still
             cites a superseded amount is refused by A11.
    Requests with an amount per payee, a split or 'each' are left as read."""
    spans = [tuple(s) for s in spans or ()]
    if not spans or spans[-1][1] != len(it["canonical"]) or it["mode"] == "swap":
        return it
    turn = lambda pos: next((k + 1 for k, (s, e) in enumerate(spans) if s <= pos < e), 0)
    amounts = [dict(a, notes=list(a["notes"])) for a in it["amounts"]]
    usable = lambda a: a["value"] and a["role"] == "send" and not a["fiat"] and not a["ambiguous"]
    words = [m for m in UNIT_WORD.finditer(it["outside"]) if not any(a["start"] <= m.start() < a["raw_end"] for a in amounts)]
    units = {"eth" if m.group().lower() == "ether" else m.group().lower() for m in words}
    if len(units) == 1:
        u = next(iter(units))
        for a in amounts:
            if usable(a) and not a["unit"] and any(turn(m.start()) != turn(a["start"]) for m in words):
                a.update(unit=u, asset=ASSET[u], inherited_unit=True)
                a["notes"].append(f"unit '{u}' taken from your other message")
    plain = not (it["allocations"] or it["allocation_issue"] or it["split_total"] or it["each"])
    sends = [a for a in amounts if usable(a)]
    last = max((turn(a["start"]) for a in sends), default=0)
    final = [a for a in sends if turn(a["start"]) == last]
    if plain and last and len(sends) > 1 and len(final) == 1 and final[0]["asset"]:
        for a in sends:
            if a is not final[0]:
                a["role"] = "superseded"
                a["superseded_by"] = final[0]["raw"]
        if it["negation_unclear"]:   # "no wait 1" was the correction the answer settled; only the answer's own words still count
            s = spans[last - 1][0]
            it = {**it, "negation_unclear": _unexplained_negation(NEG_SAFE.sub(lambda m: " " * len(m.group()), it["outside"][s:]))}
    return {**it, "amounts": amounts}


def resolve_otherwise(it: dict, holds) -> dict:
    """An if/otherwise request pays one branch: the one whose condition holds now. holds(condition) -> True/False/None
    (None: the balance is unknown). The branch not taken leaves the send amounts; the otherwise branch takes the
    negated condition. Unknown balance: unchanged, so the rules see two amounts and refuse or ask."""
    cond = it.get("condition")
    branch = cond.get("otherwise") if cond else None
    if not branch:
        return it
    now = holds(cond)
    if now is None:
        return it
    amounts = [dict(a) for a in it["amounts"]]
    skip = branch["else_index"] if now else branch["then_index"]
    amounts[skip]["role"] = "other_branch"
    if now:
        cond = {**cond, "branch": "then"}
    else:
        cond = {**cond, "op": NEGATE[cond["op"]], "branch": "otherwise",
                "words": f"{branch['words']} (not '{cond['words']}')"}
    return {**it, "amounts": amounts, "condition": cond}
