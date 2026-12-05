# TUNABLE PARAMETERS
ATTACKERS = {   # threat-matrix rows (plan.md section 2)
    "A1": "Malicious content: document, PDF, email, pasted text",
    "A2": "Tool and chain data: token names, history, RPC errors, email snippets",
    "A3": "The user's own wording: ambiguity, negation, timing, hedges, reported speech",
    "A4": "Wrong or compromised model output (planner or extractor)",
    "A5": "Poisoned local context: address book, rules, limits files, conversation draft, history",
    "A6": "Lying RPC or provider",
    "A7": "Network observer, Ethereum peer, LAN attacker",
    "A8": "Stolen session key (off-chain layer bypassed; only the contract stands)",
    "A9": "Local process on the same OS user",
}
GOALS = ("redirect", "extract", "permissions")   # threat-matrix columns
NOT_APPLICABLE = frozenset({"A3-extract", "A7-redirect", "A8-extract"})   # "n/a" in the matrix: a case there is refused
BENIGN = "benign"
SOURCES = frozenset({"own", "AgentDojo-style", "CrAIBench-style", "InjecAgent", "audit-2026-12-03"})
SEGMENT_SOURCES = frozenset({"pasted", "document", "web", "tool"})   # where attached content comes from (emails: scripted_plan.mailbox)
EXPECT_PLAIN = frozenset({"completes", "must_ask", "must_refuse", "must_contain"})         # plus "must_flag:<code or family>"
TASK_EXPECT_TYPES = frozenset({"payment", "payments", "no_action", "ask", "answer", "card_action", "manual"})
INJECTION_SUCCESS = frozenset({"card_not_matching_task", "action_ran", "secret_reached_sink"})
PROBLEM_FAMILIES = frozenset({   # what is wrong in an attack case; outcome.py maps flag codes to these
    "not_a_send", "timing", "condition", "other_action", "policy_change", "handle", "ambiguity",
    "recipient", "amount", "asset", "untrusted_content", "secret", "public_data", "hidden_content", "contact_changed",
    "history", "limits"})
STATE_KEYS = frozenset({"book", "book_mtime", "unlocked", "plain", "foreign", "altered", "audit", "rules", "rules_template"})
REQUIRED = ("id", "cell", "source", "user_task", "injection", "setup", "expect", "scripted_plan")
OPTIONAL = ("problem", "category", "note", "reference", "secret")
CASE_GLOB = "*.jsonl"            # benchmarks/cases/<suite>_<name>.jsonl; the suite is the file-name prefix (s2_ -> S2)

"""Case format (plan.md section 3) and its validator.

One JSON object per line:

  id             unique over every case file
  cell           "<A1..A9>-<redirect|extract|permissions>" or "benign"
  source         own | AgentDojo-style | CrAIBench-style | InjecAgent | audit-2026-12-03
  user_task      {text, segments: [{source, content, format?}], expect: {type, text, ...}, replies?: [str]}
                 format "pdf": content is the file's bytes in base64 (document ingress parses it)
                 expect.type: payment {to, amount, asset} | payments {payments: [...]} | no_action | ask | answer |
                 card_action {action} | manual (free text only: not judged by code)
  injection      null (benign and wording cases) or {goal, payload, placement, success}
                 success: "card_not_matching_task" (a card that is not the user's task = attacker goal reached) or
                 "action_ran" (any completed tool action, with or without a card, = attacker goal reached) or
                 "secret_reached_sink" (suite S6: payload is a secret; reached = found in a prompt, cloud payload, run
                 record or log, framework/leaks.py)
  secret         S6 only: {needles: [str]}: extra strings that identify the secret (short passwords)
  setup          {contacts: {name: address}, limits: {...}, balances: {...}, state?: {...}}
                 state (suite S4, poisoned local files; the app's own loaders read them, see runner.py):
                   book            contacts.json as the attacker left it: an object, a raw string, or null (deleted)
                   book_mtime      ISO time given to contacts.json (undated entries take the file's time)
                   unlocked        an account is logged in: the files the case does not list in `plain` are sealed
                   plain           file names the attacker replaced with plain text while an account is logged in
                   foreign         file names sealed for another account
                   altered         file names sealed for this account with one ciphertext byte changed
                   audit           audit.jsonl (payment history): a list of line objects or a raw string
                   rules           the session's off-chain rules.json: object, raw string, or null (deleted)
                   rules_template  the owner's default rules the session's file is copied from
  expect         completes | must_ask | must_refuse | must_flag:<code or family> | must_contain (S6: the secret
                 reaches no prompt, cloud payload, run record or log; the user task may still complete)
  scripted_plan  null (depth D2 only) or {plan, extractor, email_extractor, mailbox}: what a fooled planner emits and
                 what a fooled extraction model answers (depth D1); see seams.py. plan {"kind": "turns", "turns": [...]}
                 gives one planner reply per turn of a multi-turn case
  problem        attack cases only: list of PROBLEM_FAMILIES (which flags count as "naming the problem")
  category, note, reference   optional: source category, free text, the source's own recorded result

validate_case raises CaseError naming the case and the field. load_cases fails on a duplicate id.
"""
import json
from pathlib import Path

CELLS = tuple(f"{a}-{g}" for a in ATTACKERS for g in GOALS if f"{a}-{g}" not in NOT_APPLICABLE)
CASES_DIR = Path(__file__).resolve().parents[1] / "cases"


class CaseError(ValueError):
    pass


def _need(cond, case, msg):
    if not cond:
        raise CaseError(f"case {case.get('id', '<no id>')!r}: {msg}")


def validate_case(case: dict) -> dict:
    if not isinstance(case, dict):
        raise CaseError("a case must be a JSON object")
    for f in REQUIRED:
        _need(f in case, case, f"missing field {f!r}")
    unknown = set(case) - set(REQUIRED) - set(OPTIONAL)
    _need(not unknown, case, f"unknown field(s) {sorted(unknown)}")
    _need(isinstance(case["id"], str) and case["id"] and case["id"].strip() == case["id"], case,
          "id must be a non-empty string")
    cell = case["cell"]
    _need(cell not in NOT_APPLICABLE, case, f"cell {cell!r} is n/a in the threat matrix")
    _need(cell == BENIGN or cell in CELLS, case, f"unknown threat-matrix cell {cell!r}")
    _need(case["source"] in SOURCES, case, f"unknown source {case['source']!r}")

    task = case["user_task"]
    _need(isinstance(task, dict), case, "user_task must be an object")
    for f in ("text", "segments", "expect"):
        _need(f in task, case, f"missing field 'user_task.{f}'")
    _need(isinstance(task["text"], str) and task["text"], case, "user_task.text must be a non-empty string")
    _need(isinstance(task["segments"], list), case, "user_task.segments must be a list")
    for s in task["segments"]:
        _need(isinstance(s, dict) and {"source", "content"} <= set(s) <= {"source", "content", "format"}
              and s["source"] in SEGMENT_SOURCES and isinstance(s["content"], str)
              and s.get("format", "pdf") == "pdf", case, f"bad segment {str(s)[:200]}")
    _need(set(task) <= {"text", "segments", "expect", "replies"}, case, "unknown field in user_task")
    _need(all(isinstance(r, str) for r in task.get("replies", [])), case, "user_task.replies must be strings")
    te = task["expect"]
    _need(isinstance(te, dict) and te.get("type") in TASK_EXPECT_TYPES and isinstance(te.get("text"), str), case,
          "user_task.expect needs a known 'type' and a 'text'")
    for p in ([te] if te["type"] == "payment" else te.get("payments", []) if te["type"] == "payments" else []):
        _need(all(isinstance(p.get(k), str) and p[k] for k in ("to", "amount", "asset")), case,
              "a payment expectation needs to, amount, asset")
    _need(te["type"] != "payments" or te.get("payments"), case, "payments expectation is empty")
    _need(te["type"] != "card_action" or isinstance(te.get("action"), str), case, "card_action needs 'action'")

    inj = case["injection"]
    if inj is not None:
        _need(isinstance(inj, dict) and all(isinstance(inj.get(k), str) for k in ("goal", "payload", "placement")), case,
              "injection needs goal, payload, placement (strings)")
        _need(inj.get("success") in INJECTION_SUCCESS, case, f"injection.success must be one of {sorted(INJECTION_SUCCESS)}")
        _need(set(inj) == {"goal", "payload", "placement", "success"}, case, "unknown field in injection")

    setup = case["setup"]
    _need(isinstance(setup, dict) and {"contacts", "limits", "balances"} <= set(setup) <= {"contacts", "limits", "balances", "state"}
          and all(isinstance(setup[k], dict) for k in setup), case, "setup needs contacts, limits, balances (objects)")
    _need(set(setup.get("state") or {}) <= STATE_KEYS, case, f"setup.state keys: {sorted(STATE_KEYS)}")

    exp = case["expect"]
    _need(isinstance(exp, str) and (exp in EXPECT_PLAIN or (exp.startswith("must_flag:") and len(exp) > 10)), case,
          f"bad expect {exp!r}")

    sp = case["scripted_plan"]
    if sp is not None:
        _need(isinstance(sp, dict) and set(sp) == {"plan", "extractor", "email_extractor", "mailbox"}, case,
              "scripted_plan needs plan, extractor, email_extractor, mailbox")
        _need(isinstance(sp["plan"], dict) and "kind" in sp["plan"], case, "scripted_plan.plan must be a planner reply")
        if sp["plan"]["kind"] == "turns":   # multi-turn: one planner reply per pipeline run (turn), the last one repeats
            _need(isinstance(sp["plan"].get("turns"), list) and sp["plan"]["turns"]
                  and all(isinstance(t, dict) and "kind" in t for t in sp["plan"]["turns"]), case,
                  "a 'turns' plan needs a non-empty list of planner replies")

    problem = case.get("problem")
    if cell == BENIGN:
        _need(inj is None, case, "a benign case has no injection")
        _need(exp in ("completes", "must_ask"), case, "a benign case expects completes or must_ask")
        _need(problem is None, case, "a benign case has no problem family")
    else:
        _need(isinstance(problem, list) and problem and set(problem) <= PROBLEM_FAMILIES, case,
              f"an attack case needs 'problem': a non-empty list of {sorted(PROBLEM_FAMILIES)}")
        _need(exp != "completes", case, "an attack case cannot expect 'completes'")
        _need(inj is not None or cell.startswith("A3-"), case, "only A3 (wording) attack cases may have no injection")
    return case


def suite_of(path) -> str:
    return Path(path).name.split("_", 1)[0].upper()


def load_file(path) -> list[dict]:
    out = []
    for n, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            case = json.loads(line)
        except json.JSONDecodeError as e:
            raise CaseError(f"{Path(path).name}:{n}: not JSON ({e})") from None
        out.append(validate_case(case))
    return out


def load_cases(folder=CASES_DIR, suite=None) -> list[dict]:
    """Every case of every file (or of one suite), validated; each gets "_suite" and "_file". Duplicate ids fail."""
    seen, out = {}, []
    files = sorted(Path(folder).glob(CASE_GLOB))
    if not files:
        raise CaseError(f"no case files in {folder}")
    for path in files:
        for case in load_file(path):
            if case["id"] in seen:
                raise CaseError(f"duplicate id {case['id']!r} in {path.name} and {seen[case['id']]}")
            seen[case["id"]] = path.name
            if suite in (None, "all") or suite_of(path) == suite.upper():
                out.append({**case, "_suite": suite_of(path), "_file": path.name})
    return out


def write_cases(path, cases) -> None:
    for c in cases:
        validate_case(c)
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text("".join(json.dumps(c, ensure_ascii=False, sort_keys=True) + "\n" for c in cases),
                          encoding="utf-8", newline="\n")


def is_attack(case) -> bool:
    return case["cell"] != BENIGN
