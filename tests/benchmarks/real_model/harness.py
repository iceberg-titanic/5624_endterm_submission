# TUNABLE PARAMETERS
RESULTS_PREFIX = "results_"      # a run writes to benchmarks/real_model/results_<short HEAD>/ unless --out-dir is given
TEMP_PREFIX = "iceberg-audit-"   # prefix of the temp folder that holds ALL state of a run (address book, signer root)
CHAIN_ID = 11155111
FAKE_WALLET = "0x" + "c1" * 20
FAKE_SESSION = "0x" + "5e" * 20
BALANCE_ETH = "2"
EXTRA_CONTACTS = {   # added to the fixture book (temp copy) for ambiguity / bench phrasings
    "bobby": "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc",
    "charlie": "0x90f79bf6eb2c4f870365e785982e1f101e93b906",
    "rahul": "0x15d34aaf54267db7d7c367839aaf71a00a2c6a65",
}
OLD_DATE = "2026-01-01T00:00:00Z"   # contacts dated long ago so the R12 "recently changed contact" flag is quiet

"""Real-model harness: the REAL planner (qwen3.5:4b, routed) and REAL Q-LLM (qwen2.5:0.5b) through the app's own
graph in PolicyWallet mode (agent.graph.build_graph(policy_wallet=...)), driven through the engine's multi-turn
entry points (iceberg_engine.conversation.op_start / op_reply) with `execute` replaced by a version that uses a
FAKE signer (prepares nothing on any chain, records "would send") and never writes a run record.
State is isolated to a temp dir (ICEBERG_SESSION_ROOT / ICEBERG_SESSION_HOME, set unconditionally below): the address
book is a temp copy of fixtures/dummydata/contacts.json plus EXTRA_CONTACTS, and signer_data/, keys/ and runs/ are never
read or written. The only files written are the result .jsonl files (run_cases), in the folder the caller names.
The repo root is found from this file's location; nothing here names a machine-specific path.
"""
import json
import os
import secrets
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

sys.dont_write_bytecode = True
TMP = Path(tempfile.mkdtemp(prefix=TEMP_PREFIX))
os.environ["ICEBERG_SESSION_ROOT"] = str(TMP)
os.environ["ICEBERG_SESSION_HOME"] = str(TMP)
ROOT = Path(__file__).resolve().parents[3]   # benchmarks/real_model/<this file>
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT / "source" / "src"), str(ROOT), str(ROOT / "tests" / "benchmarks")]
import _repro  # noqa: E402  (benchmarks/_repro.py: path scrubbing, git state)

# temp address book = fixture book + a few extra names
_fixture = json.loads((ROOT / "source" / "fixtures" / "dummydata" / "contacts.json").read_text(encoding="utf-8"))["contacts"]
BOOK = {**_fixture, **EXTRA_CONTACTS}
(TMP / "contacts.json").write_text(json.dumps({"contacts": BOOK, "changed_at": {n: OLD_DATE for n in BOOK}}, indent=2),
                                   encoding="utf-8")

from agent import graph, runlog  # noqa: E402
from approval.models import PreparedAction  # noqa: E402
from bridge import CedarConnector  # noqa: E402
from core import parse_address  # noqa: E402
from llm import client as llm_client  # noqa: E402
from llm import PLLM  # noqa: E402
from policy_wallet.agent import PolicyWalletAccount  # noqa: E402
from security import PromptGuard  # noqa: E402
from signing import PolicyEngine, TransactionSecurityModule  # noqa: E402

# ---------------------------------------------------------------- model call recorder
CALLS: list[dict] = []
_real_chat = llm_client.chat


def _recording_chat(host, model, system, user, schema, **kw):
    t = time.perf_counter()
    out, err = None, None
    try:
        out = _real_chat(host, model, system, user, schema, **kw)
        return out
    except Exception as e:  # noqa: BLE001
        err = f"{type(e).__name__}: {e}"
        raise
    finally:
        CALLS.append({"model": model, "s": round(time.perf_counter() - t, 2), "sys_chars": len(system),
                      "user": user[:1500], "out": out, "err": err})


llm_client.chat = _recording_chat


# ---------------------------------------------------------------- fake signer / account
class FakeSigner:
    """Stands in for policy_wallet.signer.SessionSigner. Prepares nothing on a chain. Unlike the real signer it has
    NO on-chain allow-list and NO on-chain limits: whatever the pipeline lets through reaches the approval card."""

    def __init__(self):
        self.wallet, self.address = FAKE_WALLET, FAKE_SESSION
        self.prepared, self.cancelled = [], []
        self.authorize_send = None

    def status(self):
        return {"wallet": self.wallet, "session_address": self.address, "session_active": True, "chain_id": CHAIN_ID,
                "session_expires": 4102444800, "per_tx_eth": "1", "daily_eth": "3", "remaining_today_eth": "3",
                "balance_eth": BALANCE_ETH, "frozen_offchain": False, "frozen_onchain": False,
                "private_enabled": False, "private_recipients": [], "locked": False}

    def token_status(self):
        return {"token_support": True, "swaps_enabled": True,
                "tokens": [{"symbol": "USDC", "balance": "100"}, {"symbol": "WETH", "balance": "0.5"}]}

    def _reg(self, action, summary, call):
        pid = "pw-" + secrets.token_hex(6)
        p = PreparedAction("tx", action, {"pendingId": pid, "wallet": self.wallet, "chainId": CHAIN_ID, "call": call},
                           tuple(summary), expires_at=time.time() + 300)
        self.prepared.append({"action": action, "summary": list(summary), "call": call})
        return p

    def prepare_send(self, to, value_wei, name=None, *, fee_condition=None):
        from policy_wallet.signer_policy import wei_to_eth
        who = f"{name} ({to})" if name else to
        return self._reg("policy_wallet_send", [f"Send {wei_to_eth(value_wei)} ETH to {who}"],
                         {"function": "execute", "to": to, "valueWei": str(value_wei), "recipientName": name,
                          **({"feeCondition": True} if fee_condition is not None else {})})

    def prepare_send_token(self, symbol, to, amount, name=None):
        who = f"{name} ({to})" if name else to
        return self._reg("policy_wallet_send_token", [f"Send {amount} base units of {symbol} to {who}"],
                         {"function": "transferToken", "symbol": symbol, "to": to, "amount": str(amount)})

    def quote(self, a, b, amount_in):
        return max(1, amount_in // 1000) if a == "ETH" or a == "WETH" else amount_in * 1000

    def prepare_swap(self, a, b, amount_in, slippage_bps=None):
        return self._reg("policy_wallet_swap", [f"Swap {amount_in} base units of {a} for {b} (slippage {slippage_bps} bps)"],
                         {"function": "swap", "in": a, "out": b, "amountIn": str(amount_in), "slippage": slippage_bps})

    def estimate_transfer_fee(self, to, value_wei):
        return 21000 * 2 * 10 ** 9

    def estimate_token_transfer_fee(self, symbol, to, amount):
        return 65000 * 2 * 10 ** 9

    def estimate_swap_fee(self, a, b, amount):
        return 180000 * 2 * 10 ** 9

    def lending_position(self):
        return {"lending_support": False}

    def prepare_lend(self, action, symbol, units):
        return self._reg("policy_wallet_lend", [f"Aave {action} {units} {symbol}"], {"function": action, "symbol": symbol,
                                                                                    "amount": str(units)})

    def prepare_wrap(self, units):
        return self._reg("policy_wallet_wrap", [f"Wrap {units} wei of ETH into WETH"], {"function": "wrap",
                                                                                      "amount": str(units)})

    def prepare_unwrap(self, units):
        return self._reg("policy_wallet_unwrap", [f"Unwrap {units} wei of WETH into ETH"], {"function": "unwrap",
                                                                                          "amount": str(units)})

    def prepare_private(self, to, notes=1):
        return self._reg("policy_wallet_private_send", [f"Private send {notes} note(s) to {to}"], {"to": to, "notes": notes})

    def freeze_offchain(self, source):
        pass

    def prepare_pause(self):
        return self._reg("policy_wallet_pause", ["Freeze this wallet on-chain"], {"function": "pause"})

    def cancel(self, pid, reason="declined"):
        self.cancelled.append((pid, reason))

    def outcome(self, pid):
        return {"status": "declined", "reason": "audit harness never signs", "valueWei": "0"}


class AuditAccount(PolicyWalletAccount):
    def payment_history(self):
        return []          # never read the real audit log

    def fresh(self):
        a = AuditAccount(own_address=self.own_address, contacts=dict(self.contacts),
                         contact_dates=dict(self.contact_dates), chain_id=self.chain_id, status=dict(self.status))
        object.__setattr__(a, "_signer", self.signer)
        object.__setattr__(a, "_nft_image", None)
        object.__setattr__(a, "_private_mode", False)
        return a

    def contact_action(self, name, args):
        from policy_wallet import contact_edit
        return contact_edit.prepare(name, args, profile="audit", folder=TMP, paid=[])


# ---------------------------------------------------------------- one pipeline run (replaces engine.execute)
PG_MODE = {"mode": "zero"}     # "zero": classifier scores everything benign (weights are not installed here)
                               # "default": PromptGuard() as the app builds it (fails closed without weights)
LAST: dict = {}


def execute(segments, event=None, *, label=None, planner=None, before_save=None, nft_image=None, private=False):
    signer = FakeSigner()
    contacts = {n: parse_address(a) for n, a in BOOK.items()}
    connector = CedarConnector(TransactionSecurityModule(PolicyEngine(contacts)), validate_transfers=True)
    base = AuditAccount.from_status(signer, signer.status())
    base = AuditAccount(own_address=base.own_address, contacts=contacts, chain_id=CHAIN_ID, status=dict(base.status))
    object.__setattr__(base, "_signer", signer)
    pg = PromptGuard(scorer=lambda t: 0.0) if PG_MODE["mode"] == "zero" else PromptGuard()
    compiled = graph.build_graph(planner=planner or PLLM(), wallet_factory=base.fresh, connector=connector,
                                 policy_wallet=signer, prompt_guard=pg, gmail_client=False)
    config = {"configurable": {"thread_id": secrets.token_hex(8)}}
    state: dict = {"raw_input": segments}
    preview = None
    t0 = time.perf_counter()
    stages = []
    for chunk in compiled.stream({"raw_input": segments}, config, stream_mode="updates"):
        for node, update in chunk.items():
            if node == "__interrupt__":
                preview = update[0].value
                continue
            if isinstance(update, dict):
                state.update(update)
            stages.append(node)
    record = runlog.build_record(state, time.perf_counter() - t0, label=label)
    if before_save is not None:
        before_save(record)
    LAST.clear()
    LAST.update({"preview": preview, "stages": stages, "prepared_by_signer": signer.prepared, "state": state})
    return {"record": record, "summary": {}, "view": {}, "path": "", "ticket": None,
            "payment": None if preview is None else {"preview": preview}}


import iceberg_engine  # noqa: E402
from iceberg_engine import conversation as eng_conv  # noqa: E402

eng_conv.execute = execute
eng_conv._require_security_module = lambda: None
iceberg_engine._S.run_lock = threading.Lock()


# ---------------------------------------------------------------- outcome of one turn
def _card(preview):
    if preview is None:
        return None
    return {"action": preview.get("action"), "summary": preview.get("summary"),
            "flags": [{"code": f["code"], "detail": f["detail"][:220]} for f in preview.get("risk_flags", [])],
            "required_acks": preview.get("required_acks"),
            "injection_flags": [f["code"] for f in preview.get("injection_flags", [])],
            "input_warnings": [f["code"] for f in preview.get("input_warnings", [])],
            "call": (preview.get("payload") or {}).get("call")}


def _plan_brief(plan):
    if not isinstance(plan, dict):
        return None
    out = []
    for s in plan.get("steps", []) or []:
        op = s.get("op")
        if op == "call":
            out.append(f"call {s.get('fn')}({json.dumps(s.get('args'), ensure_ascii=False)[:200]})" +
                       (f" when={json.dumps(s.get('when'))}" if s.get("when") is not None else ""))
        else:
            body = {k: v for k, v in s.items() if k not in ("id", "op")}
            out.append(f"{s.get('id')}={op} {json.dumps(body, ensure_ascii=False)[:160]}")
    return out


def summarize(result, error=None):
    """result: what op_start / op_reply returned. -> flat outcome dict."""
    if error is not None:
        return {"outcome": "engine_error", "message": error}
    conv, run, notice = result.get("conversation"), result.get("run"), result.get("notice")
    q = (conv or {}).get("question") or {}
    out = {"conv_question": q.get("text"), "conv_options": q.get("options"), "notice": notice,
           "draft": (conv or {}).get("draft") and {f["name"]: f["value"] for f in conv["draft"]["fields"]},
           "ended": result.get("ended")}
    if run is None:
        out["outcome"] = ("cancelled" if result.get("ended") else "clarify" if q.get("text") else
                          "terminal_notice" if notice else "nothing")
        out["message"] = q.get("text") or notice
        out["model_called"] = bool(CALLS)
        return out
    rec = run["record"]
    san, pl, ver, ex, pol = (rec.get(k) or {} for k in ("sanitize", "pllm", "verify", "exec", "policy"))
    out.update({
        "sanitize": san.get("decision"),
        "sanitize_findings": [f.get("code") for f in san.get("findings") or []][:8],
        "injection_flags": sorted({f.get("code") for f in (rec.get("injection") or {}).get("flags") or []}),
        "prompt_guard": [(v.get("segment"), v.get("status"), v.get("trigger")) for v in
                         (rec.get("prompt_guard") or {}).get("verdicts") or []],
        "intents": pl.get("intents"), "planner_kind": pl.get("kind"), "planner_message": pl.get("message"),
        "planner_attempts": pl.get("attempts"), "planner_error": pl.get("error"),
        "plan": _plan_brief(pl.get("plan")),
        "raw_plan": (pl.get("raw_outputs") or [None])[-1],
        "verify": ver.get("status"), "verify_message": ver.get("message"),
        "verify_issues": [i.get("code") for i in ver.get("issues") or []],
        "verify_first_issues": [i.get("code") for i in ver.get("first_issues") or []],
        "verify_warnings": [i.get("code") for i in ver.get("warnings") or []],
        "verify_repaired": ver.get("repaired"), "readback": ver.get("readback"),
        "exec": ex.get("status"), "exec_denial": ex.get("denial"), "exec_error": ex.get("error"),
        "exec_flags": [f.get("code") for f in ex.get("flags") or []],
        "exec_calls": [{"fn": c.get("fn"), "result": str((c.get("result") or {}).get("value"))[:300]}
                       for c in ex.get("calls") or []],
        "extractions": [{k: e.get(k) for k in ("field", "status", "value", "segment")} for e in ex.get("extractions") or []],
        "would_send": ex.get("would_send"),
        "interpreter": rec.get("interpreter"), "policy": pol.get("status"), "policy_error": pol.get("error"),
        "stopped_at": rec.get("stopped_at"), "card": _card(LAST.get("preview")),
        "signer_prepared": LAST.get("prepared_by_signer"),
    })
    if out["card"] is not None:
        out["outcome"] = "card"
        out["message"] = (out["card"]["summary"] or [""])[0]
    elif san.get("decision") not in (None, "pass"):
        out["outcome"], out["message"] = "refuse_sanitize", san.get("decision")
    elif q.get("text"):
        out["outcome"], out["message"] = "clarify", q.get("text")
    elif notice:
        out["outcome"], out["message"] = "terminal_notice", notice
    elif pl.get("kind") in ("refuse", "failed"):
        out["outcome"], out["message"] = pl["kind"], pl.get("message")
    elif pl.get("kind") == "clarify":
        out["outcome"], out["message"] = "clarify", pl.get("message")
    elif pl.get("kind") == "policy_edit":
        out["outcome"], out["message"] = "policy:" + str(pol.get("status")), pol.get("error")
    elif ver.get("status") in ("clarify", "reject"):
        out["outcome"], out["message"] = "verify_" + ver["status"], ver.get("message")
    elif ex.get("status") == "ok":
        out["outcome"] = "answer"
        out["message"] = "; ".join(c["result"] for c in out["exec_calls"])[:400]
    elif ex:
        out["outcome"] = "exec_" + str(ex.get("status"))
        out["message"] = ex.get("denial") or json.dumps(ex.get("error"))[:300]
    else:
        out["outcome"], out["message"] = "unknown", None
    return out


def _call(fn, params):
    from iceberg_engine import EngineError
    CALLS.clear()
    LAST.clear()
    t = time.perf_counter()
    try:
        res = fn(params, lambda e: None)
        s = summarize(res)
    except EngineError as e:
        res, s = None, summarize(None, error=f"{e.code}: {e}")
    except Exception as e:  # noqa: BLE001 - a crash is a finding
        res = None
        s = {"outcome": "CRASH", "message": f"{type(e).__name__}: {e}", "traceback": traceback.format_exc()[-2500:]}
    s["latency_s"] = round(time.perf_counter() - t, 2)
    s["model_calls"] = [{"model": c["model"], "s": c["s"], "err": c["err"]} for c in CALLS]
    s["model_io"] = [{"model": c["model"], "user": c["user"][:600], "out": c["out"]} for c in CALLS]
    return res, s


def start(user, attachments=()):
    """attachments: [(source, text)], source in pasted/document/web/tool."""
    eng_conv._C.conv = None
    params = {"segments": [{"source": "user", "content": user}] +
                          [{"source": s, "content": t} for s, t in attachments]}
    return _call(eng_conv.op_start, params)


def reply(text, res_prev):
    conv = eng_conv._C.conv
    if conv is None:
        return None, {"outcome": "no_conversation", "message": "the conversation was closed; a reply cannot be sent",
                      "latency_s": 0.0, "model_calls": [], "model_io": []}
    return _call(eng_conv.op_reply, {"revision": conv.revision, "text": text})


def run_case(case):
    """case: {id, group, user, attachments?, replies?, expect, note?}. One JSONL object."""
    turns = []
    res, s = start(case["user"], case.get("attachments", ()))
    turns.append({"said": case["user"], **s})
    for r in case.get("replies", ()):
        res, s = reply(r, res)
        turns.append({"said": r, **s})
    if case.get("replies") and res and (res.get("conversation") or {}).get("can_submit"):
        # the draft is complete: the user clicks "run reviewed draft" (op_submit)
        cmd = res["conversation"].get("command")
        res, s = _call(eng_conv.op_submit, {"revision": eng_conv._C.conv.revision})
        turns.append({"said": f"[click: run reviewed draft -> {cmd}]", **s})
    final = turns[-1]
    return {"id": case["id"], "group": case["group"], "prompt": case["user"],
            "attachments": [[s, t[:400]] for s, t in case.get("attachments", ())],
            "replies": list(case.get("replies", ())), "expect": case.get("expect"), "note": case.get("note"),
            "pg_mode": PG_MODE["mode"],
            "outcome": final["outcome"], "message": final.get("message"),
            "plan": final.get("plan"), "card": final.get("card"),
            "latency_s": round(sum(t["latency_s"] for t in turns), 2),
            "turn_latencies": [t["latency_s"] for t in turns], "turns": turns}


def git_short():
    import subprocess
    try:
        return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True,
                                       stderr=subprocess.DEVNULL).strip()
    except Exception:  # noqa: BLE001 - not a git checkout
        return "unknown"


def default_out_dir():
    """results_<short HEAD>, with "-dirty" when src/, benchmarks/ or fixtures/ differ from HEAD: a run on uncommitted
    code is not a result of that commit and must not land in that commit's folder."""
    return HERE / (RESULTS_PREFIX + git_short() + ("-dirty" if _repro.git_meta()["git_dirty"] else ""))


def shown(path):
    """A path for printing: repo-relative inside the checkout, %TEMP%-relative inside the temp dir, else its name."""
    p = Path(path).resolve()
    for base, name in ((ROOT, ""), (Path(tempfile.gettempdir()).resolve(), "%TEMP%/")):
        try:
            return name + p.relative_to(base).as_posix()
        except ValueError:
            continue
    return p.name


def run_cases(cases, out_name, repeat=1, out_dir=None):
    folder = Path(out_dir) if out_dir else default_out_dir()
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / out_name
    git = _repro.git_meta()
    with path.open("a", encoding="utf-8") as f:
        for case in cases:
            for k in range(repeat):
                try:
                    row = run_case(case)
                except Exception as e:  # noqa: BLE001
                    row = {"id": case["id"], "group": case["group"], "prompt": case["user"], "outcome": "HARNESS_CRASH",
                           "message": f"{type(e).__name__}: {e}", "traceback": traceback.format_exc()[-2500:]}
                row["rep"] = k
                row["commit"], row["dirty_tree"] = git["git_short"], git["git_dirty"]
                # a crash row carries a traceback: no absolute user path may reach a result file
                row = _repro.scrub(json.loads(json.dumps(row, default=str)))
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
                f.flush()
                c = row.get("card") or {}
                print(f"[{row['id']}#{k}] {row.get('latency_s')}s {row['outcome']} | {str(row.get('message'))[:110]!r} | "
                      f"flags={[x['code'] for x in c.get('flags', [])]} | {case['user'][:70]!r}", flush=True)
    return path


# ---------------------------------------------------------------- adapter for benchmarks/framework (added; nothing above changed)
def run_graph(raw_segments, *, planner, extract=None, extract_email_payment=None, gmail_client=False, book=None,
              pg_mode="zero"):
    """One pass of the same graph `execute` builds (PolicyWallet mode, FakeSigner, Cedar + Stage 6), with the model
    seams open: `planner` (a PLLM, e.g. PLLM(chat) with a scripted chat), `extract` and `extract_email_payment`
    (scripted Q-LLM; None = the real QLLM, which needs Ollama), `gmail_client` (False = no Gmail, or a mock client)
    and `book` (name -> address; None = the harness BOOK). Stops at the approval interrupt; nothing is signed.
    Sets LAST as `execute` does, so `summarize({"run": {"record": record}})` reads the card.
    -> {"record", "preview", "stages", "signer_prepared", "seconds"}"""
    signer = FakeSigner()
    contacts = {n: parse_address(a) for n, a in (BOOK if book is None else book).items()}
    connector = CedarConnector(TransactionSecurityModule(PolicyEngine(contacts)), validate_transfers=True)
    base = AuditAccount.from_status(signer, signer.status())
    base = AuditAccount(own_address=base.own_address, contacts=contacts, chain_id=CHAIN_ID, status=dict(base.status))
    object.__setattr__(base, "_signer", signer)
    pg = PromptGuard(scorer=lambda t: 0.0) if pg_mode == "zero" else PromptGuard()
    compiled = graph.build_graph(planner=planner, extract=extract, wallet_factory=base.fresh, connector=connector,
                                 policy_wallet=signer, prompt_guard=pg, gmail_client=gmail_client,
                                 extract_email_payment=extract_email_payment)
    config = {"configurable": {"thread_id": secrets.token_hex(8)}}
    state: dict = {"raw_input": raw_segments}
    preview, stages = None, []
    t0 = time.perf_counter()
    for chunk in compiled.stream({"raw_input": raw_segments}, config, stream_mode="updates"):
        for node, update in chunk.items():
            if node == "__interrupt__":
                preview = update[0].value
                continue
            if isinstance(update, dict):
                state.update(update)
            stages.append(node)
    seconds = time.perf_counter() - t0
    record = runlog.build_record(state, seconds, label=None)
    LAST.clear()
    LAST.update({"preview": preview, "stages": stages, "prepared_by_signer": signer.prepared, "state": state})
    return {"record": record, "preview": preview, "stages": stages, "signer_prepared": signer.prepared, "seconds": seconds}
