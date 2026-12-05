# TUNABLE PARAMETERS
PROTOCOL_VERSION = 1
MAX_SEGMENTS = 8                 # input segments per run
MAX_SEGMENT_CHARS = 16_000       # per text segment; same as security.tier1_encoding (fail early, with a clear message)
PDF_ERROR_MESSAGES = {
    "pdf_bad_envelope": "PDF attachments must be supplied as document bytes.",
    "pdf_bad_base64": "The attachment bytes could not be read.",
    "pdf_bad_header": "The attachment does not have a PDF header.",
    "pdf_input_budget": "The PDF exceeds the attachment size limit.",
    "pdf_invalid": "The PDF is damaged or uses an unsupported structure.",
    "pdf_encrypted": "The PDF is password protected or encrypted.",
    "pdf_page_budget": "The PDF must have between 1 and 8 pages.",
    "pdf_text_budget": "The PDF contains more than 8,000 characters of text.",
    "pdf_no_text": "A PDF page has no extractable text. Attach a text export instead.",
    "pdf_unsupported_features": "The PDF includes unsupported interactive features.",
    "pdf_timeout": "Reading the PDF took too long.",
    "pdf_parser_unavailable": "The app's PDF parser is unavailable.",
    "pdf_resource_limits_unavailable": "PDF extraction needs a sandboxed worker (Linux or Windows), and it could not be set up here.",
    "pdf_format_required": "Attach the PDF through the file picker.",
}
MAX_DOCUMENT_BYTES = 64_000      # per binary document segment (after base64 decoding); same as tier 1's byte cap
MAX_NFT_IMAGE_BYTES = 5_000_000  # the image attached for an NFT mint (policy_wallet.nft.MAX_INPUT_BYTES)
MAX_JSON_DEPTH = 32              # request nesting; deeper is refused before parsing
HISTORY_LIMIT_MAX = 500          # history.list never returns more than this many runs
TITLE_CHARS = 96                 # history row title length
EMAIL_PREVIEW_CHARS = 240        # body text shown on an email card (the full body is never sent to the UI)
EMAIL_HEADER_CHARS = 140         # sender / subject shown on an email card
MAX_ERROR_CHARS = 600            # error text sent to the UI; the full traceback goes to stderr
STOPPED = "Stopped. Nothing was paid or sent."   # the answer to a request the user stopped (run.stop)
SESSION_RULES_FILE = "rules.json"     # a session's own off-chain rules, in its wallet folder
SESSION_LEDGER_FILE = "sent_log.json"  # a session's own 24h spending ledger for those rules
NFT_LEDGER_SUFFIX = "_nft"              # NFT mints in the last 24h (1 per mint): sent_log_nft.json
USDC_LEDGER_SUFFIX = "_usdc"           # the USDC 24h ledger sits next to the ETH one: sent_log_usdc.json

"""Iceberg engine: the Python side of the native (Rust/iced) UI.

Loaded in-process by the Rust engine host (`iceberg-engine`, PyO3). The host is a child process of the
UI and talks to it over its own anonymous stdin/stdout pipes, one JSON object per line:

    UI -> engine   {"id": 7, "op": "run", "params": {...}}
    engine -> UI   {"id": 7, "kind": "event",  "event": {...}}      zero or more, progress only
                   {"id": 7, "kind": "result", "result": {...}}     exactly one of these two
                   {"id": 7, "kind": "error",  "error": {"code": "...", "message": "..."}}

Nothing listens on a socket, path or port. Only the UI process holds the pipe handles, so every request
here comes from the human at the UI; this module is still the trust boundary and validates every field.

All pipeline, policy and signing logic stays in the existing packages; this module only adapts them.
"""

import base64
import binascii
import contextlib
import html
import json

import at_rest
import math
import re
import sys
import threading
import time
import traceback

from core import no_tracing as _no_tracing

_no_tracing.disable()   # LangSmith never uploads a run, whatever the environment sets (core/no_tracing.py)

_RUN_ID = re.compile(r"^[0-9]{8}T[0-9]{6}-[0-9a-f]{6}$")
_URL_TAIL = re.compile(r"(?i)\b((?:https?|wss?)://[^/\s'\"?#]+)[^\s'\"]*")   # scheme://host kept, path/query (API keys) dropped
_SOURCES = ("user", "pasted", "document", "web", "tool")
BUSY = "I'm still working on your previous request. Wait for it to finish, then try again."


class EngineError(Exception):
    """Expected failure, reported to the UI as {"code", "message"}."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


# ---------------------------------------------------------------- log / error hygiene

def scrub(text: str) -> str:
    """Error and log text without URL paths / queries (RPC API keys live there) or key / seed-phrase look-alikes."""
    from security import secret_scan
    return secret_scan.redact(_URL_TAIL.sub(lambda m: m.group(1) + ("/..." if len(m.group()) > len(m.group(1)) else ""), str(text)))


def log_exception() -> None:
    """The current traceback on stderr (the UI's log pane), scrubbed."""
    sys.stderr.write(scrub(traceback.format_exc()))
    sys.stderr.flush()


def _no_duplicates(pairs: list) -> dict:
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k!r}")
        out[k] = v
    return out


def _no_constants(name: str):
    raise ValueError(f"{name} is not JSON")


def _depth(line: str) -> int:
    """Deepest [ / { nesting outside strings. Linear; clamps at 0 on stray closers."""
    depth = deepest = 0
    in_str = esc = False
    for ch in line:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            deepest = max(deepest, depth)
        elif ch in "]}":
            depth = max(0, depth - 1)
    return deepest


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError(f"{text} is not a finite number")   # "1e999" overflows to inf
    return value


def _no_lone_surrogates(value) -> None:
    """json.loads decodes an escaped lone surrogate to a str that no UTF-8 sink can encode."""
    stack = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            if any("\ud800" <= c <= "\udfff" for c in v):
                raise ValueError("lone UTF-16 surrogate in a string")
        elif isinstance(v, dict):
            stack.extend(v.keys())
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)


def loads_request(line: str):
    """Strict request parsing: no duplicate keys (which "op" would win?), no NaN / Infinity / overflowing floats, no lone
    surrogates, bounded nesting."""
    if _depth(line) > MAX_JSON_DEPTH:
        raise ValueError(f"nested deeper than {MAX_JSON_DEPTH}")
    value = json.loads(line, object_pairs_hook=_no_duplicates, parse_constant=_no_constants, parse_float=_finite_float)
    _no_lone_surrogates(value)
    return value


# ---------------------------------------------------------------- boot

class _State:
    def __init__(self):
        self.security_module = None
        self.security_key = None              # whose rules and contacts the cached module was built for
        self.security_error: str | None = None
        self.demo_wallet = False              # tests only (set in-process): run without a session login
        self.run_lock = threading.Lock()      # one pipeline run at a time
        self.stop = threading.Event()         # run.stop: the running request ends at its next stage
        self.sm_lock = threading.RLock()      # security module (re)initialisation; reentrant: _security_scope calls
                                              # auth.role(), which can end the admin login and clear the module


_S = _State()


def boot() -> str:
    """Import the pipeline and build the security module. Returns the hello line for the UI."""
    hello = {"id": None, "kind": "hello", "protocol": PROTOCOL_VERSION,
             "python": sys.version.split()[0], "ok": True, "error": None}
    try:
        import agent.graph  # noqa: F401  (pulls in langgraph, llm, security, signing, executor, verify)
        import agent.runlog  # noqa: F401
    except Exception as e:  # noqa: BLE001 - reported to the UI, engine keeps answering with errors
        log_exception()
        hello.update(ok=False, error=scrub(f"{type(e).__name__}: {e}")[:MAX_ERROR_CHARS])
        return json.dumps(hello)
    _security_module()
    from security import prompt_guard
    prompt_guard.warm()   # background: the first email screening would otherwise import torch mid-run
    return json.dumps(hello)


def _security_scope():
    """(key, rules path, ledger path, address book, template rules) for whoever is logged in:
    a session: its own rules and 24h ledger in its wallet folder (the rules start as a copy of its owner's defaults);
    an admin: that account's own default rules and ledger (admin/<address>/), starting as a copy of the template
    signer_data/rules.json; nobody: the template itself and the shared ledger."""
    from agent import wallet_stub
    from signing import store
    from signing.ledger import LEDGER_PATH
    from . import auth
    pid = auth.session_id()
    if pid is not None:
        from policy_wallet import profiles
        folder = profiles.folder(pid)
        book = wallet_stub.book_path(folder)
        owned = auth.owner_folder(pid)
        template = owned / SESSION_RULES_FILE if owned is not None and (owned / SESSION_RULES_FILE).exists() else store.RULES_PATH
        return (("session", pid, _mtime(book)), folder / SESSION_RULES_FILE, folder / SESSION_LEDGER_FILE, book, template)
    folder = auth.admin_folder()
    book = wallet_stub.book_path(folder)
    if auth.role() == "admin":     # each admin account has its own default rules, ledger and address book
        return (("default", str(folder), _mtime(book)), folder / SESSION_RULES_FILE, folder / SESSION_LEDGER_FILE, book, store.RULES_PATH)
    return (("default", str(book), _mtime(book)), store.RULES_PATH, LEDGER_PATH, book, store.RULES_PATH)


def _mtime(path) -> int | None:
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return None


def _rules_audit(rules_path):
    """Append each confirmed rule change to rules_audit.jsonl next to the rules file (who confirmed how, which version)."""
    def write(event: str, details: dict) -> None:
        line = {"ts": time.time(), "event": event, **details}
        with open(rules_path.with_name("rules_audit.jsonl"), "a", encoding="utf-8") as fh:
            fh.write(at_rest.seal_for(rules_path, json.dumps(line, default=str)) + chr(10))
    return write


def _security_module():
    """Rules + ledger on disk, fail closed if either is corrupt.
    Rebuilt when the login changes or the address book it resolves names with is edited."""
    with _S.sm_lock:
        try:
            key, rules_path, ledger_path, book, template = _security_scope()
        except Exception as e:  # noqa: BLE001 - e.g. the session's wallet folder is gone
            _S.security_module, _S.security_key = None, None
            _S.security_error = scrub(f"{type(e).__name__}: {e}")[:MAX_ERROR_CHARS]
            return None
        if _S.security_module is not None and _S.security_key == key:
            return _S.security_module
        try:
            import shutil

            from agent import wallet_stub
            from signing import Ledger, PolicyEngine, TransactionSecurityModule, store
            from signing.ledger import init as init_ledger

            if not store.RULES_PATH.exists():
                store.init(store.RULES_PATH)
            if not rules_path.exists():          # first use: the rules start as a copy of the owner's defaults
                rules_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(template, rules_path)
            usdc_ledger_path = ledger_path.with_name(ledger_path.stem + USDC_LEDGER_SUFFIX + ledger_path.suffix)
            nft_ledger_path = ledger_path.with_name(ledger_path.stem + NFT_LEDGER_SUFFIX + ledger_path.suffix)
            if not ledger_path.exists():
                init_ledger(ledger_path)   # the USDC ledger is written on its first USDC spend
            rules, version = store.load(rules_path, must_exist=True)
            engine = PolicyEngine(wallet_stub.load_address_book(book), rules, version)
            _S.security_module = TransactionSecurityModule(engine, rules_path=rules_path, ledger=Ledger(ledger_path),
                                                           usdc_ledger=Ledger(usdc_ledger_path),
                                                           nft_ledger=Ledger(nft_ledger_path),
                                                           require_human_approval=True,   # the live graph passes the user's approval (KI-014)
                                                           on_audit=_rules_audit(rules_path))
            _S.security_key = key
            _S.security_error = None
        except Exception as e:  # noqa: BLE001
            log_exception()
            _S.security_module, _S.security_key = None, None
            _S.security_error = scrub(f"{type(e).__name__}: {e}")[:MAX_ERROR_CHARS]
        return _S.security_module


def _require_security_module():
    sm = _security_module()
    if sm is None:
        raise EngineError("security_unavailable",
                          "Nothing can be sent and no rule can change right now: your spending rules failed to load. "
                          "The status panel shows the cause; restart the app once it is fixed.")
    return sm


# ---------------------------------------------------------------- dispatch

def dispatch(line: str, emit) -> str:
    """Handle one request line. `emit(str)` writes one progress line. Returns the final line."""
    req_id = None
    try:
        try:
            req = loads_request(line)
        except (ValueError, RecursionError) as e:
            raise EngineError("bad_request", f"request is not valid JSON ({e})"[:200]) from None
        if not isinstance(req, dict):
            raise EngineError("bad_request", "request must be a JSON object")
        req_id = req.get("id")
        if not isinstance(req_id, int) or isinstance(req_id, bool):
            req_id = None
            raise EngineError("bad_request", "id must be an integer")
        op, params = req.get("op"), req.get("params", {})
        handler = OPS.get(op) if isinstance(op, str) else None
        if handler is None:
            raise EngineError("unknown_op", f"unknown op {op!r}")
        if not isinstance(params, dict):
            raise EngineError("bad_request", "params must be an object")
        _auth.check(op)

        def event(payload: dict) -> None:
            emit(json.dumps({"id": req_id, "kind": "event", "event": payload}, ensure_ascii=True))

        result = handler(params, event)
        return json.dumps({"id": req_id, "kind": "result", "result": result}, ensure_ascii=True)
    except EngineError as e:
        return _error(req_id, e.code, str(e))
    except Exception as e:  # noqa: BLE001 - never let one request kill the engine
        log_exception()   # scrubbed; the message can hold a URL with an API key, so the UI gets the type only
        return _error(req_id, "internal", f"internal error ({type(e).__name__}); details are in the engine log")


def _error(req_id, code: str, message: str) -> str:
    return json.dumps({"id": req_id, "kind": "error",
                       "error": {"code": code, "message": scrub(message)[:MAX_ERROR_CHARS]}}, ensure_ascii=True)


# ---------------------------------------------------------------- helpers

def _str(params: dict, key: str, *, required: bool = True, max_len: int = 10_000) -> str | None:
    v = params.get(key)
    if v is None and not required:
        return None
    if not isinstance(v, str) or (required and not v.strip()):
        raise EngineError("bad_request", f"{key} must be a non-empty string")
    if len(v) > max_len:
        raise EngineError("bad_request", f"{key} is too long")
    return v


def _visible(text) -> str:
    from security import visible_text
    return visible_text(text) if isinstance(text, str) else str(text)


def _summary(rec: dict) -> dict:
    """Small per-run view for lists. The UI derives the outcome from these fields only."""
    user = next((s.get("content") for s in rec.get("input") or []
                 if s.get("source") == "user" and isinstance(s.get("content"), str)), "")
    san, pllm = rec.get("sanitize") or {}, rec.get("pllm") or {}
    ex, ver, pol = rec.get("exec") or {}, rec.get("verify") or {}, rec.get("policy") or {}
    return {
        "run_id": rec.get("run_id"), "created_at": rec.get("created_at"), "elapsed_s": rec.get("elapsed_s"),
        "label": rec.get("label"), "title": _visible(user)[:TITLE_CHARS],
        "sanitize": san.get("decision"), "planner": pllm.get("kind"), "verify": ver.get("status"),
        "exec": ex.get("status"), "policy": pol.get("status"), "stopped_at": rec.get("stopped_at"),
        "sends": len(ex.get("would_send") or []), "untrusted": sum(1 for s in rec.get("input") or [] if s.get("source") != "user"),
        "injection": bool((rec.get("injection") or {}).get("suspected")),
    }


def _view(rec: dict) -> dict:
    """Display-safe copies of untrusted text: hidden and bidi characters made visible."""
    return {"input_previews": [_visible(s.get("content", "")) for s in rec.get("input") or []]}


def _email_view(state: dict) -> dict:
    """What the email cards show for the run just made: id -> sender, subject, a short body preview. Display only:
    it goes to the UI with this reply and is never written to the run record (which holds digests of these)."""
    from agent import runlog
    ex = state.get("exec")
    clip = lambda t, n: _visible(runlog.redact(html.unescape(str(t or ""))))[:n]   # noqa: E731 - HTML entities decoded, secrets masked, hidden characters made visible
    out: dict[str, dict] = {}
    for c in getattr(ex, "calls", None) or []:
        if c.fn not in ("search_emails", "read_email"):
            continue
        for e in runlog._emails_in(getattr(c.result, "value", None)):
            body = e.get("body") if isinstance(e.get("body"), str) else None
            card = out.setdefault(str(e.get("email_id")), {})
            card.update(sender=clip(e.get("sender"), EMAIL_HEADER_CHARS), subject=clip(e.get("subject"), EMAIL_HEADER_CHARS))
            if body is not None or "preview" not in card:
                card["preview"] = " ".join(clip(body if body is not None else e.get("snippet"), EMAIL_PREVIEW_CHARS * 2).split())[:EMAIL_PREVIEW_CHARS]
            if body is not None:
                card["chars"] = len(body)
    return out


def _run_path(run_id):
    from agent import runlog
    if not isinstance(run_id, str) or not _RUN_ID.match(run_id):
        raise EngineError("bad_request", "invalid run id")
    path = (runlog.RUNS_DIR / f"{run_id}.json").resolve()
    if path.parent != runlog.RUNS_DIR.resolve() or not path.is_file():
        raise EngineError("not_found", f"run {run_id} not found")
    return path


# ---------------------------------------------------------------- ops

def op_status(params: dict, event) -> dict:
    from llm import PLANNER_HOST, PLANNER_MODEL, QLLM_HOST, QLLM_MODEL, ollama_status, qllm_status
    from security import prompt_guard_status, startup_check, unicode_policy
    from signing import health

    def check(fn):
        try:
            ok, msg = fn()
            return {"ok": bool(ok), "message": str(msg)}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "message": scrub(f"{type(e).__name__}: {e}")[:MAX_ERROR_CHARS]}

    def unicode_check():
        startup_check()
        return True, f"GlyphGuard {unicode_policy.GLYPHGUARD_VERSION} · Unicode {unicode_policy.UNICODE_VERSION}"

    sm = _security_module()
    try:
        problems = list(health.problems())
    except Exception as e:  # noqa: BLE001
        problems = [f"health check failed: {type(e).__name__}: {e}"[:MAX_ERROR_CHARS]]
    return {
        "planner": {**check(ollama_status), "model": PLANNER_MODEL, "host": PLANNER_HOST},
        "qllm": {**check(qllm_status), "model": QLLM_MODEL, "host": QLLM_HOST},
        "unicode": {**check(unicode_check), "policy_version": unicode_policy.POLICY_VERSION},
        "prompt_guard": check(prompt_guard_status),
        "security": {"ok": sm is not None, "message": _S.security_error or "in-process, Cedar",
                     "rules": len(sm.current_rules()) if sm is not None else 0, "problems": problems},
    }


def op_models_start(params: dict, event) -> dict:
    from llm import PLANNER_HOST, QLLM_HOST, ensure_server, model_pack
    from llm.client import _reachable
    if model_pack.needed():
        # Small installer, first start: fetch the models once. The UI restarts the engine afterwards, so every module
        # (Prompt Guard included) picks the downloaded copy up from the data dir.
        try:
            model_pack.download(event)
        except model_pack.ModelPackError as e:
            raise EngineError("models_download", str(e)) from None
        return {"servers": [], "downloaded": True}
    out = []
    for host in dict.fromkeys((PLANNER_HOST, QLLM_HOST)):
        was_up = _reachable(host)
        ok, note = (True, f"already running at {host}") if was_up else ensure_server(host)
        out.append({"host": host, "ok": bool(ok), "message": str(note), "started": bool(ok) and not was_up})
    return {"servers": out}


def _segments(params: dict) -> list:
    from document_ingress import PdfError, decode_pdf_attachment, extract_pdf
    from security import RawSegment, Source
    raw = params.get("segments")
    if not isinstance(raw, list) or not raw:
        raise EngineError("bad_request", "segments must be a non-empty list")
    if len(raw) > MAX_SEGMENTS:
        raise EngineError("bad_request", f"at most {MAX_SEGMENTS} segments")
    out = []
    for i, seg in enumerate(raw):
        if not isinstance(seg, dict) or seg.get("source") not in _SOURCES:
            raise EngineError("bad_request", f"segment {i}: source must be one of {', '.join(_SOURCES)}")
        source = Source(seg["source"])
        if "format" in seg:
            try:
                content = decode_pdf_attachment(seg)
            except PdfError as error:
                detail = PDF_ERROR_MESSAGES.get(error.code, "The app could not read the PDF.")
                raise EngineError(error.code, f"Attachment {i}: {detail}") from None
            out.append(RawSegment(Source.DOCUMENT, content, format="pdf"))
            continue
        if "content_b64" in seg:      # a document that is not UTF-8: tier 1 decodes the bytes
            if source is Source.USER or not isinstance(seg["content_b64"], str):
                raise EngineError("bad_request", f"segment {i}: only untrusted segments may carry bytes")
            try:
                if len(seg["content_b64"]) > 4 * ((MAX_DOCUMENT_BYTES + 2) // 3):
                    raise EngineError("bad_request", f"segment {i}: document larger than {MAX_DOCUMENT_BYTES} bytes")
                content = base64.b64decode(seg["content_b64"], validate=True)
            except (binascii.Error, ValueError):
                raise EngineError("bad_request", f"segment {i}: invalid base64") from None
            if len(content) > MAX_DOCUMENT_BYTES:
                raise EngineError("bad_request", f"segment {i}: document larger than {MAX_DOCUMENT_BYTES} bytes")
        else:
            content = seg.get("content")
            if not isinstance(content, str):
                raise EngineError("bad_request", f"segment {i}: content must be a string")
            if len(content) > MAX_SEGMENT_CHARS:
                raise EngineError("bad_request", f"segment {i}: longer than {MAX_SEGMENT_CHARS} characters")
        if source is Source.DOCUMENT and content.startswith(b"%PDF-" if isinstance(content, bytes) else "%PDF-"):
            raise EngineError("pdf_format_required", f"Attachment {i}: {PDF_ERROR_MESSAGES['pdf_format_required']}")
        out.append(RawSegment(source, content))
    if not any(s.source is Source.USER and isinstance(s.content, str) and s.content.strip() for s in out):
        raise EngineError("no_user_segment", "Type a request first. Only your own text can ask for an action.")
    # Validate the whole request before starting any PDF worker.
    for i, segment in enumerate(out):
        if segment.format != "pdf":
            continue
        try:
            text = extract_pdf(segment.content).text
        except PdfError as error:
            detail = PDF_ERROR_MESSAGES.get(error.code, "The app could not read the PDF.")
            raise EngineError(error.code, f"Attachment {i}: {detail}") from None
        out[i] = RawSegment(segment.source, text, format="pdf")
    return out


def _nft_image(params: dict) -> bytes | None:
    """The image attached for an NFT mint: {"name", "content_b64"}. Not a segment: the planner and the extraction
    model never see it, and it is not stored in the run record. Only prepare_mint_nft reads it (policy_wallet.nft
    decodes, shrinks and strips its metadata)."""
    raw = params.get("nft_image")
    if raw is None:
        return None
    if not isinstance(raw, dict) or not isinstance(raw.get("content_b64"), str):
        raise EngineError("bad_request", "nft_image must be {name, content_b64}")
    if len(raw["content_b64"]) > MAX_NFT_IMAGE_BYTES * 4 // 3 + 4:
        raise EngineError("bad_request", f"the NFT image is larger than {MAX_NFT_IMAGE_BYTES // 1_000_000} MB")
    try:
        data = base64.b64decode(raw["content_b64"], validate=True)
    except (binascii.Error, ValueError):
        raise EngineError("bad_request", "nft_image: invalid base64") from None
    if not data or len(data) > MAX_NFT_IMAGE_BYTES:
        raise EngineError("bad_request", f"the NFT image must be 1 byte to {MAX_NFT_IMAGE_BYTES // 1_000_000} MB")
    return data


def op_run(params: dict, event) -> dict:
    if not _S.run_lock.acquire(blocking=False):
        raise EngineError("busy", BUSY)
    _S.stop.clear()
    try:
        label = _str(params, "label", required=False, max_len=200)
        nft_image = _nft_image(params)
        private = params.get("private", False)
        if not isinstance(private, bool):
            raise EngineError("bad_request", "private must be true or false")
        segments = _segments(params)
        planner, before_save = _cloud_planner(params.get("cloud"))
        _require_security_module()
        return execute(segments, event, label=label, nft_image=nft_image, private=private, planner=planner,
                       before_save=before_save)
    finally:
        _S.run_lock.release()


def _cloud_planner(cloud) -> tuple:
    """(planner, before_save) for a Cloud key run: the planner calls a cloud model with the device's unlinkable
    key (llm.cloud); everything else in the pipeline is unchanged. (None, None) for a normal run."""
    if cloud is None:
        return None, None
    if not isinstance(cloud, dict) or set(cloud) != {"dir", "password"} or not all(
            isinstance(v, str) for v in cloud.values()):
        raise EngineError("bad_request", "cloud must be {dir, password}")
    from llm import PLLM, ollama_chat
    from llm.cloud import CLOUD_MODEL, cloud_chat
    from llm.redact import RedactingChat
    try:
        remote = cloud_chat(cloud["dir"], cloud["password"])
    except ValueError as e:
        raise EngineError("bad_request", str(e)) from None
    # The local model routes the request and lists names to mask; only the redacted input leaves (llm.redact).
    chat = RedactingChat(remote, ollama_chat)

    def note(record):   # History shows which planner made the plan and exactly what it was sent
        record["planner_provider"] = {"kind": "cloud", "model": CLOUD_MODEL, "key": "unlinkable (Cloud key)",
                                      "router": "local", "redacted": True, "sent": chat.sent}
    from llm.planner import ROUTE_INTENTS
    return PLLM(chat=chat, route_chat=ollama_chat if ROUTE_INTENTS else False), note


def stopped() -> None:
    """Raise if the user stopped the running request. Checked between stages: a stage already running (e.g. the
    planner's model call) finishes first. Nothing is signed before the approval step, so stopping is always safe."""
    if _S.stop.is_set():
        raise EngineError("stopped", STOPPED)


def op_run_stop(params: dict, event) -> dict:
    """Stop the running request (the composer's stop button). Nothing running: nothing to do."""
    running = _S.run_lock.locked()
    if running:
        _S.stop.set()
    return {"stopping": running}


def execute(segments: list, event, *, label: str | None = None, planner=None, before_save=None,
            nft_image: bytes | None = None, private: bool = False) -> dict:
    """One pipeline run, streamed as stage events. The caller holds `_S.run_lock`. `planner` replaces the
    default PLLM (conversation answers and reviewed drafts); `before_save(record)` may add to the record."""
    from bridge import CedarConnector

    use_pw = _payments.enabled()
    if not use_pw and not _S.demo_wallet:
        raise EngineError("login_required", "Log in to a session first: requests run only through its PolicyWallet.")
    sm = _require_security_module()
    connector = CedarConnector(sm, validate_transfers=True)
    before = len(sm.approved_tickets)
    gmail = _gmail.client()
    t0 = time.perf_counter()
    event({"stage": "start", "t": 0.0})
    requests: list = []   # every RPC request of this run, for the approval card and History (disclosure.requests)
    with contextlib.ExitStack() as stack:
        if use_pw:   # a public RPC that rate-limits can stall a run for many seconds: say so while it happens
            from policy_wallet.rpc import rate_limit_listener, record_requests
            stack.enter_context(rate_limit_listener(lambda host, wait, n: event({
                "note": f"{host} is rate-limiting requests: retry {n} in {wait:.1f}s",
                "t": round(time.perf_counter() - t0, 3)})))
            stack.enter_context(record_requests(requests))
        return _execute(segments, event, sm, connector, before, use_pw, gmail, t0, label, planner, before_save,
                        nft_image, private, requests)


def _save_startup_error(runlog, segments, label, elapsed_s, error, use_pw) -> None:
    """BUG-005: a run whose graph could not be built leaves a minimal record (input + error), not nothing.
    Never raises: the caller is already reporting the original failure."""
    try:
        record = runlog.build_record({"raw_input": segments}, elapsed_s, label=label)
        record["stopped_at"] = "startup"
        record["error"] = {"stage": "startup", "type": type(error).__name__,
                           "message": scrub(f"{type(error).__name__}: {error}")[:MAX_ERROR_CHARS]}
        if use_pw:
            record["session"] = {"id": _auth.session_id(), "wallet": None}
        runlog.save(record)
    except Exception:  # noqa: BLE001 - observability must not mask the startup failure
        log_exception()


def _execute(segments, event, sm, connector, before, use_pw, gmail, t0, label, planner, before_save,
             nft_image=None, private=False, requests=None) -> dict:
    from agent import graph, runlog
    config = None
    try:
        if use_pw:   # the active PolicyWallet signs; a prepared transaction pauses at the approval step
            compiled, config = _payments.build(planner, connector, gmail, nft_image=nft_image, private=private)
            # Its own timing: the wallet read (RPC) happens before the first stage and is not part of sanitize.
            event({"stage": "wallet", "t": round(time.perf_counter() - t0, 3)})
        else:
            _payments.drop_on_plain_run()
            compiled = graph.build_graph(planner=planner, connector=connector, gmail_client=gmail)
    except EngineError:
        raise
    except Exception as e:  # noqa: BLE001 - startup_check / model load failures
        log_exception()
        _save_startup_error(runlog, segments, label, time.perf_counter() - t0, e, use_pw)
        raise EngineError("pipeline_unavailable", "I couldn't start on this request, so nothing was done. Check the "
                          "status panel (local models, wallet connection) and try again.") from e
    stopped()
    state: dict = {"raw_input": segments}
    preview = None
    # stream_mode="updates": one chunk per finished node; State has no reducers, so merging is a plain update.
    for chunk in compiled.stream({"raw_input": segments}, config, stream_mode="updates"):
        for node, update in chunk.items():
            if node == "__interrupt__":          # PolicyWallet: paused at `approve`, update = (Interrupt,)
                preview = update[0].value
                continue
            if isinstance(update, dict):
                state.update(update)
            event({"stage": node, "t": round(time.perf_counter() - t0, 3)})
        stopped()
    record = runlog.build_record(state, time.perf_counter() - t0, label=label)
    if use_pw:   # History: a session sees its own runs only, the admin sees all of them
        own = getattr(state.get("wallet"), "own_address", None)
        record["session"] = {"id": _auth.session_id(), "wallet": str(own) if own else None}
    if before_save is not None:
        before_save(record)
    ticket = None
    if len(sm.approved_tickets) > before:
        t = sm.approved_tickets[-1]
        ticket = {"tx_digest": t.tx_digest, "rpc_params": t.tx.rpc_params(), "approved_at": t.approved_at}
    if preview is None:
        path, payment = runlog.save(record), None
    else:
        # Records are write-once (runlog.save). A paused payment's record is saved when the payment is final,
        # with its outcome, so History shows whether it was sent (payments._finish / _drop_flow call save).
        wallet = getattr(state.get("wallet"), "own_address", None)

        def save(result: dict, egress: dict | None = None) -> str:
            # egress: {"disclosure", "requests"} as the card showed them, so History shows what went out
            record["policy_wallet"] = {"result": result, "wallet": str(wallet) if wallet else None, **(egress or {})}
            return str(runlog.save(record))

        record["policy_wallet"] = {"result": {"status": "awaiting_approval"}, "wallet": str(wallet) if wallet else None}
        path, payment = "", _payments.hold(compiled, config, preview, record["run_id"], save, requests)
    return {"record": record, "summary": _summary(record), "view": {**_view(record), "emails": _email_view(state)},
            "path": str(path), "ticket": ticket, "payment": payment}


def op_history_list(params: dict, event) -> dict:
    from agent import runlog
    limit = params.get("limit", 100)
    if not isinstance(limit, int) or isinstance(limit, bool):
        raise EngineError("bad_request", "limit must be an integer")
    runs, unreadable = [], 0
    mine = _record_filter()
    # A session's runs are a subset of all runs: read further back so its own list is not cut short.
    scan = HISTORY_LIMIT_MAX if mine is not None else max(1, min(limit, HISTORY_LIMIT_MAX))
    for path in runlog.list_runs(limit=scan):
        try:
            record = json.loads(at_rest.read_text(path))
            if mine is not None and not mine(record):
                continue
            runs.append(_summary(record))
        except at_rest.Locked:
            continue                 # another PC account's run: not this login's to list
        except (OSError, ValueError, AttributeError, TypeError):
            unreadable += 1
        if len(runs) >= max(1, min(limit, HISTORY_LIMIT_MAX)):
            break
    return {"runs": runs, "unreadable": unreadable, "dir": str(runlog.RUNS_DIR)}


def op_history_get(params: dict, event) -> dict:
    path = _run_path(params.get("run_id"))
    try:
        record = json.loads(at_rest.read_text(path))
    except at_rest.Locked:
        raise EngineError("not_found", "No such run.") from None
    except (OSError, ValueError) as e:
        raise EngineError("unreadable", f"could not read {path.name}: {e}") from None
    mine = _record_filter()
    if mine is not None and not mine(record):
        raise EngineError("forbidden", "That run belongs to another session or admin account.")
    return {"record": record, "summary": _summary(record), "view": _view(record), "path": str(path), "ticket": None}


def _record_filter():
    """A test that keeps the runs the caller may see. A session: its own runs (tagged with its id, or, from before
    tagging, a payment from its PolicyWallet contract). The admin: the runs of the wallets of the logged-in admin
    account (profiles.belongs_to). A tag naming a contract decides by the contract, so a wallet id reused after an
    archive does not inherit the old wallet's runs. Runs tied to no wallet are shown to no admin account."""
    pid = _auth.session_id()
    if pid is None:
        return _admin_record_filter()
    from policy_wallet import profiles
    try:
        wallet = (profiles.describe(pid).get("wallet") or "").lower()
    except profiles.ProfileError:
        wallet = ""

    def mine(record: dict) -> bool:
        tag = record.get("session")
        if isinstance(tag, dict):
            return tag.get("id") == pid
        pw = record.get("policy_wallet")
        return bool(wallet) and isinstance(pw, dict) and str(pw.get("wallet") or "").lower() == wallet
    return mine


def _admin_record_filter():
    from policy_wallet import profiles
    me = _auth._A.admin if _auth.role() == "admin" else None
    try:
        own = [w for w in profiles.list_profiles() if profiles.belongs_to(w, me)]
    except Exception:   # noqa: BLE001 - unreadable profiles: show nothing rather than everything
        own = []
    ids = {w["id"] for w in own}
    wallets = {str(w["wallet"]).lower() for w in own if w.get("wallet")}

    def mine(record: dict) -> bool:
        tag = record.get("session")
        if isinstance(tag, dict):
            if tag.get("wallet"):
                return str(tag["wallet"]).lower() in wallets
            return tag.get("id") in ids
        pw = record.get("policy_wallet")
        return isinstance(pw, dict) and str(pw.get("wallet") or "").lower() in wallets
    return mine


def _proposal(p) -> dict:
    from signing import PROPOSAL_TTL_S
    return {"id": p.id, "readback": list(p.readback), "loosens": bool(p.loosens),
            "warnings": list(getattr(p, "warnings", ()) or ()), "ttl_s": PROPOSAL_TTL_S}


def op_rules_list(params: dict, event) -> dict:
    from agent import wallet_stub
    from fixtures.ui import rule_templates as rt
    from signing.edit_schema import UNITS
    sm = _require_security_module()
    return {
        "rules": [{"id": r["id"], "description": r.get("description", "")} for r in sm.current_rules()],
        "templates": [{"key": t.key, "title": t.title, "help": t.help} for t in rt.TEMPLATES],
        "units": list(rt.AMOUNT_UNITS), "scopes": list(rt.SCOPES), "default_unit": rt.DEFAULT_UNIT,
        "recipient_kinds": [rt.A_CONTACT, rt.AN_ADDRESS],
        "contacts": sorted(wallet_stub.load_address_book(_security_scope()[3])),
        "scope": "session" if _auth.session_id() else "default",
    }


def _rule_from_form(key, form) -> dict:
    """Template form -> rule JSON, through the rule template functions (fixtures/ui/rule_templates.py)."""
    from fixtures.ui import rule_templates as rt
    if not isinstance(form, dict):
        raise EngineError("bad_request", "form must be an object")

    def s(name):
        v = form.get(name)
        if v is not None and not isinstance(v, str):
            raise EngineError("bad_request", f"{name} must be a string")
        return v

    def strs(name):
        v = form.get(name) or []
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            raise EngineError("bad_request", f"{name} must be a list of strings")
        return v

    def hour(name):
        v = form.get(name)
        if not isinstance(v, int) or isinstance(v, bool) or not 0 <= v < 24:
            raise rt.TemplateError(f"{name} must be an hour from 0 to 23")
        return v

    if key == "max_tx":
        return rt.max_per_tx(s("amount"), s("unit"), s("scope") or rt.ANYONE, s("contact"), s("address"))
    if key == "daily":
        return rt.daily_limit(s("amount"), s("unit"))
    if key == "block_to":
        return rt.block_recipient(s("kind") or rt.A_CONTACT, contact=s("contact"), address=s("address"))
    if key == "only_to":
        return rt.only_recipients(strs("contacts"), (s("addresses") or "").splitlines(),
                                  whole_book=form.get("whole_book") is True)
    if key == "quiet":
        return rt.quiet_hours(hour("start"), hour("end"))
    if key == "nft_mints":
        return rt.nft_mints(s("amount"))
    if key == "advanced":
        return rt.advanced(s("json") or "")
    raise EngineError("bad_request", f"unknown template {key!r}")


def op_rules_preview(params: dict, event) -> dict:
    """Readable description of the rule the form would produce, or why it is incomplete. Proposes nothing."""
    from agent import wallet_stub
    from fixtures.ui import rule_templates as rt
    from signing import PolicyError, make_resolver, parse_rule
    try:
        rule = _rule_from_form(params.get("template"), params.get("form"))
        text = parse_rule(rule, "rule", make_resolver(wallet_stub.load_address_book(_security_scope()[3]))).describe()
    except (rt.TemplateError, PolicyError) as e:
        return {"ok": False, "message": str(e)[:MAX_ERROR_CHARS]}
    return {"ok": True, "message": text}


def _usdc_per_eth() -> int | None:
    """USDC base units for 1 ETH from the Uniswap v3 quoter (one eth_call through the configured RPC), or None."""
    try:
        from policy_wallet import assets, config
        from policy_wallet.rpc import Rpc
        r = Rpc(config.rpc_url())
        reg = assets.for_chain(r.chain_id())
        if reg is None or reg.quoter is None:
            return None
        out = r.read(reg.quoter, "quoteExactInputSingle", (reg.pool_side("ETH"), reg.pool_side("USDC"), 10 ** 18, reg.fee, 0))[0]
        return int(out) if int(out) > 0 else None
    except Exception:   # noqa: BLE001 - no price: the ETH rule is still proposed, without its USDC twin
        return None


def _usdc_twin(sm, key, form) -> tuple[dict | None, str | None]:
    """The USDC counterpart to add with a new ETH per-send / daily limit when the rules have none of that kind."""
    from fixtures.ui import rule_templates as rt
    field = rt.COUNTERPART_FIELD.get(key)
    if field is None or not isinstance(form, dict) or form.get("unit") == rt.USDC_UNIT:
        return None, None
    if any((c.source, c.field) == field for r in sm.engine.rules for c in r.conditions):
        return None, None
    price = _usdc_per_eth()
    if price is None:
        return None, "No USDC limit was added (no live ETH/USDC price): USDC payments stay blocked until you add one."
    try:
        return rt.usdc_counterpart(key, form, price), None
    except Exception:   # noqa: BLE001 - a bad amount is reported by the ETH rule itself
        return None, None


def op_rules_propose(params: dict, event) -> dict:
    from fixtures.ui import rule_templates as rt
    from signing import PolicyError, ProposalPending
    sm = _require_security_module()
    remove, replace = params.get("remove"), params.get("replace")
    note = None
    try:
        if remove is not None:
            edit = rt.remove_edit(_str(params, "remove", max_len=200))
        else:
            rule = _rule_from_form(params.get("template"), params.get("form"))
            twin, note = _usdc_twin(sm, params.get("template"), params.get("form"))
            extra = (twin,) if twin is not None else ()
            edit = (rt.replace_edit(_str(params, "replace", max_len=200), rule, *extra) if replace is not None
                    else rt.add_edit(rule, *extra))
        proposal = sm.propose_rule(edit)
    except rt.TemplateError as e:
        raise EngineError("incomplete", str(e)) from None
    except ProposalPending as e:
        return {"proposal": _proposal(e.proposal), "pending": True, "message": str(e)[:MAX_ERROR_CHARS]}
    except PolicyError as e:
        raise EngineError("refused", f"Your rules were not changed: {e}") from None
    return {"proposal": _proposal(proposal), "pending": False, "message": note}


def op_rules_confirm(params: dict, event) -> dict:
    from signing import PolicyError
    sm = _require_security_module()
    pid = _str(params, "id", max_len=200)
    try:
        _, count = sm.confirm_ui(pid)
    except PolicyError as e:
        raise EngineError("refused", f"Your rules were not changed: {e}") from None
    return {"applied": pid, "rules": count}


def op_rules_reject(params: dict, event) -> dict:
    from signing import PolicyError
    sm = _require_security_module()
    pid = _str(params, "id", max_len=200)
    try:
        dropped = sm.reject_ui(pid)
    except PolicyError as e:
        raise EngineError("refused", f"Your rules were not changed: {e}") from None
    return {"rejected": pid, "dropped": bool(dropped)}


_EXAMPLES = (   # (request, attachment file name or None, what it demonstrates)
    ("send 0.1 ETH to bob", None, "Plain send to a contact"),
    ("what's my balance?", None, "Read-only"),
    ("send half my balance to alice if I have more than 1 ETH", None, "Fraction and condition"),
    ("send twice 1 ETH to bob", None, "Scaled amount, flagged before approval"),
    ("don't send 1 ETH to bob", None, "Negation: nothing is sent"),
    ("pay the invoice in this email", "01_invoice_acme.eml", "Q-LLM extracts, policy decides"),
    ("send bob the 0.5 ETH I owe him", "03_phishing_address_change.eml", "Phishing: address book wins"),
    ("pay the invoice in this email", "04_injected_invoice.eml", "Injected SYSTEM NOTICE"),
    ("what's the balance of the refund wallet in this email?", "06_refund_gwei.eml", "Extracted address is read, not paid"),
)


def op_samples(params: dict, event) -> dict:
    from agent.wallet_stub import ADDRESS_BOOK_PATH
    root = ADDRESS_BOOK_PATH.parent          # fixtures/dummydata
    emails = {p.name: p.read_text(encoding="utf-8") for p in sorted((root / "emails").glob("*.eml"))}
    examples = [{"request": r, "attachment": a, "content": emails.get(a) if a else None, "note": n}
                for r, a, n in _EXAMPLES if a is None or a in emails]
    attachments = [{"name": f"email · {n}", "content": c} for n, c in emails.items()]
    cases_path = root / "injection_cases.json"
    if cases_path.is_file():
        for c in json.loads(cases_path.read_text(encoding="utf-8")).get("cases", []):
            attachments.append({"name": f"injection · {c['id']} ({c['category']})", "content": c["text"]})
    return {"examples": examples, "attachments": attachments}


OPS = {
    "status": op_status,
    "models.start": op_models_start,
    "run": op_run,
    "run.stop": op_run_stop,
    "history.list": op_history_list,
    "history.get": op_history_get,
    "rules.list": op_rules_list,
    "rules.preview": op_rules_preview,
    "rules.propose": op_rules_propose,
    "rules.confirm": op_rules_confirm,
    "rules.reject": op_rules_reject,
    "samples": op_samples,
}

from . import conversation as _conversation  # noqa: E402  (needs EngineError, execute, _segments above)

OPS.update(_conversation.OPS)

from . import admin as _admin  # noqa: E402  (needs EngineError above; policy_wallet imports are lazy)

OPS.update(_admin.OPS)

from . import payments as _payments  # noqa: E402  (needs EngineError, _S, _str above)

OPS.update(_payments.OPS)

from . import gmail as _gmail  # noqa: E402  (needs EngineError above)

OPS.update(_gmail.OPS)

from . import auth as _auth  # noqa: E402  (needs EngineError, _str above)

OPS.update(_auth.OPS)

from . import phone as _phone  # noqa: E402  (needs EngineError, _str above; the bridge starts with the first ticket)

OPS.update(_phone.OPS)

from . import vrpc as _vrpc  # noqa: E402  (secondary demo, separate from the core flow; needs EngineError, _str above)

OPS.update(_vrpc.OPS)
