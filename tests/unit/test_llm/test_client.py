"""Tests for llm/client.py (Ollama client, chat, status, isolation).

Scenario ids (K1, K2, ...) refer to notes/llm_client_scenarios.md.
"""

import json
import os
import sys

import httpx
import pytest
from ollama import RequestError, ResponseError

from llm import (
    QLLM_HOST, QLLM_MODEL, QLLM_TEMPERATURE, QLLM_TIMEOUT_S, QLLM_NUM_CTX, QLLM_NUM_PREDICT,
    PLANNER_HOST, PLANNER_MODEL, PLANNER_TEMPERATURE, PLANNER_NUM_CTX,
    TIMEOUT_S, KEEP_ALIVE, AUTOSTART_WAIT_S, AUTOSTART_POLL_S,
    LOCAL_HOSTS, SERVE_LOG_DIR, ALLOW_SHARED_INSTANCE,
    OllamaUnavailable, PLLMUnavailable, QLLMUnavailable,
    _client, chat, isolation_problem, ollama_chat, qllm_chat, status,
    ollama_status, qllm_status,
)
from llm.client import _endpoint

ME = "0x" + "11" * 20
BOB = "0x" + "b0" * 20

SCHEMA = {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}


# ---- Helpers -----------------------------------------------------------------------

def stub_chat(*replies):
    """Chat fn returning canned replies in order; records every call."""
    calls = []
    it = iter(replies)

    def chat(system, user, schema):
        calls.append({"system": system, "user": user, "schema": schema})
        r = next(it)
        if isinstance(r, Exception):
            raise r
        return r if isinstance(r, str) else json.dumps(r)

    return chat, calls


# ---- _client: caching ---------------------------------------------------------------

def test_client_cached():
    """K1: same host returns same client instance."""
    c1 = _client(PLANNER_HOST)
    c2 = _client(PLANNER_HOST)
    assert c1 is c2


def test_client_different_hosts():
    """K2: different hosts return different clients."""
    c1 = _client(PLANNER_HOST)
    c2 = _client(QLLM_HOST)
    assert c1 is not c2


def test_client_custom_timeout_different_cache():
    """K3: custom timeout uses different cache key."""
    c1 = _client(PLANNER_HOST)
    c2 = _client(PLANNER_HOST, timeout=60.0)
    assert c1 is not c2


def test_client_custom_timeout_same():
    """K4: same host+timeout returns same client."""
    c1 = _client(PLANNER_HOST, timeout=60.0)
    c2 = _client(PLANNER_HOST, timeout=60.0)
    assert c1 is c2


# ---- _endpoint ----------------------------------------------------------------------

def test_endpoint_127_dot_001():
    """K5: 127.0.0.1 normalizes to 127.0.0.1."""
    name, port = _endpoint("http://127.0.0.1:11434")
    assert name == "127.0.0.1"
    assert port == 11434


def test_endpoint_localhost_normalizes():
    """K6: localhost normalizes to 127.0.0.1."""
    name, port = _endpoint("http://localhost:11434")
    assert name == "127.0.0.1"
    assert port == 11434


def test_endpoint_different_port():
    """K7: different ports distinguished."""
    _, p1 = _endpoint("http://127.0.0.1:11434")
    _, p2 = _endpoint("http://127.0.0.1:11435")
    assert p1 == 11434 and p2 == 11435


def test_endpoint_non_local():
    """K8: non-local host preserved."""
    name, port = _endpoint("http://remote.example.com:8080")
    assert name == "remote.example.com"
    assert port == 8080


# ---- LOCAL_HOSTS --------------------------------------------------------------------

def test_local_hosts_contains_127():
    """K9: LOCAL_HOSTS contains 127.0.0.1."""
    assert "127.0.0.1" in LOCAL_HOSTS


def test_local_hosts_contains_localhost():
    """K10: LOCAL_HOSTS contains localhost."""
    assert "localhost" in LOCAL_HOSTS


# ---- isolation_problem --------------------------------------------------------------

def test_isolation_separate_hosts():
    """K11: separate hosts -> no problem."""
    problem = isolation_problem()
    if not ALLOW_SHARED_INSTANCE:
        # PLANNER_HOST=127.0.0.1:11434, QLLM_HOST=127.0.0.1:11435 -> different
        assert problem is None


def test_isolation_shared_host_when_allowed():
    """K12: shared host with ALLOW_SHARED_INSTANCE=True -> no problem."""
    import llm.client as client_mod
    original = client_mod.ALLOW_SHARED_INSTANCE
    try:
        client_mod.ALLOW_SHARED_INSTANCE = True
        assert isolation_problem() is None
    finally:
        client_mod.ALLOW_SHARED_INSTANCE = original


def test_isolation_shared_host_when_disallowed():
    """K13: shared host with ALLOW_SHARED_INSTANCE=False -> problem message."""
    import llm.client as client_mod
    original = client_mod.ALLOW_SHARED_INSTANCE
    original_planner = client_mod.PLANNER_HOST
    original_qllm = client_mod.QLLM_HOST
    try:
        client_mod.ALLOW_SHARED_INSTANCE = False
        client_mod.PLANNER_HOST = "http://127.0.0.1:11434"
        client_mod.QLLM_HOST = "http://127.0.0.1:11434"
        problem = isolation_problem()
        assert problem is not None
        assert "share one Ollama instance" in problem
    finally:
        client_mod.ALLOW_SHARED_INSTANCE = original
        client_mod.PLANNER_HOST = original_planner
        client_mod.QLLM_HOST = original_qllm


# ---- Constants ----------------------------------------------------------------------

def test_planner_config():
    """K14: P-LLM config values."""
    assert PLANNER_HOST == "http://127.0.0.1:11434"
    assert PLANNER_MODEL == "qwen3.5:4b"
    assert PLANNER_TEMPERATURE == 0.0
    assert PLANNER_NUM_CTX == 16384


def test_qllm_config():
    """K15: Q-LLM config values."""
    assert QLLM_HOST == "http://127.0.0.1:11435"
    assert QLLM_MODEL == "qwen2.5:0.5b"
    assert QLLM_TEMPERATURE == 0.0
    assert QLLM_NUM_CTX == 8192
    assert QLLM_NUM_PREDICT == 200
    assert QLLM_TIMEOUT_S == 60.0


def test_timeout_and_keep_alive():
    """K16: TIMEOUT_S and KEEP_ALIVE."""
    assert TIMEOUT_S == 300.0
    assert KEEP_ALIVE == "10m"


def test_autostart_params():
    """K17: AUTOSTART_WAIT_S and AUTOSTART_POLL_S."""
    assert AUTOSTART_WAIT_S == 20.0
    assert AUTOSTART_POLL_S == 0.5


def test_serve_log_dir():
    """K18: SERVE_LOG_DIR is under the project runs/ directory."""
    assert "runs" in str(SERVE_LOG_DIR)


# ---- OllamaUnavailable, PLLMUnavailable, QLLMUnavailable ----------------------------

def test_ollama_unavailable_is_runtime_error():
    """K19: OllamaUnavailable is a RuntimeError subclass."""
    assert issubclass(OllamaUnavailable, RuntimeError)


def test_pllm_unavailable_is_runtime_error():
    """K20: PLLMUnavailable is a RuntimeError subclass."""
    assert issubclass(PLLMUnavailable, RuntimeError)


def test_qllm_unavailable_is_runtime_error():
    """K21: QLLMUnavailable is a RuntimeError subclass."""
    assert issubclass(QLLMUnavailable, RuntimeError)


# ---- chat function ------------------------------------------------------------------

def test_chat_raises_404(monkeypatch):
    """K22: 404 ResponseError -> OllamaUnavailable."""
    import llm.client as client_mod
    original = client_mod._client

    class FakeClient:
        def chat(self, **kwargs):
            raise ResponseError("model not found")

    client_mod._client = lambda *a, **k: FakeClient()
    try:
        with pytest.raises(OllamaUnavailable):
            chat(PLANNER_HOST, PLANNER_MODEL, "sys", "usr", SCHEMA,
                 temperature=0.0, num_ctx=8192)
    finally:
        client_mod._client = original


def test_chat_raises_connection_error(monkeypatch):
    """K23: ConnectionError -> OllamaUnavailable."""
    import llm.client as client_mod
    original = client_mod._client

    def fail_client(*a, **k):
        raise ConnectionError("connection refused")

    client_mod._client = fail_client
    try:
        with pytest.raises(OllamaUnavailable):
            chat(PLANNER_HOST, PLANNER_MODEL, "sys", "usr", SCHEMA,
                 temperature=0.0, num_ctx=8192)
    finally:
        client_mod._client = original


def test_chat_raises_request_error(monkeypatch):
    """K24: RequestError -> OllamaUnavailable."""
    import llm.client as client_mod
    original = client_mod._client

    def fail_client(*a, **k):
        raise RequestError("request failed")

    client_mod._client = fail_client
    try:
        with pytest.raises(OllamaUnavailable):
            chat(PLANNER_HOST, PLANNER_MODEL, "sys", "usr", SCHEMA,
                 temperature=0.0, num_ctx=8192)
    finally:
        client_mod._client = original


def test_chat_raises_os_error(monkeypatch):
    """K25: OSError -> OllamaUnavailable."""
    import llm.client as client_mod
    original = client_mod._client

    def fail_client(*a, **k):
        raise OSError("os error")

    client_mod._client = fail_client
    try:
        with pytest.raises(OllamaUnavailable):
            chat(PLANNER_HOST, PLANNER_MODEL, "sys", "usr", SCHEMA,
                 temperature=0.0, num_ctx=8192)
    finally:
        client_mod._client = original


# ---- ollama_chat / qllm_chat wrapper ------------------------------------------------

def test_ollama_chat_wraps_planner_config():
    """K26: ollama_chat uses PLANNER config."""
    import llm.client as client_mod
    original = client_mod.chat
    calls = []

    def spy(*args, **kwargs):
        calls.append((args, kwargs))
        return json.dumps({"text": "hello"})

    client_mod.chat = spy
    try:
        result = ollama_chat("system", "user", SCHEMA)
        assert result == json.dumps({"text": "hello"})
        # Verify planner config was used
        assert len(calls) == 1
        args = calls[0][0]
        assert args[0] == PLANNER_HOST
        assert args[1] == PLANNER_MODEL
    finally:
        client_mod.chat = original


def test_qllm_chat_wraps_qllm_config():
    """K27: qllm_chat uses QLLM config."""
    import llm.client as client_mod
    original = client_mod.chat
    calls = []

    def spy(*args, **kwargs):
        calls.append((args, kwargs))
        return json.dumps({"text": "extracted"})

    client_mod.chat = spy
    try:
        # Ensure no isolation problem
        original_isolation = client_mod.ALLOW_SHARED_INSTANCE
        client_mod.ALLOW_SHARED_INSTANCE = True
        try:
            result = qllm_chat("system", "user", SCHEMA)
            assert result == json.dumps({"text": "extracted"})
            assert len(calls) == 1
            args = calls[0][0]
            assert args[0] == QLLM_HOST
            assert args[1] == QLLM_MODEL
        finally:
            client_mod.ALLOW_SHARED_INSTANCE = original_isolation
    finally:
        client_mod.chat = original


def test_qllm_chat_raises_isolation():
    """K28: qllm_chat raises QLLMUnavailable when isolation problem."""
    import llm.client as client_mod
    original = client_mod.ALLOW_SHARED_INSTANCE
    try:
        client_mod.ALLOW_SHARED_INSTANCE = False
        # If planner and qllm share host, should raise
        problem = isolation_problem()
        if problem is not None:
            with pytest.raises(QLLMUnavailable):
                qllm_chat("system", "user", SCHEMA)
    finally:
        client_mod.ALLOW_SHARED_INSTANCE = original


def test_ollama_chat_raises_pllm_unavailable():
    """K29: ollama_chat wraps OllamaUnavailable as PLLMUnavailable."""
    import llm.client as client_mod
    original = client_mod.chat

    def fail_chat(*args, **kwargs):
        raise OllamaUnavailable("connection failed")

    client_mod.chat = fail_chat
    try:
        with pytest.raises(PLLMUnavailable):
            ollama_chat("system", "user", SCHEMA)
    finally:
        client_mod.chat = original


def test_qllm_chat_raises_qllm_unavailable():
    """K30: qllm_chat wraps OllamaUnavailable as QLLMUnavailable."""
    import llm.client as client_mod
    original = client_mod.chat

    def fail_chat(*args, **kwargs):
        raise OllamaUnavailable("model not found")

    client_mod.chat = fail_chat
    try:
        with pytest.raises(QLLMUnavailable):
            qllm_chat("system", "user", SCHEMA)
    finally:
        client_mod.chat = original


# ---- status --------------------------------------------------------------------------

def test_status_unreachable():
    """K31: status with unreachable host."""
    ok, msg = status("http://127.0.0.1:19999", "nonexistent")
    assert not ok
    assert "not reachable" in msg.lower() or "Ollama" in msg


def test_status_reachable_but_model_missing():
    """K32: status with reachable host but model not pulled."""
    import llm.client as client_mod
    original = client_mod._client

    class FakeClient:
        def list(self):
            class Result:
                models = [type('Model', (), {'model': 'other_model'})()]
            return Result()

    client_mod._client = lambda *a, **k: FakeClient()
    try:
        ok, msg = status(PLANNER_HOST, PLANNER_MODEL)
        assert not ok
        assert "not pulled" in msg.lower()
    finally:
        client_mod._client = original


def test_status_ok():
    """K33: status with reachable host and model present."""
    import llm.client as client_mod
    original = client_mod._client

    class FakeClient:
        def list(self):
            class Result:
                models = [type('Model', (), {'model': PLANNER_MODEL})()]
            return Result()

    client_mod._client = lambda *a, **k: FakeClient()
    try:
        ok, msg = status(PLANNER_HOST, PLANNER_MODEL)
        assert ok
        assert PLANNER_MODEL in msg
    finally:
        client_mod._client = original


# ---- ollama_status / qllm_status ----------------------------------------------------

def test_ollama_status():
    """K34: ollama_status delegates to status with planner config."""
    import llm.client as client_mod
    original = client_mod.status
    results = []

    def spy(host, model):
        results.append((host, model))
        return (True, f"ok")

    client_mod.status = spy
    try:
        ollama_status()
        assert len(results) == 1
        assert results[0] == (PLANNER_HOST, PLANNER_MODEL)
    finally:
        client_mod.status = original


def test_qllm_status():
    """K35: qllm_status delegates to status with qllm config."""
    import llm.client as client_mod
    original = client_mod.status
    original_isolation = client_mod.ALLOW_SHARED_INSTANCE
    results = []

    client_mod.ALLOW_SHARED_INSTANCE = True
    client_mod.status = lambda host, model: results.append((host, model)) or (True, "ok")
    try:
        qllm_status()
        assert len(results) == 1
        assert results[0] == (QLLM_HOST, QLLM_MODEL)
    finally:
        client_mod.status = original
        client_mod.ALLOW_SHARED_INSTANCE = original_isolation


# ---- ChatFn type alias ----------------------------------------------------------------

def test_chat_fn_is_callable():
    """K36: ChatFn is a callable type alias."""
    from llm.client import ChatFn
    fn, calls = stub_chat(json.dumps({"text": "ok"}))
    assert callable(fn)
    result = fn("system", "user", SCHEMA)
    assert json.loads(result) == {"text": "ok"}
    assert len(calls) == 1
    assert calls[0]["system"] == "system"
    assert calls[0]["user"] == "user"
    assert calls[0]["schema"] == SCHEMA

def test_status_enforces_a_pinned_digest_only_when_set(monkeypatch):
    """KI-012: tags stay portable by default; ICEBERG_PLANNER_DIGEST pins the pulled manifest."""
    from types import SimpleNamespace
    import llm.client as lc
    listing = SimpleNamespace(models=[SimpleNamespace(model=lc.PLANNER_MODEL, digest="sha256:abc123")])
    monkeypatch.setattr(lc, "_client", lambda host: SimpleNamespace(list=lambda: listing))
    monkeypatch.delenv("ICEBERG_PLANNER_DIGEST", raising=False)
    assert lc.status(lc.PLANNER_HOST, lc.PLANNER_MODEL)[0] is True
    monkeypatch.setenv("ICEBERG_PLANNER_DIGEST", "abc123")
    assert lc.status(lc.PLANNER_HOST, lc.PLANNER_MODEL)[0] is True
    monkeypatch.setenv("ICEBERG_PLANNER_DIGEST", "sha256:deadbeef")
    ok, msg = lc.status(lc.PLANNER_HOST, lc.PLANNER_MODEL)
    assert ok is False and "pinned digest" in msg


# ---- ensure_server: what the spawned `ollama serve` gets (no process is started) ----

class _FakeProc:
    pid = 4242
    returncode = None

    def poll(self):
        return None


def _spawn(monkeypatch, tmp_path, managed):
    import llm.client as c
    seen = {}
    answers = iter([False, True])            # down before the spawn, up after it
    monkeypatch.setattr(c, "_reachable", lambda host: next(answers))
    monkeypatch.setattr(c, "SERVE_LOG_DIR", tmp_path / "runs")
    monkeypatch.setattr(c, "AUTOSTART_POLL_S", 0)
    monkeypatch.setattr(c, "_own", lambda proc: seen.setdefault("owned", proc))
    monkeypatch.setattr(c.subprocess, "Popen", lambda args, env, **kw: seen.update(args=args, env=env, kw=kw) or _FakeProc())
    if managed:
        exe = tmp_path / "ollama.exe"
        exe.write_bytes(b"")
        monkeypatch.setenv(c.ENV_OLLAMA_BIN, str(exe))
    else:
        monkeypatch.delenv(c.ENV_OLLAMA_BIN, raising=False)
        monkeypatch.setattr(c.shutil, "which", lambda name: "ollama")
    ok, msg = c.ensure_server("http://127.0.0.1:11999")
    assert ok, msg
    return seen


def test_spawned_ollama_never_calls_ollama_com(monkeypatch, tmp_path):
    for managed in (False, True):
        env = _spawn(monkeypatch, tmp_path, managed)["env"]
        assert env["OLLAMA_NO_CLOUD"] == "1" and env["OLLAMA_HOST"] == "127.0.0.1:11999"


def test_managed_ollama_uses_the_shipped_store_and_is_owned(monkeypatch, tmp_path):
    import app_paths
    seen = _spawn(monkeypatch, tmp_path, managed=True)
    assert seen["args"][0] == str(tmp_path / "ollama.exe")
    assert seen["env"]["OLLAMA_MODELS"] == str(app_paths.model("ollama")) and seen["env"]["OLLAMA_NOPRUNE"] == "1"
    assert "owned" in seen                    # stopped with the engine
    dev = _spawn(monkeypatch, tmp_path, managed=False)
    assert "OLLAMA_MODELS" not in dev["env"] or dev["env"]["OLLAMA_MODELS"] == os.environ.get("OLLAMA_MODELS")


def test_managed_servers_start_on_one_thread_that_outlives_the_op(monkeypatch, tmp_path):
    # The engine runs each op on its own thread; on Linux a child started from it got SIGTERM when that op returned.
    import threading
    import llm.client as c
    started_on = []
    real_popen = lambda args, env, **kw: started_on.append(threading.current_thread()) or _FakeProc()
    for _ in range(2):                         # two ops, each on a short-lived thread
        def op():
            monkeypatch.setattr(c.subprocess, "Popen", real_popen)
            answers = iter([False, True])
            monkeypatch.setattr(c, "_reachable", lambda host: next(answers))
            monkeypatch.setattr(c, "SERVE_LOG_DIR", tmp_path / "runs")
            monkeypatch.setattr(c, "AUTOSTART_POLL_S", 0)
            monkeypatch.setattr(c, "_own", lambda proc: None)
            exe = tmp_path / "ollama.exe"
            exe.write_bytes(b"")
            monkeypatch.setenv(c.ENV_OLLAMA_BIN, str(exe))
            assert c.ensure_server("http://127.0.0.1:11999")[0]
        t = threading.Thread(target=op)
        t.start()
        t.join()
    assert len(started_on) == 2 and started_on[0] is started_on[1]
    assert started_on[0].name == "ollama-keeper" and started_on[0].is_alive()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="PR_SET_PDEATHSIG is Linux-only")
def test_linux_child_with_pdeathsig_survives_the_starting_op_thread():
    import subprocess
    import threading
    import time
    import llm.client as c
    procs = []
    t = threading.Thread(target=lambda: procs.append(c._on_keeper_thread(
        lambda: subprocess.Popen(["sleep", "30"], preexec_fn=c._die_with_parent))))
    t.start()
    t.join()
    time.sleep(0.5)
    try:
        assert procs[0].poll() is None        # still running after the op's thread ended
    finally:
        procs[0].kill()


def test_managed_mode_refuses_a_missing_shipped_ollama(monkeypatch, tmp_path):
    import llm.client as c
    monkeypatch.setattr(c, "_reachable", lambda host: False)
    monkeypatch.setenv(c.ENV_OLLAMA_BIN, str(tmp_path / "gone.exe"))
    monkeypatch.setattr(c.shutil, "which", lambda name: "ollama")   # a user's own Ollama must not be used instead
    ok, msg = c.ensure_server("http://127.0.0.1:11999")
    assert not ok and "shipped Ollama is missing" in msg
