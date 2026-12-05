# TUNABLE PARAMETERS
from pathlib import Path

import app_paths

TIMEOUT_S = 300.0    # cold call after a model reload: load + full prompt prefill + schema grammar build (~60s+ seen)
KEEP_ALIVE = "10m"   # how long an instance keeps its model loaded between calls
AUTOSTART_WAIT_S = 20.0   # how long ensure_server waits for a spawned `ollama serve` to answer
AUTOSTART_POLL_S = 0.5
LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost"})   # ensure_server only ever starts servers on these
SERVE_LOG_DIR = app_paths.data("runs")   # ollama_<port>.log; gitignored

# P-LLM instance config
PLANNER_HOST = "http://127.0.0.1:11434"  # P-LLM's own Ollama instance; localhost only
PLANNER_MODEL = "qwen3.5:4b"
PLANNER_TEMPERATURE = 0.0     # deterministic planning
PLANNER_NUM_CTX = 16384       # context window; system prompt + planner input must fit. 16384 stays fully on a 6 GB GPU (3.3 GiB); 32768 spills ~20% to CPU, generation 59 -> 38 tok/s

# Q-LLM instance config
QLLM_HOST = "http://127.0.0.1:11435"  # Q-LLM's own Ollama instance, separate from the planner's (11434)
QLLM_MODEL = "qwen2.5:0.5b"     # deliberately small; was qwen3.5:4b
QLLM_TEMPERATURE = 0.0
QLLM_NUM_CTX = 8192         # system prompt + question + untrusted text must fit
QLLM_NUM_PREDICT = 200      # hard cap on generated tokens: a valid reply is ~60; stops loops inside the schema
QLLM_TIMEOUT_S = 60.0       # per Q-LLM call (the 0.5b model loads in seconds); the planner keeps TIMEOUT_S
PINNED_DIGEST_ENV = {"planner": "ICEBERG_PLANNER_DIGEST", "qllm": "ICEBERG_QLLM_DIGEST"}   # optional: sha256 of the pulled model manifest; unset = tag only (portable)
ALLOW_SHARED_INSTANCE = False   # False: qllm_chat / qllm_status refuse when planner and Q-LLM share host:port
# Installed app (set by the UI, src/iceberg_frontend/src/paths.rs): the shipped Ollama, started on private ports with the
# shipped model store, owned by the engine and stopped when it exits. Unset in a checkout: PATH's ollama, the hosts above.
ENV_OLLAMA_BIN = "ICEBERG_OLLAMA_BIN"
ENV_PLANNER_HOST = "ICEBERG_PLANNER_HOST"
ENV_QLLM_HOST = "ICEBERG_QLLM_HOST"
OLLAMA_STORE = "ollama"         # model store folder under app_paths.model(): blobs/ and manifests/

"""Shared local-Ollama access for the P-LLM and Q-LLM. Each caller passes its own host and model,
so the two can run on separate Ollama instances (e.g. different ports).

Never pass `tools` to chat(): neither model may call anything; they only return schema-forced JSON.
Hosts must be local. Nothing here talks to a hosted API.
"""

import atexit
import os
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from urllib.parse import urlsplit

import httpx
from ollama import Client, RequestError, ResponseError

PLANNER_HOST = os.environ.get(ENV_PLANNER_HOST) or PLANNER_HOST
QLLM_HOST = os.environ.get(ENV_QLLM_HOST) or QLLM_HOST
_owned: list = []      # servers this engine started in managed mode; stopped at exit

_clients: dict = {}    # host -> Client (default timeout); (host, timeout) -> Client (custom timeout)
_ERRORS = (httpx.HTTPError, ResponseError, RequestError, OSError)   # OSError covers ConnectionError, TimeoutError


class OllamaUnavailable(RuntimeError):
    pass


# Type alias for LLM chat functions
ChatFn = Callable[[str, str, dict], str]


def _client(host: str, timeout: float | None = None) -> Client:
    key = host if timeout is None else (host, timeout)
    if key not in _clients:
        # trust_env=False: no proxy from HTTP(S)_PROXY / ALL_PROXY or the Windows system proxy. httpx would otherwise
        # send every prompt and answer for 127.0.0.1 through a configured proxy (it skips only NO_PROXY hosts).
        _clients[key] = Client(host=host, timeout=TIMEOUT_S if timeout is None else timeout, trust_env=False)
    return _clients[key]


def chat(host: str, model: str, system: str, user: str, schema: dict, *, temperature: float, num_ctx: int,
         num_predict: int | None = None, timeout: float | None = None) -> str:
    """One stateless call: no history, no tools, output constrained to `schema`.
    num_predict caps generated tokens (None: no cap); timeout overrides TIMEOUT_S for this call."""
    options = {"temperature": temperature, "num_ctx": num_ctx}
    if num_predict is not None:
        options["num_predict"] = num_predict
    try:
        resp = _client(host, timeout).chat(
            model=model,
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
            format=schema,
            think=False,  # qwen3.5 is a thinking model; reasoning text would break JSON parsing
            options=options,
            keep_alive=KEEP_ALIVE,
        )
    except ResponseError as e:
        if e.status_code == 404:
            raise OllamaUnavailable(f"model {model!r} is not pulled on {host}; run `ollama pull {model}`") from e
        raise OllamaUnavailable(f"Ollama at {host} unavailable ({type(e).__name__}): {e}") from e
    except _ERRORS as e:
        raise OllamaUnavailable(f"Ollama at {host} unavailable ({type(e).__name__}): {e}") from e
    return resp.message.content or ""


class PLLMUnavailable(RuntimeError):
    """The planner's Ollama instance cannot be reached; PLLM turns this into a 'failed' result."""


class QLLMUnavailable(RuntimeError):
    """The Q-LLM's Ollama instance cannot be reached."""


def ollama_chat(system: str, user: str, schema: dict) -> str:
    """ChatFn for the P-LLM (PLANNER config). Raises PLLMUnavailable."""
    try:
        return chat(PLANNER_HOST, PLANNER_MODEL, system, user, schema,
                    temperature=PLANNER_TEMPERATURE, num_ctx=PLANNER_NUM_CTX)
    except OllamaUnavailable as e:
        raise PLLMUnavailable(f"planner: {e}") from e


def _endpoint(host: str) -> tuple[str, int | None]:
    """(hostname, port) with localhost == 127.0.0.1, so two spellings of one instance compare equal."""
    u = urlsplit(host)
    name = "127.0.0.1" if u.hostname in LOCAL_HOSTS else u.hostname
    return name or "", u.port


def isolation_problem() -> str | None:
    """A message if the planner and the Q-LLM would talk to the same Ollama instance, else None.
    Separate instances are part of the quarantine design; a shared one must be a deliberate choice."""
    if not ALLOW_SHARED_INSTANCE and _endpoint(PLANNER_HOST) == _endpoint(QLLM_HOST):
        return (f"P-LLM ({PLANNER_HOST}) and Q-LLM ({QLLM_HOST}) share one Ollama instance; "
                "give the Q-LLM its own port (client.QLLM_HOST) or set client.ALLOW_SHARED_INSTANCE = True")
    return None


def qllm_chat(system: str, user: str, schema: dict) -> str:
    """ChatFn for the Q-LLM (QLLM config). Raises QLLMUnavailable."""
    problem = isolation_problem()
    if problem:
        raise QLLMUnavailable(f"q-llm: {problem}")
    try:
        return chat(QLLM_HOST, QLLM_MODEL, system, user, schema, temperature=QLLM_TEMPERATURE,
                    num_ctx=QLLM_NUM_CTX, num_predict=QLLM_NUM_PREDICT, timeout=QLLM_TIMEOUT_S)
    except OllamaUnavailable as e:
        raise QLLMUnavailable(f"q-llm: {e}") from e


def _pinned_digest(model: str) -> str | None:
    """The sha256 the operator pinned for this model through ICEBERG_PLANNER_DIGEST / ICEBERG_QLLM_DIGEST, or None."""
    import os
    env = PINNED_DIGEST_ENV["planner" if model == PLANNER_MODEL else "qllm"] if model in (PLANNER_MODEL, QLLM_MODEL) else None
    value = (os.environ.get(env) or "").strip().lower() if env else ""
    return value.removeprefix("sha256:") or None


def status(host: str, model: str) -> tuple[bool, str]:
    """(ok, message) for the UI. Checks the instance is up and the model is pulled (and matches the pinned digest, if one is set)."""
    try:
        listing = _client(host).list()
        pulled = {m.model: (getattr(m, "digest", None) or "") for m in listing.models}
    except _ERRORS as e:
        return False, f"Ollama not reachable at {host} ({type(e).__name__})"
    if model not in pulled:
        return False, f"Model {model} not pulled on {host}"
    want = _pinned_digest(model)
    if want and pulled[model].lower().removeprefix("sha256:") != want:
        return False, f"Model {model} on {host} does not match the pinned digest (ICEBERG_*_DIGEST)"
    return True, f"{model} @ {host}"


def _reachable(host: str) -> bool:
    try:
        _client(host).list()
        return True
    except _ERRORS:
        return False


def ensure_server(host: str) -> tuple[bool, str]:
    """Start `ollama serve` bound to `host` if nothing answers there. (ok, message).

    Local hosts only: a non-local host is never started. In a checkout the spawned server is detached and keeps
    running after the caller exits (stop it from Task Manager or `Stop-Process -Name ollama`). In the installed app
    (ENV_OLLAMA_BIN set) it is the shipped Ollama with the shipped model store, and it stops with the engine.
    Its output goes to SERVE_LOG_DIR/ollama_<port>.log. Does not pull models.
    """
    url = urlsplit(host)
    if url.hostname not in LOCAL_HOSTS or url.port is None:
        return False, f"not starting a server for non-local host {host}"   # checked first: never probe remote hosts
    if _reachable(host):
        return True, f"already running at {host}"
    managed = os.environ.get(ENV_OLLAMA_BIN)
    exe = managed or shutil.which("ollama")
    if exe is None or (managed and not os.path.isfile(managed)):
        return False, f"the shipped Ollama is missing ({managed})" if managed else "ollama executable not found on PATH"

    bind = f"{url.hostname}:{url.port}"
    # OLLAMA_NO_CLOUD: without it `ollama serve` connects to ollama.com at start (model recommendations); measured
    # 2026-12-03 through a logging proxy: 2 connections in 12 s by default, none with it. The app uses local models only.
    env = {**os.environ, "OLLAMA_HOST": bind, "OLLAMA_NO_CLOUD": "1"}
    if managed:
        # The shipped store is read-only: never prune it, never look in the user's own ~/.ollama.
        env.update(OLLAMA_MODELS=str(app_paths.model(OLLAMA_STORE)), OLLAMA_NOPRUNE="1")
    SERVE_LOG_DIR.mkdir(parents=True, exist_ok=True)
    log_path = SERVE_LOG_DIR / f"ollama_{url.port}.log"
    if managed:
        detach = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {"preexec_fn": _die_with_parent}
    else:
        detach = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW} if os.name == "nt" \
            else {"start_new_session": True}
    def spawn():
        with log_path.open("ab") as log:
            return subprocess.Popen([exe, "serve"], env=env, stdin=subprocess.DEVNULL, stdout=log,
                                    stderr=subprocess.STDOUT, **detach)
    proc = _on_keeper_thread(spawn) if managed else spawn()
    if managed:
        _own(proc)

    deadline = time.monotonic() + AUTOSTART_WAIT_S
    while time.monotonic() < deadline:
        time.sleep(AUTOSTART_POLL_S)
        if _reachable(host):
            return True, f"started ollama serve on {bind} (pid {proc.pid})"
        if proc.poll() is not None:
            return False, f"ollama serve on {bind} exited with code {proc.returncode}; see {log_path}"
    return False, f"ollama serve on {bind} did not answer within {AUTOSTART_WAIT_S:g}s; see {log_path}"


_keeper: list = []     # [queue] of the thread that starts managed servers, once started
_keeper_lock = threading.Lock()


def _on_keeper_thread(fn):
    """Run fn() on one thread that lives as long as the process, and return its result.

    Linux's PR_SET_PDEATHSIG (_die_with_parent) fires when the *thread* that started the child exits, not the
    process. The engine host runs each op on a new thread, so a server started from `models.start` got SIGTERM as
    soon as that op returned (found by the full installer's install test on Linux). Started from this thread, the
    server gets the signal only when the engine process ends."""
    import queue
    with _keeper_lock:
        if not _keeper:
            q: queue.Queue = queue.Queue()

            def serve():
                while True:
                    job, box = q.get()
                    try:
                        box.put((True, job()))
                    except BaseException as e:   # handed back to the caller
                        box.put((False, e))
            threading.Thread(target=serve, name="ollama-keeper", daemon=True).start()
            _keeper.append(q)
    box: queue.Queue = queue.Queue()
    _keeper[0].put((fn, box))
    ok, value = box.get()
    if not ok:
        raise value
    return value


def _die_with_parent() -> None:
    """Linux: the server gets SIGTERM if the engine dies without cleaning up (started on the keeper thread, see
    _on_keeper_thread). Elsewhere a no-op (Windows: the UI's kill-on-close job; macOS: the exit hook below)."""
    if sys.platform.startswith("linux"):
        import ctypes
        import signal
        ctypes.CDLL(None).prctl(1, signal.SIGTERM)   # PR_SET_PDEATHSIG


def _own(proc) -> None:
    if not _owned:
        atexit.register(_stop_owned)
    _owned.append(proc)


def _stop_owned() -> None:
    for proc in _owned:
        if proc.poll() is None:
            proc.terminate()
    for proc in _owned:
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def ollama_status() -> tuple[bool, str]:
    return status(PLANNER_HOST, PLANNER_MODEL)


def qllm_status() -> tuple[bool, str]:
    problem = isolation_problem()
    if problem:
        return False, problem
    return status(QLLM_HOST, QLLM_MODEL)