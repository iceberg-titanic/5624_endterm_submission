"""Nothing leaves through the side doors: LangSmith tracing stays off whatever the environment says, and the local
model connection (Ollama on 127.0.0.1) never goes through a proxy. No network: the switches and the client's
transports are inspected, and the engine import runs in a child process with tracing switched on."""

# TUNABLE PARAMETERS
FAKE_PROXY = "http://proxy.invalid:3128"
FAKE_KEY = "lsv2-not-a-real-key"
CHILD_TIMEOUT_S = 120

import os
import subprocess
import sys
from pathlib import Path

from core import no_tracing

SRC = (Path(__file__).resolve().parents[2] / "source") / "src"


def test_disable_turns_tracing_off_and_drops_the_keys(monkeypatch):
    for name in no_tracing.TRACING_SWITCHES:
        monkeypatch.setenv(name, "true")
    for name in no_tracing.TRACING_KEYS:
        monkeypatch.setenv(name, FAKE_KEY)
    no_tracing.disable()
    assert all(os.environ[n] == "false" for n in no_tracing.TRACING_SWITCHES)
    assert not any(n in os.environ for n in no_tracing.TRACING_KEYS)
    assert no_tracing.enabled() is False


def test_the_engine_starts_with_tracing_off_even_when_the_environment_enables_it():
    env = {**os.environ, "LANGSMITH_TRACING": "true", "LANGCHAIN_TRACING_V2": "true", "LANGSMITH_API_KEY": FAKE_KEY,
           "PYTHONPATH": str(SRC), "ICEBERG_NO_HANDLER_WARMUP": "1"}
    code = ("import os, iceberg_engine\nfrom core import no_tracing\n"
            "print(no_tracing.enabled(), os.environ.get('LANGSMITH_API_KEY'))")
    out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=CHILD_TIMEOUT_S)
    assert out.returncode == 0, out.stderr[-2000:]
    assert out.stdout.split() == ["False", "None"]


def test_the_model_client_ignores_proxies(monkeypatch):
    from llm import client
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.setenv(name, FAKE_PROXY)
    monkeypatch.setattr(client, "_clients", {})
    c = client._client("http://127.0.0.1:11434")
    assert c._client.trust_env is False and not c._client._mounts   # no proxy transport for any URL
