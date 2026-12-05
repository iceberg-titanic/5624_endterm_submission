"""Cloud key demo: the planner's model call goes to `device.mjs chat` (an unlinkable OpenRouter key)."""

# TUNABLE PARAMETERS
PASSWORD = "device-pass"
REPLY = '{"kind": "clarify", "question": "Who?"}'

import json
import subprocess

import pytest

from llm import PLLMUnavailable
from llm import cloud


@pytest.fixture
def device(tmp_path):
    (tmp_path / "config.json").write_text("{}", encoding="utf-8")
    (tmp_path / "group.json").write_text("{}", encoding="utf-8")
    return tmp_path


def _fake_run(seen, code=0, out=REPLY, err=""):
    def run(args, **kw):
        seen.append((args, kw))
        return subprocess.CompletedProcess(args, code, out, err)
    return run


def test_call_goes_to_device_chat_with_password_in_env_not_args(device, monkeypatch):
    seen = []
    monkeypatch.setattr(cloud.app_paths, "node_bin", lambda: "node")
    monkeypatch.setattr(cloud.subprocess, "run", _fake_run(seen))
    chat = cloud.cloud_chat(str(device), PASSWORD)
    assert chat("SYSTEM", "USER", {"type": "object"}) == REPLY
    args, kw = seen[0]
    assert args[1:4] == [str(cloud.DEVICE_SCRIPT), "chat", "--dir"] and str(device) in args
    assert PASSWORD not in " ".join(args) and kw["env"]["DEVICE_PASSWORD"] == PASSWORD
    assert json.loads(kw["input"]) == {"system": "SYSTEM", "user": "USER", "schema": {"type": "object"}}


def test_a_failed_call_is_a_planner_outage(device, monkeypatch):
    monkeypatch.setattr(cloud.app_paths, "node_bin", lambda: "node")
    monkeypatch.setattr(cloud.subprocess, "run", _fake_run([], code=1, out="", err="chat: HTTP status 402 no credits"))
    with pytest.raises(PLLMUnavailable, match="402"):
        cloud.cloud_chat(str(device), PASSWORD)("s", "u", {})


def test_a_failure_shows_the_real_error_not_the_stack(device, monkeypatch):
    # what device.mjs prints when the member CLI fails: a fail line on stdout, a stack trace on stderr
    out = '@@{"step":"chat","state":"fail","detail":"node cli.ts failed: error: chat: HTTP status 401 User not found."}\n'
    err = "Error: node cli.ts failed: ...\n    at runOnce (file:///device.mjs:970:17)\n    at async asyncRunEntryPointWithESMLoader (node:internal/modules/run_main:105:5)\n"
    monkeypatch.setattr(cloud.app_paths, "node_bin", lambda: "node")
    monkeypatch.setattr(cloud.subprocess, "run", _fake_run([], code=1, out=out, err=err))
    with pytest.raises(PLLMUnavailable, match="HTTP status 401 User not found"):
        cloud.cloud_chat(str(device), PASSWORD)("s", "u", {})
    assert cloud.failure("", err) == "Error: node cli.ts failed: ..."     # no fail line: the stack's own message


def test_a_top_level_anyof_schema_is_sent_wrapped_and_the_reply_unwrapped(device, monkeypatch):
    from llm import planner
    seen = []
    monkeypatch.setattr(cloud.app_paths, "node_bin", lambda: "node")
    monkeypatch.setattr(cloud.subprocess, "run", _fake_run(seen, out=json.dumps({"reply": json.loads(REPLY)})))
    schema = planner.plan_json_schema()
    assert "anyOf" in schema and schema.get("type") != "object"      # what OpenAI refused with HTTP 400
    reply = cloud.cloud_chat(str(device), PASSWORD)("s", "u", schema)
    assert json.loads(reply) == json.loads(REPLY)
    sent = json.loads(seen[0][1]["input"])["schema"]
    assert sent["type"] == "object" and sent["properties"]["reply"] == schema and sent["required"] == ["reply"]
    # a model that ignores the wrapper and answers the plan directly is passed through unchanged
    monkeypatch.setattr(cloud.subprocess, "run", _fake_run([], out=REPLY))
    assert cloud.cloud_chat(str(device), PASSWORD)("s", "u", schema) == REPLY
    # an object schema is sent as it is
    seen.clear()
    monkeypatch.setattr(cloud.subprocess, "run", _fake_run(seen))
    cloud.cloud_chat(str(device), PASSWORD)("s", "u", {"type": "object"})
    assert json.loads(seen[0][1]["input"])["schema"] == {"type": "object"}


def test_device_must_have_joined_a_group(tmp_path):
    with pytest.raises(ValueError):
        cloud.cloud_chat(str(tmp_path), PASSWORD)


@pytest.mark.parametrize("bad", ["x", {"dir": "C:/d"}, {"dir": "C:/d", "password": 1},
                                 {"dir": "C:/d", "password": "p", "extra": 1}])
def test_engine_refuses_malformed_cloud_param(bad):
    from iceberg_engine import EngineError, _cloud_planner
    with pytest.raises(EngineError):
        _cloud_planner(bad)


def test_engine_cloud_param_gives_a_planner_on_the_cloud_chat(device, monkeypatch):
    from iceberg_engine import _cloud_planner
    planner, note = _cloud_planner({"dir": str(device), "password": PASSWORD})
    from llm import ollama_chat
    from llm.redact import RedactingChat
    assert planner.route_chat is ollama_chat   # the intent router stays on the local model
    assert isinstance(planner.chat, RedactingChat) and planner.chat.local is ollama_chat
    assert planner.for_wallet("policy_wallet").chat is planner.chat
    record = {}
    note(record)
    assert record["planner_provider"]["kind"] == "cloud"
    assert record["planner_provider"]["redacted"] is True and record["planner_provider"]["sent"] == []
    assert _cloud_planner(None) == (None, None)
