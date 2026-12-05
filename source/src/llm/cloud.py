"""The planner on a cloud model, paid with an unlinkable API key (the Cloud key demo, unlinkable_api/).

The key was minted for this device by the group's minters and fetched into the device's member wallet
(`device.mjs use --no-ask`). Each planner call runs `device.mjs chat`: the member CLI sends the planner's system
prompt, its input and the plan JSON schema to OpenRouter with that key, through Tor when the device uses it.

The engine does not use the ChatFn from cloud_chat bare: iceberg_engine._cloud_planner wraps it in
llm.redact.RedactingChat, so OpenRouter gets the planner input after local redaction. Replaced by placeholders:
the contacts the request mentions ([CONTACT_n]; the rest of the address book is dropped), wallet addresses, keys,
e-mails, phone / card / IBAN numbers, IPs and API tokens, and the person, organization and place names the local
model (the P-LLM's Ollama) finds.
Still sent in clear: the planner's system prompt and schema, the rest of the request wording (amounts, token
symbols, verbs), the date, segment indexes and sources (never untrusted content), and any name the local model
misses. If the local model fails, nothing is sent. OpenRouter does not see which member asked.
Only the planner moves to the cloud: the Q-LLM, the checker and the wallet stay on this computer.
"""

# TUNABLE PARAMETERS
CLOUD_MODEL = "openai/gpt-4o-mini"     # OpenRouter model id; must support structured outputs (json_schema)
CALL_TIMEOUT_S = 180                   # one planner call: wallet unlock + Tor circuit + the model's answer
MAX_REPLY_CHARS = 200_000              # a longer stdout is refused, not parsed
MAX_PASSWORD_CHARS = 1024
ERROR_TAIL_CHARS = 300                 # last characters of the device script's error shown to the user
WRAP_KEY = "reply"                     # the planner schema is sent nested under this key (see _wrap)
PROGRESS_PREFIX = "@@"                 # device.mjs progress lines on stdout: @@{"step","state","detail"}

import json
import os
import subprocess
from pathlib import Path

import app_paths

from .client import ChatFn, PLLMUnavailable

REPO_ROOT = app_paths.app_root()
DEVICE_SCRIPT = REPO_ROOT / "unlinkable_api" / "e2e" / "device.mjs"


def check_device(folder: str) -> Path:
    """The device folder, if it has joined a group (config.json and group.json). Raises ValueError otherwise."""
    path = Path(folder)
    if not path.is_absolute():
        raise ValueError("the device folder must be an absolute path")
    if not (path / "config.json").is_file() or not (path / "group.json").is_file():
        raise ValueError("this device has not joined a group: set it up on the Cloud key page first")
    return path


def _wrap(schema: dict) -> tuple[dict, bool]:
    """OpenAI structured outputs need an object at the top of the schema; the planner's is an anyOf of the plan,
    clarify and refuse shapes (OpenRouter: "HTTP status 400 Provider returned error"). Such a schema is sent nested
    under one property and the reply unwrapped. The planner still validates the reply against its own schema."""
    if not schema or (schema.get("type") == "object" and "anyOf" not in schema and "oneOf" not in schema):
        return schema, False
    return {"type": "object", "properties": {WRAP_KEY: schema}, "required": [WRAP_KEY], "additionalProperties": False}, True


def _unwrap(reply: str) -> str:
    try:
        obj = json.loads(reply)
    except ValueError:
        return reply                      # left to the planner's own parsing and its error message
    if isinstance(obj, dict) and set(obj) == {WRAP_KEY}:
        return json.dumps(obj[WRAP_KEY], ensure_ascii=False)
    return reply


def failure(stdout: str, stderr: str) -> str:
    """Why device.mjs failed: its `@@` fail line (the member CLI's own `error:` message), else the last stderr line
    that is not part of a stack trace (`at …`, `Node.js vX`)."""
    for line in reversed((stdout or "").splitlines()):
        if line.startswith(PROGRESS_PREFIX):
            try:
                e = json.loads(line[len(PROGRESS_PREFIX):])
            except ValueError:
                continue
            if e.get("state") == "fail" and e.get("detail"):
                return str(e["detail"])
    lines = [l.strip() for l in (stderr or stdout or "").splitlines() if l.strip()]
    plain = [l for l in lines if not l.startswith("at ") and not l.startswith("Node.js v")]
    return (plain or lines or ["failed"])[-1]


def cloud_chat(folder: str, password: str, model: str = CLOUD_MODEL) -> ChatFn:
    """A planner ChatFn that answers each call with the newest key in this device's member wallet."""
    device = check_device(folder)
    if not isinstance(password, str) or not password or len(password) > MAX_PASSWORD_CHARS:
        raise ValueError("the device password is missing")

    def chat(system: str, user: str, schema: dict) -> str:
        node = app_paths.node_bin()
        if node is None:
            raise PLLMUnavailable("planner (cloud): Node.js is not installed")
        sent, wrapped = _wrap(schema)
        call = json.dumps({"system": system, "user": user, "schema": sent}, ensure_ascii=False)
        # The password goes in the environment (never an argument: other processes can read arguments).
        env = {**os.environ, "DEVICE_PASSWORD": password}
        try:
            out = subprocess.run([node, str(DEVICE_SCRIPT), "chat", "--dir", str(device), "--model", model],
                                 cwd=DEVICE_SCRIPT.parent.parent, input=call, capture_output=True, text=True,
                                 encoding="utf-8", timeout=CALL_TIMEOUT_S, env=env, check=False)
        except subprocess.TimeoutExpired:
            raise PLLMUnavailable(f"planner (cloud): no answer within {CALL_TIMEOUT_S}s") from None
        except OSError as e:
            raise PLLMUnavailable(f"planner (cloud): could not start the device script ({type(e).__name__})") from None
        if out.returncode != 0:
            raise PLLMUnavailable(f"planner (cloud): {failure(out.stdout, out.stderr)[-ERROR_TAIL_CHARS:]}")
        if len(out.stdout) > MAX_REPLY_CHARS:
            raise PLLMUnavailable("planner (cloud): the reply is too long")
        return _unwrap(out.stdout) if wrapped else out.stdout

    return chat
