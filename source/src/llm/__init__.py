"""LLM: P-LLM (planner) and Q-LLM (extractor) backed by local Ollama."""

from .client import (
    AUTOSTART_POLL_S, AUTOSTART_WAIT_S, KEEP_ALIVE, LOCAL_HOSTS, OllamaUnavailable, SERVE_LOG_DIR, TIMEOUT_S,
    _client, _reachable, chat, ensure_server, status, ChatFn, ollama_chat, qllm_chat,
    PLANNER_HOST, PLANNER_MODEL, PLANNER_TEMPERATURE, PLANNER_NUM_CTX,
    QLLM_HOST, QLLM_MODEL, QLLM_TEMPERATURE, QLLM_NUM_CTX, QLLM_NUM_PREDICT, QLLM_TIMEOUT_S,
    ALLOW_SHARED_INSTANCE, isolation_problem, PLLMUnavailable, QLLMUnavailable, ollama_status, qllm_status,
)
from .planner import (
    EXTRACT_FIELDS, Kind, MAX_ATTEMPTS, MAX_ERROR_CHARS, MAX_OUTPUT_CHARS, MAX_PLAN_STEPS, PLLM,
    PlanResult, KB_DIR, KB_HASHES, KB_MODULES, STEP_FIELDS, TOOL_ARGS, UNITS, ARITH_FNS, COMPARE_FNS,
    _fix_one, _obj, _step, build_input, fix_spans, parse_output, plan_json_schema,
    step_schemas, _verify_prompt_hash, kb_module, system_prompt_for,
    make_pllm_node, route_after_pllm,
)
from .extractor import (
    EmailExtraction, Extraction, FIELDS, MAX_INPUT_CHARS, MAX_QUESTION_CHARS, QLLM,
    _VALUE_PATTERN, build_message, parse_email_reply, parse_reply, schema_for,
)

__all__ = [
    # client
    "AUTOSTART_POLL_S", "AUTOSTART_WAIT_S", "KEEP_ALIVE", "LOCAL_HOSTS", "OllamaUnavailable", "SERVE_LOG_DIR",
    "TIMEOUT_S", "_client", "_reachable", "chat", "ensure_server", "status", "ChatFn", "ollama_chat", "qllm_chat",
    "PLANNER_HOST", "PLANNER_MODEL", "PLANNER_TEMPERATURE", "PLANNER_NUM_CTX",
    "QLLM_HOST", "QLLM_MODEL", "QLLM_TEMPERATURE", "QLLM_NUM_CTX", "QLLM_NUM_PREDICT", "QLLM_TIMEOUT_S",
    "ALLOW_SHARED_INSTANCE", "isolation_problem",
    "PLLMUnavailable", "QLLMUnavailable", "ollama_status", "qllm_status",
    # planner
    "EXTRACT_FIELDS", "Kind", "MAX_ATTEMPTS", "MAX_ERROR_CHARS", "MAX_OUTPUT_CHARS", "MAX_PLAN_STEPS",
    "PLLM", "PlanResult", "KB_DIR", "KB_HASHES", "KB_MODULES", "kb_module", "system_prompt_for",
    "STEP_FIELDS", "TOOL_ARGS", "UNITS", "ARITH_FNS", "COMPARE_FNS",
    "build_input", "fix_spans", "parse_output", "plan_json_schema", "step_schemas", "_verify_prompt_hash",
    "make_pllm_node", "route_after_pllm",
    # extractor
    "EmailExtraction", "Extraction", "FIELDS", "MAX_INPUT_CHARS", "MAX_QUESTION_CHARS",
    "QLLM", "build_message", "parse_email_reply", "parse_reply", "schema_for",
]