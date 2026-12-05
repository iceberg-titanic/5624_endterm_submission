# TUNABLE PARAMETERS
# Variables that switch LangSmith / LangChain tracing on, forced to "false" in this process.
TRACING_SWITCHES = ("LANGSMITH_TRACING", "LANGSMITH_TRACING_V2", "LANGCHAIN_TRACING", "LANGCHAIN_TRACING_V2")
# Credentials an upload would need, removed from this process's environment (the user's own settings are untouched).
TRACING_KEYS = ("LANGSMITH_API_KEY", "LANGCHAIN_API_KEY")

"""LangSmith tracing stays off, whatever the environment says.

langsmith is installed with LangChain/LangGraph. With LANGSMITH_TRACING=true (or LANGCHAIN_TRACING_V2=true) and an
API key set anywhere the engine inherits from, every graph run's inputs and outputs (prompts, plans, wallet
addresses, amounts, email extractions) would be uploaded to LangSmith's cloud. disable() makes that impossible for
this process: the switches are set to "false", the keys are dropped, and langsmith's own global switch is set off.
Called on import by the engine (iceberg_engine) and by the pipeline (agent.graph), before any run."""

import os


def disable() -> None:
    for name in TRACING_SWITCHES:
        os.environ[name] = "false"
    for name in TRACING_KEYS:
        os.environ.pop(name, None)
    try:
        from langsmith.run_trees import configure
    except ImportError:   # langsmith not installed (or an older one): nothing can trace
        return
    configure(enabled=False)


def enabled() -> bool:
    """Whether langsmith would trace a run now (for tests and the status check)."""
    try:
        from langsmith.utils import tracing_is_enabled
    except ImportError:
        return False
    return bool(tracing_is_enabled())
