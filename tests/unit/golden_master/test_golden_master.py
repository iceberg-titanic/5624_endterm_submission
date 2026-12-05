# TUNABLE PARAMETERS
MAX_REPORTED_DIFFS = 15      # how many differing cases to print in a failure message

"""The DAG refactor must not change any decision v2 made. Snapshots come from unmodified v2_agent."""
import json

import pytest

from access_layer.dag import models
from tests.unit.golden_master import capture


def _compare(name):
    actual = json.loads(json.dumps(capture.CAPTURES[name](), sort_keys=True))
    problems = capture.diff(capture.read_snapshot(name), actual)
    assert not problems, f"{len(problems)} differences from v2 behaviour:" + chr(10) + chr(10).join(problems[:MAX_REPORTED_DIFFS])


def test_aave_identical_to_v2():
    _compare("aave")


def test_transfer_rows_identical_to_v2_without_dependency_skipping(monkeypatch):
    """With skipping off the DAG runs every check, so every rule row must equal v2's."""
    monkeypatch.setattr(models, "SKIP_DEPENDENTS", False)
    _compare("transfer")


def test_transfer_decisions_identical_to_v2_with_dependency_skipping():
    """With skipping on, a blocked dependent shows NA instead of its own result; verdict, tier, reason codes, questions, reply,
    digest and transactions must still equal v2's in every corpus case."""
    actual = capture.decisions(json.loads(json.dumps(capture.CAPTURES["transfer"](), sort_keys=True)))
    problems = capture.diff(capture.decisions(capture.read_snapshot("transfer")), actual)
    assert not problems, f"{len(problems)} decision differences from v2:" + chr(10) + chr(10).join(problems[:MAX_REPORTED_DIFFS])


def test_tampering_with_a_flagged_plan_is_never_sendable():
    """A flagged plan reaches approval; any tampering with its recipient, amount, token, chain or references must not."""
    sendable = {k: v for k, v in capture.tampered_flagged().items() if v in ("ALLOW", "FLAG")}
    assert not sendable, sorted(sendable)[:MAX_REPORTED_DIFFS]
