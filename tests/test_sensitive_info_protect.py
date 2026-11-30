"""Local sensitive-info scan failures reach the decision ``protect()`` returns.

These run the real clients and protobufs; only the Decide transport is
replaced, so a return path that forgets the local failures fails here.
"""

from __future__ import annotations

import asyncio

import pytest

from arcjet import SensitiveInfoIncompleteScanError, arcjet, arcjet_sync
from arcjet._analyze import DetectedSensitiveInfoEntity, SensitiveInfoEntityCustom
from arcjet._rules import Mode, detect_sensitive_info
from arcjet.proto.decide.v1alpha1 import decide_pb2

_SCOPE = {"type": "http", "headers": [], "client": ("203.0.113.10", 1234)}


class _Incomplete:
    """Backend whose scan fails part way, having found a given name."""

    def detect(self, *a, **k):
        raise SensitiveInfoIncompleteScanError(
            "card detection failed on Alex",
            [
                DetectedSensitiveInfoEntity(
                    start=0,
                    end=4,
                    identified_type=SensitiveInfoEntityCustom(value="GIVEN_NAME"),
                )
            ],
        )


class _Boom:
    def detect(self, *a, **k):
        raise RuntimeError("model failed on Alex")


def _allow(*a, **k):
    return decide_pb2.DecideResponse(
        decision=decide_pb2.Decision(id="d1", conclusion=decide_pb2.CONCLUSION_ALLOW)
    )


def _timeout(*a, **k):
    raise TimeoutError("timed out")


def _missing(*a, **k):
    return decide_pb2.DecideResponse()


class _SyncDecide:
    def __init__(self, respond):
        self._respond = respond

    def decide(self, *a, **k):
        return self._respond(*a, **k)


class _AsyncDecide:
    def __init__(self, respond):
        self._respond = respond

    async def decide(self, *a, **k):
        return self._respond(*a, **k)


def _protect(client: str, backend, mode: Mode, respond):
    rules = [detect_sensitive_info(mode=mode, deny=["GIVEN_NAME"], backend=backend)]
    if client == "sync":
        aj = arcjet_sync(key="ajkey_x", rules=rules)
        object.__setattr__(aj, "_client", _SyncDecide(respond))
        return aj.protect(_SCOPE, sensitive_info_value="Alex")
    aj_async = arcjet(key="ajkey_x", rules=rules)
    object.__setattr__(aj_async, "_client", _AsyncDecide(respond))
    return asyncio.run(aj_async.protect(_SCOPE, sensitive_info_value="Alex"))


def _local_results(decision) -> list[decide_pb2.RuleResult]:
    return [
        r
        for r in decision.to_proto().rule_results
        if r.reason.WhichOneof("reason") == "error"
    ]


@pytest.mark.parametrize("client", ["sync", "async"])
def test_dry_run_incomplete_denial_is_listed_on_allow(client):
    decision = _protect(client, _Incomplete(), Mode.DRY_RUN, _allow)
    assert decision.is_allowed()
    failures = _local_results(decision)
    assert len(failures) == 1
    assert failures[0].state == decide_pb2.RULE_STATE_DRY_RUN
    assert failures[0].conclusion == decide_pb2.CONCLUSION_DENY


@pytest.mark.parametrize("client", ["sync", "async"])
def test_live_failure_turns_allow_into_error(client):
    decision = _protect(client, _Boom(), Mode.LIVE, _allow)
    assert decision.is_error()
    assert "Alex" not in str(decision.to_proto())


@pytest.mark.parametrize("client", ["sync", "async"])
@pytest.mark.parametrize(
    ("respond", "message"),
    [(_timeout, "timed out"), (_missing, "missing decision in response")],
)
def test_fail_open_keeps_its_reason_and_lists_the_failure(client, respond, message):
    decision = _protect(client, _Boom(), Mode.LIVE, respond)
    proto = decision.to_proto()
    assert proto.conclusion == decide_pb2.CONCLUSION_ERROR
    assert proto.reason.error.message == message
    failures = _local_results(decision)
    assert len(failures) == 1
    assert failures[0].reason.error.message == "local sensitive info detection failed"
