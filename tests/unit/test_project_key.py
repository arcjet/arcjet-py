"""Project keys warn: the API rejects them for ``protect()`` and ``guard()``."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import pytest

from arcjet import arcjet, arcjet_sync
from arcjet.guard import launch_arcjet, launch_arcjet_sync

PROJECT_KEY = "aj_prj_key_test"
UNREACHABLE = "http://127.0.0.1:9"


def _warnings(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if "project key" in r.getMessage()]


@pytest.mark.parametrize("factory", [arcjet, arcjet_sync])
@pytest.mark.parametrize(
    ("key", "count"),
    [(PROJECT_KEY, 1), (" AJ_PRJ_KEY_test", 1), ("ajkey_test", 0)],
)
def test_protect_client_warns_on_creation(
    factory: Any, key: str, count: int, caplog: pytest.LogCaptureFixture
):
    with caplog.at_level(logging.WARNING, logger="arcjet"):
        factory(key=key, rules=[])
    assert len(_warnings(caplog)) == count


@pytest.mark.parametrize(("key", "count"), [(PROJECT_KEY, 1), ("ajkey_test", 0)])
def test_sync_guard_warns_once_on_first_guard(
    key: str, count: int, caplog: pytest.LogCaptureFixture
):
    log = logging.getLogger("test_project_key")
    with caplog.at_level(logging.WARNING):
        client = launch_arcjet_sync(
            key=key, base_url=UNREACHABLE, timeout_ms=200, logger=log
        )
        # capture() accepts project keys, so creating the client must not warn.
        assert _warnings(caplog) == []
        client.guard(label="test")
        client.guard(label="test")
    assert [r.name for r in _warnings(caplog)] == ["test_project_key"] * count


def test_async_guard_warns_once_on_first_guard(caplog: pytest.LogCaptureFixture):
    async def run() -> None:
        client = launch_arcjet(key=PROJECT_KEY, base_url=UNREACHABLE, timeout_ms=200)
        assert _warnings(caplog) == []
        await client.guard(label="test")
        await client.guard(label="test")

    with caplog.at_level(logging.WARNING, logger="arcjet"):
        asyncio.run(run())
    assert len(_warnings(caplog)) == 1


def test_guard_survives_a_raising_logger():
    class Raising(logging.Logger):
        def warning(self, *args: Any, **kwargs: Any) -> None:
            raise RuntimeError("logger failed")

    client = launch_arcjet_sync(
        key=PROJECT_KEY,
        base_url=UNREACHABLE,
        timeout_ms=200,
        logger=Raising("raising"),
    )
    assert client.guard(label="test") is not None
