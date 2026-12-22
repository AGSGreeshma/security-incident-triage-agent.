"""Shared fixtures.

The generated dataset is built once per session, in memory, so tests do not
depend on ``data/`` having been regenerated.
"""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tools"))

from triage.db.pool import configure_event_loop  # noqa: E402
from triage.schemas.ground_truth import GroundTruth  # noqa: E402

# Selects the selector event loop on Windows, before pytest-asyncio builds one.
#
# Python's default loop on Windows is ProactorEventLoop and psycopg's async
# mode refuses to run on it, so without this every Postgres-backed test skips
# with "not reachable" on a machine where Postgres is running perfectly well -
# a false negative that hides exactly the tests that cannot be faked. No-op
# off Windows.
configure_event_loop()

BASE_TIME = datetime(2026, 3, 14, 9, 0, 0, tzinfo=UTC)
SEED = 20260314


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture(scope="session")
def base_time() -> datetime:
    return BASE_TIME


@pytest.fixture(scope="session")
def seed() -> int:
    return SEED


@pytest.fixture(scope="session")
def dataset() -> tuple[list[dict[str, Any]], GroundTruth]:
    """(envelopes, ground_truth) built fresh from the generator."""
    from generate_dataset import build

    return build(BASE_TIME, SEED)


@pytest.fixture(scope="session")
def envelopes(dataset: tuple[list[dict[str, Any]], GroundTruth]) -> list[dict[str, Any]]:
    return dataset[0]


@pytest.fixture(scope="session")
def ground_truth(dataset: tuple[list[dict[str, Any]], GroundTruth]) -> GroundTruth:
    return dataset[1]


@pytest.fixture
def sysmon_event() -> dict[str, Any]:
    return {
        "RecordNumber": "10001",
        "EventID": 1,
        "UtcTime": "2026-03-14 09:03:00.123",
        "RuleName": "Office application spawning a shell",
        "RuleSeverity": "high",
        "Computer": "WS-FIN-07.gamma.local",
        "User": "GAMMA\\j.rivera",
        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
        "CommandLine": "powershell.exe -nop -w hidden -enc SQBFAFgA",
        "DestinationIp": "185.220.101.47",
        "DestinationHostname": "cdn-sync-update.net",
        "Hashes": "SHA256=9f2a1c4e7b8d3056a1f4c9e2b7d80356419f2a1c4e7b8d3056a1f4c9e2b7d803,"
        "MD5=d41d8cd98f00b204e9800998ecf8427e",
        "Techniques": ["T1566.001", "T1059.001"],
    }


@pytest.fixture
def okta_event() -> dict[str, Any]:
    return {
        "uuid": "0000abcdefghij",
        "published": "2026-03-14T09:00:00.000Z",
        "eventType": "user.session.start",
        "displayMessage": "User login to Okta",
        "severity": "WARN",
        "outcome": {"result": "SUCCESS"},
        "actor": {"alternateId": "j.rivera@gamma.local", "displayName": "Jordan Rivera"},
        "client": {
            "ipAddress": "185.220.101.47",
            "geographicalContext": {"country": "RU"},
        },
        "techniques": ["T1078.004"],
    }
