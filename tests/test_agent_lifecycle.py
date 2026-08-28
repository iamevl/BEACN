from datetime import datetime, timedelta, timezone

import pytest

# Reuse the test bootstrap that places the application package on sys.path.
from test_auth_sessions import beacn_app as _beacn_app  # noqa: F401

from beacn.database import Database
from beacn.database.schema import initialise_schema
from beacn.services import health
from beacn.services.agent_lifecycle import (
    AGENT_ACTIVE,
    AGENT_RETIRED,
    AGENT_RETIREMENT_DAYS,
    AGENT_STALE,
    agent_is_managed,
    agent_lifecycle,
)

NOW = datetime(2026, 8, 28, 12, 0, tzinfo=timezone.utc)


def seen_at(**delta):
    return (NOW - timedelta(**delta)).isoformat()


@pytest.fixture
def health_database(tmp_path, monkeypatch):
    database = Database(tmp_path / "beacn.db")
    with database.connect() as conn:
        initialise_schema(conn)
        conn.commit()

    monkeypatch.setattr(health, "db", database.connect)
    return database


def insert_agent(database, *, ip, last_seen, available, online):
    with database.connect() as conn:
        conn.execute(
            """
            INSERT INTO devices (
                ip,
                hostname,
                is_online,
                agent_available,
                first_seen,
                last_seen,
                agent_version,
                agent_last_seen
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ip,
                ip,
                int(online),
                int(available),
                NOW.isoformat(),
                NOW.isoformat(),
                "0.9.3",
                last_seen,
            ),
        )
        conn.commit()


def test_recent_online_agent_is_active_and_managed():
    assert agent_lifecycle(
        agent_last_seen=seen_at(days=1),
        agent_version="0.9.3",
        agent_available=True,
        is_online=True,
        now=NOW,
    ) == AGENT_ACTIVE
    assert agent_is_managed(
        agent_last_seen=seen_at(days=1),
        agent_version="0.9.3",
        agent_available=True,
        is_online=True,
        now=NOW,
    ) is True


def test_recently_seen_offline_agent_is_stale_but_managed():
    assert agent_lifecycle(
        agent_last_seen=seen_at(days=4),
        agent_version="0.9.3",
        agent_available=False,
        is_online=False,
        now=NOW,
    ) == AGENT_STALE
    assert agent_is_managed(
        agent_last_seen=seen_at(days=4),
        agent_version="0.9.3",
        now=NOW,
    ) is True


def test_agent_at_exact_retirement_threshold_remains_managed():
    assert agent_lifecycle(
        agent_last_seen=seen_at(days=AGENT_RETIREMENT_DAYS),
        agent_version="0.9.3",
        now=NOW,
    ) == AGENT_STALE
    assert agent_is_managed(
        agent_last_seen=seen_at(days=AGENT_RETIREMENT_DAYS),
        agent_version="0.9.3",
        now=NOW,
    ) is True


def test_agent_older_than_threshold_is_retired_and_not_managed():
    assert agent_lifecycle(
        agent_last_seen=seen_at(days=AGENT_RETIREMENT_DAYS, seconds=1),
        agent_version="0.9.3",
        now=NOW,
    ) == AGENT_RETIRED
    assert agent_is_managed(
        agent_last_seen=seen_at(days=AGENT_RETIREMENT_DAYS, seconds=1),
        agent_version="0.9.3",
        now=NOW,
    ) is False


def test_retired_agent_reactivates_when_report_timestamp_is_refreshed():
    old_timestamp = seen_at(days=AGENT_RETIREMENT_DAYS, seconds=1)

    assert agent_is_managed(
        agent_last_seen=old_timestamp,
        agent_version="0.9.3",
        now=NOW,
    ) is False
    assert agent_lifecycle(
        agent_last_seen=NOW.isoformat(),
        agent_version="0.9.3",
        agent_available=True,
        is_online=True,
        now=NOW,
    ) == AGENT_ACTIVE
    assert agent_is_managed(
        agent_last_seen=NOW.isoformat(),
        agent_version="0.9.3",
        agent_available=True,
        is_online=True,
        now=NOW,
    ) is True


def test_version_without_heartbeat_is_retired_not_managed():
    assert agent_lifecycle(
        agent_last_seen=None,
        agent_version="0.9.3",
        agent_available=True,
        is_online=True,
        now=NOW,
    ) == AGENT_RETIRED
    assert agent_is_managed(
        agent_last_seen=None,
        agent_version="0.9.3",
        agent_available=True,
        is_online=True,
        now=NOW,
    ) is False


def test_health_counts_only_active_and_stale_agents(
    health_database,
    monkeypatch,
):
    class FrozenDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW if tz is None else NOW.astimezone(tz)

    monkeypatch.setattr(health, "datetime", FrozenDateTime)
    insert_agent(
        health_database,
        ip="192.0.2.10",
        last_seen=seen_at(days=1),
        available=True,
        online=True,
    )
    insert_agent(
        health_database,
        ip="192.0.2.11",
        last_seen=seen_at(days=4),
        available=False,
        online=False,
    )
    insert_agent(
        health_database,
        ip="192.0.2.12",
        last_seen=seen_at(days=AGENT_RETIREMENT_DAYS, seconds=1),
        available=True,
        online=False,
    )

    counts = health._device_counts()

    assert counts["devices_total"] == 3
    assert counts["devices_offline"] == 2
    assert counts["agents_managed"] == 2
    assert counts["agents_online"] == 1
    assert counts["agents_offline"] == 1
