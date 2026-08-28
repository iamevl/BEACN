"""Derived lifecycle rules for BEACN agents.

The lifecycle is derived from the persisted ``agent_last_seen`` heartbeat.
The five-day retirement threshold is intentionally fixed for this release:
an agent is managed through exactly five days after its last report and is
retired only when its heartbeat age is greater than five days.
"""

from datetime import datetime, timedelta, timezone
from typing import Any

AGENT_RETIREMENT_DAYS = 5
AGENT_RETIREMENT_WINDOW = timedelta(days=AGENT_RETIREMENT_DAYS)

AGENT_ACTIVE = "active"
AGENT_STALE = "stale"
AGENT_RETIRED = "retired"


def _parse_agent_timestamp(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        timestamp = value
    else:
        text = str(value or "").strip()
        if not text:
            return None

        try:
            timestamp = datetime.fromisoformat(
                text.replace("Z", "+00:00")
            )
        except (TypeError, ValueError):
            return None

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

    return timestamp.astimezone(timezone.utc)


def agent_lifecycle(
    *,
    agent_last_seen: Any,
    agent_version: Any = None,
    agent_available: Any = False,
    is_online: Any = False,
    now: datetime | None = None,
) -> str | None:
    """Return the derived lifecycle for one device's agent evidence.

    Devices with no agent history return ``None``. Historical agent records
    without a usable heartbeat are retired, so an old version string cannot
    keep a device in the managed-agent population. A report refreshes
    ``agent_last_seen`` and therefore reactivates a retired agent naturally.
    """
    timestamp = _parse_agent_timestamp(agent_last_seen)
    has_historical_version = bool(str(agent_version or "").strip())

    if timestamp is None:
        return AGENT_RETIRED if has_historical_version else None

    reference = (now or datetime.now(timezone.utc))
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=timezone.utc)
    reference = reference.astimezone(timezone.utc)

    if reference - timestamp > AGENT_RETIREMENT_WINDOW:
        return AGENT_RETIRED

    if bool(agent_available) and bool(is_online):
        return AGENT_ACTIVE

    return AGENT_STALE


def agent_is_managed(
    *,
    agent_last_seen: Any,
    agent_version: Any = None,
    agent_available: Any = False,
    is_online: Any = False,
    now: datetime | None = None,
) -> bool:
    """Return whether the device belongs to the managed-agent population."""
    return agent_lifecycle(
        agent_last_seen=agent_last_seen,
        agent_version=agent_version,
        agent_available=agent_available,
        is_online=is_online,
        now=now,
    ) in {AGENT_ACTIVE, AGENT_STALE}
