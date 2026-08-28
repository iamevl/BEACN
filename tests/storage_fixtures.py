"""Synthetic, parser-independent Phase 1 storage fixtures."""

from datetime import datetime, timedelta, timezone

NOW = datetime(2026, 8, 28, 12, 0, tzinfo=timezone.utc)
NOW_TEXT = NOW.isoformat().replace("+00:00", "Z")


def collection(status="success", *, reason_code=None, reason=None, at=NOW_TEXT):
    return {
        "status": status,
        "last_attempted_at": at,
        "last_successful_at": at if status == "success" else None,
        "reason_code": reason_code,
        "reason": reason,
        "collector_version": "fixture-1",
    }


def drive(**overrides):
    value = {
        "model": "Synthetic Storage Device",
        "firmware": "FIX-1",
        "protocol": "sata",
        "media_type": "hdd",
        "capacity_bytes": 2_000_000_000_000,
        "current_path": "/dev/synthetic0",
        "serial": "SYNTHETIC-NONPRODUCTION-001",
        "smart_overall": "passed",
        "smart_status": "available",
        "last_collected_at": NOW_TEXT,
        "last_seen_at": NOW_TEXT,
        "temperature_c": 35,
        "power_on_hours": 1200,
        "reallocated_sectors": 0,
        "pending_sectors": 0,
        "offline_uncorrectable": 0,
        "media_errors": 0,
        "unsafe_shutdowns": 3,
        "wear_remaining_percent": None,
        "critical_warning": 0,
    }
    value.update(overrides)
    return value


FIXTURES = {
    "healthy_ata_hdd": {"collection": collection(), "drives": [drive()]},
    "hdd_reallocated": {
        "collection": collection(),
        "drives": [drive(reallocated_sectors=4)],
    },
    "hdd_pending": {
        "collection": collection(),
        "drives": [drive(pending_sectors=1)],
    },
    "sata_ssd": {
        "collection": collection(),
        "drives": [drive(
            model="Synthetic SATA SSD",
            protocol="sata",
            media_type="ssd",
            capacity_bytes=1_000_000_000_000,
            wear_remaining_percent=82,
        )],
    },
    "worn_ssd": {
        "collection": collection(),
        "drives": [drive(
            model="Synthetic Worn SSD",
            media_type="ssd",
            wear_remaining_percent=10,
        )],
    },
    "healthy_nvme": {
        "collection": collection(),
        "drives": [drive(
            model="Synthetic NVMe",
            protocol="nvme",
            media_type="ssd",
            current_path="/dev/nvme0n1",
            eui="SYNTH-EUI-001",
            temperature_c=48,
        )],
    },
    "critical_nvme": {
        "collection": collection(),
        "drives": [drive(
            model="Synthetic Critical NVMe",
            protocol="nvme",
            media_type="ssd",
            current_path="/dev/nvme1n1",
            nguid="SYNTH-NGUID-001",
            critical_warning=1,
        )],
    },
    "smart_unsupported": {
        "collection": collection("unsupported", reason_code="collector_missing", reason="SMART collector is not installed."),
        "drives": [],
    },
    "permission_denied": {
        "collection": collection("permission_denied", reason_code="permission_denied", reason="The agent cannot read physical-drive health."),
        "drives": [],
    },
    "stale_collection": {
        "collection": {
            **collection(),
            "last_attempted_at": (NOW - timedelta(days=2)).isoformat().replace("+00:00", "Z"),
            "last_successful_at": (NOW - timedelta(days=2)).isoformat().replace("+00:00", "Z"),
            "status": "stale",
            "reason_code": "collection_stale",
            "reason": "SMART data has not been refreshed.",
        },
        "drives": [drive(
            last_collected_at=(NOW - timedelta(days=2)).isoformat().replace("+00:00", "Z"),
            last_seen_at=(NOW - timedelta(days=2)).isoformat().replace("+00:00", "Z"),
        )],
    },
    "missing_drive": {"collection": collection(), "drives": []},
    "replacement_drive": {
        "collection": collection(),
        "drives": [drive(
            model="Synthetic Replacement Drive",
            serial="SYNTHETIC-NONPRODUCTION-002",
            current_path="/dev/synthetic1",
        )],
    },
    "passed_with_bad_counters": {
        "collection": collection(),
        "drives": [drive(smart_overall="passed", offline_uncorrectable=1)],
    },
}
