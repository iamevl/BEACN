"""Deterministic product health rules for normalized physical drives."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .model import StorageCollectionStatus, StorageDrive

HEALTHY = "healthy"
WARNING = "warning"
CRITICAL = "critical"
UNKNOWN = "unknown"

# Centralized Phase 1 fallback policy. Vendor-provided thresholds can supersede
# these values when a future collector supplies them.
TEMPERATURE_THRESHOLDS = {
    "hdd": {"warning": 50.0, "critical": 55.0},
    "ssd": {"warning": 60.0, "critical": 70.0},
    "nvme": {"warning": 70.0, "critical": 80.0},
    "unknown": {"warning": 60.0, "critical": 75.0},
}
STALE_AFTER = timedelta(hours=24)


@dataclass(frozen=True, slots=True)
class StorageHealth:
    state: str
    reason_code: str
    reason: str


def _stale(drive: StorageDrive, now: datetime) -> bool:
    if not drive.last_collected_at:
        return True
    try:
        observed = datetime.fromisoformat(drive.last_collected_at.replace("Z", "+00:00"))
    except ValueError:
        return True
    if observed.tzinfo is None:
        observed = observed.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc) - observed.astimezone(timezone.utc) > STALE_AFTER


def normalize_drive_health(
    drive: StorageDrive,
    *,
    collection: StorageCollectionStatus | None = None,
    now: datetime | None = None,
) -> StorageHealth:
    """Return one deterministic state from normalized fields only."""
    now = now or datetime.now(timezone.utc)

    if not drive.present:
        return StorageHealth(CRITICAL, "drive_missing", "Previously monitored drive is missing.")

    if collection and collection.status != "success":
        return StorageHealth(UNKNOWN, collection.reason_code or "collection_unavailable", collection.reason or "Physical-drive health is unavailable.")

    if drive.smart_status in {"unsupported", "permission_denied", "failed", "unknown"}:
        return StorageHealth(UNKNOWN, f"smart_{drive.smart_status}", "SMART health data is unavailable.")
    if drive.smart_status == "stale" or _stale(drive, now):
        return StorageHealth(UNKNOWN, "collection_stale", "SMART health data is stale.")

    if drive.smart_overall == "failed":
        return StorageHealth(CRITICAL, "smart_overall_failed", "The drive reports a SMART failure.")
    if drive.critical_warning:
        return StorageHealth(CRITICAL, "nvme_critical_warning", "The drive reports a critical health warning.")
    if drive.offline_uncorrectable and drive.offline_uncorrectable > 0:
        return StorageHealth(CRITICAL, "offline_uncorrectable", "Uncorrectable offline sectors were detected.")
    if drive.media_errors and drive.media_errors > 0:
        return StorageHealth(CRITICAL, "media_errors", "Media or data-integrity errors were detected.")

    if drive.reallocated_sectors and drive.reallocated_sectors > 0:
        return StorageHealth(WARNING, "reallocated_sectors", "The drive has reallocated sectors.")
    if drive.pending_sectors and drive.pending_sectors > 0:
        return StorageHealth(WARNING, "pending_sectors", "The drive has pending sectors.")
    if drive.wear_remaining_percent is not None:
        if drive.wear_remaining_percent <= 5:
            return StorageHealth(CRITICAL, "wear_critical", "Drive endurance is nearly exhausted.")
        if drive.wear_remaining_percent <= 10:
            return StorageHealth(WARNING, "wear_low", "Drive endurance is low.")

    thresholds = TEMPERATURE_THRESHOLDS.get(drive.media_type, TEMPERATURE_THRESHOLDS["unknown"])
    if drive.protocol == "nvme":
        thresholds = TEMPERATURE_THRESHOLDS["nvme"]
    if drive.temperature_c is not None:
        if drive.temperature_c >= thresholds["critical"]:
            return StorageHealth(CRITICAL, "temperature_critical", "Drive temperature is critically high.")
        if drive.temperature_c >= thresholds["warning"]:
            return StorageHealth(WARNING, "temperature_high", "Drive temperature is high.")

    return StorageHealth(HEALTHY, "no_known_issue", "No known physical-drive health issue was detected.")


def aggregate_storage_health(drives: Iterable[StorageDrive]) -> StorageHealth:
    """Aggregate drives without allowing Unknown to hide a known failure."""
    drives = list(drives)
    if not drives:
        return StorageHealth(UNKNOWN, "no_physical_drives", "No physical-drive information is available.")

    rank = {CRITICAL: 3, WARNING: 2, UNKNOWN: 1, HEALTHY: 0}
    results = [StorageHealth(d.health_state, d.health_reason_code, d.health_reason) for d in drives]
    result = max(results, key=lambda item: rank.get(item.state, 1))
    return result
