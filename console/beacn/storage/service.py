"""Application service for normalized storage fixture/collector payloads."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from datetime import datetime, timezone
from uuid import uuid4

from .health import aggregate_storage_health, normalize_drive_health
from .model import StorageCollectionStatus, StorageDrive
from .repository import StorageRepository


class StorageService:
    def __init__(self, repository: StorageRepository):
        self.repository = repository

    def reconcile_inventory(
        self,
        device_id: str,
        payload: Mapping,
        *,
        now: datetime | None = None,
    ) -> list[StorageDrive]:
        if not isinstance(payload, Mapping):
            raise TypeError("Storage payload must be an object.")
        now = now or datetime.now(timezone.utc)
        collection = StorageCollectionStatus.from_mapping(
            payload.get("collection", {}),
            device_id=device_id,
        )
        raw_drives = payload.get("drives", [])
        if not isinstance(raw_drives, list):
            raise TypeError("drives must be a list.")

        drives = []
        for item in raw_drives:
            if not isinstance(item, Mapping):
                raise TypeError("Each drive must be an object.")
            item = dict(item)
            item.setdefault("id", str(uuid4()))
            item.setdefault("last_collected_at", collection.last_successful_at)
            item.setdefault("last_seen_at", collection.last_successful_at)
            drive = StorageDrive.from_mapping(item, device_id=device_id)
            result = normalize_drive_health(drive, collection=collection, now=now)
            drives.append(replace(
                drive,
                health_state=result.state,
                health_reason_code=result.reason_code,
                health_reason=result.reason,
            ))

        return self.repository.reconcile(device_id, drives, collection)

    def current_for_device(self, device_id: str) -> list[StorageDrive]:
        return self.repository.current_for_device(device_id)

    def collection_status(self, device_id: str) -> StorageCollectionStatus | None:
        return self.repository.collection_status(device_id)

    def public_snapshot(self, device_id: str) -> dict:
        drives = self.current_for_device(device_id)
        collection = self.collection_status(device_id)
        summary = aggregate_storage_health(drives)
        return {
            "summary": {
                "drive_count": sum(1 for drive in drives if drive.present),
                "capacity_bytes": sum(
                    drive.capacity_bytes or 0
                    for drive in drives
                    if drive.present
                ),
                "health_state": summary.state,
                "health_reason_code": summary.reason_code,
                "health_reason": summary.reason,
            },
            "physical_drives": [drive.to_dict() for drive in drives],
            "collection": collection.to_dict() if collection else None,
        }
