"""Persistence boundary for current physical storage state."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from uuid import uuid4

from .model import StorageCollectionStatus, StorageDrive


class StorageRepository:
    def __init__(self, database=None, *, connection_factory: Callable | None = None):
        if database is None and connection_factory is None:
            raise ValueError("A database or connection factory is required.")
        self.database = database
        self.connection_factory = connection_factory or database.connect

    def _connect(self):
        return self.connection_factory()

    @staticmethod
    def _drive_from_row(row: sqlite3.Row) -> StorageDrive:
        return StorageDrive(
            id=row["id"],
            device_id=row["device_id"],
            identity_key=row["identity_key"],
            identity_kind=row["identity_kind"],
            model=row["model"],
            firmware=row["firmware"],
            protocol=row["protocol"],
            media_type=row["media_type"],
            capacity_bytes=row["capacity_bytes"],
            current_path=row["current_path"],
            present=bool(row["present"]),
            health_state=row["health_state"],
            health_reason_code=row["health_reason_code"],
            health_reason=row["health_reason"],
            temperature_c=row["temperature_c"],
            power_on_hours=row["power_on_hours"],
            wear_remaining_percent=row["wear_remaining_percent"],
            reallocated_sectors=row["reallocated_sectors"],
            pending_sectors=row["pending_sectors"],
            offline_uncorrectable=row["offline_uncorrectable"],
            media_errors=row["media_errors"],
            unsafe_shutdowns=row["unsafe_shutdowns"],
            smart_overall=row["smart_overall"],
            critical_warning=row["critical_warning"],
            smart_status=row["smart_status"],
            serial=row["serial"],
            wwn=row["wwn"],
            eui=row["eui"],
            nguid=row["nguid"],
            last_collected_at=row["last_collected_at"],
            last_seen_at=row["last_seen_at"],
        )

    @staticmethod
    def _status_from_row(row: sqlite3.Row | None) -> StorageCollectionStatus | None:
        if not row:
            return None
        return StorageCollectionStatus(
            device_id=row["device_id"],
            status=row["status"],
            last_attempted_at=row["last_attempted_at"],
            last_successful_at=row["last_successful_at"],
            reason_code=row["reason_code"],
            reason=row["reason"],
            collector_version=row["collector_version"],
        )

    def current_for_device(self, device_id: str) -> list[StorageDrive]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM storage_drives
                WHERE device_id = ?
                ORDER BY present DESC, model COLLATE NOCASE, id
                """,
                (device_id,),
            ).fetchall()
        return [self._drive_from_row(row) for row in rows]

    def collection_status(self, device_id: str) -> StorageCollectionStatus | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM storage_collection_status WHERE device_id = ?",
                (device_id,),
            ).fetchone()
        return self._status_from_row(row)

    def reconcile(
        self,
        device_id: str,
        drives: Iterable[StorageDrive],
        collection: StorageCollectionStatus,
    ) -> list[StorageDrive]:
        """Upsert one complete inventory, or only its status on failure."""
        drives = list(drives)
        if collection.device_id != device_id:
            raise ValueError("Collection status belongs to a different device.")
        if any(drive.device_id != device_id for drive in drives):
            raise ValueError("Every drive must belong to the reconciled device.")
        if collection.status != "success" and drives:
            raise ValueError("Failed collections cannot persist drive snapshots.")

        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        collected_at = collection.last_successful_at or now

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO storage_collection_status (
                    device_id, status, last_attempted_at,
                    last_successful_at, reason_code, reason,
                    collector_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(device_id) DO UPDATE SET
                    status = excluded.status,
                    last_attempted_at = excluded.last_attempted_at,
                    last_successful_at = COALESCE(
                        excluded.last_successful_at,
                        storage_collection_status.last_successful_at
                    ),
                    reason_code = excluded.reason_code,
                    reason = excluded.reason,
                    collector_version = excluded.collector_version
                """,
                (
                    device_id,
                    collection.status,
                    collection.last_attempted_at or now,
                    collection.last_successful_at,
                    collection.reason_code,
                    collection.reason,
                    collection.collector_version,
                ),
            )

            if collection.status == "success":
                identities = {drive.identity_key for drive in drives}
                existing = conn.execute(
                    "SELECT identity_key FROM storage_drives WHERE device_id = ?",
                    (device_id,),
                ).fetchall()
                for row in existing:
                    if row["identity_key"] not in identities:
                        conn.execute(
                            """
                            UPDATE storage_drives
                            SET present = 0,
                                health_state = 'critical',
                                health_reason_code = 'drive_missing',
                                health_reason = 'Previously monitored drive is missing.',
                                updated_at = ?
                            WHERE device_id = ? AND identity_key = ?
                            """,
                            (now, device_id, row["identity_key"]),
                        )

                for drive in drives:
                    existing_row = conn.execute(
                        """
                        SELECT id FROM storage_drives
                        WHERE device_id = ? AND identity_key = ?
                        """,
                        (device_id, drive.identity_key),
                    ).fetchone()
                    drive_id = existing_row["id"] if existing_row else drive.id or str(uuid4())
                    values = (
                        drive_id,
                        device_id,
                        drive.identity_key,
                        drive.identity_kind,
                        drive.model,
                        drive.firmware,
                        drive.protocol,
                        drive.media_type,
                        drive.capacity_bytes,
                        drive.current_path,
                        int(drive.present),
                        drive.health_state,
                        drive.health_reason_code,
                        drive.health_reason,
                        drive.temperature_c,
                        drive.power_on_hours,
                        drive.wear_remaining_percent,
                        drive.reallocated_sectors,
                        drive.pending_sectors,
                        drive.offline_uncorrectable,
                        drive.media_errors,
                        drive.unsafe_shutdowns,
                        drive.smart_overall,
                        drive.critical_warning,
                        drive.smart_status,
                        drive.serial,
                        drive.wwn,
                        drive.eui,
                        drive.nguid,
                        drive.last_collected_at or collected_at,
                        drive.last_seen_at or collected_at,
                        now,
                    )
                    conn.execute(
                        """
                        INSERT INTO storage_drives (
                            id, device_id, identity_key, identity_kind,
                            model, firmware, protocol, media_type,
                            capacity_bytes, current_path, present,
                            health_state, health_reason_code, health_reason,
                            temperature_c, power_on_hours,
                            wear_remaining_percent, reallocated_sectors,
                            pending_sectors, offline_uncorrectable,
                            media_errors, unsafe_shutdowns, smart_overall,
                            critical_warning, smart_status, serial, wwn,
                            eui, nguid, last_collected_at, last_seen_at,
                            updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(device_id, identity_key) DO UPDATE SET
                            identity_kind = excluded.identity_kind,
                            model = excluded.model,
                            firmware = excluded.firmware,
                            protocol = excluded.protocol,
                            media_type = excluded.media_type,
                            capacity_bytes = excluded.capacity_bytes,
                            current_path = excluded.current_path,
                            present = excluded.present,
                            health_state = excluded.health_state,
                            health_reason_code = excluded.health_reason_code,
                            health_reason = excluded.health_reason,
                            temperature_c = excluded.temperature_c,
                            power_on_hours = excluded.power_on_hours,
                            wear_remaining_percent = excluded.wear_remaining_percent,
                            reallocated_sectors = excluded.reallocated_sectors,
                            pending_sectors = excluded.pending_sectors,
                            offline_uncorrectable = excluded.offline_uncorrectable,
                            media_errors = excluded.media_errors,
                            unsafe_shutdowns = excluded.unsafe_shutdowns,
                            smart_overall = excluded.smart_overall,
                            critical_warning = excluded.critical_warning,
                            smart_status = excluded.smart_status,
                            serial = excluded.serial,
                            wwn = excluded.wwn,
                            eui = excluded.eui,
                            nguid = excluded.nguid,
                            last_collected_at = excluded.last_collected_at,
                            last_seen_at = excluded.last_seen_at,
                            updated_at = excluded.updated_at
                        """,
                        values,
                    )
            conn.commit()

        return self.current_for_device(device_id)
