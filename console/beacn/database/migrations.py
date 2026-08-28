"""Small, transactional schema migration runner for BEACN."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterable
from dataclasses import dataclass

MigrationAction = Callable[[sqlite3.Connection], None]


@dataclass(frozen=True, slots=True)
class Migration:
    migration_id: str
    apply: MigrationAction


def _management_foundation(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE management_credentials (
            id TEXT PRIMARY KEY,
            credential_type TEXT NOT NULL,
            label TEXT NOT NULL,
            encrypted_payload TEXT NOT NULL,
            encryption_format TEXT NOT NULL,
            key_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            last_rotated_at TEXT
        )
    """)

    conn.execute("""
        CREATE TABLE management_sources (
            id TEXT PRIMARY KEY,
            participant_kind TEXT NOT NULL CHECK (
                participant_kind IN ('device', 'infrastructure_object')
            ),
            participant_id TEXT NOT NULL,
            adapter_type TEXT NOT NULL,
            management_address TEXT NOT NULL,
            management_port INTEGER CHECK (
                management_port IS NULL
                OR management_port BETWEEN 1 AND 65535
            ),
            enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
            credential_id TEXT,
            connection_timeout_seconds INTEGER NOT NULL DEFAULT 5 CHECK (
                connection_timeout_seconds BETWEEN 1 AND 30
            ),
            ssh_host_key_algorithm TEXT,
            ssh_host_key_fingerprint TEXT,
            ssh_host_key_trusted_at TEXT,
            ssh_host_key_trusted_by INTEGER,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY(credential_id)
                REFERENCES management_credentials(id)
                ON DELETE RESTRICT,
            FOREIGN KEY(ssh_host_key_trusted_by)
                REFERENCES auth_users(id)
                ON DELETE SET NULL
        )
    """)

    conn.execute("""
        CREATE UNIQUE INDEX uq_management_source_endpoint
        ON management_sources (
            participant_kind,
            participant_id,
            adapter_type,
            management_address,
            COALESCE(management_port, -1)
        )
    """)
    conn.execute("""
        CREATE INDEX idx_management_sources_participant
        ON management_sources(participant_kind, participant_id)
    """)
    conn.execute("""
        CREATE INDEX idx_management_sources_credential
        ON management_sources(credential_id)
    """)
    conn.execute("""
        CREATE INDEX idx_management_sources_enabled_adapter
        ON management_sources(enabled, adapter_type)
    """)

    conn.execute("""
        CREATE TABLE management_source_capabilities (
            source_id TEXT NOT NULL,
            capability TEXT NOT NULL CHECK (
                capability IN (
                    'interface_inventory',
                    'bridge_fdb',
                    'wireless_associations',
                    'neighbours'
                )
            ),
            enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY(source_id, capability),
            FOREIGN KEY(source_id)
                REFERENCES management_sources(id)
                ON DELETE CASCADE
        )
    """)


def _management_interface_inventory(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE management_interface_inventory (
            id TEXT PRIMARY KEY,
            source_id TEXT NOT NULL,
            participant_kind TEXT NOT NULL CHECK (
                participant_kind IN ('device', 'infrastructure_object')
            ),
            participant_id TEXT NOT NULL,
            interface_name TEXT NOT NULL,
            interface_index INTEGER,
            mac_address TEXT,
            admin_state TEXT,
            operational_state TEXT,
            mtu INTEGER,
            addresses_json TEXT NOT NULL,
            interface_kind TEXT,
            collected_at TEXT NOT NULL,
            adapter_type TEXT NOT NULL,
            provenance TEXT NOT NULL,
            UNIQUE(source_id, interface_name),
            FOREIGN KEY(source_id)
                REFERENCES management_sources(id)
                ON DELETE CASCADE
        )
    """)
    conn.execute("""
        CREATE INDEX idx_management_interfaces_participant
        ON management_interface_inventory(participant_kind, participant_id)
    """)
    conn.execute("""
        CREATE INDEX idx_management_interfaces_collected
        ON management_interface_inventory(source_id, collected_at)
    """)
    conn.execute("""
        CREATE TABLE management_collection_status (
            source_id TEXT NOT NULL,
            capability TEXT NOT NULL CHECK (
                capability IN (
                    'interface_inventory',
                    'bridge_fdb',
                    'wireless_associations',
                    'neighbours'
                )
            ),
            status TEXT NOT NULL CHECK (status IN ('success', 'failed')),
            item_count INTEGER NOT NULL DEFAULT 0 CHECK (item_count >= 0),
            collected_at TEXT NOT NULL,
            error_category TEXT,
            updated_at TEXT NOT NULL,
            PRIMARY KEY(source_id, capability),
            FOREIGN KEY(source_id)
                REFERENCES management_sources(id)
                ON DELETE CASCADE
        )
    """)


def _management_bridge_fdb(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE management_bridge_fdb (
            id TEXT PRIMARY KEY,
            source_id TEXT NOT NULL,
            participant_kind TEXT NOT NULL CHECK (
                participant_kind IN ('device', 'infrastructure_object')
            ),
            participant_id TEXT NOT NULL,
            mac_address TEXT NOT NULL CHECK (
                length(mac_address) = 17
                AND mac_address = lower(mac_address)
                AND mac_address GLOB
                    '[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:'
                    || '[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]'
            ),
            bridge_identifier TEXT,
            interface_name TEXT,
            port_identifier TEXT,
            port_number INTEGER CHECK (port_number IS NULL OR port_number >= 0),
            vlan_id INTEGER CHECK (vlan_id IS NULL OR vlan_id BETWEEN 1 AND 4094),
            entry_class TEXT NOT NULL CHECK (
                entry_class IN ('dynamic', 'static', 'permanent', 'unknown')
            ),
            is_local INTEGER NOT NULL CHECK (is_local IN (0, 1)),
            is_self INTEGER NOT NULL CHECK (is_self IN (0, 1)),
            is_router INTEGER NOT NULL CHECK (is_router IN (0, 1)),
            is_offloaded INTEGER NOT NULL CHECK (is_offloaded IN (0, 1)),
            is_external_learn INTEGER NOT NULL CHECK (
                is_external_learn IN (0, 1)
            ),
            destination_class TEXT NOT NULL CHECK (
                destination_class IN ('unicast', 'multicast', 'broadcast')
            ),
            interface_inventory_id TEXT,
            observed_at TEXT NOT NULL,
            snapshot_id TEXT NOT NULL,
            adapter_type TEXT NOT NULL,
            provenance TEXT NOT NULL,
            canonical_identity TEXT NOT NULL,
            CHECK (
                interface_name IS NOT NULL
                OR port_identifier IS NOT NULL
                OR bridge_identifier IS NOT NULL
            ),
            UNIQUE(source_id, canonical_identity),
            FOREIGN KEY(source_id)
                REFERENCES management_sources(id)
                ON DELETE CASCADE,
            FOREIGN KEY(interface_inventory_id)
                REFERENCES management_interface_inventory(id)
                ON DELETE SET NULL
        )
    """)
    conn.execute("""
        CREATE INDEX idx_management_bridge_fdb_participant
        ON management_bridge_fdb(participant_kind, participant_id)
    """)
    conn.execute("""
        CREATE INDEX idx_management_bridge_fdb_source_snapshot
        ON management_bridge_fdb(source_id, snapshot_id)
    """)
    conn.execute("""
        CREATE INDEX idx_management_bridge_fdb_source_mac
        ON management_bridge_fdb(source_id, mac_address)
    """)
    conn.execute("""
        CREATE INDEX idx_management_bridge_fdb_interface_inventory
        ON management_bridge_fdb(interface_inventory_id)
    """)


def _storage_foundation(conn: sqlite3.Connection) -> None:
    """Add current normalized physical-drive state without raw SMART data."""
    conn.execute("""
        CREATE TABLE storage_drives (
            id TEXT PRIMARY KEY,
            device_id TEXT NOT NULL,
            identity_key TEXT NOT NULL,
            identity_kind TEXT NOT NULL CHECK (
                identity_kind IN ('wwn', 'eui', 'nguid', 'serial', 'provisional')
            ),
            model TEXT,
            firmware TEXT,
            protocol TEXT NOT NULL CHECK (
                protocol IN ('sata', 'sas', 'scsi', 'nvme', 'usb', 'virtio', 'unknown')
            ),
            media_type TEXT NOT NULL CHECK (
                media_type IN ('hdd', 'ssd', 'unknown')
            ),
            capacity_bytes INTEGER CHECK (capacity_bytes IS NULL OR capacity_bytes >= 0),
            current_path TEXT,
            present INTEGER NOT NULL DEFAULT 1 CHECK (present IN (0, 1)),
            health_state TEXT NOT NULL CHECK (
                health_state IN ('healthy', 'warning', 'critical', 'unknown')
            ),
            health_reason_code TEXT NOT NULL,
            health_reason TEXT NOT NULL,
            temperature_c REAL,
            power_on_hours INTEGER CHECK (power_on_hours IS NULL OR power_on_hours >= 0),
            wear_remaining_percent REAL CHECK (
                wear_remaining_percent IS NULL
                OR wear_remaining_percent BETWEEN 0 AND 100
            ),
            reallocated_sectors INTEGER CHECK (
                reallocated_sectors IS NULL OR reallocated_sectors >= 0
            ),
            pending_sectors INTEGER CHECK (
                pending_sectors IS NULL OR pending_sectors >= 0
            ),
            offline_uncorrectable INTEGER CHECK (
                offline_uncorrectable IS NULL OR offline_uncorrectable >= 0
            ),
            media_errors INTEGER CHECK (media_errors IS NULL OR media_errors >= 0),
            unsafe_shutdowns INTEGER CHECK (
                unsafe_shutdowns IS NULL OR unsafe_shutdowns >= 0
            ),
            smart_overall TEXT NOT NULL CHECK (
                smart_overall IN ('passed', 'failed', 'unknown')
            ),
            critical_warning INTEGER CHECK (
                critical_warning IS NULL OR critical_warning >= 0
            ),
            smart_status TEXT NOT NULL CHECK (
                smart_status IN (
                    'available', 'unsupported', 'permission_denied',
                    'failed', 'stale', 'unknown'
                )
            ),
            serial TEXT,
            wwn TEXT,
            eui TEXT,
            nguid TEXT,
            last_collected_at TEXT,
            last_seen_at TEXT,
            updated_at TEXT NOT NULL,
            UNIQUE(device_id, identity_key),
            FOREIGN KEY(device_id) REFERENCES devices(id) ON DELETE RESTRICT
        )
    """)
    conn.execute("""
        CREATE INDEX idx_storage_drives_device_present
        ON storage_drives(device_id, present)
    """)
    conn.execute("""
        CREATE TABLE storage_collection_status (
            device_id TEXT PRIMARY KEY,
            status TEXT NOT NULL CHECK (
                status IN ('success', 'unsupported', 'permission_denied', 'failed', 'stale')
            ),
            last_attempted_at TEXT,
            last_successful_at TEXT,
            reason_code TEXT,
            reason TEXT,
            collector_version TEXT,
            FOREIGN KEY(device_id) REFERENCES devices(id) ON DELETE RESTRICT
        )
    """)


DEFAULT_MIGRATIONS = (
    Migration("20260813_01_management_foundation", _management_foundation),
    Migration("20260814_01_management_interface_inventory", _management_interface_inventory),
    Migration("20260814_02_management_bridge_fdb", _management_bridge_fdb),
    Migration("20260828_01_storage_foundation", _storage_foundation),
)


def apply_migrations(
    conn: sqlite3.Connection,
    migrations: Iterable[Migration] = DEFAULT_MIGRATIONS,
) -> None:
    """Apply each pending migration once, rolling back failed migrations."""

    migrations = tuple(migrations)
    migration_ids = [migration.migration_id for migration in migrations]
    if any(not migration_id for migration_id in migration_ids) or len(
        set(migration_ids)
    ) != len(migration_ids):
        raise ValueError("Migration identifiers must be non-empty and unique.")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS schema_migrations (
            migration_id TEXT PRIMARY KEY,
            applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()

    try:
        conn.execute("BEGIN IMMEDIATE")
        applied = {
            row[0]
            for row in conn.execute(
                "SELECT migration_id FROM schema_migrations"
            ).fetchall()
        }

        for migration in migrations:
            if migration.migration_id in applied:
                continue

            migration.apply(conn)
            conn.execute(
                "INSERT INTO schema_migrations (migration_id) VALUES (?)",
                (migration.migration_id,),
            )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
