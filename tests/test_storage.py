import sqlite3
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import pytest
from beacn.database import Database, apply_migrations, initialise_schema
from beacn.storage import (
    CRITICAL,
    HEALTHY,
    UNKNOWN,
    WARNING,
    StorageCollectionStatus,
    StorageDrive,
    StorageRepository,
    StorageService,
    aggregate_storage_health,
    derive_identity,
    normalize_drive_health,
)
from storage_fixtures import FIXTURES, NOW, collection, drive

DEVICE_ID = "11111111-1111-4111-8111-111111111111"


def database(tmp_path):
    value = Database(Path(tmp_path) / "beacn.db")
    with value.connect() as conn:
        initialise_schema(conn)
        apply_migrations(conn)
        now = NOW.isoformat().replace("+00:00", "Z")
        conn.execute(
            """
            INSERT INTO devices (id, ip, hostname, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?)
            """,
            (DEVICE_ID, "192.0.2.40", "synthetic-storage", now, now),
        )
        conn.commit()
    return value


def normalized_drive(payload, device_id=DEVICE_ID, *, ident="synthetic-drive"):
    payload = dict(payload)
    payload["id"] = payload.get("id", str(uuid4()))
    payload["identity_key"], payload["identity_kind"] = derive_identity(
        device_id=device_id,
        wwn=payload.get("wwn"),
        eui=payload.get("eui"),
        nguid=payload.get("nguid"),
        serial=payload.get("serial"),
        model=payload.get("model"),
        protocol=payload.get("protocol"),
        local_identity=payload.get("local_identity", ident),
    )
    return StorageDrive.from_mapping(payload, device_id=device_id)


@pytest.mark.parametrize(
    ("fixture_name", "state"),
    (
        ("healthy_ata_hdd", HEALTHY),
        ("hdd_reallocated", WARNING),
        ("hdd_pending", WARNING),
        ("sata_ssd", HEALTHY),
        ("worn_ssd", WARNING),
        ("healthy_nvme", HEALTHY),
        ("critical_nvme", CRITICAL),
        ("passed_with_bad_counters", CRITICAL),
    ),
)
def test_fixture_health_normalization(fixture_name, state):
    payload = FIXTURES[fixture_name]
    collection_status = StorageCollectionStatus.from_mapping(
        payload["collection"], device_id=DEVICE_ID
    )
    result = normalize_drive_health(
        normalized_drive(payload["drives"][0]),
        collection=collection_status,
        now=NOW,
    )
    assert result.state == state


def test_health_temperature_boundaries_and_wear_boundary():
    collection_status = StorageCollectionStatus.from_mapping(
        collection(), device_id=DEVICE_ID
    )
    assert normalize_drive_health(
        normalized_drive(drive(temperature_c=50)),
        collection=collection_status,
        now=NOW,
    ).state == WARNING
    assert normalize_drive_health(
        normalized_drive(drive(temperature_c=55)),
        collection=collection_status,
        now=NOW,
    ).state == CRITICAL
    assert normalize_drive_health(
        normalized_drive(drive(media_type="ssd", wear_remaining_percent=10)),
        collection=collection_status,
        now=NOW,
    ).state == WARNING
    assert normalize_drive_health(
        normalized_drive(drive(media_type="ssd", wear_remaining_percent=5)),
        collection=collection_status,
        now=NOW,
    ).state == CRITICAL


def test_unsafe_shutdowns_alone_are_not_unhealthy():
    collection_status = StorageCollectionStatus.from_mapping(
        collection(), device_id=DEVICE_ID
    )
    result = normalize_drive_health(
        normalized_drive(drive(unsafe_shutdowns=999)),
        collection=collection_status,
        now=NOW,
    )
    assert result.state == HEALTHY


@pytest.mark.parametrize("fixture_name", ("smart_unsupported", "permission_denied"))
def test_unavailable_collection_is_unknown(fixture_name):
    payload = FIXTURES[fixture_name]
    result = aggregate_storage_health([])
    assert result.state == UNKNOWN
    status = StorageCollectionStatus.from_mapping(
        payload["collection"], device_id=DEVICE_ID
    )
    assert status.status != "success"


def test_stale_collection_is_unknown():
    payload = FIXTURES["stale_collection"]
    status = StorageCollectionStatus.from_mapping(payload["collection"], device_id=DEVICE_ID)
    result = normalize_drive_health(
        normalized_drive(payload["drives"][0]), collection=status, now=NOW
    )
    assert result.state == UNKNOWN


def test_identity_precedence_and_path_is_provisional():
    key, kind = derive_identity(
        device_id=DEVICE_ID,
        wwn="SYNTH-WWN-1",
        serial="SYNTH-SERIAL-1",
        model="Synthetic",
        protocol="sata",
        local_identity="/dev/sda",
    )
    assert kind == "wwn"
    assert key != "SYNTH-WWN-1"

    _, kind = derive_identity(
        device_id=DEVICE_ID,
        serial="SYNTH-SERIAL-1",
        model="Synthetic",
        protocol="sata",
        local_identity="/dev/sda",
    )
    assert kind == "serial"

    _, kind = derive_identity(device_id=DEVICE_ID, local_identity="/dev/sda")
    assert kind == "provisional"


def test_model_rejects_malformed_normalized_payload():
    with pytest.raises(ValueError, match="capacity_bytes"):
        normalized_drive(drive(capacity_bytes=-1))
    with pytest.raises(ValueError, match="temperature_c"):
        normalized_drive(drive(temperature_c="not-a-number"))
    with pytest.raises(ValueError, match="wear_remaining_percent"):
        normalized_drive(drive(wear_remaining_percent=101))
    with pytest.raises(ValueError, match="present"):
        normalized_drive(drive(present="false"))


def test_aggregate_precedence_keeps_critical_visible():
    healthy = normalized_drive(drive())
    unknown = normalized_drive(drive(smart_status="unsupported"))
    critical = normalized_drive(drive(offline_uncorrectable=1))
    status = StorageCollectionStatus.from_mapping(collection(), device_id=DEVICE_ID)
    normalized = []
    for item in (healthy, unknown, critical):
        result = normalize_drive_health(item, collection=status, now=NOW)
        normalized.append(replace(
            item,
            health_state=result.state,
            health_reason_code=result.reason_code,
            health_reason=result.reason,
        ))
    assert aggregate_storage_health(normalized).state == CRITICAL


def test_repository_repeated_collection_disappearance_reappearance_replacement(tmp_path):
    db = database(tmp_path)
    service = StorageService(StorageRepository(db))

    first = service.reconcile_inventory(
        DEVICE_ID,
        {"collection": collection(), "drives": [drive(serial="SYNTH-A")]},
        now=NOW,
    )
    assert len(first) == 1
    first_id = first[0].id
    first_key = first[0].identity_key

    repeated = service.reconcile_inventory(
        DEVICE_ID,
        {"collection": collection(), "drives": [drive(serial="SYNTH-A", temperature_c=40)]},
        now=NOW,
    )
    assert len(repeated) == 1
    assert repeated[0].id == first_id
    assert repeated[0].temperature_c == 40

    missing = service.reconcile_inventory(
        DEVICE_ID,
        {"collection": collection(), "drives": []},
        now=NOW,
    )
    assert missing[0].id == first_id
    assert missing[0].present is False
    assert missing[0].health_state == CRITICAL
    assert missing[0].identity_key == first_key

    replacement = service.reconcile_inventory(
        DEVICE_ID,
        {"collection": collection(), "drives": [drive(serial="SYNTH-B")]},
        now=NOW,
    )
    assert len(replacement) == 2
    assert {item.present for item in replacement} == {True, False}
    assert len({item.id for item in replacement}) == 2

    reappeared = service.reconcile_inventory(
        DEVICE_ID,
        {"collection": collection(), "drives": [drive(serial="SYNTH-A")]},
        now=NOW,
    )
    restored = next(item for item in reappeared if item.identity_key == first_key)
    assert restored.id == first_id
    assert restored.present is True


def test_failed_collection_does_not_mark_drives_missing(tmp_path):
    db = database(tmp_path)
    service = StorageService(StorageRepository(db))
    service.reconcile_inventory(
        DEVICE_ID,
        {"collection": collection(), "drives": [drive()]},
        now=NOW,
    )
    result = service.reconcile_inventory(
        DEVICE_ID,
        {"collection": collection("permission_denied", reason_code="permission_denied"), "drives": []},
        now=NOW,
    )
    assert result[0].present is True
    assert service.collection_status(DEVICE_ID).status == "permission_denied"


def test_zero_drive_successful_inventory_is_distinct_from_failure(tmp_path):
    db = database(tmp_path)
    service = StorageService(StorageRepository(db))
    assert service.reconcile_inventory(
        DEVICE_ID,
        {"collection": collection(), "drives": []},
        now=NOW,
    ) == []
    assert service.collection_status(DEVICE_ID).status == "success"


def test_foreign_key_enforcement_and_public_privacy(tmp_path):
    db = database(tmp_path)
    service = StorageService(StorageRepository(db))
    service.reconcile_inventory(
        DEVICE_ID,
        {"collection": collection(), "drives": [drive(serial="PRIVATE-SYNTH")]},
        now=NOW,
    )
    public = service.public_snapshot(DEVICE_ID)
    serialized = str(public)
    assert "PRIVATE-SYNTH" not in serialized
    assert "diagnostic_identity" not in serialized
    with pytest.raises(sqlite3.IntegrityError), db.connect() as conn:
        conn.execute(
            "INSERT INTO storage_collection_status (device_id, status) VALUES (?, 'success')",
            ("missing-device",),
        )
