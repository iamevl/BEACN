"""Regression coverage for the normal manually authoritative topology."""

import sqlite3

from beacn.relationships.topology import build_authoritative_topology
from beacn.relationships.validation import TopologyValidationError, validate_parent


def test_normal_topology_does_not_place_devices_from_generic_roles():
    payload = build_authoritative_topology({
        "devices": [
            {"id": "router", "ip": "192.0.2.1", "device_type": "router"},
            {"id": "nas", "ip": "192.0.2.2", "device_type": "nas"},
        ],
        "infrastructure": [],
    })

    assert payload["summary"]["placed_devices"] == 0
    assert [item["ip"] for item in payload["unplaced"]] == [
        "192.0.2.1",
        "192.0.2.2",
    ]
    assert not any(
        forbidden in payload
        for forbidden in ("providers", "diagnostics", "evidence", "confidence")
    )


def test_authoritative_parent_moves_a_complete_subtree():
    payload = build_authoritative_topology({
        "devices": [
            {"id": "router", "ip": "192.0.2.1", "device_type": "router"},
            {"id": "switch", "ip": "192.0.2.2", "device_type": "switch",
             "connection_source": "manual", "connection_method": "wired",
             "connection_parent_ref": "device:192.0.2.1"},
            {"id": "nas", "ip": "192.0.2.3", "device_type": "nas",
             "connection_source": "manual", "connection_method": "wired",
             "connection_parent_ref": "device:192.0.2.2"},
        ],
        "infrastructure": [],
    })

    switch = next(item for item in payload["nodes"] if item["id"] == "switch")
    assert switch["children_refs"] == ["device:192.0.2.3"]
    assert next(item for item in payload["nodes"] if item["id"] == "nas")["parent_ref"] == "device:192.0.2.2"


def test_parent_validation_rejects_cycle_without_mutating_connection():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE devices (ip TEXT PRIMARY KEY, device_type TEXT,
                              connection_source TEXT, connection_parent_ref TEXT,
                              connection_parent_ip TEXT);
        CREATE TABLE infrastructure_objects (id TEXT PRIMARY KEY, parent_ref TEXT);
        INSERT INTO devices VALUES
          ('192.0.2.1', 'router', 'manual', 'device:192.0.2.2', NULL),
          ('192.0.2.2', 'switch', 'manual', NULL, NULL);
    """)

    try:
        validate_parent(
            conn,
            subject_ref="device:192.0.2.2",
            parent_ref="device:192.0.2.1",
            transport="wired",
            subject_kind="device",
        )
    except TopologyValidationError:
        pass
    else:
        raise AssertionError("cycle should be rejected")

    assert conn.execute(
        "SELECT connection_parent_ref FROM devices WHERE ip = '192.0.2.2'"
    ).fetchone()[0] is None
