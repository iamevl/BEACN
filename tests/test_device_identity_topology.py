"""Identity-save and authoritative-topology integration regressions."""

pytest_plugins = ("test_auth_sessions",)

from test_auth_sessions import beacn_app
from test_relationships_api import (
    authenticated_client,
    insert_device,
    insert_infrastructure,
)


def identity_payload(*, device_type, method, parent_ref="", parent_ip=""):
    return {
        "display_name": "Edited device",
        "device_type": device_type,
        "connection_method": method,
        "connection_parent_ref": parent_ref,
        "connection_parent_ip": parent_ip,
        "management_url": "",
        "notes": "",
    }


def topology(client):
    response = client.get("/api/topology")
    assert response.status_code == 200
    return response.get_json()


def relationship_for(payload, subject_ref):
    return [
        item
        for item in payload["relationships"]
        if item["subject_ref"] == subject_ref
    ]


def payload_keys(value):
    if isinstance(value, dict):
        keys = set(value)
        for child in value.values():
            keys.update(payload_keys(child))
        return keys
    if isinstance(value, list):
        keys = set()
        for child in value:
            keys.update(payload_keys(child))
        return keys
    return set()


def persisted_device(ip):
    with beacn_app.db() as conn:
        row = conn.execute(
            """
            SELECT connection_parent_ref, connection_method
            FROM devices
            WHERE ip = ?
            """,
            (ip,),
        ).fetchone()
    return dict(row)


def test_identity_save_places_and_reparents_device_authoritatively(app):
    insert_device("192.0.2.1", "router", display_name="Router")
    insert_infrastructure(
        "loft",
        "Loft Switch",
        "switch",
        parent_ref="device:192.0.2.1",
    )
    insert_device("192.0.2.186", "access_point", display_name="Main Bedroom WAP")
    insert_device("192.0.2.199", "raspberry_pi", display_name="Deck Volumio")

    client = authenticated_client(app)
    deck_ref = "device:192.0.2.199"

    saved = client.post(
        "/api/device/192.0.2.199/identity",
        json=identity_payload(
            device_type="raspberry_pi",
            method="wired",
            parent_ref="infra:loft",
        ),
    )
    assert saved.status_code == 200
    assert saved.get_json()["device"]["connection_parent_ref"] == "infra:loft"

    first = topology(client)
    assert relationship_for(first, deck_ref) == [{
        "subject_ref": deck_ref,
        "parent_ref": "infra:loft",
        "transport": "wired",
    }]
    deck = next(item for item in first["nodes"] if item["ref"] == deck_ref)
    assert deck["placement"] == "placed"
    assert deck["parent_ref"] == "infra:loft"
    assert deck_ref not in {item["ref"] for item in first["unplaced"]}

    saved = client.post(
        "/api/device/192.0.2.199/identity",
        json=identity_payload(
            device_type="raspberry_pi",
            method="wireless",
            parent_ref="device:192.0.2.186",
            parent_ip="192.0.2.186",
        ),
    )
    assert saved.status_code == 200

    second = topology(client)
    assert relationship_for(second, deck_ref) == [{
        "subject_ref": deck_ref,
        "parent_ref": "device:192.0.2.186",
        "transport": "wireless",
    }]
    assert all(
        item["parent_ref"] != "infra:loft"
        for item in relationship_for(second, deck_ref)
    )
    deck = next(item for item in second["nodes"] if item["ref"] == deck_ref)
    assert deck["parent_ref"] == "device:192.0.2.186"
    assert deck["transport"] == "wireless"
    assert deck_ref in next(
        item for item in second["nodes"]
        if item["ref"] == "device:192.0.2.186"
    )["children_refs"]
    assert deck_ref not in next(
        item for item in second["nodes"]
        if item["ref"] == "infra:loft"
    )["children_refs"]

    forbidden = {"provider", "providers", "confidence", "evidence", "diagnostics"}
    assert not forbidden.intersection(payload_keys(second))


def test_identity_save_reparents_complete_subtree(app):
    insert_device("192.0.2.1", "router")
    insert_device("192.0.2.2", "switch")
    insert_device("192.0.2.3", "access_point")
    insert_device("192.0.2.4", "phone")
    insert_device("192.0.2.5", "switch")
    client = authenticated_client(app)

    def save(ip, device_type, parent_ref, method="wired"):
        response = client.post(
            f"/api/device/{ip}/identity",
            json=identity_payload(
                device_type=device_type,
                method=method,
                parent_ref=parent_ref,
                parent_ip=(
                    parent_ref.split(":", 1)[1]
                    if parent_ref.startswith("device:")
                    else ""
                ),
            ),
        )
        assert response.status_code == 200, response.get_json()

    save("192.0.2.2", "switch", "device:192.0.2.1")
    save("192.0.2.3", "access_point", "device:192.0.2.2")
    save("192.0.2.4", "phone", "device:192.0.2.3", "wireless")
    save("192.0.2.5", "switch", "device:192.0.2.1")
    save("192.0.2.2", "switch", "device:192.0.2.5")

    payload = topology(client)
    assert {
        (item["subject_ref"], item["parent_ref"])
        for item in payload["relationships"]
    } >= {
        ("device:192.0.2.2", "device:192.0.2.5"),
        ("device:192.0.2.3", "device:192.0.2.2"),
        ("device:192.0.2.4", "device:192.0.2.3"),
    }
    router = next(item for item in payload["nodes"] if item["ref"] == "device:192.0.2.1")
    switch_b = next(item for item in payload["nodes"] if item["ref"] == "device:192.0.2.5")
    assert "device:192.0.2.2" not in router["children_refs"]
    assert switch_b["children_refs"] == ["device:192.0.2.2"]
    assert next(item for item in payload["nodes"] if item["ref"] == "device:192.0.2.3")["parent_ref"] == "device:192.0.2.2"
    assert next(item for item in payload["nodes"] if item["ref"] == "device:192.0.2.4")["parent_ref"] == "device:192.0.2.3"


def test_identity_save_validation_is_atomic_for_invalid_parent_edges(app):
    insert_device("192.0.2.1", "router")
    insert_device("192.0.2.2", "switch")
    insert_device("192.0.2.3", "phone")
    insert_device("192.0.2.4", "phone")
    client = authenticated_client(app)

    valid = identity_payload(
        device_type="switch",
        method="wired",
        parent_ref="device:192.0.2.1",
        parent_ip="192.0.2.1",
    )
    assert client.post("/api/device/192.0.2.2/identity", json=valid).status_code == 200

    valid_child = identity_payload(
        device_type="phone",
        method="wired",
        parent_ref="device:192.0.2.2",
        parent_ip="192.0.2.2",
    )
    assert client.post("/api/device/192.0.2.3/identity", json=valid_child).status_code == 200

    original_devices = {
        ip: persisted_device(ip)
        for ip in ("192.0.2.2", "192.0.2.3")
    }

    invalid_payloads = [
        (
            "192.0.2.3",
            {**valid_child, "connection_parent_ref": "device:192.0.2.3", "connection_parent_ip": "192.0.2.3"},
        ),
        (
            "192.0.2.2",
            {**valid, "connection_parent_ref": "device:192.0.2.3", "connection_parent_ip": "192.0.2.3"},
        ),
        (
            "192.0.2.3",
            {**valid_child, "connection_method": "bluetooth"},
        ),
        (
            "192.0.2.3",
            {**valid_child, "connection_parent_ref": "infra:missing", "connection_parent_ip": ""},
        ),
        (
            "192.0.2.3",
            {**valid_child, "connection_parent_ref": "device:192.0.2.4", "connection_parent_ip": "192.0.2.4"},
        ),
    ]

    for target, payload in invalid_payloads:
        response = client.post(f"/api/device/{target}/identity", json=payload)
        assert response.status_code == 400
        assert response.get_json()["ok"] is False
        assert response.get_json()["error"] in {
            "A device cannot connect through itself.",
            "Invalid topology relationship.",
            "Unsupported connection method.",
            "Infrastructure parent was not found.",
        }

        current_device = persisted_device(target)
        assert current_device["connection_parent_ref"] == original_devices[target]["connection_parent_ref"]
        assert current_device["connection_method"] == original_devices[target]["connection_method"]
