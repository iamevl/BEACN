from datetime import datetime, timezone

pytest_plugins = ("test_auth_sessions",)

from test_auth_sessions import beacn_app, create_user, login


def authenticated_client(test_app):
    create_user()
    client = test_app.test_client()
    login(client)
    return client


def insert_device(target="192.0.2.55"):
    now = datetime.now(timezone.utc).isoformat()
    device_id = "22222222-2222-4222-8222-222222222222"
    with beacn_app.db() as conn:
        conn.execute(
            """
            INSERT INTO devices (id, ip, hostname, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?)
            """,
            (device_id, target, "storage-api-fixture", now, now),
        )
        conn.commit()
    return device_id


def test_storage_api_requires_authentication(app):
    create_user()
    response = app.test_client().get("/api/device/192.0.2.55/storage")
    assert response.status_code == 401
    assert response.is_json


def test_storage_api_returns_normalized_private_safe_contract(app):
    client = authenticated_client(app)
    device_id = insert_device()

    from beacn.storage import StorageRepository, StorageService
    from storage_fixtures import FIXTURES, NOW

    service = StorageService(StorageRepository(connection_factory=beacn_app.db))
    service.reconcile_inventory(
        device_id,
        FIXTURES["healthy_ata_hdd"] | {
            "drives": [{
                **FIXTURES["healthy_ata_hdd"]["drives"][0],
                "serial": "API-PRIVATE-SYNTHETIC",
                "wwn": "API-WWN-SYNTHETIC",
            }]
        },
        now=NOW,
    )

    response = client.get("/api/device/192.0.2.55/storage")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["ok"] is True
    assert payload["device"]["id"] == device_id
    assert payload["storage"]["summary"]["health_state"] == "healthy"
    drive = payload["storage"]["physical_drives"][0]
    assert drive["model"] == "Synthetic Storage Device"
    assert "serial" not in drive
    assert "wwn" not in drive
    assert "diagnostic_identity" not in drive
    assert "API-PRIVATE-SYNTHETIC" not in response.get_data(as_text=True)


def test_storage_api_unknown_device_and_invalid_target(app):
    client = authenticated_client(app)
    assert client.get("/api/device/not-an-ip/storage").status_code == 400
    assert client.get("/api/device/192.0.2.99/storage").status_code == 404
