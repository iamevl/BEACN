"""Focused tests for the closed ASUS Networkmap structural probe."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest
from beacn.management.collection import (
    ManagementCollectionService,
    NetworkmapStructureCompatibilityProbeError,
)
from beacn.management.collectors.ssh_networkmap_structure import (
    NETWORKMAP_STRUCTURE_COMMAND,
    NETWORKMAP_STRUCTURE_LIMIT,
    NETWORKMAP_STRUCTURE_PATH,
    SSHNetworkmapStructureProbe,
)
from beacn.management.networkmap_structure import (
    NetworkmapStructureDiagnostic,
    NetworkmapStructureProbeError,
    classify_networkmap_structure,
)
from test_auth_sessions import app as auth_app_fixture  # noqa: F401
from test_auth_sessions import beacn_app
from test_management_api import (
    authenticated_client,
    create_credential,
    create_source,
    csrf,
    mutation,
)
from test_management_api import management_app as management_app_fixture  # noqa: F401
from test_management_fdb_collection import (
    FakeRepository,
    service_source,
)
from test_management_networkmap_artifact_probe import (
    AuthenticationError,
    Channel,
    Connection,
    Key,
    Transport,
    trusted_artifact_source,
)


@pytest.mark.parametrize(
    ("content", "diagnostic"),
    [
        (b"{}", NetworkmapStructureDiagnostic.OBJECT_EMPTY),
        (b'{"x": {"secret": "value"}}', NetworkmapStructureDiagnostic.OBJECT_VALUES_ALL_OBJECTS),
        (b'{"x": ["secret"]}', NetworkmapStructureDiagnostic.OBJECT_VALUES_ALL_ARRAYS),
        (b'{"x": "secret", "y": 2}', NetworkmapStructureDiagnostic.OBJECT_VALUES_ALL_OTHER),
        (b'{"x": {}, "y": [], "z": "secret"}', NetworkmapStructureDiagnostic.OBJECT_VALUES_MIXED),
        (b"[]", NetworkmapStructureDiagnostic.ARRAY_EMPTY),
        (b'[{"secret": 1}, {"other": 2}]', NetworkmapStructureDiagnostic.ARRAY_ITEMS_ALL_OBJECTS),
        (b"[[\"secret\"]]", NetworkmapStructureDiagnostic.ARRAY_ITEMS_ALL_ARRAYS),
        (b'["secret", 2, true, null]', NetworkmapStructureDiagnostic.ARRAY_ITEMS_ALL_OTHER),
        (b'[{"secret": 1}, ["other"], "value"]', NetworkmapStructureDiagnostic.ARRAY_ITEMS_MIXED),
        (b'"secret"', NetworkmapStructureDiagnostic.TOP_LEVEL_OTHER),
    ],
)
def test_classifier_reports_only_closed_immediate_structure(content, diagnostic):
    result = classify_networkmap_structure(content)
    assert result.diagnostic is diagnostic
    serialized = json.dumps(result.to_dict())
    assert all(marker not in serialized for marker in ("CLIENT_KEY_SECRET", "VALUE_SECRET"))


@pytest.mark.parametrize(
    "content",
    [b"", b"\xff", b"not-json", b"{\"x\": NaN}"],
)
def test_classifier_fails_closed_without_remote_content(content):
    with pytest.raises(NetworkmapStructureProbeError) as caught:
        classify_networkmap_structure(content)
    assert caught.value.diagnostic in {
        NetworkmapStructureDiagnostic.EMPTY,
        NetworkmapStructureDiagnostic.MALFORMED,
    }
    assert "secret" not in str(caught.value)


def _collector_with(channel, *, transport=None):
    connection = Connection()
    transport = transport or Transport(channel)
    collector = SSHNetworkmapStructureProbe(transport=type("Wrapper", (), {})())
    fake_paramiko = type(
        "Paramiko",
        (),
        {"AuthenticationException": AuthenticationError, "SSHException": OSError},
    )
    collector._transport._paramiko = lambda: fake_paramiko
    collector._transport._open = lambda *_args: (connection, transport, Key())
    collector._transport._private_key = lambda *_args: None
    return collector, transport, connection


def test_collector_has_one_fixed_authority_and_no_raw_result():
    content = b'{"CLIENT_KEY_SECRET": {"mac": "MAC-SECRET", "ip": "IP-SECRET"}}'
    collector, transport, connection = _collector_with(Channel(stdout=content))
    result = collector.probe(
        trusted_artifact_source(),
        {"username": "synthetic", "password": "credential-secret"},
        "username_password",
    )
    assert NETWORKMAP_STRUCTURE_COMMAND == "/bin/busybox head -c 262145 /tmp/wiredclientlist.json"
    assert NETWORKMAP_STRUCTURE_PATH == "/tmp/wiredclientlist.json"
    assert NETWORKMAP_STRUCTURE_LIMIT == 262144
    assert transport.open_session_calls == 1
    assert transport.channel.command == NETWORKMAP_STRUCTURE_COMMAND
    assert connection.closed and transport.closed
    serialized = json.dumps(result.to_dict())
    assert all(marker not in serialized for marker in ("MAC-SECRET", "IP-SECRET", "CLIENT_KEY_SECRET"))


def test_sentinel_stops_at_262145_without_waiting_for_eof():
    channel = Channel(stdout=b"x" * (NETWORKMAP_STRUCTURE_LIMIT + 1) + b"after")
    collector, transport, connection = _collector_with(channel)
    with pytest.raises(NetworkmapStructureProbeError) as caught:
        collector.probe(
            trusted_artifact_source(),
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )
    assert caught.value.diagnostic is NetworkmapStructureDiagnostic.TOO_LARGE
    assert channel.stdout == bytearray(b"after")
    assert channel.closed and transport.closed and connection.closed


def test_service_has_trust_gate_and_no_persistence():
    class Probe:
        def probe(self, _source, _secrets, _credential_type):
            return classify_networkmap_structure(b"[]")

    repository = FakeRepository()
    service = ManagementCollectionService(
        repository,
        ssh_collector=object(),
        networkmap_structure_probe=Probe(),
    )
    result = service.probe_asus_networkmap_wired_structure(service_source())
    assert result.diagnostic is NetworkmapStructureDiagnostic.ARRAY_EMPTY
    assert repository.persisted == [] and repository.failures == []

    changed = replace(
        service_source(),
        ssh_host_key_trusted_at=None,
    )
    with pytest.raises(NetworkmapStructureCompatibilityProbeError) as caught:
        service.probe_asus_networkmap_wired_structure(changed)
    assert caught.value.diagnostic is NetworkmapStructureDiagnostic.HOST_IDENTITY_CHANGED
    assert repository.decrypt_calls == [service_source().credential_id]


def test_api_and_ui_use_dedicated_structure_contract():
    from pathlib import Path

    api_source = Path("console/beacn/web/api/management.py").read_text()
    ui_source = Path("console/static/js/management-settings.js").read_text()
    assert "/probe/asus-networkmap-wired-structure" in api_source
    assert "Check ASUS Networkmap structure" in ui_source
    assert "no client values, keys, or data" in ui_source
    assert "approved_fields" not in ui_source.split("const networkmapStructureMessages", 1)[1].split("function fdbStatusText", 1)[0]


def test_api_is_admin_csrf_empty_body_and_dedicated_limiter(
    management_app_fixture,  # noqa: F811
    monkeypatch,
):
    client = authenticated_client(management_app_fixture)
    token = csrf(client)
    credential = create_credential(
        client, token, "username_password"
    ).get_json()["credential"]
    source = create_source(
        client,
        token,
        management_app_fixture,
        adapter_type="ssh",
        enabled=True,
        credential_id=credential["id"],
    ).get_json()["source"]
    path = (
        f"/api/management/sources/{source['id']}/"
        "probe/asus-networkmap-wired-structure"
    )

    class ProbeService:
        calls = 0

        def __init__(self, *_args, **_kwargs):
            pass

        def probe_asus_networkmap_wired_structure(self, _source):
            type(self).calls += 1
            return classify_networkmap_structure(b"[]")

    monkeypatch.setattr(beacn_app, "ManagementCollectionService", ProbeService)
    beacn_app.management_networkmap_structure_limiter._attempts.clear()
    assert management_app_fixture.test_client().post(path, json={}).status_code == 401
    assert mutation(client, "POST", path, payload={}, token=None).status_code == 403
    assert mutation(client, "POST", path, payload=None, token=token).status_code == 400
    assert mutation(client, "POST", path, payload={"path": "/etc/passwd"}, token=token).status_code == 400
    assert mutation(client, "POST", path, payload={}, token=token).status_code == 200
    assert mutation(client, "POST", path, payload={}, token=token).status_code == 429
    assert ProbeService.calls == 1
