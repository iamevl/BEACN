"""Focused tests for the fixed, bounded ASUS Networkmap content probe."""

from __future__ import annotations

pytest_plugins = ("test_management_api",)

import base64
import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest
from beacn.management.collection import (
    ManagementCollectionService,
    NetworkmapCompatibilityProbeError,
)
from beacn.management.collectors.ssh_networkmap_bounded import (
    NETWORKMAP_BOUNDED_COMMAND,
    NETWORKMAP_BOUNDED_LIMIT,
    NETWORKMAP_BOUNDED_PATH,
    SSHNetworkmapBoundedProbe,
)
from beacn.management.connectivity import HostIdentity
from beacn.management.networkmap import (
    NetworkmapWiredDiagnostic,
    NetworkmapWiredProbeError,
    NetworkmapWiredResult,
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
from test_management_fdb_collection import (
    FakeRepository,
    service_source,
    trusted_source,
)
from test_management_networkmap_artifact_probe import (
    AuthenticationError,
    Channel,
    Connection,
    Key,
    TimeoutChannel,
    Transport,
)


def trusted_bounded_source(**changes):
    fingerprint = "SHA256:" + base64.b64encode(
        hashlib.sha256(Key().asbytes()).digest()
    ).decode().rstrip("=")
    return replace(trusted_source(), ssh_host_key_fingerprint=fingerprint, **changes)


def collector_with(channel, *, transport=None):
    connection = Connection()
    transport = transport or Transport(channel)
    collector = SSHNetworkmapBoundedProbe(transport=type("Wrapper", (), {})())
    fake_paramiko = type(
        "Paramiko",
        (),
        {"AuthenticationException": AuthenticationError, "SSHException": OSError},
    )
    collector._transport._paramiko = lambda: fake_paramiko
    collector._transport._open = lambda *_args: (connection, transport, Key())
    collector._transport._private_key = lambda *_args: None
    return collector, transport, connection


def test_fixed_command_and_path_are_literal_and_content_only():
    assert NETWORKMAP_BOUNDED_COMMAND == (
        "/bin/busybox head -c 262145 /tmp/wiredclientlist.json"
    )
    assert NETWORKMAP_BOUNDED_PATH == "/tmp/wiredclientlist.json"
    assert str(NETWORKMAP_BOUNDED_LIMIT) == "262144"
    assert "262145" in NETWORKMAP_BOUNDED_COMMAND
    assert all(
        forbidden not in NETWORKMAP_BOUNDED_COMMAND.lower()
        for forbidden in ("stat", "ls ", "find", "cat ", "dd ", "tail ", "sed ", "awk ", "scp", "sftp")
    )


@pytest.mark.parametrize(
    ("content", "diagnostic"),
    [
        (b"", NetworkmapWiredDiagnostic.EMPTY),
        (b"\xff", NetworkmapWiredDiagnostic.MALFORMED),
        (b"not-json", NetworkmapWiredDiagnostic.MALFORMED),
        (b'[{"wireless": NaN}]', NetworkmapWiredDiagnostic.MALFORMED),
        (b"{}", NetworkmapWiredDiagnostic.UNEXPECTED_SCHEMA),
        (b"[1]", NetworkmapWiredDiagnostic.UNEXPECTED_SCHEMA),
        (b'[{"wireless": 0}]', NetworkmapWiredDiagnostic.NETWORKMAP_WIRED_SUPPORTED),
    ],
)
def test_content_classification_is_closed(content, diagnostic):
    collector, _transport, _connection = collector_with(Channel(stdout=content))
    if diagnostic in {
        NetworkmapWiredDiagnostic.EMPTY,
        NetworkmapWiredDiagnostic.MALFORMED,
        NetworkmapWiredDiagnostic.UNEXPECTED_SCHEMA,
    }:
        with pytest.raises(NetworkmapWiredProbeError) as caught:
            collector.probe(
                trusted_bounded_source(),
                {"username": "synthetic", "password": "credential-secret"},
                "username_password",
            )
        assert caught.value.diagnostic is diagnostic
    else:
        result = collector.probe(
            trusted_bounded_source(),
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )
        assert result.diagnostic is diagnostic


def test_supported_fields_and_unknown_values_cannot_escape():
    content = json.dumps(
        [{"mac_addr": "MAC-SECRET", "unknown-client-key": "VALUE-SECRET"}]
    ).encode()
    collector, transport, connection = collector_with(Channel(stdout=content))
    result = collector.probe(
        trusted_bounded_source(),
        {"username": "synthetic", "password": "credential-secret"},
        "username_password",
    )
    serialized = json.dumps(result.to_dict())
    assert result.diagnostic is NetworkmapWiredDiagnostic.NETWORKMAP_WIRED_SUPPORTED_WITH_UNKNOWN_FIELDS
    assert result.approved_fields == ("mac_addr",)
    assert result.unknown_fields is True
    assert "SECRET" not in serialized
    assert "unknown-client-key" not in serialized
    assert transport.open_session_calls == 1
    assert transport.closed and connection.closed


def test_exact_sentinel_is_too_large_and_stops_without_waiting_for_eof():
    channel = Channel(stdout=b"x" * (NETWORKMAP_BOUNDED_LIMIT + 1) + b"after-sentinel")
    collector, transport, connection = collector_with(channel)
    with pytest.raises(NetworkmapWiredProbeError) as caught:
        collector.probe(
            trusted_bounded_source(),
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )
    assert caught.value.diagnostic is NetworkmapWiredDiagnostic.TOO_LARGE
    assert channel.stdout == bytearray(b"after-sentinel")
    assert channel.closed and transport.closed and connection.closed


def test_stderr_is_independently_bounded_and_never_returned():
    channel = Channel(stdout=b"[]", stderr=b"remote-error-secret" * 300)
    collector, _transport, _connection = collector_with(channel)
    with pytest.raises(NetworkmapWiredProbeError) as caught:
        collector.probe(
            trusted_bounded_source(),
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )
    assert caught.value.diagnostic is NetworkmapWiredDiagnostic.READ_FAILED
    assert "secret" not in str(caught.value)


@pytest.mark.parametrize(
    ("channel", "diagnostic"),
    [
        (Channel(status=7), NetworkmapWiredDiagnostic.READ_FAILED),
        (Channel(status=127), NetworkmapWiredDiagnostic.COMMAND_UNAVAILABLE),
        (TimeoutChannel(), NetworkmapWiredDiagnostic.TIMEOUT),
    ],
)
def test_execution_failures_are_closed(channel, diagnostic):
    collector, _transport, _connection = collector_with(channel)
    with pytest.raises(NetworkmapWiredProbeError) as caught:
        collector.probe(
            trusted_bounded_source(),
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )
    assert caught.value.diagnostic is diagnostic
    assert "secret" not in str(caught.value)


def test_command_unavailable_authentication_and_identity_are_closed():
    class FailingTransport(Transport):
        def open_session(self, timeout):
            self.open_session_calls += 1
            raise OSError("command-secret")

    collector, transport, _connection = collector_with(
        Channel(), transport=FailingTransport(Channel())
    )
    with pytest.raises(NetworkmapWiredProbeError) as unavailable:
        collector.probe(
            trusted_bounded_source(),
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )
    assert unavailable.value.diagnostic is NetworkmapWiredDiagnostic.COMMAND_UNAVAILABLE
    assert transport.open_session_calls == 1
    auth_transport = Transport(Channel(), auth_error=AuthenticationError("secret"))
    collector, _transport, _connection = collector_with(
        Channel(), transport=auth_transport
    )
    with pytest.raises(NetworkmapWiredProbeError) as auth:
        collector.probe(
            trusted_bounded_source(),
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )
    assert auth.value.diagnostic is NetworkmapWiredDiagnostic.AUTHENTICATION_FAILED
    changed = replace(trusted_bounded_source(), ssh_host_key_fingerprint="SHA256:changed")
    collector, transport, _connection = collector_with(Channel())
    with pytest.raises(NetworkmapWiredProbeError) as identity:
        collector.probe(
            changed,
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )
    assert identity.value.diagnostic is NetworkmapWiredDiagnostic.HOST_IDENTITY_CHANGED
    assert transport.password_calls == []


def test_service_has_identity_gate_and_no_persistence():
    class Probe:
        def identity(self, source):
            return HostIdentity(
                source.ssh_host_key_algorithm,
                source.ssh_host_key_fingerprint,
            )

        def probe(self, _source, _secrets, _credential_type):
            return NetworkmapWiredResult(
                NetworkmapWiredDiagnostic.NETWORKMAP_WIRED_SUPPORTED,
                ("wireless",),
                False,
            )

    repository = FakeRepository()
    result = ManagementCollectionService(
        repository,
        ssh_collector=object(),
        networkmap_bounded_probe=Probe(),
    ).probe_asus_networkmap_wired_bounded(service_source())
    assert result.approved_fields == ("wireless",)
    assert repository.persisted == [] and repository.failures == []

    with pytest.raises(NetworkmapCompatibilityProbeError) as caught:
        ManagementCollectionService(
            repository,
            ssh_collector=object(),
            networkmap_bounded_probe=Probe(),
        ).probe_asus_networkmap_wired_bounded(
            service_source(capabilities=(("bridge_fdb", False),))
        )
    assert caught.value.diagnostic is NetworkmapWiredDiagnostic.CONFIGURATION_INVALID


def test_api_requires_admin_csrf_empty_body_and_dedicated_limiter(
    management_app, monkeypatch
):
    client = authenticated_client(management_app)
    token = csrf(client)
    credential = create_credential(client, token, "username_password").get_json()[
        "credential"
    ]
    source = create_source(
        client,
        token,
        management_app,
        adapter_type="ssh",
        enabled=True,
        credential_id=credential["id"],
    ).get_json()["source"]
    path = f"/api/management/sources/{source['id']}/probe/asus-networkmap-wired-bounded"

    class ProbeService:
        calls = 0

        def __init__(self, *_args, **_kwargs):
            pass

        def probe_asus_networkmap_wired_bounded(self, _source):
            type(self).calls += 1
            return NetworkmapWiredResult(
                NetworkmapWiredDiagnostic.NETWORKMAP_WIRED_SUPPORTED,
                ("wireless",),
                False,
            )

    monkeypatch.setattr(beacn_app, "ManagementCollectionService", ProbeService)
    beacn_app.management_networkmap_bounded_limiter._attempts.clear()
    assert management_app.test_client().post(path, json={}).status_code == 401
    assert mutation(client, "POST", path, payload={}, token=None).status_code == 403
    assert mutation(client, "POST", path, payload=None, token=token).status_code == 400
    assert mutation(client, "POST", path, payload={"path": "/etc/passwd"}, token=token).status_code == 400
    response = mutation(client, "POST", path, payload={}, token=token)
    assert response.status_code == 200
    assert mutation(client, "POST", path, payload={}, token=token).status_code == 429
    assert ProbeService.calls == 1


def test_api_and_ui_use_fixed_messages_and_scoped_copy():
    source_text = Path("console/static/js/management-settings.js").read_text()
    assert "Check ASUS Networkmap format" in source_text
    assert "/probe/asus-networkmap-wired-bounded" in source_text
    assert (
        "Checks whether BEACN can safely read and recognize the ASUS wired-client Networkmap format. Client data is not saved or displayed; physical LAN-port attribution is not implied."
        in source_text
    )
    assert "Unknown fields were present but not disclosed" in source_text
    pre_structure_copy = source_text.split("const networkmapStructureMessages", 1)[0]
    assert "client values" not in pre_structure_copy
