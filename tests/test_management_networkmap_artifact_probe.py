"""Focused tests for the fixed ASUS Networkmap artifact-existence probe."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest
from beacn.management.collection import (
    ManagementCollectionService,
    NetworkmapArtifactCompatibilityProbeError,
)
from beacn.management.collectors.ssh_networkmap_artifact import (
    NETWORKMAP_ARTIFACT_CHECK_COMMAND,
    NETWORKMAP_ARTIFACT_PATH,
    SSHNetworkmapArtifactProbe,
)
from beacn.management.connectivity import HostIdentity
from beacn.management.networkmap_artifact import (
    NetworkmapArtifactDiagnostic,
    NetworkmapArtifactProbeError,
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


class AuthenticationError(Exception):
    pass


class Key:
    def get_name(self):
        return "ssh-ed25519"

    def asbytes(self):
        return b"synthetic-artifact-host-key"


class Connection:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


class Channel:
    def __init__(self, *, status=0, stdout=b"", stderr=b""):
        self.status = status
        self.stdout = bytearray(stdout)
        self.stderr = bytearray(stderr)
        self.command = None
        self.closed = False

    def settimeout(self, timeout):
        assert timeout > 0

    def exec_command(self, command):
        self.command = command

    def recv_ready(self):
        return bool(self.stdout)

    def recv(self, size):
        value = self.stdout[:size]
        del self.stdout[:size]
        return bytes(value)

    def recv_stderr_ready(self):
        return bool(self.stderr)

    def recv_stderr(self, size):
        value = self.stderr[:size]
        del self.stderr[:size]
        return bytes(value)

    def exit_status_ready(self):
        return not self.stdout and not self.stderr

    def recv_exit_status(self):
        return self.status

    def close(self):
        self.closed = True


class Transport:
    def __init__(self, channel, *, authenticated=True, auth_error=None):
        self.channel = channel
        self.authenticated = authenticated
        self.auth_error = auth_error
        self.open_session_calls = 0
        self.password_calls = []
        self.closed = False

    def auth_password(self, username, password):
        self.password_calls.append((username, password))
        if self.auth_error:
            raise self.auth_error

    def is_authenticated(self):
        return self.authenticated

    def get_remote_server_key(self):
        return Key()

    def open_session(self, timeout):
        self.open_session_calls += 1
        return self.channel

    def close(self):
        self.closed = True


class FailingSessionTransport(Transport):
    def open_session(self, timeout):
        self.open_session_calls += 1
        raise OSError("command-secret-marker")


class TimeoutChannel(Channel):
    def settimeout(self, timeout):
        raise TimeoutError("timeout-secret-marker")


def trusted_artifact_source(**changes):
    fingerprint = "SHA256:" + base64.b64encode(
        hashlib.sha256(Key().asbytes()).digest()
    ).decode().rstrip("=")
    return replace(trusted_source(), ssh_host_key_fingerprint=fingerprint, **changes)


def collector_with(monkeypatch, channel, *, transport=None):
    connection = Connection()
    transport = transport or Transport(channel)
    collector = SSHNetworkmapArtifactProbe(transport=type("Wrapper", (), {})())
    fake_paramiko = type(
        "Paramiko",
        (),
        {"AuthenticationException": AuthenticationError, "SSHException": OSError},
    )
    collector._transport._paramiko = lambda: fake_paramiko
    collector._transport._open = lambda *_args: (connection, transport, Key())
    collector._transport._private_key = lambda *_args: None
    return collector, transport, connection


@pytest.mark.parametrize(
    ("status", "diagnostic"),
    [
        (0, NetworkmapArtifactDiagnostic.ARTIFACT_PRESENT),
        (1, NetworkmapArtifactDiagnostic.ARTIFACT_ABSENT),
        (127, NetworkmapArtifactDiagnostic.COMMAND_UNAVAILABLE),
        (2, NetworkmapArtifactDiagnostic.PROBE_FAILED),
        (99, NetworkmapArtifactDiagnostic.PROBE_FAILED),
    ],
)
def test_fixed_command_has_closed_exit_mapping(monkeypatch, status, diagnostic):
    channel = Channel(status=status)
    collector, transport, connection = collector_with(monkeypatch, channel)

    result = collector.probe(
        trusted_artifact_source(),
        {"username": "synthetic", "password": "credential-secret"},
        "username_password",
    )

    assert result.diagnostic is diagnostic
    assert channel.command == NETWORKMAP_ARTIFACT_CHECK_COMMAND
    assert transport.open_session_calls == 1
    assert channel.closed and transport.closed and connection.closed


def test_command_is_literal_and_never_reads_or_lists_artifact():
    assert NETWORKMAP_ARTIFACT_PATH == "/tmp/wiredclientlist.json"
    assert NETWORKMAP_ARTIFACT_CHECK_COMMAND.count(NETWORKMAP_ARTIFACT_PATH) == 1
    assert "/bin/busybox" in NETWORKMAP_ARTIFACT_CHECK_COMMAND
    assert "ls " not in NETWORKMAP_ARTIFACT_CHECK_COMMAND
    assert "cat " not in NETWORKMAP_ARTIFACT_CHECK_COMMAND
    assert "scp" not in NETWORKMAP_ARTIFACT_CHECK_COMMAND.lower()
    assert "sftp" not in NETWORKMAP_ARTIFACT_CHECK_COMMAND.lower()


def test_exactly_one_exec_request_and_hostile_output_is_discarded(monkeypatch):
    channel = Channel(
        status=0,
        stdout=b"client-mac-secret",
        stderr=b"remote-error-secret",
    )
    collector, transport, _connection = collector_with(monkeypatch, channel)

    result = collector.probe(
        trusted_artifact_source(),
        {"username": "synthetic", "password": "credential-secret"},
        "username_password",
    )

    serialized = json.dumps(result.to_dict())
    assert result.diagnostic is NetworkmapArtifactDiagnostic.ARTIFACT_PRESENT
    assert transport.open_session_calls == 1
    assert "secret" not in serialized
    assert "remote" not in serialized


def test_excessive_remote_output_fails_closed(monkeypatch):
    channel = Channel(status=0, stdout=b"x" * 4097)
    collector, _transport, _connection = collector_with(monkeypatch, channel)

    with pytest.raises(NetworkmapArtifactProbeError) as caught:
        collector.probe(
            trusted_artifact_source(),
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )

    assert caught.value.diagnostic is NetworkmapArtifactDiagnostic.PROBE_FAILED
    assert "secret" not in str(caught.value)


def test_command_channel_failure_and_timeout_are_closed(monkeypatch):
    collector, transport, _connection = collector_with(
        monkeypatch, Channel(), transport=FailingSessionTransport(Channel())
    )
    with pytest.raises(NetworkmapArtifactProbeError) as unavailable:
        collector.probe(
            trusted_artifact_source(),
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )
    assert unavailable.value.diagnostic is NetworkmapArtifactDiagnostic.COMMAND_UNAVAILABLE
    assert transport.open_session_calls == 1
    assert "secret" not in str(unavailable.value)

    collector, _transport, _connection = collector_with(monkeypatch, TimeoutChannel())
    with pytest.raises(NetworkmapArtifactProbeError) as timed_out:
        collector.probe(
            trusted_artifact_source(),
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )
    assert timed_out.value.diagnostic is NetworkmapArtifactDiagnostic.TIMEOUT


def test_service_rejects_disabled_or_non_ssh_source_without_decryption():
    class Probe:
        def identity(self, _source):
            raise AssertionError("disabled source must not connect")

    repository = FakeRepository()
    service = ManagementCollectionService(
        repository,
        ssh_collector=object(),
        networkmap_artifact_probe=Probe(),
    )
    for source in (
        service_source(enabled=False),
        service_source(adapter_type="snmp"),
    ):
        with pytest.raises(NetworkmapArtifactCompatibilityProbeError) as caught:
            service.probe_asus_networkmap_artifact(source)
        assert caught.value.diagnostic is NetworkmapArtifactDiagnostic.CONFIGURATION_INVALID
    assert repository.decrypt_calls == []


def test_authentication_and_identity_gates_precede_exec(monkeypatch):
    auth_transport = Transport(Channel(), auth_error=AuthenticationError("secret"))
    collector, transport, _connection = collector_with(
        monkeypatch, Channel(), transport=auth_transport
    )
    with pytest.raises(NetworkmapArtifactProbeError) as auth:
        collector.probe(
            trusted_artifact_source(),
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )
    assert auth.value.diagnostic is NetworkmapArtifactDiagnostic.AUTHENTICATION_FAILED
    assert transport.open_session_calls == 0

    changed = replace(
        trusted_artifact_source(), ssh_host_key_fingerprint="SHA256:changed"
    )
    collector, transport, _connection = collector_with(monkeypatch, Channel())
    with pytest.raises(NetworkmapArtifactProbeError) as identity:
        collector.probe(
            changed,
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )
    assert identity.value.diagnostic is NetworkmapArtifactDiagnostic.HOST_IDENTITY_CHANGED
    assert transport.open_session_calls == 0
    assert transport.password_calls == []


def test_service_identity_gate_precedes_decryption():
    class Probe:
        def identity(self, _source):
            return HostIdentity("ssh-ed25519", "SHA256:changed")

    repository = FakeRepository()
    service = ManagementCollectionService(
        repository,
        ssh_collector=object(),
        networkmap_artifact_probe=Probe(),
    )
    with pytest.raises(NetworkmapArtifactCompatibilityProbeError) as caught:
        service.probe_asus_networkmap_artifact(service_source())
    assert caught.value.diagnostic is NetworkmapArtifactDiagnostic.HOST_IDENTITY_CHANGED
    assert repository.decrypt_calls == []


def test_api_is_admin_csrf_empty_body_and_separately_limited(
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
    path = f"/api/management/sources/{source['id']}/probe/asus-networkmap-artifact"

    class ProbeService:
        calls = 0

        def __init__(self, *_args, **_kwargs):
            pass

        def probe_asus_networkmap_artifact(self, _source):
            type(self).calls += 1
            from beacn.management.networkmap_artifact import NetworkmapArtifactResult

            return NetworkmapArtifactResult(NetworkmapArtifactDiagnostic.ARTIFACT_PRESENT)

    monkeypatch.setattr(beacn_app, "ManagementCollectionService", ProbeService)
    beacn_app.management_networkmap_artifact_limiter._attempts.clear()

    assert management_app.test_client().post(path, json={}).status_code == 401
    assert mutation(client, "POST", path, payload={}, token=None).status_code == 403
    assert mutation(client, "POST", path, payload=None, token=token).status_code == 400
    assert mutation(client, "POST", path, payload={"path": "/etc/passwd"}, token=token).status_code == 400
    assert mutation(client, "POST", path, payload={}, token=token).status_code == 200
    assert mutation(client, "POST", path, payload={}, token=token).status_code == 429
    assert ProbeService.calls == 1


def test_api_fixed_messages_and_ui_action_are_local_only(management_app, monkeypatch):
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
    path = f"/api/management/sources/{source['id']}/probe/asus-networkmap-artifact"

    class ProbeService:
        def __init__(self, *_args, **_kwargs):
            pass

        def probe_asus_networkmap_artifact(self, _source):
            raise NetworkmapArtifactCompatibilityProbeError(
                NetworkmapArtifactDiagnostic.PROBE_FAILED
            )

    monkeypatch.setattr(beacn_app, "ManagementCollectionService", ProbeService)
    beacn_app.management_networkmap_artifact_limiter._attempts.clear()
    body = mutation(client, "POST", path, payload={}, token=token).get_json()
    serialized = json.dumps(body)
    assert body["error"]["code"] == "probe_failed"
    assert body["error"]["message"] == (
        "The ASUS Networkmap artifact check failed safely."
    )
    assert "remote" not in serialized.lower()
    assert "secret" not in serialized.lower()

    ui = Path("console/static/js/management-settings.js").read_text()
    assert "Check ASUS Networkmap artifact" in ui
    assert "/probe/asus-networkmap-artifact" in ui
    assert "No client data is read or saved." in ui
