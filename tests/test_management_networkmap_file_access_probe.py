"""Focused tests for the fixed ASUS Networkmap file-access probe."""

# ruff: noqa: F811

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest
from beacn.management.collection import (
    ManagementCollectionService,
    NetworkmapFileAccessCompatibilityProbeError,
)
from beacn.management.collectors.ssh_networkmap_file_access import (
    NETWORKMAP_FILE_ACCESS_CHECK_COMMAND,
    NETWORKMAP_FILE_ACCESS_PATH,
    SSHNetworkmapFileAccessProbe,
)
from beacn.management.connectivity import HostIdentity
from beacn.management.networkmap_file_access import (
    NetworkmapFileAccessDiagnostic,
    NetworkmapFileAccessProbeError,
    NetworkmapFileAccessResult,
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


def trusted_file_access_source(**changes):
    fingerprint = "SHA256:" + base64.b64encode(
        hashlib.sha256(Key().asbytes()).digest()
    ).decode().rstrip("=")
    return replace(trusted_source(), ssh_host_key_fingerprint=fingerprint, **changes)


def collector_with(channel, *, transport=None):
    connection = Connection()
    transport = transport or Transport(channel)
    collector = SSHNetworkmapFileAccessProbe(transport=type("Wrapper", (), {})())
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
        (0, NetworkmapFileAccessDiagnostic.REGULAR_FILE_WITH_READ_PERMISSION),
        (1, NetworkmapFileAccessDiagnostic.NOT_REGULAR_OR_UNAVAILABLE),
        (2, NetworkmapFileAccessDiagnostic.REGULAR_FILE_NOT_READABLE),
        (127, NetworkmapFileAccessDiagnostic.COMMAND_UNAVAILABLE),
        (3, NetworkmapFileAccessDiagnostic.METADATA_CHECK_FAILED),
        (99, NetworkmapFileAccessDiagnostic.METADATA_CHECK_FAILED),
    ],
)
def test_metadata_exit_mapping_is_closed(status, diagnostic):
    collector, transport, connection = collector_with(Channel(status=status))

    result = collector.probe(
        trusted_file_access_source(),
        {"username": "synthetic", "password": "credential-secret"},
        "username_password",
    )

    assert result.diagnostic is diagnostic
    assert transport.open_session_calls == 1
    assert connection.closed and transport.closed


def test_fixed_command_is_metadata_only_and_literal():
    assert NETWORKMAP_FILE_ACCESS_PATH == "/tmp/wiredclientlist.json"
    assert NETWORKMAP_FILE_ACCESS_CHECK_COMMAND.count(
        NETWORKMAP_FILE_ACCESS_PATH
    ) == 2
    assert NETWORKMAP_FILE_ACCESS_CHECK_COMMAND.count("/bin/busybox test") == 2
    assert " -f " in NETWORKMAP_FILE_ACCESS_CHECK_COMMAND
    assert " -r " in NETWORKMAP_FILE_ACCESS_CHECK_COMMAND
    for forbidden in ("cat ", "head ", "tail ", "dd ", "sed ", "awk ", "grep ", "ls ", "scp", "sftp"):
        assert forbidden not in NETWORKMAP_FILE_ACCESS_CHECK_COMMAND.lower()


def test_one_exec_and_hostile_output_never_crosses_result():
    channel = Channel(stdout=b"client-mac-secret", stderr=b"remote-error-secret")
    collector, transport, _connection = collector_with(channel)

    result = collector.probe(
        trusted_file_access_source(),
        {"username": "synthetic", "password": "credential-secret"},
        "username_password",
    )

    serialized = json.dumps(result.to_dict())
    assert result.diagnostic is NetworkmapFileAccessDiagnostic.REGULAR_FILE_WITH_READ_PERMISSION
    assert transport.open_session_calls == 1
    assert "secret" not in serialized
    assert "remote" not in serialized


def test_excessive_remote_output_fails_closed():
    collector, _transport, _connection = collector_with(Channel(stdout=b"x" * 4097))

    with pytest.raises(NetworkmapFileAccessProbeError) as caught:
        collector.probe(
            trusted_file_access_source(),
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )

    assert caught.value.diagnostic is NetworkmapFileAccessDiagnostic.METADATA_CHECK_FAILED
    assert "secret" not in str(caught.value)


def test_command_unavailable_timeout_authentication_and_identity_are_closed():
    class FailingTransport(Transport):
        def open_session(self, timeout):
            self.open_session_calls += 1
            raise OSError("remote-command-secret")

    collector, transport, _connection = collector_with(
        Channel(), transport=FailingTransport(Channel())
    )
    with pytest.raises(NetworkmapFileAccessProbeError) as unavailable:
        collector.probe(
            trusted_file_access_source(),
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )
    assert unavailable.value.diagnostic is NetworkmapFileAccessDiagnostic.COMMAND_UNAVAILABLE
    assert transport.open_session_calls == 1

    collector, _transport, _connection = collector_with(TimeoutChannel())
    with pytest.raises(NetworkmapFileAccessProbeError) as timed_out:
        collector.probe(
            trusted_file_access_source(),
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )
    assert timed_out.value.diagnostic is NetworkmapFileAccessDiagnostic.TIMEOUT

    auth_transport = Transport(Channel(), auth_error=AuthenticationError("secret"))
    collector, transport, _connection = collector_with(
        Channel(), transport=auth_transport
    )
    with pytest.raises(NetworkmapFileAccessProbeError) as auth:
        collector.probe(
            trusted_file_access_source(),
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )
    assert auth.value.diagnostic is NetworkmapFileAccessDiagnostic.AUTHENTICATION_FAILED
    assert transport.open_session_calls == 0

    changed = replace(
        trusted_file_access_source(), ssh_host_key_fingerprint="SHA256:changed"
    )
    collector, transport, _connection = collector_with(Channel())
    with pytest.raises(NetworkmapFileAccessProbeError) as identity:
        collector.probe(
            changed,
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )
    assert identity.value.diagnostic is NetworkmapFileAccessDiagnostic.HOST_IDENTITY_CHANGED
    assert transport.open_session_calls == 0
    assert transport.password_calls == []


def test_configuration_invalid_and_service_identity_gate_precede_decryption():
    class Probe:
        def identity(self, _source):
            return HostIdentity("ssh-ed25519", "SHA256:changed")

    repository = FakeRepository()
    service = ManagementCollectionService(
        repository,
        ssh_collector=object(),
        networkmap_file_access_probe=Probe(),
    )
    with pytest.raises(NetworkmapFileAccessCompatibilityProbeError) as caught:
        service.probe_asus_networkmap_file_access(service_source())
    assert caught.value.diagnostic is NetworkmapFileAccessDiagnostic.HOST_IDENTITY_CHANGED
    assert repository.decrypt_calls == []

    for source in (
        service_source(enabled=False),
        service_source(adapter_type="snmp"),
        service_source(capabilities=(("bridge_fdb", False),)),
    ):
        with pytest.raises(NetworkmapFileAccessCompatibilityProbeError) as invalid:
            service.probe_asus_networkmap_file_access(source)
        assert invalid.value.diagnostic is NetworkmapFileAccessDiagnostic.CONFIGURATION_INVALID
    assert repository.decrypt_calls == []


def test_file_access_service_does_not_persist_or_consume_topology():
    class Probe:
        def identity(self, source):
            return HostIdentity(
                source.ssh_host_key_algorithm,
                source.ssh_host_key_fingerprint,
            )

        def probe(self, _source, _secrets, _credential_type):
            return NetworkmapFileAccessResult(
                NetworkmapFileAccessDiagnostic.REGULAR_FILE_NOT_READABLE
            )

    repository = FakeRepository()
    result = ManagementCollectionService(
        repository,
        ssh_collector=object(),
        networkmap_file_access_probe=Probe(),
    ).probe_asus_networkmap_file_access(service_source())

    assert result.diagnostic is NetworkmapFileAccessDiagnostic.REGULAR_FILE_NOT_READABLE
    assert repository.persisted == []
    assert repository.failures == []

def test_api_is_admin_csrf_empty_body_and_dedicated_limiter(
    management_app_fixture, monkeypatch
):
    client = authenticated_client(management_app_fixture)
    token = csrf(client)
    credential = create_credential(client, token, "username_password").get_json()[
        "credential"
    ]
    source = create_source(
        client,
        token,
        management_app_fixture,
        adapter_type="ssh",
        enabled=True,
        credential_id=credential["id"],
    ).get_json()["source"]
    path = f"/api/management/sources/{source['id']}/probe/asus-networkmap-file-access"

    class ProbeService:
        calls = 0

        def __init__(self, *_args, **_kwargs):
            pass

        def probe_asus_networkmap_file_access(self, _source):
            type(self).calls += 1
            return NetworkmapFileAccessResult(
                NetworkmapFileAccessDiagnostic.REGULAR_FILE_WITH_READ_PERMISSION
            )

    monkeypatch.setattr(beacn_app, "ManagementCollectionService", ProbeService)
    beacn_app.management_networkmap_file_access_limiter._attempts.clear()

    assert management_app_fixture.test_client().post(path, json={}).status_code == 401
    assert mutation(client, "POST", path, payload={}, token=None).status_code == 403
    assert mutation(client, "POST", path, payload=None, token=token).status_code == 400
    assert mutation(client, "POST", path, payload={"path": "/etc/passwd"}, token=token).status_code == 400
    assert mutation(client, "POST", path, payload={}, token=token).status_code == 200
    assert mutation(client, "POST", path, payload={}, token=token).status_code == 429
    assert ProbeService.calls == 1


def test_api_ui_messages_are_fixed_and_support_text_is_scoped(
    management_app_fixture, monkeypatch
):
    client = authenticated_client(management_app_fixture)
    token = csrf(client)
    credential = create_credential(client, token, "username_password").get_json()[
        "credential"
    ]
    source = create_source(
        client,
        token,
        management_app_fixture,
        adapter_type="ssh",
        enabled=True,
        credential_id=credential["id"],
    ).get_json()["source"]
    path = f"/api/management/sources/{source['id']}/probe/asus-networkmap-file-access"

    class ProbeService:
        def __init__(self, *_args, **_kwargs):
            pass

        def probe_asus_networkmap_file_access(self, _source):
            raise NetworkmapFileAccessCompatibilityProbeError(
                NetworkmapFileAccessDiagnostic.METADATA_CHECK_FAILED
            )

    monkeypatch.setattr(beacn_app, "ManagementCollectionService", ProbeService)
    beacn_app.management_networkmap_file_access_limiter._attempts.clear()
    body = mutation(client, "POST", path, payload={}, token=token).get_json()
    serialized = json.dumps(body)
    assert body["error"]["code"] == "metadata_check_failed"
    assert body["error"]["message"] == (
        "The ASUS Networkmap file-access check failed safely."
    )
    assert "remote" not in serialized.lower()
    assert "secret" not in serialized.lower()

    ui = Path("console/static/js/management-settings.js").read_text()
    assert "Check ASUS Networkmap file access" in ui
    assert "/probe/asus-networkmap-file-access" in ui
    assert (
        "Checks only whether the ASUS Networkmap artifact is a regular file and is reported readable. No client data is read or saved."
        in ui
    )
