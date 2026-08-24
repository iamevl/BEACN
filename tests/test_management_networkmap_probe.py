"""Closed, fixed-path ASUS Networkmap compatibility probe tests."""

from __future__ import annotations

# The management fixture is provided by the existing API test module.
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
from beacn.management.collectors.ssh_networkmap import (
    MAX_NETWORKMAP_ARTIFACT_BYTES,
    NETWORKMAP_WIRED_PATH,
    SSHNetworkmapWiredProbe,
    _parse_bounded_artifact,
)
from beacn.management.connectivity import HostIdentity
from beacn.management.networkmap import (
    NetworkmapWiredDiagnostic,
    NetworkmapWiredProbeError,
)
from test_auth_sessions import app as auth_app_fixture  # noqa: F401
from test_auth_sessions import beacn_app
from test_management_api import (
    authenticated_client,
    create_source,
    csrf,
    mutation,
)
from test_management_fdb_collection import (
    AuthenticationError,
    FakeRepository,
    service_source,
    trusted_source,
)


class Key:
    def get_name(self):
        return "ssh-ed25519"

    def asbytes(self):
        return b"synthetic-networkmap-host-key"


class Connection:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


class SFTPChannel:
    def __init__(self):
        self.timeout = None

    def settimeout(self, timeout):
        self.timeout = timeout


class RemoteFile:
    def __init__(self, content=b"", *, error=None):
        self.content = bytearray(content)
        self.error = error
        self.read_sizes = []
        self.closed = False

    def read(self, size):
        self.read_sizes.append(size)
        if self.error:
            raise self.error
        value = self.content[:size]
        del self.content[:size]
        return bytes(value)

    def close(self):
        self.closed = True


class SFTP:
    def __init__(self, remote_file=None, *, open_error=None):
        self.channel = SFTPChannel()
        self.remote_file = remote_file
        self.open_error = open_error
        self.open_calls = []
        self.closed = False

    def get_channel(self):
        return self.channel

    def open(self, path, mode):
        self.open_calls.append((path, mode))
        if self.open_error:
            raise self.open_error
        return self.remote_file

    def close(self):
        self.closed = True


class Transport:
    def __init__(
        self,
        sftp,
        *,
        authenticated=True,
        auth_error=None,
        sftp_error=None,
        key=None,
    ):
        self.sftp = sftp
        self.authenticated = authenticated
        self.auth_error = auth_error
        self.sftp_error = sftp_error
        self.key = key or Key()
        self.closed = False
        self.password_calls = []
        self.open_sftp_calls = 0
        self.open_session_calls = 0

    def auth_password(self, username, password):
        self.password_calls.append((username, password))
        if self.auth_error:
            raise self.auth_error

    def is_authenticated(self):
        return self.authenticated

    def get_remote_server_key(self):
        return self.key

    def open_sftp_client(self):
        self.open_sftp_calls += 1
        if self.sftp_error:
            raise self.sftp_error
        return self.sftp

    def open_session(self, *_args):
        self.open_session_calls += 1
        raise AssertionError("Networkmap probe must not open an SSH command session")

    def close(self):
        self.closed = True


def trusted_networkmap_source(**changes):
    fingerprint = "SHA256:" + base64.b64encode(
        hashlib.sha256(Key().asbytes()).digest()
    ).decode().rstrip("=")
    return replace(
        trusted_source(),
        ssh_host_key_fingerprint=fingerprint,
        **changes,
    )


def collector_with(monkeypatch, sftp, *, transport=None):
    connection = Connection()
    transport = transport or Transport(sftp)
    collector = SSHNetworkmapWiredProbe(transport=type("Wrapper", (), {})())
    fake_paramiko = type(
        "Paramiko",
        (),
        {"AuthenticationException": AuthenticationError, "SSHException": OSError},
    )
    collector._transport._paramiko = lambda: fake_paramiko
    collector._transport._open = lambda *_args: (connection, transport, Key())
    collector._transport._private_key = lambda *_args: None
    return collector, transport, connection


def test_parser_accepts_only_conservative_client_list_and_returns_allowlisted_names():
    result = _parse_bounded_artifact(
        json.dumps(
            [
                {
                    "mac_addr": "hostile-mac-value",
                    "wireless": "hostile-wireless-value",
                }
            ]
        ).encode()
    )
    assert result.diagnostic is NetworkmapWiredDiagnostic.NETWORKMAP_WIRED_SUPPORTED
    assert result.approved_fields == ("mac_addr", "wireless")
    assert "hostile" not in json.dumps(result.to_dict())


def test_unknown_keys_are_only_a_boolean_and_values_never_escape():
    result = _parse_bounded_artifact(
        json.dumps(
            [
                {
                    "mac_addr": "secret-mac",
                    "attacker_key_$(command)": "secret-value",
                }
            ]
        ).encode()
    )
    assert (
        result.diagnostic
        is NetworkmapWiredDiagnostic.NETWORKMAP_WIRED_SUPPORTED_WITH_UNKNOWN_FIELDS
    )
    assert result.approved_fields == ("mac_addr",)
    serialized = json.dumps(result.to_dict())
    assert "attacker_key" not in serialized
    assert "secret" not in serialized


@pytest.mark.parametrize(
    "content, diagnostic",
    [
        (b"", NetworkmapWiredDiagnostic.MALFORMED),
        (b"not-json", NetworkmapWiredDiagnostic.MALFORMED),
        (b"{}", NetworkmapWiredDiagnostic.UNEXPECTED_SCHEMA),
        (b"[1]", NetworkmapWiredDiagnostic.UNEXPECTED_SCHEMA),
    ],
)
def test_parser_fails_closed_for_empty_malformed_and_unexpected_shapes(content, diagnostic):
    with pytest.raises(NetworkmapWiredProbeError) as caught:
        _parse_bounded_artifact(content)
    assert caught.value.diagnostic is diagnostic


def test_sftp_reads_one_fixed_path_with_actual_bound_and_no_command_channel(monkeypatch):
    remote = RemoteFile(json.dumps([{"wireless": 0}]).encode())
    sftp = SFTP(remote)
    collector, transport, connection = collector_with(monkeypatch, sftp)
    result = collector.probe(
        trusted_networkmap_source(),
        {"username": "synthetic", "password": "secret"},
        "username_password",
    )
    assert result.diagnostic is NetworkmapWiredDiagnostic.NETWORKMAP_WIRED_SUPPORTED
    assert sftp.open_calls == [(NETWORKMAP_WIRED_PATH, "rb")]
    assert max(remote.read_sizes) <= 32768
    assert transport.open_sftp_calls == 1
    assert transport.open_session_calls == 0
    assert remote.closed and sftp.closed and transport.closed and connection.closed


@pytest.mark.parametrize("sftp_error", [OSError("subsystem-secret-marker"), None])
def test_sftp_session_establishment_has_closed_stage_diagnostic(
    monkeypatch, sftp_error
):
    if sftp_error is None:
        sftp = None
        expected = NetworkmapWiredDiagnostic.SFTP_UNAVAILABLE
        transport = Transport(sftp)
    else:
        sftp = SFTP(RemoteFile(b"[]"))
        expected = NetworkmapWiredDiagnostic.SFTP_UNAVAILABLE
        transport = Transport(sftp, sftp_error=sftp_error)
    collector, transport, connection = collector_with(
        monkeypatch, sftp, transport=transport
    )

    with pytest.raises(NetworkmapWiredProbeError) as caught:
        collector.probe(
            trusted_networkmap_source(),
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )

    assert caught.value.diagnostic is expected
    assert "secret" not in str(caught.value)
    assert transport.open_sftp_calls == 1
    assert transport.closed and connection.closed


def test_deceptive_remote_size_is_irrelevant_and_oversize_fails_closed(monkeypatch):
    remote = RemoteFile(b"x" * (MAX_NETWORKMAP_ARTIFACT_BYTES + 1))
    sftp = SFTP(remote)
    collector, _transport, _connection = collector_with(monkeypatch, sftp)
    with pytest.raises(NetworkmapWiredProbeError) as caught:
        collector.probe(
            trusted_networkmap_source(),
            {"username": "synthetic", "password": "secret"},
            "username_password",
        )
    assert caught.value.diagnostic is NetworkmapWiredDiagnostic.TOO_LARGE
    assert sum(remote.read_sizes) == MAX_NETWORKMAP_ARTIFACT_BYTES + 1


@pytest.mark.parametrize(
    "open_error, diagnostic",
    [
        (OSError(2, "missing-secret-marker"), NetworkmapWiredDiagnostic.ARTIFACT_UNAVAILABLE),
        (OSError(13, "permission-secret-marker"), NetworkmapWiredDiagnostic.PERMISSION_DENIED),
        (TimeoutError("timeout-secret-marker"), NetworkmapWiredDiagnostic.TIMEOUT),
        (OSError("read-secret-marker"), NetworkmapWiredDiagnostic.READ_FAILED),
    ],
)
def test_sftp_failures_are_closed_and_do_not_expose_remote_text(
    monkeypatch, open_error, diagnostic
):
    sftp = SFTP(open_error=open_error)
    collector, _transport, _connection = collector_with(monkeypatch, sftp)
    with pytest.raises(NetworkmapWiredProbeError) as caught:
        collector.probe(
            trusted_networkmap_source(),
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )
    assert caught.value.diagnostic is diagnostic
    assert "secret" not in str(caught.value)


def test_read_failure_after_sftp_establishment_remains_read_failed(monkeypatch):
    sftp = SFTP(open_error=OSError("read-secret-marker"))
    collector, transport, _connection = collector_with(monkeypatch, sftp)

    with pytest.raises(NetworkmapWiredProbeError) as caught:
        collector.probe(
            trusted_networkmap_source(),
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )

    assert caught.value.diagnostic is NetworkmapWiredDiagnostic.READ_FAILED
    assert transport.open_sftp_calls == 1
    assert sftp.open_calls == [(NETWORKMAP_WIRED_PATH, "rb")]


def test_authentication_failure_and_identity_change_happen_before_sftp(monkeypatch):
    sftp = SFTP(RemoteFile(b"[]"))
    auth_error = AuthenticationError("credential-secret-marker")
    transport = Transport(sftp, auth_error=auth_error)
    collector, transport, _connection = collector_with(
        monkeypatch, sftp, transport=transport
    )
    with pytest.raises(NetworkmapWiredProbeError) as auth:
        collector.probe(
            trusted_networkmap_source(),
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )
    assert auth.value.diagnostic is NetworkmapWiredDiagnostic.AUTHENTICATION_FAILED
    assert transport.open_sftp_calls == 0

    changed = replace(
        trusted_networkmap_source(), ssh_host_key_fingerprint="SHA256:changed"
    )
    collector, transport, _connection = collector_with(monkeypatch, sftp)
    with pytest.raises(NetworkmapWiredProbeError) as identity:
        collector.probe(
            changed,
            {"username": "synthetic", "password": "credential-secret"},
            "username_password",
        )
    assert identity.value.diagnostic is NetworkmapWiredDiagnostic.HOST_IDENTITY_CHANGED
    assert transport.password_calls == []
    assert transport.open_sftp_calls == 0


class FakeNetworkmapCollector:
    def __init__(self, *, identity=None, result=None):
        self.presented = identity or HostIdentity("ssh-ed25519", "SHA256:synthetic")
        self.result = result
        self.calls = []

    def identity(self, _source):
        return self.presented

    def probe(self, source, secrets, credential_type):
        self.calls.append((source, secrets, credential_type))
        return self.result


def test_service_uses_existing_bridge_capability_and_never_persists():
    from beacn.management.networkmap import (
        NetworkmapWiredDiagnostic,
        NetworkmapWiredResult,
    )

    repository = FakeRepository()
    collector = FakeNetworkmapCollector(
        result=NetworkmapWiredResult(
            NetworkmapWiredDiagnostic.NETWORKMAP_WIRED_SUPPORTED,
            ("wireless",),
            False,
        )
    )
    service = ManagementCollectionService(
        repository,
        ssh_collector=object(),
        networkmap_wired_probe=collector,
    )
    result = service.probe_asus_networkmap_wired(service_source())
    assert result.approved_fields == ("wireless",)
    assert len(collector.calls) == 1
    assert repository.decrypt_calls == [service_source().credential_id]
    assert repository.persisted == [] and repository.failures == []

    with pytest.raises(NetworkmapCompatibilityProbeError) as caught:
        service.probe_asus_networkmap_wired(
            service_source(capabilities=(("bridge_fdb", False),))
        )
    assert caught.value.diagnostic.value == "configuration_invalid"


def test_service_identity_gate_precedes_decryption():
    repository = FakeRepository()
    collector = FakeNetworkmapCollector(
        identity=HostIdentity("ssh-ed25519", "SHA256:changed")
    )
    service = ManagementCollectionService(
        repository,
        ssh_collector=object(),
        networkmap_wired_probe=collector,
    )
    with pytest.raises(NetworkmapCompatibilityProbeError) as caught:
        service.probe_asus_networkmap_wired(service_source())
    assert caught.value.diagnostic.value == "host_identity_changed"
    assert repository.decrypt_calls == []


def test_api_requires_empty_body_csrf_and_uses_dedicated_limiter(
    management_app, monkeypatch
):
    from beacn.management.networkmap import (
        NetworkmapWiredDiagnostic,
        NetworkmapWiredResult,
    )

    client = authenticated_client(management_app)
    token = csrf(client)
    source = create_source(client, token, management_app).get_json()["source"]
    path = f"/api/management/sources/{source['id']}/probe/asus-networkmap-wired"

    class ProbeService:
        calls = 0

        def __init__(self, *_args, **_kwargs):
            pass

        def probe_asus_networkmap_wired(self, _source):
            type(self).calls += 1
            return NetworkmapWiredResult(
                NetworkmapWiredDiagnostic.NETWORKMAP_WIRED_SUPPORTED,
                ("wireless",),
                False,
            )

    monkeypatch.setattr(beacn_app, "ManagementCollectionService", ProbeService)
    beacn_app.management_networkmap_limiter._attempts.clear()

    assert management_app.test_client().post(path, json={}).status_code == 401
    assert mutation(client, "POST", path, payload={}, token=None).status_code == 403
    assert mutation(client, "POST", path, payload=None, token=token).status_code == 400
    assert mutation(
        client, "POST", path, payload={"path": "/etc/passwd"}, token=token
    ).status_code == 400
    assert mutation(client, "POST", path, payload={}, token=token).status_code == 200
    assert mutation(client, "POST", path, payload={}, token=token).status_code == 429
    assert ProbeService.calls == 1


def test_api_and_ui_map_sftp_unavailable_to_fixed_local_message(
    management_app, monkeypatch
):
    client = authenticated_client(management_app)
    token = csrf(client)
    source = create_source(client, token, management_app).get_json()["source"]
    path = f"/api/management/sources/{source['id']}/probe/asus-networkmap-wired"

    class ProbeService:
        def __init__(self, *_args, **_kwargs):
            pass

        def probe_asus_networkmap_wired(self, _source):
            raise NetworkmapCompatibilityProbeError(
                NetworkmapWiredDiagnostic.SFTP_UNAVAILABLE
            )

    monkeypatch.setattr(beacn_app, "ManagementCollectionService", ProbeService)
    beacn_app.management_networkmap_limiter._attempts.clear()

    response = mutation(client, "POST", path, payload={}, token=token)
    body = response.get_json()
    assert response.status_code == 503
    assert body["error"]["code"] == "sftp_unavailable"
    assert body["error"]["diagnostic"] == "sftp_unavailable"
    assert body["error"]["message"] == (
        "The ASUS device did not provide the required SFTP service."
    )
    assert "remote" not in json.dumps(body).lower()
    assert "exception" not in json.dumps(body).lower()

    ui = Path("console/static/js/management-settings.js").read_text()
    assert "sftp_unavailable" in ui
    assert "The ASUS device did not provide the required SFTP service." in ui
