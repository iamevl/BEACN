# ruff: noqa: F811

import base64
import hashlib
import json
from dataclasses import replace

import pytest
from beacn.management import ManagementRepository
from beacn.management.collection import (
    BridgeFDBCollectionResult,
    BridgeFDBCompatibilityResult,
    CollectionError,
    CollectionResult,
    FDBCompatibilityProbeError,
    ManagementCollectionService,
    NormalizedInterface,
)
from beacn.management.collectors.ssh_fdb import (
    BRIDGE_FDB_JSON_COMMAND,
    BRIDGE_FDB_PLAIN_COMMAND,
    MAX_FDB_COMMAND_OUTPUT_BYTES,
    BridgeFDBOutput,
    SSHBridgeFDBCollector,
)
from beacn.management.connectivity import HostIdentity
from beacn.management.fdb import (
    FDBCompatibilityDiagnostic,
    FDBDiagnostic,
    NormalizedFDBEntry,
)
from beacn.security import (
    CredentialKeyUnavailable,
    credential_cipher_from_environment,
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
from test_management_connectivity import source_value

JSON_OUTPUT = json.dumps(
    [
        {"mac": "02:00:00:00:00:01", "dev": "eth0", "vlan": 10},
        {
            "mac": "01:00:5e:00:00:01",
            "dev": "br0",
            "state": "permanent",
            "flags": ["local", "self"],
        },
    ]
)
PLAIN_OUTPUT = """\
02:00:00:00:00:01 dev eth0 vlan 10 unknown
01:00:5e:00:00:01 dev br0 permanent local self
"""


class AuthenticationError(Exception):
    pass


class Key:
    def get_name(self):
        return "ssh-ed25519"

    def asbytes(self):
        return b"synthetic-fdb-host-key"


class Connection:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


class Channel:
    def __init__(self, stdout=b"", stderr=b"", status=0, *, ready=True):
        self.stdout = bytearray(stdout)
        self.stderr = bytearray(stderr)
        self.status = status
        self.ready = ready
        self.command = None
        self.closed = False

    def settimeout(self, timeout):
        assert 1 <= timeout <= 30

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
        return self.ready and not self.stdout and not self.stderr

    def recv_exit_status(self):
        return self.status

    def close(self):
        self.closed = True


class Transport:
    def __init__(
        self,
        channels,
        *,
        authenticated=True,
        auth_error=None,
        authenticated_key=None,
    ):
        self.pending = list(channels)
        self.channels = []
        self.authenticated = authenticated
        self.auth_error = auth_error
        self.authenticated_key = authenticated_key or Key()
        self.closed = False
        self.password_calls = []

    def auth_password(self, username, password):
        self.password_calls.append((username, password))
        if self.auth_error:
            raise self.auth_error

    def is_authenticated(self):
        return self.authenticated

    def get_remote_server_key(self):
        return self.authenticated_key

    def open_session(self, timeout):
        assert 1 <= timeout <= 30
        channel = self.pending.pop(0)
        self.channels.append(channel)
        return channel

    def close(self):
        self.closed = True


def trusted_source(**changes):
    fingerprint = "SHA256:" + base64.b64encode(
        hashlib.sha256(b"synthetic-fdb-host-key").digest()
    ).decode().rstrip("=")
    source = replace(
        source_value(trusted=True),
        ssh_host_key_fingerprint=fingerprint,
        capabilities=(("bridge_fdb", True),),
    )
    return replace(source, **changes)


def collector_with(monkeypatch, transport, *, clock=None):
    connection = Connection()
    collector = SSHBridgeFDBCollector(clock=clock) if clock else SSHBridgeFDBCollector()
    fake_paramiko = type(
        "Paramiko",
        (),
        {"AuthenticationException": AuthenticationError, "SSHException": OSError},
    )
    monkeypatch.setattr(collector._transport, "_paramiko", lambda: fake_paramiko)
    monkeypatch.setattr(
        collector._transport,
        "_open",
        lambda *_args: (connection, transport, Key()),
    )
    return collector, connection


def test_json_operation_is_fixed_empty_success_has_no_fallback_and_cleans_up(
    monkeypatch,
):
    transport = Transport((Channel(b"[]"),))
    collector, connection = collector_with(monkeypatch, transport)
    result = collector.collect(
        trusted_source(),
        {"username": "synthetic", "password": "synthetic"},
        "username_password",
    )
    assert result == BridgeFDBOutput("[]", "json", False)
    assert [channel.command for channel in transport.channels] == [
        BRIDGE_FDB_JSON_COMMAND
    ]
    assert all(channel.closed for channel in transport.channels)
    assert connection.closed and transport.closed


def test_successful_malformed_json_is_returned_for_strict_parser_without_fallback(
    monkeypatch,
):
    transport = Transport((Channel(b"malformed-json"),))
    collector, connection = collector_with(monkeypatch, transport)
    result = collector.collect(
        trusted_source(),
        {"username": "synthetic", "password": "synthetic"},
        "username_password",
    )
    assert result.format == "json" and result.output == "malformed-json"
    assert [channel.command for channel in transport.channels] == [
        BRIDGE_FDB_JSON_COMMAND
    ]
    assert connection.closed and transport.closed


def test_unknown_open_failure_is_sanitized_without_channels(monkeypatch):
    collector = SSHBridgeFDBCollector()
    marker = "synthetic-open-failure-marker"
    fake_paramiko = type(
        "Paramiko",
        (),
        {"AuthenticationException": AuthenticationError, "SSHException": OSError},
    )
    monkeypatch.setattr(collector._transport, "_paramiko", lambda: fake_paramiko)
    monkeypatch.setattr(
        collector._transport,
        "_open",
        lambda *_args: (_ for _ in ()).throw(OSError(marker)),
    )
    with pytest.raises(CollectionError) as caught:
        collector.collect(
            trusted_source(),
            {"username": "synthetic", "password": "synthetic"},
            "username_password",
        )
    assert caught.value.category == "collection_failed"
    assert marker not in str(caught.value)


def test_recognized_json_unsupported_uses_only_plain_fallback(monkeypatch):
    transport = Transport(
        (
            Channel(stderr=b"bridge: unknown option '-j'", status=1),
            Channel(stdout=PLAIN_OUTPUT.encode()),
        )
    )
    collector, connection = collector_with(monkeypatch, transport)
    result = collector.collect(
        trusted_source(),
        {"username": "synthetic", "password": "synthetic"},
        "username_password",
    )
    assert result == BridgeFDBOutput(PLAIN_OUTPUT, "plain", True)
    assert [channel.command for channel in transport.channels] == [
        BRIDGE_FDB_JSON_COMMAND,
        BRIDGE_FDB_PLAIN_COMMAND,
    ]
    assert connection.closed and transport.closed


@pytest.mark.parametrize(
    "stderr",
    [
        b"permission denied: unknown option -j",
        b"generic execution failure",
        b"unknown failure",
    ],
)
def test_json_failure_falls_back_only_for_recognized_unsupported(stderr, monkeypatch):
    transport = Transport((Channel(stderr=stderr, status=1),))
    collector, connection = collector_with(monkeypatch, transport)
    with pytest.raises(CollectionError) as caught:
        collector.collect(
            trusted_source(),
            {"username": "synthetic", "password": "synthetic"},
            "username_password",
        )
    assert caught.value.category == "command_failed"
    assert caught.value.diagnostic is FDBDiagnostic.PRIMARY_NONZERO_UNCLASSIFIED
    assert stderr.decode() not in str(caught.value)
    assert len(transport.channels) == 1
    assert transport.channels[0].closed and transport.closed and connection.closed


def test_plain_fallback_failure_is_sanitized_and_every_channel_closes(monkeypatch):
    marker = b"synthetic-raw-stderr-marker"
    transport = Transport(
        (
            Channel(stderr=b"unrecognized option -j", status=1),
            Channel(stderr=marker, status=1),
        )
    )
    collector, connection = collector_with(monkeypatch, transport)
    with pytest.raises(CollectionError) as caught:
        collector.collect(
            trusted_source(),
            {"username": "synthetic", "password": "synthetic"},
            "username_password",
        )
    assert caught.value.category == "command_failed"
    assert caught.value.diagnostic is FDBDiagnostic.FALLBACK_NONZERO
    assert marker.decode() not in str(caught.value)
    assert all(channel.closed for channel in transport.channels)
    assert transport.closed and connection.closed


def test_hostile_remote_content_cannot_enter_diagnostic_exception_or_logs(
    monkeypatch, caplog
):
    marker = "credential-like=fragment;$(shell)\n\x1b[31m" + ("x" * 8192)
    transport = Transport((Channel(stderr=marker.encode(), status=1),))
    collector, _connection = collector_with(monkeypatch, transport)
    with pytest.raises(CollectionError) as caught:
        collector.collect(
            trusted_source(),
            {"username": "synthetic", "password": "synthetic"},
            "username_password",
        )
    assert caught.value.diagnostic is FDBDiagnostic.PRIMARY_NONZERO_UNCLASSIFIED
    assert marker not in str(caught.value)
    assert marker not in caplog.text


def test_output_limit_is_combined_and_prevents_fallback(monkeypatch):
    transport = Transport((Channel(stdout=b"x" * (MAX_FDB_COMMAND_OUTPUT_BYTES + 1)),))
    collector, connection = collector_with(monkeypatch, transport)
    with pytest.raises(CollectionError) as caught:
        collector.collect(
            trusted_source(),
            {"username": "synthetic", "password": "synthetic"},
            "username_password",
        )
    assert caught.value.category == "output_too_large"
    assert len(transport.channels) == 1
    assert transport.channels[0].closed and transport.closed and connection.closed


def test_timeout_has_no_fallback_and_cleans_up(monkeypatch):
    times = iter((0.0, 0.0, 6.0))
    transport = Transport((Channel(ready=False),))
    collector, connection = collector_with(
        monkeypatch, transport, clock=lambda: next(times)
    )
    with pytest.raises(CollectionError) as caught:
        collector.collect(
            trusted_source(),
            {"username": "synthetic", "password": "synthetic"},
            "username_password",
        )
    assert caught.value.category == "timeout"
    assert len(transport.channels) == 1
    assert transport.channels[0].closed and transport.closed and connection.closed


def test_authenticated_identity_mismatch_precedes_authentication_and_execution(
    monkeypatch,
):
    transport = Transport((Channel(JSON_OUTPUT.encode()),))
    collector, connection = collector_with(monkeypatch, transport)
    with pytest.raises(CollectionError) as caught:
        collector.collect(
            replace(trusted_source(), ssh_host_key_fingerprint="SHA256:changed"),
            {"username": "synthetic", "password": "synthetic"},
            "username_password",
        )
    assert caught.value.category == "host_identity_changed"
    assert transport.password_calls == [] and transport.channels == []
    assert transport.closed and connection.closed


def test_identity_is_verified_again_after_authentication(monkeypatch):
    changed_key = type(
        "ChangedKey",
        (),
        {
            "get_name": lambda _self: "ssh-ed25519",
            "asbytes": lambda _self: b"changed-after-authentication",
        },
    )()
    transport = Transport(
        (Channel(JSON_OUTPUT.encode()),), authenticated_key=changed_key
    )
    collector, connection = collector_with(monkeypatch, transport)
    with pytest.raises(CollectionError) as caught:
        collector.collect(
            trusted_source(),
            {"username": "synthetic", "password": "synthetic"},
            "username_password",
        )
    assert caught.value.category == "host_identity_changed"
    assert len(transport.password_calls) == 1 and transport.channels == []
    assert transport.closed and connection.closed


def test_bad_credential_and_unknown_transport_failure_are_sanitized(monkeypatch):
    auth_marker = "synthetic-auth-secret-marker"
    transport = Transport((), auth_error=AuthenticationError(auth_marker))
    collector, connection = collector_with(monkeypatch, transport)
    with pytest.raises(CollectionError) as caught:
        collector.collect(
            trusted_source(),
            {"username": "synthetic", "password": auth_marker},
            "username_password",
        )
    assert caught.value.category == "authentication_failed"
    assert auth_marker not in str(caught.value)
    assert transport.closed and connection.closed


@pytest.mark.parametrize(
    ("channel", "expected"),
    [
        (Channel(stdout=PLAIN_OUTPUT.encode()), PLAIN_OUTPUT),
        (Channel(stdout=b""), ""),
    ],
)
def test_plain_probe_executes_exactly_one_fixed_operation(
    channel, expected, monkeypatch
):
    transport = Transport((channel,))
    collector, connection = collector_with(monkeypatch, transport)

    assert (
        collector.probe_plain(
            trusted_source(),
            {"username": "synthetic", "password": "synthetic"},
            "username_password",
        )
        == expected
    )
    assert [item.command for item in transport.channels] == [BRIDGE_FDB_PLAIN_COMMAND]
    assert transport.pending == []
    assert channel.closed and transport.closed and connection.closed


def test_plain_probe_nonzero_is_closed_and_has_no_retry(monkeypatch, caplog):
    marker = "remote-content-must-not-survive"
    transport = Transport(
        (Channel(stdout=marker.encode(), stderr=marker.encode(), status=9),)
    )
    collector, connection = collector_with(monkeypatch, transport)

    with pytest.raises(FDBCompatibilityProbeError) as caught:
        collector.probe_plain(
            trusted_source(),
            {"username": "synthetic", "password": "synthetic"},
            "username_password",
        )
    assert caught.value.diagnostic is FDBCompatibilityDiagnostic.PLAIN_NONZERO
    assert marker not in str(caught.value) and marker not in caplog.text
    assert [item.command for item in transport.channels] == [BRIDGE_FDB_PLAIN_COMMAND]
    assert transport.pending == []
    assert transport.closed and connection.closed


def test_plain_probe_timeout_has_no_retry(monkeypatch):
    times = iter((0.0, 0.0, 6.0))
    transport = Transport((Channel(ready=False),))
    collector, _connection = collector_with(
        monkeypatch, transport, clock=lambda: next(times)
    )

    with pytest.raises(FDBCompatibilityProbeError) as caught:
        collector.probe_plain(
            trusted_source(),
            {"username": "synthetic", "password": "synthetic"},
            "username_password",
        )
    assert caught.value.diagnostic is FDBCompatibilityDiagnostic.PROBE_TIMEOUT
    assert len(transport.channels) == 1 and transport.pending == []


def test_plain_probe_output_bound_has_no_retry(monkeypatch):
    transport = Transport((Channel(stdout=b"x" * (MAX_FDB_COMMAND_OUTPUT_BYTES + 1)),))
    collector, _connection = collector_with(monkeypatch, transport)

    with pytest.raises(FDBCompatibilityProbeError) as caught:
        collector.probe_plain(
            trusted_source(),
            {"username": "synthetic", "password": "synthetic"},
            "username_password",
        )
    assert caught.value.diagnostic is (
        FDBCompatibilityDiagnostic.PROBE_OUTPUT_TOO_LARGE
    )
    assert len(transport.channels) == 1 and transport.pending == []


def test_plain_probe_authentication_and_reverified_identity_are_closed(monkeypatch):
    auth_marker = "authentication-content-must-not-survive"
    transport = Transport((), auth_error=AuthenticationError(auth_marker))
    collector, _connection = collector_with(monkeypatch, transport)
    with pytest.raises(FDBCompatibilityProbeError) as caught:
        collector.probe_plain(
            trusted_source(),
            {"username": "synthetic", "password": auth_marker},
            "username_password",
        )
    assert caught.value.diagnostic is FDBCompatibilityDiagnostic.AUTHENTICATION_FAILED
    assert auth_marker not in str(caught.value)
    assert transport.channels == []

    changed_key = type(
        "ChangedProbeKey",
        (),
        {
            "get_name": lambda _self: "ssh-ed25519",
            "asbytes": lambda _self: b"changed-probe-key",
        },
    )()
    transport = Transport((Channel(),), authenticated_key=changed_key)
    collector, _connection = collector_with(monkeypatch, transport)
    with pytest.raises(FDBCompatibilityProbeError) as caught:
        collector.probe_plain(
            trusted_source(),
            {"username": "synthetic", "password": "synthetic"},
            "username_password",
        )
    assert caught.value.diagnostic is FDBCompatibilityDiagnostic.HOST_IDENTITY_CHANGED
    assert transport.channels == []


class FakeRepository:
    encryption_available = True

    def __init__(self, *, persistence_error=None):
        self.decrypt_calls = []
        self.persisted = []
        self.failures = []
        self.persistence_error = persistence_error
        self.credential = type(
            "Credential", (), {"credential_type": "username_password"}
        )()

    def get_credential(self, _credential_id):
        return self.credential

    def decrypt_credential(self, credential_id):
        self.decrypt_calls.append(credential_id)
        return {"username": "synthetic", "password": "synthetic"}

    def replace_bridge_fdb(self, source, entries, *, observed_at):
        if self.persistence_error:
            raise self.persistence_error
        self.persisted.append((source.id, entries, observed_at))
        return entries

    def record_bridge_fdb_failure(self, source_id, *, diagnostic, observed_at):
        self.failures.append((source_id, diagnostic, observed_at))


class FakeFDBCollector:
    def __init__(
        self,
        output=None,
        *,
        identity=None,
        error=None,
        probe_output=PLAIN_OUTPUT,
        probe_error=None,
    ):
        self.output = output or BridgeFDBOutput(JSON_OUTPUT, "json")
        self.presented = identity or HostIdentity("ssh-ed25519", "SHA256:synthetic")
        self.error = error
        self.probe_output = probe_output
        self.probe_error = probe_error
        self.collect_calls = []
        self.probe_calls = []

    def identity(self, _source):
        return self.presented

    def collect(self, source, secrets, credential_type):
        self.collect_calls.append((source.id, secrets, credential_type))
        if self.error:
            raise self.error
        return self.output

    def probe_plain(self, source, secrets, credential_type):
        self.probe_calls.append((source.id, secrets, credential_type))
        if self.probe_error:
            raise self.probe_error
        return self.probe_output


def service_source(**changes):
    source = replace(source_value(trusted=True), capabilities=(("bridge_fdb", True),))
    return replace(source, **changes)


@pytest.mark.parametrize(
    ("changes", "category"),
    [
        ({"enabled": False}, "source_disabled"),
        ({"orphaned": True}, "source_disabled"),
        ({"capabilities": (("bridge_fdb", False),)}, "capability_disabled"),
        ({"adapter_type": "snmp"}, "unsupported_adapter"),
        ({"credential_id": None}, "configuration_invalid"),
        (
            {
                "ssh_host_key_algorithm": None,
                "ssh_host_key_fingerprint": None,
                "ssh_host_key_trusted_at": None,
            },
            "host_identity_untrusted",
        ),
    ],
)
def test_service_authority_gates_prevent_decryption_and_execution(changes, category):
    repository = FakeRepository()
    collector = FakeFDBCollector()
    service = ManagementCollectionService(
        repository, ssh_collector=object(), fdb_collector=collector
    )
    with pytest.raises(CollectionError) as caught:
        service.collect_bridge_fdb(service_source(**changes))
    assert caught.value.category == category
    assert repository.decrypt_calls == []
    assert collector.collect_calls == []


def test_cipher_unavailable_prevents_connection_and_decryption():
    repository = FakeRepository()
    repository.encryption_available = False
    collector = FakeFDBCollector()
    service = ManagementCollectionService(
        repository, ssh_collector=object(), fdb_collector=collector
    )
    with pytest.raises(CredentialKeyUnavailable):
        service.collect_bridge_fdb(service_source())
    assert repository.decrypt_calls == []
    assert collector.collect_calls == []


def test_initial_identity_change_prevents_decryption():
    repository = FakeRepository()
    collector = FakeFDBCollector(identity=HostIdentity("ssh-ed25519", "SHA256:changed"))
    service = ManagementCollectionService(
        repository, ssh_collector=object(), fdb_collector=collector
    )
    with pytest.raises(CollectionError) as caught:
        service.collect_bridge_fdb(service_source())
    assert caught.value.category == "host_identity_changed"
    assert repository.decrypt_calls == []


def test_missing_credential_reference_prevents_decryption_and_execution():
    repository = FakeRepository()
    repository.credential = None
    collector = FakeFDBCollector()
    service = ManagementCollectionService(
        repository, ssh_collector=object(), fdb_collector=collector
    )
    with pytest.raises(CollectionError) as caught:
        service.collect_bridge_fdb(service_source())
    assert caught.value.category == "configuration_invalid"
    assert repository.decrypt_calls == [] and collector.collect_calls == []


@pytest.mark.parametrize("format_value", ["json", "plain"])
def test_service_parses_persists_and_returns_only_normalized_summary(format_value):
    repository = FakeRepository()
    output = JSON_OUTPUT if format_value == "json" else PLAIN_OUTPUT
    collector = FakeFDBCollector(
        BridgeFDBOutput(output, format_value, format_value == "plain")
    )
    result = ManagementCollectionService(
        repository, ssh_collector=object(), fdb_collector=collector
    ).collect_bridge_fdb(service_source())
    payload = result.to_dict()
    assert payload["total_entries"] == 2
    assert payload["unique_mac_count"] == 2
    assert payload["vlan_count"] == 1
    assert payload["local_count"] == 1
    assert "entries" not in payload and "output" not in payload
    assert payload["diagnostic"] == (
        "success_primary" if format_value == "json" else "success_fallback"
    )
    assert len(repository.persisted) == 1


def test_empty_valid_json_is_a_deterministic_success_with_zero_rows():
    repository = FakeRepository()
    result = ManagementCollectionService(
        repository,
        ssh_collector=object(),
        fdb_collector=FakeFDBCollector(BridgeFDBOutput("[]", "json")),
    ).collect_bridge_fdb(service_source())

    assert result.to_dict()["total_entries"] == 0
    assert result.diagnostic is FDBDiagnostic.SUCCESS_PRIMARY
    assert len(repository.persisted) == 1
    assert repository.persisted[0][1] == ()
    assert repository.failures == []


@pytest.mark.parametrize(
    ("output", "category"),
    [
        (BridgeFDBOutput("malformed", "json"), "malformed_output"),
        (BridgeFDBOutput("malformed plain", "plain", True), "malformed_output"),
        (BridgeFDBOutput("ignored", "unexpected"), "collection_failed"),
    ],
)
def test_parse_failure_is_sanitized_recorded_and_never_persisted(output, category):
    repository = FakeRepository()
    service = ManagementCollectionService(
        repository,
        ssh_collector=object(),
        fdb_collector=FakeFDBCollector(output),
    )
    with pytest.raises(CollectionError) as caught:
        service.collect_bridge_fdb(service_source())
    assert caught.value.category == category
    assert "malformed" not in str(caught.value)
    assert repository.persisted == []
    expected = (
        FDBDiagnostic.FALLBACK_PARSE_FAILED
        if output.used_fallback
        else FDBDiagnostic.PRIMARY_PARSE_FAILED
    )
    if output.format == "unexpected":
        expected = FDBDiagnostic.COLLECTION_FAILED
    assert repository.failures[0][1] is expected


def test_collection_failure_records_only_sanitized_category():
    repository = FakeRepository()
    marker = "synthetic-raw-marker"
    service = ManagementCollectionService(
        repository,
        ssh_collector=object(),
        fdb_collector=FakeFDBCollector(
            error=CollectionError("collection_failed", "Bridge FDB failed safely.")
        ),
    )
    with pytest.raises(CollectionError) as caught:
        service.collect_bridge_fdb(service_source())
    assert marker not in str(caught.value)
    assert repository.failures[0][1] is FDBDiagnostic.COLLECTION_FAILED
    assert repository.persisted == []


@pytest.mark.parametrize(
    ("category", "diagnostic"),
    [
        ("timeout", FDBDiagnostic.TIMEOUT),
        ("output_too_large", FDBDiagnostic.OUTPUT_TOO_LARGE),
        ("authentication_failed", FDBDiagnostic.AUTHENTICATION_FAILED),
        ("host_identity_changed", FDBDiagnostic.HOST_IDENTITY_CHANGED),
    ],
)
def test_existing_noncommand_failures_keep_category_and_closed_diagnostic(
    category, diagnostic
):
    repository = FakeRepository()
    service = ManagementCollectionService(
        repository,
        ssh_collector=object(),
        fdb_collector=FakeFDBCollector(
            error=CollectionError(category, "Bridge FDB failed safely.")
        ),
    )
    with pytest.raises(CollectionError) as caught:
        service.collect_bridge_fdb(service_source())
    assert caught.value.category == category
    assert repository.failures[0][1] is diagnostic


def test_persistence_failure_records_only_closed_diagnostic_and_retains_no_partial():
    repository = FakeRepository(persistence_error=RuntimeError("sensitive marker"))
    service = ManagementCollectionService(
        repository,
        ssh_collector=object(),
        fdb_collector=FakeFDBCollector(),
    )
    with pytest.raises(CollectionError) as caught:
        service.collect_bridge_fdb(service_source())
    assert caught.value.category == "collection_failed"
    assert caught.value.diagnostic is FDBDiagnostic.PERSISTENCE_FAILED
    assert "sensitive" not in str(caught.value)
    assert repository.failures[0][1] is FDBDiagnostic.PERSISTENCE_FAILED
    assert repository.persisted == []


@pytest.mark.parametrize(
    ("output", "diagnostic"),
    [
        (PLAIN_OUTPUT, FDBCompatibilityDiagnostic.PLAIN_SUPPORTED),
        ("", FDBCompatibilityDiagnostic.PLAIN_SUPPORTED),
        (
            "malformed remote output",
            FDBCompatibilityDiagnostic.PLAIN_OUTPUT_INCOMPATIBLE,
        ),
    ],
)
def test_plain_probe_reuses_strict_parser_and_never_persists(output, diagnostic):
    repository = FakeRepository()
    collector = FakeFDBCollector(probe_output=output)
    service = ManagementCollectionService(
        repository,
        ssh_collector=object(),
        fdb_collector=collector,
    )

    result = service.probe_bridge_fdb_compatibility(service_source())
    assert result.diagnostic is diagnostic
    assert len(collector.probe_calls) == 1
    assert collector.collect_calls == []
    assert repository.persisted == [] and repository.failures == []


@pytest.mark.parametrize(
    "changes",
    [
        {"enabled": False},
        {"orphaned": True},
        {"capabilities": (("bridge_fdb", False),)},
        {"adapter_type": "snmp"},
        {"credential_id": None},
    ],
)
def test_plain_probe_authority_gates_prevent_decryption_and_execution(changes):
    repository = FakeRepository()
    collector = FakeFDBCollector()
    service = ManagementCollectionService(
        repository,
        ssh_collector=object(),
        fdb_collector=collector,
    )

    with pytest.raises(FDBCompatibilityProbeError) as caught:
        service.probe_bridge_fdb_compatibility(service_source(**changes))
    assert caught.value.diagnostic is FDBCompatibilityDiagnostic.CONFIGURATION_INVALID
    assert repository.decrypt_calls == []
    assert collector.probe_calls == [] and collector.collect_calls == []


def test_plain_probe_cipher_missing_credential_and_identity_are_fail_closed():
    repository = FakeRepository()
    repository.encryption_available = False
    collector = FakeFDBCollector()
    service = ManagementCollectionService(
        repository,
        ssh_collector=object(),
        fdb_collector=collector,
    )
    with pytest.raises(FDBCompatibilityProbeError) as caught:
        service.probe_bridge_fdb_compatibility(service_source())
    assert caught.value.diagnostic is FDBCompatibilityDiagnostic.CONFIGURATION_INVALID
    assert repository.decrypt_calls == [] and collector.probe_calls == []

    repository.encryption_available = True
    repository.credential = None
    with pytest.raises(FDBCompatibilityProbeError) as caught:
        service.probe_bridge_fdb_compatibility(service_source())
    assert caught.value.diagnostic is FDBCompatibilityDiagnostic.CONFIGURATION_INVALID
    assert repository.decrypt_calls == [] and collector.probe_calls == []

    repository.credential = type(
        "Credential", (), {"credential_type": "username_password"}
    )()
    collector.presented = HostIdentity("ssh-ed25519", "SHA256:changed")
    with pytest.raises(FDBCompatibilityProbeError) as caught:
        service.probe_bridge_fdb_compatibility(service_source())
    assert caught.value.diagnostic is FDBCompatibilityDiagnostic.HOST_IDENTITY_CHANGED
    assert repository.decrypt_calls == [] and collector.probe_calls == []


def test_plain_probe_untrusted_identity_and_unknown_failure_are_closed():
    repository = FakeRepository()
    collector = FakeFDBCollector()
    service = ManagementCollectionService(
        repository,
        ssh_collector=object(),
        fdb_collector=collector,
    )
    untrusted = replace(
        service_source(),
        ssh_host_key_algorithm=None,
        ssh_host_key_fingerprint=None,
        ssh_host_key_trusted_at=None,
    )
    with pytest.raises(FDBCompatibilityProbeError) as caught:
        service.probe_bridge_fdb_compatibility(untrusted)
    assert caught.value.diagnostic is FDBCompatibilityDiagnostic.HOST_IDENTITY_CHANGED
    assert repository.decrypt_calls == [] and collector.probe_calls == []

    marker = "internal-content-must-not-survive"
    collector.probe_error = RuntimeError(marker)
    with pytest.raises(FDBCompatibilityProbeError) as caught:
        service.probe_bridge_fdb_compatibility(service_source())
    assert caught.value.diagnostic is FDBCompatibilityDiagnostic.PROBE_FAILED
    assert marker not in str(caught.value)
    assert repository.persisted == [] and repository.failures == []


@pytest.mark.parametrize(
    "diagnostic",
    [
        FDBCompatibilityDiagnostic.PLAIN_NONZERO,
        FDBCompatibilityDiagnostic.PROBE_TIMEOUT,
        FDBCompatibilityDiagnostic.PROBE_OUTPUT_TOO_LARGE,
        FDBCompatibilityDiagnostic.AUTHENTICATION_FAILED,
        FDBCompatibilityDiagnostic.HOST_IDENTITY_CHANGED,
        FDBCompatibilityDiagnostic.PROBE_FAILED,
    ],
)
def test_plain_probe_closed_collector_failures_never_persist(diagnostic):
    repository = FakeRepository()
    collector = FakeFDBCollector(
        probe_error=FDBCompatibilityProbeError(
            diagnostic,
            "Bridge FDB compatibility could not be established.",
        )
    )
    service = ManagementCollectionService(
        repository,
        ssh_collector=object(),
        fdb_collector=collector,
    )

    with pytest.raises(FDBCompatibilityProbeError) as caught:
        service.probe_bridge_fdb_compatibility(service_source())
    assert caught.value.diagnostic is diagnostic
    assert len(collector.probe_calls) == 1
    assert collector.collect_calls == []
    assert repository.persisted == [] and repository.failures == []


def test_api_requires_admin_csrf_empty_object_and_capability_scoped_rate_limit(
    management_app_fixture, monkeypatch
):
    client = authenticated_client(management_app_fixture)
    token = csrf(client)
    source = create_source(client, token, management_app_fixture).get_json()["source"]
    path = f"/api/management/sources/{source['id']}/collect/bridge-fdb"

    class FakeService:
        def __init__(self, *_args, **_kwargs):
            pass

        def collect_bridge_fdb(self, _source):
            return BridgeFDBCollectionResult(
                "collected",
                "Bridge FDB collected.",
                "2026-08-14T12:00:00+00:00",
                (NormalizedFDBEntry("02:00:00:00:00:01", interface_name="eth0"),),
            )

        def collect_interface_inventory(self, _source):
            return CollectionResult(
                "collected",
                "Interface inventory collected.",
                "2026-08-14T12:00:00+00:00",
                (NormalizedInterface("eth0", 2),),
            )

    monkeypatch.setattr(beacn_app, "ManagementCollectionService", FakeService)
    beacn_app.management_collection_limiter._attempts.clear()
    assert management_app_fixture.test_client().post(path, json={}).status_code == 401
    assert client.post(path, json={}).status_code == 403
    assert (
        mutation(client, "POST", path, token="invalid", payload={}).status_code == 403
    )
    assert mutation(client, "POST", path, token=token, payload=None).status_code == 400
    for field in ("command", "arguments", "flags", "interface_name"):
        response = mutation(client, "POST", path, token=token, payload={field: "x"})
        assert response.status_code == 400
    for _ in range(3):
        response = mutation(client, "POST", path, token=token, payload={})
        assert response.status_code == 200
        assert "output" not in response.get_data(as_text=True)
    assert mutation(client, "POST", path, token=token, payload={}).status_code == 429

    interface_path = (
        f"/api/management/sources/{source['id']}/collect/interface-inventory"
    )
    assert (
        mutation(client, "POST", interface_path, token=token, payload={}).status_code
        != 429
    )


def test_api_exposes_only_closed_sanitized_fdb_diagnostic(
    management_app_fixture, monkeypatch
):
    client = authenticated_client(management_app_fixture)
    token = csrf(client)
    source = create_source(client, token, management_app_fixture).get_json()["source"]
    path = f"/api/management/sources/{source['id']}/collect/bridge-fdb"

    class FailingService:
        def __init__(self, *_args, **_kwargs):
            pass

        def collect_bridge_fdb(self, _source):
            raise CollectionError(
                "command_failed",
                "Bridge FDB JSON mode was unsupported; fallback was attempted and failed.",
                FDBDiagnostic.FALLBACK_NONZERO,
            )

    monkeypatch.setattr(beacn_app, "ManagementCollectionService", FailingService)
    beacn_app.management_collection_limiter._attempts.clear()
    response = mutation(client, "POST", path, token=token, payload={})
    assert response.status_code == 503
    assert response.get_json()["error"] == {
        "code": "command_failed",
        "diagnostic": "fallback_nonzero",
        "message": "Management collection failed safely.",
    }
    text = response.get_data(as_text=True)
    assert "stdout" not in text and "stderr" not in text and "credential" not in text


def test_probe_api_is_explicit_empty_body_admin_csrf_and_separately_limited(
    management_app_fixture, monkeypatch
):
    client = authenticated_client(management_app_fixture)
    token = csrf(client)
    source = create_source(client, token, management_app_fixture).get_json()["source"]
    path = f"/api/management/sources/{source['id']}/probe/bridge-fdb-compatibility"

    class ProbeService:
        probe_calls = 0
        collect_calls = 0

        def __init__(self, *_args, **_kwargs):
            pass

        def probe_bridge_fdb_compatibility(self, _source):
            type(self).probe_calls += 1
            return BridgeFDBCompatibilityResult(
                FDBCompatibilityDiagnostic.PLAIN_SUPPORTED,
                "Bridge FDB compatibility confirmed.",
            )

        def collect_bridge_fdb(self, _source):
            type(self).collect_calls += 1
            return BridgeFDBCollectionResult(
                "collected",
                "Bridge FDB collected.",
                "2026-08-17T12:00:00+00:00",
                (),
            )

    monkeypatch.setattr(beacn_app, "ManagementCollectionService", ProbeService)
    beacn_app.management_collection_limiter._attempts.clear()
    assert management_app_fixture.test_client().post(path, json={}).status_code == 401
    assert client.post(path, json={}).status_code == 403
    assert (
        mutation(client, "POST", path, token="invalid", payload={}).status_code == 403
    )
    assert mutation(client, "POST", path, token=token, payload=None).status_code == 400
    for field in (
        "command",
        "argv",
        "interface",
        "bridge",
        "executable",
        "flags",
        "shell",
    ):
        assert (
            mutation(
                client, "POST", path, token=token, payload={field: "hostile"}
            ).status_code
            == 400
        )
    missing = path.replace(source["id"], "missing")
    assert mutation(client, "POST", missing, token=token, payload={}).status_code == 404

    for _ in range(3):
        response = mutation(client, "POST", path, token=token, payload={})
        assert response.status_code == 200
        assert response.get_json()["result"] == {
            "diagnostic": "plain_supported",
            "message": "Bridge FDB compatibility confirmed.",
        }
    assert mutation(client, "POST", path, token=token, payload={}).status_code == 429
    assert ProbeService.probe_calls == 3
    assert ProbeService.collect_calls == 0

    collection_path = f"/api/management/sources/{source['id']}/collect/bridge-fdb"
    assert (
        mutation(client, "POST", collection_path, token=token, payload={}).status_code
        == 200
    )
    assert ProbeService.collect_calls == 1


def test_probe_api_failure_is_closed_and_cannot_expose_remote_content(
    management_app_fixture, monkeypatch, caplog
):
    client = authenticated_client(management_app_fixture)
    token = csrf(client)
    source = create_source(client, token, management_app_fixture).get_json()["source"]
    path = f"/api/management/sources/{source['id']}/probe/bridge-fdb-compatibility"

    class FailingProbeService:
        def __init__(self, *_args, **_kwargs):
            pass

        def probe_bridge_fdb_compatibility(self, _source):
            raise FDBCompatibilityProbeError(
                FDBCompatibilityDiagnostic.PLAIN_NONZERO,
                "synthetic remote exception marker",
            )

    monkeypatch.setattr(beacn_app, "ManagementCollectionService", FailingProbeService)
    beacn_app.management_collection_limiter._attempts.clear()
    response = mutation(client, "POST", path, token=token, payload={})
    assert response.status_code == 503
    assert response.get_json()["error"] == {
        "code": "plain_nonzero",
        "diagnostic": "plain_nonzero",
        "message": "Plain Bridge FDB compatibility could not be established.",
    }
    text = response.get_data(as_text=True) + caplog.text
    for forbidden in (
        "stdout",
        "stderr",
        "credential",
        "bridge fdb show",
        "synthetic remote exception marker",
    ):
        assert forbidden not in text


def test_bridge_api_missing_source_non_admin_and_get_pagination_validation(
    management_app_fixture,
):
    client = authenticated_client(management_app_fixture)
    token = csrf(client)
    missing = "/api/management/sources/missing/collect/bridge-fdb"
    assert mutation(client, "POST", missing, token=token, payload={}).status_code == 404
    with beacn_app.db() as conn:
        conn.execute("UPDATE auth_users SET is_admin = 0")
    assert client.get("/api/management/sources/missing/bridge-fdb").status_code == 403

    with beacn_app.db() as conn:
        conn.execute("UPDATE auth_users SET is_admin = 1")
    for query in ("?limit=0", "?limit=501", "?offset=-1", "?command=x"):
        assert (
            client.get(f"/api/management/sources/missing/bridge-fdb{query}").status_code
            == 400
        )


def test_get_returns_only_paginated_normalized_records_and_sanitized_status(
    management_app_fixture,
):
    client = authenticated_client(management_app_fixture)
    token = csrf(client)
    source_payload = create_source(client, token, management_app_fixture).get_json()[
        "source"
    ]
    repository = ManagementRepository(
        beacn_app.db, credential_cipher_from_environment()
    )
    source = repository.get_source(source_payload["id"])
    repository.replace_bridge_fdb(
        source,
        (
            NormalizedFDBEntry("02:00:00:00:00:01", interface_name="eth0"),
            NormalizedFDBEntry("02:00:00:00:00:02", interface_name="eth1"),
        ),
        observed_at="2026-08-14T12:00:00+00:00",
    )
    response = client.get(
        f"/api/management/sources/{source.id}/bridge-fdb?limit=1&offset=1"
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["pagination"] == {
        "limit": 1,
        "offset": 1,
        "returned": 1,
        "total": 2,
    }
    assert payload["summary"]["total_entries"] == 2
    assert len(payload["entries"]) == 1
    text = response.get_data(as_text=True)
    assert "stdout" not in text and "stderr" not in text and "credential" not in text


def test_success_and_failure_do_not_cross_topology_or_inventory_boundaries(
    management_app_fixture,
):
    client = authenticated_client(management_app_fixture)
    token = csrf(client)
    credential = create_credential(client, token, "username_password").get_json()[
        "credential"
    ]
    source_payload = create_source(
        client,
        token,
        management_app_fixture,
        adapter_type="ssh",
        management_port=22,
        enabled=True,
        credential_id=credential["id"],
        capabilities={"bridge_fdb": True},
    ).get_json()["source"]
    repository = ManagementRepository(
        beacn_app.db, credential_cipher_from_environment()
    )
    source = repository.set_ssh_trust(
        source_payload["id"],
        algorithm="ssh-ed25519",
        fingerprint="SHA256:synthetic",
        trusted_by=1,
    )
    before_interfaces = repository.list_interface_inventory(source.id)
    with beacn_app.db() as conn:
        before = (
            conn.execute("SELECT COUNT(*) FROM observations").fetchone()[0],
            conn.execute(
                "SELECT COUNT(*) FROM devices WHERE connection_parent_ref IS NOT NULL"
            ).fetchone()[0],
            conn.execute(
                "SELECT COUNT(*) FROM devices WHERE connection_parent_ref IS NULL"
            ).fetchone()[0],
        )
    service = ManagementCollectionService(
        repository,
        ssh_collector=object(),
        fdb_collector=FakeFDBCollector(),
    )
    assert service.collect_bridge_fdb(source).to_dict()["total_entries"] == 2
    retained = repository.list_bridge_fdb(source.id)
    failing = ManagementCollectionService(
        repository,
        ssh_collector=object(),
        fdb_collector=FakeFDBCollector(BridgeFDBOutput("malformed", "json")),
    )
    with pytest.raises(CollectionError):
        failing.collect_bridge_fdb(source)
    assert repository.list_bridge_fdb(source.id) == retained
    status_before_probe = repository.bridge_fdb_status(source.id)
    probe = ManagementCollectionService(
        repository,
        ssh_collector=object(),
        fdb_collector=FakeFDBCollector(probe_output=PLAIN_OUTPUT),
    )
    assert probe.probe_bridge_fdb_compatibility(source).diagnostic is (
        FDBCompatibilityDiagnostic.PLAIN_SUPPORTED
    )
    assert repository.bridge_fdb_status(source.id) == status_before_probe
    assert repository.list_bridge_fdb(source.id) == retained
    assert repository.list_interface_inventory(source.id) == before_interfaces
    refreshed = repository.get_source(source.id)
    assert dict(refreshed.capabilities) == {"bridge_fdb": True}
    with beacn_app.db() as conn:
        after = (
            conn.execute("SELECT COUNT(*) FROM observations").fetchone()[0],
            conn.execute(
                "SELECT COUNT(*) FROM devices WHERE connection_parent_ref IS NOT NULL"
            ).fetchone()[0],
            conn.execute(
                "SELECT COUNT(*) FROM devices WHERE connection_parent_ref IS NULL"
            ).fetchone()[0],
        )
    assert after == before
