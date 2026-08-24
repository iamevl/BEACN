"""Security and isolation tests for the explicit Broadcom HND ARL probe."""

# ruff: noqa: F811

from __future__ import annotations

from dataclasses import replace

import pytest
from beacn.management.arl import (
    BroadcomARLDiagnostic,
    BroadcomARLParseError,
    validate_broadcom_arl_dump,
)
from beacn.management.collection import (
    BridgeFDBCompatibilityResult,
    FDBCompatibilityProbeError,
    ManagementCollectionService,
)
from beacn.management.collectors.ssh_broadcom_arl import (
    BROADCOM_ARL_ARGUMENTS,
    BROADCOM_ARL_COMMAND,
    BROADCOM_ARL_EXECUTABLE,
    SSHBroadcomARLProbe,
)
from beacn.management.collectors.ssh_fdb import (
    MAX_FDB_COMMAND_OUTPUT_BYTES,
)
from beacn.management.connectivity import HostIdentity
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
    AuthenticationError,
    Channel,
    Connection,
    FakeRepository,
    Key,
    Transport,
    service_source,
    trusted_source,
)

ARL_OUTPUT = """\
Found Entry in Internal Switch:
MAC: 02:00:00:00:00:01; VLAN ID: 1
Data(15:Valid,14:Static,13:Age,Prio(12-10),8-0:Port/Pmap): 0xa001
MAC: 01:00:5e:00:00:01; VLAN ID: 20
Data(15:Valid,14:Static,13:Age,Prio(12-10),8-0:Port/Pmap): 0xc042
"""


class FakeARLCollector:
    def __init__(self, output=ARL_OUTPUT, *, error=None):
        self.output = output
        self.error = error
        self.calls = []
        self.collect_calls = []
        self.plain_calls = []
        self.presented = HostIdentity("ssh-ed25519", "SHA256:synthetic")

    def identity(self, _source):
        return self.presented

    def probe(self, source, secrets, credential_type):
        self.calls.append((source, secrets, credential_type))
        if self.error:
            raise self.error
        return self.output

    def collect(self, *args):
        self.collect_calls.append(args)
        raise AssertionError("collection is outside the probe path")

    def probe_plain(self, *args):
        self.plain_calls.append(args)
        raise AssertionError("plain probe is outside the Broadcom probe path")


def arl_probe_with(monkeypatch, transport, *, clock=None):
    connection = Connection()
    probe = SSHBroadcomARLProbe(clock=clock) if clock else SSHBroadcomARLProbe()
    fake_paramiko = type(
        "Paramiko",
        (),
        {"AuthenticationException": AuthenticationError, "SSHException": OSError},
    )
    monkeypatch.setattr(probe._transport, "_paramiko", lambda: fake_paramiko)
    monkeypatch.setattr(
        probe._transport,
        "_open",
        lambda *_args: (connection, transport, Key()),
    )
    return probe, connection


def test_documented_arl_grammar_is_strict_and_content_free():
    assert validate_broadcom_arl_dump(ARL_OUTPUT) is None
    for malformed in (
        "",
        "MAC: not-a-mac; VLAN ID: 1\nData(15:Valid,14:Static,13:Age,Prio(12-10),8-0:Port/Pmap): 0x8001",
        "MAC: 02:00:00:00:00:01; VLAN ID: 4096\nData(15:Valid,14:Static,13:Age,Prio(12-10),8-0:Port/Pmap): 0x8001",
        "MAC: 02:00:00:00:00:01; VLAN ID: 1\nData(15:Valid,14:Static,13:Age,Prio(12-10),8-0:Port/Pmap): 0x0001",
        ARL_OUTPUT + "unknown remote grammar\n",
    ):
        with pytest.raises(BroadcomARLParseError) as caught:
            validate_broadcom_arl_dump(malformed)
        assert str(caught.value) == "Broadcom ARL output is incompatible."


def test_arl_probe_executes_exactly_one_fixed_operation_and_cleans_up(monkeypatch):
    transport = Transport((Channel(ARL_OUTPUT.encode()),))
    collector, connection = arl_probe_with(monkeypatch, transport)
    output = collector.probe(
        trusted_source(),
        {"username": "synthetic", "password": "synthetic"},
        "username_password",
    )
    assert output == ARL_OUTPUT
    assert BROADCOM_ARL_EXECUTABLE == "/bin/ethswctl"
    assert BROADCOM_ARL_ARGUMENTS == ("-c", "arldump")
    assert BROADCOM_ARL_COMMAND == "/bin/ethswctl -c arldump"
    assert [channel.command for channel in transport.channels] == [
        BROADCOM_ARL_COMMAND
    ]
    assert all(channel.closed for channel in transport.channels)
    assert connection.closed and transport.closed


@pytest.mark.parametrize(
    ("channel", "diagnostic"),
    [
        (Channel(stderr=b"remote failure", status=1), BroadcomARLDiagnostic.BROADCOM_ARL_NONZERO),
        (
            Channel(stdout=b"x" * (MAX_FDB_COMMAND_OUTPUT_BYTES + 1)),
            BroadcomARLDiagnostic.PROBE_OUTPUT_TOO_LARGE,
        ),
        (Channel(ready=False), BroadcomARLDiagnostic.PROBE_TIMEOUT),
    ],
)
def test_arl_probe_failure_has_one_operation_no_retry_and_no_remote_text(
    monkeypatch, channel, diagnostic
):
    ticks = iter((0.0, 0.0, 6.0)) if not channel.ready else None
    clock = (lambda: next(ticks)) if ticks else None
    transport = Transport((channel,))
    collector, connection = arl_probe_with(monkeypatch, transport, clock=clock)
    with pytest.raises(FDBCompatibilityProbeError) as caught:
        collector.probe(
            trusted_source(connection_timeout_seconds=5),
            {"username": "synthetic", "password": "synthetic"},
            "username_password",
        )
    assert caught.value.diagnostic is diagnostic
    assert "remote failure" not in str(caught.value)
    assert [item.command for item in transport.channels] == [BROADCOM_ARL_COMMAND]
    assert transport.pending == []
    assert connection.closed and transport.closed


def test_arl_closed_failure_diagnostics_ignore_hostile_remote_and_exception_text(
    monkeypatch,
):
    secret = "credential-secret-must-not-survive"
    remote_text = f"hostile stdout stderr {secret}"
    transport = Transport(
        (Channel(stdout=remote_text.encode(), stderr=remote_text.encode(), status=9),)
    )
    collector, _connection = arl_probe_with(monkeypatch, transport)
    with pytest.raises(FDBCompatibilityProbeError) as nonzero:
        collector.probe(
            trusted_source(),
            {"username": "synthetic", "password": secret},
            "username_password",
        )
    assert nonzero.value.diagnostic is BroadcomARLDiagnostic.BROADCOM_ARL_NONZERO
    assert remote_text not in str(nonzero.value)
    assert secret not in str(nonzero.value)
    assert len(transport.channels) == 1 and transport.pending == []

    failing, _connection = arl_probe_with(monkeypatch, Transport(()))
    exception_text = f"hostile internal exception {secret}"
    monkeypatch.setattr(
        failing._transport,
        "_open",
        lambda *_args: (_ for _ in ()).throw(OSError(exception_text)),
    )
    with pytest.raises(FDBCompatibilityProbeError) as failed:
        failing.probe(
            trusted_source(),
            {"username": "synthetic", "password": secret},
            "username_password",
        )
    assert failed.value.diagnostic is BroadcomARLDiagnostic.PROBE_FAILED
    assert exception_text not in str(failed.value)
    assert secret not in str(failed.value)


def test_arl_probe_changed_identity_precedes_authentication(monkeypatch):
    transport = Transport((Channel(ARL_OUTPUT.encode()),))
    collector, connection = arl_probe_with(monkeypatch, transport)
    changed = replace(trusted_source(), ssh_host_key_fingerprint="SHA256:changed")
    with pytest.raises(FDBCompatibilityProbeError) as caught:
        collector.probe(
            changed,
            {"username": "synthetic", "password": "synthetic"},
            "username_password",
        )
    assert caught.value.diagnostic is BroadcomARLDiagnostic.HOST_IDENTITY_CHANGED
    assert transport.password_calls == [] and transport.channels == []
    assert connection.closed and transport.closed


def test_arl_probe_authentication_and_authenticated_identity_fail_closed(monkeypatch):
    auth_failure = Transport(
        (Channel(ARL_OUTPUT.encode()),), auth_error=AuthenticationError("remote")
    )
    collector, _connection = arl_probe_with(monkeypatch, auth_failure)
    with pytest.raises(FDBCompatibilityProbeError) as caught:
        collector.probe(
            trusted_source(), {"username": "u", "password": "p"}, "username_password"
        )
    assert caught.value.diagnostic is BroadcomARLDiagnostic.AUTHENTICATION_FAILED
    assert auth_failure.channels == []

    changed = Transport(
        (Channel(ARL_OUTPUT.encode()),),
        authenticated_key=type(
            "ChangedKey",
            (),
            {"get_name": lambda self: "ssh-ed25519", "asbytes": lambda self: b"changed"},
        )(),
    )
    collector, _connection = arl_probe_with(monkeypatch, changed)
    with pytest.raises(FDBCompatibilityProbeError) as caught:
        collector.probe(
            trusted_source(), {"username": "u", "password": "p"}, "username_password"
        )
    assert caught.value.diagnostic is BroadcomARLDiagnostic.HOST_IDENTITY_CHANGED
    assert changed.channels == []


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
def test_arl_service_authority_gates_prevent_decryption_and_execution(changes):
    repository = FakeRepository()
    collector = FakeARLCollector()
    service = ManagementCollectionService(
        repository, ssh_collector=object(), broadcom_arl_probe=collector
    )
    with pytest.raises(FDBCompatibilityProbeError) as caught:
        service.probe_broadcom_arl_compatibility(service_source(**changes))
    assert caught.value.diagnostic is BroadcomARLDiagnostic.CONFIGURATION_INVALID
    assert repository.decrypt_calls == [] and collector.calls == []


def test_arl_service_trust_cipher_credential_parser_and_persistence_isolation():
    repository = FakeRepository()
    collector = FakeARLCollector()
    service = ManagementCollectionService(
        repository, ssh_collector=object(), broadcom_arl_probe=collector
    )
    result = service.probe_broadcom_arl_compatibility(service_source())
    assert result.diagnostic is BroadcomARLDiagnostic.BROADCOM_ARL_SUPPORTED
    assert len(collector.calls) == 1
    assert collector.collect_calls == [] and collector.plain_calls == []
    assert repository.persisted == [] and repository.failures == []

    collector.output = "unrecognized"
    result = service.probe_broadcom_arl_compatibility(service_source())
    assert result.diagnostic is BroadcomARLDiagnostic.BROADCOM_ARL_OUTPUT_INCOMPATIBLE
    assert repository.persisted == [] and repository.failures == []

    collector.presented = HostIdentity("ssh-ed25519", "SHA256:changed")
    decrypts = list(repository.decrypt_calls)
    with pytest.raises(FDBCompatibilityProbeError) as caught:
        service.probe_broadcom_arl_compatibility(service_source())
    assert caught.value.diagnostic is BroadcomARLDiagnostic.HOST_IDENTITY_CHANGED
    assert repository.decrypt_calls == decrypts

    collector.presented = HostIdentity("ssh-ed25519", "SHA256:synthetic")
    repository.encryption_available = False
    with pytest.raises(FDBCompatibilityProbeError) as caught:
        service.probe_broadcom_arl_compatibility(service_source())
    assert caught.value.diagnostic is BroadcomARLDiagnostic.CONFIGURATION_INVALID


def test_arl_api_admin_csrf_empty_body_uuid_and_distinct_rate_limit(
    management_app_fixture, monkeypatch
):
    client = authenticated_client(management_app_fixture)
    token = csrf(client)
    source = create_source(client, token, management_app_fixture).get_json()["source"]
    path = f"/api/management/sources/{source['id']}/probe/broadcom-arl-compatibility"

    class ProbeService:
        arl_calls = 0
        plain_calls = 0
        collect_calls = 0

        def __init__(self, *_args, **_kwargs):
            pass

        def probe_broadcom_arl_compatibility(self, _source):
            type(self).arl_calls += 1
            return BridgeFDBCompatibilityResult(
                BroadcomARLDiagnostic.BROADCOM_ARL_SUPPORTED,
                "Broadcom ARL compatibility confirmed.",
            )

        def probe_bridge_fdb_compatibility(self, _source):
            type(self).plain_calls += 1
            return BridgeFDBCompatibilityResult(
                BroadcomARLDiagnostic.BROADCOM_ARL_SUPPORTED, "fixed"
            )

        def collect_bridge_fdb(self, _source):
            type(self).collect_calls += 1
            return type("Result", (), {"category": "collected", "to_dict": lambda self: {}})()

    monkeypatch.setattr(beacn_app, "ManagementCollectionService", ProbeService)
    beacn_app.management_collection_limiter._attempts.clear()
    assert management_app_fixture.test_client().post(path, json={}).status_code == 401
    with beacn_app.db() as connection:
        connection.execute("UPDATE auth_users SET is_admin = 0")
    assert mutation(client, "POST", path, token=token, payload={}).status_code == 403
    with beacn_app.db() as connection:
        connection.execute("UPDATE auth_users SET is_admin = 1")
    assert client.post(path, json={}).status_code == 403
    assert mutation(client, "POST", path, token="invalid", payload={}).status_code == 403
    assert mutation(client, "POST", path, token=token, payload=None).status_code == 400
    for field in ("command", "argv", "unit", "interface", "executable", "flags", "shell"):
        assert mutation(
            client, "POST", path, token=token, payload={field: "hostile"}
        ).status_code == 400
    assert mutation(
        client, "POST", path.replace(source["id"], "missing"), token=token, payload={}
    ).status_code == 404

    for _ in range(3):
        response = mutation(client, "POST", path, token=token, payload={})
        assert response.status_code == 200
        assert response.get_json()["result"]["diagnostic"] == "broadcom_arl_supported"
    assert mutation(client, "POST", path, token=token, payload={}).status_code == 429
    assert ProbeService.arl_calls == 3

    plain_path = f"/api/management/sources/{source['id']}/probe/bridge-fdb-compatibility"
    collect_path = f"/api/management/sources/{source['id']}/collect/bridge-fdb"
    assert mutation(client, "POST", plain_path, token=token, payload={}).status_code == 200
    assert mutation(client, "POST", collect_path, token=token, payload={}).status_code == 200
    assert ProbeService.plain_calls == 1 and ProbeService.collect_calls == 1


@pytest.mark.parametrize(
    ("diagnostic", "message", "status"),
    [
        (
            BroadcomARLDiagnostic.BROADCOM_ARL_NONZERO,
            "Broadcom ARL command was not accepted by this device.",
            503,
        ),
        (
            BroadcomARLDiagnostic.PROBE_TIMEOUT,
            "Broadcom ARL compatibility check timed out.",
            503,
        ),
        (
            BroadcomARLDiagnostic.PROBE_OUTPUT_TOO_LARGE,
            "Broadcom ARL compatibility output exceeded its safety limit.",
            503,
        ),
        (
            BroadcomARLDiagnostic.AUTHENTICATION_FAILED,
            "Broadcom ARL authentication failed.",
            409,
        ),
        (
            BroadcomARLDiagnostic.HOST_IDENTITY_CHANGED,
            "Broadcom ARL host identity verification failed.",
            409,
        ),
        (
            BroadcomARLDiagnostic.CONFIGURATION_INVALID,
            "Broadcom ARL compatibility source is not configured.",
            409,
        ),
        (
            BroadcomARLDiagnostic.PROBE_FAILED,
            "Broadcom ARL compatibility probe failed safely.",
            503,
        ),
    ],
)
def test_arl_api_closed_failure_is_distinguishable_without_remote_content(
    management_app_fixture, monkeypatch, caplog, diagnostic, message, status
):
    client = authenticated_client(management_app_fixture)
    token = csrf(client)
    source = create_source(client, token, management_app_fixture).get_json()["source"]
    path = f"/api/management/sources/{source['id']}/probe/broadcom-arl-compatibility"

    class FailingService:
        def __init__(self, *_args, **_kwargs):
            pass

        def probe_broadcom_arl_compatibility(self, _source):
            raise FDBCompatibilityProbeError(diagnostic, message)

    monkeypatch.setattr(beacn_app, "ManagementCollectionService", FailingService)
    beacn_app.management_collection_limiter._attempts.clear()
    caplog.set_level("INFO")
    response = mutation(client, "POST", path, token=token, payload={})
    assert response.status_code == status
    assert response.get_json()["error"] == {
        "code": diagnostic.value,
        "diagnostic": diagnostic.value,
        "message": message,
    }
    assert f"outcome={diagnostic.value}" in caplog.text
    exposed = response.get_data(as_text=True) + caplog.text
    for forbidden in ("stdout", "stderr", "password", "/bin/ethswctl", "arldump"):
        assert forbidden not in exposed


def test_arl_probe_does_not_mutate_database_or_topology(management_app_fixture):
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
        management_port=22,
        enabled=True,
        credential_id=credential["id"],
        capabilities={"bridge_fdb": True},
    ).get_json()["source"]
    tables = (
        "management_bridge_fdb",
        "management_collection_status",
        "management_interface_inventory",
        "observations",
        "devices",
        "infrastructure_objects",
    )
    with beacn_app.db() as connection:
        before = {
            table: connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in tables
        }
    repository = beacn_app.ManagementRepository(
        beacn_app.db, beacn_app.credential_cipher_from_environment()
    )
    persisted = repository.set_ssh_trust(
        source["id"],
        algorithm="ssh-ed25519",
        fingerprint="SHA256:synthetic",
        trusted_by=1,
    )
    collector = FakeARLCollector()
    service = ManagementCollectionService(
        repository, ssh_collector=object(), broadcom_arl_probe=collector
    )
    assert service.probe_broadcom_arl_compatibility(persisted).diagnostic is (
        BroadcomARLDiagnostic.BROADCOM_ARL_SUPPORTED
    )
    with beacn_app.db() as connection:
        after = {
            table: connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in tables
        }
    assert after == before
    assert repository.get_source(source["id"]) == persisted
