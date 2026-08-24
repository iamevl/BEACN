import json
import sys
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "console"))

from beacn.database import Database, apply_migrations, initialise_schema
from beacn.database.migrations import DEFAULT_MIGRATIONS
from beacn.database.schema import initialise_auth_schema
from beacn.management import ManagementRepository, ManagementValidationError
from beacn.management.collection import NormalizedInterface
from beacn.management.fdb import (
    MAX_FDB_ENTRIES,
    MAX_FDB_INPUT_BYTES,
    FDBDiagnostic,
    FDBParseError,
    NormalizedFDBEntry,
    parse_bridge_fdb_json,
    parse_bridge_fdb_plain,
)
from beacn.security import CredentialCipher


@pytest.fixture
def fdb_foundation(tmp_path):
    database = Database(tmp_path / "fdb.db")
    participant_id = str(uuid4())
    with database.connect() as conn:
        initialise_schema(conn)
        initialise_auth_schema(conn)
        apply_migrations(conn)
        conn.execute(
            """
            INSERT INTO devices (id, ip, hostname, first_seen, last_seen)
            VALUES (?, '192.0.2.30', 'fdb.invalid', ?, ?)
            """,
            (
                participant_id,
                "2026-08-14T00:00:00+00:00",
                "2026-08-14T00:00:00+00:00",
            ),
        )
    repository = ManagementRepository(database.connect, CredentialCipher(None))
    source = repository.create_source(
        participant_kind="device",
        participant_id=participant_id,
        adapter_type="ssh",
        management_address="192.0.2.30",
        management_port=22,
    )
    return database, repository, source


JSON_FIXTURE = json.dumps(
    [
        {
            "mac": "AA-BB-CC-DD-EE-01",
            "dev": "eth0",
            "master": "br0",
            "vlan": 10,
            "state": "dynamic",
        },
        {
            "lladdr": "01:00:5e:00:00:01",
            "dev": "br0",
            "flags": ["self", "local", "router", "offload", "extern_learn"],
            "state": "permanent",
        },
        {"mac": "ff:ff:ff:ff:ff:ff", "port": "7", "state": "static"},
    ]
)

PLAIN_FIXTURE = """\
aa:bb:cc:dd:ee:01 dev eth0 master br0 vlan 10 dynamic
01:00:5e:00:00:01 dev br0 permanent self local router offload extern_learn
ff:ff:ff:ff:ff:ff port 7 static
"""


def test_json_and_plain_parsers_produce_equivalent_normalized_entries():
    json_entries = parse_bridge_fdb_json(JSON_FIXTURE)
    plain_entries = parse_bridge_fdb_plain(PLAIN_FIXTURE)

    assert json_entries == plain_entries
    assert [entry.destination_class for entry in json_entries] == [
        "multicast",
        "unicast",
        "broadcast",
    ]
    unicast = next(entry for entry in json_entries if entry.destination_class == "unicast")
    assert unicast.mac_address == "aa:bb:cc:dd:ee:01"
    assert unicast.vlan_id == 10
    assert unicast.bridge_identifier == "br0"
    broadcast = next(
        entry for entry in json_entries if entry.destination_class == "broadcast"
    )
    assert broadcast.port_identifier == "7"
    assert broadcast.port_number == 7


def test_empty_documents_are_valid_complete_snapshots():
    assert parse_bridge_fdb_json("[]") == ()
    assert parse_bridge_fdb_plain("\n") == ()


def test_missing_vlan_unknown_state_and_locally_administered_mac_are_preserved():
    entry = parse_bridge_fdb_json(
        '[{"mac":"02:00:00:00:00:01","dev":"eth0","state":"vendor-new"}]'
    )[0]
    assert entry.vlan_id is None
    assert entry.entry_class == "unknown"
    assert entry.mac_address == "02:00:00:00:00:01"
    assert entry.destination_class == "unicast"


@pytest.mark.parametrize(
    "document",
    [
        "not-json",
        "{}",
        '[{"mac":"aa:bb:cc:dd:ee:ff","unknown":"raw","dev":"eth0"}]',
        '[{"mac":"malformed","dev":"eth0"}]',
        '[{"mac":"aa:bb:cc:dd:ee:ff"}]',
        '[{"mac":"aa:bb:cc:dd:ee:ff","dev":"bad name"}]',
        '[{"mac":"aa:bb:cc:dd:ee:ff","dev":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]',
        '[{"mac":"aa:bb:cc:dd:ee:ff","dev":"eth0","vlan":0}]',
        '[{"mac":"aa:bb:cc:dd:ee:ff","dev":"eth0","vlan":4095}]',
        '[{"mac":"aa:bb:cc:dd:ee:ff","dev":"eth0","flags":["vendor"]}]',
    ],
)
def test_json_parser_rejects_malformed_or_unbounded_fields_without_echo(document):
    with pytest.raises(FDBParseError) as caught:
        parse_bridge_fdb_json(document)
    assert document not in str(caught.value)


@pytest.mark.parametrize(
    "line",
    [
        "not-a-mac dev eth0",
        "aa:bb:cc:dd:ee:ff",
        "aa:bb:cc:dd:ee:ff dev",
        "aa:bb:cc:dd:ee:ff dev bad/name",
        "aa:bb:cc:dd:ee:ff dev eth0 vlan 0",
        "aa:bb:cc:dd:ee:ff dev eth0 vendor-state",
        "aa:bb:cc:dd:ee:ff dev eth0 dev eth1",
        "aa:bb:cc:dd:ee:ff dev eth0 self self",
    ],
)
def test_plain_parser_fails_closed_on_unrecognized_or_malformed_lines(line):
    with pytest.raises(FDBParseError) as caught:
        parse_bridge_fdb_plain(line)
    assert line not in str(caught.value)


def test_parser_bounds_input_and_entry_count():
    with pytest.raises(FDBParseError) as caught:
        parse_bridge_fdb_plain("x" * (MAX_FDB_INPUT_BYTES + 1))
    assert caught.value.category == "output_limit"
    excessive = json.dumps(
        [
            {"mac": "02:00:00:00:00:01", "dev": "eth0"}
            for _ in range(MAX_FDB_ENTRIES + 1)
        ]
    )
    with pytest.raises(FDBParseError) as caught:
        parse_bridge_fdb_json(excessive)
    assert caught.value.category in {"output_limit", "entry_limit"}


def test_duplicate_identity_merges_mutable_classification_deterministically():
    entries = parse_bridge_fdb_json(
        json.dumps(
            [
                {"mac": "02:00:00:00:00:01", "dev": "eth0", "state": "dynamic"},
                {
                    "mac": "02:00:00:00:00:01",
                    "dev": "eth0",
                    "state": "static",
                    "flags": ["offload"],
                },
            ]
        )
    )
    assert len(entries) == 1
    assert entries[0].entry_class == "static"
    assert entries[0].is_offloaded is True


def test_same_mac_on_multiple_vlans_and_locations_remains_distinct():
    entries = parse_bridge_fdb_plain(
        "02:00:00:00:00:01 dev eth0 vlan 10 dynamic\n"
        "02:00:00:00:00:01 dev eth0 vlan 20 dynamic\n"
        "02:00:00:00:00:01 dev eth1 vlan 10 dynamic\n"
    )
    assert len(entries) == 3
    assert len({entry.canonical_identity for entry in entries}) == 3


def test_repository_replaces_atomically_preserves_ids_and_links_same_source(
    fdb_foundation,
):
    database, repository, source = fdb_foundation
    repository.replace_interface_inventory(
        source,
        (NormalizedInterface("eth0", 2),),
        collected_at="2026-08-14T10:00:00+00:00",
    )
    first_entries = parse_bridge_fdb_plain(
        "02:00:00:00:00:01 dev eth0 vlan 10 dynamic\n"
        "02:00:00:00:00:02 dev unknown0 dynamic\n"
    )
    first = repository.replace_bridge_fdb(
        source, first_entries, observed_at="2026-08-14T10:01:00+00:00"
    )
    original_id = next(row.id for row in first if row.interface_name == "eth0")
    assert next(row for row in first if row.interface_name == "eth0").interface_inventory_id
    assert next(
        row for row in first if row.interface_name == "unknown0"
    ).interface_inventory_id is None

    updated = repository.replace_bridge_fdb(
        source,
        (
            replace(first_entries[0], entry_class="static", is_router=True),
            NormalizedFDBEntry("02:00:00:00:00:03", interface_name="eth0"),
        ),
        observed_at="2026-08-14T10:02:00+00:00",
    )
    retained = next(row for row in updated if row.mac_address.endswith(":01"))
    assert retained.id == original_id
    assert retained.entry_class == "static"
    assert retained.is_router is True
    assert len(updated) == 2
    assert len({row.snapshot_id for row in updated}) == 1
    assert repository.bridge_fdb_status(source.id) == {
        "status": "success",
        "item_count": 2,
        "collected_at": "2026-08-14T10:02:00+00:00",
        "error_category": None,
        "diagnostic": None,
    }
    with database.connect() as conn:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []


def test_empty_success_removes_snapshot_and_failure_retains_prior(fdb_foundation):
    _, repository, source = fdb_foundation
    entry = NormalizedFDBEntry("02:00:00:00:00:01", interface_name="eth0")
    repository.replace_bridge_fdb(
        source, (entry,), observed_at="2026-08-14T10:00:00+00:00"
    )
    repository.record_bridge_fdb_failure(
        source.id,
        diagnostic=FDBDiagnostic.PRIMARY_PARSE_FAILED,
        observed_at="2026-08-14T10:01:00+00:00",
    )
    assert len(repository.list_bridge_fdb(source.id)) == 1
    assert repository.bridge_fdb_status(source.id)["diagnostic"] == (
        "primary_parse_failed"
    )
    repository.replace_bridge_fdb(
        source, (), observed_at="2026-08-14T10:02:00+00:00"
    )
    assert repository.list_bridge_fdb(source.id) == []
    assert repository.bridge_fdb_status(source.id)["item_count"] == 0


def test_failure_diagnostics_are_closed_enum_values(fdb_foundation):
    _, repository, source = fdb_foundation
    with pytest.raises(ManagementValidationError):
        repository.record_bridge_fdb_failure(
            source.id,
            diagnostic="primary_nonzero_unclassified",
            observed_at="2026-08-14T10:01:00+00:00",
        )


def test_transaction_failure_retains_previous_snapshot_and_status(fdb_foundation):
    database, repository, source = fdb_foundation
    original = NormalizedFDBEntry("02:00:00:00:00:01", interface_name="eth0")
    repository.replace_bridge_fdb(
        source, (original,), observed_at="2026-08-14T10:00:00+00:00"
    )
    with database.connect() as conn:
        conn.execute("""
            CREATE TRIGGER reject_fdb_insert BEFORE INSERT ON management_bridge_fdb
            WHEN NEW.interface_name = 'boom0'
            BEGIN SELECT RAISE(ABORT, 'synthetic rollback'); END
        """)
    with pytest.raises(Exception, match="synthetic rollback"):
        repository.replace_bridge_fdb(
            source,
            (replace(original, entry_class="static"),
             NormalizedFDBEntry("02:00:00:00:00:02", interface_name="boom0")),
            observed_at="2026-08-14T10:01:00+00:00",
        )
    retained = repository.list_bridge_fdb(source.id)
    assert len(retained) == 1
    assert retained[0].entry_class == "unknown"
    assert repository.bridge_fdb_status(source.id)["collected_at"] == (
        "2026-08-14T10:00:00+00:00"
    )


def test_interface_delete_sets_link_null_and_source_delete_cascades(fdb_foundation):
    database, repository, source = fdb_foundation
    repository.replace_interface_inventory(
        source,
        (NormalizedInterface("eth0", 2),),
        collected_at="2026-08-14T10:00:00+00:00",
    )
    repository.replace_bridge_fdb(
        source,
        (NormalizedFDBEntry("02:00:00:00:00:01", interface_name="eth0"),),
        observed_at="2026-08-14T10:01:00+00:00",
    )
    repository.replace_interface_inventory(
        source, (), collected_at="2026-08-14T10:02:00+00:00"
    )
    row = repository.list_bridge_fdb(source.id)[0]
    assert row.interface_inventory_id is None
    assert row.interface_name == "eth0"
    repository.delete_source(source.id)
    with database.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM management_bridge_fdb").fetchone()[0] == 0
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []


def test_repository_rejects_non_normalized_objects_and_duplicate_identities(
    fdb_foundation,
):
    _, repository, source = fdb_foundation
    entry = NormalizedFDBEntry("02:00:00:00:00:01", interface_name="eth0")
    with pytest.raises(ManagementValidationError):
        repository.replace_bridge_fdb(
            source, (object(),), observed_at="2026-08-14T10:00:00+00:00"
        )
    with pytest.raises(ManagementValidationError):
        repository.replace_bridge_fdb(
            source,
            (NormalizedFDBEntry("not-a-mac", interface_name="eth0"),),
            observed_at="2026-08-14T10:00:00+00:00",
        )
    with pytest.raises(ManagementValidationError):
        repository.replace_bridge_fdb(
            source, (entry, entry), observed_at="2026-08-14T10:00:00+00:00"
        )


def test_schema_constraints_indexes_and_migration_idempotence(fdb_foundation):
    database, _, _ = fdb_foundation
    with database.connect() as conn:
        apply_migrations(conn)
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(management_bridge_fdb)")}
        indexes = {row["name"] for row in conn.execute("PRAGMA index_list(management_bridge_fdb)")}
        foreign_keys = conn.execute("PRAGMA foreign_key_list(management_bridge_fdb)").fetchall()
        applied = conn.execute(
            "SELECT COUNT(*) FROM schema_migrations WHERE migration_id = ?",
            ("20260814_02_management_bridge_fdb",),
        ).fetchone()[0]
    assert {"canonical_identity", "snapshot_id", "interface_inventory_id"} <= columns
    assert {
        "idx_management_bridge_fdb_participant",
        "idx_management_bridge_fdb_source_snapshot",
        "idx_management_bridge_fdb_source_mac",
        "idx_management_bridge_fdb_interface_inventory",
    } <= indexes
    assert any(row["from"] == "source_id" and row["on_delete"] == "CASCADE" for row in foreign_keys)
    assert any(
        row["from"] == "interface_inventory_id" and row["on_delete"] == "SET NULL"
        for row in foreign_keys
    )
    assert applied == 1


def test_existing_management_database_migrates_without_changing_existing_rows(tmp_path):
    database = Database(tmp_path / "existing.db")
    participant_id = str(uuid4())
    source_id = str(uuid4())
    interface_id = str(uuid4())
    timestamp = "2026-08-14T00:00:00+00:00"
    with database.connect() as conn:
        initialise_schema(conn)
        initialise_auth_schema(conn)
        apply_migrations(conn, DEFAULT_MIGRATIONS[:2])
        conn.execute(
            """INSERT INTO devices (id, ip, first_seen, last_seen)
               VALUES (?, '192.0.2.40', ?, ?)""",
            (participant_id, timestamp, timestamp),
        )
        conn.execute(
            """INSERT INTO management_sources (
                   id, participant_kind, participant_id, adapter_type,
                   management_address, management_port, enabled,
                   connection_timeout_seconds, created_at, updated_at
               ) VALUES (?, 'device', ?, 'ssh', '192.0.2.40', 22, 0, 5, ?, ?)""",
            (source_id, participant_id, timestamp, timestamp),
        )
        conn.execute(
            """INSERT INTO management_interface_inventory (
                   id, source_id, participant_kind, participant_id,
                   interface_name, addresses_json, collected_at,
                   adapter_type, provenance
               ) VALUES (?, ?, 'device', ?, 'eth0', '[]', ?, 'ssh', 'synthetic')""",
            (interface_id, source_id, participant_id, timestamp),
        )
        apply_migrations(conn)
        source_row = tuple(
            conn.execute(
                "SELECT id, participant_id, management_address, management_port "
                "FROM management_sources WHERE id = ?",
                (source_id,),
            ).fetchone()
        )
        interface_row = tuple(
            conn.execute(
                "SELECT id, source_id, interface_name "
                "FROM management_interface_inventory WHERE id = ?",
                (interface_id,),
            ).fetchone()
        )
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    assert source_row == (source_id, participant_id, "192.0.2.40", 22)
    assert interface_row == (interface_id, source_id, "eth0")


def test_topology_firewall_has_no_fdb_dependency_or_side_effect(fdb_foundation):
    database, repository, source = fdb_foundation
    relationship_files = list((ROOT / "console/beacn/relationships").rglob("*.py"))
    assert all("management_bridge_fdb" not in path.read_text() for path in relationship_files)
    topology_contract = (ROOT / "tests/topology_relationship_test.js").read_text()
    assert "management_bridge_fdb" not in topology_contract
    with database.connect() as conn:
        before = {
            "observations": conn.execute("SELECT COUNT(*) FROM observations").fetchone()[0],
            "relationships": conn.execute(
                "SELECT COUNT(*) FROM devices WHERE connection_parent_ref IS NOT NULL"
            ).fetchone()[0],
            "unresolved": conn.execute(
                "SELECT COUNT(*) FROM devices WHERE connection_parent_ref IS NULL"
            ).fetchone()[0],
        }
    repository.replace_bridge_fdb(
        source,
        (NormalizedFDBEntry("02:00:00:00:00:01", interface_name="eth0"),),
        observed_at="2026-08-14T10:00:00+00:00",
    )
    with database.connect() as conn:
        after = {
            "observations": conn.execute("SELECT COUNT(*) FROM observations").fetchone()[0],
            "relationships": conn.execute(
                "SELECT COUNT(*) FROM devices WHERE connection_parent_ref IS NOT NULL"
            ).fetchone()[0],
            "unresolved": conn.execute(
                "SELECT COUNT(*) FROM devices WHERE connection_parent_ref IS NULL"
            ).fetchone()[0],
        }
    assert after == before
