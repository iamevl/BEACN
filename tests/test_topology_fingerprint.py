import hashlib
import json
from dataclasses import replace

import pytest
from beacn.relationships.fingerprint import (
    TOPOLOGY_STRUCTURE_SCHEMA,
    topology_structure_fingerprint,
    topology_structure_payload,
)
from beacn.relationships.models import Relationship

LEGACY_FINGERPRINT = "9c42cc9e62ef262eadb2647c9e18eaa336831616db608dccdad03592f6031661"
V1_FINGERPRINT = "819e3517b91166c842d2c4f94575e0bc0ba5d9f7469b532b26a802e217639d9f"

RELATIONSHIPS = (
    (
        "device:192.168.1.134",
        "infra:91bd7a1d-6283-47fe-809d-f5cab8d78464",
        "wired",
        "generic",
        "strong_wired_endpoint",
        65,
    ),
    (
        "device:192.168.1.200",
        "infra:600e3a73-a0b0-4b70-876a-f812b871df97",
        "wired",
        "generic",
        "single_known_isp_gateway",
        85,
    ),
    (
        "device:192.168.1.203",
        "infra:91bd7a1d-6283-47fe-809d-f5cab8d78464",
        "wired",
        "generic",
        "single_distribution_switch",
        70,
    ),
    (
        "device:192.168.1.235",
        "infra:91bd7a1d-6283-47fe-809d-f5cab8d78464",
        "wired",
        "generic",
        "strong_wired_endpoint",
        65,
    ),
    (
        "device:192.168.1.68",
        "infra:91bd7a1d-6283-47fe-809d-f5cab8d78464",
        "wired",
        "generic",
        "strong_wired_endpoint",
        65,
    ),
    (
        "device:192.168.1.77",
        "infra:91bd7a1d-6283-47fe-809d-f5cab8d78464",
        "wired",
        "generic",
        "strong_wired_endpoint",
        65,
    ),
    (
        "device:192.168.1.8",
        "infra:91bd7a1d-6283-47fe-809d-f5cab8d78464",
        "wired",
        "generic",
        "strong_wired_endpoint",
        65,
    ),
    (
        "infra:600e3a73-a0b0-4b70-876a-f812b871df97",
        "infra:67c16fcd-be0b-473d-998e-ae2fbf9bb1bf",
        "wired",
        "infrastructure",
        "configured_infrastructure_parent",
        100,
    ),
    (
        "infra:91bd7a1d-6283-47fe-809d-f5cab8d78464",
        "device:192.168.1.200",
        "wired",
        "infrastructure",
        "configured_infrastructure_parent",
        100,
    ),
)

UNRESOLVED_IPS = (
    "10",
    "100",
    "11",
    "110",
    "111",
    "115",
    "116",
    "117",
    "132",
    "143",
    "146",
    "151",
    "152",
    "156",
    "158",
    "161",
    "166",
    "176",
    "177",
    "186",
    "197",
    "198",
    "199",
    "20",
    "208",
    "209",
    "210",
    "211",
    "219",
    "220",
    "221",
    "222",
    "223",
    "224",
    "225",
    "227",
    "237",
    "254",
    "50",
    "53",
    "62",
    "66",
    "69",
    "70",
    "71",
    "76",
    "78",
    "84",
    "87",
    "89",
    "96",
)


def known_relationships():
    return [
        Relationship(
            subject_ref=subject,
            parent_ref=parent,
            transport=transport,
            provider=provider,
            reason=reason,
            confidence=confidence,
        )
        for subject, parent, transport, provider, reason, confidence in RELATIONSHIPS
    ]


def known_unresolved():
    return [f"device:192.168.1.{suffix}" for suffix in UNRESOLVED_IPS]


def legacy_fingerprint(relationships, unresolved):
    normalized = sorted(
        [
            item.subject_ref,
            item.parent_ref,
            item.transport,
            item.provider,
            item.reason,
        ]
        for item in relationships
    )
    raw = json.dumps(
        {"relationships": normalized, "unresolved": sorted(unresolved)},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def test_known_topology_preserves_legacy_evidence_and_establishes_v1():
    relationships = known_relationships()
    unresolved = known_unresolved()
    assert legacy_fingerprint(relationships, unresolved) == LEGACY_FINGERPRINT
    assert topology_structure_fingerprint(relationships, unresolved) == V1_FINGERPRINT
    assert topology_structure_payload(relationships, unresolved)["schema"] == (
        TOPOLOGY_STRUCTURE_SCHEMA
    )


def test_repeated_and_reordered_inputs_are_deterministic():
    relationships = known_relationships()
    unresolved = known_unresolved()
    expected = topology_structure_fingerprint(relationships, unresolved)
    assert {
        topology_structure_fingerprint(relationships, unresolved) for _ in range(10)
    } == {expected}
    assert (
        topology_structure_fingerprint(reversed(relationships), reversed(unresolved))
        == expected
    )


def test_confidence_and_display_metadata_do_not_participate():
    relationships = known_relationships()
    unresolved_metadata = [
        {"ref": ref, "display_name": f"original-{index}"}
        for index, ref in enumerate(known_unresolved())
    ]
    expected = topology_structure_fingerprint(
        relationships, (item["ref"] for item in unresolved_metadata)
    )
    changed_confidence = [
        replace(item, confidence=item.confidence + 999) for item in relationships
    ]
    for item in unresolved_metadata:
        item["display_name"] = "changed"
        item["online"] = True
    assert (
        topology_structure_fingerprint(
            changed_confidence, (item["ref"] for item in unresolved_metadata)
        )
        == expected
    )


def test_real_structural_changes_change_the_fingerprint():
    relationships = known_relationships()
    unresolved = known_unresolved()
    expected = topology_structure_fingerprint(relationships, unresolved)
    for field, value in (
        ("parent_ref", "infra:different"),
        ("transport", "wireless"),
        ("provider", "manual"),
        ("reason", "manual_override"),
    ):
        changed = [replace(relationships[0], **{field: value}), *relationships[1:]]
        assert topology_structure_fingerprint(changed, unresolved) != expected


@pytest.mark.parametrize(
    "invalid", [RELATIONSHIPS, [list(RELATIONSHIPS[0])], [{"subject_ref": "device:x"}]]
)
def test_callers_cannot_select_arbitrary_relationship_encodings(invalid):
    with pytest.raises(TypeError, match="Relationship objects"):
        topology_structure_fingerprint(invalid, [])


def test_empty_structure_is_deterministic_and_versioned():
    first = topology_structure_fingerprint([], [])
    assert first == topology_structure_fingerprint((), ())
    assert topology_structure_payload([], []) == {
        "schema": TOPOLOGY_STRUCTURE_SCHEMA,
        "relationships": [],
        "unresolved": [],
    }
