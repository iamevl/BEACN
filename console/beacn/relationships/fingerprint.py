"""Versioned canonical structural topology fingerprints."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable

from .models import Relationship

TOPOLOGY_STRUCTURE_SCHEMA = "topology-structure-v1"


def _relationship_tuple(relationship: Relationship) -> tuple[str, ...]:
    if not isinstance(relationship, Relationship):
        raise TypeError("Canonical fingerprints require Relationship objects.")
    normalized = tuple(
        str(value or "").strip()
        for value in (
            relationship.subject_ref,
            relationship.parent_ref,
            relationship.transport,
            relationship.provider,
            relationship.reason,
        )
    )
    if not all(normalized):
        raise ValueError("Canonical relationship fields must not be empty.")
    return normalized


def topology_structure_payload(
    relationships: Iterable[Relationship],
    unresolved_device_refs: Iterable[str],
) -> dict[str, object]:
    """Return the sole accepted v1 structural topology payload."""
    normalized_relationships = sorted(
        _relationship_tuple(item) for item in relationships
    )
    unresolved = []
    for value in unresolved_device_refs:
        if not isinstance(value, str):
            raise TypeError("Unresolved participants must be device references.")
        ref = value.strip()
        if not ref.startswith("device:") or not ref.removeprefix("device:"):
            raise ValueError("Unresolved participants must be device references.")
        unresolved.append(ref)
    return {
        "schema": TOPOLOGY_STRUCTURE_SCHEMA,
        "relationships": [list(item) for item in normalized_relationships],
        "unresolved": sorted(unresolved),
    }


def topology_structure_fingerprint(
    relationships: Iterable[Relationship],
    unresolved_device_refs: Iterable[str],
) -> str:
    """Hash the canonical v1 topology structure as compact UTF-8 JSON."""
    payload = topology_structure_payload(relationships, unresolved_device_refs)
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()
