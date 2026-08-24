"""Closed, non-persistent ASUS Networkmap structural classifications."""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum


class NetworkmapStructureDiagnostic(str, Enum):
    OBJECT_EMPTY = "networkmap_structure_object_empty"
    OBJECT_VALUES_ALL_OBJECTS = "networkmap_structure_object_values_all_objects"
    OBJECT_VALUES_ALL_ARRAYS = "networkmap_structure_object_values_all_arrays"
    OBJECT_VALUES_ALL_OTHER = "networkmap_structure_object_values_all_other"
    OBJECT_VALUES_MIXED = "networkmap_structure_object_values_mixed"
    ARRAY_EMPTY = "networkmap_structure_array_empty"
    ARRAY_ITEMS_ALL_OBJECTS = "networkmap_structure_array_items_all_objects"
    ARRAY_ITEMS_ALL_ARRAYS = "networkmap_structure_array_items_all_arrays"
    ARRAY_ITEMS_ALL_OTHER = "networkmap_structure_array_items_all_other"
    ARRAY_ITEMS_MIXED = "networkmap_structure_array_items_mixed"
    TOP_LEVEL_OTHER = "networkmap_structure_top_level_other"

    EMPTY = "empty"
    MALFORMED = "malformed"
    TOO_LARGE = "too_large"
    COMMAND_UNAVAILABLE = "command_unavailable"
    READ_FAILED = "read_failed"
    TIMEOUT = "timeout"
    AUTHENTICATION_FAILED = "authentication_failed"
    HOST_IDENTITY_CHANGED = "host_identity_changed"
    CONFIGURATION_INVALID = "configuration_invalid"
    PROBE_FAILED = "probe_failed"


NETWORKMAP_STRUCTURE_MESSAGES = {
    NetworkmapStructureDiagnostic.OBJECT_EMPTY: (
        "ASUS Networkmap structure is an empty object; no client data was saved or displayed."
    ),
    NetworkmapStructureDiagnostic.OBJECT_VALUES_ALL_OBJECTS: (
        "ASUS Networkmap structure has object values; no client data was saved or displayed."
    ),
    NetworkmapStructureDiagnostic.OBJECT_VALUES_ALL_ARRAYS: (
        "ASUS Networkmap structure has array values; no client data was saved or displayed."
    ),
    NetworkmapStructureDiagnostic.OBJECT_VALUES_ALL_OTHER: (
        "ASUS Networkmap structure has non-container values; no client data was saved or displayed."
    ),
    NetworkmapStructureDiagnostic.OBJECT_VALUES_MIXED: (
        "ASUS Networkmap structure has mixed value containers; no client data was saved or displayed."
    ),
    NetworkmapStructureDiagnostic.ARRAY_EMPTY: (
        "ASUS Networkmap structure is an empty array; no client data was saved or displayed."
    ),
    NetworkmapStructureDiagnostic.ARRAY_ITEMS_ALL_OBJECTS: (
        "ASUS Networkmap structure has object items; no client data was saved or displayed."
    ),
    NetworkmapStructureDiagnostic.ARRAY_ITEMS_ALL_ARRAYS: (
        "ASUS Networkmap structure has array items; no client data was saved or displayed."
    ),
    NetworkmapStructureDiagnostic.ARRAY_ITEMS_ALL_OTHER: (
        "ASUS Networkmap structure has non-container items; no client data was saved or displayed."
    ),
    NetworkmapStructureDiagnostic.ARRAY_ITEMS_MIXED: (
        "ASUS Networkmap structure has mixed item containers; no client data was saved or displayed."
    ),
    NetworkmapStructureDiagnostic.TOP_LEVEL_OTHER: (
        "ASUS Networkmap has a non-container top-level JSON value; no client data was saved or displayed."
    ),
    NetworkmapStructureDiagnostic.EMPTY: "The ASUS Networkmap artifact was empty.",
    NetworkmapStructureDiagnostic.MALFORMED: "The ASUS Networkmap artifact was not valid JSON.",
    NetworkmapStructureDiagnostic.TOO_LARGE: "The ASUS Networkmap artifact exceeded its safety limit.",
    NetworkmapStructureDiagnostic.COMMAND_UNAVAILABLE: "The ASUS device could not perform the structural check.",
    NetworkmapStructureDiagnostic.READ_FAILED: "The ASUS Networkmap structure could not be read safely.",
    NetworkmapStructureDiagnostic.TIMEOUT: "The ASUS Networkmap structural check timed out.",
    NetworkmapStructureDiagnostic.AUTHENTICATION_FAILED: "ASUS Networkmap structural-check authentication failed.",
    NetworkmapStructureDiagnostic.HOST_IDENTITY_CHANGED: "ASUS Networkmap structural-check host identity verification failed.",
    NetworkmapStructureDiagnostic.CONFIGURATION_INVALID: "ASUS Networkmap structural-check source configuration is invalid.",
    NetworkmapStructureDiagnostic.PROBE_FAILED: "The ASUS Networkmap structural check failed safely.",
}


class NetworkmapStructureProbeError(RuntimeError):
    """A closed diagnostic that never carries remote content or exceptions."""

    def __init__(self, diagnostic: NetworkmapStructureDiagnostic):
        super().__init__(NETWORKMAP_STRUCTURE_MESSAGES[diagnostic])
        self.diagnostic = diagnostic


@dataclass(frozen=True, slots=True)
class NetworkmapStructureResult:
    diagnostic: NetworkmapStructureDiagnostic

    @property
    def message(self) -> str:
        return NETWORKMAP_STRUCTURE_MESSAGES[self.diagnostic]

    def to_dict(self) -> dict[str, str]:
        return {
            "diagnostic": self.diagnostic.value,
            "message": self.message,
        }


def _reject_non_json_constant(_constant):
    raise ValueError


def classify_networkmap_structure(content: bytes) -> NetworkmapStructureResult:
    """Classify only the JSON container and its immediate child containers."""
    if not isinstance(content, bytes):
        raise NetworkmapStructureProbeError(NetworkmapStructureDiagnostic.MALFORMED)
    if not content:
        raise NetworkmapStructureProbeError(NetworkmapStructureDiagnostic.EMPTY)
    try:
        document = json.loads(
            content.decode("utf-8"),
            parse_constant=_reject_non_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, MemoryError, RecursionError) as exc:
        raise NetworkmapStructureProbeError(
            NetworkmapStructureDiagnostic.MALFORMED
        ) from exc

    if isinstance(document, dict):
        if not document:
            diagnostic = NetworkmapStructureDiagnostic.OBJECT_EMPTY
        else:
            has_objects = False
            has_arrays = False
            has_other = False
            for value in document.values():
                if isinstance(value, dict):
                    has_objects = True
                elif isinstance(value, list):
                    has_arrays = True
                else:
                    has_other = True
            mixed = (
                (has_objects and (has_arrays or has_other))
                or (has_arrays and has_other)
            )
            if mixed:
                diagnostic = NetworkmapStructureDiagnostic.OBJECT_VALUES_MIXED
            elif has_objects:
                diagnostic = NetworkmapStructureDiagnostic.OBJECT_VALUES_ALL_OBJECTS
            elif has_arrays:
                diagnostic = NetworkmapStructureDiagnostic.OBJECT_VALUES_ALL_ARRAYS
            else:
                diagnostic = NetworkmapStructureDiagnostic.OBJECT_VALUES_ALL_OTHER
    elif isinstance(document, list):
        if not document:
            diagnostic = NetworkmapStructureDiagnostic.ARRAY_EMPTY
        else:
            has_objects = False
            has_arrays = False
            has_other = False
            for value in document:
                if isinstance(value, dict):
                    has_objects = True
                elif isinstance(value, list):
                    has_arrays = True
                else:
                    has_other = True
            mixed = (
                (has_objects and (has_arrays or has_other))
                or (has_arrays and has_other)
            )
            if mixed:
                diagnostic = NetworkmapStructureDiagnostic.ARRAY_ITEMS_MIXED
            elif has_objects:
                diagnostic = NetworkmapStructureDiagnostic.ARRAY_ITEMS_ALL_OBJECTS
            elif has_arrays:
                diagnostic = NetworkmapStructureDiagnostic.ARRAY_ITEMS_ALL_ARRAYS
            else:
                diagnostic = NetworkmapStructureDiagnostic.ARRAY_ITEMS_ALL_OTHER
    else:
        diagnostic = NetworkmapStructureDiagnostic.TOP_LEVEL_OTHER
    return NetworkmapStructureResult(diagnostic)
