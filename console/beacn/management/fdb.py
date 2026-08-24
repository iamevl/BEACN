"""Strict, transport-free normalization for bridge FDB snapshots."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, replace
from enum import Enum

from beacn.core.observation import normalize_mac

MAX_FDB_INPUT_BYTES = 256 * 1024
MAX_FDB_ENTRIES = 4096
MAX_LOCATION_LENGTH = 64


class FDBDiagnostic(str, Enum):
    """Closed, content-free Bridge FDB execution-path diagnostics."""

    PRIMARY_NONZERO_UNCLASSIFIED = "primary_nonzero_unclassified"
    FALLBACK_NONZERO = "fallback_nonzero"
    PRIMARY_PARSE_FAILED = "primary_parse_failed"
    FALLBACK_PARSE_FAILED = "fallback_parse_failed"
    PERSISTENCE_FAILED = "persistence_failed"
    TIMEOUT = "timeout"
    OUTPUT_TOO_LARGE = "output_too_large"
    AUTHENTICATION_FAILED = "authentication_failed"
    HOST_IDENTITY_CHANGED = "host_identity_changed"
    CONFIGURATION_INVALID = "configuration_invalid"
    COLLECTION_FAILED = "collection_failed"
    SUCCESS_PRIMARY = "success_primary"
    SUCCESS_FALLBACK = "success_fallback"


class FDBCompatibilityDiagnostic(str, Enum):
    """Closed, content-free plain FDB compatibility results."""

    PLAIN_SUPPORTED = "plain_supported"
    PLAIN_OUTPUT_INCOMPATIBLE = "plain_output_incompatible"
    PLAIN_NONZERO = "plain_nonzero"
    PROBE_TIMEOUT = "probe_timeout"
    PROBE_OUTPUT_TOO_LARGE = "probe_output_too_large"
    AUTHENTICATION_FAILED = "authentication_failed"
    HOST_IDENTITY_CHANGED = "host_identity_changed"
    CONFIGURATION_INVALID = "configuration_invalid"
    PROBE_FAILED = "probe_failed"


_FDB_CATEGORY_DIAGNOSTICS = {
    "timeout": FDBDiagnostic.TIMEOUT,
    "output_too_large": FDBDiagnostic.OUTPUT_TOO_LARGE,
    "authentication_failed": FDBDiagnostic.AUTHENTICATION_FAILED,
    "host_identity_changed": FDBDiagnostic.HOST_IDENTITY_CHANGED,
    "configuration_invalid": FDBDiagnostic.CONFIGURATION_INVALID,
    "collection_failed": FDBDiagnostic.COLLECTION_FAILED,
}


def fdb_diagnostic_for_category(category: str) -> FDBDiagnostic:
    """Map an existing sanitized failure category to a closed diagnostic."""
    return _FDB_CATEGORY_DIAGNOSTICS.get(
        category,
        FDBDiagnostic.COLLECTION_FAILED,
    )


_LOCATION = re.compile(r"^[A-Za-z0-9_.:@+-]{1,64}$")
_ENTRY_CLASSES = frozenset({"dynamic", "static", "permanent", "unknown"})
_JSON_KEYS = frozenset(
    {
        "mac",
        "lladdr",
        "dev",
        "master",
        "port",
        "vlan",
        "state",
        "flags",
    }
)
_FLAGS = frozenset({"local", "self", "router", "offload", "extern_learn"})
_CLASS_RANK = {"unknown": 0, "dynamic": 1, "static": 2, "permanent": 3}


class FDBParseError(ValueError):
    """A stable parser failure that never includes raw target output."""

    def __init__(self, category: str = "malformed_output"):
        super().__init__("Bridge FDB output is invalid.")
        self.category = category


@dataclass(frozen=True, slots=True)
class NormalizedFDBEntry:
    mac_address: str
    bridge_identifier: str | None = None
    interface_name: str | None = None
    port_identifier: str | None = None
    port_number: int | None = None
    vlan_id: int | None = None
    entry_class: str = "unknown"
    is_local: bool = False
    is_self: bool = False
    is_router: bool = False
    is_offloaded: bool = False
    is_external_learn: bool = False
    destination_class: str = "unicast"
    provenance: str = "iproute2_bridge_fdb"

    @property
    def canonical_identity(self) -> str:
        """Identity excludes mutable learning state but preserves FDB location."""
        return json.dumps(
            [
                self.mac_address,
                self.bridge_identifier,
                self.vlan_id,
                self.interface_name,
                self.port_identifier,
                self.port_number,
                self.is_local,
                self.is_self,
            ],
            separators=(",", ":"),
        )


def _bounded_text(output: str) -> str:
    if not isinstance(output, str):
        raise FDBParseError()
    if len(output.encode("utf-8")) > MAX_FDB_INPUT_BYTES:
        raise FDBParseError("output_limit")
    return output


def _location(value: object, *, required: bool = False) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, (str, int)):
        raise FDBParseError()
    normalized = str(value).strip()
    if not _LOCATION.fullmatch(normalized):
        raise FDBParseError()
    return normalized


def _vlan(value: object) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise FDBParseError()
    try:
        normalized = int(value)
    except (TypeError, ValueError) as exc:
        raise FDBParseError() from exc
    if str(normalized) != str(value).strip() or not 1 <= normalized <= 4094:
        raise FDBParseError()
    return normalized


def _port(value: object) -> tuple[str | None, int | None]:
    identifier = _location(value) if value is not None else None
    if identifier is None:
        return None, None
    number = int(identifier) if identifier.isdecimal() else None
    return identifier, number


def _destination_class(mac: str) -> str:
    octets = bytes.fromhex(mac.replace(":", ""))
    if octets == b"\xff" * 6:
        return "broadcast"
    if octets[0] & 1:
        return "multicast"
    return "unicast"


def _entry(
    *,
    mac: object,
    interface: object = None,
    bridge: object = None,
    port: object = None,
    vlan: object = None,
    entry_class: object = "unknown",
    flags: object = (),
) -> NormalizedFDBEntry:
    normalized_mac = normalize_mac(mac)
    if normalized_mac is None:
        raise FDBParseError()
    interface_name = _location(interface)
    bridge_identifier = _location(bridge)
    port_identifier, port_number = _port(port)
    if interface_name is None and bridge_identifier is None and port_identifier is None:
        raise FDBParseError()
    if not isinstance(entry_class, str):
        raise FDBParseError()
    normalized_class = entry_class.strip().lower() or "unknown"
    if normalized_class not in _ENTRY_CLASSES:
        normalized_class = "unknown"
    if not isinstance(flags, (list, tuple, set, frozenset)) or any(
        not isinstance(flag, str) for flag in flags
    ):
        raise FDBParseError()
    normalized_flags = {flag.strip().lower() for flag in flags}
    if not normalized_flags <= _FLAGS:
        raise FDBParseError()
    return NormalizedFDBEntry(
        mac_address=normalized_mac,
        bridge_identifier=bridge_identifier,
        interface_name=interface_name,
        port_identifier=port_identifier,
        port_number=port_number,
        vlan_id=_vlan(vlan),
        entry_class=normalized_class,
        is_local="local" in normalized_flags,
        is_self="self" in normalized_flags,
        is_router="router" in normalized_flags,
        is_offloaded="offload" in normalized_flags,
        is_external_learn="extern_learn" in normalized_flags,
        destination_class=_destination_class(normalized_mac),
    )


def _merge(entries: list[NormalizedFDBEntry]) -> tuple[NormalizedFDBEntry, ...]:
    if len(entries) > MAX_FDB_ENTRIES:
        raise FDBParseError("entry_limit")
    merged: dict[str, NormalizedFDBEntry] = {}
    for item in entries:
        previous = merged.get(item.canonical_identity)
        if previous is None:
            merged[item.canonical_identity] = item
            continue
        entry_class = max(
            (previous.entry_class, item.entry_class), key=_CLASS_RANK.__getitem__
        )
        merged[item.canonical_identity] = replace(
            previous,
            entry_class=entry_class,
            is_router=previous.is_router or item.is_router,
            is_offloaded=previous.is_offloaded or item.is_offloaded,
            is_external_learn=(previous.is_external_learn or item.is_external_learn),
        )
    return tuple(sorted(merged.values(), key=lambda item: item.canonical_identity))


def validate_normalized_fdb_entry(item: NormalizedFDBEntry) -> None:
    """Reject hand-built records that bypass parser normalization."""
    if not isinstance(item, NormalizedFDBEntry) or any(
        not isinstance(value, bool)
        for value in (
            item.is_local,
            item.is_self,
            item.is_router,
            item.is_offloaded,
            item.is_external_learn,
        )
    ):
        raise FDBParseError()
    flags = [
        flag
        for flag, enabled in (
            ("local", item.is_local),
            ("self", item.is_self),
            ("router", item.is_router),
            ("offload", item.is_offloaded),
            ("extern_learn", item.is_external_learn),
        )
        if enabled
    ]
    normalized = _entry(
        mac=item.mac_address,
        interface=item.interface_name,
        bridge=item.bridge_identifier,
        port=item.port_identifier,
        vlan=item.vlan_id,
        entry_class=item.entry_class,
        flags=flags,
    )
    if (
        normalized != item
        or normalized.port_number != item.port_number
        or item.provenance != "iproute2_bridge_fdb"
    ):
        raise FDBParseError()


def parse_bridge_fdb_json(output: str) -> tuple[NormalizedFDBEntry, ...]:
    """Parse a bounded synthetic iproute2 JSON FDB document."""
    try:
        document = json.loads(_bounded_text(output))
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise FDBParseError() from exc
    if not isinstance(document, list) or len(document) > MAX_FDB_ENTRIES:
        raise FDBParseError(
            "entry_limit" if isinstance(document, list) else "malformed_output"
        )
    entries = []
    for value in document:
        if not isinstance(value, dict) or not set(value) <= _JSON_KEYS:
            raise FDBParseError()
        if ("mac" in value) == ("lladdr" in value):
            raise FDBParseError()
        entries.append(
            _entry(
                mac=value.get("mac", value.get("lladdr")),
                interface=value.get("dev"),
                bridge=value.get("master"),
                port=value.get("port"),
                vlan=value.get("vlan"),
                entry_class=value.get("state", "unknown"),
                flags=value.get("flags", ()),
            )
        )
    return _merge(entries)


def parse_bridge_fdb_plain(output: str) -> tuple[NormalizedFDBEntry, ...]:
    """Parse only the documented bounded plain iproute2 FDB grammar."""
    entries = []
    for line in _bounded_text(output).splitlines():
        if not line.strip():
            continue
        tokens = line.split()
        if not tokens:
            continue
        values: dict[str, object] = {"mac": tokens.pop(0)}
        flags = []
        while tokens:
            token = tokens.pop(0).lower()
            if token in {"dev", "master", "port", "vlan"}:
                if not tokens:
                    raise FDBParseError()
                key = {
                    "dev": "interface",
                    "master": "bridge",
                    "port": "port",
                    "vlan": "vlan",
                }[token]
                if key in values:
                    raise FDBParseError()
                values[key] = tokens.pop(0)
            elif token in _ENTRY_CLASSES:
                if "entry_class" in values:
                    raise FDBParseError()
                values["entry_class"] = token
            elif token in _FLAGS:
                if token in flags:
                    raise FDBParseError()
                flags.append(token)
            else:
                raise FDBParseError()
        values["flags"] = flags
        entries.append(_entry(**values))
        if len(entries) > MAX_FDB_ENTRIES:
            raise FDBParseError("entry_limit")
    return _merge(entries)
