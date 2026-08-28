"""Validated, collector-independent physical storage models."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any

HEALTH_STATES = {"healthy", "warning", "critical", "unknown"}
COLLECTION_STATES = {
    "success",
    "unsupported",
    "permission_denied",
    "failed",
    "stale",
}
PROTOCOLS = {"sata", "sas", "scsi", "nvme", "usb", "virtio", "unknown"}
MEDIA_TYPES = {"hdd", "ssd", "unknown"}
IDENTITY_KINDS = {"wwn", "eui", "nguid", "serial", "provisional"}
_OPAQUE_KEY = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


def _text(value: Any) -> str | None:
    if value is None:
        return None
    result = str(value).strip()
    return result or None


def _non_negative_int(value: Any, field_name: str) -> int | None:
    if value is None or value == "":
        return None
    try:
        result = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be an integer.") from exc
    if result < 0:
        raise ValueError(f"{field_name} must not be negative.")
    return result


def _percentage(value: Any, field_name: str) -> float | None:
    if value is None or value == "":
        return None
    try:
        result = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be numeric.") from exc
    if not 0 <= result <= 100:
        raise ValueError(f"{field_name} must be between 0 and 100.")
    return result


def _boolean(value: Any, field_name: str) -> bool:
    if isinstance(value, bool):
        return value
    if value in (0, 1):
        return bool(value)
    raise ValueError(f"{field_name} must be a boolean.")


def _temperature(value: Any) -> float | None:
    if value is None or value == "":
        return None
    try:
        result = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("temperature_c must be numeric.") from exc
    if not -100 <= result <= 200:
        raise ValueError("temperature_c is outside the supported range.")
    return result


def _timestamp(value: Any, field_name: str) -> str | None:
    value = _text(value)
    if value is None:
        return None
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field_name} must be an ISO-8601 timestamp.") from exc
    return value


def _identity_material(value: Any) -> str | None:
    value = _text(value)
    if value is None:
        return None
    return " ".join(value.lower().split())


def derive_identity(
    *,
    device_id: str,
    wwn: Any = None,
    eui: Any = None,
    nguid: Any = None,
    serial: Any = None,
    model: Any = None,
    protocol: Any = None,
    local_identity: Any = None,
) -> tuple[str, str]:
    """Return an opaque stable key using the reviewed identity precedence."""
    for kind, value in (("wwn", wwn), ("eui", eui), ("nguid", nguid)):
        material = _identity_material(value)
        if material:
            return hashlib.sha256(f"{kind}:{material}".encode()).hexdigest(), kind

    serial_material = _identity_material(serial)
    model_material = _identity_material(model)
    protocol_material = _identity_material(protocol) or "unknown"
    if serial_material and model_material:
        material = f"serial:{serial_material}|model:{model_material}|protocol:{protocol_material}"
        return hashlib.sha256(material.encode()).hexdigest(), "serial"

    local_material = _identity_material(local_identity)
    if not local_material:
        raise ValueError("A stable or explicitly provisional drive identity is required.")
    material = f"provisional:{device_id}:{local_material}"
    return hashlib.sha256(material.encode()).hexdigest(), "provisional"


@dataclass(frozen=True, slots=True)
class StorageDrive:
    """The normalized current snapshot for one physical drive."""

    id: str
    device_id: str
    identity_key: str
    identity_kind: str
    model: str | None = None
    firmware: str | None = None
    protocol: str = "unknown"
    media_type: str = "unknown"
    capacity_bytes: int | None = None
    current_path: str | None = None
    present: bool = True
    health_state: str = "unknown"
    health_reason_code: str = "no_health_data"
    health_reason: str = "Physical-drive health is not available."
    temperature_c: float | None = None
    power_on_hours: int | None = None
    wear_remaining_percent: float | None = None
    reallocated_sectors: int | None = None
    pending_sectors: int | None = None
    offline_uncorrectable: int | None = None
    media_errors: int | None = None
    unsafe_shutdowns: int | None = None
    smart_overall: str = "unknown"
    critical_warning: int | None = None
    smart_status: str = "unknown"
    serial: str | None = field(default=None, repr=False, compare=False)
    wwn: str | None = field(default=None, repr=False, compare=False)
    eui: str | None = field(default=None, repr=False, compare=False)
    nguid: str | None = field(default=None, repr=False, compare=False)
    last_collected_at: str | None = None
    last_seen_at: str | None = None

    def __post_init__(self):
        if not _text(self.id) or not _text(self.device_id):
            raise ValueError("Drive and device identifiers are required.")
        if not _OPAQUE_KEY.fullmatch(self.identity_key):
            raise ValueError("identity_key must be a non-empty opaque key.")
        if self.identity_kind not in IDENTITY_KINDS:
            raise ValueError("identity_kind is not supported.")
        if self.protocol not in PROTOCOLS:
            raise ValueError("protocol is not supported.")
        if self.media_type not in MEDIA_TYPES:
            raise ValueError("media_type is not supported.")
        if self.health_state not in HEALTH_STATES:
            raise ValueError("health_state is not supported.")
        if self.smart_overall not in {"passed", "failed", "unknown"}:
            raise ValueError("smart_overall is not supported.")
        if self.smart_status not in {"available", "unsupported", "permission_denied", "failed", "stale", "unknown"}:
            raise ValueError("smart_status is not supported.")
        if self.capacity_bytes is not None and self.capacity_bytes < 0:
            raise ValueError("capacity_bytes must not be negative.")
        for name in (
            "power_on_hours",
            "reallocated_sectors",
            "pending_sectors",
            "offline_uncorrectable",
            "media_errors",
            "unsafe_shutdowns",
            "critical_warning",
        ):
            value = getattr(self, name)
            if value is not None and value < 0:
                raise ValueError(f"{name} must not be negative.")
        if self.temperature_c is not None and not -100 <= self.temperature_c <= 200:
            raise ValueError("temperature_c is outside the supported range.")
        if self.wear_remaining_percent is not None and not 0 <= self.wear_remaining_percent <= 100:
            raise ValueError("wear_remaining_percent must be between 0 and 100.")
        _timestamp(self.last_collected_at, "last_collected_at")
        _timestamp(self.last_seen_at, "last_seen_at")

    @classmethod
    def from_mapping(cls, payload: Mapping[str, Any], *, device_id: str) -> StorageDrive:
        if not isinstance(payload, Mapping):
            raise TypeError("A normalized drive must be an object.")

        model = _text(payload.get("model"))
        protocol = _text(payload.get("protocol")) or "unknown"
        identity_key = _text(payload.get("identity_key"))
        identity_kind = _text(payload.get("identity_kind"))
        if not identity_key or not identity_kind:
            identity_key, identity_kind = derive_identity(
                device_id=device_id,
                wwn=payload.get("wwn"),
                eui=payload.get("eui"),
                nguid=payload.get("nguid"),
                serial=payload.get("serial"),
                model=model,
                protocol=protocol,
                local_identity=payload.get("local_identity") or payload.get("current_path"),
            )

        return cls(
            id=_text(payload.get("id")) or "",
            device_id=device_id,
            identity_key=identity_key,
            identity_kind=identity_kind,
            model=model,
            firmware=_text(payload.get("firmware")),
            protocol=protocol,
            media_type=_text(payload.get("media_type")) or "unknown",
            capacity_bytes=_non_negative_int(payload.get("capacity_bytes"), "capacity_bytes"),
            current_path=_text(payload.get("current_path")),
            present=_boolean(payload.get("present", True), "present"),
            health_state=_text(payload.get("health_state")) or "unknown",
            health_reason_code=_text(payload.get("health_reason_code")) or "no_health_data",
            health_reason=_text(payload.get("health_reason")) or "Physical-drive health is not available.",
            temperature_c=_temperature(payload.get("temperature_c")),
            power_on_hours=_non_negative_int(payload.get("power_on_hours"), "power_on_hours"),
            wear_remaining_percent=_percentage(payload.get("wear_remaining_percent"), "wear_remaining_percent"),
            reallocated_sectors=_non_negative_int(payload.get("reallocated_sectors"), "reallocated_sectors"),
            pending_sectors=_non_negative_int(payload.get("pending_sectors"), "pending_sectors"),
            offline_uncorrectable=_non_negative_int(payload.get("offline_uncorrectable"), "offline_uncorrectable"),
            media_errors=_non_negative_int(payload.get("media_errors"), "media_errors"),
            unsafe_shutdowns=_non_negative_int(payload.get("unsafe_shutdowns"), "unsafe_shutdowns"),
            smart_overall=_text(payload.get("smart_overall")) or "unknown",
            critical_warning=_non_negative_int(payload.get("critical_warning"), "critical_warning"),
            smart_status=_text(payload.get("smart_status")) or "unknown",
            serial=_text(payload.get("serial")),
            wwn=_text(payload.get("wwn")),
            eui=_text(payload.get("eui")),
            nguid=_text(payload.get("nguid")),
            last_collected_at=_timestamp(payload.get("last_collected_at"), "last_collected_at"),
            last_seen_at=_timestamp(payload.get("last_seen_at"), "last_seen_at"),
        )

    def to_dict(self, *, include_private: bool = False) -> dict[str, Any]:
        result = asdict(self)
        for key in ("serial", "wwn", "eui", "nguid"):
            result.pop(key, None)
        if include_private:
            result["diagnostic_identity"] = {
                key: getattr(self, key)
                for key in ("serial", "wwn", "eui", "nguid")
                if getattr(self, key)
            }
        return result


@dataclass(frozen=True, slots=True)
class StorageCollectionStatus:
    device_id: str
    status: str
    last_attempted_at: str | None = None
    last_successful_at: str | None = None
    reason_code: str | None = None
    reason: str | None = None
    collector_version: str | None = None

    def __post_init__(self):
        if not _text(self.device_id):
            raise ValueError("device_id is required.")
        if self.status not in COLLECTION_STATES:
            raise ValueError("Unsupported collection status.")
        _timestamp(self.last_attempted_at, "last_attempted_at")
        _timestamp(self.last_successful_at, "last_successful_at")

    @classmethod
    def from_mapping(cls, payload: Mapping[str, Any], *, device_id: str) -> StorageCollectionStatus:
        if not isinstance(payload, Mapping):
            raise TypeError("Collection status must be an object.")
        return cls(
            device_id=device_id,
            status=_text(payload.get("status")) or "failed",
            last_attempted_at=_timestamp(payload.get("last_attempted_at"), "last_attempted_at"),
            last_successful_at=_timestamp(payload.get("last_successful_at"), "last_successful_at"),
            reason_code=_text(payload.get("reason_code")),
            reason=_text(payload.get("reason")),
            collector_version=_text(payload.get("collector_version")),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
