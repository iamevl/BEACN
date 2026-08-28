"""Safe Linux physical-drive and SMART collection foundation.

This module deliberately has no console, SSH, or generic command-execution
surface.  It discovers whole block devices from the local ``/sys/block``
namespace, derives the corresponding ``/dev`` path, and invokes a fixed
smartctl command only when the feature is explicitly enabled.
"""

from __future__ import annotations

import json
import os
import re
import selectors
import signal
import subprocess
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SYS_BLOCK_ROOT = Path("/sys/block")
DEV_ROOT = Path("/dev")
SMARTCTL_PATHS = (
    Path("/usr/sbin/smartctl"),
    Path("/usr/bin/smartctl"),
)
SMARTCTL_TIMEOUT_SECONDS = 8
SMARTCTL_MAX_OUTPUT_BYTES = 512 * 1024
COLLECTOR_VERSION = "linux-smart-foundation-1"

COLLECTION_SUCCESS = "success"
COLLECTION_UNSUPPORTED = "unsupported"
COLLECTION_PERMISSION_DENIED = "permission_denied"
COLLECTION_FAILED = "failed"
COLLECTION_STALE = "stale"

DRIVE_ERROR_UNSUPPORTED = "unsupported"
DRIVE_ERROR_PERMISSION_DENIED = "permission_denied"
DRIVE_ERROR_COLLECTOR_MISSING = "collector_missing"
DRIVE_ERROR_TIMEOUT = "timeout"
DRIVE_ERROR_MALFORMED = "malformed"
DRIVE_ERROR_FAILED = "failed"

_WHOLE_DEVICE_NAME = re.compile(
    r"^(?:hd[a-z]+|sd[a-z]+|vd[a-z]+|xvd[a-z]+|"
    r"nvme\d+n\d+|mmcblk\d+|nbd\d+)$"
)
_ATTRIBUTE_NAME = re.compile(r"[^a-z0-9]+")


@dataclass(frozen=True, slots=True)
class LocalBlockDevice:
    """A device path generated from a trusted local block-device name."""

    name: str
    path: Path
    validated: bool = False


@dataclass(frozen=True, slots=True)
class SmartctlExecution:
    """Bounded smartctl process output without retaining raw output in a payload."""

    returncode: int | None
    stdout: bytes = b""
    stderr: bytes = b""
    error_state: str | None = None
    error_reason: str | None = None


@dataclass(frozen=True, slots=True)
class DriveCollectionResult:
    state: str
    reason_code: str
    reason: str
    drive: dict[str, Any] | None = None


def _utc_timestamp(now: datetime | None = None) -> str:
    value = now or datetime.now(timezone.utc)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat(timespec="seconds")


def _safe_block_name(name: str) -> bool:
    return bool(_WHOLE_DEVICE_NAME.fullmatch(str(name)))


def _generated_device_path(name: str, dev_root: Path) -> Path | None:
    """Build a path only from a locally enumerated, allow-listed name."""
    if not _safe_block_name(name):
        return None
    root = Path(dev_root)
    path = root / name
    if path.parent != root or path.name != name:
        return None
    if not path.exists():
        return None
    return path


def discover_block_devices(
    *,
    sys_block_root: Path = SYS_BLOCK_ROOT,
    dev_root: Path = DEV_ROOT,
) -> list[LocalBlockDevice]:
    """Discover whole local block devices without accepting a caller path."""
    try:
        entries = sorted(Path(sys_block_root).iterdir(), key=lambda item: item.name)
    except OSError:
        return []

    devices = []
    for entry in entries:
        if not entry.is_dir():
            continue
        path = _generated_device_path(entry.name, Path(dev_root))
        if path is not None:
            devices.append(LocalBlockDevice(entry.name, path, validated=True))
    return devices


def find_smartctl(*, paths: tuple[Path, ...] = SMARTCTL_PATHS) -> Path | None:
    """Return an executable from fixed system paths only."""
    for path in paths:
        if path.is_file() and os.access(path, os.X_OK):
            return path
    return None


def smartctl_command(device: LocalBlockDevice, executable: Path) -> list[str]:
    """Return the complete fixed command contract used by the collector."""
    if not isinstance(device, LocalBlockDevice):
        raise TypeError("smartctl requires a locally generated block device.")
    if (
        not device.validated
        or not _safe_block_name(device.name)
        or device.path.name != device.name
        or device.path.parent != DEV_ROOT
    ):
        raise ValueError("smartctl device path is not locally generated.")
    if Path(executable) not in SMARTCTL_PATHS:
        raise ValueError("smartctl executable is not an approved fixed path.")
    return [
        str(executable),
        "--all",
        "--json=V",
        "--quiet=veryquiet",
        str(device.path),
    ]


def _stop_process(process: subprocess.Popen[bytes]) -> None:
    try:
        process.send_signal(signal.SIGKILL)
    except (OSError, ProcessLookupError):
        pass
    try:
        process.wait(timeout=1)
    except (OSError, subprocess.TimeoutExpired):
        pass
    for stream in (process.stdout, process.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _bounded_process_output(
    process: subprocess.Popen[bytes],
    *,
    timeout_seconds: float,
    max_output_bytes: int,
) -> SmartctlExecution:
    """Read both pipes with bounded memory and a hard wall-clock deadline."""
    selector = selectors.DefaultSelector()
    buffers: dict[int, bytearray] = {}
    streams: dict[int, Any] = {}
    stdout_fd = process.stdout.fileno() if process.stdout else None
    stderr_fd = process.stderr.fileno() if process.stderr else None
    deadline = time.monotonic() + max(0.1, float(timeout_seconds))

    for stream in (process.stdout, process.stderr):
        if stream is None:
            continue
        os.set_blocking(stream.fileno(), False)
        selector.register(stream, selectors.EVENT_READ)
        buffers[stream.fileno()] = bytearray()
        streams[stream.fileno()] = stream

    try:
        while streams:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _stop_process(process)
                return SmartctlExecution(
                    None,
                    error_state=DRIVE_ERROR_TIMEOUT,
                    error_reason="smartctl exceeded its execution timeout.",
                )

            events = selector.select(remaining)
            if not events:
                _stop_process(process)
                return SmartctlExecution(
                    None,
                    error_state=DRIVE_ERROR_TIMEOUT,
                    error_reason="smartctl exceeded its execution timeout.",
                )

            for key, _ in events:
                file_number = key.fd
                try:
                    chunk = os.read(file_number, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    streams.pop(file_number, None)
                    continue
                if len(buffers[file_number]) + len(chunk) > max_output_bytes:
                    _stop_process(process)
                    return SmartctlExecution(
                        None,
                        error_state=DRIVE_ERROR_MALFORMED,
                        error_reason="smartctl output exceeded the collector limit.",
                    )
                buffers[file_number].extend(chunk)

        remaining = max(0.01, deadline - time.monotonic())
        try:
            returncode = process.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _stop_process(process)
            return SmartctlExecution(
                None,
                error_state=DRIVE_ERROR_TIMEOUT,
                error_reason="smartctl exceeded its execution timeout.",
            )
        stdout = bytes(buffers.get(stdout_fd, b"")) if stdout_fd is not None else b""
        stderr = bytes(buffers.get(stderr_fd, b"")) if stderr_fd is not None else b""
        return SmartctlExecution(returncode, stdout, stderr)
    finally:
        selector.close()


def execute_smartctl(
    device: LocalBlockDevice,
    executable: Path,
    *,
    timeout_seconds: float = SMARTCTL_TIMEOUT_SECONDS,
    max_output_bytes: int = SMARTCTL_MAX_OUTPUT_BYTES,
) -> SmartctlExecution:
    """Execute the fixed command with no shell and bounded output."""
    try:
        process = subprocess.Popen(
            smartctl_command(device, executable),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            close_fds=True,
        )
    except FileNotFoundError:
        return SmartctlExecution(
            None,
            error_state=DRIVE_ERROR_COLLECTOR_MISSING,
            error_reason="smartctl is not installed at an approved path.",
        )
    except PermissionError:
        return SmartctlExecution(
            None,
            error_state=DRIVE_ERROR_PERMISSION_DENIED,
            error_reason="The agent lacks permission to execute smartctl.",
        )
    except OSError:
        return SmartctlExecution(
            None,
            error_state=DRIVE_ERROR_FAILED,
            error_reason="smartctl could not be started.",
        )

    return _bounded_process_output(
        process,
        timeout_seconds=timeout_seconds,
        max_output_bytes=max(1, int(max_output_bytes)),
    )


def _text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, Mapping):
        value = value.get("string") or value.get("id")
    if value is None:
        return None
    result = str(value).strip()
    return result or None


def _number(value: Any, field_name: str, *, integer: bool = True) -> int | float | None:
    if value is None or value == "":
        return None
    if isinstance(value, Mapping):
        value = value.get("value")
    try:
        result = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} is malformed.") from exc
    if integer:
        if not result.is_integer() or result < 0:
            raise ValueError(f"{field_name} is malformed.")
        return int(result)
    if result < 0:
        raise ValueError(f"{field_name} is malformed.")
    return result


def _attribute_values(document: Mapping[str, Any]) -> dict[str, int | float]:
    values: dict[str, int | float] = {}
    for attribute in (document.get("ata_smart_data") or {}).get("table") or (document.get("ata_smart_data") or {}).get("attributes") or []:
        if not isinstance(attribute, Mapping):
            raise TypeError("SMART attribute output is malformed.")
        name = _text(attribute.get("name"))
        if not name:
            continue
        raw = attribute.get("raw")
        value = raw.get("value") if isinstance(raw, Mapping) else raw
        if value is None:
            value = attribute.get("value")
        number = _number(value, name)
        if number is not None:
            values[_ATTRIBUTE_NAME.sub("", name.lower())] = number
    return values


def _first_attribute(values: Mapping[str, int | float], *names: str) -> int | float | None:
    for name in names:
        result = values.get(_ATTRIBUTE_NAME.sub("", name.lower()))
        if result is not None:
            return result
    return None


def _protocol(document: Mapping[str, Any], *, is_nvme: bool) -> str:
    if is_nvme:
        return "nvme"
    device = document.get("device") or {}
    value = str(device.get("protocol") or "").strip().lower()
    if value in {"ata", "sata"} or str(device.get("type") or "").lower() == "sat":
        return "sata"
    if value in {"sas", "scsi", "usb", "virtio"}:
        return value
    return "unknown"


def _media_type(document: Mapping[str, Any], protocol: str) -> str:
    if protocol == "nvme":
        return "ssd"
    rotation = document.get("rotation_rate")
    if isinstance(rotation, str) and "solid" in rotation.lower():
        return "ssd"
    if rotation is not None:
        number = _number(rotation, "rotation_rate")
        return "ssd" if number == 0 else "hdd"
    return "unknown"


def _temperature_c(value: Any, *, is_nvme: bool) -> float | None:
    temperature = _number(value, "temperature", integer=False)
    if temperature is None:
        return None
    if is_nvme and temperature > 200:
        temperature -= 273.15
    return round(float(temperature), 2)


def normalize_smartctl_json(
    document: Mapping[str, Any],
    device: LocalBlockDevice,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Normalize smartctl JSON into the Phase 1 drive contract."""
    if not isinstance(document, Mapping):
        raise TypeError("smartctl output must be a JSON object.")

    nvme_log = document.get("nvme_smart_health_information_log")
    ata_data = document.get("ata_smart_data")
    is_nvme = isinstance(nvme_log, Mapping)
    if not is_nvme and not isinstance(ata_data, Mapping):
        raise LookupError("SMART data is unsupported for this device.")

    protocol = _protocol(document, is_nvme=is_nvme)
    if protocol == "unknown":
        raise LookupError("The device protocol is unsupported.")

    device_info = document.get("device") or {}
    if not isinstance(device_info, Mapping):
        raise TypeError("smartctl device metadata is malformed.")

    timestamp = _utc_timestamp(now)
    if is_nvme:
        critical_warning = _number(nvme_log.get("critical_warning"), "critical_warning")
        percentage_used = _number(nvme_log.get("percentage_used"), "percentage_used", integer=False)
        wear_remaining = None if percentage_used is None else 100.0 - float(percentage_used)
        smart_overall = "failed" if critical_warning else "passed"
        temperature = _temperature_c(nvme_log.get("temperature"), is_nvme=True)
        power_on_hours = _number(nvme_log.get("power_on_hours"), "power_on_hours")
        unsafe_shutdowns = _number(nvme_log.get("unsafe_shutdowns"), "unsafe_shutdowns")
        media_errors = _number(nvme_log.get("media_errors"), "media_errors")
        reallocated = pending = offline_uncorrectable = None
    else:
        attributes = _attribute_values(document)
        smart_status = ata_data.get("smart_status") or {}
        passed = smart_status.get("passed")
        if not isinstance(passed, bool):
            raise ValueError("SMART overall status is malformed.")
        smart_overall = "passed" if passed else "failed"
        temperature_data = ata_data.get("temperature") or {}
        temperature = _temperature_c(
            temperature_data.get("current") if isinstance(temperature_data, Mapping) else temperature_data,
            is_nvme=False,
        )
        power_on_hours = _first_attribute(attributes, "Power_On_Hours")
        reallocated = _first_attribute(attributes, "Reallocated_Sector_Ct")
        pending = _first_attribute(attributes, "Current_Pending_Sector")
        offline_uncorrectable = _first_attribute(attributes, "Offline_Uncorrectable")
        media_errors = _first_attribute(
            attributes,
            "Reported_Uncorrect",
            "Media_Wearout_Errors",
        )
        unsafe_shutdowns = None
        critical_warning = None
        used = _first_attribute(
            attributes,
            "Percent_Lifetime_Used",
            "Percentage_Used",
        )
        remaining = _first_attribute(
            attributes,
            "Percent_Lifetime_Remain",
            "SSD_Life_Left",
        )
        if remaining is not None:
            wear_remaining = float(remaining)
        elif used is not None:
            wear_remaining = 100.0 - float(used)
        else:
            wear_remaining = None

    capacity = document.get("user_capacity") or {}
    capacity_bytes = _number(
        capacity.get("bytes") if isinstance(capacity, Mapping) else capacity,
        "capacity_bytes",
    )
    if wear_remaining is not None and not 0 <= wear_remaining <= 100:
        raise ValueError("wear_remaining_percent is malformed.")

    drive = {
        "model": _text(document.get("model_name")),
        "firmware": _text(document.get("firmware_version")),
        "protocol": protocol,
        "media_type": _media_type(document, protocol),
        "capacity_bytes": capacity_bytes,
        "current_path": str(device.path),
        "present": True,
        "smart_overall": smart_overall,
        "smart_status": "available",
        "temperature_c": temperature,
        "power_on_hours": power_on_hours,
        "wear_remaining_percent": wear_remaining,
        "reallocated_sectors": reallocated,
        "pending_sectors": pending,
        "offline_uncorrectable": offline_uncorrectable,
        "media_errors": media_errors,
        "unsafe_shutdowns": unsafe_shutdowns,
        "critical_warning": critical_warning,
        "serial": _text(document.get("serial_number")),
        "wwn": _text(document.get("wwn")),
        "eui": _text(document.get("eui64") or document.get("eui")),
        "nguid": _text(document.get("nguid")),
        "last_collected_at": timestamp,
        "last_seen_at": timestamp,
    }
    return drive


def collect_drive(
    device: LocalBlockDevice,
    *,
    executable: Path | None,
    now: datetime | None = None,
    runner: Callable[..., SmartctlExecution] = execute_smartctl,
) -> DriveCollectionResult:
    """Collect one generated device and return a public normalized result."""
    if executable is None:
        return DriveCollectionResult(
            DRIVE_ERROR_COLLECTOR_MISSING,
            DRIVE_ERROR_COLLECTOR_MISSING,
            "The smartctl collector is not installed.",
        )

    execution = runner(
        device,
        executable,
        timeout_seconds=SMARTCTL_TIMEOUT_SECONDS,
        max_output_bytes=SMARTCTL_MAX_OUTPUT_BYTES,
    )
    if execution.error_state:
        reason = execution.error_reason or "Physical-drive health collection failed."
        return DriveCollectionResult(
            execution.error_state,
            execution.error_state,
            reason,
        )
    stderr = execution.stderr.decode("utf-8", errors="replace").lower()
    if any(marker in stderr for marker in ("permission denied", "operation not permitted", "access denied")):
        return DriveCollectionResult(
            DRIVE_ERROR_PERMISSION_DENIED,
            DRIVE_ERROR_PERMISSION_DENIED,
            "The agent lacks permission to read physical-drive health.",
        )
    try:
        document = json.loads(execution.stdout.decode("utf-8"))
        drive = normalize_smartctl_json(document, device, now=now)
    except LookupError as exc:
        return DriveCollectionResult(
            DRIVE_ERROR_UNSUPPORTED,
            DRIVE_ERROR_UNSUPPORTED,
            str(exc),
        )
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        return DriveCollectionResult(
            DRIVE_ERROR_MALFORMED,
            DRIVE_ERROR_MALFORMED,
            str(exc),
        )
    return DriveCollectionResult("success", "no_known_issue", "SMART data collected.", drive)


def _collection_result(
    status: str,
    reason_code: str,
    reason: str,
    *,
    attempted_at: str,
    successful_at: str | None = None,
    drives: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "collection": {
            "status": status,
            "last_attempted_at": attempted_at,
            "last_successful_at": successful_at,
            "reason_code": reason_code,
            "reason": reason,
            "collector_version": COLLECTOR_VERSION,
        },
        "drives": drives or [],
    }


def storage_capabilities(
    config: Mapping[str, Any],
    *,
    smartctl_paths: tuple[Path, ...] = SMARTCTL_PATHS,
) -> list[str]:
    """Advertise only explicitly enabled and locally supportable capabilities."""
    capabilities = []
    if _enabled(config, "storage_inventory_enabled"):
        capabilities.append("storage_inventory")
    if (
        _enabled(config, "storage_inventory_enabled")
        and _enabled(config, "smart_health_enabled")
        and find_smartctl(paths=smartctl_paths) is not None
    ):
        capabilities.append("smart_health")
    return capabilities


def _enabled(config: Mapping[str, Any], key: str) -> bool:
    """Accept only JSON true for opt-in capability settings."""
    return config.get(key) is True


def storage_information(
    config: Mapping[str, Any],
    *,
    now: datetime | None = None,
    devices: list[LocalBlockDevice] | None = None,
    smartctl_paths: tuple[Path, ...] = SMARTCTL_PATHS,
    runner: Callable[..., SmartctlExecution] = execute_smartctl,
) -> dict[str, Any]:
    """Return the Phase 1-compatible storage envelope.

    The default configuration is disabled and returns without touching local
    block-device paths or invoking smartctl.
    """
    attempted_at = _utc_timestamp(now)
    inventory_enabled = _enabled(config, "storage_inventory_enabled")
    smart_enabled = _enabled(config, "smart_health_enabled")
    if not inventory_enabled:
        return _collection_result(
            COLLECTION_UNSUPPORTED,
            "collector_disabled",
            "Physical-drive collection is disabled for this agent.",
            attempted_at=attempted_at,
        )
    if not smart_enabled:
        return _collection_result(
            COLLECTION_UNSUPPORTED,
            "smart_health_disabled",
            "SMART health collection is disabled for this agent.",
            attempted_at=attempted_at,
        )

    executable = find_smartctl(paths=smartctl_paths)
    if executable is None:
        return _collection_result(
            COLLECTION_FAILED,
            DRIVE_ERROR_COLLECTOR_MISSING,
            "The smartctl collector is not installed.",
            attempted_at=attempted_at,
        )

    devices = discover_block_devices() if devices is None else list(devices)
    if not devices:
        return _collection_result(
            COLLECTION_SUCCESS,
            "no_drives",
            "No whole local block devices were discovered.",
            attempted_at=attempted_at,
            successful_at=attempted_at,
        )

    results = [
        collect_drive(device, executable=executable, now=now, runner=runner)
        for device in devices
    ]
    failures = [result for result in results if result.state != "success"]
    if failures:
        failure = failures[0]
        status = (
            COLLECTION_UNSUPPORTED
            if failure.state == DRIVE_ERROR_UNSUPPORTED
            else COLLECTION_PERMISSION_DENIED
            if failure.state == DRIVE_ERROR_PERMISSION_DENIED
            else COLLECTION_FAILED
        )
        return _collection_result(
            status,
            failure.reason_code,
            failure.reason,
            attempted_at=attempted_at,
        )

    drives = [result.drive for result in results if result.drive is not None]
    return _collection_result(
        COLLECTION_SUCCESS,
        "success",
        "SMART data collected for all discovered physical drives.",
        attempted_at=attempted_at,
        successful_at=attempted_at,
        drives=drives,
    )
