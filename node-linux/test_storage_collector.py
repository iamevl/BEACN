import importlib
import json
import sys
import types
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import storage_collector as collector
from linux_storage_fixtures import (
    ata_hdd,
    malformed,
    nvme,
    sata_ssd,
    unsupported_usb_bridge,
)

NOW = datetime(2026, 8, 28, 12, 0, tzinfo=timezone.utc)


def device(name="sda"):
    return collector.LocalBlockDevice(name, Path("/dev") / name, validated=True)


def execution(payload, returncode=0):
    return collector.SmartctlExecution(
        returncode,
        stdout=json.dumps(payload).encode(),
    )


def runner_for(payload, *, state=None, stderr=b""):
    def runner(_device, _executable, **_kwargs):
        if state:
            return collector.SmartctlExecution(
                None,
                stderr=stderr,
                error_state=state,
                error_reason=f"synthetic {state}",
            )
        result = execution(payload)
        return collector.SmartctlExecution(
            result.returncode,
            result.stdout,
            stderr,
        )

    return runner


def fake_smartctl(tmp_path):
    path = tmp_path / "smartctl"
    path.write_text("synthetic", encoding="utf-8")
    path.chmod(0o755)
    return path


def fake_executable(tmp_path, source):
    path = tmp_path / "synthetic-command"
    path.write_text("#!/usr/bin/env python3\n" + source, encoding="utf-8")
    path.chmod(0o755)
    return path


def test_fixed_command_contract_has_no_shell_or_user_path():
    command = collector.smartctl_command(device(), Path("/usr/sbin/smartctl"))
    assert command == [
        "/usr/sbin/smartctl",
        "--all",
        "--json=V",
        "--quiet=veryquiet",
        "/dev/sda",
    ]
    with pytest.raises(ValueError):
        collector.smartctl_command(
            collector.LocalBlockDevice("sda", Path("/tmp/user-selected")),
            Path("/usr/sbin/smartctl"),
        )
    with pytest.raises(ValueError):
        collector.smartctl_command(
            collector.LocalBlockDevice("sda", Path("/dev/sda"), validated=True),
            Path("/tmp/user-selected-smartctl"),
        )
    with pytest.raises(ValueError):
        collector.smartctl_command(
            collector.LocalBlockDevice("sda", Path("/dev/sda")),
            Path("/usr/sbin/smartctl"),
        )


def test_device_discovery_only_builds_allow_listed_whole_device_paths(tmp_path):
    sys_block = tmp_path / "sys-block"
    dev_root = tmp_path / "dev"
    sys_block.mkdir()
    dev_root.mkdir()
    for name in ("sda", "nvme0n1", "sda1", "nvme0n1p1", "disk with spaces"):
        (sys_block / name).mkdir()
        if name in {"sda", "nvme0n1", "sda1", "nvme0n1p1"}:
            (dev_root / name).touch()

    devices = collector.discover_block_devices(
        sys_block_root=sys_block,
        dev_root=dev_root,
    )
    assert [(item.name, item.path.name) for item in devices] == [
        ("nvme0n1", "nvme0n1"),
        ("sda", "sda"),
    ]


def test_execution_enforces_timeout_and_output_limit(tmp_path, monkeypatch):
    timeout_command = fake_executable(tmp_path, "import time; time.sleep(2)\n")
    monkeypatch.setattr(collector, "SMARTCTL_PATHS", (timeout_command,))
    timed_out = collector.execute_smartctl(
        device(), timeout_command, timeout_seconds=0.1
    )
    assert timed_out.error_state == "timeout"

    noisy_command = fake_executable(
        tmp_path,
        "import sys; sys.stdout.write('x' * 2048)\n",
    )
    monkeypatch.setattr(collector, "SMARTCTL_PATHS", (noisy_command,))
    too_large = collector.execute_smartctl(
        device(), noisy_command, timeout_seconds=2, max_output_bytes=128
    )
    assert too_large.error_state == "malformed"


@pytest.mark.parametrize(
    ("payload", "protocol", "media_type"),
    (
        (ata_hdd(), "sata", "hdd"),
        (sata_ssd(), "sata", "ssd"),
        (nvme(), "nvme", "ssd"),
    ),
)
def test_normalizes_ata_ssd_and_nvme(payload, protocol, media_type):
    normalized = collector.normalize_smartctl_json(payload, device(), now=NOW)
    assert normalized["protocol"] == protocol
    assert normalized["media_type"] == media_type
    assert normalized["capacity_bytes"]
    assert normalized["last_collected_at"] == "2026-08-28T12:00:00+00:00"
    assert "raw" not in normalized


def test_nvme_temperature_and_wear_are_normalized():
    normalized = collector.normalize_smartctl_json(nvme(), device("nvme0n1"), now=NOW)
    assert normalized["temperature_c"] == 47.85
    assert normalized["wear_remaining_percent"] == 82.0
    assert normalized["unsafe_shutdowns"] == 2


def test_unsupported_usb_bridge_is_explicit():
    result = collector.collect_drive(
        device(),
        executable=Path("/usr/sbin/smartctl"),
        now=NOW,
        runner=runner_for(unsupported_usb_bridge()),
    )
    assert result.state == "unsupported"
    assert result.reason_code == "unsupported"
    assert result.drive is None


def test_permission_failure_is_explicit():
    result = collector.collect_drive(
        device(),
        executable=Path("/usr/sbin/smartctl"),
        now=NOW,
        runner=lambda *_args, **_kwargs: collector.SmartctlExecution(
            2,
            stderr=b"smartctl: Permission denied",
        ),
    )
    assert result.state == "permission_denied"
    assert result.reason_code == "permission_denied"


@pytest.mark.parametrize("state", ["permission_denied", "timeout", "malformed"])
def test_collection_failures_are_explicit(state):
    payload = malformed() if state == "malformed" else ata_hdd()
    runner = runner_for(payload, state=state)
    if state == "malformed":
        runner = lambda *_args, **_kwargs: collector.SmartctlExecution(
            0, stdout=b"{not-json"
        )
    result = collector.collect_drive(
        device(),
        executable=Path("/usr/sbin/smartctl"),
        now=NOW,
        runner=runner,
    )
    assert result.state == state
    assert result.reason_code == state


def test_collector_missing_does_not_execute():
    result = collector.collect_drive(device(), executable=None, now=NOW)
    assert result.state == "collector_missing"
    assert result.drive is None


def test_capabilities_are_explicit_and_opt_in(tmp_path):
    path = fake_smartctl(tmp_path)
    assert collector.storage_capabilities({}) == []
    assert collector.storage_capabilities(
        {"storage_inventory_enabled": "true", "smart_health_enabled": "true"},
        smartctl_paths=(path,),
    ) == []
    assert collector.storage_capabilities(
        {"storage_inventory_enabled": True, "smart_health_enabled": True},
        smartctl_paths=(path,),
    ) == ["storage_inventory", "smart_health"]
    assert collector.storage_capabilities(
        {"storage_inventory_enabled": True, "smart_health_enabled": True},
        smartctl_paths=(tmp_path / "missing",),
    ) == ["storage_inventory"]


def test_agent_status_adds_storage_envelope_without_changing_volumes():
    fake_psutil = types.ModuleType("psutil")
    fake_psutil.virtual_memory = lambda: types.SimpleNamespace(
        percent=20,
        total=100,
        available=80,
        used=20,
    )
    fake_psutil.boot_time = lambda: 0
    fake_psutil.cpu_percent = lambda **_kwargs: 5
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)
    sys.modules.pop("agent_service", None)
    try:
        agent_service = importlib.import_module("agent_service")
        monkeypatch.setattr(agent_service, "hardware_information", lambda: {"available": False})
        monkeypatch.setattr(agent_service, "identity_information", dict)
        monkeypatch.setattr(agent_service, "operating_system_information", dict)
        monkeypatch.setattr(agent_service, "processor_information", dict)
        monkeypatch.setattr(agent_service, "disk_information", lambda: [{"mountpoint": "/"}])
        monkeypatch.setattr(agent_service, "network_information", list)
        monkeypatch.setattr(agent_service, "iperf_status", lambda: {"available": False})
        payload = agent_service.status_payload()
    finally:
        sys.modules.pop("agent_service", None)
        monkeypatch.undo()
    assert "disks" in payload
    assert "storage" in payload
    assert payload["storage"]["collection"]["reason_code"] == "collector_disabled"
    assert "storage_inventory" not in payload["agent"]["capabilities"]
    assert "smart_health" not in payload["agent"]["capabilities"]


def test_disabled_storage_does_not_discover_or_execute():
    def fail_discovery():
        raise AssertionError("disabled collector must not discover devices")

    original = collector.discover_block_devices
    collector.discover_block_devices = fail_discovery
    try:
        result = collector.storage_information({}, now=NOW)
    finally:
        collector.discover_block_devices = original
    assert result["collection"]["status"] == "unsupported"
    assert result["collection"]["reason_code"] == "collector_disabled"
    assert result["drives"] == []


def test_successful_zero_drive_inventory_is_distinct(tmp_path):
    result = collector.storage_information(
        {"storage_inventory_enabled": True, "smart_health_enabled": True},
        now=NOW,
        devices=[],
        smartctl_paths=(fake_smartctl(tmp_path),),
    )
    assert result["collection"]["status"] == "success"
    assert result["collection"]["reason_code"] == "no_drives"
    assert result["drives"] == []


def test_successful_inventory_uses_phase_one_envelope(tmp_path):
    result = collector.storage_information(
        {"storage_inventory_enabled": True, "smart_health_enabled": True},
        now=NOW,
        devices=[device()],
        smartctl_paths=(fake_smartctl(tmp_path),),
        runner=runner_for(ata_hdd()),
    )
    assert result["collection"]["status"] == "success"
    assert result["drives"][0]["current_path"] == "/dev/sda"
    assert result["drives"][0]["smart_status"] == "available"
    assert "serial" in result["drives"][0]
