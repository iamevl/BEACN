"""Synthetic smartctl JSON fixtures for the Linux collector foundation."""


def ata_hdd():
    return {
        "device": {"type": "sat", "protocol": "ATA"},
        "model_name": "Synthetic ATA HDD",
        "serial_number": "SYNTHETIC-NONPRODUCTION-HDD",
        "firmware_version": "FIX-1",
        "rotation_rate": 7200,
        "user_capacity": {"bytes": 2_000_000_000_000},
        "ata_smart_data": {
            "smart_status": {"passed": True},
            "temperature": {"current": 35},
            "attributes": [
                {"name": "Reallocated_Sector_Ct", "raw": {"value": 0}},
                {"name": "Power_On_Hours", "raw": {"value": 1200}},
                {"name": "Current_Pending_Sector", "raw": {"value": 0}},
                {"name": "Offline_Uncorrectable", "raw": {"value": 0}},
            ],
        },
    }


def sata_ssd():
    value = ata_hdd()
    value["model_name"] = "Synthetic SATA SSD"
    value["serial_number"] = "SYNTHETIC-NONPRODUCTION-SSD"
    value["rotation_rate"] = 0
    value["ata_smart_data"]["attributes"].append(
        {"name": "Percent_Lifetime_Remain", "raw": {"value": 82}}
    )
    return value


def nvme():
    return {
        "device": {"type": "nvme", "protocol": "NVMe"},
        "model_name": "Synthetic NVMe",
        "serial_number": "SYNTHETIC-NONPRODUCTION-NVME",
        "firmware_version": "FIX-N1",
        "eui64": "SYNTH-EUI-001",
        "user_capacity": {"bytes": 1_000_000_000_000},
        "nvme_smart_health_information_log": {
            "critical_warning": 0,
            "temperature": 321,
            "percentage_used": 18,
            "power_on_hours": 400,
            "unsafe_shutdowns": 2,
            "media_errors": 0,
        },
    }


def unsupported_usb_bridge():
    return {
        "device": {"type": "sat", "protocol": "USB"},
        "model_name": "Synthetic USB Bridge",
        "user_capacity": {"bytes": 500_000_000_000},
    }


def malformed():
    return {"device": {"type": "sat", "protocol": "ATA"}, "ata_smart_data": []}
