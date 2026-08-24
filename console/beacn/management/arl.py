"""Strict, content-free validation for Broadcom HND ARL dump output."""

from __future__ import annotations

import re
from enum import Enum

from beacn.core.observation import normalize_mac

MAX_BROADCOM_ARL_INPUT_BYTES = 256 * 1024
MAX_BROADCOM_ARL_ENTRIES = 4096


class BroadcomARLDiagnostic(str, Enum):
    """Closed, remote-content-free Broadcom ARL probe results."""

    BROADCOM_ARL_SUPPORTED = "broadcom_arl_supported"
    BROADCOM_ARL_OUTPUT_INCOMPATIBLE = "broadcom_arl_output_incompatible"
    BROADCOM_ARL_NONZERO = "broadcom_arl_nonzero"
    PROBE_TIMEOUT = "probe_timeout"
    PROBE_OUTPUT_TOO_LARGE = "probe_output_too_large"
    AUTHENTICATION_FAILED = "authentication_failed"
    HOST_IDENTITY_CHANGED = "host_identity_changed"
    CONFIGURATION_INVALID = "configuration_invalid"
    PROBE_FAILED = "probe_failed"


class BroadcomARLParseError(ValueError):
    """Stable parser failure that cannot carry target output."""

    def __init__(self):
        super().__init__("Broadcom ARL output is incompatible.")


_ENTRY_HEADER = re.compile(r"^Found Entry in [A-Za-z0-9_. -]{1,64} Switch:$")
_MAC_VLAN = re.compile(
    r"^MAC:\s*(?P<mac>[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5});\s*"
    r"VLAN ID:\s*(?P<vlan>[0-9]{1,4})$"
)
_DATA = re.compile(
    r"^Data\(15:Valid,14:Static,13:Age,Prio\(12-10\),8-0:Port/Pmap\):\s*"
    r"0x(?P<data>[0-9A-Fa-f]{1,4})$"
)


def validate_broadcom_arl_dump(output: str) -> None:
    """Validate documented ``ethswctl arldump`` records without retaining them.

    Accepted records are the documented MAC/VLAN line followed by the 16-bit
    Valid/Static/Age/Priority/Port-or-port-map word. A documented switch header
    may precede each record. Unknown lines, invalid entries, and empty output
    fail closed.
    """
    if not isinstance(output, str):
        raise BroadcomARLParseError()
    try:
        encoded_size = len(output.encode("utf-8"))
    except UnicodeError as exc:
        raise BroadcomARLParseError() from exc
    if encoded_size > MAX_BROADCOM_ARL_INPUT_BYTES:
        raise BroadcomARLParseError()

    lines = [line.strip() for line in output.splitlines() if line.strip()]
    index = 0
    entries = 0
    while index < len(lines):
        if _ENTRY_HEADER.fullmatch(lines[index]):
            index += 1
        if index + 1 >= len(lines):
            raise BroadcomARLParseError()
        identity = _MAC_VLAN.fullmatch(lines[index])
        data_match = _DATA.fullmatch(lines[index + 1])
        if identity is None or data_match is None:
            raise BroadcomARLParseError()
        if normalize_mac(identity.group("mac")) is None:
            raise BroadcomARLParseError()
        vlan = int(identity.group("vlan"))
        data = int(data_match.group("data"), 16)
        if vlan > 4095 or data > 0xFFFF or not data & 0x8000:
            raise BroadcomARLParseError()
        # Bits 14/13 are the documented static/age state; bits 12-10 are
        # priority; bits 8-0 are the physical port or multicast port map.
        _static = bool(data & 0x4000)
        _age = bool(data & 0x2000)
        _priority = (data >> 10) & 0x7
        _port_or_map = data & 0x1FF
        entries += 1
        if entries > MAX_BROADCOM_ARL_ENTRIES:
            raise BroadcomARLParseError()
        index += 2
    if entries == 0:
        raise BroadcomARLParseError()
