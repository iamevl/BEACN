"""Closed, non-persistent ASUS Networkmap wired-client compatibility results."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class NetworkmapWiredDiagnostic(str, Enum):
    NETWORKMAP_WIRED_SUPPORTED = "networkmap_wired_supported"
    NETWORKMAP_WIRED_SUPPORTED_WITH_UNKNOWN_FIELDS = (
        "networkmap_wired_supported_with_unknown_fields"
    )
    ARTIFACT_UNAVAILABLE = "artifact_unavailable"
    PERMISSION_DENIED = "permission_denied"
    MALFORMED = "malformed"
    UNEXPECTED_SCHEMA = "unexpected_schema"
    TOO_LARGE = "too_large"
    EMPTY = "empty"
    COMMAND_UNAVAILABLE = "command_unavailable"
    PROBE_FAILED = "probe_failed"
    TIMEOUT = "timeout"
    SFTP_UNAVAILABLE = "sftp_unavailable"
    AUTHENTICATION_FAILED = "authentication_failed"
    HOST_IDENTITY_CHANGED = "host_identity_changed"
    CONFIGURATION_INVALID = "configuration_invalid"
    READ_FAILED = "read_failed"


NETWORKMAP_WIRED_MESSAGES = {
    NetworkmapWiredDiagnostic.NETWORKMAP_WIRED_SUPPORTED: (
        "ASUS Networkmap wired-client compatibility confirmed; no client data was saved."
    ),
    NetworkmapWiredDiagnostic.NETWORKMAP_WIRED_SUPPORTED_WITH_UNKNOWN_FIELDS: (
        "ASUS Networkmap shape is recognized with unknown fields; no client data was saved."
    ),
    NetworkmapWiredDiagnostic.ARTIFACT_UNAVAILABLE: (
        "The ASUS Networkmap wired-client artifact was not available."
    ),
    NetworkmapWiredDiagnostic.PERMISSION_DENIED: (
        "The ASUS Networkmap wired-client artifact could not be read due to permission denial."
    ),
    NetworkmapWiredDiagnostic.MALFORMED: (
        "The ASUS Networkmap wired-client artifact was not valid JSON."
    ),
    NetworkmapWiredDiagnostic.UNEXPECTED_SCHEMA: (
        "The ASUS Networkmap wired-client artifact has an unexpected schema."
    ),
    NetworkmapWiredDiagnostic.TOO_LARGE: (
        "The ASUS Networkmap wired-client artifact exceeded its safety limit."
    ),
    NetworkmapWiredDiagnostic.EMPTY: (
        "The ASUS Networkmap wired-client artifact was empty."
    ),
    NetworkmapWiredDiagnostic.COMMAND_UNAVAILABLE: (
        "The ASUS device could not perform the bounded Networkmap read."
    ),
    NetworkmapWiredDiagnostic.PROBE_FAILED: (
        "The ASUS Networkmap format check failed safely."
    ),
    NetworkmapWiredDiagnostic.TIMEOUT: (
        "The ASUS Networkmap compatibility check timed out."
    ),
    NetworkmapWiredDiagnostic.SFTP_UNAVAILABLE: (
        "The ASUS device did not provide the required SFTP service."
    ),
    NetworkmapWiredDiagnostic.AUTHENTICATION_FAILED: (
        "ASUS Networkmap compatibility authentication failed."
    ),
    NetworkmapWiredDiagnostic.HOST_IDENTITY_CHANGED: (
        "ASUS Networkmap host identity verification failed."
    ),
    NetworkmapWiredDiagnostic.CONFIGURATION_INVALID: (
        "ASUS Networkmap compatibility source configuration is invalid."
    ),
    NetworkmapWiredDiagnostic.READ_FAILED: (
        "The ASUS Networkmap wired-client artifact could not be read safely."
    ),
}

# These are the field identifiers documented by the published Networkmap
# CLIENT_DETAIL_INFO_TABLE.  The serializer is model-specific/prebuilt on
# HND, so no undocumented JSON aliases are treated as known fields here.
APPROVED_NETWORKMAP_FIELDS = frozenset(
    {
        "ip_addr",
        "mac_addr",
        "user_define",
        "vendor_name",
        "device_name",
        "apple_model",
        "device_type",
        "vendorClass",
        "os_type",
        "ip6_addr",
        "ip6_prefix",
        "sdn_idx",
        "sdn_type",
        "vlan_id",
        "online",
        "type",
        "ipMethod",
        "opMode",
        "dhcp_flag",
        "device_flag",
        "wireless",
        "is_wireless",
        "conn_ts",
        "offline_time",
        "pap_mac",
        "is_re",
        "guest_network",
        "ssid",
        "txrate",
        "rxrate",
        "mac_src",
        "name_src",
        "vendor_src",
        "type_src",
        "online_src",
        "wireless_src",
        "rssi",
        "conn_time",
        "wireless_auth",
    }
)


class NetworkmapWiredProbeError(RuntimeError):
    """A closed diagnostic that never carries remote content."""

    def __init__(self, diagnostic: NetworkmapWiredDiagnostic):
        super().__init__(NETWORKMAP_WIRED_MESSAGES[diagnostic])
        self.diagnostic = diagnostic


@dataclass(frozen=True, slots=True)
class NetworkmapWiredResult:
    diagnostic: NetworkmapWiredDiagnostic
    approved_fields: tuple[str, ...] = ()
    unknown_fields: bool = False

    @property
    def message(self) -> str:
        return NETWORKMAP_WIRED_MESSAGES[self.diagnostic]

    def to_dict(self) -> dict[str, object]:
        return {
            "diagnostic": self.diagnostic.value,
            "message": self.message,
            "approved_fields": list(self.approved_fields),
            "unknown_fields": self.unknown_fields,
        }
