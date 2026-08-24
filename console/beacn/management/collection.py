"""Explicit capability-gated management evidence collection."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from beacn.core.observation import normalize_mac
from beacn.management import ManagementSource
from beacn.management.arl import (
    BroadcomARLDiagnostic,
    BroadcomARLParseError,
    validate_broadcom_arl_dump,
)
from beacn.management.connectivity import HostIdentity
from beacn.management.fdb import (
    FDBCompatibilityDiagnostic,
    FDBDiagnostic,
    FDBParseError,
    fdb_diagnostic_for_category,
    parse_bridge_fdb_json,
    parse_bridge_fdb_plain,
)
from beacn.management.networkmap import (
    NetworkmapWiredDiagnostic,
    NetworkmapWiredProbeError,
    NetworkmapWiredResult,
)
from beacn.management.networkmap_artifact import (
    NETWORKMAP_ARTIFACT_MESSAGES,
    NetworkmapArtifactDiagnostic,
    NetworkmapArtifactProbeError,
    NetworkmapArtifactResult,
)
from beacn.management.networkmap_file_access import (
    NETWORKMAP_FILE_ACCESS_MESSAGES,
    NetworkmapFileAccessDiagnostic,
    NetworkmapFileAccessProbeError,
    NetworkmapFileAccessResult,
)
from beacn.management.networkmap_structure import (
    NetworkmapStructureDiagnostic,
    NetworkmapStructureProbeError,
    NetworkmapStructureResult,
)
from beacn.security import CredentialKeyUnavailable

INTERFACE_INVENTORY = "interface_inventory"
BRIDGE_FDB = "bridge_fdb"
_INTERFACE_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_LINK_LINE = re.compile(
    r"^(?P<index>\d+):\s+(?P<name>[^:]+):\s+<(?P<flags>[^>]*)>"
    r".*?\bmtu\s+(?P<mtu>\d+).*?\bstate\s+(?P<state>\S+)",
)
_ADDRESS_LINE = re.compile(
    r"^(?P<index>\d+):\s+(?P<name>\S+)\s+"
    r"(?P<family>inet6?)\s+(?P<address>\S+)",
)


class CollectionError(RuntimeError):
    """Stable collection failure without raw output or credential material."""

    def __init__(
        self,
        category: str,
        message: str,
        diagnostic: FDBDiagnostic | None = None,
    ):
        super().__init__(message)
        self.category = category
        self.diagnostic = diagnostic


class FDBCompatibilityProbeError(RuntimeError):
    """Closed compatibility failure that cannot carry remote content."""

    def __init__(
        self,
        diagnostic: FDBCompatibilityDiagnostic | BroadcomARLDiagnostic,
        message: str,
    ):
        super().__init__(message)
        self.diagnostic = diagnostic


class NetworkmapCompatibilityProbeError(RuntimeError):
    """Closed ASUS Networkmap compatibility failure."""

    def __init__(self, diagnostic: NetworkmapWiredDiagnostic):
        super().__init__(
            {
                NetworkmapWiredDiagnostic.ARTIFACT_UNAVAILABLE: "The ASUS Networkmap wired-client artifact was not available.",
                NetworkmapWiredDiagnostic.PERMISSION_DENIED: "The ASUS Networkmap wired-client artifact could not be read due to permission denial.",
                NetworkmapWiredDiagnostic.MALFORMED: "The ASUS Networkmap wired-client artifact was not valid JSON.",
                NetworkmapWiredDiagnostic.UNEXPECTED_SCHEMA: "The ASUS Networkmap wired-client artifact has an unexpected schema.",
                NetworkmapWiredDiagnostic.TOO_LARGE: "The ASUS Networkmap wired-client artifact exceeded its safety limit.",
                NetworkmapWiredDiagnostic.EMPTY: "The ASUS Networkmap wired-client artifact was empty.",
                NetworkmapWiredDiagnostic.COMMAND_UNAVAILABLE: "The ASUS device could not perform the bounded Networkmap read.",
                NetworkmapWiredDiagnostic.PROBE_FAILED: "The ASUS Networkmap format check failed safely.",
                NetworkmapWiredDiagnostic.TIMEOUT: "The ASUS Networkmap compatibility check timed out.",
                NetworkmapWiredDiagnostic.SFTP_UNAVAILABLE: "The ASUS device did not provide the required SFTP service.",
                NetworkmapWiredDiagnostic.AUTHENTICATION_FAILED: "ASUS Networkmap compatibility authentication failed.",
                NetworkmapWiredDiagnostic.HOST_IDENTITY_CHANGED: "ASUS Networkmap host identity verification failed.",
                NetworkmapWiredDiagnostic.CONFIGURATION_INVALID: "ASUS Networkmap compatibility source configuration is invalid.",
                NetworkmapWiredDiagnostic.READ_FAILED: "The ASUS Networkmap wired-client artifact could not be read safely.",
            }[diagnostic]
        )
        self.diagnostic = diagnostic


class NetworkmapArtifactCompatibilityProbeError(RuntimeError):
    """Closed ASUS Networkmap artifact-existence failure."""

    def __init__(self, diagnostic: NetworkmapArtifactDiagnostic):
        super().__init__(NETWORKMAP_ARTIFACT_MESSAGES[diagnostic])
        self.diagnostic = diagnostic


class NetworkmapFileAccessCompatibilityProbeError(RuntimeError):
    """Closed ASUS Networkmap file-access failure."""

    def __init__(self, diagnostic: NetworkmapFileAccessDiagnostic):
        super().__init__(NETWORKMAP_FILE_ACCESS_MESSAGES[diagnostic])
        self.diagnostic = diagnostic


class NetworkmapStructureCompatibilityProbeError(RuntimeError):
    """Closed ASUS Networkmap structural-classification failure."""

    def __init__(self, diagnostic: NetworkmapStructureDiagnostic):
        super().__init__(
            {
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
            }[diagnostic]
        )
        self.diagnostic = diagnostic


@dataclass(frozen=True, slots=True)
class NormalizedInterface:
    interface_name: str
    interface_index: int | None = None
    mac_address: str | None = None
    admin_state: str | None = None
    operational_state: str | None = None
    mtu: int | None = None
    addresses: tuple[str, ...] = ()
    interface_kind: str | None = None
    provenance: str = "ssh_iproute2"


@dataclass(frozen=True, slots=True)
class CollectionResult:
    category: str
    message: str
    collected_at: str
    interfaces: tuple[object, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "category": self.category,
            "message": self.message,
            "collected_at": self.collected_at,
            "count": len(self.interfaces),
            "interfaces": [
                item.to_dict() if hasattr(item, "to_dict") else asdict(item)
                for item in self.interfaces
            ],
        }


@dataclass(frozen=True, slots=True)
class BridgeFDBCollectionResult:
    category: str
    message: str
    collected_at: str
    entries: tuple[object, ...]
    used_fallback: bool = False
    diagnostic: FDBDiagnostic = FDBDiagnostic.SUCCESS_PRIMARY

    def to_dict(self) -> dict[str, object]:
        macs = {item.mac_address for item in self.entries}
        interfaces = {
            item.interface_name for item in self.entries if item.interface_name
        }
        ports = {item.port_identifier for item in self.entries if item.port_identifier}
        vlans = {item.vlan_id for item in self.entries if item.vlan_id is not None}
        classes = {
            name: sum(item.entry_class == name for item in self.entries)
            for name in ("dynamic", "static", "permanent", "unknown")
        }
        return {
            "category": self.category,
            "message": self.message,
            "collected_at": self.collected_at,
            "total_entries": len(self.entries),
            "unique_mac_count": len(macs),
            "interface_count": len(interfaces),
            "port_count": len(ports),
            "vlan_count": len(vlans),
            "entry_classes": classes,
            "local_count": sum(item.is_local for item in self.entries),
            "fallback_used": self.used_fallback,
            "diagnostic": self.diagnostic.value,
        }


@dataclass(frozen=True, slots=True)
class BridgeFDBCompatibilityResult:
    diagnostic: FDBCompatibilityDiagnostic | BroadcomARLDiagnostic
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "diagnostic": self.diagnostic.value,
            "message": self.message,
        }


def _clean_name(value: str) -> str:
    name = str(value or "").strip().split("@", 1)[0]
    if not _INTERFACE_NAME.fullmatch(name):
        raise CollectionError(
            "malformed_output", "Interface inventory output is invalid."
        )
    return name


def parse_ip_interface_inventory(
    link_output: str,
    address_output: str,
) -> tuple[NormalizedInterface, ...]:
    """Normalize bounded `ip -o` output without retaining the raw text."""
    records: dict[str, dict[str, object]] = {}
    for line in str(link_output or "").splitlines():
        if not line.strip():
            continue
        match = _LINK_LINE.match(line.strip())
        if match is None:
            raise CollectionError(
                "malformed_output", "Interface inventory output is invalid."
            )
        name = _clean_name(match.group("name"))
        if name in records:
            raise CollectionError(
                "malformed_output", "Interface inventory output is invalid."
            )
        flags = {value.strip().upper() for value in match.group("flags").split(",")}
        remainder = line[match.end() :]
        link_match = re.search(
            r"\blink/(?P<kind>\S+)(?:\s+(?P<address>\S+))?", remainder
        )
        kind = link_match.group("kind").lower() if link_match else None
        mac = None
        if link_match and kind not in {"loopback", "none"}:
            mac = normalize_mac(link_match.group("address"))
        state = match.group("state").lower()
        records[name] = {
            "interface_name": name,
            "interface_index": int(match.group("index")),
            "mac_address": mac,
            "admin_state": "up" if "UP" in flags else "down",
            "operational_state": (
                "up"
                if "LOWER_UP" in flags
                else state
                if state != "unknown"
                else "unknown"
            ),
            "mtu": int(match.group("mtu")),
            "addresses": set(),
            "interface_kind": kind,
        }

    for line in str(address_output or "").splitlines():
        if not line.strip():
            continue
        match = _ADDRESS_LINE.match(line.strip())
        if match is None:
            raise CollectionError(
                "malformed_output", "Interface inventory output is invalid."
            )
        name = _clean_name(match.group("name"))
        try:
            address = str(ipaddress.ip_interface(match.group("address")))
        except ValueError as exc:
            raise CollectionError(
                "malformed_output", "Interface inventory output is invalid."
            ) from exc
        record = records.setdefault(
            name,
            {
                "interface_name": name,
                "interface_index": int(match.group("index")),
                "mac_address": None,
                "admin_state": None,
                "operational_state": None,
                "mtu": None,
                "addresses": set(),
                "interface_kind": None,
            },
        )
        record["addresses"].add(address)

    normalized = []
    if not records:
        raise CollectionError(
            "malformed_output", "Interface inventory output is invalid."
        )
    for record in records.values():
        record["addresses"] = tuple(
            sorted(
                record["addresses"],
                key=lambda value: (
                    ipaddress.ip_interface(value).version,
                    int(ipaddress.ip_interface(value).ip),
                    ipaddress.ip_interface(value).network.prefixlen,
                ),
            )
        )
        normalized.append(NormalizedInterface(**record))
    return tuple(
        sorted(
            normalized,
            key=lambda item: (
                item.interface_index is None,
                item.interface_index or 0,
                item.interface_name,
            ),
        )
    )


class ManagementCollectionService:
    def __init__(
        self,
        repository,
        *,
        ssh_collector,
        fdb_collector=None,
        broadcom_arl_probe=None,
        networkmap_wired_probe=None,
        networkmap_artifact_probe=None,
        networkmap_file_access_probe=None,
        networkmap_bounded_probe=None,
        networkmap_structure_probe=None,
    ):
        self._repository = repository
        self._ssh = ssh_collector
        self._fdb = fdb_collector
        self._arl = broadcom_arl_probe
        self._networkmap = networkmap_wired_probe
        self._networkmap_artifact = networkmap_artifact_probe
        self._networkmap_file_access = networkmap_file_access_probe
        self._networkmap_bounded = networkmap_bounded_probe
        self._networkmap_structure = networkmap_structure_probe

    def collect_interface_inventory(self, source: ManagementSource) -> CollectionResult:
        capabilities = dict(source.capabilities)
        if source.orphaned or not source.enabled:
            raise CollectionError(
                "source_disabled", "Management source is not eligible."
            )
        if not capabilities.get(INTERFACE_INVENTORY, False):
            raise CollectionError(
                "capability_disabled", "Interface inventory collection is not enabled."
            )
        if source.adapter_type != "ssh" or not source.credential_id:
            raise CollectionError(
                "configuration_invalid", "Interface inventory source is not configured."
            )

        try:
            presented = self._ssh.identity(source)
        except TimeoutError as exc:
            raise CollectionError(
                "timeout", "Interface inventory collection timed out."
            ) from exc
        except Exception as exc:
            raise CollectionError(
                "collection_failed", "Interface inventory collection failed safely."
            ) from exc
        expected = HostIdentity(
            source.ssh_host_key_algorithm or "",
            source.ssh_host_key_fingerprint or "",
        )
        if not source.ssh_trusted or presented != expected:
            raise CollectionError(
                "host_identity_changed", "SSH host identity verification failed."
            )

        credential = self._repository.get_credential(source.credential_id)
        if credential is None:
            raise CollectionError(
                "configuration_invalid", "Interface inventory source is not configured."
            )
        secrets = self._repository.decrypt_credential(source.credential_id)
        link_output, address_output = self._ssh.collect(
            source,
            secrets,
            credential.credential_type,
        )
        interfaces = parse_ip_interface_inventory(link_output, address_output)
        collected_at = datetime.now(timezone.utc).isoformat()
        persisted = self._repository.replace_interface_inventory(
            source,
            interfaces,
            collected_at=collected_at,
        )
        return CollectionResult(
            "collected",
            "Interface inventory collected.",
            collected_at,
            tuple(persisted),
        )

    def collect_bridge_fdb(self, source: ManagementSource) -> BridgeFDBCollectionResult:
        capabilities = dict(source.capabilities)
        if source.orphaned or not source.enabled:
            raise CollectionError(
                "source_disabled", "Management source is not eligible."
            )
        if not capabilities.get(BRIDGE_FDB, False):
            raise CollectionError(
                "capability_disabled", "Bridge FDB collection is not enabled."
            )
        if source.adapter_type != "ssh":
            raise CollectionError(
                "unsupported_adapter", "Bridge FDB source adapter is unsupported."
            )
        if not source.credential_id:
            raise CollectionError(
                "configuration_invalid", "Bridge FDB source is not configured."
            )
        if not self._repository.encryption_available:
            raise CredentialKeyUnavailable(
                "Management credential encryption is unavailable."
            )
        if self._fdb is None:
            raise CollectionError(
                "collection_unavailable", "Bridge FDB collection is unavailable."
            )

        try:
            presented = self._fdb.identity(source)
        except TimeoutError as exc:
            raise CollectionError(
                "timeout", "Bridge FDB collection timed out."
            ) from exc
        except Exception as exc:
            raise CollectionError(
                "collection_failed", "Bridge FDB collection failed safely."
            ) from exc
        expected = HostIdentity(
            source.ssh_host_key_algorithm or "",
            source.ssh_host_key_fingerprint or "",
        )
        if not source.ssh_trusted:
            raise CollectionError(
                "host_identity_untrusted", "SSH host identity is not trusted."
            )
        if presented != expected:
            raise CollectionError(
                "host_identity_changed", "SSH host identity verification failed."
            )

        credential = self._repository.get_credential(source.credential_id)
        if credential is None:
            raise CollectionError(
                "configuration_invalid", "Bridge FDB source is not configured."
            )
        secrets = self._repository.decrypt_credential(source.credential_id)
        attempted_at = datetime.now(timezone.utc).isoformat()
        try:
            output = self._fdb.collect(
                source,
                secrets,
                credential.credential_type,
            )
            try:
                if output.format == "json":
                    entries = parse_bridge_fdb_json(output.output)
                elif output.format == "plain":
                    entries = parse_bridge_fdb_plain(output.output)
                else:
                    raise CollectionError(
                        "collection_failed", "Bridge FDB collection failed safely."
                    )
            except FDBParseError as exc:
                category = (
                    "output_too_large"
                    if exc.category in {"output_limit", "entry_limit"}
                    else "malformed_output"
                )
                diagnostic = (
                    FDBDiagnostic.OUTPUT_TOO_LARGE
                    if category == "output_too_large"
                    else (
                        FDBDiagnostic.FALLBACK_PARSE_FAILED
                        if output.used_fallback
                        else FDBDiagnostic.PRIMARY_PARSE_FAILED
                    )
                )
                raise CollectionError(
                    category,
                    "Bridge FDB output could not be parsed.",
                    diagnostic,
                ) from exc
            collected_at = datetime.now(timezone.utc).isoformat()
            try:
                persisted = self._repository.replace_bridge_fdb(
                    source,
                    entries,
                    observed_at=collected_at,
                )
            except Exception as exc:
                raise CollectionError(
                    "collection_failed",
                    "Bridge FDB collection could not be saved.",
                    FDBDiagnostic.PERSISTENCE_FAILED,
                ) from exc
        except CollectionError as exc:
            diagnostic = exc.diagnostic or fdb_diagnostic_for_category(exc.category)
            self._repository.record_bridge_fdb_failure(
                source.id,
                diagnostic=diagnostic,
                observed_at=attempted_at,
            )
            raise
        diagnostic = (
            FDBDiagnostic.SUCCESS_FALLBACK
            if output.used_fallback
            else FDBDiagnostic.SUCCESS_PRIMARY
        )
        return BridgeFDBCollectionResult(
            "collected",
            "Bridge FDB collected.",
            collected_at,
            tuple(persisted),
            output.used_fallback,
            diagnostic,
        )

    def probe_bridge_fdb_compatibility(
        self,
        source: ManagementSource,
    ) -> BridgeFDBCompatibilityResult:
        """Probe the one fixed plain operation without persisting any result."""
        capabilities = dict(source.capabilities)
        if source.orphaned or not source.enabled:
            raise FDBCompatibilityProbeError(
                FDBCompatibilityDiagnostic.CONFIGURATION_INVALID,
                "Bridge FDB compatibility source is not eligible.",
            )
        if not capabilities.get(BRIDGE_FDB, False):
            raise FDBCompatibilityProbeError(
                FDBCompatibilityDiagnostic.CONFIGURATION_INVALID,
                "Bridge FDB compatibility is not enabled.",
            )
        if source.adapter_type != "ssh" or not source.credential_id:
            raise FDBCompatibilityProbeError(
                FDBCompatibilityDiagnostic.CONFIGURATION_INVALID,
                "Bridge FDB compatibility source is not configured.",
            )
        if not self._repository.encryption_available or self._fdb is None:
            raise FDBCompatibilityProbeError(
                FDBCompatibilityDiagnostic.CONFIGURATION_INVALID,
                "Bridge FDB compatibility source is not configured.",
            )

        try:
            presented = self._fdb.identity(source)
        except TimeoutError as exc:
            raise FDBCompatibilityProbeError(
                FDBCompatibilityDiagnostic.PROBE_TIMEOUT,
                "Bridge FDB compatibility check timed out.",
            ) from exc
        except Exception as exc:
            raise FDBCompatibilityProbeError(
                FDBCompatibilityDiagnostic.PROBE_FAILED,
                "Bridge FDB compatibility could not be established.",
            ) from exc
        expected = HostIdentity(
            source.ssh_host_key_algorithm or "",
            source.ssh_host_key_fingerprint or "",
        )
        if not source.ssh_trusted or presented != expected:
            raise FDBCompatibilityProbeError(
                FDBCompatibilityDiagnostic.HOST_IDENTITY_CHANGED,
                "Bridge FDB host identity verification failed.",
            )

        credential = self._repository.get_credential(source.credential_id)
        if credential is None:
            raise FDBCompatibilityProbeError(
                FDBCompatibilityDiagnostic.CONFIGURATION_INVALID,
                "Bridge FDB compatibility source is not configured.",
            )
        try:
            secrets = self._repository.decrypt_credential(source.credential_id)
        except Exception as exc:
            raise FDBCompatibilityProbeError(
                FDBCompatibilityDiagnostic.PROBE_FAILED,
                "Bridge FDB compatibility could not be established.",
            ) from exc

        try:
            output = self._fdb.probe_plain(
                source,
                secrets,
                credential.credential_type,
            )
        except FDBCompatibilityProbeError:
            raise
        except Exception as exc:
            raise FDBCompatibilityProbeError(
                FDBCompatibilityDiagnostic.PROBE_FAILED,
                "Bridge FDB compatibility could not be established.",
            ) from exc
        try:
            parse_bridge_fdb_plain(output)
        except FDBParseError:
            return BridgeFDBCompatibilityResult(
                FDBCompatibilityDiagnostic.PLAIN_OUTPUT_INCOMPATIBLE,
                "Bridge FDB is available, but its output is not compatible with BEACN.",
            )
        return BridgeFDBCompatibilityResult(
            FDBCompatibilityDiagnostic.PLAIN_SUPPORTED,
            "Bridge FDB compatibility confirmed.",
        )

    def probe_broadcom_arl_compatibility(
        self,
        source: ManagementSource,
    ) -> BridgeFDBCompatibilityResult:
        """Probe one fixed Broadcom ARL operation without persisting a result."""
        capabilities = dict(source.capabilities)
        if source.orphaned or not source.enabled:
            raise FDBCompatibilityProbeError(
                BroadcomARLDiagnostic.CONFIGURATION_INVALID,
                "Broadcom ARL compatibility source is not eligible.",
            )
        if not capabilities.get(BRIDGE_FDB, False):
            raise FDBCompatibilityProbeError(
                BroadcomARLDiagnostic.CONFIGURATION_INVALID,
                "Broadcom ARL compatibility is not enabled.",
            )
        if source.adapter_type != "ssh" or not source.credential_id:
            raise FDBCompatibilityProbeError(
                BroadcomARLDiagnostic.CONFIGURATION_INVALID,
                "Broadcom ARL compatibility source is not configured.",
            )
        if not self._repository.encryption_available or self._arl is None:
            raise FDBCompatibilityProbeError(
                BroadcomARLDiagnostic.CONFIGURATION_INVALID,
                "Broadcom ARL compatibility source is not configured.",
            )

        try:
            presented = self._arl.identity(source)
        except TimeoutError as exc:
            raise FDBCompatibilityProbeError(
                BroadcomARLDiagnostic.PROBE_TIMEOUT,
                "Broadcom ARL compatibility check timed out.",
            ) from exc
        except Exception as exc:
            raise FDBCompatibilityProbeError(
                BroadcomARLDiagnostic.PROBE_FAILED,
                "Broadcom ARL compatibility probe failed safely.",
            ) from exc
        expected = HostIdentity(
            source.ssh_host_key_algorithm or "",
            source.ssh_host_key_fingerprint or "",
        )
        if not source.ssh_trusted or presented != expected:
            raise FDBCompatibilityProbeError(
                BroadcomARLDiagnostic.HOST_IDENTITY_CHANGED,
                "Broadcom ARL host identity verification failed.",
            )

        credential = self._repository.get_credential(source.credential_id)
        if credential is None:
            raise FDBCompatibilityProbeError(
                BroadcomARLDiagnostic.CONFIGURATION_INVALID,
                "Broadcom ARL compatibility source is not configured.",
            )
        try:
            secrets = self._repository.decrypt_credential(source.credential_id)
        except Exception as exc:
            raise FDBCompatibilityProbeError(
                BroadcomARLDiagnostic.PROBE_FAILED,
                "Broadcom ARL compatibility probe failed safely.",
            ) from exc
        try:
            output = self._arl.probe(
                source,
                secrets,
                credential.credential_type,
            )
        except FDBCompatibilityProbeError:
            raise
        except Exception as exc:
            raise FDBCompatibilityProbeError(
                BroadcomARLDiagnostic.PROBE_FAILED,
                "Broadcom ARL compatibility probe failed safely.",
            ) from exc
        try:
            validate_broadcom_arl_dump(output)
        except BroadcomARLParseError:
            return BridgeFDBCompatibilityResult(
                BroadcomARLDiagnostic.BROADCOM_ARL_OUTPUT_INCOMPATIBLE,
                "Broadcom ARL is available, but its output is not compatible with BEACN.",
            )
        return BridgeFDBCompatibilityResult(
            BroadcomARLDiagnostic.BROADCOM_ARL_SUPPORTED,
            "Broadcom ARL compatibility confirmed.",
        )

    def probe_asus_networkmap_wired(
        self,
        source: ManagementSource,
    ) -> NetworkmapWiredResult:
        """Read one fixed ASUS artifact without persistence or topology effects."""
        capabilities = dict(source.capabilities)
        if source.orphaned or not source.enabled:
            raise NetworkmapCompatibilityProbeError(
                NetworkmapWiredDiagnostic.CONFIGURATION_INVALID
            )
        # Networkmap compatibility is an ASUS/Bridge-management action, but
        # it deliberately introduces no new collection capability.
        if not capabilities.get(BRIDGE_FDB, False):
            raise NetworkmapCompatibilityProbeError(
                NetworkmapWiredDiagnostic.CONFIGURATION_INVALID
            )
        if source.adapter_type != "ssh" or not source.credential_id:
            raise NetworkmapCompatibilityProbeError(
                NetworkmapWiredDiagnostic.CONFIGURATION_INVALID
            )
        if not self._repository.encryption_available or self._networkmap is None:
            raise NetworkmapCompatibilityProbeError(
                NetworkmapWiredDiagnostic.CONFIGURATION_INVALID
            )

        try:
            presented = self._networkmap.identity(source)
        except TimeoutError as exc:
            raise NetworkmapCompatibilityProbeError(
                NetworkmapWiredDiagnostic.TIMEOUT
            ) from exc
        except Exception as exc:
            raise NetworkmapCompatibilityProbeError(
                NetworkmapWiredDiagnostic.READ_FAILED
            ) from exc
        expected = HostIdentity(
            source.ssh_host_key_algorithm or "",
            source.ssh_host_key_fingerprint or "",
        )
        if not source.ssh_trusted or presented != expected:
            raise NetworkmapCompatibilityProbeError(
                NetworkmapWiredDiagnostic.HOST_IDENTITY_CHANGED
            )

        credential = self._repository.get_credential(source.credential_id)
        if credential is None:
            raise NetworkmapCompatibilityProbeError(
                NetworkmapWiredDiagnostic.CONFIGURATION_INVALID
            )
        try:
            secrets = self._repository.decrypt_credential(source.credential_id)
            result = self._networkmap.probe(
                source,
                secrets,
                credential.credential_type,
            )
        except NetworkmapWiredProbeError as exc:
            raise NetworkmapCompatibilityProbeError(exc.diagnostic) from exc
        except Exception as exc:
            raise NetworkmapCompatibilityProbeError(
                NetworkmapWiredDiagnostic.READ_FAILED
            ) from exc
        return result

    def probe_asus_networkmap_artifact(
        self,
        source: ManagementSource,
    ) -> NetworkmapArtifactResult:
        """Check one fixed ASUS artifact path without reading or persisting it."""
        if source.orphaned or not source.enabled:
            raise NetworkmapArtifactCompatibilityProbeError(
                NetworkmapArtifactDiagnostic.CONFIGURATION_INVALID
            )
        if source.adapter_type != "ssh" or not source.credential_id:
            raise NetworkmapArtifactCompatibilityProbeError(
                NetworkmapArtifactDiagnostic.CONFIGURATION_INVALID
            )
        if not self._repository.encryption_available or self._networkmap_artifact is None:
            raise NetworkmapArtifactCompatibilityProbeError(
                NetworkmapArtifactDiagnostic.CONFIGURATION_INVALID
            )

        try:
            presented = self._networkmap_artifact.identity(source)
        except TimeoutError as exc:
            raise NetworkmapArtifactCompatibilityProbeError(
                NetworkmapArtifactDiagnostic.TIMEOUT
            ) from exc
        except Exception as exc:
            raise NetworkmapArtifactCompatibilityProbeError(
                NetworkmapArtifactDiagnostic.PROBE_FAILED
            ) from exc
        expected = HostIdentity(
            source.ssh_host_key_algorithm or "",
            source.ssh_host_key_fingerprint or "",
        )
        if not source.ssh_trusted or presented != expected:
            raise NetworkmapArtifactCompatibilityProbeError(
                NetworkmapArtifactDiagnostic.HOST_IDENTITY_CHANGED
            )

        credential = self._repository.get_credential(source.credential_id)
        if credential is None:
            raise NetworkmapArtifactCompatibilityProbeError(
                NetworkmapArtifactDiagnostic.CONFIGURATION_INVALID
            )
        try:
            secrets = self._repository.decrypt_credential(source.credential_id)
            result = self._networkmap_artifact.probe(
                source,
                secrets,
                credential.credential_type,
            )
        except NetworkmapArtifactProbeError as exc:
            raise NetworkmapArtifactCompatibilityProbeError(exc.diagnostic) from exc
        except Exception as exc:
            raise NetworkmapArtifactCompatibilityProbeError(
                NetworkmapArtifactDiagnostic.PROBE_FAILED
            ) from exc
        return result

    def probe_asus_networkmap_wired_bounded(
        self,
        source: ManagementSource,
    ) -> NetworkmapWiredResult:
        """Read and classify one fixed ASUS artifact without persistence."""
        capabilities = dict(source.capabilities)
        if source.orphaned or not source.enabled:
            raise NetworkmapCompatibilityProbeError(
                NetworkmapWiredDiagnostic.CONFIGURATION_INVALID
            )
        if not capabilities.get(BRIDGE_FDB, False):
            raise NetworkmapCompatibilityProbeError(
                NetworkmapWiredDiagnostic.CONFIGURATION_INVALID
            )
        if source.adapter_type != "ssh" or not source.credential_id:
            raise NetworkmapCompatibilityProbeError(
                NetworkmapWiredDiagnostic.CONFIGURATION_INVALID
            )
        if not self._repository.encryption_available or self._networkmap_bounded is None:
            raise NetworkmapCompatibilityProbeError(
                NetworkmapWiredDiagnostic.CONFIGURATION_INVALID
            )

        try:
            presented = self._networkmap_bounded.identity(source)
        except TimeoutError as exc:
            raise NetworkmapCompatibilityProbeError(
                NetworkmapWiredDiagnostic.TIMEOUT
            ) from exc
        except Exception as exc:
            raise NetworkmapCompatibilityProbeError(
                NetworkmapWiredDiagnostic.READ_FAILED
            ) from exc
        expected = HostIdentity(
            source.ssh_host_key_algorithm or "",
            source.ssh_host_key_fingerprint or "",
        )
        if not source.ssh_trusted or presented != expected:
            raise NetworkmapCompatibilityProbeError(
                NetworkmapWiredDiagnostic.HOST_IDENTITY_CHANGED
            )

        credential = self._repository.get_credential(source.credential_id)
        if credential is None:
            raise NetworkmapCompatibilityProbeError(
                NetworkmapWiredDiagnostic.CONFIGURATION_INVALID
            )
        try:
            secrets = self._repository.decrypt_credential(source.credential_id)
            result = self._networkmap_bounded.probe(
                source,
                secrets,
                credential.credential_type,
            )
        except NetworkmapWiredProbeError as exc:
            raise NetworkmapCompatibilityProbeError(exc.diagnostic) from exc
        except Exception as exc:
            raise NetworkmapCompatibilityProbeError(
                NetworkmapWiredDiagnostic.READ_FAILED
            ) from exc
        return result

    def probe_asus_networkmap_file_access(
        self,
        source: ManagementSource,
    ) -> NetworkmapFileAccessResult:
        """Check fixed artifact type/read permission without reading it."""
        capabilities = dict(source.capabilities)
        if source.orphaned or not source.enabled:
            raise NetworkmapFileAccessCompatibilityProbeError(
                NetworkmapFileAccessDiagnostic.CONFIGURATION_INVALID
            )
        if not capabilities.get(BRIDGE_FDB, False):
            raise NetworkmapFileAccessCompatibilityProbeError(
                NetworkmapFileAccessDiagnostic.CONFIGURATION_INVALID
            )
        if source.adapter_type != "ssh" or not source.credential_id:
            raise NetworkmapFileAccessCompatibilityProbeError(
                NetworkmapFileAccessDiagnostic.CONFIGURATION_INVALID
            )
        if (
            not self._repository.encryption_available
            or self._networkmap_file_access is None
        ):
            raise NetworkmapFileAccessCompatibilityProbeError(
                NetworkmapFileAccessDiagnostic.CONFIGURATION_INVALID
            )

        try:
            presented = self._networkmap_file_access.identity(source)
        except TimeoutError as exc:
            raise NetworkmapFileAccessCompatibilityProbeError(
                NetworkmapFileAccessDiagnostic.TIMEOUT
            ) from exc
        except Exception as exc:
            raise NetworkmapFileAccessCompatibilityProbeError(
                NetworkmapFileAccessDiagnostic.METADATA_CHECK_FAILED
            ) from exc
        expected = HostIdentity(
            source.ssh_host_key_algorithm or "",
            source.ssh_host_key_fingerprint or "",
        )
        if not source.ssh_trusted or presented != expected:
            raise NetworkmapFileAccessCompatibilityProbeError(
                NetworkmapFileAccessDiagnostic.HOST_IDENTITY_CHANGED
            )

        credential = self._repository.get_credential(source.credential_id)
        if credential is None:
            raise NetworkmapFileAccessCompatibilityProbeError(
                NetworkmapFileAccessDiagnostic.CONFIGURATION_INVALID
            )
        try:
            secrets = self._repository.decrypt_credential(source.credential_id)
            result = self._networkmap_file_access.probe(
                source,
                secrets,
                credential.credential_type,
            )
        except NetworkmapFileAccessProbeError as exc:
            raise NetworkmapFileAccessCompatibilityProbeError(exc.diagnostic) from exc
        except Exception as exc:
            raise NetworkmapFileAccessCompatibilityProbeError(
                NetworkmapFileAccessDiagnostic.METADATA_CHECK_FAILED
            ) from exc
        return result

    def probe_asus_networkmap_wired_structure(
        self,
        source: ManagementSource,
    ) -> NetworkmapStructureResult:
        """Classify only Networkmap JSON container structure without persistence."""
        capabilities = dict(source.capabilities)
        if source.orphaned or not source.enabled:
            raise NetworkmapStructureCompatibilityProbeError(
                NetworkmapStructureDiagnostic.CONFIGURATION_INVALID
            )
        if not capabilities.get(BRIDGE_FDB, False):
            raise NetworkmapStructureCompatibilityProbeError(
                NetworkmapStructureDiagnostic.CONFIGURATION_INVALID
            )
        if source.adapter_type != "ssh" or not source.credential_id:
            raise NetworkmapStructureCompatibilityProbeError(
                NetworkmapStructureDiagnostic.CONFIGURATION_INVALID
            )
        if (
            not self._repository.encryption_available
            or self._networkmap_structure is None
        ):
            raise NetworkmapStructureCompatibilityProbeError(
                NetworkmapStructureDiagnostic.CONFIGURATION_INVALID
            )

        if not source.ssh_trusted:
            raise NetworkmapStructureCompatibilityProbeError(
                NetworkmapStructureDiagnostic.HOST_IDENTITY_CHANGED
            )

        credential = self._repository.get_credential(source.credential_id)
        if credential is None:
            raise NetworkmapStructureCompatibilityProbeError(
                NetworkmapStructureDiagnostic.CONFIGURATION_INVALID
            )
        try:
            secrets = self._repository.decrypt_credential(source.credential_id)
            result = self._networkmap_structure.probe(
                source,
                secrets,
                credential.credential_type,
            )
        except NetworkmapStructureProbeError as exc:
            raise NetworkmapStructureCompatibilityProbeError(exc.diagnostic) from exc
        except Exception as exc:
            raise NetworkmapStructureCompatibilityProbeError(
                NetworkmapStructureDiagnostic.PROBE_FAILED
            ) from exc
        return result
