"""Closed, non-persistent ASUS Networkmap artifact-existence results."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class NetworkmapArtifactDiagnostic(str, Enum):
    ARTIFACT_PRESENT = "artifact_present"
    ARTIFACT_ABSENT = "artifact_absent"
    COMMAND_UNAVAILABLE = "command_unavailable"
    TIMEOUT = "timeout"
    AUTHENTICATION_FAILED = "authentication_failed"
    HOST_IDENTITY_CHANGED = "host_identity_changed"
    CONFIGURATION_INVALID = "configuration_invalid"
    PROBE_FAILED = "probe_failed"


NETWORKMAP_ARTIFACT_MESSAGES = {
    NetworkmapArtifactDiagnostic.ARTIFACT_PRESENT: (
        "The ASUS wired-client Networkmap artifact is present."
    ),
    NetworkmapArtifactDiagnostic.ARTIFACT_ABSENT: (
        "The ASUS wired-client Networkmap artifact is not present."
    ),
    NetworkmapArtifactDiagnostic.COMMAND_UNAVAILABLE: (
        "The ASUS device could not perform the safe artifact check."
    ),
    NetworkmapArtifactDiagnostic.TIMEOUT: (
        "The ASUS Networkmap artifact check timed out."
    ),
    NetworkmapArtifactDiagnostic.AUTHENTICATION_FAILED: (
        "ASUS Networkmap artifact-check authentication failed."
    ),
    NetworkmapArtifactDiagnostic.HOST_IDENTITY_CHANGED: (
        "ASUS Networkmap artifact-check host identity verification failed."
    ),
    NetworkmapArtifactDiagnostic.CONFIGURATION_INVALID: (
        "ASUS Networkmap artifact-check source configuration is invalid."
    ),
    NetworkmapArtifactDiagnostic.PROBE_FAILED: (
        "The ASUS Networkmap artifact check failed safely."
    ),
}


class NetworkmapArtifactProbeError(RuntimeError):
    """A closed diagnostic that never carries remote output or exceptions."""

    def __init__(self, diagnostic: NetworkmapArtifactDiagnostic):
        super().__init__(NETWORKMAP_ARTIFACT_MESSAGES[diagnostic])
        self.diagnostic = diagnostic


@dataclass(frozen=True, slots=True)
class NetworkmapArtifactResult:
    diagnostic: NetworkmapArtifactDiagnostic

    @property
    def message(self) -> str:
        return NETWORKMAP_ARTIFACT_MESSAGES[self.diagnostic]

    def to_dict(self) -> dict[str, str]:
        return {
            "diagnostic": self.diagnostic.value,
            "message": self.message,
        }
