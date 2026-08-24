"""Closed, non-persistent ASUS Networkmap file-access results."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class NetworkmapFileAccessDiagnostic(str, Enum):
    REGULAR_FILE_WITH_READ_PERMISSION = "regular_file_with_read_permission"
    REGULAR_FILE_NOT_READABLE = "regular_file_not_readable"
    NOT_REGULAR_OR_UNAVAILABLE = "not_regular_or_unavailable"
    COMMAND_UNAVAILABLE = "command_unavailable"
    METADATA_CHECK_FAILED = "metadata_check_failed"
    TIMEOUT = "timeout"
    AUTHENTICATION_FAILED = "authentication_failed"
    HOST_IDENTITY_CHANGED = "host_identity_changed"
    CONFIGURATION_INVALID = "configuration_invalid"


NETWORKMAP_FILE_ACCESS_MESSAGES = {
    NetworkmapFileAccessDiagnostic.REGULAR_FILE_WITH_READ_PERMISSION: (
        "The ASUS Networkmap artifact is a regular file and is reported readable."
    ),
    NetworkmapFileAccessDiagnostic.REGULAR_FILE_NOT_READABLE: (
        "The ASUS Networkmap artifact is a regular file but is not reported readable."
    ),
    NetworkmapFileAccessDiagnostic.NOT_REGULAR_OR_UNAVAILABLE: (
        "The ASUS Networkmap artifact is not reported as a regular file."
    ),
    NetworkmapFileAccessDiagnostic.COMMAND_UNAVAILABLE: (
        "The ASUS device could not perform the safe file-access check."
    ),
    NetworkmapFileAccessDiagnostic.METADATA_CHECK_FAILED: (
        "The ASUS Networkmap file-access check failed safely."
    ),
    NetworkmapFileAccessDiagnostic.TIMEOUT: (
        "The ASUS Networkmap file-access check timed out."
    ),
    NetworkmapFileAccessDiagnostic.AUTHENTICATION_FAILED: (
        "ASUS Networkmap file-access authentication failed."
    ),
    NetworkmapFileAccessDiagnostic.HOST_IDENTITY_CHANGED: (
        "ASUS Networkmap file-access host identity verification failed."
    ),
    NetworkmapFileAccessDiagnostic.CONFIGURATION_INVALID: (
        "ASUS Networkmap file-access source configuration is invalid."
    ),
}


class NetworkmapFileAccessProbeError(RuntimeError):
    """A closed diagnostic that never carries remote output or exceptions."""

    def __init__(self, diagnostic: NetworkmapFileAccessDiagnostic):
        super().__init__(NETWORKMAP_FILE_ACCESS_MESSAGES[diagnostic])
        self.diagnostic = diagnostic


@dataclass(frozen=True, slots=True)
class NetworkmapFileAccessResult:
    diagnostic: NetworkmapFileAccessDiagnostic

    @property
    def message(self) -> str:
        return NETWORKMAP_FILE_ACCESS_MESSAGES[self.diagnostic]

    def to_dict(self) -> dict[str, str]:
        return {
            "diagnostic": self.diagnostic.value,
            "message": self.message,
        }
