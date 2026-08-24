"""Allowlisted SSH Bridge FDB collection with one classified fallback."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass

from beacn.management.collection import CollectionError, FDBCompatibilityProbeError
from beacn.management.connectivity import HostIdentity, SSHTransport, _fingerprint
from beacn.management.fdb import FDBCompatibilityDiagnostic, FDBDiagnostic

BRIDGE_FDB_JSON_COMMAND = "bridge -j fdb show"
BRIDGE_FDB_PLAIN_COMMAND = "bridge fdb show"
MAX_FDB_COMMAND_OUTPUT_BYTES = 256 * 1024

_JSON_UNSUPPORTED = (
    re.compile(r"(?:unknown|unrecognized|invalid) option[^\n]*['\"]?-j", re.IGNORECASE),
    re.compile(r"option[^\n]*['\"]?-j['\"]?[^\n]*not supported", re.IGNORECASE),
    re.compile(r"json output[^\n]*not supported", re.IGNORECASE),
)


@dataclass(frozen=True, slots=True)
class BridgeFDBOutput:
    output: str
    format: str
    used_fallback: bool = False


def _json_is_unsupported(stderr: str) -> bool:
    """Classify only known option-negotiation failures; never expose stderr."""
    value = stderr[:4096]
    if "permission denied" in value.casefold():
        return False
    return any(pattern.search(value) for pattern in _JSON_UNSUPPORTED)


class SSHBridgeFDBCollector:
    def __init__(self, *, transport=None, clock=time.monotonic):
        self._transport = transport or SSHTransport()
        self._clock = clock

    def identity(self, source) -> HostIdentity:
        return self._transport.identity(
            source.management_address,
            source.management_port or 22,
            source.connection_timeout_seconds,
        )

    def _read_channel(self, channel, deadline: float, budget: list[int]):
        stdout = bytearray()
        stderr = bytearray()
        while True:
            while channel.recv_ready():
                value = channel.recv(32768)
                stdout.extend(value)
                budget[0] += len(value)
                if budget[0] > MAX_FDB_COMMAND_OUTPUT_BYTES:
                    raise CollectionError(
                        "output_too_large", "Bridge FDB output exceeded its limit."
                    )
            while channel.recv_stderr_ready():
                value = channel.recv_stderr(32768)
                stderr.extend(value)
                budget[0] += len(value)
                if budget[0] > MAX_FDB_COMMAND_OUTPUT_BYTES:
                    raise CollectionError(
                        "output_too_large", "Bridge FDB output exceeded its limit."
                    )
            if channel.exit_status_ready() and not (
                channel.recv_ready() or channel.recv_stderr_ready()
            ):
                break
            if self._clock() >= deadline:
                raise CollectionError("timeout", "Bridge FDB collection timed out.")
            time.sleep(0.01)
        try:
            return (
                stdout.decode("utf-8"),
                stderr.decode("utf-8"),
                channel.recv_exit_status(),
            )
        except UnicodeDecodeError as exc:
            raise CollectionError(
                "malformed_output", "Bridge FDB output is invalid."
            ) from exc

    def _execute(self, transport, command: str, timeout: int, deadline, budget):
        remaining = deadline - self._clock()
        if remaining <= 0:
            raise CollectionError("timeout", "Bridge FDB collection timed out.")
        command_timeout = min(timeout, remaining)
        channel = transport.open_session(timeout=command_timeout)
        try:
            channel.settimeout(command_timeout)
            channel.exec_command(command)
            return self._read_channel(channel, deadline, budget)
        finally:
            channel.close()

    def collect(self, source, secrets, credential_type: str) -> BridgeFDBOutput:
        """Execute only the fixed JSON operation and its classified plain fallback."""
        paramiko = self._transport._paramiko()
        connection = transport = None
        timeout = source.connection_timeout_seconds
        deadline = self._clock() + timeout
        budget = [0]
        try:
            connection, transport, key = self._transport._open(
                source.management_address,
                source.management_port or 22,
                timeout,
            )
            expected = HostIdentity(
                source.ssh_host_key_algorithm or "",
                source.ssh_host_key_fingerprint or "",
            )
            if not source.ssh_trusted or _fingerprint(key) != expected:
                raise CollectionError(
                    "host_identity_changed", "SSH host identity verification failed."
                )

            username = secrets.get("username", "")
            if credential_type == "username_password":
                transport.auth_password(username, secrets.get("password", ""))
            elif credential_type == "ssh_private_key":
                private_key = self._transport._private_key(
                    paramiko,
                    secrets.get("private_key", ""),
                    secrets.get("passphrase"),
                )
                transport.auth_publickey(username, private_key)
            else:
                raise CollectionError(
                    "configuration_invalid", "SSH credential type is not supported."
                )
            if not transport.is_authenticated():
                raise CollectionError(
                    "authentication_failed", "Management authentication failed."
                )
            if _fingerprint(transport.get_remote_server_key()) != expected:
                raise CollectionError(
                    "host_identity_changed", "SSH host identity verification failed."
                )

            stdout, stderr, status = self._execute(
                transport, BRIDGE_FDB_JSON_COMMAND, timeout, deadline, budget
            )
            if status == 0:
                return BridgeFDBOutput(stdout, "json")
            if not _json_is_unsupported(stderr):
                raise CollectionError(
                    "command_failed",
                    "Bridge FDB collection failed before fallback was applicable.",
                    FDBDiagnostic.PRIMARY_NONZERO_UNCLASSIFIED,
                )
            if self._clock() >= deadline:
                raise CollectionError("timeout", "Bridge FDB collection timed out.")
            stdout, _stderr, status = self._execute(
                transport, BRIDGE_FDB_PLAIN_COMMAND, timeout, deadline, budget
            )
            if status != 0:
                raise CollectionError(
                    "command_failed",
                    "Bridge FDB JSON mode was unsupported; fallback was attempted and failed.",
                    FDBDiagnostic.FALLBACK_NONZERO,
                )
            return BridgeFDBOutput(stdout, "plain", used_fallback=True)
        except CollectionError:
            raise
        except paramiko.AuthenticationException as exc:
            raise CollectionError(
                "authentication_failed", "Management authentication failed."
            ) from exc
        except TimeoutError as exc:
            raise CollectionError(
                "timeout", "Bridge FDB collection timed out."
            ) from exc
        except (paramiko.SSHException, OSError) as exc:
            raise CollectionError(
                "collection_failed", "Bridge FDB collection failed safely."
            ) from exc
        finally:
            if transport is not None:
                transport.close()
            if connection is not None:
                connection.close()

    def probe_plain(self, source, secrets, credential_type: str) -> str:
        """Execute the fixed plain operation exactly once and return bounded stdout."""
        paramiko = self._transport._paramiko()
        connection = transport = None
        timeout = source.connection_timeout_seconds
        deadline = self._clock() + timeout
        budget = [0]
        try:
            connection, transport, key = self._transport._open(
                source.management_address,
                source.management_port or 22,
                timeout,
            )
            expected = HostIdentity(
                source.ssh_host_key_algorithm or "",
                source.ssh_host_key_fingerprint or "",
            )
            if not source.ssh_trusted or _fingerprint(key) != expected:
                raise FDBCompatibilityProbeError(
                    FDBCompatibilityDiagnostic.HOST_IDENTITY_CHANGED,
                    "Bridge FDB host identity verification failed.",
                )

            username = secrets.get("username", "")
            if credential_type == "username_password":
                transport.auth_password(username, secrets.get("password", ""))
            elif credential_type == "ssh_private_key":
                private_key = self._transport._private_key(
                    paramiko,
                    secrets.get("private_key", ""),
                    secrets.get("passphrase"),
                )
                transport.auth_publickey(username, private_key)
            else:
                raise FDBCompatibilityProbeError(
                    FDBCompatibilityDiagnostic.CONFIGURATION_INVALID,
                    "Bridge FDB compatibility source is not configured.",
                )
            if not transport.is_authenticated():
                raise FDBCompatibilityProbeError(
                    FDBCompatibilityDiagnostic.AUTHENTICATION_FAILED,
                    "Bridge FDB authentication failed.",
                )
            if _fingerprint(transport.get_remote_server_key()) != expected:
                raise FDBCompatibilityProbeError(
                    FDBCompatibilityDiagnostic.HOST_IDENTITY_CHANGED,
                    "Bridge FDB host identity verification failed.",
                )

            try:
                stdout, _stderr, status = self._execute(
                    transport,
                    BRIDGE_FDB_PLAIN_COMMAND,
                    timeout,
                    deadline,
                    budget,
                )
            except CollectionError as exc:
                diagnostic = {
                    "timeout": FDBCompatibilityDiagnostic.PROBE_TIMEOUT,
                    "output_too_large": (
                        FDBCompatibilityDiagnostic.PROBE_OUTPUT_TOO_LARGE
                    ),
                    "malformed_output": (
                        FDBCompatibilityDiagnostic.PLAIN_OUTPUT_INCOMPATIBLE
                    ),
                }.get(exc.category, FDBCompatibilityDiagnostic.PROBE_FAILED)
                message = {
                    FDBCompatibilityDiagnostic.PROBE_TIMEOUT: (
                        "Bridge FDB compatibility check timed out."
                    ),
                    FDBCompatibilityDiagnostic.PROBE_OUTPUT_TOO_LARGE: (
                        "Bridge FDB compatibility output exceeded its safety limit."
                    ),
                    FDBCompatibilityDiagnostic.PLAIN_OUTPUT_INCOMPATIBLE: (
                        "Bridge FDB is available, but its output is not compatible with BEACN."
                    ),
                }.get(
                    diagnostic,
                    "Bridge FDB compatibility could not be established.",
                )
                raise FDBCompatibilityProbeError(diagnostic, message) from exc
            if status != 0:
                raise FDBCompatibilityProbeError(
                    FDBCompatibilityDiagnostic.PLAIN_NONZERO,
                    "Plain Bridge FDB compatibility could not be established.",
                )
            return stdout
        except FDBCompatibilityProbeError:
            raise
        except paramiko.AuthenticationException as exc:
            raise FDBCompatibilityProbeError(
                FDBCompatibilityDiagnostic.AUTHENTICATION_FAILED,
                "Bridge FDB authentication failed.",
            ) from exc
        except TimeoutError as exc:
            raise FDBCompatibilityProbeError(
                FDBCompatibilityDiagnostic.PROBE_TIMEOUT,
                "Bridge FDB compatibility check timed out.",
            ) from exc
        except (paramiko.SSHException, OSError) as exc:
            raise FDBCompatibilityProbeError(
                FDBCompatibilityDiagnostic.PROBE_FAILED,
                "Bridge FDB compatibility could not be established.",
            ) from exc
        finally:
            if transport is not None:
                transport.close()
            if connection is not None:
                connection.close()
