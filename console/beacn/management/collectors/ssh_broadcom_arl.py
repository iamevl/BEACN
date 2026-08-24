"""One-operation Broadcom HND ARL compatibility probe."""

from __future__ import annotations

from beacn.management.arl import BroadcomARLDiagnostic
from beacn.management.collection import CollectionError, FDBCompatibilityProbeError
from beacn.management.connectivity import HostIdentity, _fingerprint

from .ssh_fdb import SSHBridgeFDBCollector

BROADCOM_ARL_EXECUTABLE = "/bin/ethswctl"
BROADCOM_ARL_ARGUMENTS = ("-c", "arldump")
BROADCOM_ARL_COMMAND = "/bin/ethswctl -c arldump"


class SSHBroadcomARLProbe(SSHBridgeFDBCollector):
    """Reuse bounded SSH execution while exposing one fixed ARL operation."""

    def probe(self, source, secrets, credential_type: str) -> str:
        """Execute only the fixed Broadcom ARL dump operation, exactly once."""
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
                    BroadcomARLDiagnostic.HOST_IDENTITY_CHANGED,
                    "Broadcom ARL host identity verification failed.",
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
                    BroadcomARLDiagnostic.CONFIGURATION_INVALID,
                    "Broadcom ARL compatibility source is not configured.",
                )
            if not transport.is_authenticated():
                raise FDBCompatibilityProbeError(
                    BroadcomARLDiagnostic.AUTHENTICATION_FAILED,
                    "Broadcom ARL authentication failed.",
                )
            if _fingerprint(transport.get_remote_server_key()) != expected:
                raise FDBCompatibilityProbeError(
                    BroadcomARLDiagnostic.HOST_IDENTITY_CHANGED,
                    "Broadcom ARL host identity verification failed.",
                )

            try:
                stdout, _stderr, status = self._execute(
                    transport,
                    BROADCOM_ARL_COMMAND,
                    timeout,
                    deadline,
                    budget,
                )
            except CollectionError as exc:
                diagnostic = {
                    "timeout": BroadcomARLDiagnostic.PROBE_TIMEOUT,
                    "output_too_large": BroadcomARLDiagnostic.PROBE_OUTPUT_TOO_LARGE,
                }.get(exc.category, BroadcomARLDiagnostic.PROBE_FAILED)
                message = {
                    BroadcomARLDiagnostic.PROBE_TIMEOUT: (
                        "Broadcom ARL compatibility check timed out."
                    ),
                    BroadcomARLDiagnostic.PROBE_OUTPUT_TOO_LARGE: (
                        "Broadcom ARL compatibility output exceeded its safety limit."
                    ),
                }.get(
                    diagnostic,
                    "Broadcom ARL compatibility probe failed safely.",
                )
                raise FDBCompatibilityProbeError(diagnostic, message) from exc
            if status != 0:
                raise FDBCompatibilityProbeError(
                    BroadcomARLDiagnostic.BROADCOM_ARL_NONZERO,
                    "Broadcom ARL command was not accepted by this device.",
                )
            return stdout
        except FDBCompatibilityProbeError:
            raise
        except paramiko.AuthenticationException as exc:
            raise FDBCompatibilityProbeError(
                BroadcomARLDiagnostic.AUTHENTICATION_FAILED,
                "Broadcom ARL authentication failed.",
            ) from exc
        except TimeoutError as exc:
            raise FDBCompatibilityProbeError(
                BroadcomARLDiagnostic.PROBE_TIMEOUT,
                "Broadcom ARL compatibility check timed out.",
            ) from exc
        except (paramiko.SSHException, OSError) as exc:
            raise FDBCompatibilityProbeError(
                BroadcomARLDiagnostic.PROBE_FAILED,
                "Broadcom ARL compatibility probe failed safely.",
            ) from exc
        finally:
            if transport is not None:
                transport.close()
            if connection is not None:
                connection.close()
