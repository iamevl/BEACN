"""One fixed-command ASUS Networkmap artifact-existence probe."""

from __future__ import annotations

import time

from beacn.management.connectivity import HostIdentity, SSHTransport, _fingerprint
from beacn.management.networkmap_artifact import (
    NetworkmapArtifactDiagnostic,
    NetworkmapArtifactProbeError,
    NetworkmapArtifactResult,
)

NETWORKMAP_ARTIFACT_PATH = "/tmp/wiredclientlist.json"
NETWORKMAP_ARTIFACT_CHECK_COMMAND = (
    "/bin/busybox test -x /tmp >/dev/null 2>&1; "
    "p=$?; "
    'if [ "$p" -eq 127 ]; then exit 127; fi; '
    'if [ "$p" -ne 0 ]; then exit 2; fi; '
    "/bin/busybox test -e /tmp/wiredclientlist.json >/dev/null 2>&1; "
    "r=$?; "
    'if [ "$r" -eq 0 ]; then exit 0; fi; '
    'if [ "$r" -eq 1 ]; then exit 1; fi; '
    'if [ "$r" -eq 127 ]; then exit 127; fi; '
    "exit 2"
)
_MAX_DISCARDED_OUTPUT_BYTES = 4096
_STATUS_PRESENT = 0
_STATUS_ABSENT = 1
_STATUS_COMMAND_UNAVAILABLE = 127


def _close_safely(resource) -> None:
    if resource is None:
        return
    try:
        resource.close()
    except Exception:  # noqa: BLE001, S110 - cleanup must not replace a result
        pass


class SSHNetworkmapArtifactProbe:
    """Authenticate once and execute one compile-time-fixed command."""

    def __init__(self, *, transport=None, clock=time.monotonic):
        self._transport = transport or SSHTransport()
        self._clock = clock

    def identity(self, source) -> HostIdentity:
        return self._transport.identity(
            source.management_address,
            source.management_port or 22,
            source.connection_timeout_seconds,
        )

    def _discard_output(self, channel, deadline: float) -> int:
        discarded = 0
        while True:
            while channel.recv_ready():
                value = channel.recv(32768)
                discarded += len(value)
                if discarded > _MAX_DISCARDED_OUTPUT_BYTES:
                    raise NetworkmapArtifactProbeError(
                        NetworkmapArtifactDiagnostic.PROBE_FAILED
                    )
            while channel.recv_stderr_ready():
                value = channel.recv_stderr(32768)
                discarded += len(value)
                if discarded > _MAX_DISCARDED_OUTPUT_BYTES:
                    raise NetworkmapArtifactProbeError(
                        NetworkmapArtifactDiagnostic.PROBE_FAILED
                    )
            if channel.exit_status_ready() and not (
                channel.recv_ready() or channel.recv_stderr_ready()
            ):
                return channel.recv_exit_status()
            if self._clock() >= deadline:
                raise NetworkmapArtifactProbeError(
                    NetworkmapArtifactDiagnostic.TIMEOUT
                )
            time.sleep(0.01)

    def _execute_once(self, transport, timeout: int, deadline: float) -> int:
        remaining = deadline - self._clock()
        if remaining <= 0:
            raise NetworkmapArtifactProbeError(NetworkmapArtifactDiagnostic.TIMEOUT)
        channel = None
        try:
            channel = transport.open_session(timeout=remaining)
            channel.settimeout(remaining)
            channel.exec_command(NETWORKMAP_ARTIFACT_CHECK_COMMAND)
            return self._discard_output(channel, deadline)
        except NetworkmapArtifactProbeError:
            raise
        except TimeoutError as exc:
            raise NetworkmapArtifactProbeError(
                NetworkmapArtifactDiagnostic.TIMEOUT
            ) from exc
        except Exception as exc:
            raise NetworkmapArtifactProbeError(
                NetworkmapArtifactDiagnostic.COMMAND_UNAVAILABLE
            ) from exc
        finally:
            _close_safely(channel)

    def probe(self, source, secrets, credential_type: str) -> NetworkmapArtifactResult:
        paramiko = self._transport._paramiko()
        connection = transport = None
        timeout = source.connection_timeout_seconds
        deadline = self._clock() + timeout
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
                raise NetworkmapArtifactProbeError(
                    NetworkmapArtifactDiagnostic.HOST_IDENTITY_CHANGED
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
                raise NetworkmapArtifactProbeError(
                    NetworkmapArtifactDiagnostic.CONFIGURATION_INVALID
                )
            if not transport.is_authenticated():
                raise NetworkmapArtifactProbeError(
                    NetworkmapArtifactDiagnostic.AUTHENTICATION_FAILED
                )
            if _fingerprint(transport.get_remote_server_key()) != expected:
                raise NetworkmapArtifactProbeError(
                    NetworkmapArtifactDiagnostic.HOST_IDENTITY_CHANGED
                )

            status = self._execute_once(transport, timeout, deadline)
            if status == _STATUS_PRESENT:
                diagnostic = NetworkmapArtifactDiagnostic.ARTIFACT_PRESENT
            elif status == _STATUS_ABSENT:
                diagnostic = NetworkmapArtifactDiagnostic.ARTIFACT_ABSENT
            elif status == _STATUS_COMMAND_UNAVAILABLE:
                diagnostic = NetworkmapArtifactDiagnostic.COMMAND_UNAVAILABLE
            else:
                diagnostic = NetworkmapArtifactDiagnostic.PROBE_FAILED
            return NetworkmapArtifactResult(diagnostic)
        except NetworkmapArtifactProbeError:
            raise
        except paramiko.AuthenticationException as exc:
            raise NetworkmapArtifactProbeError(
                NetworkmapArtifactDiagnostic.AUTHENTICATION_FAILED
            ) from exc
        except TimeoutError as exc:
            raise NetworkmapArtifactProbeError(
                NetworkmapArtifactDiagnostic.TIMEOUT
            ) from exc
        except Exception as exc:
            raise NetworkmapArtifactProbeError(
                NetworkmapArtifactDiagnostic.PROBE_FAILED
            ) from exc
        finally:
            _close_safely(transport)
            _close_safely(connection)
