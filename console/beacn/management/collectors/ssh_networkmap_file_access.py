"""One fixed-command ASUS Networkmap file-access metadata probe."""

from __future__ import annotations

import time

from beacn.management.connectivity import HostIdentity, SSHTransport, _fingerprint
from beacn.management.networkmap_file_access import (
    NetworkmapFileAccessDiagnostic,
    NetworkmapFileAccessProbeError,
    NetworkmapFileAccessResult,
)

NETWORKMAP_FILE_ACCESS_PATH = "/tmp/wiredclientlist.json"
NETWORKMAP_FILE_ACCESS_CHECK_COMMAND = (
    "/bin/busybox test -f /tmp/wiredclientlist.json >/dev/null 2>&1; "
    "f=$?; "
    'if [ "$f" -eq 127 ]; then exit 127; fi; '
    'if [ "$f" -eq 1 ]; then exit 1; fi; '
    'if [ "$f" -ne 0 ]; then exit 3; fi; '
    "/bin/busybox test -r /tmp/wiredclientlist.json >/dev/null 2>&1; "
    "r=$?; "
    'if [ "$r" -eq 0 ]; then exit 0; fi; '
    'if [ "$r" -eq 1 ]; then exit 2; fi; '
    'if [ "$r" -eq 127 ]; then exit 127; fi; '
    "exit 3"
)
_MAX_DISCARDED_OUTPUT_BYTES = 4096
_STATUS_REGULAR_READABLE = 0
_STATUS_NOT_REGULAR_OR_UNAVAILABLE = 1
_STATUS_REGULAR_NOT_READABLE = 2
_STATUS_COMMAND_UNAVAILABLE = 127


def _close_safely(resource) -> None:
    if resource is None:
        return
    try:
        resource.close()
    except Exception:  # noqa: BLE001, S110 - cleanup must not replace a result
        pass


class SSHNetworkmapFileAccessProbe:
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
                    raise NetworkmapFileAccessProbeError(
                        NetworkmapFileAccessDiagnostic.METADATA_CHECK_FAILED
                    )
            while channel.recv_stderr_ready():
                value = channel.recv_stderr(32768)
                discarded += len(value)
                if discarded > _MAX_DISCARDED_OUTPUT_BYTES:
                    raise NetworkmapFileAccessProbeError(
                        NetworkmapFileAccessDiagnostic.METADATA_CHECK_FAILED
                    )
            if channel.exit_status_ready() and not (
                channel.recv_ready() or channel.recv_stderr_ready()
            ):
                return channel.recv_exit_status()
            if self._clock() >= deadline:
                raise NetworkmapFileAccessProbeError(
                    NetworkmapFileAccessDiagnostic.TIMEOUT
                )
            time.sleep(0.01)

    def _execute_once(self, transport, timeout: int, deadline: float) -> int:
        remaining = deadline - self._clock()
        if remaining <= 0:
            raise NetworkmapFileAccessProbeError(
                NetworkmapFileAccessDiagnostic.TIMEOUT
            )
        channel = None
        try:
            channel = transport.open_session(timeout=remaining)
            channel.settimeout(remaining)
            channel.exec_command(NETWORKMAP_FILE_ACCESS_CHECK_COMMAND)
            return self._discard_output(channel, deadline)
        except NetworkmapFileAccessProbeError:
            raise
        except TimeoutError as exc:
            raise NetworkmapFileAccessProbeError(
                NetworkmapFileAccessDiagnostic.TIMEOUT
            ) from exc
        except Exception as exc:
            raise NetworkmapFileAccessProbeError(
                NetworkmapFileAccessDiagnostic.COMMAND_UNAVAILABLE
            ) from exc
        finally:
            _close_safely(channel)

    def probe(self, source, secrets, credential_type: str) -> NetworkmapFileAccessResult:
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
                raise NetworkmapFileAccessProbeError(
                    NetworkmapFileAccessDiagnostic.HOST_IDENTITY_CHANGED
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
                raise NetworkmapFileAccessProbeError(
                    NetworkmapFileAccessDiagnostic.CONFIGURATION_INVALID
                )
            if not transport.is_authenticated():
                raise NetworkmapFileAccessProbeError(
                    NetworkmapFileAccessDiagnostic.AUTHENTICATION_FAILED
                )
            if _fingerprint(transport.get_remote_server_key()) != expected:
                raise NetworkmapFileAccessProbeError(
                    NetworkmapFileAccessDiagnostic.HOST_IDENTITY_CHANGED
                )

            status = self._execute_once(transport, timeout, deadline)
            if status == _STATUS_REGULAR_READABLE:
                diagnostic = (
                    NetworkmapFileAccessDiagnostic.REGULAR_FILE_WITH_READ_PERMISSION
                )
            elif status == _STATUS_NOT_REGULAR_OR_UNAVAILABLE:
                diagnostic = NetworkmapFileAccessDiagnostic.NOT_REGULAR_OR_UNAVAILABLE
            elif status == _STATUS_REGULAR_NOT_READABLE:
                diagnostic = NetworkmapFileAccessDiagnostic.REGULAR_FILE_NOT_READABLE
            elif status == _STATUS_COMMAND_UNAVAILABLE:
                diagnostic = NetworkmapFileAccessDiagnostic.COMMAND_UNAVAILABLE
            else:
                diagnostic = NetworkmapFileAccessDiagnostic.METADATA_CHECK_FAILED
            return NetworkmapFileAccessResult(diagnostic)
        except NetworkmapFileAccessProbeError:
            raise
        except paramiko.AuthenticationException as exc:
            raise NetworkmapFileAccessProbeError(
                NetworkmapFileAccessDiagnostic.AUTHENTICATION_FAILED
            ) from exc
        except TimeoutError as exc:
            raise NetworkmapFileAccessProbeError(
                NetworkmapFileAccessDiagnostic.TIMEOUT
            ) from exc
        except Exception as exc:
            raise NetworkmapFileAccessProbeError(
                NetworkmapFileAccessDiagnostic.METADATA_CHECK_FAILED
            ) from exc
        finally:
            _close_safely(transport)
            _close_safely(connection)
