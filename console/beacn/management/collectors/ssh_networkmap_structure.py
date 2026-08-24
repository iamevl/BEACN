"""One fixed-command, bounded ASUS Networkmap structural probe."""

from __future__ import annotations

import time

from beacn.management.connectivity import HostIdentity, SSHTransport, _fingerprint
from beacn.management.networkmap_structure import (
    NetworkmapStructureDiagnostic,
    NetworkmapStructureProbeError,
    NetworkmapStructureResult,
    classify_networkmap_structure,
)

NETWORKMAP_STRUCTURE_PATH = "/tmp/wiredclientlist.json"
NETWORKMAP_STRUCTURE_COMMAND = (
    "/bin/busybox head -c 262145 /tmp/wiredclientlist.json"
)
NETWORKMAP_STRUCTURE_LIMIT = 262144
NETWORKMAP_STRUCTURE_SENTINEL = NETWORKMAP_STRUCTURE_LIMIT + 1
_READ_CHUNK_BYTES = 32768
_MAX_DISCARDED_STDERR_BYTES = 4096


def _close_safely(resource) -> None:
    if resource is None:
        return
    try:
        resource.close()
    except Exception:  # noqa: BLE001, S110 - cleanup must preserve the closed result
        pass


class SSHNetworkmapStructureProbe:
    """Authenticate once and execute exactly one fixed content command."""

    def __init__(self, *, transport=None, clock=time.monotonic):
        self._transport = transport or SSHTransport()
        self._clock = clock

    def identity(self, source) -> HostIdentity:
        return self._transport.identity(
            source.management_address,
            source.management_port or 22,
            source.connection_timeout_seconds,
        )

    def _read_bounded(self, channel, deadline: float) -> tuple[int, bytearray]:
        content = bytearray()
        discarded_stderr = 0
        while True:
            while channel.recv_ready():
                capacity = NETWORKMAP_STRUCTURE_SENTINEL - len(content)
                value = channel.recv(min(_READ_CHUNK_BYTES, capacity))
                if len(value) >= capacity:
                    content.extend(value[:capacity])
                    raise NetworkmapStructureProbeError(
                        NetworkmapStructureDiagnostic.TOO_LARGE
                    )
                content.extend(value)

            while channel.recv_stderr_ready():
                capacity = _MAX_DISCARDED_STDERR_BYTES + 1 - discarded_stderr
                value = channel.recv_stderr(min(_READ_CHUNK_BYTES, capacity))
                discarded_stderr += len(value)
                if discarded_stderr > _MAX_DISCARDED_STDERR_BYTES:
                    raise NetworkmapStructureProbeError(
                        NetworkmapStructureDiagnostic.READ_FAILED
                    )

            if channel.exit_status_ready() and not (
                channel.recv_ready() or channel.recv_stderr_ready()
            ):
                return channel.recv_exit_status(), content
            if self._clock() >= deadline:
                raise NetworkmapStructureProbeError(NetworkmapStructureDiagnostic.TIMEOUT)
            time.sleep(0.01)

    def _execute_once(self, transport, deadline: float) -> tuple[int, bytearray]:
        remaining = deadline - self._clock()
        if remaining <= 0:
            raise NetworkmapStructureProbeError(NetworkmapStructureDiagnostic.TIMEOUT)
        channel = None
        try:
            channel = transport.open_session(timeout=remaining)
            channel.settimeout(remaining)
            channel.exec_command(NETWORKMAP_STRUCTURE_COMMAND)
            return self._read_bounded(channel, deadline)
        except NetworkmapStructureProbeError:
            raise
        except TimeoutError as exc:
            raise NetworkmapStructureProbeError(
                NetworkmapStructureDiagnostic.TIMEOUT
            ) from exc
        except Exception as exc:
            raise NetworkmapStructureProbeError(
                NetworkmapStructureDiagnostic.COMMAND_UNAVAILABLE
            ) from exc
        finally:
            _close_safely(channel)

    def probe(self, source, secrets, credential_type: str) -> NetworkmapStructureResult:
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
                raise NetworkmapStructureProbeError(
                    NetworkmapStructureDiagnostic.HOST_IDENTITY_CHANGED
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
                raise NetworkmapStructureProbeError(
                    NetworkmapStructureDiagnostic.CONFIGURATION_INVALID
                )
            if not transport.is_authenticated():
                raise NetworkmapStructureProbeError(
                    NetworkmapStructureDiagnostic.AUTHENTICATION_FAILED
                )
            if _fingerprint(transport.get_remote_server_key()) != expected:
                raise NetworkmapStructureProbeError(
                    NetworkmapStructureDiagnostic.HOST_IDENTITY_CHANGED
                )

            status, content = self._execute_once(transport, deadline)
            if status == 127:
                raise NetworkmapStructureProbeError(
                    NetworkmapStructureDiagnostic.COMMAND_UNAVAILABLE
                )
            if status != 0:
                raise NetworkmapStructureProbeError(
                    NetworkmapStructureDiagnostic.READ_FAILED
                )
            return classify_networkmap_structure(bytes(content))
        except NetworkmapStructureProbeError:
            raise
        except paramiko.AuthenticationException as exc:
            raise NetworkmapStructureProbeError(
                NetworkmapStructureDiagnostic.AUTHENTICATION_FAILED
            ) from exc
        except TimeoutError as exc:
            raise NetworkmapStructureProbeError(
                NetworkmapStructureDiagnostic.TIMEOUT
            ) from exc
        except Exception as exc:
            raise NetworkmapStructureProbeError(
                NetworkmapStructureDiagnostic.PROBE_FAILED
            ) from exc
        finally:
            _close_safely(transport)
            _close_safely(connection)
