"""Fixed-path, bounded SFTP reader for ASUS wiredclientlist.json."""

from __future__ import annotations

import json
import time

from beacn.management.connectivity import HostIdentity, SSHTransport, _fingerprint
from beacn.management.networkmap import (
    APPROVED_NETWORKMAP_FIELDS,
    NetworkmapWiredDiagnostic,
    NetworkmapWiredProbeError,
    NetworkmapWiredResult,
)

NETWORKMAP_WIRED_PATH = "/tmp/wiredclientlist.json"
MAX_NETWORKMAP_ARTIFACT_BYTES = 262144
_READ_CHUNK_BYTES = 32768


def _reject_non_json_constant(_constant):
    raise ValueError


def _close_safely(resource) -> None:
    if resource is None:
        return
    try:
        resource.close()
    except Exception:  # noqa: BLE001, S110 - cleanup must preserve closed result
        # Cleanup failures must not replace the closed diagnostic.
        pass


def _sftp_error_number(exc) -> int | None:
    value = getattr(exc, "errno", None)
    return value if isinstance(value, int) else None


def _classify_sftp_error(exc) -> NetworkmapWiredDiagnostic:
    number = _sftp_error_number(exc)
    if number == 2:
        return NetworkmapWiredDiagnostic.ARTIFACT_UNAVAILABLE
    if number in {13, 3}:
        return NetworkmapWiredDiagnostic.PERMISSION_DENIED
    if isinstance(exc, TimeoutError):
        return NetworkmapWiredDiagnostic.TIMEOUT
    return NetworkmapWiredDiagnostic.READ_FAILED


def _parse_bounded_artifact(
    value: bytes, *, strict_json: bool = False
) -> NetworkmapWiredResult:
    try:
        text = value.decode("utf-8")
        if strict_json:
            document = json.loads(text, parse_constant=_reject_non_json_constant)
        else:
            document = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise NetworkmapWiredProbeError(NetworkmapWiredDiagnostic.MALFORMED)
    except (ValueError, MemoryError, RecursionError) as exc:
        if not strict_json:
            raise
        raise NetworkmapWiredProbeError(NetworkmapWiredDiagnostic.MALFORMED) from exc

    # The public Networkmap contract exposes a client-list JSON value.  The
    # HND serializer is prebuilt and its exact object serializer is not in the
    # source tree, so this stage accepts only the conservative, documented
    # list-of-client-objects shape.
    if not isinstance(document, list) or any(
        not isinstance(item, dict) for item in document
    ):
        raise NetworkmapWiredProbeError(NetworkmapWiredDiagnostic.UNEXPECTED_SCHEMA)

    approved = set()
    unknown = False
    for item in document:
        for field_name in item:
            if field_name in APPROVED_NETWORKMAP_FIELDS:
                approved.add(field_name)
            else:
                unknown = True
    diagnostic = (
        NetworkmapWiredDiagnostic.NETWORKMAP_WIRED_SUPPORTED_WITH_UNKNOWN_FIELDS
        if unknown
        else NetworkmapWiredDiagnostic.NETWORKMAP_WIRED_SUPPORTED
    )
    return NetworkmapWiredResult(diagnostic, tuple(sorted(approved)), unknown)


class SSHNetworkmapWiredProbe:
    """Authenticate once, open SFTP once, and read one fixed remote file."""

    def __init__(self, *, transport=None, clock=time.monotonic):
        self._transport = transport or SSHTransport()
        self._clock = clock

    def identity(self, source) -> HostIdentity:
        return self._transport.identity(
            source.management_address,
            source.management_port or 22,
            source.connection_timeout_seconds,
        )

    def _read_artifact(self, sftp, deadline: float) -> bytes:
        channel = sftp.get_channel()
        remaining = deadline - self._clock()
        if remaining <= 0:
            raise NetworkmapWiredProbeError(NetworkmapWiredDiagnostic.TIMEOUT)
        channel.settimeout(remaining)
        remote_file = None
        try:
            # The remote size attribute is deliberately not consulted.  Read
            # at most MAX+1 bytes so an inaccurate size cannot create an
            # unbounded read; the sentinel byte proves an oversized artifact.
            remote_file = sftp.open(NETWORKMAP_WIRED_PATH, "rb")
            data = bytearray()
            while len(data) <= MAX_NETWORKMAP_ARTIFACT_BYTES:
                remaining = deadline - self._clock()
                if remaining <= 0:
                    raise NetworkmapWiredProbeError(
                        NetworkmapWiredDiagnostic.TIMEOUT
                    )
                chunk = remote_file.read(
                    min(_READ_CHUNK_BYTES, MAX_NETWORKMAP_ARTIFACT_BYTES + 1 - len(data))
                )
                if not chunk:
                    break
                data.extend(chunk)
            if len(data) > MAX_NETWORKMAP_ARTIFACT_BYTES:
                raise NetworkmapWiredProbeError(NetworkmapWiredDiagnostic.TOO_LARGE)
            if not data:
                raise NetworkmapWiredProbeError(NetworkmapWiredDiagnostic.MALFORMED)
            return bytes(data)
        except NetworkmapWiredProbeError:
            raise
        except Exception as exc:
            raise NetworkmapWiredProbeError(_classify_sftp_error(exc)) from exc
        finally:
            _close_safely(remote_file)

    def probe(self, source, secrets, credential_type: str) -> NetworkmapWiredResult:
        paramiko = self._transport._paramiko()
        connection = transport = sftp = None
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
            # This check is deliberately before reading any credential field.
            if not source.ssh_trusted or _fingerprint(key) != expected:
                raise NetworkmapWiredProbeError(
                    NetworkmapWiredDiagnostic.HOST_IDENTITY_CHANGED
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
                raise NetworkmapWiredProbeError(
                    NetworkmapWiredDiagnostic.CONFIGURATION_INVALID
                )
            if not transport.is_authenticated():
                raise NetworkmapWiredProbeError(
                    NetworkmapWiredDiagnostic.AUTHENTICATION_FAILED
                )
            if _fingerprint(transport.get_remote_server_key()) != expected:
                raise NetworkmapWiredProbeError(
                    NetworkmapWiredDiagnostic.HOST_IDENTITY_CHANGED
                )

            # SFTP is the sole remote operation.  No SSH session, shell, or
            # command channel is opened, and the path is not request data.
            try:
                sftp = transport.open_sftp_client()
            except Exception as exc:
                raise NetworkmapWiredProbeError(
                    NetworkmapWiredDiagnostic.SFTP_UNAVAILABLE
                ) from exc
            if sftp is None:
                raise NetworkmapWiredProbeError(
                    NetworkmapWiredDiagnostic.SFTP_UNAVAILABLE
                )
            content = self._read_artifact(sftp, deadline)
            return _parse_bounded_artifact(content)
        except NetworkmapWiredProbeError:
            raise
        except paramiko.AuthenticationException as exc:
            raise NetworkmapWiredProbeError(
                NetworkmapWiredDiagnostic.AUTHENTICATION_FAILED
            ) from exc
        except TimeoutError as exc:
            raise NetworkmapWiredProbeError(NetworkmapWiredDiagnostic.TIMEOUT) from exc
        except Exception as exc:
            raise NetworkmapWiredProbeError(
                NetworkmapWiredDiagnostic.READ_FAILED
            ) from exc
        finally:
            _close_safely(sftp)
            _close_safely(transport)
            _close_safely(connection)
