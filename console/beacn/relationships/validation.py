"""Transactional validation for manually configured topology edges."""

from __future__ import annotations


class TopologyValidationError(ValueError):
    pass


DEVICE_TRANSPORTS = {"automatic", "wired", "wireless", "unknown"}
INFRASTRUCTURE_TRANSPORTS = {"wired", "wireless", "virtual", "unknown"}


def _exists(conn, ref):
    kind, _, value = str(ref).partition(":")
    if kind == "device":
        return conn.execute("SELECT 1 FROM devices WHERE ip = ?", (value,)).fetchone()
    if kind == "infra":
        return conn.execute(
            "SELECT 1 FROM infrastructure_objects WHERE id = ?", (value,)
        ).fetchone()
    return None


def _existing_edges(conn, *, excluded_subject=None):
    edges = {}
    for row in conn.execute(
        "SELECT id, parent_ref FROM infrastructure_objects WHERE parent_ref IS NOT NULL"
    ):
        subject = f"infra:{row['id']}"
        if subject != excluded_subject and str(row["parent_ref"]).strip():
            edges[subject] = str(row["parent_ref"]).strip()
    for row in conn.execute(
        """SELECT ip, connection_parent_ref, connection_parent_ip
           FROM devices
           WHERE lower(COALESCE(connection_source, '')) = 'manual'"""
    ):
        parent = str(row["connection_parent_ref"] or "").strip()
        if not parent and row["connection_parent_ip"]:
            parent = f"device:{row['connection_parent_ip']}"
        subject = f"device:{row['ip']}"
        if subject != excluded_subject and parent:
            edges[subject] = parent
    return edges


def validate_parent(
    conn,
    *,
    subject_ref,
    parent_ref,
    transport,
    subject_kind,
    parent_required=False,
):
    """Validate an edge against the same SQLite snapshot that will be written."""
    transport = str(transport or "").strip().lower()
    parent_ref = str(parent_ref or "").strip()

    allowed = (
        DEVICE_TRANSPORTS if subject_kind == "device"
        else INFRASTRUCTURE_TRANSPORTS
    )
    if transport not in allowed:
        raise TopologyValidationError("Unsupported topology transport.")

    if parent_required and not parent_ref:
        raise TopologyValidationError("A topology parent is required.")

    if not parent_ref:
        return

    if subject_kind == "device" and transport == "automatic":
        raise TopologyValidationError(
            "Automatic transport cannot be used with a manual parent."
        )

    if subject_kind == "device" and transport not in {"wired", "wireless"}:
        raise TopologyValidationError(
            "A device parent requires wired or wireless transport."
        )

    if not parent_ref.startswith(("device:", "infra:")) or not _exists(conn, parent_ref):
        raise TopologyValidationError("Topology parent was not found.")

    if parent_ref == subject_ref:
        raise TopologyValidationError("A topology object cannot be its own parent.")

    if subject_kind == "device" and parent_ref.startswith("device:"):
        parent = conn.execute(
            "SELECT device_type FROM devices WHERE ip = ?",
            (parent_ref.split(":", 1)[1],),
        ).fetchone()
        if parent and parent["device_type"] not in {"router", "switch", "access_point"}:
            raise TopologyValidationError(
                "A device parent must be a router, switch, or access point."
            )

    edges = _existing_edges(conn, excluded_subject=subject_ref)
    edges[subject_ref] = parent_ref
    cursor = parent_ref
    visited = set()
    while cursor in edges:
        if cursor in visited or cursor == subject_ref:
            raise TopologyValidationError("The topology parent would create a cycle.")
        visited.add(cursor)
        cursor = edges[cursor]
