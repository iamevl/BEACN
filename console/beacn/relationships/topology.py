"""Build the public, manually authoritative topology representation."""

from __future__ import annotations

from collections import defaultdict

from .evaluation import evaluate_authoritative_relationships


def _device_ref(item):
    ip = str(item.get("ip", "")).strip()
    return f"device:{ip}" if ip else ""


def _object_name(item, *, infrastructure=False):
    if infrastructure:
        return str(item.get("name") or item.get("id") or "Infrastructure")
    return str(
        item.get("display_name")
        or item.get("hostname")
        or item.get("ip")
        or "Unknown device"
    )


def _object_payload(item, *, ref, infrastructure=False):
    if infrastructure:
        return {
            "ref": ref,
            "id": item.get("id"),
            "kind": "infrastructure",
            "name": _object_name(item, infrastructure=True),
            "type": item.get("infrastructure_type") or "other",
            "transport": item.get("connection_method") or "unknown",
            "location": item.get("location"),
        }

    return {
        "ref": ref,
        "id": item.get("id"),
        "kind": "device",
        "name": _object_name(item),
        "type": item.get("device_type") or "unknown",
        "ip": item.get("ip"),
        "hostname": item.get("hostname"),
        "vendor": item.get("vendor") or "",
        "online": bool(item.get("is_online")),
    }


def build_authoritative_topology(context):
    """Return a fresh hierarchy from current inventory and manual fields.

    No hierarchy is cached. Rebuilding this structure after a parent update
    naturally reparents the complete descendant subtree.
    """
    devices = [item for item in context.get("devices", []) if _device_ref(item)]
    infrastructure = [
        item for item in context.get("infrastructure", [])
        if str(item.get("ref") or "").strip()
    ]

    objects = {}
    device_by_ref = {}
    infrastructure_by_ref = {}

    for item in devices:
        ref = _device_ref(item)
        payload = _object_payload(item, ref=ref)
        objects[ref] = payload
        device_by_ref[ref] = item

    for item in infrastructure:
        ref = str(item.get("ref")).strip()
        payload = _object_payload(item, ref=ref, infrastructure=True)
        objects[ref] = payload
        infrastructure_by_ref[ref] = item

    _manager, relationships = evaluate_authoritative_relationships(context)
    parent_by_ref = {
        relationship.subject_ref: relationship.parent_ref
        for relationship in relationships
        if relationship.subject_ref in objects
        and relationship.parent_ref in objects
    }
    transport_by_ref = {
        relationship.subject_ref: relationship.transport
        for relationship in relationships
        if relationship.subject_ref in objects
    }

    children_by_ref = defaultdict(list)
    for subject_ref, parent_ref in parent_by_ref.items():
        children_by_ref[parent_ref].append(subject_ref)

    for ref, item in objects.items():
        item["parent_ref"] = parent_by_ref.get(ref)
        item["children_refs"] = sorted(children_by_ref.get(ref, []))
        item["placement"] = "placed" if ref in parent_by_ref else "unplaced"
        if ref in transport_by_ref:
            item["transport"] = transport_by_ref[ref]

    placed_devices = [
        ref for ref in device_by_ref if ref in parent_by_ref
    ]
    unplaced_devices = [
        objects[ref] for ref in sorted(device_by_ref) if ref not in parent_by_ref
    ]

    roots = [
        objects[ref] for ref in sorted(objects)
        if ref not in parent_by_ref
    ]

    internet = next(
        (objects[ref] for ref, item in infrastructure_by_ref.items()
         if item.get("infrastructure_type") == "internet"),
        None,
    )
    gateway = next(
        (objects[ref] for ref, item in infrastructure_by_ref.items()
         if item.get("infrastructure_type") == "isp_gateway"),
        None,
    )
    router = next(
        (objects[ref] for ref, item in device_by_ref.items()
         if item.get("device_type") == "router"),
        None,
    )

    path = []
    for item in (internet, gateway, router):
        if item and item["ref"] not in {entry["ref"] for entry in path}:
            path.append(item)

    relationship_payload = [
        {
            "subject_ref": relationship.subject_ref,
            "parent_ref": relationship.parent_ref,
            "transport": relationship.transport,
        }
        for relationship in relationships
        if relationship.subject_ref in objects
        and relationship.parent_ref in objects
    ]

    return {
        "ok": True,
        "mode": "manual_authoritative",
        "path": path,
        "nodes": [objects[ref] for ref in sorted(objects)],
        "roots": roots,
        "relationships": relationship_payload,
        "unplaced": unplaced_devices,
        "summary": {
            "devices": len(devices),
            "online_devices": sum(bool(item.get("is_online")) for item in devices),
            "placed_devices": len(placed_devices),
            "unplaced_devices": len(unplaced_devices),
            "infrastructure_objects": len(infrastructure),
        },
        # Intentionally do not return manager diagnostics. The normal topology
        # surface reports placement, not evidence or provider internals.
    }
