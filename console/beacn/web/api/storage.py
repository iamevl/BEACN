"""Read-only normalized physical-storage API."""

from flask import Blueprint, jsonify

from beacn.services.commands import valid_target
from beacn.storage import StorageRepository, StorageService


def create_storage_blueprint(*, db):
    blueprint = Blueprint("storage", __name__)

    @blueprint.get("/api/device/<target>/storage")
    def storage_for_device(target):
        if not valid_target(target):
            return jsonify({"ok": False, "error": "Invalid target."}), 400

        with db() as conn:
            device = conn.execute(
                "SELECT id, ip, hostname FROM devices WHERE ip = ?",
                (target,),
            ).fetchone()

        if not device:
            return jsonify({"ok": False, "error": "Device not found."}), 404

        service = StorageService(StorageRepository(connection_factory=db))
        return jsonify({
            "ok": True,
            "device": {
                "id": device["id"],
                "ip": device["ip"],
                "hostname": device["hostname"],
            },
            "storage": service.public_snapshot(device["id"]),
        })

    return blueprint
