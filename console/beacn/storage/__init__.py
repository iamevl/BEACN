"""Physical storage inventory and health foundation."""

from .health import (
    CRITICAL,
    HEALTHY,
    UNKNOWN,
    WARNING,
    StorageHealth,
    aggregate_storage_health,
    normalize_drive_health,
)
from .model import (
    StorageCollectionStatus,
    StorageDrive,
    derive_identity,
)
from .repository import StorageRepository
from .service import StorageService

__all__ = [
    "CRITICAL",
    "HEALTHY",
    "UNKNOWN",
    "WARNING",
    "StorageCollectionStatus",
    "StorageDrive",
    "StorageHealth",
    "StorageRepository",
    "StorageService",
    "aggregate_storage_health",
    "derive_identity",
    "normalize_drive_health",
]
