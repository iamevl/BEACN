"""Authoritative relationship-provider evaluation."""

from .manager import RelationshipManager
from .providers.generic import GenericProvider
from .providers.infrastructure import InfrastructureProvider
from .providers.manual import ManualProvider


def evaluate_relationships(context):
    """Evaluate the provider set used by the BEACN relationships API."""
    manager = RelationshipManager()
    manager.register(InfrastructureProvider())
    manager.register(ManualProvider())
    manager.register(GenericProvider())
    return manager, manager.evaluate(context)


def evaluate_authoritative_relationships(context):
    """Evaluate only relationships that are authoritative for product topology.

    The evidence-driven manager remains available to the existing Relationships
    diagnostics surface.  The normal topology contract deliberately excludes
    generic inference and only consumes configured infrastructure parents and
    explicit manual device assignments.
    """
    manager = RelationshipManager()
    manager.register(InfrastructureProvider())
    manager.register(ManualProvider())
    return manager, manager.evaluate(context)
