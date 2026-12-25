from __future__ import annotations


class StateMigrationError(RuntimeError):
    """Raised when a StateDB cannot be migrated atomically."""
