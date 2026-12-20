"""Shared error type for extended source-intelligence lookups."""

from __future__ import annotations


class IntelToolError(RuntimeError):
    """Raised when an intel lookup cannot be validated or completed safely."""
