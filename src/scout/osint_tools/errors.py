"""Shared error type for optional OSINT ecosystem tools."""

from __future__ import annotations


class OsintToolError(RuntimeError):
    """Raised when an OSINT tool lookup or local CLI invocation fails."""
