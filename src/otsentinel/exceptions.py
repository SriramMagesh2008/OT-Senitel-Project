"""Custom exception hierarchy for OT Sentinel.

What it does:
    Defines small, explicit exception classes for ingestion, asset inventory,
    approved external-peer register, and report errors.

Why it exists:
    Explicit exception types let both the CLI and the Streamlit UI display
    clear, actionable error messages instead of leaking raw tracebacks or
    absolute local filesystem paths.

How it works:
    All domain errors inherit from ``OTSentinelError``.

How it relates to OT cybersecurity:
    Security tools must report invalid or missing inputs transparently so
    analysts never mistake a parsing error for a clean network.
"""

from __future__ import annotations


class OTSentinelError(Exception):
    """Base exception for all OT Sentinel domain errors."""


class IngestionError(OTSentinelError):
    """Raised when a Zeek log cannot be read or parsed structurally."""


class InventoryError(OTSentinelError):
    """Raised when a plant asset inventory CSV fails validation."""


class ExternalPeerError(OTSentinelError):
    """Raised when an approved external-peer register CSV fails validation."""


class ReportError(OTSentinelError):
    """Raised when an analysis report cannot be loaded or rendered."""
