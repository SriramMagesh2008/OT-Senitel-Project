"""Immutable data models shared across OT Sentinel V1.0.

What it does:
    Defines typed dataclasses for normalized Zeek connection records,
    validation issues, registered plant assets, optional approved external
    peers, and unregistered-peer findings.

Why it exists:
    A shared canonical model decouples parsers from the detection engine, CLI,
    web UI, and report exporters (JSON, CSV, HTML).

How it works:
    Uses standard-library frozen dataclasses and ``safe_source_name()`` so
    dynamic inputs cannot be mutated during analysis and absolute local
    filesystem paths are never stored in reports.

How it relates to OT cybersecurity:
    Consistent IP normalization prevents subtle matching mistakes (such as
    treating unnormalized IPv6 forms differently), while explicit direction
    labels clarify who initiated each connection without guessing intent.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any


def safe_source_name(source: str) -> str:
    """Return a display-safe basename with no local directory paths."""
    if not source:
        return "uploaded_input"
    # Handle both POSIX and Windows separators cleanly.
    normalized = source.replace("\\", "/").strip()
    return Path(normalized).name or "uploaded_input"


@dataclass(frozen=True)
class ValidationIssue:
    """Represents a row-level validation problem in an uploaded CSV."""

    source_name: str
    line_number: int
    reason: str
    raw_snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize this validation issue without exposing local paths."""
        return {
            "source_name": safe_source_name(self.source_name),
            "line_number": self.line_number,
            "reason": self.reason,
            "raw_snippet": self.raw_snippet,
        }


@dataclass(frozen=True)
class ConnectionRecord:
    """A single validated and normalized Zeek connection metadata record.

    In Zeek connection logs:
    - ``id.orig_h`` (``originator_ip``) is the endpoint that sent the first
      observed packet of the connection (the initiator).
    - ``id.resp_h`` (``responder_ip``) is the endpoint that responded to the
      connection attempt (the destination).
    """

    originator_ip: str
    responder_ip: str
    proto: str
    source_name: str
    line_number: int
    timestamp: str | None = None
    dest_port: int | None = None
    service: str | None = None
    conn_state: str | None = None
    orig_bytes: int | None = None
    resp_bytes: int | None = None
    missing_optional_fields: tuple[str, ...] = ()

    @property
    def is_incomplete(self) -> bool:
        """Return True when one or more recommended optional fields are missing."""
        return bool(self.missing_optional_fields)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this connection record deterministically."""
        return {
            "id.orig_h": self.originator_ip,
            "id.resp_h": self.responder_ip,
            "id.resp_p": self.dest_port,
            "proto": self.proto,
            "ts": self.timestamp,
            "service": self.service,
            "conn_state": self.conn_state,
            "orig_bytes": self.orig_bytes,
            "resp_bytes": self.resp_bytes,
            "source_name": safe_source_name(self.source_name),
            "line_number": self.line_number,
            "missing_optional_fields": list(self.missing_optional_fields),
        }


@dataclass(frozen=True)
class RecordIssue:
    """Represents a malformed or unparseable Zeek log line."""

    source_name: str
    line_number: int
    reason: str
    raw_snippet: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this malformed record entry without local paths."""
        return {
            "source_name": safe_source_name(self.source_name),
            "line_number": self.line_number,
            "reason": self.reason,
            "raw_snippet": self.raw_snippet,
        }


@dataclass(frozen=True)
class IngestionResult:
    """Aggregated outcome of parsing one Zeek connection log."""

    source_name: str
    format_name: str
    records: tuple[ConnectionRecord, ...]
    malformed_records: tuple[RecordIssue, ...]
    incomplete_record_count: int
    total_data_lines: int


@dataclass(frozen=True)
class Asset:
    """Represents a registered plant asset from the user-supplied CSV."""

    asset_id: str
    ip_address: str
    hostname: str
    asset_type: str
    zone: str
    criticality: str
    description: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this registered plant asset."""
        return {
            "asset_id": self.asset_id,
            "ip_address": self.ip_address,
            "hostname": self.hostname,
            "asset_type": self.asset_type,
            "zone": self.zone,
            "criticality": self.criticality,
            "description": self.description,
        }


@dataclass(frozen=True)
class ApprovedExternalPeer:
    """Represents an approved external or vendor endpoint from an optional CSV."""

    peer_id: str
    ip_address_or_cidr: str
    organization: str
    purpose: str
    approval_reference: str
    valid_until: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize this approved external-peer register entry."""
        return {
            "peer_id": self.peer_id,
            "ip_address_or_cidr": self.ip_address_or_cidr,
            "organization": self.organization,
            "purpose": self.purpose,
            "approval_reference": self.approval_reference,
            "valid_until": self.valid_until,
        }


@dataclass(frozen=True)
class UnregisteredPeerFinding:
    """A finding for an unregistered peer communicating with a known plant asset.

    OT Sentinel deliberately avoids severity scores, malicious labels, or
    assumptions that an unknown endpoint belongs to a third-party vendor.
    """

    finding_id: str
    classification: str  # Always "unregistered_peer"
    unknown_peer_ip: str
    plant_asset_ip: str
    plant_asset_id: str
    plant_asset_hostname: str
    plant_asset_type: str
    plant_asset_zone: str
    initiator_ip: str
    responder_ip: str
    direction: str  # "inbound_to_asset" | "outbound_from_asset"
    direction_label: str
    proto: str
    dest_port: int | None
    services: tuple[str, ...]
    first_seen: str | None
    last_seen: str | None
    connection_count: int
    total_orig_bytes: int
    total_resp_bytes: int
    conn_states: tuple[str, ...]
    investigation_status: str
    reason: str
    suggested_action: str
    connections: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this finding to a deterministic dictionary."""
        return {
            "finding_id": self.finding_id,
            "classification": self.classification,
            "unknown_peer_ip": self.unknown_peer_ip,
            "plant_asset_ip": self.plant_asset_ip,
            "plant_asset_id": self.plant_asset_id,
            "plant_asset_hostname": self.plant_asset_hostname,
            "plant_asset_type": self.plant_asset_type,
            "plant_asset_zone": self.plant_asset_zone,
            "initiator_ip": self.initiator_ip,
            "responder_ip": self.responder_ip,
            "direction": self.direction,
            "direction_label": self.direction_label,
            "proto": self.proto,
            "dest_port": self.dest_port,
            "services": list(self.services),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "connection_count": self.connection_count,
            "total_orig_bytes": self.total_orig_bytes,
            "total_resp_bytes": self.total_resp_bytes,
            "conn_states": list(self.conn_states),
            "investigation_status": self.investigation_status,
            "reason": self.reason,
            "suggested_action": self.suggested_action,
            "connections": list(self.connections),
        }
