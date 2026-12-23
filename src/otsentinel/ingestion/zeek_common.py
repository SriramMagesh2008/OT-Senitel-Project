"""Shared field validation and normalization for Zeek connection logs.

What it does:
    Validates required fields (``id.orig_h``, ``id.resp_h``, ``proto``), handles
    Zeek null/unset/empty markers, normalizes IP addresses, timestamps, ports,
    and byte counts, and records missing optional fields.

Why it exists:
    JSON Lines and TSV Zeek logs must follow identical validation rules so the
    detection engine never depends on the log serialization format.

How it works:
    Turns raw field dicts into immutable ``ConnectionRecord`` objects using
    standard-library ``ipaddress`` and ``datetime``. Raises ``ValueError`` with
    a clear reason whenever a record is invalid.

How it relates to OT cybersecurity:
    OT Sentinel never infers an application protocol solely from a destination
    port number. If Zeek does not report ``service``, it stays ``None``.
"""

from __future__ import annotations

import ipaddress
import math
from datetime import datetime, timezone
from typing import Any

from otsentinel.models import ConnectionRecord, safe_source_name

REQUIRED_FIELDS = ("id.orig_h", "id.resp_h", "proto")
OPTIONAL_FIELDS = ("ts", "id.resp_p", "service", "conn_state", "orig_bytes", "resp_bytes")
MAX_SNIPPET_LENGTH = 200


def make_snippet(raw_line: str) -> str:
    """Return a bounded single-line snippet for validation reporting."""
    cleaned = raw_line.strip()
    if len(cleaned) > MAX_SNIPPET_LENGTH:
        return cleaned[:MAX_SNIPPET_LENGTH] + "..."
    return cleaned


def _is_null(value: Any, unset_field: str | None = None, empty_field: str | None = None) -> bool:
    if value is None:
        return True
    if isinstance(value, str):
        stripped = value.strip()
        if stripped == "":
            return True
        if unset_field is not None and stripped == unset_field:
            return True
        if empty_field is not None and stripped == empty_field:
            return True
    return False


def _normalize_ip(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"Field '{field_name}' must be an IP address string, got {value!r}.")
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ValueError(f"Field '{field_name}' has invalid IP address '{value}': {exc}") from exc


def _normalize_proto(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Field 'proto' must be a non-empty string, got {value!r}.")
    return value.strip().lower()


def _normalize_port(value: Any) -> int:
    if isinstance(value, bool):
        raise ValueError(f"Field 'id.resp_p' must be an integer port, got boolean {value!r}.")
    if isinstance(value, int):
        port = value
    elif isinstance(value, str):
        text = value.strip()
        if not text.isdigit():
            raise ValueError(f"Field 'id.resp_p' must be a valid integer port, got '{value}'.")
        port = int(text)
    else:
        raise ValueError(f"Field 'id.resp_p' must be an integer port, got {value!r}.")

    if not (0 <= port <= 65535):
        raise ValueError(f"Field 'id.resp_p' out of range (0-65535): {port}.")
    return port


def _normalize_non_negative_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"Field '{field_name}' must be a non-negative integer, got {value!r}.")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        text = value.strip()
        if not text.isdigit():
            raise ValueError(
                f"Field '{field_name}' must be a non-negative integer, got '{value}'."
            )
        number = int(text)
    else:
        raise ValueError(f"Field '{field_name}' must be a non-negative integer, got {value!r}.")

    if number < 0:
        raise ValueError(f"Field '{field_name}' must be non-negative, got {number}.")
    return number


def _normalize_timestamp(value: Any) -> str:
    if isinstance(value, bool):
        raise ValueError(f"Field 'ts' must be a timestamp, got boolean {value!r}.")

    if isinstance(value, (int, float)):
        if not math.isfinite(value):
            raise ValueError(f"Field 'ts' must be finite, got {value!r}.")
        try:
            dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OSError, OverflowError, ValueError) as exc:
            raise ValueError(f"Field 'ts' epoch value is invalid ({value!r}): {exc}") from exc
        return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")

    if isinstance(value, str):
        text = value.strip()
        try:
            epoch = float(text)
        except ValueError:
            epoch = None
        if epoch is not None:
            if not math.isfinite(epoch):
                raise ValueError(f"Field 'ts' must be finite, got '{value}'.")
            try:
                dt = datetime.fromtimestamp(epoch, tz=timezone.utc)
            except (OSError, OverflowError, ValueError) as exc:
                raise ValueError(f"Field 'ts' epoch value is invalid ('{value}'): {exc}") from exc
            return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")

        iso_candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
        try:
            dt = datetime.fromisoformat(iso_candidate)
        except ValueError as exc:
            raise ValueError(
                f"Field 'ts' is neither a valid epoch number nor ISO-8601 timestamp: '{value}'."
            ) from exc
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")

    raise ValueError(f"Field 'ts' must be a number or string timestamp, got {value!r}.")


def normalize_zeek_record(
    raw_fields: dict[str, Any],
    source_name: str,
    line_number: int,
    *,
    unset_field: str | None = None,
    empty_field: str | None = None,
) -> ConnectionRecord:
    """Validate and normalize a raw Zeek connection dictionary."""
    safe_name = safe_source_name(source_name)
    missing_required = [
        name
        for name in REQUIRED_FIELDS
        if name not in raw_fields or _is_null(raw_fields.get(name), unset_field, empty_field)
    ]
    if missing_required:
        raise ValueError(f"Missing required field(s): {', '.join(missing_required)}.")

    originator_ip = _normalize_ip(raw_fields["id.orig_h"], "id.orig_h")
    responder_ip = _normalize_ip(raw_fields["id.resp_h"], "id.resp_h")
    proto = _normalize_proto(raw_fields["proto"])

    missing_optional: list[str] = []

    raw_ts = raw_fields.get("ts")
    if "ts" not in raw_fields or _is_null(raw_ts, unset_field, empty_field):
        timestamp = None
        missing_optional.append("ts")
    else:
        timestamp = _normalize_timestamp(raw_ts)

    raw_port = raw_fields.get("id.resp_p")
    if "id.resp_p" not in raw_fields or _is_null(raw_port, unset_field, empty_field):
        dest_port = None
        missing_optional.append("id.resp_p")
    else:
        dest_port = _normalize_port(raw_port)

    raw_service = raw_fields.get("service")
    if "service" not in raw_fields or _is_null(raw_service, unset_field, empty_field):
        # Intentionally leave service as None; never guess protocol from dest_port.
        service = None
        missing_optional.append("service")
    elif not isinstance(raw_service, str):
        raise ValueError(f"Field 'service' must be a string, got {raw_service!r}.")
    else:
        service = raw_service.strip().lower()

    raw_state = raw_fields.get("conn_state")
    if "conn_state" not in raw_fields or _is_null(raw_state, unset_field, empty_field):
        conn_state = None
        missing_optional.append("conn_state")
    elif not isinstance(raw_state, str):
        raise ValueError(f"Field 'conn_state' must be a string, got {raw_state!r}.")
    else:
        conn_state = raw_state.strip()

    raw_orig_bytes = raw_fields.get("orig_bytes")
    if "orig_bytes" not in raw_fields or _is_null(raw_orig_bytes, unset_field, empty_field):
        orig_bytes = None
        missing_optional.append("orig_bytes")
    else:
        orig_bytes = _normalize_non_negative_int(raw_orig_bytes, "orig_bytes")

    raw_resp_bytes = raw_fields.get("resp_bytes")
    if "resp_bytes" not in raw_fields or _is_null(raw_resp_bytes, unset_field, empty_field):
        resp_bytes = None
        missing_optional.append("resp_bytes")
    else:
        resp_bytes = _normalize_non_negative_int(raw_resp_bytes, "resp_bytes")

    return ConnectionRecord(
        originator_ip=originator_ip,
        responder_ip=responder_ip,
        proto=proto,
        source_name=safe_name,
        line_number=line_number,
        timestamp=timestamp,
        dest_port=dest_port,
        service=service,
        conn_state=conn_state,
        orig_bytes=orig_bytes,
        resp_bytes=resp_bytes,
        missing_optional_fields=tuple(missing_optional),
    )
