"""CSV findings exporter with spreadsheet formula-injection protection.

What it does:
    Exports V1.0 unregistered-peer findings to a portable CSV file suitable for
    investigation tracking in spreadsheets or ticketing tools.

Why it exists:
    OT engineers often review findings collaboratively or attach exports to
    change-management tickets.

How it works:
    Writes deterministic columns via Python's standard ``csv.DictWriter``.
    Neutralizes potential spreadsheet formula injection by prefixing values
    starting with ``=``, ``+``, ``-``, ``@``, tab, or carriage return with a
    leading single quote.

How it relates to OT cybersecurity:
    Zeek logs and CSV asset fields can contain untrusted strings. Formula
    neutralization protects analysts who open exported CSVs in Excel/Numbers.
"""

from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Any

from otsentinel.exceptions import ReportError
from otsentinel.models import safe_source_name

CSV_COLUMNS = (
    "finding_id",
    "classification",
    "unknown_peer_ip",
    "plant_asset_id",
    "plant_asset_ip",
    "plant_asset_hostname",
    "plant_asset_type",
    "plant_asset_zone",
    "initiator_ip",
    "responder_ip",
    "direction_label",
    "proto",
    "dest_port",
    "services",
    "first_seen",
    "last_seen",
    "connection_count",
    "total_orig_bytes",
    "total_resp_bytes",
    "conn_states",
    "investigation_status",
    "reason",
    "suggested_action",
)

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _safe_csv_cell(value: Any) -> str:
    if value is None:
        return ""
    text = str(value)
    if text.startswith(_FORMULA_PREFIXES):
        return "'" + text
    return text


def render_findings_csv(analysis: dict[str, Any]) -> str:
    """Render unregistered-peer findings to a safe UTF-8 CSV string."""
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=CSV_COLUMNS)
    writer.writeheader()

    for finding in analysis.get("findings", []):
        services = finding.get("services") or []
        conn_states = finding.get("conn_states") or []
        row = {
            "finding_id": finding.get("finding_id", ""),
            "classification": finding.get("classification", ""),
            "unknown_peer_ip": finding.get("unknown_peer_ip", ""),
            "plant_asset_id": finding.get("plant_asset_id", ""),
            "plant_asset_ip": finding.get("plant_asset_ip", ""),
            "plant_asset_hostname": finding.get("plant_asset_hostname", ""),
            "plant_asset_type": finding.get("plant_asset_type", ""),
            "plant_asset_zone": finding.get("plant_asset_zone", ""),
            "initiator_ip": finding.get("initiator_ip", ""),
            "responder_ip": finding.get("responder_ip", ""),
            "direction_label": finding.get("direction_label", ""),
            "proto": finding.get("proto", ""),
            "dest_port": finding.get("dest_port", ""),
            "services": ", ".join(services) if services else "not reported",
            "first_seen": finding.get("first_seen", ""),
            "last_seen": finding.get("last_seen", ""),
            "connection_count": finding.get("connection_count", 0),
            "total_orig_bytes": finding.get("total_orig_bytes", 0),
            "total_resp_bytes": finding.get("total_resp_bytes", 0),
            "conn_states": ", ".join(conn_states),
            "investigation_status": finding.get("investigation_status", ""),
            "reason": finding.get("reason", ""),
            "suggested_action": finding.get("suggested_action", ""),
        }
        writer.writerow({k: _safe_csv_cell(v) for k, v in row.items()})

    return buffer.getvalue()


def write_findings_csv(analysis: dict[str, Any], output_path: Path) -> None:
    """Write unregistered-peer findings CSV to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        output_path.write_text(render_findings_csv(analysis), encoding="utf-8")
    except OSError as exc:
        raise ReportError(
            f"Unable to write CSV report '{safe_source_name(str(output_path))}': {exc}"
        ) from exc
