"""Deterministic JSON report renderer, writer, and loader for OT Sentinel V1.0."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from otsentinel.exceptions import ReportError
from otsentinel.models import safe_source_name

REQUIRED_TOP_LEVEL_KEYS = (
    "schema_version",
    "metadata",
    "summary",
    "registered_assets",
    "findings",
    "approved_external_peers",
    "malformed_records",
    "limitations",
)


def render_json_report(analysis: dict[str, Any]) -> str:
    """Serialize an analysis dictionary to deterministic, key-sorted JSON."""
    return json.dumps(analysis, indent=2, sort_keys=True) + "\n"


def write_json_report(analysis: dict[str, Any], output_path: Path) -> None:
    """Write an analysis dictionary to disk as deterministic JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        output_path.write_text(render_json_report(analysis), encoding="utf-8")
    except OSError as exc:
        raise ReportError(
            f"Unable to write JSON report '{safe_source_name(str(output_path))}': {exc}"
        ) from exc


def load_analysis_report(path: Path) -> dict[str, Any]:
    """Load and minimally validate a V1.0 OT Sentinel analysis JSON file."""
    safe_name = safe_source_name(str(path))
    if not path.is_file():
        raise ReportError(f"Analysis file not found: {safe_name}")

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ReportError(f"Unable to read analysis file '{safe_name}': {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ReportError(f"Invalid JSON in analysis file '{safe_name}': {exc.msg}") from exc

    if not isinstance(raw, dict):
        raise ReportError(f"Analysis file '{safe_name}': top-level JSON value must be an object.")

    missing = [key for key in REQUIRED_TOP_LEVEL_KEYS if key not in raw]
    if missing:
        raise ReportError(
            f"Analysis file '{safe_name}': missing required key(s): {', '.join(missing)}."
        )

    return raw
