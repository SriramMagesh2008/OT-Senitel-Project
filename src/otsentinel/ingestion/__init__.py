"""Unified Zeek connection log ingestion for both files and browser uploads."""

from __future__ import annotations

from pathlib import Path

from otsentinel.exceptions import IngestionError
from otsentinel.ingestion.zeek_json import parse_zeek_json, parse_zeek_json_text
from otsentinel.ingestion.zeek_tsv import parse_zeek_tsv, parse_zeek_tsv_text
from otsentinel.models import IngestionResult, safe_source_name

VALID_FORMATS = ("auto", "json", "tsv")


def detect_zeek_format_from_text(text: str) -> str:
    """Inspect the first non-empty line of log text to choose ``json`` or ``tsv``."""
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped.startswith("{") or stripped.startswith("["):
            return "json"
        if stripped.startswith("#") or "\t" in raw_line:
            return "tsv"
        return "json"
    return "json"


def detect_zeek_format(path: Path) -> str:
    """Inspect the first non-empty line of a file to choose ``json`` or ``tsv``."""
    if not path.is_file():
        raise IngestionError(f"Input log file not found: {safe_source_name(str(path))}")

    try:
        with path.open("r", encoding="utf-8") as handle:
            for raw_line in handle:
                stripped = raw_line.strip()
                if not stripped:
                    continue
                if stripped.startswith("{") or stripped.startswith("["):
                    return "json"
                if stripped.startswith("#") or "\t" in raw_line:
                    return "tsv"
                return "json"
    except OSError as exc:
        raise IngestionError(
            f"Unable to read log file '{safe_source_name(str(path))}': {exc}"
        ) from exc
    except UnicodeDecodeError as exc:
        raise IngestionError(
            f"Log file '{safe_source_name(str(path))}' is not valid UTF-8: {exc}"
        ) from exc

    return "json"


def load_connections_text(
    text: str,
    source_name: str = "uploaded_conn.log",
    log_format: str = "auto",
) -> IngestionResult:
    """Parse Zeek connection metadata from an uploaded UTF-8 string."""
    if log_format not in VALID_FORMATS:
        raise IngestionError(
            f"Unsupported log format '{log_format}'. Expected one of: {', '.join(VALID_FORMATS)}."
        )
    selected = detect_zeek_format_from_text(text) if log_format == "auto" else log_format
    if selected == "json":
        return parse_zeek_json_text(text, source_name=source_name)
    return parse_zeek_tsv_text(text, source_name=source_name)


def load_connections(path: Path, log_format: str = "auto") -> IngestionResult:
    """Load Zeek connection metadata from a file using explicit or auto format."""
    if log_format not in VALID_FORMATS:
        raise IngestionError(
            f"Unsupported log format '{log_format}'. Expected one of: {', '.join(VALID_FORMATS)}."
        )

    selected = detect_zeek_format(path) if log_format == "auto" else log_format
    if selected == "json":
        return parse_zeek_json(path)
    return parse_zeek_tsv(path)


__all__ = [
    "VALID_FORMATS",
    "detect_zeek_format",
    "detect_zeek_format_from_text",
    "load_connections",
    "load_connections_text",
    "parse_zeek_json",
    "parse_zeek_json_text",
    "parse_zeek_tsv",
    "parse_zeek_tsv_text",
]
