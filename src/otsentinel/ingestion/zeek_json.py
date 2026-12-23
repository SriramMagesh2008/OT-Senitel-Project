"""Zeek JSON Lines connection log parser.

What it does:
    Reads Zeek ``conn.log`` JSON Lines records from either a local file path or
    uploaded text, returning normalized ``ConnectionRecord`` entries and
    line-numbered ``RecordIssue`` entries for any malformed lines.

Why it exists:
    Supports both CLI analysis of saved files and in-memory browser uploads in
    the Streamlit web application without writing uploaded files to disk.

How it works:
    Parses each non-empty line with ``json.loads``, verifies it is a JSON
    object, and normalizes fields via ``normalize_zeek_record``. Stores only a
    safe display basename so local filesystem paths are never leaked.

How it relates to OT cybersecurity:
    Malformed records are always surfaced with line numbers so analysts can
    spot incomplete or corrupted sensor exports.
"""

from __future__ import annotations

import json
from pathlib import Path

from otsentinel.exceptions import IngestionError
from otsentinel.ingestion.zeek_common import make_snippet, normalize_zeek_record
from otsentinel.models import ConnectionRecord, IngestionResult, RecordIssue, safe_source_name


def parse_zeek_json_text(text: str, source_name: str = "uploaded_conn.jsonl") -> IngestionResult:
    """Parse Zeek JSON Lines connection log content from an in-memory string."""
    safe_name = safe_source_name(source_name)
    records: list[ConnectionRecord] = []
    issues: list[RecordIssue] = []
    incomplete_count = 0
    total_data_lines = 0

    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue

        total_data_lines += 1
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError as exc:
            issues.append(
                RecordIssue(
                    source_name=safe_name,
                    line_number=line_number,
                    reason=f"Invalid JSON: {exc.msg}.",
                    raw_snippet=make_snippet(raw_line),
                )
            )
            continue

        if not isinstance(payload, dict):
            issues.append(
                RecordIssue(
                    source_name=safe_name,
                    line_number=line_number,
                    reason="Expected a JSON object on each log line.",
                    raw_snippet=make_snippet(raw_line),
                )
            )
            continue

        try:
            record = normalize_zeek_record(payload, safe_name, line_number)
        except ValueError as exc:
            issues.append(
                RecordIssue(
                    source_name=safe_name,
                    line_number=line_number,
                    reason=str(exc),
                    raw_snippet=make_snippet(raw_line),
                )
            )
            continue

        if record.is_incomplete:
            incomplete_count += 1
        records.append(record)

    return IngestionResult(
        source_name=safe_name,
        format_name="zeek_json",
        records=tuple(records),
        malformed_records=tuple(issues),
        incomplete_record_count=incomplete_count,
        total_data_lines=total_data_lines,
    )


def parse_zeek_json(path: Path) -> IngestionResult:
    """Parse a Zeek JSON Lines connection log file from disk."""
    if not path.is_file():
        raise IngestionError(f"Input log file not found: {safe_source_name(str(path))}")

    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise IngestionError(
            f"Unable to read log file '{safe_source_name(str(path))}': {exc}"
        ) from exc
    except UnicodeDecodeError as exc:
        raise IngestionError(
            f"Log file '{safe_source_name(str(path))}' is not valid UTF-8: {exc}"
        ) from exc

    return parse_zeek_json_text(content, source_name=path.name)
