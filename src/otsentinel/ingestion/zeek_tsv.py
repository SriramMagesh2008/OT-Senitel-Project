"""Zeek tab-separated (TSV) connection log parser.

What it does:
    Parses standard Zeek ASCII TSV ``conn.log`` data from either a file path or
    uploaded text, respecting header directives (``#separator``,
    ``#empty_field``, ``#unset_field``, ``#fields``, ``#close``).

Why it exists:
    Many Zeek deployments and offline PCAP exports write TSV by default.
    Supporting in-memory text allows direct browser uploads with zero disk
    storage of potentially sensitive logs.

How it works:
    Decodes hex-escaped separators (e.g., ``\\x09``), validates column counts
    and field presence, and normalizes rows via ``normalize_zeek_record``.
    Records only safe basenames to avoid exposing local paths.

How it relates to OT cybersecurity:
    Respecting Zeek's ``#unset_field`` and ``#empty_field`` markers preserves
    honest visibility when protocol metadata is missing.
"""

from __future__ import annotations

import re
from pathlib import Path

from otsentinel.exceptions import IngestionError
from otsentinel.ingestion.zeek_common import make_snippet, normalize_zeek_record
from otsentinel.models import ConnectionRecord, IngestionResult, RecordIssue, safe_source_name

_HEX_ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})")


def _decode_separator(raw_value: str) -> str:
    if not raw_value:
        raise IngestionError("Zeek TSV '#separator' directive is empty.")
    decoded = _HEX_ESCAPE_RE.sub(lambda match: chr(int(match.group(1), 16)), raw_value)
    if len(decoded) != 1:
        raise IngestionError(
            f"Unsupported Zeek TSV '#separator' value {raw_value!r}; expected a single character."
        )
    return decoded


def parse_zeek_tsv_text(text: str, source_name: str = "uploaded_conn.tsv") -> IngestionResult:
    """Parse standard Zeek TSV connection log content from an in-memory string."""
    safe_name = safe_source_name(source_name)
    separator = "\t"
    unset_field = "-"
    empty_field = "(empty)"
    field_names: list[str] | None = None

    records: list[ConnectionRecord] = []
    issues: list[RecordIssue] = []
    incomplete_count = 0
    total_data_lines = 0

    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            continue

        if line.startswith("#"):
            if line.startswith("#separator "):
                separator = _decode_separator(line[len("#separator ") :])
            elif line.startswith("#unset_field" + separator):
                unset_field = line.split(separator, 1)[1]
            elif line.startswith("#empty_field" + separator):
                empty_field = line.split(separator, 1)[1]
            elif line.startswith("#fields" + separator):
                parsed_fields = line.split(separator)[1:]
                if not parsed_fields or any(not name.strip() for name in parsed_fields):
                    raise IngestionError(
                        f"{safe_name}:{line_number}: invalid '#fields' header directive."
                    )
                field_names = [name.strip() for name in parsed_fields]
            elif line.startswith("#fields "):
                parsed_fields = line[len("#fields ") :].split(separator)
                if not parsed_fields or any(not name.strip() for name in parsed_fields):
                    raise IngestionError(
                        f"{safe_name}:{line_number}: invalid '#fields' header directive."
                    )
                field_names = [name.strip() for name in parsed_fields]
            continue

        total_data_lines += 1
        if field_names is None:
            issues.append(
                RecordIssue(
                    source_name=safe_name,
                    line_number=line_number,
                    reason="Data row appeared before a '#fields' header directive.",
                    raw_snippet=make_snippet(raw_line),
                )
            )
            continue

        columns = line.split(separator)
        if len(columns) != len(field_names):
            issues.append(
                RecordIssue(
                    source_name=safe_name,
                    line_number=line_number,
                    reason=(
                        f"Column count mismatch: expected {len(field_names)} fields "
                        f"from '#fields' header, got {len(columns)}."
                    ),
                    raw_snippet=make_snippet(raw_line),
                )
            )
            continue

        row_map = dict(zip(field_names, columns, strict=False))
        try:
            record = normalize_zeek_record(
                row_map,
                safe_name,
                line_number,
                unset_field=unset_field,
                empty_field=empty_field,
            )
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
        format_name="zeek_tsv",
        records=tuple(records),
        malformed_records=tuple(issues),
        incomplete_record_count=incomplete_count,
        total_data_lines=total_data_lines,
    )


def parse_zeek_tsv(path: Path) -> IngestionResult:
    """Parse a standard Zeek TSV connection log file from disk."""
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

    return parse_zeek_tsv_text(content, source_name=path.name)
