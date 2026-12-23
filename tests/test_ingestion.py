"""Tests for Zeek JSON Lines and TSV ingestion."""

from __future__ import annotations

from pathlib import Path

import pytest

from otsentinel.exceptions import IngestionError
from otsentinel.ingestion import (
    detect_zeek_format,
    load_connections,
    load_connections_text,
    parse_zeek_json,
    parse_zeek_tsv,
)

FIXTURES = Path(__file__).parent / "fixtures"


def test_parse_valid_zeek_json_normalizes_and_tracks_missing_optionals() -> None:
    result = parse_zeek_json(FIXTURES / "valid_conn.jsonl")

    assert result.format_name == "zeek_json"
    assert result.source_name == "valid_conn.jsonl"
    assert "/" not in result.source_name
    assert result.total_data_lines == 3
    assert len(result.records) == 3
    assert len(result.malformed_records) == 0

    first = result.records[0]
    assert first.originator_ip == "198.51.100.150"
    assert first.responder_ip == "203.0.113.10"
    assert first.proto == "tcp"
    assert first.dest_port == 502
    assert first.service is None  # Never infer "modbus" from port 502 alone.
    assert first.timestamp is not None and first.timestamp.endswith("Z")

    second = result.records[1]
    assert second.originator_ip == "2001:db8::1"
    assert second.responder_ip == "2001:db8::2"
    assert second.service == "ssl"

    third = result.records[2]
    assert third.proto == "udp"
    assert third.dest_port is None
    assert third.is_incomplete is True
    assert result.incomplete_record_count == 2


def test_parse_valid_zeek_tsv_handles_unset_and_empty_markers() -> None:
    result = parse_zeek_tsv(FIXTURES / "valid_conn.tsv")

    assert result.format_name == "zeek_tsv"
    assert result.source_name == "valid_conn.tsv"
    assert len(result.records) == 2
    assert len(result.malformed_records) == 0
    assert result.records[0].service is None
    assert result.records[1].service is None


def test_parse_malformed_zeek_json_and_tsv_report_line_numbers() -> None:
    json_res = parse_zeek_json(FIXTURES / "malformed_conn.jsonl")
    assert len(json_res.records) == 1
    assert [i.line_number for i in json_res.malformed_records] == [2, 3, 4, 5, 6, 7, 8]

    tsv_res = parse_zeek_tsv(FIXTURES / "malformed_conn.tsv")
    assert len(tsv_res.records) == 1
    assert [i.line_number for i in tsv_res.malformed_records] == [5, 6, 7]


def test_load_connections_text_strips_absolute_source_paths() -> None:
    text = '{"id.orig_h": "10.0.0.5", "id.resp_h": "10.0.0.10", "id.resp_p": 443, "proto": "tcp"}\n'
    res = load_connections_text(text, source_name="/Users/alice/private/capture_conn.log")
    assert res.source_name == "capture_conn.log"
    assert res.records[0].source_name == "capture_conn.log"
    assert "/Users/" not in res.records[0].to_dict()["source_name"]


def test_empty_inputs_and_error_cases(tmp_path: Path) -> None:
    assert detect_zeek_format(FIXTURES / "valid_conn.jsonl") == "json"
    assert detect_zeek_format(FIXTURES / "valid_conn.tsv") == "tsv"

    empty = load_connections(FIXTURES / "empty_conn.jsonl")
    assert empty.records == ()
    assert empty.malformed_records == ()

    with pytest.raises(IngestionError, match="not found"):
        load_connections(tmp_path / "missing.log")

    with pytest.raises(IngestionError, match="Unsupported log format"):
        load_connections(FIXTURES / "valid_conn.jsonl", log_format="csv")
