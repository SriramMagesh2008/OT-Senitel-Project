"""Tests for JSON, CSV, and standalone HTML report generation and safety."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

from otsentinel.demo import load_demo_dataset
from otsentinel.detection import analyze_connections
from otsentinel.exceptions import ReportError
from otsentinel.ingestion import load_connections_text
from otsentinel.inventory import load_asset_inventory_text, load_external_peers_text
from otsentinel.reporting import (
    load_analysis_report,
    render_findings_csv,
    render_html_report,
    render_json_report,
    write_findings_csv,
    write_html_report,
    write_json_report,
)


def _sample_analysis() -> dict:
    demo = load_demo_dataset()
    inv = load_asset_inventory_text(demo.assets_csv, source_name="/Users/secret/demo_assets.csv")
    ext = load_external_peers_text(
        demo.external_peers_csv, source_name="/Users/secret/demo_approved_external_peers.csv"
    )
    ing = load_connections_text(demo.conn_log, source_name="/Users/secret/demo_conn.log")
    return analyze_connections(ing, inv, external_peers=ext, is_demo=True)


def test_reports_match_analysis_and_contain_no_absolute_paths(tmp_path: Path) -> None:
    analysis = _sample_analysis()

    json_text = render_json_report(analysis)
    csv_text = render_findings_csv(analysis)
    html_text = render_html_report(analysis)

    for output in (json_text, csv_text, html_text):
        assert "/Users/" not in output
        assert "/secret/" not in output

    # JSON matches analysis and is deterministic.
    assert json.loads(json_text) == analysis
    assert json_text == render_json_report(analysis)

    # CSV row count matches findings count.
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(rows) == len(analysis["findings"])
    assert {r["finding_id"] for r in rows} == {f["finding_id"] for f in analysis["findings"]}

    # Disk write + reload roundtrip.
    j_path = tmp_path / "r.json"
    c_path = tmp_path / "r.csv"
    h_path = tmp_path / "r.html"
    write_json_report(analysis, j_path)
    write_findings_csv(analysis, c_path)
    write_html_report(analysis, h_path)
    assert load_analysis_report(j_path) == analysis
    assert h_path.is_file() and c_path.is_file()


def test_html_escapes_xss_and_csv_guards_formulas() -> None:
    analysis = _sample_analysis()
    xss_payload = '<script>alert("xss")</script>'
    formula_payload = '=CMD|" /C calc"!A0'

    analysis["findings"][0]["plant_asset_hostname"] = xss_payload
    analysis["findings"][0]["reason"] = formula_payload
    analysis["malformed_records"].append(
        {
            "source_name": f"/Users/bob/{xss_payload}",
            "line_number": 9,
            "reason": xss_payload,
            "raw_snippet": xss_payload,
        }
    )

    html_doc = render_html_report(analysis)
    assert xss_payload not in html_doc
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html_doc
    assert "<script" not in html_doc.lower()
    assert "http://" not in html_doc.lower()
    assert "https://" not in html_doc.lower()
    assert "/Users/bob/" not in html_doc

    csv_rows = list(csv.DictReader(io.StringIO(render_findings_csv(analysis))))
    assert csv_rows[0]["reason"].startswith("'=CMD")


def test_load_analysis_report_rejects_incomplete_json(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"schema_version": "1.0"}), encoding="utf-8")
    with pytest.raises(ReportError, match="missing required key"):
        load_analysis_report(bad)
