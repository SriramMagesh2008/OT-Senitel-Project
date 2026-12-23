"""Tests for the OT Sentinel V1.0 CLI."""

from __future__ import annotations

import json
from pathlib import Path

from otsentinel.cli import EXIT_OK, EXIT_USAGE_OR_IO_ERROR, EXIT_VALIDATION_ERROR, main

ROOT = Path(__file__).parent.parent
DEMO_DIR = ROOT / "data" / "demo"
FIXTURES = Path(__file__).parent / "fixtures"


def test_cli_full_v1_workflow(tmp_path: Path) -> None:
    analysis_path = tmp_path / "analysis.json"
    report_json = tmp_path / "report.json"
    report_csv = tmp_path / "findings.csv"
    report_html = tmp_path / "report.html"

    rc = main(
        [
            "validate",
            "--input",
            str(DEMO_DIR / "conn.log"),
            "--inventory",
            str(DEMO_DIR / "assets.csv"),
            "--external-peers",
            str(DEMO_DIR / "approved_external_peers.csv"),
        ]
    )
    assert rc == EXIT_OK

    rc = main(
        [
            "analyze",
            "--inventory",
            str(DEMO_DIR / "assets.csv"),
            "--input",
            str(DEMO_DIR / "conn.log"),
            "--external-peers",
            str(DEMO_DIR / "approved_external_peers.csv"),
            "--demo",
            "--output",
            str(analysis_path),
        ]
    )
    assert rc == EXIT_OK
    data = json.loads(analysis_path.read_text(encoding="utf-8"))
    assert data["summary"]["unregistered_peer_count"] == 3
    assert data["summary"]["approved_external_peer_count"] == 1
    assert "/Users/" not in analysis_path.read_text(encoding="utf-8")

    rc = main(
        [
            "report",
            "--analysis",
            str(analysis_path),
            "--json",
            str(report_json),
            "--csv",
            str(report_csv),
            "--html",
            str(report_html),
        ]
    )
    assert rc == EXIT_OK
    assert report_json.is_file() and report_csv.is_file() and report_html.is_file()


def test_cli_error_exit_codes(tmp_path: Path, capsys) -> None:
    assert (
        main(["validate", "--input", str(FIXTURES / "malformed_conn.jsonl")])
        == EXIT_VALIDATION_ERROR
    )
    err = capsys.readouterr().err
    assert "malformed" in err.lower()

    assert (
        main(
            [
                "analyze",
                "--inventory",
                str(DEMO_DIR / "assets.csv"),
                "--input",
                str(FIXTURES / "malformed_conn.jsonl"),
                "--output",
                str(tmp_path / "a.json"),
                "--strict",
            ]
        )
        == EXIT_VALIDATION_ERROR
    )

    assert main(["report", "--analysis", str(tmp_path / "a.json")]) == EXIT_USAGE_OR_IO_ERROR
    assert main(["--version"]) == EXIT_OK
