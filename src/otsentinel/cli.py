"""Focused V1.0 command-line interface for OT Sentinel.

What it does:
    Provides three CLI commands matching the V1.0 unregistered-peer workflow:
    - ``validate``: validate Zeek logs, plant asset CSV, and optional external peers CSV.
    - ``analyze``: run dynamic unregistered-peer detection and write JSON analysis.
    - ``report``: generate JSON, CSV, and/or standalone HTML reports.

Why it exists:
    Supports scriptable offline analysis alongside the Streamlit web interface.

How it works:
    Uses Python's standard ``argparse`` module and returns clean POSIX exit
    codes without leaking absolute filesystem paths inside generated reports.

How it relates to OT cybersecurity:
    Every analysis takes explicit user-supplied input files so no network
    topology or demo dataset is ever assumed.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from otsentinel import __version__
from otsentinel.detection import analyze_connections
from otsentinel.exceptions import OTSentinelError
from otsentinel.ingestion import VALID_FORMATS, load_connections
from otsentinel.inventory import load_asset_inventory, load_external_peers
from otsentinel.models import safe_source_name
from otsentinel.reporting import (
    load_analysis_report,
    write_findings_csv,
    write_html_report,
    write_json_report,
)

EXIT_OK = 0
EXIT_VALIDATION_ERROR = 1
EXIT_USAGE_OR_IO_ERROR = 2


def _cmd_validate(args: argparse.Namespace) -> int:
    ingestion = load_connections(Path(args.input), log_format=args.format)
    print(f"Zeek log:           {ingestion.source_name}")
    print(f"Detected format:    {ingestion.format_name}")
    print(f"Data lines read:    {ingestion.total_data_lines}")
    print(f"Valid records:      {len(ingestion.records)}")
    print(f"Incomplete records: {ingestion.incomplete_record_count}")
    print(f"Malformed records:  {len(ingestion.malformed_records)}")

    if ingestion.malformed_records:
        print("\nMalformed record details:", file=sys.stderr)
        for issue in ingestion.malformed_records:
            print(f"  {issue.source_name}:{issue.line_number}: {issue.reason}", file=sys.stderr)

    if args.inventory:
        inventory = load_asset_inventory(Path(args.inventory))
        print(f"Asset inventory:    {len(inventory)} registered asset(s) ({inventory.source_name})")

    if args.external_peers:
        peers = load_external_peers(Path(args.external_peers))
        print(f"Approved peers:     {len(peers)} entry/entries ({peers.source_name})")

    return EXIT_VALIDATION_ERROR if ingestion.malformed_records else EXIT_OK


def _cmd_analyze(args: argparse.Namespace) -> int:
    inventory = load_asset_inventory(Path(args.inventory))
    ingestion = load_connections(Path(args.input), log_format=args.format)
    external_peers = (
        load_external_peers(Path(args.external_peers)) if args.external_peers else None
    )

    if args.strict and ingestion.malformed_records:
        print(
            f"Error: --strict aborted analysis because {len(ingestion.malformed_records)} "
            "malformed record(s) were found.",
            file=sys.stderr,
        )
        for issue in ingestion.malformed_records:
            print(f"  {issue.source_name}:{issue.line_number}: {issue.reason}", file=sys.stderr)
        return EXIT_VALIDATION_ERROR

    analysis = analyze_connections(
        ingestion=ingestion,
        inventory=inventory,
        external_peers=external_peers,
        is_demo=bool(args.demo),
    )
    output_path = Path(args.output)
    write_json_report(analysis, output_path)

    s = analysis["summary"]
    print(f"Analysis written:            {safe_source_name(str(output_path))}")
    print(f"Registered plant assets:     {s['registered_plant_asset_count']}")
    print(f"Observed devices (IPs):      {s['observed_device_count']}")
    print(f"Plant-asset connections:     {s['connections_involving_plant_assets']}")
    print(f"Registered-to-registered:    {s['registered_asset_communication_count']}")
    print(f"Approved external peers:     {s['approved_external_peer_count']}")
    print(f"Unregistered peers:          {s['unregistered_peer_count']}")
    print(f"Unregistered peer findings:  {s['unregistered_finding_count']}")
    print(f"Neither endpoint registered: {s['neither_registered_connection_count']}")
    print(f"Malformed records:           {s['malformed_record_count']}")
    return EXIT_OK


def _cmd_report(args: argparse.Namespace) -> int:
    if not args.json and not args.html and not args.csv:
        print(
            "Error: specify at least one output path (--json, --html, and/or --csv).",
            file=sys.stderr,
        )
        return EXIT_USAGE_OR_IO_ERROR

    analysis = load_analysis_report(Path(args.analysis))
    if args.json:
        out = Path(args.json)
        write_json_report(analysis, out)
        print(f"JSON report written: {safe_source_name(str(out))}")
    if args.csv:
        out = Path(args.csv)
        write_findings_csv(analysis, out)
        print(f"CSV report written:  {safe_source_name(str(out))}")
    if args.html:
        out = Path(args.html)
        write_html_report(analysis, out)
        print(f"HTML report written: {safe_source_name(str(out))}")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level ``argparse`` CLI parser."""
    parser = argparse.ArgumentParser(
        prog="python -m otsentinel",
        description="OT Sentinel V1.0 — Offline Unregistered-Peer Detection for OT Networks.",
    )
    parser.add_argument("--version", action="version", version=f"ot-sentinel {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_p = subparsers.add_parser(
        "validate",
        help="Validate Zeek log, plant asset CSV, and optional external-peer CSV.",
    )
    validate_p.add_argument("--input", required=True, help="Path to Zeek conn.log file.")
    validate_p.add_argument("--format", choices=VALID_FORMATS, default="auto")
    validate_p.add_argument("--inventory", help="Optional path to plant asset inventory CSV.")
    validate_p.add_argument(
        "--external-peers",
        help="Optional path to approved external-peer register CSV.",
    )
    validate_p.set_defaults(func=_cmd_validate)

    analyze_p = subparsers.add_parser(
        "analyze",
        help="Detect unregistered peers communicating with registered plant assets.",
    )
    analyze_p.add_argument("--inventory", required=True, help="Path to plant asset inventory CSV.")
    analyze_p.add_argument("--input", required=True, help="Path to Zeek conn.log file.")
    analyze_p.add_argument("--output", required=True, help="Output analysis JSON path.")
    analyze_p.add_argument("--format", choices=VALID_FORMATS, default="auto")
    analyze_p.add_argument(
        "--external-peers",
        help="Optional path to approved external-peer register CSV.",
    )
    analyze_p.add_argument(
        "--demo",
        action="store_true",
        help="Label output explicitly as demonstration data.",
    )
    analyze_p.add_argument(
        "--strict",
        action="store_true",
        help="Abort with exit code 1 if any malformed log records are found.",
    )
    analyze_p.set_defaults(func=_cmd_analyze)

    report_p = subparsers.add_parser(
        "report",
        help="Export JSON, CSV, and/or standalone HTML reports from an analysis JSON file.",
    )
    report_p.add_argument("--analysis", required=True, help="Path to analysis JSON file.")
    report_p.add_argument("--json", help="Output path for JSON analysis report.")
    report_p.add_argument("--csv", help="Output path for CSV findings export.")
    report_p.add_argument("--html", help="Output path for standalone HTML report.")
    report_p.set_defaults(func=_cmd_report)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning a POSIX exit code."""
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE_OR_IO_ERROR

    try:
        return int(args.func(args))
    except OTSentinelError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_VALIDATION_ERROR
    except OSError as exc:
        print(f"I/O Error: {exc}", file=sys.stderr)
        return EXIT_USAGE_OR_IO_ERROR
