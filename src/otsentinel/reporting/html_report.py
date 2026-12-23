"""Standalone offline HTML report generator for OT Sentinel V1.0.

What it does:
    Renders a dynamic V1.0 unregistered-peer analysis into a self-contained,
    responsive HTML5 report with inline CSS and zero external dependencies.

Why it exists:
    OT security engineers often share review reports inside air-gapped or
    restricted networks without external CDNs, JavaScript, or web fonts.

How it works:
    Escapes every dynamic value via ``html.escape(..., quote=True)`` and
    sanitizes source names via ``safe_source_name()`` so neither XSS payloads
    nor local macOS filesystem paths can enter generated HTML.

How it relates to OT cybersecurity:
    Clean, honest evidence presentation helps engineers verify why each
    unregistered peer was flagged without fear-mongering or false certainty.
"""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from otsentinel.exceptions import ReportError
from otsentinel.models import safe_source_name

_CSS = """
:root {
  --bg: #0f1722;
  --surface: #16202e;
  --surface-alt: #1b2838;
  --ink: #e8eef5;
  --muted: #9eb0c4;
  --line: #2a3a4f;
  --green-bg: #133126;
  --green-ink: #6ee7b7;
  --green-line: #1f5c43;
  --amber-bg: #362812;
  --amber-ink: #fcd34d;
  --amber-line: #6b4c1a;
  --red-bg: #3a181c;
  --red-ink: #fca5a5;
  --red-line: #7a2c33;
  --accent: #60a5fa;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: var(--sans);
  font-size: 14px;
  line-height: 1.5;
  background: var(--bg);
  color: var(--ink);
}
header {
  background: #0b121b;
  border-bottom: 2px solid #2b4566;
  padding: 26px 24px 20px;
}
.container { max-width: 1180px; margin: 0 auto; }
header h1 { margin: 0 0 4px; font-size: 23px; font-weight: 700; letter-spacing: -0.01em; }
.tagline { margin: 0; color: var(--muted); font-size: 13.5px; }
.demo-banner {
  margin-top: 14px;
  padding: 10px 14px;
  border-radius: 5px;
  background: var(--amber-bg);
  border: 1px solid var(--amber-line);
  color: var(--amber-ink);
  font-weight: 600;
  font-size: 13px;
}
.meta-strip {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 20px;
  margin-top: 12px;
  font-size: 12px;
  color: var(--muted);
}
.meta-strip strong { color: var(--ink); font-weight: 600; }
nav.toc {
  background: var(--surface);
  border-bottom: 1px solid var(--line);
  padding: 10px 24px;
}
nav.toc .links { display: flex; flex-wrap: wrap; gap: 8px 18px; font-size: 13px; }
nav.toc a { color: var(--accent); text-decoration: none; font-weight: 500; }
nav.toc a:hover { text-decoration: underline; }
main { padding: 22px 24px; }
section {
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: 6px;
  padding: 18px 20px;
  margin-bottom: 18px;
}
h2 {
  margin: 0 0 12px;
  font-size: 16px;
  font-weight: 700;
  border-bottom: 1px solid var(--line);
  padding-bottom: 8px;
}
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
  gap: 12px;
}
.kpi {
  background: var(--surface-alt);
  border: 1px solid var(--line);
  border-radius: 5px;
  padding: 12px 14px;
}
.kpi .value { font-size: 26px; font-weight: 700; line-height: 1.2; }
.kpi .label { font-size: 12px; color: var(--muted); margin-top: 2px; }
.kpi.unreg .value { color: var(--red-ink); }
.kpi.approved .value { color: var(--amber-ink); }
.kpi.ok .value { color: var(--green-ink); }
.table-wrap { width: 100%; overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
th, td {
  text-align: left;
  padding: 8px 10px;
  border-bottom: 1px solid var(--line);
  vertical-align: top;
}
th { background: var(--surface-alt); color: #cbd8e6; font-weight: 600; white-space: nowrap; }
tbody tr:hover { background: #1d2c3f; }
.mono { font-family: var(--mono); font-size: 12px; }
.muted { color: var(--muted); }
.badge {
  display: inline-block;
  padding: 2px 7px;
  border-radius: 4px;
  font-size: 11px;
  font-weight: 600;
  border: 1px solid transparent;
  white-space: nowrap;
}
.badge-red {
  background: var(--red-bg);
  color: var(--red-ink);
  border-color: var(--red-line);
}
.badge-amber {
  background: var(--amber-bg);
  color: var(--amber-ink);
  border-color: var(--amber-line);
}
.badge-green {
  background: var(--green-bg);
  color: var(--green-ink);
  border-color: var(--green-line);
}
.finding-card {
  border: 1px solid var(--line);
  border-left: 4px solid var(--red-ink);
  border-radius: 5px;
  padding: 14px 16px;
  margin-bottom: 12px;
  background: var(--surface-alt);
}
.finding-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 8px;
}
.finding-title { font-weight: 600; font-size: 14px; }
.finding-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 6px 16px;
  font-size: 12.5px;
  margin: 8px 0;
}
details { margin-top: 8px; }
summary { cursor: pointer; color: var(--accent); font-size: 12.5px; font-weight: 500; }
pre {
  background: #0d1520;
  border: 1px solid var(--line);
  border-radius: 4px;
  padding: 10px 12px;
  overflow-x: auto;
  font-family: var(--mono);
  font-size: 11.5px;
  color: #d6e2ef;
}
ul.limitations { margin: 0; padding-left: 20px; color: #d5e0ec; }
ul.limitations li { margin-bottom: 6px; }
.empty { color: var(--muted); font-style: italic; margin: 6px 0; }
footer { text-align: center; color: var(--muted); font-size: 12px; padding: 8px 24px 28px; }
@media (max-width: 760px) {
  header, nav.toc, main { padding-left: 14px; padding-right: 14px; }
  section { padding: 14px; }
}
@media print {
  body { background: #ffffff; color: #111; }
  header { background: #ffffff; color: #111; border-bottom: 2px solid #333; }
  section, .kpi, .finding-card { background: #ffffff; border-color: #bbb; color: #111; }
  th { background: #eee; color: #111; }
  nav.toc { display: none; }
}
"""


def _esc(value: Any, default: str = "—") -> str:
    if value is None or value == "":
        return default
    return html.escape(str(value), quote=True)


def _render_findings(findings: list[dict[str, Any]]) -> str:
    if not findings:
        return (
            '<p class="empty">No unregistered peers communicating with registered plant '
            "assets were observed in this dataset.</p>"
        )

    cards: list[str] = []
    for item in findings:
        services = item.get("services") or []
        service_text = ", ".join(services) if services else "not reported"
        conn_states = ", ".join(item.get("conn_states") or []) or "—"
        asset_label = f"{_esc(item.get('plant_asset_id'))} ({_esc(item.get('plant_asset_ip'))})"
        time_window = (
            f"{_esc(item.get('first_seen'))} to {_esc(item.get('last_seen'))}"
            if item.get("first_seen") or item.get("last_seen")
            else "No timestamps available"
        )
        evidence_json = html.escape(
            json.dumps(item.get("connections", []), indent=2, sort_keys=True),
            quote=True,
        )
        cards.append(
            '<article class="finding-card">'
            '<div class="finding-head">'
            f'<span class="finding-title"><span class="mono">{_esc(item.get("finding_id"))}</span>'
            f' — Unregistered peer <span class="mono">{_esc(item.get("unknown_peer_ip"))}</span>'
            f" &harr; {asset_label}</span>"
            f'<span class="badge badge-red">{_esc(item.get("investigation_status"))}</span>'
            "</div>"
            '<div class="finding-grid">'
            f"<div><strong>Plant Asset Hostname:</strong> "
            f"{_esc(item.get('plant_asset_hostname'))}</div>"
            f"<div><strong>Plant Asset Type:</strong> {_esc(item.get('plant_asset_type'))}</div>"
            f"<div><strong>Initiator (id.orig_h):</strong> "
            f'<span class="mono">{_esc(item.get("initiator_ip"))}</span></div>'
            f"<div><strong>Responder (id.resp_h):</strong> "
            f'<span class="mono">{_esc(item.get("responder_ip"))}</span></div>'
            f"<div><strong>Direction:</strong> {_esc(item.get('direction_label'))}</div>"
            f"<div><strong>Proto / Dest Port:</strong> "
            f'<span class="mono">{_esc(item.get("proto"))} / '
            f"{_esc(item.get('dest_port'), 'unset')}</span></div>"
            f"<div><strong>Zeek Service:</strong> {_esc(service_text)}</div>"
            f"<div><strong>Connections:</strong> "
            f"{_esc(item.get('connection_count'))} (states: {_esc(conn_states)})</div>"
            f'<div><strong>Bytes (Orig / Resp):</strong> <span class="mono">'
            f"{_esc(item.get('total_orig_bytes'))} / "
            f"{_esc(item.get('total_resp_bytes'))}</span></div>"
            f'<div><strong>Time Observed:</strong> <span class="mono">{time_window}</span></div>'
            "</div>"
            f"<p><strong>Why flagged:</strong> {_esc(item.get('reason'))}</p>"
            f"<p><strong>Suggested Investigation Action:</strong> "
            f"{_esc(item.get('suggested_action'))}</p>"
            "<details><summary>Supporting Zeek connection records (JSON)</summary>"
            f"<pre>{evidence_json}</pre></details>"
            "</article>"
        )
    return "".join(cards)


def _render_approved_table(approved: list[dict[str, Any]]) -> str:
    if not approved:
        return (
            '<p class="empty">No connections matched an approved external-peer register entry.</p>'
        )
    rows: list[str] = []
    for item in approved:
        validity = str(item.get("approval_validity", "no_expiry"))
        badge_cls = "badge-amber" if validity == "expired" else "badge-green"
        services = ", ".join(item.get("services") or []) or "not reported"
        rows.append(
            "<tr>"
            f'<td class="mono">{_esc(item.get("external_peer_ip"))}</td>'
            f'<td class="mono">{_esc(item.get("peer_id"))}</td>'
            f"<td>{_esc(item.get('organization'))}</td>"
            f"<td>{_esc(item.get('purpose'))}</td>"
            f'<td class="mono">{_esc(item.get("approval_reference"))}</td>'
            f'<td class="mono">{_esc(item.get("valid_until"), "none")}</td>'
            f'<td><span class="badge {badge_cls}">{_esc(validity)}</span></td>'
            f'<td class="mono">{_esc(item.get("plant_asset_id"))} '
            f"({_esc(item.get('plant_asset_ip'))})</td>"
            f"<td>{_esc(item.get('direction_label'))}</td>"
            f'<td class="mono">{_esc(item.get("proto"))}/'
            f"{_esc(item.get('dest_port'), 'unset')}</td>"
            f"<td>{_esc(services)}</td>"
            f"<td>{_esc(item.get('connection_count'))}</td>"
            "</tr>"
        )
    return (
        '<div class="table-wrap"><table><thead><tr>'
        "<th>External IP</th><th>Peer ID</th><th>Organization</th><th>Purpose</th>"
        "<th>Approval Ref</th><th>Valid Until</th><th>Status</th><th>Plant Asset</th>"
        "<th>Direction</th><th>Proto/Port</th><th>Service</th><th>Count</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
    )


def _render_assets_table(assets: list[dict[str, Any]]) -> str:
    if not assets:
        return '<p class="empty">No registered plant assets were supplied.</p>'
    rows: list[str] = []
    for asset in assets:
        rows.append(
            "<tr>"
            f'<td class="mono">{_esc(asset.get("asset_id"))}</td>'
            f'<td class="mono">{_esc(asset.get("ip_address"))}</td>'
            f"<td>{_esc(asset.get('hostname'))}</td>"
            f"<td>{_esc(asset.get('asset_type'))}</td>"
            f"<td>{_esc(asset.get('zone'))}</td>"
            f"<td>{_esc(asset.get('criticality'))}</td>"
            f"<td>{_esc(asset.get('description'))}</td>"
            "</tr>"
        )
    return (
        '<div class="table-wrap"><table><thead><tr>'
        "<th>Asset ID</th><th>IP Address</th><th>Hostname</th><th>Asset Type</th>"
        "<th>Zone</th><th>Criticality</th><th>Description</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
    )


def _render_issues_table(issues: list[dict[str, Any]], empty_msg: str) -> str:
    if not issues:
        return f'<p class="empty">{_esc(empty_msg)}</p>'
    rows = []
    for item in issues:
        rows.append(
            "<tr>"
            f'<td class="mono">{_esc(safe_source_name(str(item.get("source_name", ""))))}</td>'
            f'<td class="mono">{_esc(item.get("line_number"))}</td>'
            f"<td>{_esc(item.get('reason'))}</td>"
            f'<td class="mono">{_esc(item.get("raw_snippet"))}</td>'
            "</tr>"
        )
    return (
        '<div class="table-wrap"><table><thead><tr>'
        "<th>Source</th><th>Line</th><th>Reason</th><th>Snippet</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
    )


def render_html_report(analysis: dict[str, Any]) -> str:
    """Render a standalone, escaped, path-free HTML5 report."""
    meta = analysis.get("metadata", {})
    summary = analysis.get("summary", {})
    is_demo = bool(meta.get("is_demo_data"))
    banner_html = (
        f'<div class="demo-banner">{_esc(meta.get("data_label"))}</div>' if is_demo else ""
    )

    log_name = safe_source_name(str(meta.get("log_source_name", "")))
    inv_name = safe_source_name(str(meta.get("inventory_source_name", "")))
    ext_raw = meta.get("external_peers_source_name")
    ext_name = safe_source_name(str(ext_raw)) if ext_raw else "not supplied"
    time_range = (
        f"{_esc(meta.get('first_seen'))} to {_esc(meta.get('last_seen'))}"
        if meta.get("first_seen") or meta.get("last_seen")
        else "No timestamps available"
    )

    unreg_cls = " unreg" if summary.get("unregistered_peer_count", 0) else " ok"
    approved_cls = " approved" if summary.get("approved_external_peer_count", 0) else ""
    limitations_html = "".join(f"<li>{_esc(item)}</li>" for item in analysis.get("limitations", []))
    issues_html = _render_issues_table(
        analysis.get("malformed_records", []),
        "No malformed Zeek log records reported.",
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>OT Sentinel Report — {_esc(log_name)}</title>
  <style>{_CSS}</style>
</head>
<body>
  <header>
    <div class="container">
      <h1>OT Sentinel — Unregistered Peer Analysis Report</h1>
      <p class="tagline">Offline identification of unregistered endpoints communicating with
        registered plant assets</p>
      {banner_html}
      <div class="meta-strip">
        <span><strong>Plant Inventory:</strong> <span class="mono">{_esc(inv_name)}</span></span>
        <span><strong>Zeek Log:</strong> <span class="mono">{_esc(log_name)}</span>
          ({_esc(meta.get("log_format"))})</span>
        <span><strong>Approved External Register:</strong>
          <span class="mono">{_esc(ext_name)}</span></span>
        <span><strong>Time Window:</strong> <span class="mono">{time_range}</span></span>
        <span><strong>Schema:</strong> v{_esc(analysis.get("schema_version"))}</span>
      </div>
    </div>
  </header>

  <nav class="toc" aria-label="Report sections">
    <div class="container links">
      <a href="#summary">Summary</a>
      <a href="#findings">Unregistered Peer Findings</a>
      <a href="#approved">Approved External Peers</a>
      <a href="#assets">Registered Plant Assets</a>
      <a href="#quality">Validation Issues</a>
      <a href="#limitations">Limitations</a>
    </div>
  </nav>

  <main class="container">
    <section id="summary">
      <h2>Executive Summary</h2>
      <div class="kpi-grid">
        <div class="kpi ok">
          <div class="value">{_esc(summary.get("registered_plant_asset_count", 0))}</div>
          <div class="label">Registered Plant Assets</div>
        </div>
        <div class="kpi">
          <div class="value">{_esc(summary.get("observed_device_count", 0))}</div>
          <div class="label">Observed Devices (IPs)</div>
        </div>
        <div class="kpi{unreg_cls}">
          <div class="value">{_esc(summary.get("unregistered_peer_count", 0))}</div>
          <div class="label">Unregistered Peers</div>
        </div>
        <div class="kpi{approved_cls}">
          <div class="value">{_esc(summary.get("approved_external_peer_count", 0))}</div>
          <div class="label">Approved External Peers</div>
        </div>
        <div class="kpi">
          <div class="value">{_esc(summary.get("connections_involving_plant_assets", 0))}</div>
          <div class="label">Plant-Asset Connections</div>
        </div>
        <div class="kpi">
          <div class="value">{_esc(summary.get("registered_asset_communication_count", 0))}</div>
          <div class="label">Plant-to-Plant Connections</div>
        </div>
        <div class="kpi">
          <div class="value">{_esc(summary.get("neither_registered_connection_count", 0))}</div>
          <div class="label">Neither Endpoint Registered</div>
        </div>
        <div class="kpi">
          <div class="value">{_esc(summary.get("malformed_record_count", 0))}</div>
          <div class="label">Malformed Log Lines</div>
        </div>
      </div>
      <p class="muted" style="margin-top:12px">
        In Zeek connection logs, <span class="mono">id.orig_h</span> is the connection originator
        (initiator) and <span class="mono">id.resp_h</span> is the responder.
      </p>
    </section>

    <section id="findings">
      <h2>Unregistered Peer Findings (Requires Investigation)</h2>
      <p class="muted">
        These endpoints were not present in the registered plant asset inventory and did not match
        an approved external-peer register entry. They are flagged for human review — not labeled
        malicious or attributed to a vendor.
      </p>
      {_render_findings(analysis.get("findings", []))}
    </section>

    <section id="approved">
      <h2>Approved External Peers</h2>
      {_render_approved_table(analysis.get("approved_external_peers", []))}
    </section>

    <section id="assets">
      <h2>Registered Plant Asset Inventory</h2>
      {_render_assets_table(analysis.get("registered_assets", []))}
    </section>

    <section id="quality">
      <h2>Validation &amp; Malformed Records</h2>
      {issues_html}
    </section>

    <section id="limitations">
      <h2>Limitations &amp; Interpretation Guidance</h2>
      <ul class="limitations">{limitations_html}</ul>
    </section>
  </main>

  <footer>
    Generated offline by OT Sentinel v1.0.0 — zero external scripts, APIs, fonts, or telemetry.
  </footer>
</body>
</html>
"""


def write_html_report(analysis: dict[str, Any], output_path: Path) -> None:
    """Write a standalone HTML report to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        output_path.write_text(render_html_report(analysis), encoding="utf-8")
    except OSError as exc:
        raise ReportError(
            f"Unable to write HTML report '{safe_source_name(str(output_path))}': {exc}"
        ) from exc
