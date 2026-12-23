"""OT Sentinel V1.0 — Local Streamlit Web Application.

Run locally on macOS / Apple Silicon with:
    streamlit run app.py

All processing runs strictly offline in memory. No uploaded files are sent
externally, no telemetry is collected, and no local filesystem paths are
displayed or embedded in exported reports.
"""

from __future__ import annotations

import html
import sys
from pathlib import Path
from typing import Any

# Ensure src/ is importable even when run directly via `streamlit run app.py`
# without an editable install.
_SRC_DIR = Path(__file__).resolve().parent / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

import streamlit as st

from otsentinel import __version__
from otsentinel.demo import DEMO_BANNER_TEXT, load_demo_dataset
from otsentinel.detection import analyze_connections
from otsentinel.exceptions import ExternalPeerError, IngestionError, InventoryError
from otsentinel.ingestion import VALID_FORMATS, load_connections_text
from otsentinel.inventory import load_asset_inventory_text, load_external_peers_text
from otsentinel.models import safe_source_name
from otsentinel.reporting import (
    render_findings_csv,
    render_html_report,
    render_json_report,
)

PAGES = (
    "Dashboard",
    "Asset Inventory",
    "Network Log Analysis",
    "Unknown Peer Findings",
    "Reports",
)

_CUSTOM_CSS = """
<style>
  .block-container { padding-top: 1.5rem; padding-bottom: 2rem; max-width: 1200px; }
  .ot-demo-banner {
    background: #362812;
    border: 1px solid #6b4c1a;
    color: #fcd34d;
    padding: 0.65rem 0.95rem;
    border-radius: 6px;
    font-weight: 600;
    font-size: 0.9rem;
    margin-bottom: 1rem;
  }
  .ot-card {
    background: #16202e;
    border: 1px solid #2a3a4f;
    border-radius: 6px;
    padding: 0.9rem 1rem;
    margin-bottom: 0.75rem;
  }
  .ot-kpi-val { font-size: 1.9rem; font-weight: 700; line-height: 1.15; }
  .ot-kpi-lbl { font-size: 0.82rem; color: #9eb0c4; margin-top: 0.2rem; }
  .ot-red { color: #fca5a5; }
  .ot-amber { color: #fcd34d; }
  .ot-green { color: #6ee7b7; }
  .ot-neutral { color: #e8eef5; }
  .ot-badge {
    display: inline-block;
    padding: 0.15rem 0.55rem;
    border-radius: 4px;
    font-size: 0.75rem;
    font-weight: 600;
    background: #3a181c;
    border: 1px solid #7a2c33;
    color: #fca5a5;
  }
  .ot-badge-amber {
    background: #362812;
    border-color: #6b4c1a;
    color: #fcd34d;
  }
  .ot-badge-green {
    background: #133126;
    border-color: #1f5c43;
    color: #6ee7b7;
  }
  section[data-testid="stSidebar"] { border-right: 1px solid #243347; }
</style>
"""


def _esc(value: Any, default: str = "—") -> str:
    if value is None or value == "":
        return default
    return html.escape(str(value), quote=True)


def _init_state() -> None:
    defaults: dict[str, Any] = {
        "inventory": None,
        "inventory_error": None,
        "external_peers": None,
        "external_peers_error": None,
        "ingestion": None,
        "ingestion_error": None,
        "analysis": None,
        "is_demo": False,
        "upload_nonce": 0,
    }
    for key, val in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = val


def _clear_all_data() -> None:
    st.session_state["inventory"] = None
    st.session_state["inventory_error"] = None
    st.session_state["external_peers"] = None
    st.session_state["external_peers_error"] = None
    st.session_state["ingestion"] = None
    st.session_state["ingestion_error"] = None
    st.session_state["analysis"] = None
    st.session_state["is_demo"] = False
    st.session_state["upload_nonce"] += 1


def _load_demo_environment() -> None:
    demo = load_demo_dataset()
    inventory = load_asset_inventory_text(
        demo.assets_csv,
        source_name=demo.assets_name,
        strict=False,
    )
    external_peers = load_external_peers_text(
        demo.external_peers_csv,
        source_name=demo.external_peers_name,
        strict=False,
    )
    ingestion = load_connections_text(
        demo.conn_log,
        source_name=demo.conn_log_name,
        log_format="auto",
    )
    analysis = analyze_connections(
        ingestion=ingestion,
        inventory=inventory,
        external_peers=external_peers,
        is_demo=True,
    )
    st.session_state["inventory"] = inventory
    st.session_state["inventory_error"] = None
    st.session_state["external_peers"] = external_peers
    st.session_state["external_peers_error"] = None
    st.session_state["ingestion"] = ingestion
    st.session_state["ingestion_error"] = None
    st.session_state["analysis"] = analysis
    st.session_state["is_demo"] = True
    st.session_state["upload_nonce"] += 1


def _render_demo_banner() -> None:
    if st.session_state.get("is_demo"):
        st.markdown(
            f'<div class="ot-demo-banner">{_esc(DEMO_BANNER_TEXT)}</div>',
            unsafe_allow_html=True,
        )


def _render_kpi(col: Any, label: str, value: int, tone: str = "neutral") -> None:
    col.markdown(
        f'<div class="ot-card">'
        f'<div class="ot-kpi-val ot-{tone}">{_esc(value)}</div>'
        f'<div class="ot-kpi-lbl">{_esc(label)}</div>'
        f"</div>",
        unsafe_allow_html=True,
    )


def _page_dashboard() -> None:
    st.title("Dashboard")
    st.caption(
        "Passive offline detection of unregistered endpoints communicating with registered "
        "plant assets."
    )
    _render_demo_banner()

    analysis = st.session_state.get("analysis")
    inventory = st.session_state.get("inventory")

    if analysis is None:
        c1, c2, c3, c4, c5 = st.columns(5)
        reg_count = len(inventory) if inventory is not None else 0
        _render_kpi(c1, "Registered Plant Assets", reg_count, "green")
        _render_kpi(c2, "Observed Devices (IPs)", 0, "neutral")
        _render_kpi(c3, "Unregistered Peers", 0, "neutral")
        _render_kpi(c4, "Approved External Peers", 0, "neutral")
        _render_kpi(c5, "Plant-Asset Connections", 0, "neutral")

        st.info(
            "No analysis has been run yet. Upload your plant asset CSV and Zeek connection log "
            "using **Asset Inventory** and **Network Log Analysis**, or click **Load Demo "
            "Environment** in the sidebar to explore sample fictional data."
        )
        return

    s = analysis["summary"]
    meta = analysis["metadata"]

    c1, c2, c3, c4, c5 = st.columns(5)
    _render_kpi(c1, "Registered Plant Assets", s["registered_plant_asset_count"], "green")
    _render_kpi(c2, "Observed Devices (IPs)", s["observed_device_count"], "neutral")
    _render_kpi(
        c3,
        "Unregistered Peers",
        s["unregistered_peer_count"],
        "red" if s["unregistered_peer_count"] else "green",
    )
    _render_kpi(
        c4,
        "Approved External Peers",
        s["approved_external_peer_count"],
        "amber" if s["approved_external_peer_count"] else "neutral",
    )
    _render_kpi(
        c5,
        "Plant-Asset Connections",
        s["connections_involving_plant_assets"],
        "neutral",
    )

    st.subheader("Connection Classification Breakdown")
    breakdown = [
        {
            "Classification": "Registered plant asset ↔ Registered plant asset",
            "Connections": s["registered_asset_communication_count"],
            "Interpretation": "Both endpoints appear in the plant asset inventory.",
        },
        {
            "Classification": "Approved external peer ↔ Plant asset",
            "Connections": s["approved_external_connection_count"],
            "Interpretation": "Matched an entry in the optional approved external-peer register.",
        },
        {
            "Classification": "Unregistered peer ↔ Plant asset",
            "Connections": s["unregistered_peer_connection_count"],
            "Interpretation": "Requires investigation (not automatically malicious or vendor).",
        },
        {
            "Classification": "Neither endpoint registered",
            "Connections": s["neither_registered_connection_count"],
            "Interpretation": "Not reported as communicating with a known plant asset.",
        },
    ]
    st.dataframe(breakdown, use_container_width=True, hide_index=True)

    st.subheader("Current Dataset Context")
    col_a, col_b = st.columns(2)
    with col_a:
        st.markdown(
            f"- **Asset Inventory:** `{meta['inventory_source_name']}`\n"
            f"- **Zeek Log:** `{meta['log_source_name']}` (`{meta['log_format']}`)\n"
            f"- **Approved External Register:** "
            f"`{meta['external_peers_source_name'] or 'not supplied'}`"
        )
    with col_b:
        st.markdown(
            f"- **Valid Records:** `{s['valid_record_count']}`\n"
            f"- **Malformed Log Lines:** `{s['malformed_record_count']}`\n"
            f"- **Time Window:** `{meta['first_seen'] or 'n/a'}` → `{meta['last_seen'] or 'n/a'}`"
        )


def _page_asset_inventory() -> None:
    st.title("Asset Inventory")
    st.caption("Upload and inspect registered plant assets from a CSV file.")
    _render_demo_banner()

    with st.expander("Required CSV columns", expanded=False):
        st.code(
            "asset_id,ip_address,hostname,asset_type,zone,criticality,description",
            language="text",
        )

    nonce = st.session_state["upload_nonce"]
    uploaded = st.file_uploader(
        "Upload Plant Asset Inventory CSV",
        type=["csv"],
        key=f"asset_uploader_{nonce}",
    )

    if uploaded is not None:
        try:
            text = uploaded.getvalue().decode("utf-8-sig")
            inventory = load_asset_inventory_text(
                text,
                source_name=safe_source_name(uploaded.name),
                strict=False,
            )
            st.session_state["inventory"] = inventory
            st.session_state["inventory_error"] = None
            st.session_state["is_demo"] = False
            st.session_state["analysis"] = None
        except UnicodeDecodeError:
            st.session_state["inventory_error"] = "Uploaded file is not valid UTF-8 text."
        except InventoryError as exc:
            st.session_state["inventory_error"] = str(exc)

    if st.session_state.get("inventory_error"):
        st.error(st.session_state["inventory_error"])

    inventory = st.session_state.get("inventory")
    if inventory is None:
        st.info("Upload a plant asset CSV above or click **Load Demo Environment** in the sidebar.")
        return

    st.success(
        f"Loaded **{len(inventory)}** registered plant asset(s) from `{inventory.source_name}`."
    )

    if inventory.issues:
        st.warning(
            f"Found **{len(inventory.issues)}** duplicate or invalid row(s) in "
            f"`{inventory.source_name}` (skipped during registration)."
        )
        st.dataframe(
            [issue.to_dict() for issue in inventory.issues],
            use_container_width=True,
            hide_index=True,
        )

    col_s, col_t, col_z = st.columns([2, 1, 1])
    query = col_s.text_input("Search by IP address, hostname, or asset ID", "")
    types = ["All", *sorted({a.asset_type for a in inventory.assets if a.asset_type})]
    zones = ["All", *sorted({a.zone for a in inventory.assets if a.zone})]
    selected_type = col_t.selectbox("Filter by Asset Type", types)
    selected_zone = col_z.selectbox("Filter by Zone", zones)

    filtered = [
        a.to_dict()
        for a in inventory.search(query)
        if (selected_type == "All" or a.asset_type == selected_type)
        and (selected_zone == "All" or a.zone == selected_zone)
    ]
    st.caption(f"Showing {len(filtered)} of {len(inventory)} registered asset(s).")
    st.dataframe(filtered, use_container_width=True, hide_index=True)


def _page_network_log_analysis() -> None:
    st.title("Network Log Analysis")
    st.caption(
        "Upload a Zeek connection log (JSON Lines or TSV) and an optional approved external-peer "
        "register, then run unregistered-peer detection."
    )
    _render_demo_banner()

    with st.expander("How Zeek identifies connection direction", expanded=False):
        st.markdown(
            "- **`id.orig_h` (Originator):** The endpoint that sent the first observed packet of "
            "the connection (the initiator).\n"
            "- **`id.resp_h` (Responder):** The endpoint that received and responded to the "
            "connection attempt.\n"
            "- **Protocol note:** OT Sentinel never infers an application protocol from a "
            "destination port number alone. If Zeek leaves `service` unset, it is shown as "
            "`not reported`."
        )

    nonce = st.session_state["upload_nonce"]
    col_log, col_fmt = st.columns([3, 1])
    log_upload = col_log.file_uploader(
        "Upload Zeek Connection Log (JSON Lines or TSV)",
        type=["log", "jsonl", "json", "tsv", "txt"],
        key=f"log_uploader_{nonce}",
    )
    selected_fmt = col_fmt.selectbox("Log Format", VALID_FORMATS, index=0)

    ext_upload = st.file_uploader(
        "Optional: Upload Approved External-Peer Register CSV",
        type=["csv"],
        key=f"ext_uploader_{nonce}",
        help=(
            "Columns: peer_id, ip_address_or_cidr, organization, purpose, "
            "approval_reference, valid_until"
        ),
    )

    if log_upload is not None:
        try:
            text = log_upload.getvalue().decode("utf-8")
            ingestion = load_connections_text(
                text,
                source_name=safe_source_name(log_upload.name),
                log_format=selected_fmt,
            )
            st.session_state["ingestion"] = ingestion
            st.session_state["ingestion_error"] = None
            st.session_state["is_demo"] = False
            st.session_state["analysis"] = None
        except UnicodeDecodeError:
            st.session_state["ingestion_error"] = "Uploaded Zeek log is not valid UTF-8 text."
        except IngestionError as exc:
            st.session_state["ingestion_error"] = str(exc)

    if ext_upload is not None:
        try:
            text = ext_upload.getvalue().decode("utf-8-sig")
            peers = load_external_peers_text(
                text,
                source_name=safe_source_name(ext_upload.name),
                strict=False,
            )
            st.session_state["external_peers"] = peers
            st.session_state["external_peers_error"] = None
            st.session_state["is_demo"] = False
            st.session_state["analysis"] = None
        except UnicodeDecodeError:
            st.session_state["external_peers_error"] = (
                "Approved external-peer register is not valid UTF-8 text."
            )
        except ExternalPeerError as exc:
            st.session_state["external_peers_error"] = str(exc)

    if st.session_state.get("ingestion_error"):
        st.error(st.session_state["ingestion_error"])
    if st.session_state.get("external_peers_error"):
        st.error(st.session_state["external_peers_error"])

    ingestion = st.session_state.get("ingestion")
    inventory = st.session_state.get("inventory")
    external_peers = st.session_state.get("external_peers")

    if ingestion is not None:
        st.success(
            f"Parsed **{len(ingestion.records)}** valid connection record(s) from "
            f"`{ingestion.source_name}` (`{ingestion.format_name}`)."
        )
        if ingestion.malformed_records:
            st.warning(
                f"Detected **{len(ingestion.malformed_records)}** malformed log line(s). "
                "They will be excluded from classification and listed in reports."
            )
            st.dataframe(
                [issue.to_dict() for issue in ingestion.malformed_records],
                use_container_width=True,
                hide_index=True,
            )
        if ingestion.records:
            st.subheader("Parsed Connection Records Preview")
            preview_rows = [
                {
                    "line": r.line_number,
                    "timestamp": r.timestamp or "—",
                    "id.orig_h": r.originator_ip,
                    "id.resp_h": r.responder_ip,
                    "proto": r.proto,
                    "id.resp_p": r.dest_port if r.dest_port is not None else "unset",
                    "service": r.service or "not reported",
                    "conn_state": r.conn_state or "—",
                    "orig_bytes": r.orig_bytes if r.orig_bytes is not None else "—",
                    "resp_bytes": r.resp_bytes if r.resp_bytes is not None else "—",
                }
                for r in ingestion.records[:200]
            ]
            st.dataframe(preview_rows, use_container_width=True, hide_index=True)

    if external_peers is not None:
        st.info(
            f"Optional approved external-peer register loaded: **{len(external_peers)}** entry/"
            f"entries from `{external_peers.source_name}`."
        )
        if external_peers.issues:
            st.warning(
                f"Found **{len(external_peers.issues)}** invalid row(s) in "
                f"`{external_peers.source_name}`."
            )
            st.dataframe(
                [issue.to_dict() for issue in external_peers.issues],
                use_container_width=True,
                hide_index=True,
            )

    can_analyze = inventory is not None and ingestion is not None
    if not can_analyze:
        st.info(
            "Both a **Plant Asset Inventory CSV** (Page 2) and a **Zeek Connection Log** "
            "are required before running analysis."
        )

    if st.button("Analyse Connections", type="primary", disabled=not can_analyze):
        analysis = analyze_connections(
            ingestion=ingestion,
            inventory=inventory,
            external_peers=external_peers,
            is_demo=bool(st.session_state.get("is_demo")),
        )
        st.session_state["analysis"] = analysis
        s = analysis["summary"]
        st.success(
            f"Analysis complete: **{s['unregistered_finding_count']}** "
            "unregistered-peer finding(s) "
            f"across **{s['unregistered_peer_count']}** unregistered IP(s), and "
            f"**{s['approved_external_peer_count']}** approved external peer(s)."
        )


def _page_findings() -> None:
    st.title("Unknown Peer Findings")
    st.caption(
        "Unregistered endpoints communicating with registered plant assets. Every finding "
        "requires human investigation and is never labeled malicious automatically."
    )
    _render_demo_banner()

    analysis = st.session_state.get("analysis")
    if analysis is None:
        st.info("Run an analysis on **Network Log Analysis** or click **Load Demo Environment**.")
        return

    tab_unreg, tab_approved = st.tabs(
        [
            f"Unregistered Peers ({len(analysis['findings'])})",
            f"Approved External Peers ({len(analysis['approved_external_peers'])})",
        ]
    )

    with tab_unreg:
        findings = analysis["findings"]
        if not findings:
            st.success(
                "No unregistered peers communicating with registered plant assets were observed."
            )
        else:
            table_rows = [
                {
                    "Finding ID": f["finding_id"],
                    "Unknown Peer IP": f["unknown_peer_ip"],
                    "Plant Asset": f"{f['plant_asset_id']} ({f['plant_asset_ip']})",
                    "Direction": f["direction_label"],
                    "Proto / Port": (
                        f"{f['proto']}/{f['dest_port'] if f['dest_port'] is not None else 'unset'}"
                    ),
                    "Time Observed": f["first_seen"] or "—",
                    "Connections": f["connection_count"],
                    "Status": f["investigation_status"],
                }
                for f in findings
            ]
            st.dataframe(table_rows, use_container_width=True, hide_index=True)

            st.subheader("Inspect Finding Evidence")
            options = {
                f"{f['finding_id']} — {f['unknown_peer_ip']} ↔ {f['plant_asset_id']} "
                f"({f['proto']}/{f['dest_port'] if f['dest_port'] is not None else 'unset'})": f
                for f in findings
            }
            selected_label = st.selectbox("Select a finding", list(options.keys()))
            chosen = options[selected_label]

            services = ", ".join(chosen["services"]) if chosen["services"] else "not reported"
            st.markdown(
                f'<div class="ot-card">'
                f'<span class="ot-badge">{_esc(chosen["investigation_status"])}</span>'
                f'<h4 style="margin:0.6rem 0 0.4rem">{_esc(chosen["finding_id"])} — '
                f"Unregistered peer <code>{_esc(chosen['unknown_peer_ip'])}</code> ↔ "
                f"{_esc(chosen['plant_asset_type'])} {_esc(chosen['plant_asset_id'])} "
                f"(<code>{_esc(chosen['plant_asset_ip'])}</code>)</h4>"
                f"<p><strong>Hostname:</strong> {_esc(chosen['plant_asset_hostname'])} | "
                f"<strong>Zone:</strong> {_esc(chosen['plant_asset_zone'])}</p>"
                f"<p><strong>Initiator (id.orig_h):</strong> "
                f"<code>{_esc(chosen['initiator_ip'])}</code> | "
                f"<strong>Responder (id.resp_h):</strong> "
                f"<code>{_esc(chosen['responder_ip'])}</code> | "
                f"<strong>Direction:</strong> {_esc(chosen['direction_label'])}</p>"
                f"<p><strong>Protocol / Port:</strong> <code>{_esc(chosen['proto'])}/"
                f"{_esc(chosen['dest_port'], 'unset')}</code> | "
                f"<strong>Zeek Service:</strong> {_esc(services)} | "
                f"<strong>Bytes (Orig/Resp):</strong> {_esc(chosen['total_orig_bytes'])} / "
                f"{_esc(chosen['total_resp_bytes'])}</p>"
                f"<p><strong>Why flagged:</strong> {_esc(chosen['reason'])}</p>"
                f"<p><strong>Suggested Investigation Action:</strong> "
                f"{_esc(chosen['suggested_action'])}</p>"
                f"</div>",
                unsafe_allow_html=True,
            )
            st.caption("Underlying Zeek connection records supporting this finding:")
            st.dataframe(chosen["connections"], use_container_width=True, hide_index=True)

    with tab_approved:
        approved = analysis["approved_external_peers"]
        if not approved:
            st.info(
                "No connections matched an approved external-peer register entry (or no register "
                "was supplied)."
            )
        else:
            rows = [
                {
                    "Entry ID": a["entry_id"],
                    "External IP": a["external_peer_ip"],
                    "Peer ID": a["peer_id"],
                    "Organization": a["organization"],
                    "Purpose": a["purpose"],
                    "Approval Ref": a["approval_reference"],
                    "Valid Until": a["valid_until"] or "none",
                    "Approval Status": a["approval_validity"],
                    "Plant Asset": f"{a['plant_asset_id']} ({a['plant_asset_ip']})",
                    "Direction": a["direction_label"],
                    "Proto / Port": (
                        f"{a['proto']}/{a['dest_port'] if a['dest_port'] is not None else 'unset'}"
                    ),
                    "Connections": a["connection_count"],
                }
                for a in approved
            ]
            st.dataframe(rows, use_container_width=True, hide_index=True)


def _page_reports() -> None:
    st.title("Reports")
    st.caption("Download dynamically generated offline reports from the current analysis.")
    _render_demo_banner()

    analysis = st.session_state.get("analysis")
    if analysis is None:
        st.info("Run an analysis first to enable JSON, HTML, and CSV report downloads.")
        return

    json_payload = render_json_report(analysis)
    html_payload = render_html_report(analysis)
    csv_payload = render_findings_csv(analysis)

    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown("### JSON Report")
        st.caption("Deterministic, key-sorted machine-readable analysis with full evidence.")
        st.download_button(
            label="Download JSON Report",
            data=json_payload.encode("utf-8"),
            file_name="ot_sentinel_analysis.json",
            mime="application/json",
            use_container_width=True,
        )
    with c2:
        st.markdown("### HTML Report")
        st.caption("Standalone offline HTML5 report with strict escaping and zero external assets.")
        st.download_button(
            label="Download HTML Report",
            data=html_payload.encode("utf-8"),
            file_name="ot_sentinel_report.html",
            mime="text/html",
            use_container_width=True,
        )
    with c3:
        st.markdown("### CSV Findings")
        st.caption("Spreadsheet-safe export of unregistered-peer findings for review tracking.")
        st.download_button(
            label="Download CSV Findings",
            data=csv_payload.encode("utf-8"),
            file_name="ot_sentinel_findings.csv",
            mime="text/csv",
            use_container_width=True,
        )

    st.subheader("Report Privacy & Safety Checks")
    st.markdown(
        "- No local macOS absolute paths are embedded in any export.\n"
        "- HTML reports escape all untrusted fields and load zero external scripts, "
        "fonts, or APIs.\n"
        "- CSV exports guard against spreadsheet formula injection.\n"
        "- All processing happens locally inside this Python session."
    )


def main() -> None:
    st.set_page_config(
        page_title="OT Sentinel — OT Network Visibility",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    st.markdown(_CUSTOM_CSS, unsafe_allow_html=True)
    _init_state()

    with st.sidebar:
        st.markdown("## OT Sentinel")
        st.caption(f"v{__version__} • Offline OT Visibility")
        page = st.radio("Navigation", PAGES, label_visibility="collapsed")
        st.divider()
        if st.button("Load Demo Environment", use_container_width=True):
            _load_demo_environment()
            st.rerun()
        if st.button("Clear Data", use_container_width=True):
            _clear_all_data()
            st.rerun()
        st.divider()
        if st.session_state.get("is_demo"):
            st.warning(DEMO_BANNER_TEXT)
        else:
            st.caption("Ready for user-supplied CSV & Zeek logs. Zero data leaves this machine.")

    if page == "Dashboard":
        _page_dashboard()
    elif page == "Asset Inventory":
        _page_asset_inventory()
    elif page == "Network Log Analysis":
        _page_network_log_analysis()
    elif page == "Unknown Peer Findings":
        _page_findings()
    else:
        _page_reports()


if __name__ == "__main__":
    main()
