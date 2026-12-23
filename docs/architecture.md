# Architecture (OT Sentinel V1.0)

## Single-Purpose V1.0 Focus

OT Sentinel V1.0 answers one core OT visibility question cleanly:

> **Which unregistered network endpoints are communicating with registered plant assets?**

All detection logic is strictly dynamic — zero IP addresses, device counts, relationships, vendor identities, or expected findings are hardcoded anywhere in `src/otsentinel/`.

## Pipeline Diagram

```mermaid
flowchart LR
    A["Plant Asset Inventory (CSV)"] --> B["AssetInventory (assets.py)"]
    C["Zeek conn.log (JSONL / TSV)"] --> D["Zeek Ingestion (zeek_json / zeek_tsv)"]
    E["Optional Approved External Peers (CSV)"] --> F["ExternalPeerRegister (external_peers.py)"]
    B --> G["Detection Engine (detection/engine.py)"]
    D --> G
    F --> G
    G --> H["Analysis Dictionary (v1.0)"]
    H --> I["JSON Report"]
    H --> J["CSV Findings Export"]
    H --> K["Standalone HTML Report"]
    H --> L["Streamlit Local Web UI (app.py)"]
```

## Module Map

| Path | Responsibility |
| --- | --- |
| `app.py` | 5-page local Streamlit web application (`Dashboard`, `Asset Inventory`, `Network Log Analysis`, `Unknown Peer Findings`, `Reports`). |
| `src/otsentinel/models.py` | Immutable dataclasses and `safe_source_name()` basename sanitizer (prevents absolute path leaks). |
| `src/otsentinel/exceptions.py` | Domain exceptions (`OTSentinelError`, `IngestionError`, `InventoryError`, `ExternalPeerError`, `ReportError`). |
| `src/otsentinel/ingestion/` | Unified Zeek JSON Lines & header-driven TSV parsers supporting both file paths and in-memory browser uploads. |
| `src/otsentinel/inventory/assets.py` | Plant asset inventory CSV parser with strict (CLI) and non-strict issue-collecting (UI) modes, search, and IP normalization. |
| `src/otsentinel/inventory/external_peers.py` | Optional approved vendor/external-peer CSV parser supporting single IPs, CIDR longest-prefix matching, and `valid_until` expiry notes. |
| `src/otsentinel/detection/engine.py` | Exact 8-step unregistered-peer classifier producing neutral, evidence-backed findings marked `Requires investigation`. |
| `src/otsentinel/reporting/` | Deterministic JSON, formula-safe CSV, and XSS-escaped standalone HTML5 report generators. |
| `src/otsentinel/demo.py` | Optional loader for fictional sample files inside `data/demo/`. Never used automatically. |
| `src/otsentinel/cli.py` | Scriptable CLI (`validate`, `analyze`, `report`). |

## Classification Rules

For every validated Zeek connection (`id.orig_h` → `id.resp_h`):

1. **Both endpoints in plant inventory** → `registered_asset_communication` (not flagged).
2. **Neither endpoint in plant inventory** → `neither_registered` (counted separately; never falsely reported as talking to a plant asset).
3. **One endpoint in plant inventory, other matches optional approved external-peer register** → `approved_external_peer` (displayed separately with approval metadata and validity note).
4. **One endpoint in plant inventory, other matches neither** → `unregistered_peer` finding marked `Requires investigation`, recording initiator, responder, direction (`toward plant asset` vs. `by plant asset`), timestamps, protocol, destination port, Zeek `service` verbatim, supporting connection metadata, and suggested investigation action.
