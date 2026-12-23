# OT Sentinel (v1.0.0)

**Offline OT network visibility tool for identifying unregistered endpoints communicating with registered plant assets.**

> **Disclaimer:** OT Sentinel is an **educational, offline research prototype**. It is **not** a production-validated OT security system, intrusion detector, or certified compliance tool. It has **no official affiliation** with Aramco, OWASP, Zeek, or Google Summer of Code.

---

## What OT Sentinel Does

Industrial environments (water plants, substations, factories) maintain an approved inventory of known operational assets—such as PLCs, SCADA servers, HMIs, historians, and engineering workstations.

**OT Sentinel V1.0 answers one critical visibility question:**

> *Are any unknown or unregistered network endpoints communicating with our registered plant assets?*

Given:
1. A **Plant Asset Inventory CSV** (required)
2. A **Zeek `conn.log`** in JSON Lines or TSV format (required)
3. An **Approved External-Peer Register CSV** (optional — for documented vendor/partner IPs or CIDRs)

OT Sentinel dynamically inspects every connection, distinguishes registered plant-to-plant traffic from approved external peers and unregistered peers, records who initiated each connection, and presents full supporting evidence for human review.

## What Problem This Addresses

In Operational Technology (OT) networks, active scanning can disrupt sensitive controllers. Security engineers rely on passive metadata such as Zeek connection logs to discover unexpected hosts—for example, an unrecorded maintenance laptop, a misconfigured host, or a newly connected device talking directly to a PLC.

OT Sentinel never assumes an unknown endpoint is malicious, never guesses that it belongs to a third-party vendor, and never assigns arbitrary severity scores. Every flagged peer is marked **`Requires investigation`**.

## How the Detection Logic Works

Implemented in [`src/otsentinel/detection/engine.py`](src/otsentinel/detection/engine.py) with **zero hardcoded IP addresses, asset counts, or communication relationships**:

For every validated Zeek connection record (`id.orig_h` = originator/initiator, `id.resp_h` = responder):

1. Check `id.orig_h` against the uploaded plant asset inventory.
2. Check `id.resp_h` against the uploaded plant asset inventory.
3. **Both registered** → classified as `registered_asset_communication` (not flagged).
4. **Neither registered** → classified as `neither_registered` (counted separately; never falsely reported as communicating with a plant asset).
5. **One registered, one not in plant inventory**:
   - Determine exact initiation direction:
     - **Connection initiated toward plant asset** (unknown/external IP is `id.orig_h`)
     - **Connection initiated by plant asset** (plant asset IP is `id.orig_h`)
   - If an optional Approved External-Peer Register was supplied and matches the other IP (single IP or CIDR, longest-prefix wins) → classified as **`approved_external_peer`** (with approval reference & `valid_until` expiry check).
   - Otherwise → flagged as **`unregistered_peer`** (`Requires investigation`) with complete supporting Zeek metadata.

Destination port numbers alone never confirm an application protocol—when Zeek leaves `service` unset, OT Sentinel reports `not reported`.

## Web Application Pages

Run locally with Streamlit (`app.py`):

1. **Dashboard** — KPIs for registered plant assets, observed devices, unregistered peers, approved external peers, and plant-asset connections (with clear banner when demo mode is active).
2. **Asset Inventory** — Upload a plant asset CSV, inspect duplicate/invalid rows, search by IP/hostname/ID, and filter by asset type or zone.
3. **Network Log Analysis** — Upload Zeek JSON Lines or TSV logs, upload an optional approved external-peer register CSV, review parsed records, check validation errors, and click **Analyse Connections**.
4. **Unknown Peer Findings** — Browse unregistered-peer findings, inspect approved external peers separately, and click any finding to view full evidence and underlying Zeek records.
5. **Reports** — Download dynamic **JSON**, standalone offline **HTML**, and formula-safe **CSV** reports containing zero absolute local filesystem paths.

## Installation (macOS / Apple Silicon)

Requires **Python 3.11+** (macOS Command Line Tools often ships Python 3.9; install Python 3.11+ from [python.org](https://www.python.org/downloads/macos/) or Homebrew `brew install python@3.12`).

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

For development (testing and linting):

```bash
python -m pip install -e ".[dev]"
```

No Docker, VMs, cloud infrastructure, `sudo`, global installs, or physical OT hardware are needed.

## Running the Local Web App

```bash
streamlit run app.py
```

Your browser will open locally at `http://localhost:8501`.

### Using Demo Mode

Click **Load Demo Environment** in the sidebar to populate the app with fictional documentation-only data (`data/demo/`). A prominent banner always reads:

> `DEMONSTRATION DATA — NOT LIVE INDUSTRIAL NETWORK TRAFFIC`

Click **Clear Data** at any time to wipe demo state and upload completely different files.

### Uploading Your Own Files

1. Open **Asset Inventory** and upload your CSV (`asset_id,ip_address,hostname,asset_type,zone,criticality,description`).
2. Open **Network Log Analysis**, upload your Zeek `conn.log` (JSON Lines or TSV), optionally upload an approved external-peer CSV (`peer_id,ip_address_or_cidr,organization,purpose,approval_reference,valid_until`), and click **Analyse Connections**.
3. Review results on **Dashboard** and **Unknown Peer Findings**.
4. Download **JSON**, **HTML**, and **CSV** exports from **Reports**.

## Command-Line Usage (Optional)

```bash
python -m otsentinel validate \
  --input data/demo/conn.log \
  --inventory data/demo/assets.csv \
  --external-peers data/demo/approved_external_peers.csv

python -m otsentinel analyze \
  --inventory data/demo/assets.csv \
  --input data/demo/conn.log \
  --external-peers data/demo/approved_external_peers.csv \
  --demo \
  --output reports/analysis.json

python -m otsentinel report \
  --analysis reports/analysis.json \
  --json reports/demo_report.json \
  --csv reports/demo_findings.csv \
  --html reports/demo_report.html
```

## Example Findings (Demo Dataset)

With the optional fictional demo dataset (`data/demo/`):
- **5** registered plant assets (`plc-01`, `hmi-01`, `scada-01`, `engws-01`, `hist-01`)
- **6** registered plant-to-plant connections (not flagged)
- **1** approved external peer (`192.0.2.25` — matched `vendor-hist-01`)
- **3** unregistered peers (**4** connection records):
  - `192.0.2.50` → `plc-01` (`203.0.113.10`), `tcp/502`, service `not reported` — *Connection initiated toward plant asset* (`Requires investigation`)
  - `198.51.100.199` → `scada-01` (`198.51.100.150`), `tcp/443`, service `ssl` — *Connection initiated toward plant asset* (`Requires investigation`)
  - `engws-01` (`198.51.100.160`) → `192.0.2.88`, `tcp/443`, service `ssl` — *Connection initiated by plant asset* (`Requires investigation`)
- **1** unrelated connection where neither endpoint is registered (`192.0.2.200 -> 192.0.2.201`, `udp/53` — not reported as talking to a plant asset)

## Testing & Linting

```bash
ruff check src tests app.py
ruff format --check src tests app.py
pytest --cov=otsentinel --cov-report=term-missing
```

Tests verify dynamic detection across **three unrelated industrial environments** (IPv4 `10.20.x.x`, IPv4 `172.16.x.x`, and IPv6 `2001:db8:42::/48`), both Zeek log formats, malformed record reporting, approved external-peer matching & expiry, XSS escaping, CSV formula neutralization, and absence of leaked local filesystem paths.

## Documentation

- [Architecture](docs/architecture.md)
- [Data Formats](docs/data-format.md)
- [Security, Privacy & Safety](docs/security-and-safety.md)
- [Limitations](docs/limitations.md)
- [Threat Model](docs/threat-model.md)
- [Development Roadmap](docs/development-roadmap.md)
- [Contributing](docs/contributing.md)
- [Open-Source & GSoC Notes](docs/open-source-and-gsoc.md)

## License

Apache License 2.0 — see [LICENSE](LICENSE). *(Before public release, verify `LICENSE` contains the verbatim official Apache 2.0 text from `https://www.apache.org/licenses/LICENSE-2.0.txt`.)*
