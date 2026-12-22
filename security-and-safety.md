# Security, Privacy, and Safety

## Defensive & Passive Guarantees

OT Sentinel V1.0 operates strictly **offline, read-only, and locally**:

- Zero network scanning, packet capture, traffic injection, or PLC interaction.
- Zero automatic blocking, firewall modification, or remediation.
- Zero external HTTP requests or telemetry (`gatherUsageStats = false` in `.streamlit/config.toml`).
- Zero `subprocess`, `os.system`, or `shell=True` calls anywhere in the codebase.
- Zero global package installs or `sudo` requirements.
- Browser uploads are processed in memory — never transmitted externally or saved persistently to disk by the app.

## Path Privacy

Every file path passed into ingestion, inventory, external-peer register, or report modules is reduced to its display basename via `safe_source_name()` (for example, `/Users/alice/site/conn.log` becomes `conn.log`). Local absolute macOS paths are never embedded in JSON, CSV, or HTML exports.

## Output Safety

- **HTML XSS Protection**: Every dynamic value rendered in `html_report.py` and in Streamlit HTML blocks uses `html.escape(str(value), quote=True)`. Generated HTML reports contain zero `<script>` tags and zero external URLs.
- **CSV Formula-Injection Protection**: Exported CSV cells beginning with `=`, `+`, `-`, `@`, `\t`, or `\r` are prefixed with a leading single quote (`'`).
- **Neutral Security Terminology**: Unknown peers are marked `Requires investigation` — never labeled attackers, malicious, or third-party vendors without verified human evidence.

## Demo Data Safety

The optional files in `data/demo/` use exclusively RFC 5737 documentation-only IPv4 ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and carry no real plant topologies or credentials.
