# Threat Model (OT Sentinel V1.0)

This threat model covers OT Sentinel as a local offline application processing potentially untrusted CSV inventories and Zeek connection logs.

| Threat | Impact | Mitigation in V1.0 | Residual Risk |
| --- | --- | --- | --- |
| **XSS in HTML report / UI** | Malicious script execution when opening generated report. | Strict `html.escape(..., quote=True)` on all dynamic values; zero `<script>` tags or external URLs in standalone HTML. | Low for modern browsers. |
| **CSV formula injection** | Spreadsheet executes crafted formulas when opening findings export. | Leading `' ` neutralization on cells starting with `=`, `+`, `-`, `@`, `\t`, `\r`. | Analysts should still review untrusted exports cautiously. |
| **Local path disclosure** | Exposing `/Users/<name>/...` inside shared reports. | `safe_source_name()` strips all directory paths before storing metadata or rendering JSON/CSV/HTML. | Filenames themselves should not contain secrets. |
| **Silent log-parsing gaps** | Malformed records quietly dropped, creating blind spots. | Every malformed Zeek line and invalid CSV row is surfaced with line number and reason. | Upstream packet drops before Zeek are outside scope. |
| **False attribution / alert bias** | Treating unregistered IPs as attackers or guessing vendors. | Neutral `Requires investigation` wording; optional approved external-peer register keeps unverified IPs unclassified as vendors. | Relies on accurate human-maintained CSV inventories. |
| **Command injection** | Shell execution via filenames or log contents. | Zero `subprocess` or `shell=True` calls anywhere in the project. | None via shell execution. |
| **Telemetry / data leakage** | Sensitive plant logs leaving the workstation. | Zero network calls; Streamlit `gatherUsageStats = false`. | Depends on user running inside a trusted local OS. |
