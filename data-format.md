# Data Formats (V1.0)

## 1. Plant Asset Inventory CSV (Required)

Required header columns (UTF-8, optional BOM supported):

```text
asset_id,ip_address,hostname,asset_type,zone,criticality,description
```

- `asset_id`, `ip_address`, and `asset_type` must be non-empty.
- `ip_address` is validated and normalized via `ipaddress.ip_address` (IPv4 or IPv6).
- Duplicate `asset_id` values and duplicate normalized `ip_address` values are rejected (strict mode in CLI) or collected into a validation issues table (non-strict mode in UI).

## 2. Zeek Connection Logs (`conn.log`, Required)

Both **JSON Lines** and standard header-driven **TSV** (`#separator`, `#unset_field`, `#empty_field`, `#fields`, `#close`) are supported.

| Field | Required | Meaning |
| --- | --- | --- |
| `id.orig_h` | Yes | Connection originator (initiator — sent the first observed packet). |
| `id.resp_h` | Yes | Connection responder (received/responded to the attempt). |
| `proto` | Yes | Transport protocol (`tcp`, `udp`, `icmp`, etc.). |
| `ts` | No | Epoch float/int or ISO-8601 timestamp normalized to UTC ISO-8601 (`Z`). |
| `id.resp_p` | No | Destination port (`0`–`65535`). |
| `service` | No | Zeek-reported application service verbatim. **Never inferred from port number alone.** |
| `conn_state` | No | Zeek connection state code (e.g., `SF`, `S0`, `REJ`). |
| `orig_bytes` | No | Originator payload bytes (non-negative integer). |
| `resp_bytes` | No | Responder payload bytes (non-negative integer). |

## 3. Approved External-Peer Register CSV (Optional)

Required header columns when supplied:

```text
peer_id,ip_address_or_cidr,organization,purpose,approval_reference,valid_until
```

- `peer_id` must be unique and non-empty.
- `ip_address_or_cidr` accepts either a single IP (`192.0.2.25`) or CIDR subnet (`198.51.100.240/28`). Longest prefix wins.
- `valid_until` is optional; when provided it must be ISO format (`YYYY-MM-DD`). If an observed connection timestamp is later than `valid_until`, the entry is labeled `expired` for human review.

## 4. Exported Reports

- **JSON (`schema_version: "1.0"`)**: Deterministic, key-sorted analysis dictionary with full per-connection evidence and zero absolute local paths.
- **CSV**: One row per unregistered-peer finding with spreadsheet formula-injection protection.
- **HTML**: Standalone offline HTML5 report with inline dark-navy CSS, zero external assets/scripts, and strict HTML escaping.
