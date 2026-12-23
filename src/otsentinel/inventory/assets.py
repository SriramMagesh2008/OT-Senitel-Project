"""CSV-based OT plant asset inventory loader and validator.

What it does:
    Loads a user-supplied plant asset inventory CSV (from a file path or from
    uploaded browser text), validates required columns, IP addresses, and
    uniqueness constraints, and indexes registered assets by IP address.

Why it exists:
    OT Sentinel must know which IP addresses belong to registered plant assets
    without hardcoding any device IPs, types, or counts.

How it works:
    Uses Python's standard ``csv.DictReader`` and ``ipaddress.ip_address``.
    Supports both strict CLI loading (raises ``InventoryError`` on invalid
    rows) and non-raising issue collection (returns valid assets alongside a
    list of row-level ``ValidationIssue`` items) so the web UI can display
    every duplicate or malformed row clearly.

How it relates to OT cybersecurity:
    Accurate asset inventories are the foundation of OT visibility. Duplicate
    IPs or invalid rows undermine trust in detection results and must be
    surfaced clearly for human correction.
"""

from __future__ import annotations

import csv
import io
import ipaddress
from pathlib import Path

from otsentinel.exceptions import InventoryError
from otsentinel.models import Asset, ValidationIssue, safe_source_name

REQUIRED_COLUMNS = (
    "asset_id",
    "ip_address",
    "hostname",
    "asset_type",
    "zone",
    "criticality",
    "description",
)


class AssetInventory:
    """In-memory lookup index of registered plant assets loaded from CSV."""

    def __init__(
        self,
        assets: tuple[Asset, ...],
        source_name: str = "assets.csv",
        issues: tuple[ValidationIssue, ...] = (),
    ) -> None:
        self.assets = tuple(sorted(assets, key=lambda a: (a.asset_id, a.ip_address)))
        self.source_name = safe_source_name(source_name)
        self.issues = issues
        self._by_ip: dict[str, Asset] = {asset.ip_address: asset for asset in self.assets}
        self._by_id: dict[str, Asset] = {asset.asset_id: asset for asset in self.assets}

    def get_by_ip(self, ip_address: str) -> Asset | None:
        """Return the registered plant asset for a normalized IP, or ``None``."""
        try:
            normalized = str(ipaddress.ip_address(ip_address))
        except ValueError:
            return None
        return self._by_ip.get(normalized)

    def get_by_id(self, asset_id: str) -> Asset | None:
        """Return the registered plant asset for an ``asset_id``, or ``None``."""
        return self._by_id.get(asset_id)

    def search(self, query: str) -> tuple[Asset, ...]:
        """Return assets matching ``query`` in IP, hostname, ID, type, or zone."""
        needle = query.strip().lower()
        if not needle:
            return self.assets
        return tuple(
            asset
            for asset in self.assets
            if needle in asset.ip_address.lower()
            or needle in asset.hostname.lower()
            or needle in asset.asset_id.lower()
            or needle in asset.asset_type.lower()
            or needle in asset.zone.lower()
        )

    def __len__(self) -> int:
        return len(self.assets)


def load_asset_inventory_text(
    text: str,
    source_name: str = "uploaded_assets.csv",
    *,
    strict: bool = True,
) -> AssetInventory:
    """Parse and validate a plant asset inventory CSV from an in-memory string.

    When ``strict=True`` (default), raises ``InventoryError`` on the first
    row-level validation error. When ``strict=False``, collects all row-level
    problems in ``inventory.issues`` so UI users can inspect every duplicate or
    invalid row at once.
    """
    safe_name = safe_source_name(source_name)
    cleaned_text = text.lstrip("\ufeff")
    if not cleaned_text.strip():
        raise InventoryError(f"Asset inventory file '{safe_name}' is empty.")

    reader = csv.DictReader(io.StringIO(cleaned_text, newline=""))
    if reader.fieldnames is None:
        raise InventoryError(f"Asset inventory file '{safe_name}' is empty.")

    headers = [name.strip() for name in reader.fieldnames if name is not None]
    reader.fieldnames = headers
    missing_cols = [col for col in REQUIRED_COLUMNS if col not in headers]
    if missing_cols:
        raise InventoryError(
            f"Asset inventory '{safe_name}' is missing required column(s): "
            f"{', '.join(missing_cols)}"
        )

    assets: list[Asset] = []
    issues: list[ValidationIssue] = []
    seen_ids: dict[str, int] = {}
    seen_ips: dict[str, int] = {}

    def _record_issue(line_num: int, reason: str, raw_row: dict) -> None:
        if strict:
            raise InventoryError(f"{safe_name}:{line_num}: {reason}")
        snippet = ", ".join(f"{k}={v}" for k, v in raw_row.items() if k is not None)[:200]
        issues.append(
            ValidationIssue(
                source_name=safe_name,
                line_number=line_num,
                reason=reason,
                raw_snippet=snippet,
            )
        )

    for row_num, row in enumerate(reader, start=2):
        if all(v is None or not str(v).strip() for v in row.values()):
            continue

        if None in row:
            _record_issue(row_num, "row has more fields than header columns.", row)
            continue

        asset_id = (row.get("asset_id") or "").strip()
        raw_ip = (row.get("ip_address") or "").strip()
        hostname = (row.get("hostname") or "").strip()
        asset_type = (row.get("asset_type") or "").strip()
        zone = (row.get("zone") or "").strip()
        criticality = (row.get("criticality") or "").strip().lower()
        description = (row.get("description") or "").strip()

        if not asset_id:
            _record_issue(row_num, "'asset_id' is required.", row)
            continue
        if not raw_ip:
            _record_issue(row_num, f"'ip_address' is required for asset '{asset_id}'.", row)
            continue
        if not asset_type:
            _record_issue(row_num, f"'asset_type' is required for asset '{asset_id}'.", row)
            continue

        try:
            normalized_ip = str(ipaddress.ip_address(raw_ip))
        except ValueError as exc:
            _record_issue(
                row_num,
                f"invalid IP address '{raw_ip}' for asset '{asset_id}': {exc}",
                row,
            )
            continue

        if asset_id in seen_ids:
            _record_issue(
                row_num,
                f"duplicate asset_id '{asset_id}' (first seen on line {seen_ids[asset_id]}).",
                row,
            )
            continue
        if normalized_ip in seen_ips:
            _record_issue(
                row_num,
                f"duplicate ip_address '{normalized_ip}' "
                f"(first seen on line {seen_ips[normalized_ip]}).",
                row,
            )
            continue

        seen_ids[asset_id] = row_num
        seen_ips[normalized_ip] = row_num
        assets.append(
            Asset(
                asset_id=asset_id,
                ip_address=normalized_ip,
                hostname=hostname,
                asset_type=asset_type,
                zone=zone,
                criticality=criticality,
                description=description,
            )
        )

    return AssetInventory(tuple(assets), source_name=safe_name, issues=tuple(issues))


def load_asset_inventory(path: Path, *, strict: bool = True) -> AssetInventory:
    """Load and validate a plant asset inventory CSV from disk."""
    if not path.is_file():
        raise InventoryError(f"Asset inventory file not found: {safe_source_name(str(path))}")

    try:
        content = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise InventoryError(
            f"Unable to read asset inventory '{safe_source_name(str(path))}': {exc}"
        ) from exc
    except UnicodeDecodeError as exc:
        raise InventoryError(
            f"Asset inventory '{safe_source_name(str(path))}' is not valid UTF-8: {exc}"
        ) from exc

    return load_asset_inventory_text(content, source_name=path.name, strict=strict)
