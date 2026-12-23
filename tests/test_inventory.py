"""Tests for plant asset inventory CSV loading and validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from otsentinel.exceptions import InventoryError
from otsentinel.inventory import load_asset_inventory, load_asset_inventory_text

FIXTURES = Path(__file__).parent / "fixtures"


def test_load_valid_inventory_search_and_lookup() -> None:
    inventory = load_asset_inventory(FIXTURES / "valid_assets.csv")

    assert len(inventory) == 2
    assert inventory.source_name == "valid_assets.csv"
    assert inventory.get_by_ip("203.0.113.10") is not None
    assert inventory.get_by_ip("192.0.2.99") is None
    assert len(inventory.search("scada")) == 1
    assert len(inventory.search("203.0.113.10")) == 1


def test_inventory_non_strict_collects_duplicates_and_invalid_rows() -> None:
    text = (
        "asset_id,ip_address,hostname,asset_type,zone,criticality,description\n"
        "a1,10.1.0.1,host1.example,PLC,Control,high,Valid first row\n"
        "a1,10.1.0.2,host2.example,PLC,Control,high,Duplicate asset ID\n"
        "a3,10.1.0.1,host3.example,HMI,Control,medium,Duplicate IP\n"
        "a4,999.1.1.1,host4.example,HMI,Control,low,Invalid IP\n"
    )
    inv = load_asset_inventory_text(text, source_name="/Users/bob/site_assets.csv", strict=False)
    assert inv.source_name == "site_assets.csv"
    assert len(inv) == 1
    assert len(inv.issues) == 3
    assert "duplicate asset_id" in inv.issues[0].reason
    assert "duplicate ip_address" in inv.issues[1].reason
    assert "invalid IP address" in inv.issues[2].reason


def test_inventory_strict_rejects_invalid_cases(tmp_path: Path) -> None:
    missing_col = tmp_path / "missing_col.csv"
    missing_col.write_text("asset_id,ip_address\na1,10.0.0.1\n", encoding="utf-8")
    with pytest.raises(InventoryError, match="missing required column"):
        load_asset_inventory(missing_col)

    dup_ip = tmp_path / "dup_ip.csv"
    dup_ip.write_text(
        "asset_id,ip_address,hostname,asset_type,zone,criticality,description\n"
        "a1,10.0.0.1,a.example,PLC,Z,high,First\n"
        "a2,10.0.0.1,b.example,HMI,Z,high,Second\n",
        encoding="utf-8",
    )
    with pytest.raises(InventoryError, match="duplicate ip_address"):
        load_asset_inventory(dup_ip)

    with pytest.raises(InventoryError, match="not found"):
        load_asset_inventory(tmp_path / "missing.csv")
