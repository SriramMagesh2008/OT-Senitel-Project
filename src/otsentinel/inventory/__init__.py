"""Plant asset inventory and optional approved external-peer register loaders."""

from __future__ import annotations

from otsentinel.inventory.assets import (
    AssetInventory,
    load_asset_inventory,
    load_asset_inventory_text,
)
from otsentinel.inventory.external_peers import (
    ApprovedExternalPeerRegister,
    load_external_peers,
    load_external_peers_text,
)

__all__ = [
    "ApprovedExternalPeerRegister",
    "AssetInventory",
    "load_asset_inventory",
    "load_asset_inventory_text",
    "load_external_peers",
    "load_external_peers_text",
]
