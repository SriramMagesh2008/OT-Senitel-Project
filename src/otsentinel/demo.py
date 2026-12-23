"""Optional fictional demonstration dataset loader.

What it does:
    Reads the bundled fictional CSV/Zeek sample files from ``data/demo/`` into
    memory so users can test OT Sentinel immediately without preparing files.

Why it exists:
    Beginners exploring OT Sentinel should be able to click "Load Demo
    Environment" and inspect realistic outputs right away — while keeping the
    detection engine 100% independent of demo data.

How it works:
    Locates ``data/demo/`` relative to this package and returns plain text
    payloads with display-safe basenames (never absolute macOS paths).

How it relates to OT cybersecurity:
    All demo assets and IP ranges use RFC 5737 documentation-only blocks
    (``192.0.2.0/24``, ``198.51.100.0/24``, ``203.0.113.0/24``) and are labeled
    clearly as demonstration data, never live industrial traffic.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

DEMO_BANNER_TEXT = "DEMONSTRATION DATA — NOT LIVE INDUSTRIAL NETWORK TRAFFIC"


@dataclass(frozen=True)
class DemoDataset:
    """In-memory text bundle of optional fictional demonstration files."""

    assets_csv: str
    assets_name: str
    external_peers_csv: str
    external_peers_name: str
    conn_log: str
    conn_log_name: str


def get_demo_dir() -> Path:
    """Return the repository's optional ``data/demo`` directory path."""
    return Path(__file__).resolve().parents[2] / "data" / "demo"


def load_demo_dataset() -> DemoDataset:
    """Load the optional fictional demo files as in-memory UTF-8 strings."""
    demo_dir = get_demo_dir()
    return DemoDataset(
        assets_csv=(demo_dir / "assets.csv").read_text(encoding="utf-8"),
        assets_name="demo_assets.csv",
        external_peers_csv=(demo_dir / "approved_external_peers.csv").read_text(encoding="utf-8"),
        external_peers_name="demo_approved_external_peers.csv",
        conn_log=(demo_dir / "conn.log").read_text(encoding="utf-8"),
        conn_log_name="demo_conn.log",
    )
