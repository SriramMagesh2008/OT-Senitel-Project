"""Tests for the optional approved external-peer register CSV loader."""

from __future__ import annotations

from pathlib import Path

import pytest

from otsentinel.exceptions import ExternalPeerError
from otsentinel.inventory import load_external_peers, load_external_peers_text


def test_external_peers_cidr_longest_prefix_and_expiry() -> None:
    csv_text = (
        "peer_id,ip_address_or_cidr,organization,purpose,approval_reference,valid_until\n"
        "broad-net,10.99.0.0/24,Vendor Broad,Support subnet,CHG-1,2027-01-01\n"
        "exact-host,10.99.0.42,Vendor Exact,Specific jump host,CHG-2,2026-01-10\n"
        "no-expiry,2001:db8:9::/48,Vendor V6,Diagnostics,CHG-3,\n"
    )
    reg = load_external_peers_text(csv_text, source_name="/Users/x/ext.csv")
    assert reg.source_name == "ext.csv"
    assert len(reg) == 3

    exact = reg.match_ip("10.99.0.42")
    assert exact is not None and exact.peer_id == "exact-host"
    assert reg.approval_validity_note(exact, "2026-01-15T00:00:00Z") == "expired"
    assert reg.approval_validity_note(exact, "2026-01-05T00:00:00Z") == "valid"

    broad = reg.match_ip("10.99.0.10")
    assert broad is not None and broad.peer_id == "broad-net"
    assert reg.approval_validity_note(broad, "2026-06-01T00:00:00Z") == "valid"

    v6 = reg.match_ip("2001:db8:9::5")
    assert v6 is not None and v6.peer_id == "no-expiry"
    assert reg.approval_validity_note(v6, "2026-06-01T00:00:00Z") == "no_expiry"

    assert reg.match_ip("10.99.1.1") is None


def test_external_peers_validation_errors(tmp_path: Path) -> None:
    bad_cidr = tmp_path / "bad.csv"
    bad_cidr.write_text(
        "peer_id,ip_address_or_cidr,organization,purpose,approval_reference,valid_until\n"
        "p1,not-a-cidr,Org,Purpose,Ref,2027-01-01\n",
        encoding="utf-8",
    )
    with pytest.raises(ExternalPeerError, match="invalid IP address or CIDR"):
        load_external_peers(bad_cidr)

    bad_date = (
        "peer_id,ip_address_or_cidr,organization,purpose,approval_reference,valid_until\n"
        "p1,192.0.2.10,Org,Purpose,Ref,15-01-2026\n"
    )
    with pytest.raises(ExternalPeerError, match="invalid 'valid_until'"):
        load_external_peers_text(bad_date)

    non_strict = load_external_peers_text(bad_date, strict=False)
    assert len(non_strict) == 0
    assert len(non_strict.issues) == 1

    with pytest.raises(ExternalPeerError, match="not found"):
        load_external_peers(tmp_path / "missing.csv")
