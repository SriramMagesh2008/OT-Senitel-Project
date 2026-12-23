"""Optional Approved Third-Party / External-Peer Register CSV loader.

What it does:
    Loads an optional CSV listing known and approved external or vendor IP
    addresses or CIDR ranges, validates every row, and matches candidate IPs
    using longest-prefix matching.

Why it exists:
    OT facilities sometimes allow documented vendor maintenance or remote
    support endpoints. Separating approved external peers from unregistered
    peers helps engineers focus attention on truly unknown endpoints first.

How it works:
    Parses ``peer_id``, ``ip_address_or_cidr``, ``organization``, ``purpose``,
    ``approval_reference``, and ``valid_until`` via ``csv.DictReader``.
    Validates single IPs and CIDR blocks with ``ipaddress.ip_network`` and
    optional ``valid_until`` dates with ``datetime.date.fromisoformat``.

How it relates to OT cybersecurity:
    This register is strictly optional. If an unknown endpoint is NOT in the
    plant inventory AND does NOT match an approved external entry, OT Sentinel
    flags it as an **unregistered peer** — never guessing that it belongs to a
    third-party vendor.
"""

from __future__ import annotations

import csv
import io
import ipaddress
from datetime import date
from pathlib import Path
from typing import Union

from otsentinel.exceptions import ExternalPeerError
from otsentinel.models import ApprovedExternalPeer, ValidationIssue, safe_source_name

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

REQUIRED_COLUMNS = (
    "peer_id",
    "ip_address_or_cidr",
    "organization",
    "purpose",
    "approval_reference",
    "valid_until",
)


def _normalize_ip_or_cidr(raw_value: str) -> tuple[str, IPNetwork]:
    text = raw_value.strip()
    if not text:
        raise ValueError("empty IP address or CIDR value.")
    if "/" in text:
        net = ipaddress.ip_network(text, strict=False)
        return str(net), net
    addr = ipaddress.ip_address(text)
    prefix = 32 if addr.version == 4 else 128
    net = ipaddress.ip_network(f"{addr}/{prefix}", strict=False)
    return str(addr), net


class ApprovedExternalPeerRegister:
    """In-memory index of optional approved vendor/external peers."""

    def __init__(
        self,
        peers: tuple[ApprovedExternalPeer, ...],
        source_name: str = "approved_external_peers.csv",
        issues: tuple[ValidationIssue, ...] = (),
    ) -> None:
        self.peers = tuple(sorted(peers, key=lambda p: (p.peer_id, p.ip_address_or_cidr)))
        self.source_name = safe_source_name(source_name)
        self.issues = issues

        entries: list[tuple[IPNetwork, ApprovedExternalPeer]] = []
        for peer in self.peers:
            _, net = _normalize_ip_or_cidr(peer.ip_address_or_cidr)
            entries.append((net, peer))
        # Longest prefix length wins so a /32 exact approval overrides a broader CIDR.
        entries.sort(key=lambda item: (item[0].version, -item[0].prefixlen, item[1].peer_id))
        self._networks = entries

    def match_ip(self, ip_address: str) -> ApprovedExternalPeer | None:
        """Return the most specific approved external peer matching ``ip_address``."""
        try:
            addr = ipaddress.ip_address(ip_address)
        except ValueError:
            return None

        for net, peer in self._networks:
            if addr.version == net.version and addr in net:
                return peer
        return None

    def approval_validity_note(
        self,
        peer: ApprovedExternalPeer,
        observed_timestamp: str | None = None,
    ) -> str:
        """Return ``valid``, ``expired``, or ``no_expiry`` based on ``valid_until``."""
        if not peer.valid_until:
            return "no_expiry"
        try:
            expiry = date.fromisoformat(peer.valid_until)
        except ValueError:
            return "no_expiry"
        if observed_timestamp:
            try:
                obs_date = date.fromisoformat(observed_timestamp[:10])
                return "expired" if obs_date > expiry else "valid"
            except ValueError:
                pass
        return "valid"

    def __len__(self) -> int:
        return len(self.peers)


def load_external_peers_text(
    text: str,
    source_name: str = "uploaded_approved_peers.csv",
    *,
    strict: bool = True,
) -> ApprovedExternalPeerRegister:
    """Parse and validate an optional approved external-peer register CSV."""
    safe_name = safe_source_name(source_name)
    cleaned_text = text.lstrip("\ufeff")
    if not cleaned_text.strip():
        raise ExternalPeerError(f"Approved external-peer register '{safe_name}' is empty.")

    reader = csv.DictReader(io.StringIO(cleaned_text, newline=""))
    if reader.fieldnames is None:
        raise ExternalPeerError(f"Approved external-peer register '{safe_name}' is empty.")

    headers = [name.strip() for name in reader.fieldnames if name is not None]
    reader.fieldnames = headers
    missing_cols = [col for col in REQUIRED_COLUMNS if col not in headers]
    if missing_cols:
        raise ExternalPeerError(
            f"Approved external-peer register '{safe_name}' is missing required column(s): "
            f"{', '.join(missing_cols)}"
        )

    peers: list[ApprovedExternalPeer] = []
    issues: list[ValidationIssue] = []
    seen_ids: dict[str, int] = {}

    def _record_issue(line_num: int, reason: str, raw_row: dict) -> None:
        if strict:
            raise ExternalPeerError(f"{safe_name}:{line_num}: {reason}")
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

        peer_id = (row.get("peer_id") or "").strip()
        raw_target = (row.get("ip_address_or_cidr") or "").strip()
        organization = (row.get("organization") or "").strip()
        purpose = (row.get("purpose") or "").strip()
        approval_ref = (row.get("approval_reference") or "").strip()
        valid_until = (row.get("valid_until") or "").strip()

        if not peer_id:
            _record_issue(row_num, "'peer_id' is required.", row)
            continue
        if peer_id in seen_ids:
            _record_issue(
                row_num,
                f"duplicate peer_id '{peer_id}' (first seen on line {seen_ids[peer_id]}).",
                row,
            )
            continue
        if not raw_target:
            _record_issue(row_num, f"'ip_address_or_cidr' is required for peer '{peer_id}'.", row)
            continue

        try:
            normalized_target, _ = _normalize_ip_or_cidr(raw_target)
        except ValueError as exc:
            _record_issue(
                row_num,
                f"invalid IP address or CIDR '{raw_target}' for peer '{peer_id}': {exc}",
                row,
            )
            continue

        if valid_until:
            try:
                date.fromisoformat(valid_until)
            except ValueError:
                _record_issue(
                    row_num,
                    f"invalid 'valid_until' date '{valid_until}' for peer '{peer_id}' "
                    "(expected YYYY-MM-DD).",
                    row,
                )
                continue

        seen_ids[peer_id] = row_num
        peers.append(
            ApprovedExternalPeer(
                peer_id=peer_id,
                ip_address_or_cidr=normalized_target,
                organization=organization,
                purpose=purpose,
                approval_reference=approval_ref,
                valid_until=valid_until,
            )
        )

    return ApprovedExternalPeerRegister(tuple(peers), source_name=safe_name, issues=tuple(issues))


def load_external_peers(path: Path, *, strict: bool = True) -> ApprovedExternalPeerRegister:
    """Load and validate an optional approved external-peer register CSV from disk."""
    if not path.is_file():
        raise ExternalPeerError(
            f"Approved external-peer register not found: {safe_source_name(str(path))}"
        )

    try:
        content = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ExternalPeerError(
            f"Unable to read approved external-peer register '{safe_source_name(str(path))}': {exc}"
        ) from exc
    except UnicodeDecodeError as exc:
        raise ExternalPeerError(
            f"Approved external-peer register '{safe_source_name(str(path))}' "
            f"is not valid UTF-8: {exc}"
        ) from exc

    return load_external_peers_text(content, source_name=path.name, strict=strict)
