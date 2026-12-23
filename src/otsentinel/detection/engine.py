"""Core V1.0 unregistered-peer detection engine.

What it does:
    Compares every Zeek connection record's originator (``id.orig_h``) and
    responder (``id.resp_h``) against a user-uploaded plant asset inventory and
    an optional approved external-peer register.

Why it exists:
    This is the central V1.0 capability of OT Sentinel: help OT cybersecurity
    engineers discover unknown or unregistered endpoints communicating with
    known plant assets — with full evidence and zero hardcoded assumptions.

How it works:
    For every validated ``ConnectionRecord``:
    1. Check originator IP against the plant asset inventory.
    2. Check responder IP against the plant asset inventory.
    3. If both are registered plant assets -> ``registered_asset_communication``.
    4. If neither is a registered plant asset -> ``neither_registered`` (never
       falsely reported as communicating with a plant asset).
    5. If exactly one is a registered plant asset:
       a. Determine initiation direction (toward vs. by the plant asset).
       b. If the optional approved external-peer register matches the other IP
          -> ``approved_external_peer``.
       c. Otherwise -> ``unregistered_peer`` finding marked
          ``Requires investigation``.

How it relates to OT cybersecurity:
    An unregistered IP may be a maintenance laptop, an internal device missing
    from the inventory, a misconfigured host, or a vendor device lacking
    updated documentation. OT Sentinel never assumes an unknown endpoint is
    malicious or belongs to a third-party vendor, and never assigns arbitrary
    severity scores.
"""

from __future__ import annotations

from typing import Any

from otsentinel.inventory.assets import AssetInventory
from otsentinel.inventory.external_peers import ApprovedExternalPeerRegister
from otsentinel.models import (
    Asset,
    IngestionResult,
    UnregisteredPeerFinding,
    safe_source_name,
)

ANALYSIS_SCHEMA_VERSION = "1.0"

DIRECTION_INBOUND = "inbound_to_asset"
DIRECTION_OUTBOUND = "outbound_from_asset"
DIRECTION_INBOUND_LABEL = "Connection initiated toward plant asset"
DIRECTION_OUTBOUND_LABEL = "Connection initiated by plant asset"

CLASSIFICATION_REGISTERED = "registered_asset_communication"
CLASSIFICATION_APPROVED_EXTERNAL = "approved_external_peer"
CLASSIFICATION_UNREGISTERED = "unregistered_peer"
CLASSIFICATION_NEITHER = "neither_registered"

STATUS_REQUIRES_INVESTIGATION = "Requires investigation"

LIMITATIONS_AND_GUIDANCE: tuple[str, ...] = (
    "OT Sentinel is an offline educational and visibility utility; it is not a "
    "validated production OT security system, intrusion detector, or certified "
    "compliance product.",
    "An unregistered peer finding means an IP address was not present in the "
    "supplied plant asset inventory (and did not match the optional approved "
    "external-peer register). It does NOT prove malicious intent, unauthorized "
    "access, or third-party vendor ownership.",
    "No arbitrary severity scores or probabilities are assigned because "
    "operational consequence depends on plant-specific process context.",
    "Destination port numbers alone never confirm an application protocol. "
    "When Zeek does not report 'service', OT Sentinel displays 'not reported'.",
    "Connections where neither endpoint is in the supplied plant asset "
    "inventory are counted separately and are never reported as communicating "
    "with a known plant asset.",
    "Visibility is limited strictly to the supplied offline Zeek connection "
    "records and CSV registers.",
)


def _format_services(services: tuple[str, ...]) -> str:
    return ", ".join(services) if services else "not reported"


def _asset_display(asset: Asset) -> str:
    label = asset.asset_id
    if asset.hostname:
        label += f" ({asset.hostname})"
    return label


def _build_reason(
    peer_ip: str,
    asset: Asset,
    direction: str,
    proto: str,
    dest_port: int | None,
    services: tuple[str, ...],
    has_external_register: bool,
) -> str:
    port_text = str(dest_port) if dest_port is not None else "unset"
    svc_text = _format_services(services)
    asset_label = f"{asset.asset_type} {_asset_display(asset)} ({asset.ip_address})"
    register_note = (
        " and did not match any entry in the supplied approved external-peer register"
        if has_external_register
        else " (no approved external-peer register was supplied)"
    )
    if direction == DIRECTION_INBOUND:
        return (
            f"Unregistered peer {peer_ip} initiated a {proto}/{port_text} connection toward "
            f"registered plant asset {asset_label}. IP {peer_ip} is not in the plant asset "
            f"inventory{register_note}. Zeek service: {svc_text}."
        )
    return (
        f"Registered plant asset {asset_label} initiated a {proto}/{port_text} connection "
        f"toward unregistered peer {peer_ip}. IP {peer_ip} is not in the plant asset "
        f"inventory{register_note}. Zeek service: {svc_text}."
    )


def _build_suggested_action(direction: str, asset: Asset, peer_ip: str) -> str:
    if direction == DIRECTION_INBOUND:
        return (
            f"Confirm with OT engineering whether {peer_ip} is an authorized internal device "
            f"missing from the asset inventory, an approved vendor endpoint not yet listed in "
            f"the external-peer register, or an unexpected host contacting {asset.asset_id}."
        )
    return (
        f"Verify with OT engineering why {asset.asset_id} ({asset.ip_address}) initiated "
        f"outbound communication to {peer_ip}, and confirm whether {peer_ip} should be "
        f"registered in the plant asset inventory or approved external-peer register."
    )


def analyze_connections(
    ingestion: IngestionResult,
    inventory: AssetInventory,
    external_peers: ApprovedExternalPeerRegister | None = None,
    *,
    is_demo: bool = False,
) -> dict[str, Any]:
    """Run V1.0 unregistered-peer detection dynamically on user-supplied inputs.

    Args:
        ingestion: Parsed Zeek connection log (JSON Lines or TSV).
        inventory: Validated plant asset inventory CSV.
        external_peers: Optional approved external/vendor peer CSV register.
        is_demo: Whether this run uses the built-in fictional demo dataset.

    Returns:
        A deterministic, path-free JSON-serializable analysis dictionary.
    """
    observed_ips: set[str] = set()
    all_timestamps: list[str] = []

    registered_asset_comm_count = 0
    neither_registered_count = 0
    approved_external_conn_count = 0
    unregistered_conn_count = 0
    connections_involving_plant_assets = 0

    classified_connections: list[dict[str, Any]] = []
    neither_registered_samples: list[dict[str, Any]] = []

    unregistered_groups: dict[tuple[str, str, str, str, int | None], dict[str, Any]] = {}
    approved_groups: dict[tuple[str, str, str, str, int | None, str], dict[str, Any]] = {}

    unregistered_peer_ips: set[str] = set()
    approved_peer_ips: set[str] = set()

    for record in ingestion.records:
        orig_ip = record.originator_ip
        resp_ip = record.responder_ip
        observed_ips.add(orig_ip)
        observed_ips.add(resp_ip)
        if record.timestamp is not None:
            all_timestamps.append(record.timestamp)

        orig_asset = inventory.get_by_ip(orig_ip)
        resp_asset = inventory.get_by_ip(resp_ip)

        conn_meta = record.to_dict()

        if orig_asset is not None and resp_asset is not None:
            classification = CLASSIFICATION_REGISTERED
            registered_asset_comm_count += 1
            connections_involving_plant_assets += 1
            classified_connections.append(
                {
                    **conn_meta,
                    "classification": classification,
                    "originator_asset_id": orig_asset.asset_id,
                    "responder_asset_id": resp_asset.asset_id,
                    "direction_label": "Registered plant asset to registered plant asset",
                }
            )
            continue

        if orig_asset is None and resp_asset is None:
            classification = CLASSIFICATION_NEITHER
            neither_registered_count += 1
            classified_connections.append(
                {
                    **conn_meta,
                    "classification": classification,
                    "originator_asset_id": None,
                    "responder_asset_id": None,
                    "direction_label": "Neither endpoint is a registered plant asset",
                }
            )
            if len(neither_registered_samples) < 50:
                neither_registered_samples.append(conn_meta)
            continue

        # Exactly one endpoint is a known plant asset.
        connections_involving_plant_assets += 1
        if resp_asset is not None:
            asset = resp_asset
            other_ip = orig_ip
            direction = DIRECTION_INBOUND
            direction_label = DIRECTION_INBOUND_LABEL
        else:
            if orig_asset is None:
                raise RuntimeError("Expected an origin asset when the responder is not registered.")
            asset = orig_asset
            other_ip = resp_ip
            direction = DIRECTION_OUTBOUND
            direction_label = DIRECTION_OUTBOUND_LABEL

        matched_peer = external_peers.match_ip(other_ip) if external_peers is not None else None

        if matched_peer is not None:
            classification = CLASSIFICATION_APPROVED_EXTERNAL
            approved_external_conn_count += 1
            approved_peer_ips.add(other_ip)
            validity = external_peers.approval_validity_note(matched_peer, record.timestamp)
            classified_connections.append(
                {
                    **conn_meta,
                    "classification": classification,
                    "originator_asset_id": orig_asset.asset_id if orig_asset else None,
                    "responder_asset_id": resp_asset.asset_id if resp_asset else None,
                    "approved_peer_id": matched_peer.peer_id,
                    "approval_validity": validity,
                    "direction_label": direction_label,
                }
            )

            akey = (
                other_ip,
                asset.ip_address,
                direction,
                record.proto,
                record.dest_port,
                matched_peer.peer_id,
            )
            bucket = approved_groups.get(akey)
            if bucket is None:
                bucket = {
                    "peer": matched_peer,
                    "asset": asset,
                    "direction": direction,
                    "direction_label": direction_label,
                    "count": 0,
                    "services": set(),
                    "conn_states": set(),
                    "timestamps": [],
                    "validities": set(),
                    "orig_bytes": 0,
                    "resp_bytes": 0,
                    "connections": [],
                }
                approved_groups[akey] = bucket
            bucket["count"] += 1
            bucket["validities"].add(validity)
            if record.service is not None:
                bucket["services"].add(record.service)
            if record.conn_state is not None:
                bucket["conn_states"].add(record.conn_state)
            if record.timestamp is not None:
                bucket["timestamps"].append(record.timestamp)
            if record.orig_bytes is not None:
                bucket["orig_bytes"] += record.orig_bytes
            if record.resp_bytes is not None:
                bucket["resp_bytes"] += record.resp_bytes
            bucket["connections"].append(conn_meta)
            continue

        # Unknown / unregistered peer communicating with a known plant asset.
        classification = CLASSIFICATION_UNREGISTERED
        unregistered_conn_count += 1
        unregistered_peer_ips.add(other_ip)
        classified_connections.append(
            {
                **conn_meta,
                "classification": classification,
                "originator_asset_id": orig_asset.asset_id if orig_asset else None,
                "responder_asset_id": resp_asset.asset_id if resp_asset else None,
                "direction_label": direction_label,
            }
        )

        ukey = (other_ip, asset.ip_address, direction, record.proto, record.dest_port)
        ubucket = unregistered_groups.get(ukey)
        if ubucket is None:
            ubucket = {
                "asset": asset,
                "initiator_ip": orig_ip,
                "responder_ip": resp_ip,
                "direction": direction,
                "direction_label": direction_label,
                "count": 0,
                "services": set(),
                "conn_states": set(),
                "timestamps": [],
                "orig_bytes": 0,
                "resp_bytes": 0,
                "connections": [],
            }
            unregistered_groups[ukey] = ubucket
        ubucket["count"] += 1
        if record.service is not None:
            ubucket["services"].add(record.service)
        if record.conn_state is not None:
            ubucket["conn_states"].add(record.conn_state)
        if record.timestamp is not None:
            ubucket["timestamps"].append(record.timestamp)
        if record.orig_bytes is not None:
            ubucket["orig_bytes"] += record.orig_bytes
        if record.resp_bytes is not None:
            ubucket["resp_bytes"] += record.resp_bytes
        ubucket["connections"].append(conn_meta)

    def _unreg_sort_key(
        item: tuple[str, str, str, str, int | None],
    ) -> tuple[str, str, str, str, int]:
        peer_ip, asset_ip, direction, proto, port = item
        return (peer_ip, asset_ip, direction, proto, -1 if port is None else port)

    findings: list[UnregisteredPeerFinding] = []
    for idx, ukey in enumerate(sorted(unregistered_groups.keys(), key=_unreg_sort_key), start=1):
        peer_ip, asset_ip, direction, proto, dest_port = ukey
        ubucket = unregistered_groups[ukey]
        asset: Asset = ubucket["asset"]
        services = tuple(sorted(ubucket["services"]))
        conn_states = tuple(sorted(ubucket["conn_states"]))
        timestamps = sorted(ubucket["timestamps"])
        sorted_conns = tuple(
            sorted(
                ubucket["connections"],
                key=lambda c: (c["ts"] or "", c["line_number"]),
            )
        )
        findings.append(
            UnregisteredPeerFinding(
                finding_id=f"UP-{idx:04d}",
                classification=CLASSIFICATION_UNREGISTERED,
                unknown_peer_ip=peer_ip,
                plant_asset_ip=asset_ip,
                plant_asset_id=asset.asset_id,
                plant_asset_hostname=asset.hostname,
                plant_asset_type=asset.asset_type,
                plant_asset_zone=asset.zone,
                initiator_ip=ubucket["initiator_ip"],
                responder_ip=ubucket["responder_ip"],
                direction=direction,
                direction_label=ubucket["direction_label"],
                proto=proto,
                dest_port=dest_port,
                services=services,
                first_seen=timestamps[0] if timestamps else None,
                last_seen=timestamps[-1] if timestamps else None,
                connection_count=ubucket["count"],
                total_orig_bytes=ubucket["orig_bytes"],
                total_resp_bytes=ubucket["resp_bytes"],
                conn_states=conn_states,
                investigation_status=STATUS_REQUIRES_INVESTIGATION,
                reason=_build_reason(
                    peer_ip=peer_ip,
                    asset=asset,
                    direction=direction,
                    proto=proto,
                    dest_port=dest_port,
                    services=services,
                    has_external_register=external_peers is not None,
                ),
                suggested_action=_build_suggested_action(direction, asset, peer_ip),
                connections=sorted_conns,
            )
        )

    def _approved_sort_key(
        item: tuple[str, str, str, str, int | None, str],
    ) -> tuple[str, str, str, str, int, str]:
        peer_ip, asset_ip, direction, proto, port, peer_id = item
        return (peer_ip, asset_ip, direction, proto, -1 if port is None else port, peer_id)

    approved_entries: list[dict[str, Any]] = []
    for idx, akey in enumerate(sorted(approved_groups.keys(), key=_approved_sort_key), start=1):
        peer_ip, asset_ip, direction, proto, dest_port, _peer_id = akey
        abucket = approved_groups[akey]
        peer = abucket["peer"]
        asset = abucket["asset"]
        timestamps = sorted(abucket["timestamps"])
        validities = sorted(abucket["validities"])
        validity_summary = "expired" if "expired" in validities else validities[0]
        approved_entries.append(
            {
                "entry_id": f"AP-{idx:04d}",
                "classification": CLASSIFICATION_APPROVED_EXTERNAL,
                "external_peer_ip": peer_ip,
                "peer_id": peer.peer_id,
                "organization": peer.organization,
                "purpose": peer.purpose,
                "approval_reference": peer.approval_reference,
                "valid_until": peer.valid_until,
                "approval_validity": validity_summary,
                "matched_rule": peer.ip_address_or_cidr,
                "plant_asset_ip": asset_ip,
                "plant_asset_id": asset.asset_id,
                "plant_asset_hostname": asset.hostname,
                "plant_asset_type": asset.asset_type,
                "direction": direction,
                "direction_label": abucket["direction_label"],
                "proto": proto,
                "dest_port": dest_port,
                "services": sorted(abucket["services"]),
                "first_seen": timestamps[0] if timestamps else None,
                "last_seen": timestamps[-1] if timestamps else None,
                "connection_count": abucket["count"],
                "total_orig_bytes": abucket["orig_bytes"],
                "total_resp_bytes": abucket["resp_bytes"],
                "connections": sorted(
                    abucket["connections"],
                    key=lambda c: (c["ts"] or "", c["line_number"]),
                ),
            }
        )

    sorted_ts = sorted(all_timestamps)
    return {
        "schema_version": ANALYSIS_SCHEMA_VERSION,
        "metadata": {
            "is_demo_data": is_demo,
            "data_label": (
                "DEMONSTRATION DATA — NOT LIVE INDUSTRIAL NETWORK TRAFFIC"
                if is_demo
                else "User-supplied offline dataset"
            ),
            "log_source_name": safe_source_name(ingestion.source_name),
            "log_format": ingestion.format_name,
            "inventory_source_name": safe_source_name(inventory.source_name),
            "external_peers_source_name": (
                safe_source_name(external_peers.source_name) if external_peers is not None else None
            ),
            "first_seen": sorted_ts[0] if sorted_ts else None,
            "last_seen": sorted_ts[-1] if sorted_ts else None,
        },
        "summary": {
            "registered_plant_asset_count": len(inventory),
            "approved_external_register_count": (
                len(external_peers) if external_peers is not None else 0
            ),
            "total_data_lines": ingestion.total_data_lines,
            "valid_record_count": len(ingestion.records),
            "incomplete_record_count": ingestion.incomplete_record_count,
            "malformed_record_count": len(ingestion.malformed_records),
            "observed_device_count": len(observed_ips),
            "unregistered_peer_count": len(unregistered_peer_ips),
            "approved_external_peer_count": len(approved_peer_ips),
            "connections_involving_plant_assets": connections_involving_plant_assets,
            "registered_asset_communication_count": registered_asset_comm_count,
            "approved_external_connection_count": approved_external_conn_count,
            "unregistered_peer_connection_count": unregistered_conn_count,
            "neither_registered_connection_count": neither_registered_count,
            "unregistered_finding_count": len(findings),
            "approved_external_entry_count": len(approved_entries),
        },
        "registered_assets": [asset.to_dict() for asset in inventory.assets],
        "unregistered_peer_ips": sorted(unregistered_peer_ips),
        "approved_external_peer_ips": sorted(approved_peer_ips),
        "findings": [finding.to_dict() for finding in findings],
        "approved_external_peers": approved_entries,
        "neither_registered_samples": neither_registered_samples,
        "malformed_records": [issue.to_dict() for issue in ingestion.malformed_records],
        "inventory_issues": [issue.to_dict() for issue in inventory.issues],
        "external_peer_issues": (
            [issue.to_dict() for issue in external_peers.issues]
            if external_peers is not None
            else []
        ),
        "classified_connections": classified_connections,
        "limitations": list(LIMITATIONS_AND_GUIDANCE),
    }
