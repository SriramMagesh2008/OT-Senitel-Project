"""Tests proving dynamic, non-hardcoded unregistered-peer detection across 3 environments."""

from __future__ import annotations

from otsentinel.demo import load_demo_dataset
from otsentinel.detection import (
    DIRECTION_INBOUND_LABEL,
    DIRECTION_OUTBOUND_LABEL,
    STATUS_REQUIRES_INVESTIGATION,
    analyze_connections,
)
from otsentinel.ingestion import load_connections_text
from otsentinel.inventory import load_asset_inventory_text, load_external_peers_text


def test_environment_1_water_treatment_plant_tsv() -> None:
    """Environment 1: 3 assets in 10.20.x.x with TSV logs and NO external register."""
    assets_csv = (
        "asset_id,ip_address,hostname,asset_type,zone,criticality,description\n"
        "wt-plc-a,10.20.1.11,plc-basin-a.local,PLC,Control,high,Basin A PLC\n"
        "wt-scada,10.20.2.5,scada-wt.local,SCADA server,Supervisory,high,Water SCADA\n"
        "wt-hmi,10.20.2.10,hmi-wt.local,HMI,Supervisory,medium,Operator HMI\n"
    )
    zeek_tsv = (
        "#separator \\x09\n"
        "#unset_field\t-\n"
        "#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\tproto\tservice\tconn_state\torig_bytes\tresp_bytes\n"
        # Registered plant-to-plant (must NOT be flagged)
        "2026-02-01T10:00:00Z\t10.20.2.5\t10.20.1.11\t502\ttcp\tmodbus\tSF\t400\t900\n"
        "2026-02-01T10:01:00Z\t10.20.2.10\t10.20.2.5\t443\ttcp\tssl\tSF\t800\t1200\n"
        # Unregistered peer initiating inbound toward PLC (service unset -> must NOT guess Modbus)
        "2026-02-01T10:02:00Z\t10.20.99.7\t10.20.1.11\t502\ttcp\t-\tS0\t120\t0\n"
        # Plant asset initiating outbound to unregistered peer
        "2026-02-01T10:03:00Z\t10.20.2.5\t198.18.0.55\t443\ttcp\tssl\tSF\t2200\t700\n"
        # Neither endpoint registered (must NOT claim contact with plant asset)
        "2026-02-01T10:04:00Z\t10.99.99.1\t10.99.99.2\t53\tudp\tdns\tSF\t60\t90\n"
    )
    inv = load_asset_inventory_text(assets_csv, source_name="water_assets.csv")
    ing = load_connections_text(zeek_tsv, source_name="water_conn.log")
    result = analyze_connections(ing, inv)

    s = result["summary"]
    assert s["registered_plant_asset_count"] == 3
    assert s["observed_device_count"] == 7
    assert s["registered_asset_communication_count"] == 2
    assert s["unregistered_peer_count"] == 2
    assert s["unregistered_finding_count"] == 2
    assert s["approved_external_peer_count"] == 0
    assert s["neither_registered_connection_count"] == 1
    assert s["connections_involving_plant_assets"] == 4

    by_peer = {f["unknown_peer_ip"]: f for f in result["findings"]}
    inbound = by_peer["10.20.99.7"]
    assert inbound["plant_asset_id"] == "wt-plc-a"
    assert inbound["initiator_ip"] == "10.20.99.7"
    assert inbound["responder_ip"] == "10.20.1.11"
    assert inbound["direction_label"] == DIRECTION_INBOUND_LABEL
    assert inbound["services"] == []
    assert "modbus" not in inbound["reason"].lower()
    assert inbound["investigation_status"] == STATUS_REQUIRES_INVESTIGATION
    assert "malicious" not in inbound["reason"].lower()
    assert "vendor" not in inbound["unknown_peer_ip"].lower()

    outbound = by_peer["198.18.0.55"]
    assert outbound["plant_asset_id"] == "wt-scada"
    assert outbound["initiator_ip"] == "10.20.2.5"
    assert outbound["responder_ip"] == "198.18.0.55"
    assert outbound["direction_label"] == DIRECTION_OUTBOUND_LABEL


def test_environment_2_solar_substation_jsonl_with_approved_peers() -> None:
    """Environment 2: 2 assets in 172.16.x.x with JSONL and approved external-peer CSV."""
    assets_csv = (
        "asset_id,ip_address,hostname,asset_type,zone,criticality,description\n"
        "rtu-north,172.16.10.20,rtu-n.solar.example,RTU,Substation,high,North array RTU\n"
        "gw-01,172.16.10.1,gw-01.solar.example,OT gateway,DMZ,high,Telemetry gateway\n"
    )
    ext_csv = (
        "peer_id,ip_address_or_cidr,organization,purpose,approval_reference,valid_until\n"
        "grid-ops,198.51.100.16/28,Regional Grid Operator,Telemetry relay,AGR-2026-1,2027-01-01\n"
    )
    zeek_jsonl = (
        '{"ts": "2026-03-10T12:00:00Z", "id.orig_h": "172.16.10.1", '
        '"id.resp_h": "198.51.100.20", "id.resp_p": 443, "proto": "tcp", "service": "ssl"}\n'
        '{"ts": "2026-03-10T12:01:00Z", "id.orig_h": "172.16.50.9", '
        '"id.resp_h": "172.16.10.20", "id.resp_p": 20000, "proto": "tcp", "service": null}\n'
        '{"ts": "2026-03-10T12:02:00Z", "id.orig_h": "172.16.50.9", '
        '"id.resp_h": "172.16.10.1", "id.resp_p": 22, "proto": "tcp", "service": null}\n'
    )
    inv = load_asset_inventory_text(assets_csv, source_name="solar.csv")
    ext = load_external_peers_text(ext_csv, source_name="solar_vendors.csv")
    ing = load_connections_text(zeek_jsonl, source_name="solar.jsonl")
    result = analyze_connections(ing, inv, external_peers=ext)

    s = result["summary"]
    assert s["registered_plant_asset_count"] == 2
    assert s["approved_external_peer_count"] == 1
    assert s["unregistered_peer_count"] == 1
    # Same unknown IP contacting TWO different plant assets must produce TWO findings!
    assert s["unregistered_finding_count"] == 2
    assert {f["plant_asset_id"] for f in result["findings"]} == {"rtu-north", "gw-01"}
    assert result["approved_external_peers"][0]["peer_id"] == "grid-ops"
    assert result["approved_external_peers"][0]["approval_validity"] == "valid"


def test_environment_3_ipv6_manufacturing_cell() -> None:
    """Environment 3: 4 IPv6 assets in 2001:db8:42::/48 proving IPv6 normalization works."""
    assets_csv = (
        "asset_id,ip_address,hostname,asset_type,zone,criticality,description\n"
        "cnc-01,2001:db8:42::10,cnc-01.mfg.example,PLC,Cell1,high,CNC controller\n"
        "robot-01,2001:db8:42::11,robot-01.mfg.example,PLC,Cell1,high,Robot arm controller\n"
        "hist-v6,2001:db8:42::20,hist.mfg.example,Historian,DMZ,medium,Plant historian\n"
        "eng-v6,2001:db8:42::30,eng.mfg.example,Engineering workstation,Sup,high,Engineering WS\n"
    )
    # Use expanded IPv6 form in logs to prove normalization matches compressed inventory!
    zeek_jsonl = (
        '{"ts": "2026-04-01T07:00:00Z", "id.orig_h": "2001:0db8:0042::0030", '
        '"id.resp_h": "2001:0db8:0042::0010", "id.resp_p": 44818, "proto": "tcp"}\n'
        '{"ts": "2026-04-01T07:05:00Z", "id.orig_h": "2001:0db8:0042::00ff", '
        '"id.resp_h": "2001:0db8:0042::0011", "id.resp_p": 502, "proto": "tcp"}\n'
    )
    inv = load_asset_inventory_text(assets_csv, source_name="mfg_v6.csv")
    ing = load_connections_text(zeek_jsonl, source_name="mfg_v6.jsonl")
    result = analyze_connections(ing, inv)

    assert result["summary"]["registered_asset_communication_count"] == 1
    assert result["summary"]["unregistered_peer_count"] == 1
    assert result["summary"]["unregistered_finding_count"] == 1
    finding = result["findings"][0]
    assert finding["unknown_peer_ip"] == "2001:db8:42::ff"
    assert finding["plant_asset_id"] == "robot-01"


def test_demo_environment_produces_expected_classifications() -> None:
    demo = load_demo_dataset()
    inv = load_asset_inventory_text(demo.assets_csv, source_name=demo.assets_name)
    ext = load_external_peers_text(demo.external_peers_csv, source_name=demo.external_peers_name)
    ing = load_connections_text(demo.conn_log, source_name=demo.conn_log_name)
    result = analyze_connections(ing, inv, external_peers=ext, is_demo=True)

    assert result["metadata"]["is_demo_data"] is True
    assert "DEMONSTRATION DATA" in result["metadata"]["data_label"]
    assert result["summary"]["registered_asset_communication_count"] == 6
    assert result["summary"]["approved_external_peer_count"] == 1
    assert result["summary"]["unregistered_peer_count"] == 3
    assert result["summary"]["neither_registered_connection_count"] == 1
