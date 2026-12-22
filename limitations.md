# Known Limitations (V1.0)

1. **Educational prototype, not production-certified**: OT Sentinel is not a validated production OT security tool, intrusion detection system, or IEC 62443 / NIST certified product.
2. **Metadata visibility only**: Analyses offline Zeek `conn.log` records only. Does not perform deep packet inspection, decrypt traffic, or parse non-IP layer-2 industrial protocols.
3. **Unknown IP ≠ malicious or vendor**: An unregistered peer may be an undocumented internal laptop, a newly commissioned device missing from the inventory, or an unrecorded vendor host. Human verification is always required.
4. **No severity scores**: Operational impact depends on the physical process controlled by each asset; arbitrary risk scores would be misleading.
5. **No port-based protocol confirmation**: Destination port `502` or `44818` alone does not prove Modbus or EtherNet/IP traffic. Missing `service` fields are reported verbatim as `not reported`.
6. **IP identity limitations**: DHCP reassignment, NAT, dual-homed devices, or IP spoofing can affect IP-to-asset mapping accuracy.
7. **Focused V1.0 scope**: Historical baseline comparison, new destination-port detection, and IT/OT zone-policy enforcement are intentionally deferred to future releases (see [development-roadmap.md](development-roadmap.md)).
8. **Python 3.11+ target**: Core package metadata targets Python 3.11+ (with `pyproject.toml` and CI covering 3.11–3.13). MacBook Neo devices shipping only macOS Command Line Tools Python 3.9 should install Python 3.11+ (e.g., 3.12) in a virtual environment.
9. **In-memory processing**: Uploaded files and parsed records are held in memory; multi-gigabyte logs would require streaming aggregation in a future release.
