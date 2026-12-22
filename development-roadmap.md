# Development Roadmap

OT Sentinel V1.0 intentionally focuses on **one core capability**: detecting unregistered endpoints communicating with registered plant assets.

The features below are **planned future ideas**, NOT included in V1.0:

## Potential V1.1 / V1.2 Improvements

- **Approved communication baseline comparison**: Explicitly build and compare versioned communication baselines over time.
- **New destination-port detection**: Flag previously unseen destination ports on known asset pairs.
- **Configurable IT/OT zone policies**: TOML-based zone CIDR definitions and explicit allow/deny segmentation checks.
- **Streaming / low-memory ingestion**: Handle very large multi-gigabyte `conn.log` files without holding every record in memory.
- **Analyst investigation notes**: Optional local state tracking (`Open`, `Confirmed Asset`, `Escalated`, `Approved Vendor`) exported with reports.

## Longer-Term Ideas

- Optional offline PCAP → Zeek conversion workflow when Zeek is installed locally.
- Additional Zeek OT protocol log ingestion (`modbus.log`, `enip.log`, `dnp3.log`) without guessing protocols from port numbers.
- Static inline-SVG relationship graphs inside standalone HTML reports (still zero external JS/CDNs).
