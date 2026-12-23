# Open-Source & Google Summer of Code Strategy

> **Transparency note:** OT Sentinel is an independent personal educational project. It is **not** affiliated with, endorsed by, or sponsored by Zeek, OWASP, Google Summer of Code, or any industrial organization. Building this project does not guarantee selection for Google Summer of Code (GSoC) or any fellowship.

## Technically Relevant Open-Source Communities

Rather than assuming which organizations will participate in any future program year, these are established open-source projects and ecosystems whose technical domains overlap directly with OT Sentinel:

- **Zeek**: Network security monitoring framework, log formats (`conn.log`, TSV/JSON), and Spicy/Zeek protocol analyzers (including community ICS/OT protocol parsers).
- **Suricata**: Open-source threat detection engine with extensible protocol parsing and EVE JSON logging.
- **OWASP Foundation** (general security engineering and educational tooling ecosystems).
- **Python security & parsing libraries**: Tooling around structured log validation, safe HTML reporting, and reproducible security datasets.

*(Always check official program announcements each year to verify participating organizations, mentors, and eligibility rules.)*

## Realistic Contribution Opportunities to Investigate

- Improving edge-case tests and documentation for log parsers and ICS/OT metadata handling.
- Contributing small synthetic test fixtures (documentation-only IP ranges, RFC 5737) showing malformed or incomplete records.
- Reporting or fixing documentation clarity gaps for beginners setting up offline analysis on Apple Silicon macOS.
- Exploring well-scoped "good first issue" bugs in parser validation, CLI ergonomics, or deterministic serialization.

## Reusable Components in OT Sentinel

Parts of OT Sentinel designed cleanly enough to inspire standalone contributions or libraries:

1. **Header-driven Zeek TSV & JSON normalization** (`src/otsentinel/ingestion/`): Handles `#separator`, `#unset_field`, `#empty_field`, line-level error reporting, and IP/port/byte validation without external dependencies.
2. **Explicit policy evaluation semantics** (`src/otsentinel/config.py`): Separates explicit allow/deny violations from missing CIDR/policy configuration.
3. **Deterministic baseline diff schema** (`src/otsentinel/analysis/`): Produces byte-for-byte reproducible JSON baselines and neutral evidence-backed findings.

## Knowledge to Build Before Proposing Upstream Changes

1. Read the target project's `CONTRIBUTING.md`, style guide, license, and **AI-assistance disclosure policy** carefully. (Never submit code you do not personally understand and cannot explain.)
2. Understand core networking fundamentals: TCP/UDP states, Zeek `conn_state` codes (`SF`, `S0`, `REJ`, `RSTOS0`), CIDR subnetting, and IPv4/IPv6 normalization.
3. Learn OT fundamentals from official public guidance (e.g., NIST SP 800-82, CISA ICS advisories, Purdue-model segmentation concepts).
4. Practice writing small, focused pull requests with targeted pytest tests and clear commit messages.
5. Start by reviewing existing issues/PRs and asking clarifying questions before building large changes.
