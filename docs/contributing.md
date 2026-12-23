# Contributing to OT Sentinel

Thank you for your interest in improving OT Sentinel!

## Guidelines

1. **Stay defensive and offline**: Do not add live network scanning, packet capture, active PLC interaction, firewall changes, telemetry, or external API calls.
2. **Keep detection dynamic**: Never hardcode IP addresses, asset counts, vendor ranges, or expected demo findings inside `src/otsentinel/`.
3. **Preserve honest terminology**: Do not label unregistered endpoints as malicious or invent severity scores/probabilities.
4. **Use documentation-only IPs in tests and fixtures**: Stick to RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) or RFC 3849 (`2001:db8::/32`).
5. **No absolute local paths**: Ensure any new report field uses `safe_source_name()`.
6. **Add tests**: Every change should include focused `pytest` tests.

## Local Development Checks

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
ruff check src tests app.py
ruff format --check src tests app.py
pytest --cov=otsentinel --cov-report=term-missing
```

Understand every line you contribute and follow clear open-source attribution practices.
