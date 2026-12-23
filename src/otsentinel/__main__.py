"""Module entry point so OT Sentinel can run via ``python -m otsentinel``."""

from __future__ import annotations

import sys

from otsentinel.cli import main

if __name__ == "__main__":
    sys.exit(main())
