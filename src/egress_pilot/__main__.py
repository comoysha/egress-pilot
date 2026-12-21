"""Allow invoking the CLI via `python3 -m egress_pilot`."""
from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
