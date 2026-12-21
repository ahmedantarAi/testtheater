"""Enable running testtheater via ``python -m testtheater``."""

from __future__ import annotations

from testtheater.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
