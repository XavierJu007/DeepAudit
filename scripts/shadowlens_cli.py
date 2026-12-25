#!/usr/bin/env python3
"""Executable wrapper for the ShadowLens developer CLI."""

from __future__ import annotations

import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.cli.shadowlens_cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
