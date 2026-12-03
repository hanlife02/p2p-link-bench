#!/usr/bin/env python3
"""Thin CLI launcher for p2p-link."""

import os
import sys

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from link.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
