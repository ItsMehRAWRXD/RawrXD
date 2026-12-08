"""Make services/hexmag importable (core, bots, run_loop, hexmag_engine)."""
import os
import sys

HEXMAG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if HEXMAG_DIR not in sys.path:
    sys.path.insert(0, HEXMAG_DIR)
