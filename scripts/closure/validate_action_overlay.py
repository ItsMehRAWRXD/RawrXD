#!/usr/bin/env python3
"""Inventory-only gates for the 20×15 action overlay and 48 Beaconism obligations.

A valid inventory is NOT a certification receipt and cannot promote a release.
"""
import argparse
from pathlib import Path
import re
import sys

BATCH = re.compile(r"^## Batch (\d{2}) / (primary|kicker) —", re.M)
ITEM = re.compile(r"^- \[([ xX])\] \*\*W(\d{2})\.(\d{2})\*\* (.+)$", re.M)
BEACON = re.compile(r"^- \[([ xX])\] \*\*BEA-(\d{2})\*\* (.+)$", re.M)

def check_actions(text):
    found = [(int(n), part) for n, part in BATCH.findall(text)]
    expected = [(n, "primary" if n <= 50 else "kicker") for n in range(41,61)]
    if found != expected:
        raise ValueError("expected 20 ordered primary/kicker batches 41..60")
    tasks = {}
    for checked, batch, num, description in ITEM.findall(text):
        key = f"W{batch}.{num}"
        if key in tasks: raise ValueError("duplicate action " + key)
        if not description.strip(): raise ValueError("empty action " + key)
        tasks[key] = checked.lower() == "x"
    expected_ids = {f"W{b:02d}.{n:02d}" for b in range(41,61) for n in range(1,16)}
    if set(tasks) != expected_ids:
        raise ValueError(f"missing={sorted(expected_ids-set(tasks))[:5]}, extra={sorted(set(tasks)-expected_ids)[:5]}")
    if any(tasks.values()):
        raise ValueError("action marked complete without revision-bound evidence validation")
    return len(tasks)

def check_beaconism(text):
    tasks = {}
    for checked, number, desc in BEACON.findall(text):
        if number in tasks: raise ValueError("duplicate BEA-" + number)
        if not desc.strip(): raise ValueError("empty Beaconism obligation " + number)
        tasks[number] = checked.lower() == "x"
    expected = {f"{n:02d}" for n in range(1,49)}
    if set(tasks) != expected:
        raise ValueError(f"Beaconism missing={sorted(expected-set(tasks))[:5]}")
    if any(tasks.values()):
        raise ValueError("Beaconism obligation checked without physical/integration evidence")
    return len(tasks)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--batches", type=Path, required=True)
    p.add_argument("--beaconism", type=Path, required=True)
    a=p.parse_args()
    try:
        total=check_actions(a.batches.read_text(encoding="utf-8"))
        bea=check_beaconism(a.beaconism.read_text(encoding="utf-8"))
        print(f"CLOSURE_ACTION_INVENTORY={total}; BEACONISM_OBLIGATIONS={bea}; CERTIFIED=UNVERIFIED")
        return 0
    except (OSError, ValueError, UnicodeError) as e:
        print(f"CLOSURE_ACTION_INVENTORY=FAIL: {e}", file=sys.stderr)
        return 3

if __name__ == "__main__":
    sys.exit(main())
