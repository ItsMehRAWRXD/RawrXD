#!/usr/bin/env python3
"""Validate Wave20's exact master rotation AND 48 independent Beaconism gates.

A checked acceptance item is not considered verified merely because it exists.
This tool validates the integrity of the backlog, not GPU or release readiness.
"""
import argparse
from pathlib import Path
import re
import sys

MASTER = re.compile(r"^- \[[ xX]\] \*\*(\d{2}\.\d{2})\*\*\s+(.+)$", re.M)
BATCH = re.compile(r"^## Batch (\d{3}) / (primary|kicker)\b", re.M)
ITEM = re.compile(r"^- \[([ xX])\] \*\*W(\d{3})\.(\d{2})\*\* \[master:(\d{2}\.\d{2})\] (.+)$", re.M)
LOOKS_LIKE = re.compile(r"^- \[[^\n]*\] \*\*W\d{3}\.\d{2}\*\*", re.M)
BEACON = re.compile(r"^- \[([ xX])\] \*\*BEA-(\d{2})\*\* (.+)$", re.M)
BEACON_LIKE = re.compile(r"^- \[[^\n]*\] \*\*BEA-\d{2}\*\*", re.M)

def validate(master_text, wave_text, beacon_text):
    errors = []
    canonical = {}
    for m in MASTER.finditer(master_text):
        key, desc = m.groups()
        if key in canonical:
            errors.append("duplicate master " + key)
        canonical[key] = desc
    if len(canonical) != 465:
        errors.append("master must contain exactly 465 unique requirements")
    heads = list(BATCH.finditer(wave_text))
    if [int(h.group(1)) for h in heads] != list(range(181, 201)):
        errors.append("expected exactly ordered B181..B200")
    sources = []
    for i, h in enumerate(heads):
        b = int(h.group(1))
        if h.group(2) != ("primary" if b <= 190 else "kicker"):
            errors.append(f"B{b}: incorrect batch type")
        section = wave_text[h.end():heads[i+1].start() if i+1 < len(heads) else len(wave_text)]
        section = re.split(r"^## ", section, maxsplit=1, flags=re.M)[0]
        entries = list(ITEM.finditer(section))
        if len(entries) != 15 or len(list(LOOKS_LIKE.finditer(section))) != len(entries):
            errors.append(f"B{b}: expected exactly 15 correctly formatted entries")
        for j, e in enumerate(entries, 1):
            status, batch, number, source, desc = e.groups()
            sources.append(source)
            if (int(batch), int(number)) != (b, j):
                errors.append(f"B{b}: out of order item {j}")
            if status != " ":
                errors.append(f"W{batch}.{number}: unchecked acceptance required")
            if canonical.get(source) != desc:
                errors.append(f"W{batch}.{number}: unknown or modified master {source}")
    if len(sources) != 300 or len(set(sources)) != 300:
        errors.append("exactly 300 distinct master references required")
    beacons = list(BEACON.finditer(beacon_text))
    if [int(m.group(2)) for m in beacons] != list(range(1, 49)):
        errors.append("Beaconism requires 48 unique ordered BEA-01..BEA-48 obligations")
    if len(list(BEACON_LIKE.finditer(beacon_text))) != len(beacons):
        errors.append("Beaconism contains malformed/unchecked-unverifiable gates")
    for m in beacons:
        if m.group(1) != " ":
            errors.append("BEA-" + m.group(2) + " claims PASS without evidence")
    return errors

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--master", required=True, type=Path)
    p.add_argument("--ledger", required=True, type=Path)
    p.add_argument("--beacon", required=True, type=Path)
    a = p.parse_args()
    try:
        errors = validate(a.master.read_text(encoding="utf-8"),
                          a.ledger.read_text(encoding="utf-8"),
                          a.beacon.read_text(encoding="utf-8"))
    except (UnicodeError, OSError) as exc:
        print("INVALID INPUT: " + str(exc), file=sys.stderr)
        return 2
    for error in errors:
        print("INVALID: " + error, file=sys.stderr)
    if errors:
        return 1
    print("VALID structural coverage: B181-200, 300 master IDs, BEA-01..48; runtime not certified")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
