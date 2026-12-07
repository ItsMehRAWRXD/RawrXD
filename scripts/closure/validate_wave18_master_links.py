#!/usr/bin/env python3
"""Fail-closed Wave 18 crosswalk gate. Does not certify runtime/hardware."""
import argparse
from pathlib import Path
import re
import sys

MASTER = re.compile(r"^- \[[ xX]\] \*\*(\d{2}\.\d{2})\*\*\s+(.+)$", re.M)
BATCH = re.compile(r"^## Batch (\d{3}) / (primary|kicker)\b", re.M)
ITEM = re.compile(r"^- \[([ xX])\] \*\*W(\d{3})\.(\d{2})\*\* \[master:(\d{2}\.\d{2})\] (.+)$", re.M)
LIKE = re.compile(r"^- \[[^\n]*\] \*\*W\d{3}\.\d{2}\*\*", re.M)

def validate(master, wave):
    errors = []
    canonical = {}
    for match in MASTER.finditer(master):
        key, desc = match.groups()
        if key in canonical:
            errors.append("duplicate master: " + key)
        canonical[key] = desc
    if len(canonical) != 465:
        errors.append(f"expected 465 master entries, got {len(canonical)}")
    headings = list(BATCH.finditer(wave))
    if [int(h.group(1)) for h in headings] != list(range(141, 161)):
        errors.append("expected ordered B141-B160")
    seen = []
    for n, h in enumerate(headings):
        batch = int(h.group(1))
        if h.group(2) != ("primary" if batch <= 150 else "kicker"):
            errors.append(f"B{batch} wrong batch category")
        section = wave[h.end():headings[n+1].start() if n+1 < len(headings) else len(wave)]
        section = re.split(r"^## ", section, maxsplit=1, flags=re.M)[0]
        items = list(ITEM.finditer(section))
        if len(items) != 15 or len(list(LIKE.finditer(section))) != len(items):
            errors.append(f"B{batch} requires 15 well-formed items")
        for j, item in enumerate(items, 1):
            checked, wave_batch, index, source, desc = item.groups()
            seen.append(source)
            if (int(wave_batch), int(index)) != (batch, j):
                errors.append(f"B{batch} invalid item order")
            if checked != " ":
                errors.append(f"W{wave_batch}.{index} unsupported completion")
            if canonical.get(source) != desc:
                errors.append(f"W{wave_batch}.{index} does not match {source}")
    if len(seen) != 300 or len(set(seen)) != 300:
        errors.append("300 unique canonical references required")
    return errors

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--master", type=Path, required=True)
    p.add_argument("--ledger", type=Path, required=True)
    args = p.parse_args()
    try:
        errors = validate(args.master.read_text(encoding="utf-8"),
                          args.ledger.read_text(encoding="utf-8"))
    except (OSError, UnicodeError) as exc:
        print("READ_FAILED: " + str(exc), file=sys.stderr)
        return 2
    for error in errors:
        print("INVALID: " + error, file=sys.stderr)
    if errors:
        return 1
    print("Wave18 VALID: 20 batches, 300 distinct master links, no certificates")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
