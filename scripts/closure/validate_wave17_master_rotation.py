#!/usr/bin/env python3
"""Fail-closed crosswalk for Wave 17. This does not certify runtime functionality."""
import argparse
from pathlib import Path
import re
import sys

MASTER = re.compile(r"^- \[[ xX]\] \*\*(\d{2}\.\d{2})\*\*\s+(.+)$", re.M)
BATCH = re.compile(r"^## Batch (\d{3}) / (primary|kicker)\b", re.M)
ITEM = re.compile(r"^- \[([ xX])\] \*\*W(\d{3})\.(\d{2})\*\* \[master:(\d{2}\.\d{2})\] (.+)$", re.M)
CANDIDATE = re.compile(r"^- \[[^\n]*\] \*\*W\d{3}\.\d{2}\*\*", re.M)

def validate(master, wave):
    errors = []
    canonical = {}
    for m in MASTER.finditer(master):
        if m.group(1) in canonical:
            errors.append("duplicate master " + m.group(1))
        canonical[m.group(1)] = m.group(2)
    if len(canonical) != 465:
        errors.append("expected exactly 465 canonical requirements")
    headings = list(BATCH.finditer(wave))
    if [int(m.group(1)) for m in headings] != list(range(121, 141)):
        errors.append("expected ordered B121 through B140")
    ids, master_ids = [], []
    for k, head in enumerate(headings):
        number = int(head.group(1))
        if head.group(2) != ("primary" if number <= 130 else "kicker"):
            errors.append(f"B{number} incorrect category")
        section = wave[head.end():headings[k+1].start() if k+1 < len(headings) else len(wave)]
        section = re.split(r"^## ", section, maxsplit=1, flags=re.M)[0]
        items = list(ITEM.finditer(section))
        if len(items) != 15 or len(list(CANDIDATE.finditer(section))) != len(items):
            errors.append(f"B{number}: expected 15 well-formed entries")
        for j, entry in enumerate(items, 1):
            status, batch, sub, source, description = entry.groups()
            ids.append("W" + batch + "." + sub)
            master_ids.append(source)
            if (int(batch), int(sub)) != (number, j):
                errors.append(f"B{number} incorrect numbering at {j}")
            if status != " ":
                errors.append(f"W{batch}.{sub} checked without certification")
            if canonical.get(source) != description:
                errors.append(f"W{batch}.{sub} differs from canonical master {source}")
    if len(ids) != 300 or len(set(ids)) != 300:
        errors.append("expected 300 unique Wave17 IDs")
    if len(master_ids) != 300 or len(set(master_ids)) != 300:
        errors.append("expected 300 unique master IDs")
    return errors

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--master", type=Path, required=True)
    parser.add_argument("--ledger", type=Path, required=True)
    args = parser.parse_args()
    try:
        master, wave = args.master.read_text(encoding="utf-8"), args.ledger.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        print("INVALID file: " + str(exc), file=sys.stderr)
        return 2
    errors = validate(master, wave)
    for error in errors:
        print("INVALID " + error, file=sys.stderr)
    if errors:
        return 1
    print("Wave17 VALID: 20 ordered batches and 300 distinct canonical targets; CERTIFIED=0")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
