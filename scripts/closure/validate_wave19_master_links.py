#!/usr/bin/env python3
"""Wave19 immutable master crosswalk: structure only, not runtime certification."""
import argparse
from pathlib import Path
import re
import sys

MASTER = re.compile(r"^- \[[ xX]\] \*\*(\d{2}\.\d{2})\*\*\s+(.+)$", re.M)
BATCH = re.compile(r"^## Batch (\d{3}) / (primary|kicker)\b", re.M)
ITEM = re.compile(r"^- \[([ xX])\] \*\*W(\d{3})\.(\d{2})\*\* \[master:(\d{2}\.\d{2})\] (.+)$", re.M)
CANDIDATE = re.compile(r"^- \[[^\n]*\] \*\*W\d{3}\.\d{2}\*\*", re.M)

def verify(master, wave):
    errors = []
    canonical = {}
    for m in MASTER.finditer(master):
        key, description = m.groups()
        if key in canonical:
            errors.append("duplicate master ID " + key)
        canonical[key] = description
    if len(canonical) != 465:
        errors.append(f"expected 465 master entries; found {len(canonical)}")
    headings = list(BATCH.finditer(wave))
    if [int(m.group(1)) for m in headings] != list(range(161, 181)):
        errors.append("expected exactly ordered B161-B180")
    seen = []
    for idx, heading in enumerate(headings):
        batch = int(heading.group(1))
        if heading.group(2) != ("primary" if batch <= 170 else "kicker"):
            errors.append(f"B{batch}: wrong primary/kicker label")
        section = wave[heading.end():headings[idx+1].start() if idx+1 < len(headings) else len(wave)]
        section = re.split(r"^## ", section, maxsplit=1, flags=re.M)[0]
        matches = list(ITEM.finditer(section))
        if len(matches) != 15 or len(list(CANDIDATE.finditer(section))) != len(matches):
            errors.append(f"B{batch}: expected 15 well-formed entries")
        for j, item in enumerate(matches, 1):
            status, wave_batch, sequence, master_id, description = item.groups()
            seen.append(master_id)
            if (int(wave_batch), int(sequence)) != (batch, j):
                errors.append(f"B{batch}: entry {j} misnumbered")
            if status != " ":
                errors.append(f"W{wave_batch}.{sequence}: unchecked receipt required")
            if canonical.get(master_id) != description:
                errors.append(f"W{wave_batch}.{sequence}: master {master_id} absent or rewritten")
    if len(seen) != 300 or len(set(seen)) != 300:
        errors.append("require exactly 300 unique source-master IDs")
    return errors

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--master", type=Path, required=True)
    p.add_argument("--ledger", type=Path, required=True)
    a = p.parse_args()
    try:
        failures = verify(a.master.read_text(encoding="utf-8"), a.ledger.read_text(encoding="utf-8"))
    except (OSError, UnicodeError) as exc:
        print("INVALID read: " + str(exc), file=sys.stderr)
        return 2
    for failure in failures:
        print("INVALID: " + failure, file=sys.stderr)
    if failures:
        return 1
    print("Wave19 VALID: 20 x 15 exact master-linked unchecked targets; runtime CERTIFIED=0")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
