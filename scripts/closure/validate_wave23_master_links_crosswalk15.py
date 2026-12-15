#!/usr/bin/env python3
"""Fail closed on changes to B181–200's exact 465-master crosswalk.

This is a source-inventory test only, not proof of runtime implementation.
"""
import argparse
from pathlib import Path
import re
import sys

SOURCES = (1, 2, 3, 4, 5, 6, *range(21, 32), 7, 8, 9)
M = re.compile(r"^- \[[ xX]\] \*\*(\d{2}\.\d{2})\*\* (.+)$", re.M)
H = re.compile(r"^## Batch (\d{3}) / (primary|kicker) — (.+)$", re.M)
I = re.compile(r"^- \[([ xX])\] \*\*W(\d{3})\.(\d{2})\*\* \[master:(\d{2}\.\d{2})\] (.+)$", re.M)
LIKE = re.compile(r"^- \[[^\n]*\] \*\*W\d{3}\.\d{2}\*\*", re.M)

def validate(master, wave):
    errors, canonical = [], {}
    for item in M.finditer(master):
        key, desc = item.groups()
        if key in canonical:
            errors.append("duplicate master ID " + key)
        canonical[key] = desc
    keys = {f"{b:02d}.{j:02d}" for b in range(1, 32) for j in range(1, 16)}
    if len(canonical) != 465 or set(canonical) != keys:
        errors.append("master must contain exactly all 465 original IDs")
    headings = list(H.finditer(wave))
    if len(headings) != 20 or [int(h.group(1)) for h in headings] != list(range(181, 201)):
        errors.append("expected exactly 20 ordered B181–B200 headings")
    seen = []
    for idx, heading in enumerate(headings):
        batch = int(heading.group(1))
        group = "primary" if batch <= 190 else "kicker"
        if heading.group(2) != group:
            errors.append(f"B{batch} wrong primary/kicker label")
        source = SOURCES[batch-181] if 181 <= batch <= 200 else 0
        section = wave[heading.end(): headings[idx+1].start() if idx+1 < len(headings) else len(wave)]
        section = re.split(r"^## ", section, maxsplit=1, flags=re.M)[0]
        found = list(I.finditer(section))
        if len(found) != 15 or len(list(LIKE.finditer(section))) != len(found):
            errors.append(f"B{batch} needs exactly fifteen fully-formed items")
        for j, item in enumerate(found, 1):
            checked, local_batch, sequence, master_id, desc = item.groups()
            seen.append(master_id)
            if int(local_batch) != batch or int(sequence) != j:
                errors.append(f"B{batch} index mismatch")
            if checked != " ":
                errors.append(f"W{local_batch}.{sequence} falsely marked complete")
            correct = f"{source:02d}.{j:02d}"
            if master_id != correct:
                errors.append(f"W{local_batch}.{sequence} must map to {correct}")
            if canonical.get(master_id) != desc:
                errors.append(f"W{local_batch}.{sequence} source wording mismatch")
    if len(seen) != 300 or len(set(seen)) != 300:
        errors.append("300 unique existing master targets required")
    for lane in range(6):
        for j in range(1, 4):
            expected = f"**W{181+lane}.{j:02d}** [master:{lane+1:02d}.{j:02d}]"
            if expected not in wave:
                errors.append("missing 3/15 allocation: " + expected)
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
    if errors:
        for error in errors:
            print("WAVE23_INVALID: " + error, file=sys.stderr)
        return 1
    print("WAVE23_MASTER_LINKS=PASS; 300 master refs, CERTIFIED=0 PROMOTE=0")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
