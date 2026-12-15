#!/usr/bin/env python3
"""Fail-closed structural inventory gate for Wave 13 (W41.01–W60.15).

A valid checklist is NOT evidence of implemented, tested, or certified features.
"""
import argparse
import pathlib
import re
import sys

BATCH = re.compile(r"^## Batch (\d+) / (primary|kicker)\b", re.M)
TARGET = re.compile(r"^- \[([ xX])\] \*\*W(\d{2})\.(\d{2})\*\*\s+(.+)$", re.M)
CHECK = re.compile(r"^- \[[ xX]\] \*\*W\d{2}\.\d{2}\*\*", re.M)

def validate(document: str) -> list[str]:
    errors = []
    headings = list(BATCH.finditer(document))
    expected_batches = list(range(41, 61))
    got_batches = [int(m.group(1)) for m in headings]
    if got_batches != expected_batches:
        errors.append("batches must be exactly 41..60, ordered and unique")
    ids = []
    for i, m in enumerate(headings):
        batch = int(m.group(1))
        kind = m.group(2)
        if kind != ("primary" if batch <= 50 else "kicker"):
            errors.append(f"batch {batch}: wrong primary/kicker category")
        section = document[m.end():headings[i+1].start() if i+1<len(headings) else len(document)]
        # Do not accept unrelated headings as part of the preceding batch.
        section = re.split(r"^##? ", section, maxsplit=1, flags=re.M)[0]
        matches = list(TARGET.finditer(section))
        if len(matches) != 15:
            errors.append(f"batch {batch}: expected 15 targets, found {len(matches)}")
        expected = [f"{batch:02d}.{j:02d}" for j in range(1,16)]
        actual = [f"{x.group(2)}.{x.group(3)}" for x in matches]
        if actual != expected:
            errors.append(f"batch {batch}: target numbering/order incorrect")
        for x in matches:
            ids.append(f"{x.group(2)}.{x.group(3)}")
            if x.group(1).lower() == "x":
                errors.append(f"W{x.group(2)}.{x.group(3)}: checked without separate evidence verification")
            if not x.group(4).strip():
                errors.append(f"W{x.group(2)}.{x.group(3)}: empty description")
    if len(ids) != 300 or len(set(ids)) != 300:
        errors.append("inventory must contain 300 unique target IDs")
    if len(list(CHECK.finditer(document))) != len(ids):
        errors.append("unrecognized checklist target syntax detected")
    return errors

def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--ledger", type=pathlib.Path, required=True)
    args = p.parse_args()
    try:
        content = args.ledger.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as e:
        print(f"Wave13 inventory INVALID: {e}", file=sys.stderr)
        return 2
    problems = validate(content)
    if problems:
        for item in problems:
            print(f"Wave13 inventory INVALID: {item}", file=sys.stderr)
        return 1
    print("Wave13 inventory VALID: 20 ordered batches; 300 unique unchecked target IDs; CERTIFIED=0")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
