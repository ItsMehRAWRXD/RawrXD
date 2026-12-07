#!/usr/bin/env python3
"""Validate Wave 15 B81–100 inventory without claiming runtime certification."""
import argparse
import pathlib
import re
import sys

BATCH = re.compile(r"^## Batch (\d{2,3}) / (primary|kicker)\b", re.M)
ITEM = re.compile(r"^- \[([ xX])\] \*\*W(\d{2,3})\.(\d{2,3})\*\*\s+(.+)$", re.M)
ITEMLIKE = re.compile(r"^- \[[^\n]*?\] \*\*W\d{2,3}\.\d{2,3}\*\*", re.M)

def verify(content):
    errors = []
    batches = list(BATCH.finditer(content))
    if [int(m.group(1)) for m in batches] != list(range(81, 101)):
        errors.append("required ordered batches 81..100")
    ids = []
    for i, m in enumerate(batches):
        number = int(m.group(1))
        expected_type = "primary" if number <= 90 else "kicker"
        if m.group(2) != expected_type:
            errors.append(f"B{number} wrong batch category")
        section = content[m.end():batches[i+1].start() if i+1 < len(batches) else len(content)]
        section = re.split(r"^## ", section, maxsplit=1, flags=re.M)[0]
        matches = list(ITEM.finditer(section))
        found = [(int(x.group(2)), int(x.group(3))) for x in matches]
        if found != [(number, j) for j in range(1, 16)]:
            errors.append(f"B{number} must contain exactly ordered .01-.15")
        if len(list(ITEMLIKE.finditer(section))) != len(matches):
            errors.append(f"B{number} has malformed checkboxes")
        for x in matches:
            ids.append(f"W{x.group(2)}.{x.group(3)}")
            if x.group(1) != " ":
                errors.append(f"W{x.group(2)}.{x.group(3)} checked without evidence")
            if not x.group(4).strip():
                errors.append(f"W{x.group(2)}.{x.group(3)} empty")
    if len(ids) != 300 or len(set(ids)) != 300:
        errors.append("exactly 300 unique target IDs required")
    return errors

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--ledger", type=pathlib.Path, required=True)
    a = p.parse_args()
    try:
        content = a.ledger.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        print(f"Wave15 INVALID: {exc}", file=sys.stderr)
        return 2
    errors = verify(content)
    for error in errors:
        print(f"Wave15 INVALID: {error}", file=sys.stderr)
    if errors:
        return 1
    print("Wave15 inventory VALID: 20 batches / 300 unchecked IDs. Hardware and product certification NOT implied.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
