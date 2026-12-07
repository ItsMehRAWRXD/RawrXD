#!/usr/bin/env python3
"""Structural gate for Wave14 B61-B80; does not certify implementation."""
import argparse
from pathlib import Path
import re
import sys

HEAD = re.compile(r"^## Batch (\d{2}) / (primary|kicker)\b", re.M)
ITEM = re.compile(r"^- \[([ xX])\] \*\*W(\d{2})\.(\d{2})\*\*\s+(.+)$", re.M)
CANDIDATE = re.compile(r"^- \[.*?\] \*\*W(?:\d{2})\.(?:\d{2})\*\*", re.M)

def check(text):
    errors = []
    heads = list(HEAD.finditer(text))
    if [int(h.group(1)) for h in heads] != list(range(61, 81)):
        errors.append("expected exactly ordered B61-B80")
    seen = []
    for idx, h in enumerate(heads):
        b = int(h.group(1))
        if h.group(2) != ("primary" if b <= 70 else "kicker"):
            errors.append(f"B{b}: wrong primary/kicker designation")
        section = text[h.end():heads[idx+1].start() if idx + 1 < len(heads) else len(text)]
        section = re.split(r"^## ", section, maxsplit=1, flags=re.M)[0]
        items = list(ITEM.finditer(section))
        actual = [f"W{x.group(2)}.{x.group(3)}" for x in items]
        expected = [f"W{b}.{j:02d}" for j in range(1, 16)]
        if actual != expected:
            errors.append(f"B{b}: expected W{b}.01-W{b}.15 in order")
        if len(list(CANDIDATE.finditer(section))) != len(items):
            errors.append(f"B{b}: malformed checkbox or target")
        if len(items) != 15:
            errors.append(f"B{b}: expected 15 targets; found {len(items)}")
        for x in items:
            seen.append(f"W{x.group(2)}.{x.group(3)}")
            if x.group(1).lower() == "x":
                errors.append(f"W{x.group(2)}.{x.group(3)} checked without source-bound certification")
            if not x.group(4).strip():
                errors.append(f"W{x.group(2)}.{x.group(3)} has no description")
    if len(seen) != 300 or len(set(seen)) != 300:
        errors.append("expected exactly 300 unique items")
    return errors

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--ledger", type=Path, required=True)
    a = p.parse_args()
    try:
        content = a.ledger.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        print(f"INVALID ledger read: {exc}", file=sys.stderr)
        return 2
    failures = check(content)
    if failures:
        for failure in failures:
            print("INVALID:", failure, file=sys.stderr)
        return 1
    print("Wave14 VALID: B61-B80, 300 unique unchecked targets; no implementation certification implied")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
