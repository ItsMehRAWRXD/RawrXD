#!/usr/bin/env python3
"""Wave16 B101-120: verify exact master links and no unsupported certification.

This is a *structural* CI gate, not a test of GPU inference or GUI operation.
"""
import argparse
from pathlib import Path
import re
import sys

MASTER = re.compile(r"^- \[[ xX]\] \*\*(\d{2}\.\d{2})\*\*\s+(.+)$", re.M)
HEADING = re.compile(r"^## Batch (\d{3}) / (primary|kicker)\b", re.M)
ITEM = re.compile(r"^- \[([ xX])\] \*\*W(\d{3})\.(\d{2})\*\* \[master:(\d{2}\.\d{2})\] (.+)$", re.M)
LIKE = re.compile(r"^- \[[^\n]*?\] \*\*W\d{3}\.\d{2}\*\*", re.M)

def verify(master_text, wave_text):
    errors = []
    canonical = {}
    for match in MASTER.finditer(master_text):
        key, description = match.groups()
        if key in canonical:
            errors.append("duplicate canonical requirement " + key)
        canonical[key] = description
    if len(canonical) != 465:
        errors.append(f"expected 465 canonical requirements, found {len(canonical)}")
    heads = list(HEADING.finditer(wave_text))
    if [int(h.group(1)) for h in heads] != list(range(101, 121)):
        errors.append("expected 20 ordered batches B101..B120")
    links, check_ids = [], []
    for i, h in enumerate(heads):
        b = int(h.group(1))
        if h.group(2) != ("primary" if b <= 110 else "kicker"):
            errors.append(f"B{b} wrong batch category")
        section = wave_text[h.end():heads[i + 1].start() if i + 1 < len(heads) else len(wave_text)]
        section = re.split(r"^## ", section, maxsplit=1, flags=re.M)[0]
        items = list(ITEM.finditer(section))
        if len(items) != 15:
            errors.append(f"B{b} expected 15 items")
        if len(list(LIKE.finditer(section))) != len(items):
            errors.append(f"B{b} malformed target item")
        for j, m in enumerate(items, 1):
            checked, wave_batch, seq, master_id, desc = m.groups()
            wave_id = f"W{wave_batch}.{seq}"
            links.append(master_id)
            check_ids.append(wave_id)
            if (int(wave_batch), int(seq)) != (b, j):
                errors.append(f"{wave_id} not at expected B{b}.{j:02d}")
            if checked != " ":
                errors.append(f"{wave_id} checked without independent evidence")
            if master_id not in canonical:
                errors.append(f"{wave_id} unknown canonical ID {master_id}")
            elif desc != canonical[master_id]:
                errors.append(f"{wave_id} rewrites master {master_id}")
    if len(links) != 300 or len(set(links)) != 300:
        errors.append("require 300 distinct canonical master requirements")
    if len(check_ids) != 300 or len(set(check_ids)) != 300:
        errors.append("require 300 distinct Wave 16 target IDs")
    return errors

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--master", type=Path, required=True)
    parser.add_argument("--ledger", type=Path, required=True)
    args = parser.parse_args()
    try:
        master = args.master.read_text(encoding="utf-8")
        ledger = args.ledger.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        print(f"INVALID unreadable inventory: {exc}", file=sys.stderr)
        return 2
    errors = verify(master, ledger)
    for e in errors:
        print("INVALID:", e, file=sys.stderr)
    if errors:
        return 1
    print("VALID Wave16: B101-120, 300 distinct exact canonical IDs, no unsupported PASS")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
