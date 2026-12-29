#!/usr/bin/env python3
"""Fail-closed B161-B180 exact master-linked inventory validator.

Verifies only the acceptance inventory, never production inference/hardware.
"""
import argparse
from pathlib import Path
import re
import sys

FIRST, LAST = 161, 180
SOURCES = tuple(range(1, 21))
MASTER = re.compile(r"^- \[[ xX]\] \*\*(\d{2})\.(\d{2})\*\* (.+)$", re.M)
HEAD = re.compile(r"^## Batch (\d{3}) / (primary|kicker) — (.+)$", re.M)
ITEM = re.compile(r"^- \[([ xX])\] \*\*W(\d{3})\.(\d{2})\*\* \[master:(\d{2}\.\d{2})\] (.+)$", re.M)
ITEM_LIKE = re.compile(r"^- \[[^\n]*\] \*\*W\d{3}\.\d{2}\*\*", re.M)

def validate(master: str, wave: str) -> list[str]:
    errors = []
    canonical = {}
    for match in MASTER.finditer(master):
        family, sequence, desc = match.groups()
        key = f"{family}.{sequence}"
        if key in canonical:
            errors.append(f"duplicate master reference {key}")
        canonical[key] = desc
    required = [f"{b:02d}.{i:02d}" for b in range(1, 32) for i in range(1, 16)]
    if len(canonical) != 465 or set(canonical) != set(required):
        errors.append("source master must have all 465 original IDs exactly once")
    heads = list(HEAD.finditer(wave))
    if len(heads) != 20 or [int(h.group(1)) for h in heads] != list(range(FIRST, LAST + 1)):
        errors.append("must have exactly ordered B161-B180 sections")
    seen = []
    for n, h in enumerate(heads):
        batch = int(h.group(1))
        primary = "primary" if batch <= 170 else "kicker"
        if h.group(2) != primary:
            errors.append(f"B{batch} mislabeled {h.group(2)} instead of {primary}")
        section = wave[h.end(): heads[n+1].start() if n+1 < len(heads) else len(wave)]
        section = re.split(r"^## ", section, maxsplit=1, flags=re.M)[0]
        found = list(ITEM.finditer(section))
        like = list(ITEM_LIKE.finditer(section))
        if len(found) != 15 or len(like) != len(found):
            errors.append(f"B{batch} must contain exactly 15 valid item shapes")
        for j, match in enumerate(found, 1):
            checked, actual_batch, item, master_id, description = match.groups()
            seen.append(master_id)
            expected_id = f"{batch - FIRST + 1:02d}.{j:02d}"
            if int(actual_batch) != batch or int(item) != j:
                errors.append(f"B{batch}: item must be W{batch}.{j:02d}")
            if checked != " ":
                errors.append(f"W{actual_batch}.{item} cannot claim PASS without evidence")
            if master_id != expected_id:
                errors.append(f"W{actual_batch}.{item} must map to master {expected_id}")
            if canonical.get(master_id) != description:
                errors.append(f"W{actual_batch}.{item} changed canonical description")
    if len(seen) != 300 or len(set(seen)) != 300:
        errors.append("exactly 300 unique master links are required")
    # The first six batches must each reserve 3/15 for their main ledger.
    for n in range(6):
        batch = FIRST + n
        for j in range(1, 4):
            needle = f"**W{batch}.{j:02d}** [master:{n+1:02d}.{j:02d}]"
            if needle not in wave:
                errors.append(f"missing six-ledger priority {needle}")
    return errors

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--master", type=Path, required=True)
    parser.add_argument("--ledger", type=Path, required=True)
    args = parser.parse_args()
    try:
        errors = validate(args.master.read_text(encoding="utf-8"),
                          args.ledger.read_text(encoding="utf-8"))
    except (OSError, UnicodeError) as exc:
        print("WAVE22_READ_FAIL: " + str(exc), file=sys.stderr)
        return 2
    for problem in errors:
        print("WAVE22_INVALID: " + problem, file=sys.stderr)
    if errors:
        return 1
    print("WAVE22_MASTER_LINKS=PASS 20 batches 300 unique links CERTIFIED=0 PROMOTE=0")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
