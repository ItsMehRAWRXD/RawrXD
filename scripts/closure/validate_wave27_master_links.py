#!/usr/bin/env python3
"""Validate Wave 27 inventory only. Not a production capability certification."""
import argparse
import pathlib
import re
import sys

MASTER = re.compile(r"^- \[ \] \*\*(\d{2}\.\d{2})\*\* (.+)$", re.M)
HEADER = re.compile(r"^## (Primary|Kicker) B(\d{3})$", re.M)
ENTRY = re.compile(r"^- \[([ xX])\] \*\*B(\d{3})\.(\d{2})\*\* \[(\d{2}\.\d{2})\] (.+?) \| proof: (.+)$", re.M)

def validate(master, wave):
    canonical = MASTER.findall(master)
    if len(canonical) != 465 or len(set(key for key, _ in canonical)) != 465:
        raise ValueError("expected 465 distinct canonical requirements")
    expected_headers = [("Primary" if b < 271 else "Kicker", str(b)) for b in range(261, 281)]
    if HEADER.findall(wave) != expected_headers:
        raise ValueError("wrong number, order or type of batches")
    entries = ENTRY.findall(wave)
    if len(entries) != 300 or sum(line.startswith("- [") for line in wave.splitlines()) != 300:
        raise ValueError("exactly 300 strictly formatted entries required")
    truth = dict(canonical)
    seen = set()
    for index, (checked, batch, ordinal, key, description, proof) in enumerate(entries):
        expected_batch = 261 + index // 15
        expected_slot = 1 + index % 15
        expected_group = ((index // 15) * 5 + (index % 15) // 3) % 31 + 1
        if checked != " " or int(batch) != expected_batch or int(ordinal) != expected_slot:
            raise ValueError("incorrect slot or false completed claim")
        if key in seen or key not in truth or description != truth[key] or int(key[:2]) != expected_group:
            raise ValueError("duplicated, unknown, reordered or rewritten canonical target")
        if proof != "commit, executable test, exact-SHA receipt":
            raise ValueError("missing or altered receipt contract")
        seen.add(key)
    for g in range(1, 7):
        for slot in range(1, 4):
            if f"{g:02d}.{slot:02d}" not in seen:
                raise ValueError("six-ledger starter 3/15 violation")
    print("WAVE27_INVENTORY_PASS=300; RUNTIME_CERTIFIED=0")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--master", type=pathlib.Path, required=True)
    p.add_argument("--wave", type=pathlib.Path, required=True)
    args = p.parse_args()
    try:
        validate(args.master.read_text(encoding="utf-8"), args.wave.read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        print("WAVE27_INVENTORY_FAIL:", exc, file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
