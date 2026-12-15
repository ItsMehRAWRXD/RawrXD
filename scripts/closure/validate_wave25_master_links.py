#!/usr/bin/env python3
"""Fail-closed source-of-truth check. This does not certify model or GUI execution."""
import argparse
from pathlib import Path
import re
import sys

ORIGINAL = re.compile(r"^- \[ \] \*\*(\d{2}\.\d{2})\*\* (.+)$", re.M)
ITEM = re.compile(
    r"^- \[([ xX])\] \*\*B(\d{3})\.(\d{2})\*\* \[(\d{2}\.\d{2})\] "
    r"(.+) — evidence: \x60commit:\x60 / \x60test:\x60 / \x60result:\x60 / \x60receipt:\x60$"
)
BATCH = re.compile(r"^## (Primary|Kicker) B(\d{3}) — 15 distinct acceptance checks$")

def verify(master_text, wave_text):
    original = ORIGINAL.findall(master_text)
    if len(original) != 465 or len({key for key, _ in original}) != 465:
        raise ValueError("master must have exactly 465 distinct canonical entries")
    canonical = dict(original)
    if "SCHEDULED / UNVERIFIED" not in wave_text or "PROMOTE=1" in wave_text:
        raise ValueError("unverified disclaimer missing or premature promotion")
    if "CERTIFIED=1" in wave_text:
        raise ValueError("fabricated certification")
    headers = []
    items = []
    for line in wave_text.splitlines():
        if line.startswith("## "):
            head = BATCH.fullmatch(line)
            if not head:
                raise ValueError("unknown or malformed batch heading")
            headers.append((head.group(1), int(head.group(2))))
        if line.startswith("- ["):
            entry = ITEM.fullmatch(line)
            if not entry:
                raise ValueError("malformed acceptance entry")
            check, batch, number, key, description = entry.groups()
            if check != " ":
                raise ValueError("acceptance item checked without evidence")
            items.append((int(batch), int(number), key, description))
    if len(headers) != 20 or len(items) != 300:
        raise ValueError("require exactly 20 batches with 300 entries")
    for i, (kind, number) in enumerate(headers):
        if number != 221+i or kind != ("Primary" if i<10 else "Kicker"):
            raise ValueError("batch order or type differs from contract")
    ids, families = set(), set()
    for i, (batch, number, key, desc) in enumerate(items):
        family_slot = i//3
        fam = family_slot%31+1
        ordinal = 1+3*(family_slot//31)+(i%3)
        expected = f"{fam:02d}.{ordinal:02d}"
        if batch != 221+i//15 or number != i%15+1:
            raise ValueError("bad batch/check order")
        if key != expected or key not in canonical or canonical[key] != desc:
            raise ValueError("noncanonical or rewritten item: " + key)
        if key in ids:
            raise ValueError("duplicate item: " + key)
        ids.add(key)
        families.add(fam)
    if len(ids)!=300 or len(families)!=31:
        raise ValueError("incorrect ID coverage")
    return {"batches":20, "requirements":300, "families":31, "certified":False}

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--master", type=Path, required=True)
    p.add_argument("--ledger", type=Path, required=True)
    args = p.parse_args(argv)
    try:
        result = verify(args.master.read_text(encoding="utf-8"),
                        args.ledger.read_text(encoding="utf-8"))
        print("WAVE25_CONTRACT_PASS", result)
        return 0
    except (OSError, ValueError, UnicodeError) as err:
        print("WAVE25_CONTRACT_FAIL", err, file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())
