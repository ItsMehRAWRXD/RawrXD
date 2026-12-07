#!/usr/bin/env python3
"""Fail-closed B261-B280 canonical mapping. Schedule validation is not certification."""
import argparse
from pathlib import Path
import re
import sys

SOURCE = re.compile(r"^- \[ \] \*\*(\d{2}\.\d{2})\*\* (.+)$", re.M)
TITLE = re.compile(r"^## (Primary|Kicker) B(\d{3}) — 15 exact-source acceptance targets$")
TASK = re.compile(
    r"^- \[([ xX])\] \*\*B(\d{3})\.(\d{2})\*\* \[(\d{2}\.\d{2})\] "
    r"(.+) — evidence: \x60source_sha:\x60 / \x60command:\x60 / \x60result:\x60 / \x60hardware_receipt:\x60$"
)

def validate(master, ledger):
    original = SOURCE.findall(master)
    if len(original) != 465 or len(set(k for k, _ in original)) != 465:
        raise ValueError("465 distinct canonical master entries are required")
    truth = dict(original)
    if "SCHEDULED / UNVERIFIED" not in ledger or "PROMOTE=1" in ledger or "CERTIFIED=1" in ledger:
        raise ValueError("missing unverified notice or fabricated promotion")
    sections, entries = [], []
    for line in ledger.splitlines():
        if line.startswith("## "):
            m = TITLE.fullmatch(line)
            if m is None:
                raise ValueError("malformed batch title")
            sections.append((m.group(1), int(m.group(2))))
        if line.startswith("- ["):
            m = TASK.fullmatch(line)
            if m is None:
                raise ValueError("malformed or ungrounded acceptance item")
            checked, batch, index, key, description = m.groups()
            if checked != " ":
                raise ValueError("prematurely checked acceptance item")
            entries.append((int(batch), int(index), key, description))
    if len(sections) != 20 or len(entries) != 300:
        raise ValueError("expected 20 exact batches and 300 canonical entries")
    for i, (kind, batch) in enumerate(sections):
        if batch != 261+i or kind != ("Primary" if i < 10 else "Kicker"):
            raise ValueError("wrong batch number/segment")
    seen, categories = set(), set()
    for i, (batch, index, key, desc) in enumerate(entries):
        family_slot = i // 3
        family = family_slot % 31 + 1
        cycle = family_slot // 31
        expected = f"{family:02d}.{4 + cycle*3 + i%3:02d}"
        if batch != 261 + i//15 or index != i%15 + 1:
            raise ValueError("task sequence/order is not canonical")
        if key != expected or truth.get(key) != desc:
            raise ValueError("unexpected source target or changed description: " + key)
        if key in seen:
            raise ValueError("duplicate target: " + key)
        seen.add(key)
        categories.add(family)
    if len(seen) != 300 or len(categories) != 31:
        raise ValueError("in-wave IDs or family count mismatch")
    return {"batches":20, "targets":300, "families":31, "certified":False}

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--master", type=Path, required=True)
    p.add_argument("--ledger", type=Path, required=True)
    args = p.parse_args(argv)
    try:
        result = validate(args.master.read_text(encoding="utf-8"),
                          args.ledger.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        print("WAVE27_MASTER_LINKS_FAIL:", exc, file=sys.stderr)
        return 2
    print("WAVE27_MASTER_LINKS_PASS", result)
    return 0

if __name__ == "__main__":
    sys.exit(main())
