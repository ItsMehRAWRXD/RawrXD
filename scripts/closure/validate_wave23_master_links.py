#!/usr/bin/env python3
"""Validate 300 unique B181-B200 tasks against the canonical 465. No runtime PASS claimed."""
import argparse
from pathlib import Path
import re
import sys

MASTER_RE = re.compile(r"^- \[ \] \*\*(\d{2}\.\d{2})\*\* (.+)$", re.M)
ITEM_RE = re.compile(
    r"^- \[([ xX])\] \*\*B(\d{3})\.(\d{2})\*\* \[(\d{2}\.\d{2})\] "
    r"(.+) — evidence: \x60commit:\x60 / \x60test:\x60 / \x60result:\x60 / \x60receipt:\x60$"
)
HEADING_RE = re.compile(r"^## (Primary|Kicker) B(\d{3}) — 15 acceptance checks$")

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def validate(master, ledger):
    master_rows = MASTER_RE.findall(master)
    require(len(master_rows) == 465, "canonical master must have 465 targets")
    canonical = dict(master_rows)
    require(len(canonical) == 465, "duplicate canonical master IDs")
    require("SCHEDULED / UNVERIFIED" in ledger, "missing non-certification notice")
    require("CERTIFIED=1" not in ledger and "PROMOTE=1" not in ledger,
            "fabricated promotion")
    headings, checks = [], []
    for line in ledger.splitlines():
        h = HEADING_RE.fullmatch(line)
        if h:
            headings.append((h.group(1), int(h.group(2))))
        if line.startswith("- ["):
            m = ITEM_RE.fullmatch(line)
            require(m is not None, "malformed acceptance entry")
            checked, batch, number, key, description = m.groups()
            require(checked == " ", "unchecked evidence required")
            checks.append((int(batch), int(number), key, description))
    require(len(headings) == 20, "exactly 20 batch headings required")
    require(len(checks) == 300, "exactly 300 acceptance entries required")
    for index, (role, batch) in enumerate(headings):
        require(batch == 181 + index, "batch order or ID mismatch")
        require(role == ("Primary" if index < 10 else "Kicker"),
                "role/order mismatch")
    seen, families = set(), set()
    for index, (batch, number, key, desc) in enumerate(checks):
        require(batch == 181 + index // 15 and number == index % 15 + 1,
                "item numbering/order mismatch")
        slot = index // 3
        family = slot % 31 + 1
        ordinal = 4 + (slot // 31) * 3 + index % 3
        expected = f"{family:02d}.{ordinal:02d}"
        require(key == expected, "wrong source ID at item " + str(index + 1))
        require(key in canonical and canonical[key] == desc,
                "source description changed: " + key)
        require(key not in seen, "duplicate source ID: " + key)
        seen.add(key)
        families.add(family)
    require(len(seen) == 300 and len(families) == 31,
            "incorrect unique IDs or subsystem coverage")
    return {"batches": 20, "targets": 300, "families": 31, "certified": False}

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--master", required=True, type=Path)
    p.add_argument("--ledger", required=True, type=Path)
    args = p.parse_args(argv)
    try:
        result = validate(args.master.read_text(encoding="utf-8"),
                          args.ledger.read_text(encoding="utf-8"))
        print("WAVE23_MASTER_LINKS_PASS", result)
        return 0
    except (OSError, ValueError, UnicodeError) as error:
        print("WAVE23_MASTER_LINKS_FAIL:", error, file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())
