#!/usr/bin/env python3
"""Strict 20x15 canonical acceptance mapping; NOT runtime or release certification."""
import argparse
from pathlib import Path
import re
import sys

MASTER = re.compile(r"^- \[ \] \*\*(\d{2}\.\d{2})\*\* (.+)$", re.M)
BATCH = re.compile(r"^## (Primary|Kicker) B(\d{3}) — 15 acceptance checks$")
ENTRY = re.compile(
    r"^- \[([ xX])\] \*\*B(\d{3})\.(\d{2})\*\* \[(\d{2}\.\d{2})\] "
    r"(.+) — evidence: \x60commit:\x60 / \x60test:\x60 / \x60result:\x60 / \x60receipt:\x60$"
)

def verify(master, ledger):
    found = MASTER.findall(master)
    if len(found) != 465 or len(set(k for k, _ in found)) != 465:
        raise ValueError("invalid 465-target canonical source")
    reference = dict(found)
    if "SCHEDULED / UNVERIFIED" not in ledger or "PROMOTE=1" in ledger or "CERTIFIED=1" in ledger:
        raise ValueError("false certification or missing unverified status")
    headings, checks = [], []
    for line in ledger.splitlines():
        if line.startswith("## "):
            match = BATCH.fullmatch(line)
            if not match:
                raise ValueError("unrecognized batch heading")
            headings.append((match.group(1), int(match.group(2))))
        if line.startswith("- ["):
            match = ENTRY.fullmatch(line)
            if not match:
                raise ValueError("invalid or forged acceptance entry")
            checked, batch, ordinal, key, description = match.groups()
            if checked != " ":
                raise ValueError("checked without immutable-source passing evidence")
            checks.append((int(batch), int(ordinal), key, description))
    if len(headings) != 20 or len(checks) != 300:
        raise ValueError("required 20 ordered batches and exactly 300 checks")
    for idx, (kind, number) in enumerate(headings):
        if kind != ("Primary" if idx < 10 else "Kicker") or number != 241 + idx:
            raise ValueError("incorrect batch numbering or segment")
    seen, families = set(), set()
    for idx, (batch, number, key, description) in enumerate(checks):
        slot = idx // 3
        family = slot % 31 + 1
        cycle = slot // 31
        requirement = ((6 + cycle * 3 + idx % 3) % 15) + 1
        expected = f"{family:02d}.{requirement:02d}"
        if batch != 241 + idx // 15 or number != idx % 15 + 1:
            raise ValueError("item numbering/order mismatch")
        if key != expected or key not in reference or reference[key] != description:
            raise ValueError("rewritten or unexpected master requirement: " + key)
        if key in seen:
            raise ValueError("duplicate canonical requirement: " + key)
        seen.add(key)
        families.add(family)
    if len(seen) != 300 or len(families) != 31:
        raise ValueError("wrong in-wave IDs or family coverage")
    return {"batches": 20, "checks": 300, "families": 31, "certified": False}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--master", required=True, type=Path)
    parser.add_argument("--ledger", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        result = verify(args.master.read_text(encoding="utf-8"),
                        args.ledger.read_text(encoding="utf-8"))
        print("WAVE26_EXACT_MASTER_LINKS_PASS", result)
        return 0
    except (OSError, UnicodeError, ValueError) as exc:
        print("WAVE26_EXACT_MASTER_LINKS_FAIL", exc, file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())
