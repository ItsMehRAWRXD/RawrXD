#!/usr/bin/env python3
"""Fail-closed Wave27 B261-280 complement validator. Structural evidence only."""
import argparse
from pathlib import Path
import re
import sys

# Pinned from PR #249 head 793174584081244c67b85cfd3d3399e3a13800f6.
# Stored verbatim to avoid fetching moving GitHub refs from CI.
PINNED_B241_260 = set("""01.01 01.02 01.03 02.01 02.02 02.03 03.01 03.02 03.03 04.01 04.02 04.03 05.01 05.02 05.03 06.01 06.02 06.03 07.01 07.02 07.03 08.01 08.02 08.03 09.01 09.02 09.03 10.01 10.02 10.03 11.01 11.02 11.03 12.01 12.02 12.03 13.01 13.02 13.03 14.01 14.02 14.03 15.01 15.02 15.03 16.01 16.02 16.03 17.01 17.02 17.03 18.01 18.02 18.03 19.01 19.02 19.03 20.01 20.02 20.03 21.01 21.02 21.03 22.01 22.02 22.03 23.01 23.02 23.03 24.01 24.02 24.03 25.01 25.02 25.03 26.01 26.02 26.03 27.01 27.02 27.03 28.01 28.02 28.03 29.01 29.02 29.03 30.01 30.02 30.03 31.01 31.02 31.03 01.04 01.05 01.06 02.04 02.05 02.06 03.04 03.05 03.06 04.04 04.05 04.06 05.04 05.05 05.06 06.04 06.05 06.06 07.04 07.05 07.06 08.04 08.05 08.06 09.04 09.05 09.06 10.04 10.05 10.06 11.04 11.05 11.06 12.04 12.05 12.06 13.04 13.05 13.06 14.04 14.05 14.06 15.04 15.05 15.06 16.04 16.05 16.06 17.04 17.05 17.06 18.04 18.05 18.06 19.04 19.05 19.06 20.04 20.05 20.06 21.04 21.05 21.06 22.04 22.05 22.06 23.04 23.05 23.06 24.04 24.05 24.06 25.04 25.05 25.06 26.04 26.05 26.06 27.04 27.05 27.06 28.04 28.05 28.06 29.04 29.05 29.06 30.04 30.05 30.06 31.04 31.05 31.06 01.07 01.08 01.09 02.07 02.08 02.09 03.07 03.08 03.09 04.07 04.08 04.09 05.07 05.08 05.09 06.07 06.08 06.09 07.07 07.08 07.09 08.07 08.08 08.09 09.07 09.08 09.09 10.07 10.08 10.09 11.07 11.08 11.09 12.07 12.08 12.09 13.07 13.08 13.09 14.07 14.08 14.09 15.07 15.08 15.09 16.07 16.08 16.09 17.07 17.08 17.09 18.07 18.08 18.09 19.07 19.08 19.09 20.07 20.08 20.09 21.07 21.08 21.09 22.07 22.08 22.09 23.07 23.08 23.09 24.07 24.08 24.09 25.07 25.08 25.09 26.07 26.08 26.09 27.07 27.08 27.09 28.07 28.08 28.09 29.07 29.08 29.09 30.07 30.08 30.09 31.07 31.08 31.09 01.10 01.11 01.12 02.10 02.11 02.12 03.10 03.11 03.12 04.10 04.11 04.12 05.10 05.11 05.12 06.10 06.11 06.12 07.10 07.11 07.12""".split())
MASTER = re.compile(r"^- \[[ xX]\] \*\*(\d{2}\.\d{2})\*\*\s+(.+)$", re.M)
HEAD = re.compile(r"^## Batch (\d{3}) / (primary|kicker)\b", re.M)
ITEM = re.compile(r"^- \[([ xX])\] \*\*W(\d{3})\.(\d{2})\*\* \[master:(\d{2}\.\d{2})\] (.+)$", re.M)
CANDIDATE = re.compile(r"^- \[[^\n]*\] \*\*W\d{3}\.\d{2}\*\*", re.M)

def validate(master_text, wave_text):
    errors, canonical = [], {}
    for m in MASTER.finditer(master_text):
        id_, desc = m.groups()
        if id_ in canonical:
            errors.append("duplicate canonical " + id_)
        canonical[id_] = desc
    if len(canonical) != 465:
        errors.append("expected 465 unique master requirements")
    if len(PINNED_B241_260) != 300 or not PINNED_B241_260 <= set(canonical):
        errors.append("invalid pinned Wave26 source inventory")
    headings = list(HEAD.finditer(wave_text))
    if [int(h.group(1)) for h in headings] != list(range(261, 281)):
        errors.append("expected B261-B280 in order")
    selected = []
    for n, heading in enumerate(headings):
        batch = int(heading.group(1))
        if heading.group(2) != ("primary" if batch <= 270 else "kicker"):
            errors.append(f"B{batch} category mismatch")
        section = wave_text[heading.end():headings[n+1].start() if n+1 < len(headings) else len(wave_text)]
        section = re.split(r"^## ", section, maxsplit=1, flags=re.M)[0]
        entries = list(ITEM.finditer(section))
        if len(entries) != 15 or len(list(CANDIDATE.finditer(section))) != len(entries):
            errors.append(f"B{batch} requires 15 canonical entries")
        for j, entry in enumerate(entries, 1):
            check, number, index, id_, description = entry.groups()
            selected.append(id_)
            if (int(number), int(index)) != (batch, j):
                errors.append(f"B{batch} item order violation")
            if check != " ":
                errors.append(f"W{number}.{index} unverified PASS")
            if canonical.get(id_) != description:
                errors.append(f"W{number}.{index} master mismatch {id_}")
    if len(selected) != 300 or len(set(selected)) != 300:
        errors.append("300 distinct in-wave IDs required")
    if set(canonical) != PINNED_B241_260 | set(selected):
        errors.append("B241-280 misses original master IDs")
    if len(set(selected)-PINNED_B241_260) != 165:
        errors.append("all 165 missing prior targets must be included")
    if len(set(selected)&PINNED_B241_260) != 135:
        errors.append("expected 135 explicit rechecks")
    for family in range(1,7):
        expected = {f"{family:02d}.{i:02d}" for i in range(1,16)}
        present = set(selected[(family-1)*15:family*15])
        if present != expected:
            errors.append(f"principal family {family:02d} has incomplete 15 targets")
    return errors

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--master",type=Path,required=True)
    p.add_argument("--ledger",type=Path,required=True)
    a=p.parse_args()
    try:
        problems=validate(a.master.read_text(encoding="utf-8"),a.ledger.read_text(encoding="utf-8"))
    except (OSError,UnicodeError) as exc:
        print("READ ERROR: "+str(exc),file=sys.stderr)
        return 2
    for x in problems:
        print("INVALID: "+x,file=sys.stderr)
    if problems:return 1
    print("VALID 20*15; 165 prior omissions; 465 total master coverage; runtime NOT certified")
    return 0

if __name__=="__main__":
    raise SystemExit(main())
