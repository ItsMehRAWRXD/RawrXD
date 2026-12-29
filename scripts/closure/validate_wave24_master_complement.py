#!/usr/bin/env python3
"""Fail-closed 201–220 checklist validator, pinned B161–200 crosswave complement."""
from __future__ import annotations
import argparse
from pathlib import Path
import re
import sys

# Pin immutable ID selection from PR227 a581d4cd... and PR233 f1158d89...
# Different concurrent B161/181 proposals are alternative, not additive plans.
PINNED_PRIOR_IDS = frozenset("""01.01 01.02 01.03 01.04 01.05 01.06 01.07 01.08 01.09 01.10 01.11 01.12 01.13 01.14 01.15 02.01 02.02 02.03 02.04 02.05 02.06 02.07 02.08 02.09 02.10 02.11 02.12 02.13 02.14 02.15 03.01 03.02 03.03 03.04 03.05 03.06 03.07 03.08 03.09 03.10 03.11 03.12 03.13 03.14 03.15 04.01 04.02 04.03 04.04 04.05 04.06 04.07 04.08 04.09 04.10 04.11 04.12 04.13 04.14 04.15 05.01 05.02 05.03 05.04 05.05 05.06 05.07 05.08 05.09 05.10 05.11 05.12 05.13 05.14 05.15 06.01 06.02 06.03 06.04 06.05 06.06 06.07 06.08 06.09 06.10 06.11 06.12 06.13 06.14 06.15 07.04 07.05 07.06 07.07 07.08 07.09 07.10 07.11 07.12 07.13 07.14 07.15 08.04 08.05 08.06 08.07 08.08 08.09 08.10 08.11 08.12 08.13 08.14 08.15 09.04 09.05 09.06 09.07 09.08 09.09 09.10 09.11 09.12 09.13 09.14 09.15 10.04 10.05 10.06 10.07 10.08 10.09 10.10 10.11 10.12 10.13 10.14 10.15 11.04 11.05 11.06 11.07 11.08 11.09 11.10 11.11 11.12 11.13 11.14 11.15 12.04 12.05 12.06 12.07 12.08 12.09 12.10 12.11 12.12 12.13 12.14 12.15 13.04 13.05 13.06 13.07 13.08 13.09 13.10 13.11 13.12 13.13 13.14 13.15 14.04 14.05 14.06 14.07 14.08 14.09 14.10 14.11 14.12 14.13 14.14 14.15 15.04 15.05 15.06 15.07 15.08 15.09 15.10 15.11 15.12 15.13 15.14 15.15 16.04 16.05 16.06 16.07 16.08 16.09 16.10 16.11 16.12 16.13 16.14 16.15 17.04 17.05 17.06 17.07 17.08 17.09 17.10 17.11 17.12 17.13 17.14 17.15 18.04 18.05 18.06 18.07 18.08 18.09 18.10 18.11 18.12 18.13 18.14 18.15 19.04 19.05 19.06 19.07 19.08 19.09 19.10 19.11 19.12 19.13 19.14 19.15 20.04 20.05 20.06 20.07 20.08 20.09 20.10 20.11 20.12 20.13 20.14 20.15 21.04 21.05 21.06 21.07 21.08 21.09 21.10 21.11 21.12 21.13 21.14 21.15 22.04 22.05 22.06 22.07 22.08 22.09 22.10 22.11 22.12 22.13 22.14 22.15 23.04 23.05 23.06 23.07 23.08 23.09 23.10 23.11 23.12 23.13 23.14 23.15 24.04 24.05 24.06 24.07 24.08 24.09 24.10 24.11 24.12 24.13 24.14 24.15 25.04 25.05 25.06 25.07 25.08 25.09 25.10 25.11 25.12 25.13 25.14 25.15 26.04 26.05 26.06 26.07 26.08 26.09 26.10 26.11 26.12 26.13 26.14 26.15 27.04 27.05 27.06 27.07 27.08 27.09 27.10 27.11 27.12 27.13 27.14 27.15 28.04 28.05 28.06 28.07 28.08 28.09 28.10 28.11 28.12 28.13 28.14 28.15 29.04 29.05 29.06 29.07 29.08 29.09 29.10 29.11 29.12 29.13 29.14 29.15 30.04 30.05 30.06 30.07 30.08 30.09 30.10 30.11 30.12 30.13 30.14 30.15 31.04 31.05 31.06 31.07 31.08 31.09 31.10 31.11 31.12 31.13 31.14 31.15""".split())
MASTER = re.compile(r"^- \[[ xX]\] \*\*(\d\d\.\d\d)\*\* (.+)$",re.M)
BATCH = re.compile(r"^## Batch (\d{3}) / (primary|kicker) — .+ \(15 checks\)$",re.M)
ITEM = re.compile(r"^- \[([ xX])\] \*\*(W\d{3}\.\d\d)\*\* \[master:(\d\d\.\d\d)\] (.+?) — (RECHECK|CARRY-IN); evidence: (.+)$",re.M)

def validate(master_text: str, wave_text: str) -> list[str]:
    errors=[]
    source=MASTER.findall(master_text)
    known=dict(source)
    if len(source)!=465 or len(known)!=465:
        errors.append("canonical master must have 465 unique requirements")
    if len(PINNED_PRIOR_IDS)!=390 or not PINNED_PRIOR_IDS.issubset(known):
        errors.append("pinned prior rotations must have exactly 390 valid master requirements")
    groups=list(BATCH.finditer(wave_text))
    if len(groups)!=20:errors.append("B201–220 requires exactly 20 ordered headers")
    visited=[]
    for i,group in enumerate(groups):
        num=int(group.group(1))
        if num!=201+i or group.group(2)!=("primary" if i<10 else "kicker"):
            errors.append(f"batch order or primary/kicker role invalid at index {i}")
        end=groups[i+1].start() if i+1<len(groups) else len(wave_text)
        body=wave_text[group.end():end]
        text_lines=[line for line in body.splitlines() if line.startswith("- [")]
        entries=ITEM.findall(body)
        if len(text_lines)!=15 or len(entries)!=15:
            errors.append(f"B{num} must contain exactly 15 valid checkboxes")
        for j,(status,ident,source_id,description,tag,evidence) in enumerate(entries,1):
            if status!=" ":errors.append(f"{ident} was checked without evidence")
            if ident!=f"W{num}.{j:02d}":errors.append(f"{ident} has wrong ordinal")
            if source_id not in known or known[source_id]!=description:
                errors.append(f"{ident} changes the canonical master requirement")
            expected="RECHECK" if source_id in PINNED_PRIOR_IDS else "CARRY-IN"
            if tag!=expected:errors.append(f"{ident} incorrect crosswave coverage tag")
            if not evidence.strip():errors.append(f"{ident} empty evidence contract")
            if num<=206 and source_id!=f"{num-200:02d}.{j:02d}":
                errors.append(f"{ident} violates the six full principal ledgers")
            if 207<=num<=211 and tag!="CARRY-IN":
                errors.append(f"{ident} must carry in missing prior requirements")
            if num>=212 and tag!="RECHECK":
                errors.append(f"{ident} must be an explicit recheck")
            visited.append((ident,source_id,tag))
    ids=[x[0] for x in visited]
    targets=[x[1] for x in visited]
    if len(visited)!=300 or len(set(ids))!=300 or len(set(targets))!=300:
        errors.append("require 300 unique checkpoint IDs and master IDs")
    carried=set(known)-PINNED_PRIOR_IDS
    if len(carried)!=75 or not carried.issubset(targets):
        errors.append("all 75 master IDs missing from B161–200 must be included")
    if len(set(targets)&PINNED_PRIOR_IDS)!=225:
        errors.append("expected exactly 225 explicit repeat checks")
    if len(set(targets)|PINNED_PRIOR_IDS)!=465:
        errors.append("B161–220 combined union must contain all 465 master IDs")
    return errors

def main() -> int:
    root=Path(__file__).resolve().parents[2]
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--master",type=Path,default=root/"docs/closure/31_batch_465_target_ledger_20261207.md")
    parser.add_argument("--wave",type=Path,default=root/"docs/closure/batches_201_220_300_master_complement_20261207.md")
    a=parser.parse_args()
    errors=validate(a.master.read_text(encoding="utf-8"),a.wave.read_text(encoding="utf-8"))
    for e in errors: print("ERROR:",e,file=sys.stderr)
    if errors:
        print(f"WAVE24_MASTER_COMPLEMENT=FAIL errors={len(errors)}")
        return 1
    print("WAVE24_MASTER_COMPLEMENT=PASS batches=20 targets=300 carries=75 prior_union=390 final_union=465 certified=0")
    return 0

if __name__=="__main__":
    raise SystemExit(main())
