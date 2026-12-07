#!/usr/bin/env python3
"""Fail-closed Wave 22 original-master and pinned PR211 complement validator."""
from __future__ import annotations
import argparse
from pathlib import Path
import re
import sys

PR211_HEAD = "68c1f582ec1b24e159d415a80730508bb108cf48"
PREVIOUS_IDS = set("""01.01 01.02 01.03 01.04 01.05 01.06 01.07 01.08 01.09 01.10 01.11 01.12 01.13 01.14 01.15 02.01 02.02 02.03 02.04 02.05 02.06 02.07 02.08 02.09 02.10 02.11 02.12 02.13 02.14 02.15 03.01 03.02 03.03 03.04 03.05 03.06 03.07 03.08 03.09 03.10 03.11 03.12 03.13 03.14 03.15 04.01 04.02 04.03 04.04 04.05 04.06 04.07 04.08 04.09 04.10 04.11 04.12 04.13 04.14 04.15 05.01 05.02 05.03 05.04 05.05 05.06 05.07 05.08 05.09 05.10 05.11 05.12 05.13 05.14 05.15 06.01 06.02 06.03 06.04 06.05 06.06 06.07 06.08 06.09 06.10 06.11 06.12 06.13 06.14 06.15 17.09 18.09 19.09 20.09 21.09 22.09 23.09 24.09 25.09 26.09 27.09 28.09 29.09 30.09 31.09 07.10 08.10 09.10 10.10 11.10 12.10 13.10 14.10 15.10 16.10 17.10 18.10 19.10 20.10 21.10 22.10 23.10 24.10 25.10 26.10 27.10 28.10 29.10 30.10 31.10 07.11 08.11 09.11 10.11 11.11 12.11 13.11 14.11 15.11 16.11 17.11 18.11 19.11 20.11 21.11 22.11 23.11 24.11 25.11 26.11 27.11 28.11 29.11 30.11 31.11 07.12 08.12 09.12 10.12 11.12 12.12 13.12 14.12 15.12 16.12 17.12 18.12 19.12 20.12 21.12 22.12 23.12 24.12 25.12 26.12 27.12 28.12 29.12 30.12 31.12 07.13 08.13 09.13 10.13 11.13 12.13 13.13 14.13 15.13 16.13 17.13 18.13 19.13 20.13 21.13 22.13 23.13 24.13 25.13 26.13 27.13 28.13 29.13 30.13 31.13 07.14 08.14 09.14 10.14 11.14 12.14 13.14 14.14 15.14 16.14 17.14 18.14 19.14 20.14 21.14 22.14 23.14 24.14 25.14 26.14 27.14 28.14 29.14 30.14 31.14 07.15 08.15 09.15 10.15 11.15 12.15 13.15 14.15 15.15 16.15 17.15 18.15 19.15 20.15 21.15 22.15 23.15 24.15 25.15 26.15 27.15 28.15 29.15 30.15 31.15 07.01 08.01 09.01 10.01 11.01 12.01 13.01 14.01 15.01 16.01 17.01 18.01 19.01 20.01 21.01 22.01 23.01 24.01 25.01 26.01 27.01 28.01 29.01 30.01 31.01 07.02 08.02 09.02 10.02 11.02 12.02 13.02 14.02 15.02 16.02 17.02 18.02 19.02 20.02 21.02 22.02 23.02 24.02 25.02 26.02""".split())
MASTER_RE = re.compile(r'^- \[([ xX])\] \*\*(\d\d\.\d\d)\*\* (.+)$',re.M)
BATCH_RE = re.compile(r'^## Batch (\d{3}) / (primary|kicker) — .+ \(15 checks\)$',re.M)
ITEM_RE = re.compile(r'^- \[([ xX])\] \*\*(W\d{3}\.\d\d)\*\* \[master:(\d\d\.\d\d)\] (.*?) — (CARRY-IN|RECHECK); evidence: (.+)$',re.M)

def validate(master: str,wave: str) -> list[str]:
    failures=[]
    entries=MASTER_RE.findall(master)
    known={mid:desc for _,mid,desc in entries}
    if len(entries)!=465 or len(known)!=465:
        failures.append("canonical master must define exactly 465 unique targets")
    if len(PREVIOUS_IDS)!=300 or not PREVIOUS_IDS.issubset(known):
        failures.append("pinned PR211 anchor must contain exactly 300 existing targets")
    batchMatches=list(BATCH_RE.finditer(wave))
    if len(batchMatches)!=20:
        failures.append("must contain exactly twenty B141-B160 batch headers")
    allItems=[]
    for i,m in enumerate(batchMatches):
        n=int(m.group(1))
        if n!=141+i or m.group(2)!=("primary" if i<10 else "kicker"):
            failures.append("batch order/primary-kicker rotation mismatch")
        end=batchMatches[i+1].start() if i+1<len(batchMatches) else len(wave)
        body=wave[m.end():end]
        lines=[line for line in body.splitlines() if line.startswith("- [")]
        items=ITEM_RE.findall(body)
        if len(lines)!=15 or len(items)!=15:
            failures.append(f"B{n} must contain exactly 15 parseable targets")
        for k,(checked,wid,mid,description,category,evidence) in enumerate(items,1):
            if wid!=f"W{n}.{k:02d}":failures.append(f"{wid}: noncanonical batch item position")
            if checked!=" ":failures.append(f"{wid}: unchecked targets cannot be certified by a ledger")
            if mid not in known or known[mid]!=description:failures.append(f"{wid}: master text mismatch")
            if (category=="RECHECK")!= (mid in PREVIOUS_IDS):
                failures.append(f"{wid}: incorrect cross-wave carry-in category")
            if not evidence.strip():failures.append(f"{wid}: missing evidence expectation")
            if n<=146 and mid!=f"{n-140:02d}.{k:02d}":
                failures.append(f"{wid}: first six master ledgers must be complete and ordered")
            allItems.append((wid,mid,category))
    waveIds=[r[0] for r in allItems]
    masterIds=[r[1] for r in allItems]
    if len(allItems)!=300 or len(set(waveIds))!=300 or len(set(masterIds))!=300:
        failures.append("the rotation must contain 300 nonduplicated checkpoint and master IDs")
    missing=set(known)-PREVIOUS_IDS
    if len(missing)!=165 or not missing.issubset(masterIds):
        failures.append("all 165 originally unscheduled PR211 master requirements must appear")
    if len(set(masterIds)&PREVIOUS_IDS)!=135:
        failures.append("exactly 135 repeat checks are permitted")
    if len(set(masterIds)|PREVIOUS_IDS)!=465:
        failures.append("combined B121-B160 coverage must equal all 465 targets")
    return failures

def main() -> int:
    ap=argparse.ArgumentParser()
    root=Path(__file__).resolve().parents[2]
    ap.add_argument("--master",type=Path,default=root/"docs/closure/31_batch_465_target_ledger_20261207.md")
    ap.add_argument("--wave",type=Path,default=root/"docs/closure/batches_141_160_300_complement_master_20261207.md")
    args=ap.parse_args()
    problems=validate(args.master.read_text(encoding="utf-8"),args.wave.read_text(encoding="utf-8"))
    for problem in problems:print("FAIL:",problem,file=sys.stderr)
    if problems:
        print(f"WAVE22_VALIDATION=FAIL ERRORS={len(problems)}")
        return 1
    print("WAVE22_VALIDATION=PASS TARGETS=300 PREVIOUS=300 UNION=465 CERTIFIED=0")
    return 0

if __name__=="__main__":
    raise SystemExit(main())
