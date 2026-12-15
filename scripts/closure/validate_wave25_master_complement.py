#!/usr/bin/env python3
"""Strict B221–240 inventory guard against pinned prior master IDs."""
from __future__ import annotations
import argparse
from pathlib import Path
import re
import sys

# Exact source selection at PR238 SHA 0ee5e6df16302b2ea11fafbad847d30cb9ea21e7
# (not a network request to a moving prior PR head).
PINNED_PRIOR_IDS=frozenset("""01.01 01.02 01.03 01.04 01.05 01.06 01.07 01.08 01.09 01.10 01.11 01.12 01.13 01.14 01.15 02.01 02.02 02.03 02.04 02.05 02.06 02.07 02.08 02.09 02.10 02.11 02.12 02.13 02.14 02.15 03.01 03.02 03.03 03.04 03.05 03.06 03.07 03.08 03.09 03.10 03.11 03.12 03.13 03.14 03.15 04.01 04.02 04.03 04.04 04.05 04.06 04.07 04.08 04.09 04.10 04.11 04.12 04.13 04.14 04.15 05.01 05.02 05.03 05.04 05.05 05.06 05.07 05.08 05.09 05.10 05.11 05.12 05.13 05.14 05.15 06.01 06.02 06.03 06.04 06.05 06.06 06.07 06.08 06.09 06.10 06.11 06.12 06.13 06.14 06.15 07.01 07.02 07.03 07.04 07.05 07.06 07.07 07.08 07.09 08.01 08.02 08.03 08.04 08.05 08.06 08.07 08.08 08.09 09.01 09.02 09.03 09.04 09.05 09.06 09.07 09.08 09.09 10.01 10.02 10.03 10.04 10.05 10.06 10.07 10.08 10.09 11.01 11.02 11.03 11.04 11.05 11.06 11.07 11.08 11.09 12.01 12.02 12.03 12.04 12.05 12.06 12.07 12.08 12.09 13.01 13.02 13.03 13.04 13.05 13.06 13.07 13.08 13.09 14.01 14.02 14.03 14.04 14.05 14.06 14.07 14.08 14.09 15.01 15.02 15.03 15.04 15.05 15.06 15.07 15.08 15.09 16.01 16.02 16.03 16.04 16.05 16.06 16.07 16.08 16.09 17.01 17.02 17.03 17.04 17.05 17.06 17.07 17.08 18.01 18.02 18.03 18.04 18.05 18.06 18.07 18.08 19.01 19.02 19.03 19.04 19.05 19.06 19.07 19.08 20.01 20.02 20.03 20.04 20.05 20.06 20.07 20.08 21.01 21.02 21.03 21.04 21.05 21.06 21.07 21.08 22.01 22.02 22.03 22.04 22.05 22.06 22.07 22.08 23.01 23.02 23.03 23.04 23.05 23.06 23.07 23.08 24.01 24.02 24.03 24.04 24.05 24.06 24.07 24.08 25.01 25.02 25.03 25.04 25.05 25.06 25.07 25.08 26.01 26.02 26.03 26.04 26.05 26.06 26.07 26.08 27.01 27.02 27.03 27.04 27.05 27.06 27.07 27.08 28.01 28.02 28.03 28.04 28.05 28.06 28.07 28.08 29.01 29.02 29.03 29.04 29.05 29.06 29.07 29.08 30.01 30.02 30.03 30.04 30.05 30.06 30.07 30.08 31.01 31.02 31.03 31.04 31.05 31.06 31.07 31.08""".split())
MASTER=re.compile(r"^- \[[ xX]\] \*\*(\d\d\.\d\d)\*\* (.+)$",re.M)
BATCH=re.compile(r"^## Batch (\d{3}) / (primary|kicker) — .+ \(15 checks\)$",re.M)
ITEM=re.compile(r"^- \[([ xX])\] \*\*(W\d{3}\.\d\d)\*\* \[master:(\d\d\.\d\d)\] (.+?) — (CARRY-IN|RECHECK); evidence: (.+)$",re.M)

def validate(master_text: str, wave_text: str)->list[str]:
    errors=[]
    m=MASTER.findall(master_text); known=dict(m)
    if len(m)!=465 or len(known)!=465:
        errors.append("master source must contain 465 unique unchanged IDs")
    if len(PINNED_PRIOR_IDS)!=300 or not PINNED_PRIOR_IDS.issubset(known):
        errors.append("pinned B201–220 300-ID inventory is invalid")
    batches=list(BATCH.finditer(wave_text))
    if len(batches)!=20:
        errors.append("must contain exactly 20 B221–B240 batch headers")
    all_items=[]
    for index,h in enumerate(batches):
        batch=int(h.group(1))
        expected_type="primary" if index<10 else "kicker"
        if batch!=221+index or h.group(2)!=expected_type:
            errors.append(f"batch order or primary/kicker type mismatched at {index}")
        end=batches[index+1].start() if index+1<len(batches) else len(wave_text)
        section=wave_text[h.end():end]
        checked_lines=[l for l in section.splitlines() if l.startswith("- [")]
        items=ITEM.findall(section)
        if len(items)!=15 or len(checked_lines)!=15:
            errors.append(f"B{batch} requires exactly 15 parseable master-linked checkboxes")
        for seq,(checked,ident,master_id,description,kind,evidence) in enumerate(items,1):
            if checked!=" ": errors.append(f"{ident} cannot be pre-certified by a ledger")
            if ident!=f"W{batch}.{seq:02d}":errors.append(f"{ident}: out of sequence")
            if known.get(master_id)!=description:errors.append(f"{ident}: changed canonical master description")
            expected_kind="RECHECK" if master_id in PINNED_PRIOR_IDS else "CARRY-IN"
            if kind!=expected_kind:errors.append(f"{ident}: misclassified prior/missing requirement")
            if not evidence.strip():errors.append(f"{ident}: missing proof contract")
            if batch<=226 and master_id!=f"{batch-220:02d}.{seq:02d}":
                errors.append(f"{ident}: six principal 15-item ledgers must stay exact")
            if 227<=batch<=237 and kind!="CARRY-IN":
                errors.append(f"{ident}: all 165 omitted original IDs must be carried in")
            if batch>=238 and kind!="RECHECK":
                errors.append(f"{ident}: final 45 require explicit source rechecks")
            all_items.append((ident,master_id,kind))
    ids=[x[0] for x in all_items]
    refs=[x[1] for x in all_items]
    if len(all_items)!=300 or len(set(ids))!=300 or len(set(refs))!=300:
        errors.append("300 unique wave IDs and source master IDs required")
    new=set(known)-PINNED_PRIOR_IDS
    if len(new)!=165 or not new.issubset(refs):
        errors.append("all 165 original IDs omitted from pinned B201–220 must be scheduled")
    if len(set(refs)&PINNED_PRIOR_IDS)!=135:
        errors.append("exactly 135 prior targets must be rechecked")
    if len(set(refs)|PINNED_PRIOR_IDS)!=465:
        errors.append("crosswave B201–240 union must equal 465 distinct master requirements")
    return errors

def main()->int:
    root=Path(__file__).resolve().parents[2]
    p=argparse.ArgumentParser()
    p.add_argument("--master",type=Path,default=root/"docs/closure/31_batch_465_target_ledger_20261207.md")
    p.add_argument("--wave",type=Path,default=root/"docs/closure/batches_221_240_300_complement_20261207.md")
    opts=p.parse_args()
    bad=validate(opts.master.read_text(encoding="utf-8"),opts.wave.read_text(encoding="utf-8"))
    for e in bad:print("FAIL:",e,file=sys.stderr)
    if bad:
        print(f"WAVE25_COMPLEMENT=FAIL errors={len(bad)}")
        return 1
    print("WAVE25_COMPLEMENT=PASS batches=20 targets=300 carry=165 rechecks=135 union=465 certified=0")
    return 0

if __name__=="__main__":
    raise SystemExit(main())
