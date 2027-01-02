#!/usr/bin/env python3
"""Compare a real episode export to the original input and restarted recall.
This is a deliberately explicit interchange contract, not an inferred parser
for a particular RAMF file or existing P09 JSON. Never manufacture exports
from the expected stream. Matching data does not itself prove its provenance."""
import argparse
import hashlib
import json
from pathlib import Path

TARGET=100123
CAPACITY=80
BUDGET=50*1024*1024

def require(test, message):
    if not test:
        raise ValueError(message)

def digest(path):
    h=hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda:f.read(1<<20),b""):
            h.update(chunk)
    return h.hexdigest()

def object_pairs(items):
    out={}
    for k,v in items:
        require(k not in out, f"duplicate JSON key: {k}")
        out[k]=v
    return out

def parse(s):
    return json.loads(s,object_pairs_hook=object_pairs,
                      parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))

def rows(path):
    with Path(path).open(encoding="utf-8") as f:
        for i,line in enumerate(f,1):
            require(line.strip(),f"blank record: {path}:{i}")
            row=parse(line)
            require(isinstance(row,dict),f"non-object: {path}:{i}")
            yield row

def integer(x):
    return type(x) is int

def audit(exe, expected, episodes, recall, manifest, target=TARGET, capacity=CAPACITY):
    require(integer(target) and integer(capacity) and target>0 and capacity>0,"invalid target/capacity")
    paths={k:Path(v) for k,v in dict(exe=exe,expected=expected,episodes=episodes,recall=recall,manifest=manifest).items()}
    require(len({p.resolve() for p in paths.values()})==len(paths),"aliased evidence inputs")
    hashes={k:digest(p) for k,p in paths.items()}
    meta=parse(paths["manifest"].read_text(encoding="utf-8"))
    require(isinstance(meta,dict) and meta.get("schema")=="genesis-episode-audit-v1","unsupported manifest schema")
    require(integer(meta.get("target")) and meta["target"]==target and
            integer(meta.get("page_capacity")) and meta["page_capacity"]==capacity,"scope mismatch")
    for k in ("exe","expected","episodes","recall"):
        require(meta.get(k+"_sha256")==hashes[k],f"{k} identity mismatch")
    require(meta.get("exe_after_sha256")==hashes["exe"],"candidate changed during recorded run")
    for k in ("write_failures","sequence_drops","unindexed_records","journal_write_failures","process_errors"):
        require(integer(meta.get(k)) and meta[k]==0,f"{k} not zero")
    require(integer(meta.get("retained_bytes")) and 0<meta["retained_bytes"]<=BUDGET,"retained bytes missing/out of budget")
    require(integer(meta.get("recorded_turns")) and meta["recorded_turns"]==target,"incomplete recorded run")
    writers=meta.get("writer_process_ids")
    restart=meta.get("recall_process_id")
    require(isinstance(writers,list) and writers and all(integer(v) and v>0 for v in writers)
            and len(set(writers))==len(writers),"invalid writer process IDs")
    require(integer(restart) and restart>0 and restart not in writers,"recall not attributed to separate process")
    exp,got=iter(rows(paths["expected"])),iter(rows(paths["episodes"]))
    pages=(target+capacity-1)//capacity
    tail_start=(pages-1)*capacity+1
    # Every final-page slot plus a boundary on the preceding page, if present.
    probe_sequences=set(range(tail_start,target+1))
    if tail_start>1: probe_sequences.add(tail_start-1)
    probe_sequences.add(1)
    probe_text={}
    for seq in range(1,target+1):
        a=next(exp,None); b=next(got,None)
        require(a is not None and b is not None,f"missing record {seq}")
        require(integer(a.get("sequence")) and a["sequence"]==seq and
                integer(b.get("sequence")) and b["sequence"]==seq,f"sequence mismatch {seq}")
        require(isinstance(a.get("text"),str) and b.get("text")==a["text"],f"content mismatch {seq}")
        page,slot=divmod(seq-1,capacity)
        require(integer(b.get("page")) and b["page"]==page+1 and
                integer(b.get("slot")) and b["slot"]==slot+1,f"page/slot mismatch {seq}")
        if seq in probe_sequences: probe_text[seq]=a["text"]
    require(next(exp,None) is None and next(got,None) is None,"excess records")
    seen=set()
    for row in rows(paths["recall"]):
        seq=row.get("sequence")
        require(integer(seq) and seq in probe_text and seq not in seen,"unexpected/duplicate restart probe")
        require(integer(row.get("process_id")) and row["process_id"]==restart,"wrong restart process")
        require(row.get("text")==probe_text[seq],f"recalled content mismatch {seq}")
        seen.add(seq)
    require(seen==probe_sequences,f"missing restart probes: {sorted(probe_sequences-seen)}")
    require(all(digest(p)==hashes[k] for k,p in paths.items()),"evidence changed during audit")
    return dict(status="MATCH",scope="Independent content, count, identity and reported restart metadata comparison; actual runtime provenance must be established separately",
                certified=False,target=target,records_matched=target,page_capacity=capacity,
                final_page=pages,final_page_slots=target-tail_start+1,restart_probes_matched=len(seen),
                retained_bytes=meta["retained_bytes"],sha256=hashes)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("exe","expected","episodes","recall","manifest"):
        p.add_argument("--"+name,required=True,type=Path)
    p.add_argument("--target",type=int,default=TARGET)
    p.add_argument("--capacity",type=int,default=CAPACITY)
    p.add_argument("--receipt",type=Path)
    a=p.parse_args()
    try:
        r=audit(a.exe,a.expected,a.episodes,a.recall,a.manifest,a.target,a.capacity)
    except (ValueError,OSError) as e:
        p.exit(1,f"audit rejected: {e}\n")
    out=json.dumps(r,indent=2)+"\n"
    if a.receipt:
        if a.receipt.resolve() in {x.resolve() for x in (a.exe,a.expected,a.episodes,a.recall,a.manifest)}:
            p.exit(1,"receipt must not overwrite input\n")
        a.receipt.write_text(out,encoding="utf-8")
    print(out,end="")
