#!/usr/bin/env python3
"""Fail-closed validation for one GGUF shard lineage."""
import argparse, json
from collections import defaultdict
from pathlib import Path

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--manifest',required=True); ap.add_argument('--headers',required=True); ap.add_argument('--index',required=True); ap.add_argument('--out',required=True); a=ap.parse_args()
    wanted={json.loads(x)['path'] for x in Path(a.manifest).read_text(encoding='utf-8').splitlines() if x.strip()}
    headers={h['path']:h for h in json.loads(Path(a.headers).read_text(encoding='utf-8')) if h.get('path') in wanted}
    slots=defaultdict(list); counts=set(); names=defaultdict(set)
    for line in Path(a.index).read_text(encoding='utf-8').splitlines():
        if not line.strip(): continue
        r=json.loads(line); path=r.get('source_path')
        if path: names[r.get('name','')].add(path)
    for path,h in headers.items():
        meta=h.get('metadata',{}); no=meta.get('split.no'); count=meta.get('split.count')
        if no is not None and count is not None: slots[int(no)].append(path); counts.add(int(count))
    duplicates={k:sorted(v) for k,v in names.items() if len(v)>1}; chain=next(iter(counts),0); present=set(slots); zero_based=(0 in present and chain not in present); expected=set(range(chain)) if zero_based else set(range(1,chain+1)); missing=sorted(expected-present); dupslots={str(k):v for k,v in slots.items() if len(v)>1}
    report={'schema_version':1,'selected_files':len(headers),'split_counts':sorted(counts),'zero_based_slots':zero_based,'present_slots':sorted(present),'missing_slots':missing,'duplicate_slots':dupslots,'duplicate_tensor_name_count':len(duplicates),'duplicate_tensor_names':dict(list(duplicates.items())[:100]),'fabric_integration':'NOT_ESTABLISHED','combiner_semantics':'ORACLE_REQUIRED','release_decision':'HELD'}
    Path(a.out).parent.mkdir(parents=True,exist_ok=True);Path(a.out).write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8');print(json.dumps(report))
    raise SystemExit(1 if len(counts)!=1 or missing or dupslots or duplicates else 0)
if __name__=='__main__':main()
