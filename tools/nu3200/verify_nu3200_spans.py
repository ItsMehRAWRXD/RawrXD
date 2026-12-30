#!/usr/bin/env python3
import argparse, json
from collections import defaultdict
from pathlib import Path

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--manifest',required=True); ap.add_argument('--index',required=True); ap.add_argument('--out',required=True); a=ap.parse_args()
    sizes={}
    for line in Path(a.manifest).read_text(encoding='utf-8').splitlines():
        if line.strip():
            r=json.loads(line); sizes[str(r.get('shard_id',''))]=int(r.get('bytes',0))
    spans=defaultdict(list); oor=[]; missing=set()
    for no,line in enumerate(Path(a.index).read_text(encoding='utf-8').splitlines(),1):
        if not line.strip(): continue
        r=json.loads(line); sid=str(r.get('shard_id','')); off=int(r.get('offset',-1)); n=int(r['nbytes']) if r.get('nbytes') is not None else -1; end=off+n
        if sid not in sizes: missing.add(sid); continue
        if off<0 or n<0 or end>sizes[sid]: oor.append({'line':no,'shard_id':sid,'name':r.get('name'),'offset':off,'nbytes':n,'shard_bytes':sizes[sid]})
        else: spans[sid].append((off,end,str(r.get('name',''))))
    overlaps=[]
    for sid, items in spans.items():
        items.sort(); prev_end=-1; prev_name=''
        for start,end,name in items:
            if start<prev_end: overlaps.append({'shard_id':sid,'prev_name':prev_name,'name':name,'overlap_bytes':prev_end-start})
            if end>prev_end: prev_end,prev_name=end,name
    report={'schema_version':1,'shards_indexed':len(spans),'missing_manifest_shards':sorted(missing),'out_of_range_count':len(oor),'overlap_count':len(overlaps),'out_of_range':oor[:100],'overlaps':overlaps[:100],'fabric_integration':'NOT_ESTABLISHED','combiner_semantics':'ORACLE_REQUIRED','release_decision':'HELD'}
    Path(a.out).parent.mkdir(parents=True,exist_ok=True); Path(a.out).write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8'); print(f'Wrote {a.out}')
    raise SystemExit(1 if missing or oor or overlaps else 0)
if __name__=='__main__': main()
