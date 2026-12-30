#!/usr/bin/env python3
import argparse, json, re
from collections import defaultdict
from pathlib import Path

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--manifest',required=True); ap.add_argument('--index',required=True); ap.add_argument('--target-bytes',type=int,default=3200 * 1024**3); ap.add_argument('--out',required=True); a=ap.parse_args()
    total=0
    for line in Path(a.manifest).read_text(encoding='utf-8').splitlines():
        if line.strip(): total += int(json.loads(line).get('bytes',0))
    layers=defaultdict(int); dtypes=defaultdict(set)
    for line in Path(a.index).read_text(encoding='utf-8').splitlines():
        if not line.strip(): continue
        r=json.loads(line); name=str(r.get('name','')); src=str(r.get('source_path') or r.get('path') or '')
        model=re.sub(r'-\d{5}-of-\d{5}\.gguf$','',src); dtypes[(model,name)].add(str(r.get('type')))
        m=re.match(r'^blk\.(\d+)\.',name)
        if m: layers[(model,int(m.group(1)))]+=1
    conflicts=[{'model':k[0],'tensor':k[1],'dtypes':sorted(v)} for k,v in dtypes.items() if len(v)>1]; counts=list(layers.values())
    report={'schema_version':1,'manifest_bytes':total,'capacity_bytes':a.target_bytes,'occupied_bytes':total,'unoccupied_bytes':max(0,a.target_bytes-total),'layer_count':len(layers),'min_layer_tensors':min(counts,default=0),'max_layer_tensors':max(counts,default=0),'layer_asymmetry':bool(counts and min(counts)!=max(counts)),'dtype_conflict_count':len(conflicts),'dtype_conflicts':conflicts[:200],'fabric_integration':'NOT_ESTABLISHED','combiner_semantics':'ORACLE_REQUIRED','release_decision':'HELD'}
    Path(a.out).parent.mkdir(parents=True,exist_ok=True); Path(a.out).write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8'); print(f'Wrote {a.out}')
    # Dense leading layers legitimately differ from MoE layers, so asymmetry is informational.
    raise SystemExit(1 if total>a.target_bytes or conflicts else 0)
if __name__=='__main__': main()
