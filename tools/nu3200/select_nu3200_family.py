#!/usr/bin/env python3
"""Select one explicit architecture/file-type lineage from discovered GGUFs."""
import argparse, json, re
from pathlib import Path

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--manifest',required=True); ap.add_argument('--headers',required=True)
    ap.add_argument('--architecture',required=True); ap.add_argument('--file-type',required=True)
    ap.add_argument('--out',required=True)
    a=ap.parse_args(); headers=json.loads(Path(a.headers).read_text(encoding='utf-8'))
    selected={h['path'] for h in headers if str(h.get('metadata',{}).get('general.architecture',''))==a.architecture and str(h.get('metadata',{}).get('general.file_type',''))==a.file_type}
    rows=[]
    for line in Path(a.manifest).read_text(encoding='utf-8').splitlines():
        if line.strip():
            row=json.loads(line)
            if row.get('path') in selected: rows.append(row)
    rows.sort(key=lambda r:r.get('path',''))
    Path(a.out).parent.mkdir(parents=True,exist_ok=True); Path(a.out).write_text(''.join(json.dumps(r,separators=(',',':'))+'\n' for r in rows),encoding='utf-8')
    names=[Path(r['path']).name for r in rows]; chains=[]
    for name in names:
        m=re.search(r'-(\d+)-of-(\d+)\.gguf',name,re.I)
        if m: chains.append((int(m.group(1)),int(m.group(2)),name))
    expected=max((x[1] for x in chains),default=0); present=sorted(x[0] for x in chains); missing=[i for i in range(1,expected+1) if i not in present]
    total=sum(int(r.get('bytes',0)) for r in rows)
    report={'architecture':a.architecture,'file_type':a.file_type,'selected_files':len(rows),'selected_bytes':total,'shard_chain_expected':expected,'shard_chain_present':present,'missing_shards':missing,'release_decision':'HELD','fabric_integration':'NOT_ESTABLISHED'}
    Path(a.out).with_suffix('.report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8'); print(json.dumps(report))
    raise SystemExit(1 if not rows or missing else 0)
if __name__=='__main__': main()
