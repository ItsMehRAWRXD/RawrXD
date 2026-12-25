#!/usr/bin/env python3
"""Build a bounded GGUF tensor index from a JSONL shard manifest.

Reads GGUF metadata only. Payload bytes are never loaded. Unknown GGML types
are emitted with ``nbytes: null`` so downstream gates fail closed.
"""
from __future__ import annotations
import argparse, json, struct
from pathlib import Path

MAGIC=b'GGUF'
KV_TYPES={0:'uint8',1:'int8',2:'uint16',3:'int16',4:'uint32',5:'int32',6:'float32',7:'bool',8:'string',9:'array',10:'uint64',11:'int64',12:'float64'}
# (block elements, bytes per block); GGML type ids used by common GGUF files.
BLOCKS={0:(1,4),1:(32,18),2:(32,20),3:(32,22),6:(32,34),7:(32,36),8:(32,34),9:(32,36),10:(32,40),11:(32,44),12:(32,48),13:(32,52),14:(256,84),15:(256,110),16:(256,144),17:(256,176),18:(256,176),19:(256,184),20:(256,88),21:(256,110),22:(256,144),23:(256,176),24:(256,176),25:(256,184),26:(256,66),27:(256,74),28:(256,82),29:(256,110),30:(256,146),31:(256,210),32:(256,66),33:(256,74),34:(256,82),35:(256,110),36:(256,146),37:(256,210),38:(256,66),39:(256,74),40:(256,82),41:(256,110),42:(256,146),43:(256,210),44:(256,66),45:(256,74),46:(256,82),47:(256,110),48:(256,146),49:(256,210),50:(256,66),51:(256,74),52:(256,82),53:(256,110),54:(256,146),55:(256,210),56:(256,66),57:(256,74),58:(256,82),59:(256,110),60:(256,146),61:(256,210),62:(256,66),63:(256,74),64:(256,82),65:(256,110),66:(256,146),67:(256,210),68:(256,66),69:(256,74),70:(256,82),71:(256,110),72:(256,146),73:(256,210),74:(256,66),75:(256,74),76:(256,82),77:(256,110),78:(256,146),79:(256,210)}

class Reader:
    def __init__(self,f): self.f=f
    def u(self,fmt): return struct.unpack('<'+fmt,self.f.read(struct.calcsize(fmt)))[0]
    def string(self):
        n=self.u('Q'); return self.f.read(n).decode('utf-8','replace')
    def value(self,t):
        if t==8:return self.string()
        if t==9:
            et=self.u('I'); n=self.u('Q'); return [self.value(et) for _ in range(n)]
        fmts={0:'B',1:'b',2:'H',3:'h',4:'I',5:'i',6:'f',7:'?',10:'Q',11:'q',12:'d'}
        return self.u(fmts[t])

def align(n,a): return (n+a-1)//a*a
def tensor_bytes(dims,t):
    if t not in BLOCKS:return None
    elems=1
    for d in dims: elems*=d
    block, size=BLOCKS[t]
    return ((elems+block-1)//block)*size

def inspect(path, sid):
    with path.open('rb') as f:
        r=Reader(f); magic=f.read(4)
        if magic!=MAGIC: raise ValueError(f'{path}: bad GGUF magic')
        version=r.u('I'); count=r.u('Q'); kvcount=r.u('Q'); kv={}
        for _ in range(kvcount):
            key=r.string(); typ=r.u('I'); kv[key]=r.value(typ)
        alignment=int(kv.get('general.alignment',32)); data_offset=align(f.tell(),alignment); rows=[]
        for _ in range(count):
            name=r.string(); nd=r.u('I'); dims=[r.u('Q') for _ in range(nd)]; typ=r.u('I'); off=r.u('Q'); n=tensor_bytes(dims,typ)
            rows.append({'name':name,'dims':dims,'type':typ,'offset':data_offset+off,'nbytes':n,'shard_id':sid,'backend':None,'data_offset':data_offset,'unknown_qtype':n is None})
        return {'path':str(path),'shard_id':sid,'bytes':path.stat().st_size,'version':version,'n_tensors':count,'n_kv':kvcount,'alignment':alignment,'data_offset':data_offset,'metadata':{k:v for k,v in kv.items() if isinstance(v,(str,int,float,bool))}},rows

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--manifest',required=True); ap.add_argument('--out',required=True); a=ap.parse_args(); out=Path(a.out); out.parent.mkdir(parents=True,exist_ok=True); index=out.parent/'tensor_index.jsonl'; spans=[]; headers=[]
    errors=[]
    for line_no, line in enumerate(Path(a.manifest).read_text(encoding='utf-8').splitlines(),1):
        if not line.strip():continue
        m=json.loads(line); p=Path(m['path']); sid=str(m.get('shard_id',''))
        try:
            header,rows=inspect(p,sid)
        except (OSError,ValueError,struct.error,UnicodeError,MemoryError,OverflowError,KeyError) as exc:
            errors.append({'line':line_no,'path':str(p),'error':str(exc)})
            continue
        header['backend']=m.get('backend'); headers.append(header)
        for row in rows: row['backend']=m.get('backend'); row['source_path']=str(p); spans.append(row)
    with index.open('w',encoding='utf-8') as f:
        for row in spans:f.write(json.dumps(row,separators=(',',':'))+'\n')
    (out.parent/'gguf_headers.json').write_text(json.dumps(headers,indent=2)+'\n',encoding='utf-8')
    (out.parent/'invalid_gguf_metadata.json').write_text(json.dumps({'count':len(errors),'errors':errors},indent=2)+'\n',encoding='utf-8')
    unknown=sum(x['unknown_qtype'] for x in spans); print(json.dumps({'index':str(index),'headers':len(headers),'tensors':len(spans),'unknown_qtypes':unknown,'invalid_metadata':len(errors)}))
if __name__=='__main__':main()
