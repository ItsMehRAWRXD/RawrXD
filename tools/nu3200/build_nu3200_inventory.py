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
# (block elements, bytes per block), copied from the vendored GGML
# type_traits and block layouts.  Do not add guessed entries here: an absent
# entry deliberately makes the descriptor unknown and keeps the audit closed.
# Provenance: 3rdparty/ggml/include/ggml.h and 3rdparty/ggml/src/ggml.c.
BLOCKS={
    0:(1,4),    # F32
    1:(1,2),    # F16
    2:(32,18),  # Q4_0
    3:(32,20),  # Q4_1
    6:(32,22),  # Q5_0
    7:(32,24),  # Q5_1
    8:(32,34),  # Q8_0
    9:(32,36),  # Q8_1
    10:(256,84),  # Q2_K
    11:(256,110), # Q3_K
    12:(256,144), # Q4_K
    13:(256,176), # Q5_K
    14:(256,210), # Q6_K
    15:(256,292), # Q8_K
    24:(1,1),  # I8
    25:(1,2),  # I16
    26:(1,4),  # I32
    27:(1,8),  # I64
    28:(1,8),  # F64
    30:(1,2),  # BF16
    16:(256,66), 17:(256,74), 18:(256,98), 19:(256,50), 20:(32,18), 21:(256,110),
    22:(256,82), 23:(256,136), 29:(256,56), 34:(256,54), 35:(256,66), 39:(32,17),
    40:(64,36), 41:(128,18),
}

class Reader:
    def __init__(self,f): self.f=f
    def u(self,fmt): return struct.unpack('<'+fmt,self.f.read(struct.calcsize(fmt)))[0]
    def string(self):
        n=self.u('Q'); return self.f.read(n).decode('utf-8','replace')
    def value(self,t):
        if t==8:return self.string()
        if t==9:
            et=self.u('I'); n=self.u('Q')
            sizes={0:1,1:1,2:2,3:2,4:4,5:4,6:4,7:1,10:8,11:8,12:8}
            if et in sizes: self.f.seek(sizes[et]*n,1); return None
            for _ in range(n): self.value(et)
            return None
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
        alignment=int(kv.get('general.alignment',32)); rows=[]
        for _ in range(count):
            name=r.string(); nd=r.u('I'); dims=[r.u('Q') for _ in range(nd)]; typ=r.u('I'); off=r.u('Q'); n=tensor_bytes(dims,typ)
            rows.append({'name':name,'dims':dims,'type':typ,'offset':off,'nbytes':n,'shard_id':sid,'backend':None,'data_offset':0,'unknown_qtype':n is None})
        data_offset=align(f.tell(),alignment)
        for row in rows: row['offset']+=data_offset; row['data_offset']=data_offset
        return {'path':str(path),'shard_id':sid,'bytes':path.stat().st_size,'version':version,'n_tensors':count,'n_kv':kvcount,'alignment':alignment,'data_offset':data_offset,'metadata':{k:v for k,v in kv.items() if isinstance(v,(str,int,float,bool))}},rows

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--manifest',required=True); ap.add_argument('--out',required=True, help='tensor_index.jsonl output path'); a=ap.parse_args(); index=Path(a.out); index.parent.mkdir(parents=True,exist_ok=True); spans=[]; headers=[]
    errors=[]
    for line_no, line in enumerate(Path(a.manifest).read_text(encoding='utf-8-sig').splitlines(),1):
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
    (index.parent/'gguf_headers.json').write_text(json.dumps(headers,indent=2)+'\n',encoding='utf-8')
    (index.parent/'invalid_gguf_metadata.json').write_text(json.dumps({'count':len(errors),'errors':errors},indent=2)+'\n',encoding='utf-8')
    unknown=sum(x['unknown_qtype'] for x in spans); print(json.dumps({'index':str(index),'headers':len(headers),'tensors':len(spans),'unknown_qtypes':unknown,'invalid_metadata':len(errors)}))
if __name__=='__main__':main()
