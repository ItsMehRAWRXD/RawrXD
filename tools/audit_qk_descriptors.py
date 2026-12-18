#!/usr/bin/env python3
"""Dependency-free GGUF descriptor audit for the first Gemma Q/K tensors."""
import argparse, hashlib, json, struct, sys

def decode_q4_0(payload):
    out=[]
    for p in range(0,len(payload),18):
        d=struct.unpack('<e',payload[p:p+2])[0]
        qs=payload[p+2:p+18]
        out.extend(d*((q & 0x0f)-8) for q in qs)
        out.extend(d*((q >> 4)-8) for q in qs)
    return out

def s(f):
    n=struct.unpack('<Q', f.read(8))[0]; b=f.read(n)
    if len(b)!=n: raise ValueError('truncated GGUF string')
    return b.decode('utf-8')
def skip(f,t):
    sizes={0:1,1:1,2:2,3:2,4:4,5:4,6:4,7:1,10:8,11:8,12:8}
    if t in sizes: f.seek(sizes[t],1)
    elif t==8: s(f)
    elif t==9:
        et,n=struct.unpack('<IQ',f.read(12))
        if n>10_000_000: raise ValueError('metadata array too large')
        for _ in range(n): skip(f,et)
    else: raise ValueError('unsupported metadata type '+str(t))
def parse(path):
    with open(path,'rb') as f:
        if f.read(4)!=b'GGUF': raise ValueError('not GGUF')
        ver,nt,nm=struct.unpack('<IQQ',f.read(20))
        for _ in range(nm): s(f); t=struct.unpack('<I',f.read(4))[0]; skip(f,t)
        wanted={}
        for _ in range(nt):
            name=s(f); nd=struct.unpack('<I',f.read(4))[0]; dims=list(struct.unpack('<'+'Q'*nd,f.read(8*nd)))
            typ,off=struct.unpack('<IQ',f.read(12))
            if name in ('blk.0.attn_q.weight','blk.0.attn_k.weight'):
                wanted[name]={'name':name,'dimensions':dims,'type':typ,'relative_offset':off}
        data_start=(f.tell()+31)&~31
        for v in wanted.values():
            v['absolute_offset']=data_start+v['relative_offset']
            if v['type'] == 2:  # GGML_TYPE_Q4_0: 32 values, 18 bytes per block.
                elements=1
                for d in v['dimensions']: elements *= d
                if elements % 32: raise ValueError('Q4_0 tensor is not block aligned')
                v['block_type']='Q4_0'; v['block_elements']=32; v['block_bytes']=18
                v['block_count']=elements//32; v['payload_bytes']=v['block_count']*18
            else: raise ValueError('Unexpected Q/K quantization type '+str(v['type']))
            with open(path,'rb') as data:
                data.seek(v['absolute_offset']); payload=data.read(v['payload_bytes'])
                if len(payload)!=v['payload_bytes']: raise ValueError('truncated Q/K payload')
                v['payload_sha256']=hashlib.sha256(payload).hexdigest().upper()
                decoded=decode_q4_0(payload)
                packed=struct.pack('<'+'f'*len(decoded),*decoded)
                v['decoded_values']=len(decoded)
                v['decoded_sha256']=hashlib.sha256(packed).hexdigest().upper()
    h=hashlib.sha256();
    with open(path,'rb') as f:
        for b in iter(lambda:f.read(1<<20),b''): h.update(b)
    return {'path':path,'sha256':h.hexdigest().upper(),'version':ver,'tensor_count':nt,'metadata_count':nm,'data_start':data_start,'tensors':wanted}
def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--reference',required=True); ap.add_argument('--candidate',required=True); ap.add_argument('--receipt',required=True); ap.add_argument('--run-id',default='QK04-QK06'); a=ap.parse_args()
    try:
        r,c=parse(a.reference),parse(a.candidate); rows=[]; bad=False
        for name in ('blk.0.attn_q.weight','blk.0.attn_k.weight'):
            x,y=r['tensors'].get(name),c['tensors'].get(name); ok=x is not None and x==y
            bad |= not ok; rows.append({'name':name,'reference':x,'candidate':y,'result':'MATCH' if ok else 'MISMATCH'})
        out={'receipt':'REAPSELF_QK_DEQUANTIZATION_AUDIT','run_id':a.run_id,'reference':r,'candidate':c,'comparisons':rows,'verdict':'DEQUANTIZATION_MISMATCH' if bad else 'DEQUANTIZATION_MATCH','fail_closed':True}
    except Exception as e:
        out={'receipt':'REAPSELF_QK_DESCRIPTOR_AUDIT','run_id':a.run_id,'verdict':'INPUT_REJECTED','error':str(e),'fail_closed':True}; bad=True
    with open(a.receipt,'w',encoding='utf-8') as f: json.dump(out,f,indent=2)
    print(json.dumps(out,indent=2)); return 1 if bad else 0
if __name__=='__main__': sys.exit(main())
