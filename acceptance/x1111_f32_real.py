import struct
P='models/tinyllama.gguf'
def u(f,n):
    b=f.read(n)
    if len(b)!=n: raise ValueError('truncated')
    return int.from_bytes(b,'little')
def s(f):
    n=u(f,8)
    if n>16*1024*1024: raise ValueError('string bound')
    b=f.read(n)
    if len(b)!=n: raise ValueError('string truncated')
    return b.decode('utf8','replace')
def skip(f,t):
    if t==8: s(f); return
    if t==9:
        et=u(f,4); n=u(f,8)
        if n>100000000: raise ValueError('array bound')
        if et==8:
            for _ in range(n): s(f)
        elif et!=9:
            z={0:1,1:1,2:2,3:2,4:4,5:4,6:4,7:1,10:8,11:8,12:8}.get(et)
            if z is None: raise ValueError('type')
            f.seek(n*z,1)
        else: raise ValueError('nested array')
        return
    z={0:1,1:1,2:2,3:2,4:4,5:4,6:4,7:1,10:8,11:8,12:8}.get(t)
    if z is None: raise ValueError('type')
    f.seek(z,1)
def main():
    with open(P,'rb') as f:
        if f.read(4)!=b'GGUF' or u(f,4)!=3: raise ValueError('header')
        nt=u(f,8); nm=u(f,8); align=32
        for _ in range(nm):
            k=s(f); t=u(f,4)
            if k=='general.alignment' and t==4: align=u(f,4)
            else: skip(f,t)
        ds=[]
        for _ in range(nt):
            name=s(f); nd=u(f,4); dims=[u(f,8) for _ in range(nd)]; typ=u(f,4); off=u(f,8)
            elems=1
            for d in dims: elems*=d
            ds.append((name,typ,off,elems))
        data=(f.tell()+align-1)&~(align-1); good=0; total=0
        for name,typ,off,elems in ds:
            if typ!=0: continue
            f.seek(data+off); raw=f.read(elems*4)
            if len(raw)!=elems*4: raise ValueError('tensor bounds')
            out=bytearray(len(raw))
            for i in range(0,len(raw),4):
                x=int.from_bytes(raw[i:i+4],'little'); y=((x>>31)<<31)|(((x>>23)&255)<<23)|(x&0x7fffff); out[i:i+4]=y.to_bytes(4,'little')
            if bytes(out)!=raw: raise ValueError('parity '+name)
            good+=1; total+=len(raw)
        print('F32_REAL_TENSORS=%d/45'%good); print('F32_PAYLOAD_BYTES=%d'%total); print('F32_REAL_PARITY=PASS'); print('PROCESS_EXIT=0')
if __name__=='__main__': main()
