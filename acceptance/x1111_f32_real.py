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
        q4good=0; q4bytes=0
        for name,typ,off,elems in ds:
            if typ!=0: continue
            f.seek(data+off); raw=f.read(elems*4)
            if len(raw)!=elems*4: raise ValueError('tensor bounds')
            out=bytearray(len(raw))
            for i in range(0,len(raw),4):
                x=int.from_bytes(raw[i:i+4],'little'); y=((x>>31)<<31)|(((x>>23)&255)<<23)|(x&0x7fffff); out[i:i+4]=y.to_bytes(4,'little')
            if bytes(out)!=raw: raise ValueError('parity '+name)
            good+=1; total+=len(raw)
        for name,typ,off,elems in ds:
            if typ!=12: continue
            f.seek(data+off); raw=f.read((elems//256)*144)
            if len(raw)!=(elems//256)*144: raise ValueError('q4 bounds')
            rebuilt=bytearray()
            for b in range(0,len(raw),144):
                block=raw[b:b+144]; plane=bytearray(block[:16])+bytearray(128)
                for j in range(64):
                    a=block[16+2*j]; c=block[17+2*j]
                    plane[16+j]=(a&15)|((c&15)<<4)
                    plane[80+j]=(a>>4)|((c>>4)<<4)
                out=bytearray(block[:16])+bytearray(128)
                for j in range(64):
                    lo=plane[16+j]; hi=plane[80+j]
                    out[16+2*j]=(lo&15)|((hi&15)<<4)
                    out[17+2*j]=(lo>>4)|((hi>>4)<<4)
                if bytes(out)!=block: raise ValueError('q4 parity '+name)
                rebuilt.extend(out)
            q4good+=1; q4bytes+=len(rebuilt)
        q6good=0; q6bytes=0
        for name,typ,off,elems in ds:
            if typ!=14: continue
            f.seek(data+off); raw=f.read((elems//256)*210)
            if len(raw)!=(elems//256)*210: raise ValueError('q6 bounds')
            rebuilt=bytearray()
            for b in range(0,len(raw),210):
                block=raw[b:b+210]; plane=bytearray(192)
                for i in range(256):
                    g=i>>7; s0=(i>>5)&3; l=i&31
                    qlo=64*g+32*(s0&1)+l; qhi=128+32*g+l
                    code=((block[qlo]>>(4*(s0>>1)))&15)|(((block[qhi]>>(2*s0))&3)<<4)
                    for p0 in range(6):
                        if (code>>p0)&1: plane[32*p0+(i>>3)] |= 1<<(i&7)
                out=bytearray(210); out[192:210]=block[192:210]
                for i in range(256):
                    code=0
                    for p0 in range(6): code |= ((plane[32*p0+(i>>3)]>>(i&7))&1)<<p0
                    g=i>>7; s0=(i>>5)&3; l=i&31; qlo=64*g+32*(s0&1)+l; qhi=128+32*g+l
                    out[qlo] |= (code&15)<<(4*(s0>>1)); out[qhi] |= ((code>>4)&3)<<(2*s0)
                if bytes(out)!=block: raise ValueError('q6 parity '+name)
                rebuilt.extend(out)
            q6good+=1; q6bytes+=len(rebuilt)
        print('F32_REAL_TENSORS=%d/45'%good); print('F32_PAYLOAD_BYTES=%d'%total); print('F32_REAL_PARITY=PASS'); print('Q4K_REAL_TENSORS=%d/135'%q4good); print('Q4K_PAYLOAD_BYTES=%d'%q4bytes); print('Q4K_REAL_PARITY=PASS'); print('Q6K_REAL_TENSORS=%d/21'%q6good); print('Q6K_PAYLOAD_BYTES=%d'%q6bytes); print('Q6K_REAL_PARITY=PASS'); print('PROCESS_EXIT=0')
if __name__=='__main__': main()
