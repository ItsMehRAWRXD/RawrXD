import struct, sys, os
from collections import Counter
def ru32(f): return struct.unpack("<I", f.read(4))[0]
def ru64(f): return struct.unpack("<Q", f.read(8))[0]
def rstr(f):
    n=ru64(f)
    if n>10_000_000: raise ValueError("bad strlen %d"%n)
    return f.read(n).decode("utf-8","replace")
def skip(f,t):
    if t in (0,1,7): f.read(1)
    elif t in (2,3): f.read(2)
    elif t in (4,5,6): f.read(4)
    elif t in (10,11,12): f.read(8)
    elif t==8: f.read(ru64(f))
    elif t==9:
        et=ru32(f); n=ru64(f)
        if et==8:
            for _ in range(n): rstr(f)
        else:
            esz={0:1,1:1,7:1,2:2,3:2,4:4,5:4,6:4,10:8,11:8,12:8}.get(et,1); f.read(n*esz)
    else: raise ValueError("meta type %d"%t)
NAMES={0:"F32",1:"F16",2:"Q4_0",3:"Q4_1",6:"Q5_0",7:"Q5_1",8:"Q8_0",9:"Q8_1",10:"Q2_K",11:"Q3_K",12:"Q4_K",13:"Q5_K",14:"Q6_K",15:"Q8_K",34:"BF16"}
for path in sys.argv[1:]:
    try:
        with open(path,"rb") as f:
            assert f.read(4)==b"GGUF"
            ver=ru32(f); nt=ru64(f); nm=ru64(f); arch=""
            for i in range(nm):
                k=rstr(f); t=ru32(f)
                if k=="general.architecture": arch=rstr(f)
                else: skip(f,t)
            c=Counter()
            for i in range(nt):
                rstr(f); nd=ru32(f)
                for _ in range(nd): ru64(f)
                tt=ru32(f); ru64(f); c[tt]+=1
            desc=", ".join("%s=%d"%(NAMES.get(k,k),v) for k,v in sorted(c.items()))
            print("%-26s arch=%-8s tensors=%-4d :: %s"%(os.path.basename(path),arch,nt,desc))
    except Exception as e:
        print("%-26s ERR %r"%(os.path.basename(path),e))
