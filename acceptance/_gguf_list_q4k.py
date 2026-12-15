import struct, sys
def ru32(f): return struct.unpack("<I", f.read(4))[0]
def ru64(f): return struct.unpack("<Q", f.read(8))[0]
def rstr(f):
    n=ru64(f); return f.read(n).decode("utf-8","replace")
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
    else: raise ValueError("meta %d"%t)
f=open(sys.argv[1],"rb"); f.read(4); ver=ru32(f); nt=ru64(f); nm=ru64(f)
for i in range(nm):
    k=rstr(f); t=ru32(f)
    if k=="general.architecture": rstr(f)
    else: skip(f,t)
rows=[]
for i in range(nt):
    name=rstr(f); nd=ru32(f); dims=[ru64(f) for _ in range(nd)]; tt=ru32(f); off=ru64(f)
    if tt==12: rows.append((name,dims,off))
print("Q4_K tensors:",len(rows))
for name,dims,off in rows[:8]:
    cols=dims[0]; rws=1
    for d in dims[1:]: rws*=d
    print("  %-40s dims=%s cols=%d rows=%d"%(name,dims,cols,rws))
