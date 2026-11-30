import struct, sys, math
sys.path.insert(0,"tools")
from k2_q4k_scalar_oracle import gemv
MODEL="models/tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf"
TNAME="blk.0.attn_k.weight"; COLS=2048; ROWS=256
def ru32(f): return struct.unpack("<I", f.read(4))[0]
def ru64(f): return struct.unpack("<Q", f.read(8))[0]
def rstr(f): return f.read(ru64(f)).decode("utf-8","replace")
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
        else: f.read(n*{0:1,1:1,7:1,2:2,3:2,4:4,5:4,6:4,10:8,11:8,12:8}.get(et,1))
    else: raise ValueError(t)
f=open(MODEL,"rb"); f.read(4); ver=ru32(f); nt=ru64(f); nm=ru64(f); align=32
for i in range(nm):
    k=rstr(f); t=ru32(f)
    if k=="general.alignment": align=ru32(f)
    elif k=="general.architecture": rstr(f)
    else: skip(f,t)
tgt=None
for i in range(nt):
    name=rstr(f); nd=ru32(f); dims=[ru64(f) for _ in range(nd)]; tt=ru32(f); off=ru64(f)
    if name==TNAME: tgt=(dims,tt,off)
dataStart=((f.tell()+align-1)//align)*align
dims,tt,off=tgt
rowBytes=((COLS+255)//256)*144
base=dataStart+off  # row 0
blocks=b""
for b in range(COLS//256):
    f.seek(base+b*144); blocks+=f.read(144)
x=[math.sin(c*0.01)+0.5*math.cos(c*0.37) for c in range(COLS)]
ref=gemv(blocks, x, 1, COLS)[0]
got=struct.unpack("<f", open("acceptance/tmp/k_out_fp32.bin","rb").read(4))[0]
rel=abs(ref-got)/(abs(ref)+1e-12)
print("PYTHON_SCALAR fp32=%.6f  CPP_ORACLE fp32=%.6f  abs=%.3e rel=%.3e  %s"%(ref,got,abs(ref-got),rel,"PASS" if rel<1e-4 else "FAIL"))
