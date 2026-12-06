# Extract tokenizer vocab from GGUF and classify token 51.
import struct, os, sys
MODEL = r"F:\OllamaModels\blobs\sha256-f5f1dd8920d417aac2718b0bda3403da274301efdd6760b4f0f4b864ff2ad57d"
def rd(f,fmt): return struct.unpack(fmt,f.read(struct.calcsize(fmt)))[0]
def rstr(f):
    n=rd(f,'<Q'); return f.read(n).decode('utf-8','replace')
def skip(f,t):
    if t in(0,1,7): f.read(1)
    elif t in(2,3): f.read(2)
    elif t in(4,5,6): f.read(4)
    elif t==8: rstr(f)
    elif t==9:
        et=rd(f,'<I'); n=rd(f,'<Q')
        for _ in range(n): skip(f,et)
    else: f.read(8)
f=open(MODEL,'rb'); f.read(4); rd(f,'<I'); nt=rd(f,'<Q'); nkv=rd(f,'<Q')
tokens=None; toktype=None
for _ in range(nkv):
    k=rstr(f); t=rd(f,'<I')
    if k=='tokenizer.ggml.tokens':
        # array of strings
        et=rd(f,'<I'); n=rd(f,'<Q')
        tokens=[rstr(f) for _ in range(n)]
    elif k=='tokenizer.ggml.token_type':
        et=rd(f,'<I'); n=rd(f,'<Q')
        toktype=list(struct.unpack('<%di'%n, f.read(n*4))) if et==5 else None
    else: skip(f,t)
if tokens is None:
    print("no vocab found"); sys.exit(1)
print("vocab size:", len(tokens))
for tid in (51, 1, 5328, 2037):
    if tid < len(tokens):
        tt = toktype[tid] if toktype and tid < len(toktype) else '?'
        print(f"token {tid}: repr={tokens[tid]!r}  type={tt}")
# type legend: 1=normal,2=unknown,3=control,4=user-defined,5=unused,6=byte
print("type legend: 1=NORMAL 2=UNKNOWN 3=CONTROL 4=USER_DEFINED 5=UNUSED 6=BYTE")