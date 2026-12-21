import hashlib,struct,sys
from pathlib import Path
src=Path(sys.argv[1] if len(sys.argv)>1 else 'models/tinyllama.gguf')
dst=Path(sys.argv[2] if len(sys.argv)>2 else 'generated/tinyllama_x1111_restored.gguf')
def u(f,n):
 b=f.read(n)
 if len(b)!=n: raise ValueError('truncated')
 return int.from_bytes(b,'little')
def s(f):
 n=u(f,8); b=f.read(n)
 if n>16*1024*1024 or len(b)!=n: raise ValueError('string')
 return b.decode('utf8','replace')
def skip(f,t):
 if t==8: s(f); return
 z={0:1,1:1,2:2,3:2,4:4,5:4,6:4,7:1,10:8,11:8,12:8}
 if t==9:
  et,n=u(f,4),u(f,8)
  if et==8:
   for _ in range(n): s(f)
  elif et in z:f.seek(n*z[et],1)
  else: raise ValueError('array')
 elif t in z:f.seek(z[t],1)
 else: raise ValueError('type')
def q4(b):
 p=bytearray(16)+bytearray(128);p[:16]=b[:16]
 for i in range(64):
  a,c=b[16+2*i],b[17+2*i];p[16+i]=(a&15)|((c&15)<<4);p[80+i]=(a>>4)|((c>>4)<<4)
 o=bytearray(144);o[:16]=b[:16]
 for i in range(64):
  lo,hi=p[16+i],p[80+i];o[16+2*i]=(lo&15)|((hi&15)<<4);o[17+2*i]=(lo>>4)|((hi>>4)<<4)
 return bytes(o)
def q6(b):
 p=bytearray(192);o=bytearray(210);o[192:]=b[192:]
 for i in range(256):
  g,r=i//128,i%128;ss,l=r//32,r%32;ql=64*g+32*(ss&1)+l;qh=128+32*g+l
  c=((b[ql]>>(4*(ss//2)))&15)|(((b[qh]>>(2*ss))&3)<<4)
  for k in range(6):
   if c>>k&1:p[k*32+i//8]|=1<<(i&7)
 for i in range(256):
  c=0
  for k in range(6):c|=((p[k*32+i//8]>>(i&7))&1)<<k
  g,r=i//128,i%128;ss,l=r//32,r%32
  o[64*g+32*(ss&1)+l]|=(c&15)<<(4*(ss//2));o[128+32*g+l]|=((c>>4)&3)<<(2*ss)
 return bytes(o)
with src.open('rb') as f:
 if f.read(4)!=b'GGUF' or u(f,4)!=3:raise ValueError('header')
 nt,nm,al=u(f,8),u(f,8),32
 for _ in range(nm):
  k,t=s(f),u(f,4)
  if k=='general.alignment' and t==4:al=u(f,4)
  else:skip(f,t)
 ds=[]
 for _ in range(nt):
  s(f);nd=u(f,4);dims=[u(f,8) for _ in range(nd)];t,off=u(f,4),u(f,8);e=1
  for d in dims:e*=d
  ds.append((t,off,e))
 data=(f.tell()+al-1)&~(al-1)
out=bytearray(src.read_bytes());blocks=0
for t,off,e in ds:
 if t not in (12,14):continue
 sz=144 if t==12 else 210
 for p in range(0,(e//256)*sz,sz):
  at=data+off+p;b=bytes(out[at:at+sz]);r=q4(b) if t==12 else q6(b)
  if r!=b:raise ValueError('non-exact')
  out[at:at+sz]=r;blocks+=1
dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(out)
a=hashlib.sha256(src.read_bytes()).hexdigest().upper();z=hashlib.sha256(out).hexdigest().upper()
print('TRANSFORM_BLOCKS_RECONSTRUCTED='+str(blocks));print('ORIGINAL_BYTES='+str(src.stat().st_size));print('RESTORED_BYTES='+str(dst.stat().st_size));print('ORIGINAL_SHA256='+a);print('RESTORED_SHA256='+z);print('COMPLETE_GGUF_RECONSTRUCTION='+('PASS' if a==z else 'FAIL'));print('BYTE_EXACT_MATCH='+('PASS' if a==z else 'FAIL'));raise SystemExit(0 if a==z else 1)

