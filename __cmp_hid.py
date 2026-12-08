import struct, math

def load(p):
    with open(p,'rb') as f: d=f.read()
    n=len(d)//4
    return list(struct.unpack('<%df'%n, d[:n*4]))

a=load('__cpu_hid.bin'); b=load('__gpu_hid.bin')
n=min(len(a),len(b)); a=a[:n]; b=b[:n]
dot=sum(x*y for x,y in zip(a,b)); na=math.sqrt(sum(x*x for x in a)); nb=math.sqrt(sum(y*y for y in b))
cos=dot/(na*nb) if na*nb else 0.0
rms=math.sqrt(sum((x-y)**2 for x,y in zip(a,b))/n)
maxabs=max(abs(x-y) for x,y in zip(a,b))
amA=max(range(n),key=lambda i:a[i]); amB=max(range(n),key=lambda i:b[i])
print("=== FINAL HIDDEN (layer-27 output, pre-final-norm) at first decode, token 60704 ===")
print("cpu_norm=%.6g gpu_norm=%.6g" % (na, nb))
print("cosine=%.6f rms=%.6g maxabs=%.6g" % (cos, rms, maxabs))
print("argmax-of-hidden cpu=%d(%.4f) gpu=%d(%.4f)" % (amA, a[amA], amB, b[amB]))
print("first 8 cpu:", ["%.4f"%x for x in a[:8]])
print("first 8 gpu:", ["%.4f"%x for x in b[:8]])