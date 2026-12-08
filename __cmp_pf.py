import struct, math

def load(p):
    d = open(p, 'rb').read()
    n = len(d) // 4
    return list(struct.unpack('<%df' % n, d[:n*4]))

a = load('__full_0.bin'); b = load('__inc_1.bin')
n = min(len(a), len(b)); a = a[:n]; b = b[:n]
dot = sum(x*y for x, y in zip(a, b)); na = math.sqrt(sum(x*x for x in a)); nb = math.sqrt(sum(y*y for y in b))
cos = dot/(na*nb) if na*nb else 0.0
rms = math.sqrt(sum((x-y)**2 for x, y in zip(a, b))/n)
maxabs = max(abs(x-y) for x, y in zip(a, b))
amA = max(range(n), key=lambda i: a[i]); amB = max(range(n), key=lambda i: b[i])
print("FULL-PREFILL pos14  vs  INCREMENTAL-DEC0 pos14 (same 15th token = 60704):")
print("argmax full=%d(%.4f)  inc=%d(%.4f)  %s" % (amA, a[amA], amB, b[amB], "MATCH" if amA == amB else "DIFF"))
print("cos=%.6f rms=%.6g maxabs=%.6g" % (cos, rms, maxabs))
print("top5 full:", sorted(range(n), key=lambda i: a[i], reverse=True)[:5])
print("top5 inc :", sorted(range(n), key=lambda i: b[i], reverse=True)[:5])