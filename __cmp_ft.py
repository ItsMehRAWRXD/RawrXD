import struct, math

def load(path):
    with open(path, 'rb') as f:
        data = f.read()
    n = len(data) // 4
    return list(struct.unpack('<%df' % n, data[:n*4]))

a = load('__ft_cpu.bin')
b = load('__ft_gpu.bin')
n = min(len(a), len(b))
a = a[:n]; b = b[:n]

dot = sum(x*y for x, y in zip(a, b))
na = math.sqrt(sum(x*x for x in a)); nb = math.sqrt(sum(y*y for y in b))
cos = dot/(na*nb) if na*nb else 0.0
rms = math.sqrt(sum((x-y)**2 for x, y in zip(a, b))/n)
maxabs = max(abs(x-y) for x, y in zip(a, b))

amA = max(range(n), key=lambda i: a[i]); amB = max(range(n), key=lambda i: b[i])

def topk(v, k):
    idx = sorted(range(len(v)), key=lambda i: v[i], reverse=True)[:k]
    return idx

topA = topk(a, 10); topB = topk(b, 10)
overlap = len(set(topA) & set(topB))

print("vocab=%d" % n)
print("argmax cpu=%d (%.4f)  gpu=%d (%.4f)  %s" % (amA, a[amA], amB, b[amB], "MATCH" if amA==amB else "DIFF"))
print("cosine=%.6f rms=%.6g maxabs=%.6g" % (cos, rms, maxabs))
print("top10 cpu:", topA)
print("top10 gpu:", topB)
print("top10 overlap=%d/10" % overlap)
# show the largest few differences
diffs = sorted(range(n), key=lambda i: abs(a[i]-b[i]), reverse=True)[:8]
print("largest diffs (idx, cpu, gpu):")
for i in diffs:
    print("  %d  cpu=%.5f  gpu=%.5f  d=%.5f" % (i, a[i], b[i], a[i]-b[i]))