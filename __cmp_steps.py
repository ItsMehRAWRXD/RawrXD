import struct, math

def load(path):
    with open(path, 'rb') as f:
        data = f.read()
    n = len(data)//4
    return list(struct.unpack('<%df' % n, data[:n*4]))

def cmp(a, b):
    n = min(len(a), len(b)); a = a[:n]; b = b[:n]
    dot = sum(x*y for x,y in zip(a,b)); na = math.sqrt(sum(x*x for x in a)); nb = math.sqrt(sum(y*y for y in b))
    cos = dot/(na*nb) if na*nb else 0.0
    rms = math.sqrt(sum((x-y)**2 for x,y in zip(a,b))/n)
    maxabs = max(abs(x-y) for x,y in zip(a,b))
    amA = max(range(n), key=lambda i:a[i]); amB = max(range(n), key=lambda i:b[i])
    topA = set(sorted(range(n), key=lambda i:a[i], reverse=True)[:10])
    topB = set(sorted(range(n), key=lambda i:b[i], reverse=True)[:10])
    return cos, rms, maxabs, amA, a[amA], amB, b[amB], len(topA&topB)

for step in range(4):
    try:
        a = load('__step_cpu_%d.bin' % step)
    except FileNotFoundError:
        print("step %d: no CPU file" % step); continue
    try:
        b = load('__step_gpu_%d.bin' % step)
    except FileNotFoundError:
        print("step %d: no GPU file" % step); continue
    cos, rms, maxabs, amA, vA, amB, vB, ov = cmp(a, b)
    print("step %d: argmax cpu=%d(%.3f) gpu=%d(%.3f) %s | cos=%.6f rms=%.4g maxabs=%.4g top10ov=%d/10"
          % (step, amA, vA, amB, vB, "MATCH" if amA==amB else "DIFF", cos, rms, maxabs, ov))