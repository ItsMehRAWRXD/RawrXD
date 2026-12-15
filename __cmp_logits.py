import struct, math

def recs(path):
    with open(path, 'rb') as f:
        data = f.read()
    out, off = [], 0
    while off < len(data):
        n = struct.unpack_from('<Q', data, off)[0]; off += 8
        if n == 0:
            out.append(()); continue
        vals = struct.unpack_from('<%df' % n, data, off); off += 4 * n
        out.append(vals)
    return out

a = recs('__cpu_logits.bin'); b = recs('__gpu_logits.bin')
print("records cpu=%d gpu=%d vocab=%d" % (len(a), len(b), len(a[0]) if a else 0))
worst_cos = 1.0
for i in range(min(len(a), len(b))):
    va, vb = a[i], b[i]
    if not va or not vb:
        print("pos %d empty" % i); continue
    dot = sum(x * y for x, y in zip(va, vb))
    na = math.sqrt(sum(x * x for x in va)); nb = math.sqrt(sum(y * y for y in vb))
    cos = dot / (na * nb) if na * nb else 0.0
    maxabs = max(abs(x - y) for x, y in zip(va, vb))
    rms = math.sqrt(sum((x - y) ** 2 for x, y in zip(va, vb)) / len(va))
    ampa = max(range(len(va)), key=lambda k: va[k])
    ampb = max(range(len(vb)), key=lambda k: vb[k])
    worst_cos = min(worst_cos, cos)
    print("pos %d cos=%.6f rms=%.6g maxabs=%.6g argmax cpu=%d gpu=%d %s"
          % (i, cos, rms, maxabs, ampa, ampb, "MATCH" if ampa == ampb else "DIFF"))
print("WORST_COS=%.6f" % worst_cos)