import struct, math

LAYERS = 28
DIM = 3072
EXPECTED = LAYERS * DIM * 4

def load(path):
    with open(path, 'rb') as f:
        data = f.read()
    if len(data) != EXPECTED:
        raise ValueError(f"{path}: expected {EXPECTED}, got {len(data)}")
    return struct.unpack('<%df' % (LAYERS * DIM), data)

cpu = load('__layer_snaps_cpu.bin')
gpu = load('__layer_snaps.bin')
print("Layer  Cosine       RMS          MaxAbs       RelL2        NonFinite")
first_div = None
for layer in range(LAYERS):
    s = layer * DIM; e = s + DIM
    a = cpu[s:e]; b = gpu[s:e]
    invalid = sum(1 for x, y in zip(a, b) if not (math.isfinite(x) and math.isfinite(y)))
    if invalid:
        print(f"{layer:02d}     INVALID  count={invalid}")
        if first_div is None: first_div = layer
        continue
    aa = math.fsum(x*x for x in a); bb = math.fsum(y*y for y in b)
    ab = math.fsum(x*y for x, y in zip(a, b))
    err = math.fsum((x-y)**2 for x, y in zip(a, b))
    denom = math.sqrt(aa * bb)
    cos = ab / denom if denom else float('nan')
    rms = math.sqrt(err / DIM)
    maxabs = max(abs(x-y) for x, y in zip(a, b))
    rel = math.sqrt(err / aa) if aa else float('nan')
    flag = ""
    if cos < 0.999: flag = "  <-- DIVERGES"
    if first_div is None and cos < 0.999: first_div = layer
    print(f"{layer:02d}   {cos:.8f}  {rms:.4e}  {maxabs:.4e}  {rel:.4e}  {invalid}{flag}")
print("FIRST_DIVERGENT_LAYER(cos<0.999) =", first_div)