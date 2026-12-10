import numpy as np, os, sys
from gguf import GGUFReader
from gguf.quants import dequantize

MODEL = r"F:\rawrxd\DeepSeek-V2-Lite-Chat.Q4_K_M.gguf"
OUT = r"F:\rawrxd-w2\evidence\numerical_20261115_003157"

ref_q  = np.load(os.path.join(OUT,"ref_q_L1.npy"))
nat_q  = np.load(os.path.join(OUT,"nat_q_L1.npy"))
ref_an = np.load(os.path.join(OUT,"ref_attn_norm_L1.npy"))
nat_an = np.load(os.path.join(OUT,"nat_attn_norm_L1.npy"))

r = GGUFReader(MODEL)
names = [t.name for t in r.tensors]
print("=== blk.1 attn tensor names ===")
for n in names:
    if n.startswith("blk.1.") and "attn" in n:
        print(" ", n)

def get_tensor(name):
    t = None
    for tt in r.tensors:
        if tt.name == name:
            t = tt; break
    if t is None: return None, None
    qtype = t.tensor_type
    shape = list(t.shape)  # gguf stores ne (reversed)
    data = t.data
    # dequantize: gguf dequantize expects the raw block bytes and block type
    arr = dequantize(data, qtype)
    return arr, shape

# find the q projection weight for blk.1
cand = [n for n in names if n.startswith("blk.1.") and ("attn_q" in n or n=="blk.1.attn_q.weight")]
print("\nq-proj candidates:", cand)

# DeepSeek-V2-Lite uses attn_q (full) typically. Try attn_q.weight first.
wq_name = "blk.1.attn_q.weight"
if wq_name not in names:
    # fallback: q_a + q_b not a single 3072 matrix; report
    print("no single attn_q.weight; available:", [n for n in names if 'q' in n and n.startswith('blk.1.')])
    sys.exit(1)

W, wshape = get_tensor(wq_name)
print(f"\n{wq_name}: gguf shape(ne)={wshape} dequant dtype={W.dtype} size={W.size} qtype={[t.tensor_type for t in r.tensors if t.name==wq_name][0]}")
print("W min/max/mean:", float(W.min()), float(W.max()), float(W.mean()))

# Determine orientation: q_ref = attn_norm_ref @ W  (W as [2048,3072]) OR  W.T
def try_orient(W, x, y):
    a = W.reshape(2048,3072)
    b = W.reshape(3072,2048).T
    for tag,M in [("W[2048,3072]",a),("W.T[3072,2048]",b)]:
        pred = x @ M
        d = np.abs(pred-y)
        cos = float(np.dot(pred,y)/(np.linalg.norm(pred)*np.linalg.norm(y)+1e-30))
        print(f"  {tag}: max_abs={d.max():.3e} mean_abs={d.mean():.3e} cos={cos:.6f}")
    return a,b

print("\n[REF] reproduce q_ref from attn_norm_ref @ Wq:")
a,b = try_orient(W, ref_an, ref_q)
print("\n[NAT] reproduce q_nat from attn_norm_nat @ Wq:")
try_orient(W, nat_an, nat_q)