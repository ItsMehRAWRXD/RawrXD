import numpy as np, os
from gguf import GGUFReader
from gguf.quants import dequantize

MODEL = r"F:\rawrxd\DeepSeek-V2-Lite-Chat.Q4_K_M.gguf"
OUT = r"F:\rawrxd-w2\evidence\numerical_20261115_003157"
ref_q=np.load(os.path.join(OUT,"ref_q_L1.npy")); nat_q=np.load(os.path.join(OUT,"nat_q_L1.npy"))
ref_an=np.load(os.path.join(OUT,"ref_attn_norm_L1.npy")); nat_an=np.load(os.path.join(OUT,"nat_attn_norm_L1.npy"))

r=GGUFReader(MODEL)
t=[x for x in r.tensors if x.name=="blk.1.attn_q.weight"][0]
W=dequantize(t.data,t.tensor_type).astype(np.float64)          # flat, 2048*3072, ne order
Wmat=W.reshape(3072,2048).T                                       # q = an @ Wmat   (verified: cos 0.9997)

d_an = nat_an.astype(np.float64)-ref_an.astype(np.float64)      # input difference (known)
d_q  = nat_q.astype(np.float64)-ref_q.astype(np.float64)        # observed q difference
pred = d_an @ Wmat                                              # linear propagation of input diff

def cos(a,b): return float(np.dot(a,b)/(np.linalg.norm(a)*np.linalg.norm(b)+1e-30))
print("=== DECOMP: is (q_nat - q_ref) == W . (attn_norm_nat - attn_norm_ref) ? ===")
print(f"observed dq : rms={np.sqrt((d_q**2).mean()):.5f} max_abs={np.abs(d_q).max():.5f}")
print(f"W.d_an pred : rms={np.sqrt((pred**2).mean()):.5f} max_abs={np.abs(pred).max():.5f}")
print(f"cos(obs,pred)={cos(d_q,pred):.6f}")
resid = d_q - pred
print(f"residual    : rms={np.sqrt((resid**2).mean()):.5f} max_abs={np.abs(resid).max():.5f}")
# variance explained
var_obs = (d_q**2).sum(); var_res=(resid**2).sum()
print(f"variance explained by input-diff linear map: {100*(1-var_res/var_obs):.2f}%")

# ideal-vs-ideal (remove quant-matmul noise): compare W maps of both inputs
ideal_ref = ref_an.astype(np.float64) @ Wmat
ideal_nat = nat_an.astype(np.float64) @ Wmat
d_ideal = ideal_nat - ideal_ref
print(f"\n[ideal f32 matmul] d(ideal_q) rms={np.sqrt((d_ideal**2).mean()):.5f} max_abs={np.abs(d_ideal).max():.5f}  cos(d_q,d_ideal)={cos(d_q,d_ideal):.6f}")

# how much quant-matmul noise differs between the two sides?
noise_ref = ref_q.astype(np.float64) - ideal_ref   # llama q_ref minus ideal = llama quant noise
noise_nat = nat_q.astype(np.float64) - ideal_nat   # native q minus ideal = native quant noise
print(f"\nllama  q quant-noise: rms={np.sqrt((noise_ref**2).mean()):.5f}")
print(f"native q quant-noise: rms={np.sqrt((noise_nat**2).mean()):.5f}")
print(f"cos(noise_ref,noise_nat)={cos(noise_ref,noise_nat):.6f}")
print(f"(noise_ref-noise_nat) rms={np.sqrt(((noise_ref-noise_nat)**2).mean()):.5f}  <-- extra injection at q proj")

# Direct: does native use SAME dequant as llama? compare dequant vs llama by checking ideal on ref side
print(f"\nideal_ref vs ref_q : max_abs={np.abs(ideal_ref-ref_q).max():.5f}  (llama quant-matmul noise)")
print(f"ideal_nat vs nat_q : max_abs={np.abs(ideal_nat-nat_q).max():.5f}  (native quant-matmul noise)")
