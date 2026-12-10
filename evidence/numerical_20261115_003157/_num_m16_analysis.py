import numpy as np, os, sys, json

REF = r"F:\rawrxd\_sprint_diag\ref_tok1_pos0\pos0"
NAT = r"F:\rawrxd\evidence\RAWRXD_CORE_DLL_NATIVE_E2E_001\diff_pos0d"
OUT = r"F:\rawrxd-w2\evidence\numerical_20261115_003157"

def load(path, n=None, header=False):
    a = np.fromfile(path, dtype=np.float32)
    if header:
        a = a[9:]  # native differential records: 9 int32 header [op_id,layer,pos,0,1,ne0,0,ne0,0]
    if n is not None:
        assert a.size == n, f"{path}: got {a.size} expected {n}"
    return a

def cos(a, b):
    na, nb = np.linalg.norm(a), np.linalg.norm(b)
    return float(np.dot(a, b) / (na * nb + 1e-30))

# --- locate native layer1 q record (Linear_Output, layer_idx=1, 3072 elems) ---
man = json.load(open(os.path.join(NAT, "manifest.json")))
recs = man if isinstance(man, list) else man.get("records", man)
q_nat_path = None
q_nat_idx = None
for r in recs:
    if (r.get("op_name") == "Linear_Output" and r.get("layer_idx") == 1
            and r.get("num_elements") == 3072 and r.get("tensor_type") == "output"):
        idx = r["index"]
        cand = os.path.join(NAT, f"rec_{idx:06d}_op{r['op_id']}_Linear_Output_l1_p0_output.bin")
        if os.path.exists(cand):
            q_nat_path = cand; q_nat_idx = idx
            break
print("native L1 q record:", q_nat_idx, q_nat_path)

ref_q = load(os.path.join(REF, "q_L1.bin"), 3072)
nat_q = load(q_nat_path, 3072, header=True)
d = nat_q - ref_q

absd = np.abs(d)
imax = int(np.argmax(absd))
head = imax // 192
dim = imax % 192
region = "ROPE" if dim >= 128 else "NOPE"

print("\n=== Layer1 q (Qcur, pre-RoPE, 16 heads x 192) ===")
print(f"n={ref_q.size} max_abs={absd.max():.6e} mean_abs={absd.mean():.6e} cos={cos(nat_q,ref_q):.8f}")
print(f"worst idx={imax} head={head} dim={dim} region={region} native={nat_q[imax]:.6f} ref={ref_q[imax]:.6f}")
print(f"elems |d|>0.05: {(absd>0.05).sum()}  |d|>0.10: {(absd>0.10).sum()}  |d|>0.02: {(absd>0.02).sum()} / {ref_q.size}")

# per-head error
print("\nper-head max_abs / mean_abs:")
head_lines = []
for h in range(16):
    s = slice(h*192, (h+1)*192)
    mh = absd[s].max(); nh = absd[s].mean()
    head_lines.append(f"  head {h:2d}: max_abs={mh:.5f} mean_abs={nh:.5f}")
print("\n".join(head_lines))

# nope vs rope error split
nope = absd.reshape(16,192)[:, :128]
rope = absd.reshape(16,192)[:, 128:]
print(f"\nNOPE region (dims 0..127): max_abs={nope.max():.6e} mean_abs={nope.mean():.6e}")
print(f"ROPE region (dims128..191): max_abs={rope.max():.6e} mean_abs={rope.mean():.6e}")

# per-dim error profile across heads (max over heads) to spot a bad dim band
print("\nper-dim (max over heads) — only dims with max>0.03:")
dimmax = absd.reshape(16,192).max(axis=0)
bad_dims = [(i, float(dimmax[i])) for i in range(192) if dimmax[i] > 0.03]
print("  count:", len(bad_dims))
print("  ", bad_dims[:40])

# --- attn_norm L1 (input to q projection) ---
# native: op12 RMSNorm_Output l1 ; ref: attn_norm_L1.bin
an_nat_path = None
for r in recs:
    if (r.get("op_name") == "RMSNorm_Output" and r.get("layer_idx") == 1
            and r.get("tensor_type") == "output" and r.get("num_elements") == 2048):
        cand = os.path.join(NAT, f"rec_{r['index']:06d}_op{r['op_id']}_RMSNorm_Output_l1_p0_output.bin")
        if os.path.exists(cand):
            an_nat_path = cand; break
ref_an = load(os.path.join(REF, "attn_norm_L1.bin"), 2048)
nat_an = load(an_nat_path, 2048, header=True)
dan = nat_an - ref_an
print("\n=== Layer1 attn_norm (input to q proj) ===")
print(f"native={an_nat_path}")
print(f"max_abs={np.abs(dan).max():.6e} mean_abs={np.abs(dan).mean():.6e} cos={cos(nat_an,ref_an):.8f}")
imax2 = int(np.argmax(np.abs(dan)))
print(f"worst idx={imax2} native={nat_an[imax2]:.6f} ref={ref_an[imax2]:.6f}")

# Save arrays for downstream weight-based test
np.save(os.path.join(OUT, "ref_q_L1.npy"), ref_q)
np.save(os.path.join(OUT, "nat_q_L1.npy"), nat_q)
np.save(os.path.join(OUT, "ref_attn_norm_L1.npy"), ref_an)
np.save(os.path.join(OUT, "nat_attn_norm_L1.npy"), nat_an)
print("\nsaved npy arrays to", OUT)
