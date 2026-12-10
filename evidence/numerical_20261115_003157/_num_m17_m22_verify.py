import numpy as np, os, json
REF=r"F:\rawrxd\_sprint_diag\ref_tok1_pos0\pos0"
NAT=r"F:\rawrxd\evidence\RAWRXD_CORE_DLL_NATIVE_E2E_001\diff_pos0d"
OUT=r"F:\rawrxd-w2\evidence\numerical_20261115_003157"
man=json.load(open(os.path.join(NAT,"manifest.json")))
recs=man if isinstance(man,list) else man.get("records",man)
def natpath(op,l,typ,elem,extra=None):
    for r in recs:
        if r.get("op_name")==op and r.get("layer_idx")==l and r.get("tensor_type")==typ and r.get("num_elements")==elem:
            if extra and not extra(r): continue
            return os.path.join(NAT,f"rec_{r['index']:06d}_op{r['op_id']}_{op}_l{l}_p0_{typ}.bin")
    return None
def ld(p,h=False,n=None):
    a=np.fromfile(p,dtype=np.float32)
    if h: a=a[9:]
    assert n is None or a.size==n, (p,a.size,n)
    return a
def cos(a,b): return float(np.dot(a,b)/(np.linalg.norm(a)*np.linalg.norm(b)+1e-30))

# ---- LAYER 1 k and v vs reference ----
for name,reff,op,typ,elem in [("k", "k_L1.bin","Linear_Output","output",3072),("v","v_L1.bin","Linear_Output","output",2048)]:
    pass

# reference k_L1 is Kcur (192x16). native does not dump a single k; compare rope region + nope via expanded.
ref_k=ld(os.path.join(REF,"k_L1.bin"),n=3072).reshape(16,192)   # [head, dim]
ref_v=ld(os.path.join(REF,"v_L1.bin"),n=2048).reshape(16,128)   # [head, dim]

# native MLA raw tensors layer1 (op0 sub-records): k_rope_raw(64), k_rope(64), kv_latent(512), expanded(4096)
def find_raw(prefix,l):
    for r in recs:
        nm=f"rec_{r['index']:06d}_"
        # match by scanning filenames
    return None
# locate by filename pattern
def nat_file(substr):
    for f in os.listdir(NAT):
        if substr in f and f.endswith(".bin"):
            return os.path.join(NAT,f)
    return None

kr_raw=ld(nat_file("MLA_k_rope_raw_l1_p0"),h=True,n=64)
kr     =ld(nat_file("MLA_k_rope_l1_p0"),h=True,n=64)
kvlat  =ld(nat_file("MLA_kv_latent_l1_p0"),h=True,n=512)
exp    =ld(nat_file("MLA_expanded_l1_p0"),h=True,n=4096).reshape(16,256)

print("=== M18 RoPE at pos0 (identity test) ===")
print(f"k_rope_raw vs k_rope: max_abs={np.abs(kr-kr_raw).max():.3e} (0 => RoPE identity at pos0, correct)")
print("\n=== M20 MLA structure: reference k rope dims (128:192) shared across heads ===")
head_rope = ref_k[:,128:192]   # [16,64]
print("per-head rope block identical across heads? max spread=",
      float(np.abs(head_rope - head_rope[0:1,:]).max()))
print(f"ref k rope vs native k_rope_raw: max_abs={np.abs(head_rope[0]-kr_raw).max():.3e} cos={cos(head_rope[0],kr_raw):.6f}")

print("\n=== MLA expanded vs reference k_nope / v (head mapping) ===")
kn_no_pe_native=exp[:,0:128]; v_native=exp[:,128:256]
print(f"k_nope (exp[:, :128]) vs ref k[:, :128]: max_abs={np.abs(kn_no_pe_native-ref_k[:,:128]).max():.3e} cos={cos(kn_no_pe_native.ravel(),ref_k[:,:128].ravel()):.6f}")
print(f"v      (exp[:,128:])  vs ref v          : max_abs={np.abs(v_native-ref_v).max():.3e} cos={cos(v_native.ravel(),ref_v.ravel()):.6f}")

# ---- LAYER 1 attention preproj + o_proj amplification (M22/M23) ----
# native: op4 Attention_Output l1 (2048) = attn_preproj ; op5 Linear_Output l1 (2048)= o_proj out
ap_nat=ld(nat_file("Attention_Output_l1_p0_output"),h=True,n=2048)
ap_ref=ld(os.path.join(REF,"attn_preproj_L1.bin"),n=2048)
print("\n=== M22 attn_preproj (Attention_Output) L1 ===")
print(f"max_abs={np.abs(ap_nat-ap_ref).max():.3e} mean_abs={np.abs(ap_nat-ap_ref).mean():.3e} cos={cos(ap_nat,ap_ref):.6f}")
# native o_proj output op5 Linear l1
op5=natpath("Linear_Output",1,"output",2048)
if op5:
    o_nat=ld(op5,h=True,n=2048)
    # ref attn_resid L1 = ffn_inp (after o_proj add). compare native 'Output' op6 l1 to ref attn_resid
    o6=natpath("Output",1,"output",2048)
    if o6:
        ar_nat=ld(o6,h=True,n=2048)
        ar_ref=ld(os.path.join(REF,"attn_resid_L1.bin"),n=2048)
        print(f"\n=== M22 attn_resid (after o_proj+residual) L1 ===\n max_abs={np.abs(ar_nat-ar_ref).max():.3e} cos={cos(ar_nat,ar_ref):.6f}")

# ---- summary of all L1 boundaries native vs ref ----
print("\n=== L1 boundary max_abs summary (native vs ref) ===")
pairs=[("attn_norm",nat_file("RMSNorm_Output_l1_p0_output"),"attn_norm_L1.bin"),
       ("attn_preproj",nat_file("Attention_Output_l1_p0_output"),"attn_preproj_L1.bin"),
       ("attn_resid",nat_file("Output_l1_p0_output"),"attn_resid_L1.bin")]
for nm,nf,rf in pairs:
    if nf and os.path.exists(os.path.join(REF,rf)):
        a=ld(nf,h=True,n=2048); b=ld(os.path.join(REF,rf),n=2048)
        print(f"  {nm:14s} max_abs={np.abs(a-b).max():.4e} cos={cos(a,b):.6f}")