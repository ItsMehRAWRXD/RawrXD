#!/usr/bin/env python3
"""Compare deterministic first-token float32 logits and report first divergence."""
import argparse, math, struct

def read(path):
    raw = open(path, "rb").read()
    if len(raw) % 4: raise ValueError(f"{path}: byte length is not float32-aligned")
    return list(struct.unpack("<%df" % (len(raw)//4), raw))

ap = argparse.ArgumentParser()
ap.add_argument("reference")
ap.add_argument("candidate")
ap.add_argument("--abs-tol", type=float, default=1e-5)
args = ap.parse_args()
ref, cand = read(args.reference), read(args.candidate)
if len(ref) != len(cand):
    raise SystemExit(f"LENGTH_MISMATCH reference={len(ref)} candidate={len(cand)}")
first = None; max_abs = 0.0; max_i = -1; sum_sq = 0.0; nonfinite = 0
for i, (a, b) in enumerate(zip(ref, cand)):
    if not (math.isfinite(a) and math.isfinite(b)): nonfinite += 1
    d = abs(a-b) if math.isfinite(a) and math.isfinite(b) else math.inf
    sum_sq += d*d if math.isfinite(d) else 0.0
    if d > max_abs: max_abs, max_i = d, i
    if first is None and d > args.abs_tol: first = i
rmse = math.sqrt(sum_sq / len(ref)) if ref else math.nan
print(f"LOGIT_COUNT={len(ref)}")
print(f"MAX_ABS={max_abs:.9g} MAX_INDEX={max_i} RMSE={rmse:.9g}")
print(f"FIRST_DIVERGENCE_INDEX={-1 if first is None else first} ABS_TOL={args.abs_tol:g}")
print(f"NONFINITE_PAIRS={nonfinite}")
raise SystemExit(0 if first is None and nonfinite == 0 else 1)
