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
first_pair = None; max_pair = None
for i, (a, b) in enumerate(zip(ref, cand)):
    if not (math.isfinite(a) and math.isfinite(b)): nonfinite += 1
    d = abs(a-b) if math.isfinite(a) and math.isfinite(b) else math.inf
    sum_sq += d*d if math.isfinite(d) else 0.0
    if d > max_abs: max_abs, max_i, max_pair = d, i, (a, b)
    if first is None and d > args.abs_tol: first, first_pair = i, (a, b)
rmse = math.sqrt(sum_sq / len(ref)) if ref else math.nan
print(f"LOGIT_COUNT={len(ref)}")
print(f"MAX_ABS={max_abs:.9g} MAX_INDEX={max_i} RMSE={rmse:.9g}")
print(f"FIRST_DIVERGENCE_INDEX={-1 if first is None else first} ABS_TOL={args.abs_tol:g}")
if first_pair is not None:
    print(f"FIRST_REFERENCE={first_pair[0]:.9g} FIRST_CANDIDATE={first_pair[1]:.9g}")
if max_pair is not None:
    print(f"MAX_REFERENCE={max_pair[0]:.9g} MAX_CANDIDATE={max_pair[1]:.9g}")
print(f"REFERENCE_ARGMAX={max(range(len(ref)), key=lambda i: ref[i]) if ref else -1} "
      f"CANDIDATE_ARGMAX={max(range(len(cand)), key=lambda i: cand[i]) if cand else -1}")
print(f"NONFINITE_PAIRS={nonfinite}")
raise SystemExit(0 if first is None and nonfinite == 0 else 1)
