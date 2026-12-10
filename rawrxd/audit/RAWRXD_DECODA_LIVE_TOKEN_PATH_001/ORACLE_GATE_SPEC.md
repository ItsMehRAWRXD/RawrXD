# RAWRXD_DECODA_LIVE_TOKEN_PATH_001 — F64 oracle harness

Purpose: decide whether Decoda's approximate matvec may replace an authoritative
GEMV at all, **before** any `Deep2Engine::LinearW` callsite is written. The
oracle decides permission; the callsite decides location. This file is only the
oracle.

```text
GATE                = RAWRXD_DECODA_LIVE_TOKEN_PATH_001 (oracle phase)
COMPARISON          = ELEMENTWISE + F64 ORACLE, norm metrics are NOT sufficient
VERDICT_IS_COMPUTED = yes; no field is a literal
DECODA_CALLSITES    = 0  (unchanged by this file; this file must not create any)
```

## Why a norm-only comparison is rejected here

This repository has already recorded the exact failure this gate is designed to
prevent. From the enterprise closure measurement:

```text
CORRECTION to deep2.gemma3_gpu_divergence_at_projection:
  a CPU<->GPU comparison agreed to ~7 digits at the AGGREGATE level while the
  elementwise metrics showed the projection was wrong.
```

Two conclusions are recorded there, and both apply to Decoda:

1. **Aggregate agreement is not agreement.** An L2 or cosine figure computed over
   all rows can agree to seven digits while individual elements are wrong. A
   wrong element in one output row changes that row's logit, which can change an
   argmax, which changes the sampled token.
2. **Argmax stability is not parity.** A one-token argmax can remain stable while
   the full logit vector is numerically wrong — which is the stated reason
   `RAWRXD_LMHEAD_Q6K_RELEASE_PARITY_001` exists at all.

So this gate reports both families, and the elementwise family is authoritative.

## Measured input identity

The tensors are not synthetic. Geometry read from the gemma3-1b-Q2_K load log
during this session:

| tensor | shape | GGML type | `LinearW` kernel |
|---|---|---|---|
| `blk.0.attn_q.weight` | 1152 x 1024 | 2 (Q4_K) | registered GEMV |
| `blk.0.attn_k.weight` | 1152 x 256 | 2 (Q4_K) | registered GEMV |
| `blk.0.attn_v.weight` | 1152 x 256 | 6 (Q6_K) | registered GEMV |
| `blk.0.attn_output.weight` | 1024 x 1152 | 11 (Q8_0) | registered GEMV |

Model histogram at admission: 340 tensors, `Q8_0` dominance.

## The type-domain mismatch, stated plainly because it gates everything

```text
LinearW input            = PACKED GGML bytes (Q4_K / Q6_K / Q8_0)
decoda::Tensor::encode   = const float* source   (DENSE F32)
```

Decoda does not consume the packed representation Deep2 holds. Any adoption
therefore requires a dequantisation boundary — either feeding Decoda the F32
image produced by `GetDequant`, or teaching Decoda to read packed blocks. That is
not a detail; it determines what is being compared.

This harness therefore measures the comparison that is actually available today,
and states the domain explicitly rather than pretending the mismatch is absent:

```text
AUTHORITATIVE_GEMV_VS_F64  = registered GEMV on packed bytes, vs F64 matvec on the
                             F32 image those same bytes represent
DECODA_GEMV_VS_F64         = decoda::executeMatvec approximate state, vs the same F64
DOMAIN_NOTE                = both sides evaluate the same logical weight matrix;
                             the authoritative side reaches it through its quantiser,
                             the Decoda side through its ternary/residual encoder
```

Both sides are scored against **one** F64 reference, so the two error figures are
directly comparable. What the gate does not yet claim is that Decoda's encoder
and Deep2's quantiser are interchangeable — see §5.

## 1. Required fields

```ini
INPUT_TENSOR_HASH         = FNV-1a-64 over the F32 weight image
WEIGHT_TENSOR_HASH        = FNV-1a-64 over the F32 weight image (same bytes;
                            reported separately so a receipt can name which side
                            it hashed without ambiguity)
COUNT                     = rows*cols of the weight matrix
FINITE                    = 0 non-finite in either output and in the reference

AUTHORITATIVE_GEMV_VS_F64 = MAX_ABS, RMSE, COSINE, REL_L2
DECODA_GEMV_VS_F64        = MAX_ABS, RMSE, COSINE, REL_L2
DELTA_DECODA_MINUS_AUTH   = MAX_ABS, RMSE  (elementwise, per output element)

ELEMENTWISE_MAX_ABS       = max over elements of |decoda[i] - authoritative[i]|
ARGMAX_PARITY             = argmax(authoritative) == argmax(decoda)
TOPK_PARITY               = top-8 index-set equality
DECODA_BOUND              = the encoder's own claimed row-L1 bound
DECODA_BOUND_HONOUST      = actual ELEMENTWISE max_abs <= DECODA_BOUND
```

`DECODA_BOUND_HONOUST` is the load-bearing field. Decoda's entire justification
for replacing an authoritative GEMV is that it carries a *proof-carrying*
approximation: a bound that permits a decode decision. If the measured elementwise
error exceeds the claimed bound, the bound is not a bound and no callsite may
exist regardless of how small the error looks.

## 2. Acceptance

```ini
PASS requires ALL of:
  FINITE == 1
  ELEMENTWISE_MAX_ABS <= DECODA_BOUND_HONOUST (the bound holds, elementwise)
  ARGMAX_PARITY == 1  OR  the divergence is explained and separately certified
  TOPK_PARITY    == 1  OR  the divergence is explained and separately certified
  DECODA error is not materially worse than the authoritative quantiser's own
  error against F64, i.e. Decoda does not add error to a projection that was
  already inside the engine's accepted tolerance
```

The last clause is the honest form of the goal. The engine already tolerates the
authoritative quantiser's approximation error; Decoda must fit inside that budget,
not merely be "small in absolute terms".

## 3. What this gate does NOT establish

```text
DECODA_PRODUCT_WIRED              = 0
DECODA_CALLSITES_IN_DEEP2         = 0
LIVE_TOKEN_COUNT                  = 0
ROUTE_PROVEN                      = 0
LIVE_DEEP2_FULL_TOKEN_PATH        = NOT_CERTIFIED
```

An oracle PASS authorises *writing* one callsite. It does not constitute
integration. Integration is step 5 of the tranche order and requires a complete
live token path with route counters proving which implementation executed.

## 4. Reverse-cursor discipline for this gate

When the oracle fails, the first question is which of the two sides moved, not
which number is larger. Reporting "Decoda error is large" without establishing
that the F64 reference and the authoritative side agree first would be the same
defect as comparing incomparable checkpoints — which is exactly what
`deep2.gemma3_gpu_divergence_at_projection` already retracted once.

Required order on failure:

```text
1  FINITE on all three sides           (else the comparison is meaningless)
2  AUTHORITATIVE_GEMV_VS_F64 small?    (else the oracle or the reference is wrong)
3  DECODA_BOUND_HONOUST?               (the bound is the claim under test)
4  only then: elementwise delta location, first divergent element index
```

## 5. Known open question that this gate cannot settle alone

Decoda encodes dense F32; Deep2 holds packed GGML. Two ways to close the domain
gap, with different trust properties:

```text
OPTION A  dequantise via QuantKernelRegistry::GetDequant, then encode
          -> the authoritative quantiser is upstream of Decoda; comparing the two
             measures the ENCODER on top of a quantiser whose error is already
             measured. Cheapest, and the error attribution is clean.

OPTION B  teach Decoda to read packed blocks directly
          -> removes the dequant boundary but requires Decoda to reproduce the
             quantiser's rounding exactly, or the comparison is between two
             different weight matrices rather than two encoders of one.
```

Option A is the correct next step. It is also the only one whose failure modes
are attributable: under A, a large Decoda error is Decoda's; under B, it is
ambiguous between the quantiser and the encoder.
