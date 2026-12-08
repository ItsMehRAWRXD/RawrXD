# Lane C — Semantic/functional evaluation (GGUF backend) + Lane B isolation

Date: 2026-12-04
HEAD: 0c903de5bf

## CRITICAL ISOLATION
- `rawr-reap runtime <gguf> --target 1B/1 --prompt ... --max-tokens N` WORKS end-to-end
  on the AMD Radeon AI PRO R9700 (GPU_SINGLE, DUAL_SOVEREIGN). Prefill ~3.9s, load ~6.7s,
  generation_completed=true, status=PASS.
- The HANG is SPECIFIC to the package (`reapself forward`) mixed-codec device path,
  NOT core inference. The GGUF forward backend is healthy.
- => Lane C semantic evaluation can proceed on the GGUF backend; Lane B package
  device forward is the isolated remaining blocker.

## Functional generation (identical prompt "The capital of France is", max_tokens=5)
| Artifact | tensor bytes | generated_tokens | output |
|----------|--------------|------------------|--------|
| BF16 original | 2,200,096,768 | 5 | "édie Medicsulen règ" |
| adaptive 1139MB (Q8_0=130) | 1,137,397,760 | 5 | " also highly regarded for its" |
| adaptive 750MB (Q5_K=115) | 748,273,664 | 5 | " odby+'INCTroit Luther" |
| adaptive 629MB (Q4_K=106) | 627,494,912 | 5 | "avascript Matchyp embedět" |
- All status=PASS, generation_completed=true, source_immutable=true, writer_invoked=false.
- The 1139MB (highest-precision) produced the most coherent English continuation.

## Caveats (do NOT overclaim)
- Generation is STOCHASTIC (outputs differ run-to-run); receipt TOP_K=1 but sampling
  is not fixed-seed greedy. Rigorous token-agreement / perplexity / KL / logit-cosine
  require: (a) fixed-seed greedy (--temperature 0), and (b) logit/NLL exposure, which
  the runtime receipt does NOT currently emit.
- Weight-space RMSE (adaptive frontier) is NOT semantic quality. Functional generation
  PASS != semantic retention certification.
- These are functional + coherence observations, not a certified quality frontier.

## Not PASS
- SEMANTIC_QUALITY metrics (perplexity/KL/logit-cosine/top-k agreement): not measured
  (no logit/NLL in receipt; stochastic sampling).
- PACKAGE_DIRECT_FIRST_TOKEN: blocked (package device path hang).
- DIRECT_ADAPTIVE_PACKAGING: not implemented.

## Deterministic greedy frontier (--temperature 0 --top-k 1, max_tokens=8)
Greedy decoding IS deterministic (BF16 reproduced identically across two runs).
| Artifact | greedy output | coherence |
|----------|---------------|-----------|
| BF16 original | " zastgeb passingdziałeesbahuwe kwiet" | gibberish |
| adaptive 1139MB (Q8_0=130) | " a city that is a world-ren" | COHERENT |
| adaptive 750MB (Q5_K=115) | " techniessagemulticolongodb (\\<ischof Collegamentihely" | gibberish |
| adaptive 629MB (Q4_K=106) | " techniódigoereamulticolongodbereaídaők" | gibberish |

### Key reproducible observations
- The 1139MB adaptive (highest precision, Q8_0-heavy) is the ONLY artifact producing
  coherent English; BF16 original produces GIBBERISH under greedy. This is backwards
  from naive expectation and warrants investigation (possible BF16 runtime tensor-path
  issue, or Q8_0 quantization masking a numerical problem). Reproducible across runs.
- A quality CLIFF exists between 1139MB (coherent) and 750MB (gibberish): the more
  aggressive Q5_K/Q4_K budgets lose coherence for this prompt.
- This is greedy-coherence evidence, NOT perplexity/KL/logit-cosine certification.
- The BF16-gibberish result is a potential correctness concern in the BF16 runtime path
  that should be root-caused before any "adaptive preserves BF16 quality" claim.