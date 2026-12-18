# REAPSELF first-token stage divergence receipt

This receipt records the deterministic comparison performed against the exact
Gemma fixture and the package-only runtime. It is intentionally fail-closed:
the result identifies a correctness defect and does not certify parity.

## Provenance

- Reference GGUF: `F:\rawrxd\gemma3-1b-Q2_K.gguf`
- Candidate package: `E:\reap_build\gate04\gemma3.lossless.reapsc`
- Executable: `E:\rb\co4\bin-msvc\Release\rawr-reap.exe`
- Prompt: `Hello`
- Generation: one token, greedy, temperature 0, top-p 1, top-k 1
- Comparator: `tools/compare_stage_dumps.ps1`
- Tolerance: `1e-5`
- Run identity: `QK03-2026-12-14`
- Reference executable SHA-256: `5302560C3B3C2A5E413C3A96EE97AD650A561973D023D8019209FA203E84E997`
- Candidate executable SHA-256: `5302560C3B3C2A5E413C3A96EE97AD650A561973D023D8019209FA203E84E997`

## Result

| Stage | First divergent element | Max absolute delta | RMSE | Nonfinite pairs |
| --- | ---: | ---: | ---: | ---: |
| `PROMPT_EMBED` | none | 0 | 0 | 0 |
| `ATTN_NORM_0` | none | 0 | 0 | 0 |
| `Q_PRE_ROPE_0` | 0 | 105.49263763427734 | 18.71325251120055 | 0 |
| `K_PRE_ROPE_0` | 0 | 95.21039104461670 | 30.12229826161884 | 0 |
| `V_0` | none | 0.00000667572021484375 | 0.000001614313650751832 | 0 |
| `Q_POST_ROPE_0` | 0 | 57.66631079372019 | 8.483416912403761 | 0 |
| `K_POST_ROPE_0` | 0 | 41.14770664274693 | 10.41420336889103 | 0 |
| `ATTN_PRE_O_0` | none | 0.00000667572021484375 | 0.000001614313650751832 | 0 |

**First divergent stage:** `Q_PRE_ROPE_0`.

The package trace additionally reports a large `ATTN_OUT` magnitude during the
same first-token run. That is a downstream symptom and is not treated as the
causal boundary by this receipt.

## Disposition

`DIVERGENCE_FOUND` — correctness remains open. No token-count milestone is
promoted by this receipt. The next implementation must inspect the Q/K
projection path and reproduce parity at `Q_PRE_ROPE_0` before claiming a fix.

The comparator now rejects negative, NaN, infinite, or empty tolerances and
persists an `INPUT_REJECTED` JSON receipt for malformed or ambiguous input.

## QK04–QK06 descriptor audit

The dependency-free GGUF audit matched both layer-0 projection descriptors:

- Q: dimensions `[1152, 1024]`, type `2`, absolute offset `337332576`
- K: dimensions `[1152, 256]`, type `2`, absolute offset `336654176`
- GGUF data start: `15785312`
- Reference and reconstructed SHA-256: `ADBD048B1738782BC13819C08C3A14F7FBE9633B13E84D04DE96B57E106C6E08`

Descriptor identity is therefore not the demonstrated cause of the Q/K
projection divergence. Weight-byte/dequantization and projection arithmetic
remain open for the next milestone.

The follow-up Q4_0 payload audit also matched the raw bytes exactly:

- Q: 36,864 blocks, 663,552 bytes,
  `7D58BA5F0D889F69E3208DB24AD2D429C0E74ABD398B914FD00D99CCAC087763`
- K: 9,216 blocks, 165,888 bytes,
  `D9F77B6CCC601A14C243E629144C462813C930A411F42632E26953C923395759`

This rules out Q/K package payload corruption and shifts the remaining
investigation to dequantization or projection execution.

## QK10 scalar dequantization audit

An independent scalar Q4_0 decoder validated the canonical nibble ordering
(lower 16 nibbles followed by upper 16) and FP16 scale conversion across all
layer-0 Q/K blocks. The decoded-value hashes matched for both artifacts:

- Q decoded values: 1,179,648,
  `FB64BD37F92ED05416BEE3147CAA30A0B90B6B0B04651AB4B67179FDCA7BD2AC`
- K decoded values: 294,912,
  `CAA7EA15376D480F1CA0F4E6698D196863B5F53677F4204A5C11D5D0A7126ACC`

`DEQUANTIZATION_MATCH` — the remaining divergence is now localized to the
runtime tensor binding, activation layout, or projection arithmetic path.
