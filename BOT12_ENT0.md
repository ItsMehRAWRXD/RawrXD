# BOT12 — entropy_attempts=0 explained (tested ranges are non-Entropy)

Date: 2026-12-06  Branch: codex/nc-vulkan-certification
Exe: 2DB59806 (per-record dispatch)

MEASURED: entropy_attempts=0, entropy_completions=0, entropy_fallbacks=0
  (regex on raw log), even with per-record dispatch active (ok_mixed_perrecord).

EXPLANATION: the TESTED early-layer weight ranges (off=94758272 1.8MB,
  off=81417600 6.2MB, off=98362752 225KB) contain NO Entropy records
  (they are Raw/LZ/RLE). Per-record dispatch correctly routes them to CPU
  (nothing to GPU-decode). The 558 Entropy records are elsewhere in the package.

=> The ~70s/layer is CPU LZ/RLE decode of non-Entropy early-layer weights,
   NOT entropy decode. The GPU entropy path is correct but not exercised by
   these ranges.

NEXT: accelerate the CPU LZ/RLE decoder (or add a GPU LZ/RLE decoder) for the
  non-Entropy early-layer weights; the entropy path is already correct.
