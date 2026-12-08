# BOT12 ZA10 — codec histogram (root cause narrowing)

Date: 2026-12-06  Branch: codex/nc-vulkan-certification
Exe: rawr-reap.exe (with [REAPSELF_CODEC] histogram)

MEASURED codec distribution (751 records):
  Raw=145  Entropy=558  Rle=1  Lz=47  (Zero/Constant/Repeat/Dictionary/Delta/Bitpack=0)
  => 74% of records ARE Entropy-coded.

BUT entropy_attempts=0 (GPU async decoder NOT invoked) while unique_decodes increments.
  PKG_DRT shows decodeRangeToDevice "why=ok gpuDecAsync=1 gpuUpload=1".

CONCLUSION: the package IS Entropy-coded, yet decodeIntoDevice does NOT call
  gpuDecoderAsync_ (SubmitEntropyAsync) for these records. The device path
  returns spans without GPU-decoding the Entropy records -> falls to CPU
  decodeIntoUncached. THIS is the defect to repair (device path not invoking
  the GPU entropy decoder for Entropy records).
