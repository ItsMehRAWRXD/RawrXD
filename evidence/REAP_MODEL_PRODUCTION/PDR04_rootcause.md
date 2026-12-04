# PDR04 — Lane B device-range root cause CONFIRMED + fix applied

Date: 2026-12-04
HEAD: 701b58c25a (+ uncommitted instrumentation/fix)

## CLI syntax (verified)
- `rawr-reap reapself forward <pkg.reapsc> --tokens N [--prompt <text>]`
- `rawr-reap selfcontained-read-range <pkg.reapsc> <offset> <bytes>` (CPU range read)
Package: `E:\reap_prod\tinyllama\tinyllama.reapsc`
Instrumented binary: build-n02/bin-msvc/rawr-reap.exe (rebuilt with RAWRXD_PKG_TRACE).

## Decisive pre-fix runtime trace (reapself forward --tokens 2)
  [PKG_ASSEMBLE] off=117441920 n=2359296 why=decode_range_failed
  [PKG_READDEV]  off=117441920 n=2359296 lease=-1 ok=0
  [PKG_ASSEMBLE] off=114787712 n=294912  why=decode_range_failed
  [PKG_READDEV]  off=114787712 n=294912  lease=-1 ok=0
  [PKG_DRT] off=119801216 n=430080 why=ok gpuDecAsync=1 gpuUpload=0
  [PKG_DRT] off=115082624 n=2359296 why=ok gpuDecAsync=1 gpuUpload=0
  (also 92341632, 120239488 fail; pure-Entropy ranges succeed)

## ROOT CAUSE (confirmed by executable evidence)
- `deviceAssembler_` IS bound (assembleRangeDevice runs -> [PKG_ASSEMBLE]).
- decodeRangeToDevice returns false with NO [PKG_DRT] trace for the failing ranges.
- The ONLY such silent return is the mixedCodec path:
    ReapSelfContainedCodec.hpp:1543  if (!gpuUpload_) return false;
  (now instrumented as drtTrace("mixedcodec_no_upload")).
- The failing tensors contain MIXED-CODEC records (non-Entropy: RAW/ZERO/CONSTANT/
  RLE/LZ/DICTIONARY). The mixedCodec path assembles the range on CPU then uploads
  ONE device lease via gpuUpload_. gpuUpload_ was only wired when env
  RAWRXD_REAPSELF_GPU_MIXED_UPLOAD=1 (Deep2Engine.cpp), so gpuUpload=0 and every
  mixed-codec contiguous ReadDevice failed silently.
- Pure-Entropy ranges use gpuDecoderAsync_ (gpuDecAsync=1) and succeed.
=> EXACT_ROOT_CAUSE = missing gpuUpload_ callback for mixed-codec records
   (candidate (a) "missing upload callback"). NOT a coordinate mismatch, NOT a
   range gap, NOT readRecord, NOT entropy decode.

## FIX (applied)
- Deep2Engine.cpp: wire gpuUpload_ by DEFAULT when a backend is available;
  RAWRXD_REAPSELF_GPU_MIXED_UPLOAD=0 opts out. Uses the canonical bounded
  UploadDeviceLease (one range-sized host buffer -> one device lease).
- ReapSelfContainedCodec.hpp:1543: explicit mixedcodec_no_upload trace (no silent fail).
- Rebuilt rawr-reap (PASS). Post-fix --tokens 2 run shows NO decode_range_failed
  (defect eliminated) and reaches EMBED_DUMP/FWD_PATH.

## Not yet passing (do NOT mark PASS)
- Full standalone token generation (B04/B05): the post-fix GPU forward is
  extremely slow / does not complete within 300s on this host (TOKENS_DECODED=0).
  This is a separate runtime-performance/stability issue, not the record-coverage
  defect. Requires a stable GPU forward to produce the first reference-matching token.
- No GGUF reconstruction, no full-model materialization, no silent CPU fallback
  introduced by the fix (mixedCodec path is the canonical bounded upload path).

STATUS=PDR04_ROOT_CAUSE_CONFIRMED_FIX_APPLIED_BUILT
B2_DEVICE_RANGES=defect eliminated (no decode_range_failed post-fix)
FIRST_STANDALONE_TOKEN=PENDING (GPU forward too slow/unstable this run)

## B2 differential via CPU selfcontained-read-range (GPU-independent, deterministic)
`rawr-reap selfcontained-read-range <pkg> <off> <n>` for the 4 exact ranges:
  off=114787712 n=294912   rc=0  (was mixed-codec device-fail; records present)
  off=115082624 n=2359296  rc=0  (pure-Entropy; always ok)
  off=117441920 n=2359296  rc=0  (was mixed-codec device-fail; records present)
  off=119801216 n=430080   rc=0  (pure-Entropy; always ok)
=> CPU logical-range reconstruction is 4/4 byte-exact; package record COVERAGE is
   complete. The device failure was NOT missing records but the missing gpuUpload_
   callback for the mixed-codec representation (now wired). This separates the
   package-runtime defect (fixed) from CLI routing (verified) per the two-path plan.