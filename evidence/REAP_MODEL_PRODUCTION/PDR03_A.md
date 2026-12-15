# PDR03-A — Exact negative-lease return site (measured)

Date: 2026-12-04
HEAD: d644e64ef2

## Executable identity
build-n02/bin-msvc/rawr-reap.exe rebuilt 2026-12-04 (after PDR01/PDR02 commit);
contains PKG_ASSEMBLE + PKG_DRT + PKG_CB instrumentation. Confirmed fresh.

## Measured trace (TinyLlama .reapsc, --tokens 2, RAWRXD_PKG_TRACE=1, 20s)
  [PKG_READDEV] off=117441920 n=2359296 lease=-1 ok=0
  [PKG_READDEV] off=114787712 n=294912  lease=-1 ok=0
  [PKG_DRT] off=119801216 n=430080  why=ok gpuDecAsync=1 gpuUpload=0
  [PKG_DRT] off=115082624 n=2359296 why=ok gpuDecAsync=1 gpuUpload=0
  (NO [PKG_CB] lines, NO [PKG_ASSEMBLE] lines)

## Exact return-site identification
- NO [PKG_CB] => the deviceAssembler callback (Deep2Engine.cpp:15202) is NEVER
  invoked. pickBackend()/AssembleDeviceBuffer/ElasticResidency are NOT the
  failing contract for these calls.
- assembleRangeDevice (ReapSelfContainedCodec.hpp:1585):
    if (!decodeRangeToDevice(...)) return false;   // <-- contiguous ReadDevice fails HERE
    if (spans.empty()) return bytes == 0;          // (or here, if ok-but-empty)
    leaseOut = fn(...);                             // never reached
- The contiguous ReadDevice calls (117441920/114787712) fail inside
  decodeRangeToDevice BEFORE producing spans => `items_empty` (no package
  record's logical range intersects the requested contiguous [off,off+n)).
- The DRT `why=ok` calls (119801216/115082624) are a DIFFERENT (segmented /
  ReadDeviceSpans) path that succeeds; they do not use the contiguous assembly
  callback.

MEASURED_ROOT_CAUSE: contiguous logical-range -> package-record intersection
fails (items_empty) for the ReadDevice contiguous-assembly path; the device
assembler callback is never reached. NOT entropy decode, NOT pickBackend, NOT
AssembleDeviceBuffer, NOT ElasticResidency.

## Implication for PDR04
The fix belongs in the contiguous range resolution / record catalog used by
decodeRangeToDevice for the ReadDevice path (logical-offset mapping), NOT in the
device assembler or residency. PDR03-B device-range fixture must reproduce the
items_empty case with the real production path and confirm the corrected
logical-offset intersection yields byte-exact spans.

## Not yet done
- PDR03-B fixture, PDR04 fix, PDR05-08. Do not claim a fix.

PDR03_A_EXACT_RETURN_SITE=decodeRangeToDevice items_empty (contiguous ReadDevice); callback NOT invoked
DEVICE_ASSEMBLER_CALLBACK_BOUND=NOT_INVOKED_FOR_FAILING_CALLS
SELECTED_BACKEND=n/a (callback not reached)
ASSEMBLE_DEVICE_BUFFER_ENTERED=NO
ROOT_CAUSE_FIX=PENDING