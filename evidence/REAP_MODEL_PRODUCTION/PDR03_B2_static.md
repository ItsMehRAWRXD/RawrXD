# PDR03-B2 — Lane B device-range differential (static path analysis)

Date: 2026-12-04
HEAD: aa4823f72f

## Confirmed call wiring (source)
- `PackagePhysicalBackend::ReadDevice(off,n,lease)` (contiguous)
  -> `reader_.assembleRangeDevice(off,n,deviceAssembler_,lease)`
  -> `decodeRangeToDevice(off,n,spans)`            [ReapSelfContainedCodec.hpp:1608]
- `PackagePhysicalBackend::ReadDeviceSpans(off,n,spans)` (segmented)
  -> `reader_.decodeRangeToDevice(off,n,spans)`     [direct]

Both eventually run `decodeRangeToDevice`. The ONLY early `return false` in
`decodeRangeToDevice` that emits NO `[PKG_DRT]` trace is:
    ReapSelfContainedCodec.hpp:1517  if (!readRecord(i, r)) return false;
Every other failure path emits a trace:
    - no_decoder_or_oversize (1504), items_empty+catMin/catMax/cov (1532),
      decode_into_device_fail (1591), or ok (1594).

## Match to measured PDR03-A trace
Failing contiguous tensors (off=117441920 n=2359296; off=114787712 n=294912):
  [PKG_READDEV] ... lease=-1 ok=0   (NO [PKG_DRT] line)
=> decodeRangeToDevice returned false at line 1517 (readRecord failure) for the
   first record examined at those offsets. It did NOT reach items_empty, so this
   is NOT a simple logical-range gap; it is a record-directory read failure for
   the record(s) selected by lower_bound at those offsets.
Succeeding segmented tensors (off=119801216; off=115082624): [PKG_DRT] why=ok.

## Narrowed root cause (evidence-bounded)
EXACT_ROOT_CAUSE=NARROWED to readRecord() failure at ReapSelfContainedCodec.hpp:1517
for the records covering offsets 114787712 / 117441920, on the contiguous path.
NOT entropy decode, NOT pickBackend, NOT AssembleDeviceBuffer, NOT a coordinate
mismatch (both paths use wt.fileOffset), NOT gpuUpload_ (that path traces ok/fail).

## Required next step (PDR03-B2 executable fixture)
Build rawr-reap with package + RAWRXD_PKG_TRACE=1 and run the EXACT previously
failing package identity over the four ranges
  A off=114787712 n=294912
  B off=115082624 n=2359296
  C off=117441920 n=2359296
  D off=119801216 n=430080
through readLogicalRange / ReadDeviceSpans / ReadDevice, dumping for each:
  catalog intersections (lower_bound index, recordCount_, record logicalOffset/
  decodedBytes/enc), readRecord() return code, and device-eligibility.
Then apply ONLY the demonstrated correction (repair record-directory coverage/
read for the affected records, or the enumeration that skips them). Do NOT apply
speculative offset adjustments. Preserve byte-exact reconstruction.

STATUS=PDR03_B2_STATIC_PATH_NARROWED (readRecord@1517 silent-fail on contiguous path)
ROOT_CAUSE_FIX=PENDING (executable differential fixture required to confirm a/b/c)