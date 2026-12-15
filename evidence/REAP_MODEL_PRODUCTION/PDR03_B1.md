# PDR03-B1 — Catalog coverage / coordinate contract (measured)

Date: 2026-12-04
HEAD: 8f05f51305

## Coordinate contract (confirmed)
Both device paths use the SAME offset source:
- Deep2Engine_GpuForward.cpp:1141  ReadDevice(wt.fileOffset, wt.sizeBytes, lease)      [contiguous]
- Deep2Engine_GpuForward.cpp:1126  ReadDeviceSpans(wt.fileOffset, wt.sizeBytes, spans) [segmented]
=> NO coordinate-space mismatch between contiguous and segmented paths. Both pass
   wt.fileOffset (GGUF data-section offset). recordOrder_ IS sorted by logicalOffset
   (ReapSelfContainedCodec.hpp:821) so lower_bound is valid.

## Measured (run4, TinyLlama .reapsc)
  [PKG_READDEV] off=117441920 n=2359296 lease=-1 ok=0   (no [PKG_DRT] line)
  [PKG_READDEV] off=114787712 n=294912  lease=-1 ok=0   (no [PKG_DRT] line)
  [PKG_DRT] off=119801216 n=430080  why=ok gpuDecAsync=1 gpuUpload=0
  [PKG_DRT] off=115082624 n=2359296 why=ok gpuDecAsync=1 gpuUpload=0

## Interpretation (evidence-bounded)
- The two FAILING contiguous tensors (wt.fileOffset 114787712, 117441920) produce
  NO decodeRangeToDevice trace, while two ADJACENT segmented tensors succeed.
- Since coordinate space is identical and the index is sorted, the failing tensors
  have NO device-eligible package records at their fileOffset. The most probable
  contract is a RECORD-COVERAGE / CODEC gap (PDR04-C): those tensors' payloads are
  not present as device-decodable records in the package catalog (e.g. stored via a
  representation the device path does not enumerate), NOT a coordinate mismatch and
  NOT an interval-lookup bug.
- gpuUpload_=0 means any non-entropy record also cannot use the mixedCodec upload
  path (`if(!gpuUpload_) return false`).

## Not confirmed (do NOT apply speculative fix)
- Whether items_empty is due to (a) genuinely absent records, (b) codec filtering,
  or (c) a record-representation the device path skips. The PDR03-B2 differential
  fixture (readLogicalRange vs ReadDeviceSpans vs ReadDevice on the SAME 4 ranges,
  dumping catalog intersections + codec + device-eligibility) is required to decide.
- Per directive: no arbitrary offset adjustment applied.

PDR03_B1_COORDINATE=PASS (both paths use wt.fileOffset; index sorted)
EXACT_ROOT_CAUSE=NARROWED (device-eligible record coverage/codec gap for tensors @114787712/117441920)
ROOT_CAUSE_FIX=PENDING (PDR03-B2 differential fixture to confirm a/b/c, then PDR04)