# Standalone REAPSELF bottleneck — reverse-engineered (~30 min/token)

Date: 2026-12-06  Branch: codex/nc-vulkan-certification
Symptom: ~70 s/layer x 22 = ~26 min/token; attention ~0 ms; few large records.

MECHANISM (per Entropy record, ~9/layer):
  SubmitEntropyAsync (vulkan_compute.cpp:11381) + CompleteEntropyTicketToLease (11599):
    1. createBuffer device-local enc/dec when grown (vkCreateBuffer+vkAllocateMemory)
    2. ctx.decWords = 0 (line 11624) => dec buffer REMADE EVERY BLOCK
       (dec DeviceBuf is std::move'd into the lease at 11622, context loses it)
    3. UploadVector(enc) (11408)
    4. vkAllocateDescriptorSets (11417) + vkAllocateCommandBuffers (11437) PER BLOCK
    5. record + submit
    6. BLOCKING vkWaitForFences (11613) => CPU idles until that block's GPU decode
  => ~9 sequential blocks x (alloc + upload + desc/cmd alloc + dispatch + blocking
     fence wait) ~= 7.8 s each = 70 s/layer. No batching, no overlap, per-block
     device-allocation churn.

DOMINANT COSTS:
  - Synchronous per-block fence wait (no pipelining/overlap)
  - Per-block dec-buffer recreation (device vkAllocateMemory churn)
  - Per-block descriptor/command-buffer allocation

FIX DIRECTION (089-092, no global serialization):
  - Persistent dec staging buffer reused across blocks (remove decWords=0 reset;
    copy to a pooled lease buffer instead of move-and-recreate)
  - Batch submit (SubmitEntropyLeaseBatch) + single fence wait
  - Overlap layer N+1 reconstruction with layer N GPU execution
  - Bounded buffer pool to cap RAM/VRAM
