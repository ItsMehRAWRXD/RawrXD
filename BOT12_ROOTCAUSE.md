# BOT12 ROOT CAUSE — mixedCodec path CPU-decodes Entropy records

Date: 2026-12-06  Branch: codex/nc-vulkan-certification
Source: ReapSelfContainedCodec.hpp decodeRangeToDevice

MECHANISM:
  decodeRangeToDevice (line ~1554-1660):
    if (r.enc != Enc::Entropy) mixedCodec = true;   (line 1583)
    if (mixedCodec) {                                (line 1597)
        for each item: decodeInto(item.index, ...)   (line 1613)  <-- CPU DECODE
        gpuUpload_(assembled)                        (line 1622)
    } else {
        decodeIntoDevice(item.index) -> gpuDecoderAsync_  (GPU entropy)
    }
  Package has Raw=145 scattered among Entropy=558.
  => Most tensor ranges include >=1 Raw record => mixedCodec=true =>
     ALL records (incl. Entropy) decoded via CPU decodeInto => entropy_attempts=0.
  => ~70s/layer = CPU entropy decode of mixed ranges.

FIX: in the mixedCodec branch, for Entropy items use decodeIntoDevice (GPU async)
  instead of decodeInto (CPU); keep CPU decodeInto only for non-Entropy items.
  This exercises GPU entropy decode for the 558 Entropy records even in mixed ranges.
