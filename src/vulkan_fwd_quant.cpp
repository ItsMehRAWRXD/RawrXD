// vulkan_fwd_quant.cpp — packed quant GEMV (stream slots or pin-resident)
#ifdef _WIN32
#include <windows.h>
#endif
#include "vulkan_compute.h"
#if RAWR_VULKAN_AVAILABLE
#include <cstdlib>
#include <cstdio>

namespace CPUInference {

bool VulkanCompute::DispatchGemvQuant(int ggmlType, const void* packed, size_t bytes,
                                      DeviceBuf& in, DeviceBuf& out,
                                      uint32_t rows, uint32_t cols,
                                      uint64_t pinKey) {
    VkPipeline pipe = nullptr; uint64_t* ops = nullptr;
    if (!SelectPackedPipe(ggmlType, pipe, ops) || !in.buffer || !out.buffer ||
        !bytes) {
        fprintf(stderr, "GEMVQ_FAIL why=select_or_buf type=%d sel=%d in=%p out=%p bytes=%zu\n", ggmlType, (int)(pipe!=nullptr), (void*)in.buffer, (void*)out.buffer, bytes);
        return false; }
    /* Pin-hit may omit host packed (HOST_BYTES_FOR_HIT=0).
     * K2-GEN-006: DualStick PinExpert uploads expert weights into the pin
     * cache via EnsurePinnedPackedWeight regardless of DEEP2_WEIGHT_PIN, and
     * on a bundle hit passes packed=nullptr. Honour a resident pin hit in
     * unpinned (stream) mode too instead of failing nopacked_nopin. */
    const bool pinHit = pinKey && HasPinnedGemvWeight(pinKey, bytes, rows, cols);
    if (!packed && !pinHit)
        { fprintf(stderr, "GEMVQ_FAIL why=nopacked_nopin type=%d bytes=%zu rows=%u cols=%u pin=%llx\n", ggmlType, bytes, rows, cols, (unsigned long long)pinKey); return false; }
    ++gemv_attempts_;
    VkBuffer wbuf = nullptr;
    if (WantWeightPin() || (!packed && pinHit)) {
        uint64_t key = pinKey;
        if (!key && packed)
            key = (uint64_t)WeightContentFingerprint(packed, bytes) ^
                  ((uint64_t)rows * 0x100000001b3ull) ^
                  ((uint64_t)cols * 0xcbf29ce484222325ull) ^
                  ((uint64_t)bytes * 0x9e3779b97f4a7c15ull);
        if (!EnsurePinnedPackedWeight(packed, bytes, rows, cols, wbuf, key))
            { fprintf(stderr, "GEMVQ_FAIL why=ensure_pin type=%d bytes=%zu rows=%u cols=%u pin=%llx\n", ggmlType, bytes, rows, cols, (unsigned long long)pinKey); return false; }
    } else {
        if (!packed) { fprintf(stderr, "GEMVQ_FAIL why=nopacked type=%d bytes=%zu rows=%u cols=%u slot=%zu active=%d fused=%d\n", ggmlType, bytes, rows, cols, (size_t)ww_slot_bytes_, (int)ww_active_, (int)(fused_cmd_!=nullptr)); return false; }
        if (!ww_active_ || bytes > ww_slot_bytes_) {
            size_t budget =
                ww_budget_bytes_ ? ww_budget_bytes_ : ((size_t)512 << 20);
            uint32_t nSlots = ww_slot_count_ ? ww_slot_count_ : 8;
            size_t slotB = bytes > ww_slot_bytes_ ? bytes
                           : (ww_slot_bytes_ ? ww_slot_bytes_ : bytes);
            if (!EnsureWeightWindow(slotB, nSlots, budget)) { fprintf(stderr, "GEMVQ_FAIL why=ensure_window type=%d bytes=%zu rows=%u cols=%u slot=%zu active=%d fused=%d\n", ggmlType, bytes, rows, cols, (size_t)ww_slot_bytes_, (int)ww_active_, (int)(fused_cmd_!=nullptr)); return false; }
        }
        if (!StreamWeightToSlot(packed, bytes, wbuf)) { fprintf(stderr, "GEMVQ_FAIL why=stream_slot type=%d bytes=%zu rows=%u cols=%u slot=%zu active=%d fused=%d\n", ggmlType, bytes, rows, cols, (size_t)ww_slot_bytes_, (int)ww_active_, (int)(fused_cmd_!=nullptr)); return false; }
    }
    size_t range = (bytes + 3u) & ~size_t(3);
    if (!WantWeightPin() && !(!packed && pinHit) && ww_slot_bytes_ && range > ww_slot_bytes_)
        range = ww_slot_bytes_;
    if (!BindGemvStorage(wbuf, range, in.buffer, (size_t)cols * 4, out.buffer,
                         (size_t)rows * 4, pipe, rows, cols,
                         (rows + 63u) / 64u))
        { fprintf(stderr, "GEMVQ_FAIL why=bind_storage type=%d bytes=%zu rows=%u cols=%u pin=%llx\n", ggmlType, bytes, rows, cols, (unsigned long long)pinKey); return false; }
    if (ops) ++(*ops);
    ++gemv_success_;
    return true;
}

} // namespace CPUInference
#endif
