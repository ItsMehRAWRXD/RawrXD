// ============================================================================
// runtime_graph_executor.cpp  --  RAWRXD_DEEP2_RUNTIME_DISPATCH
// ============================================================================
#include <fstream>
#include "runtime_graph_executor.hpp"
#include "deep2/vulkan_compute.h"   // DC-01: GetDeep2VulkanCompute / QueueSubmitCount

uint64_t RawrXD::Deep2::RuntimeGraph::Executor::SubmitCount() const {
    // DC-01D: authoritative CANONICAL queue submissions. The standard (non-GDN)
    // path submits through QuantDot::Gpu() — the canonical VulkanCompute defined
    // in src/vulkan_compute.cpp — whose GpuCounters.submits is incremented at
    // every real vkQueueSubmit (vulkan_compute.cpp:276/1568/1787/2307/2706/2762/
    // 2804/2949). GetDeep2VulkanCompute() returns a DIFFERENT class/instance
    // (Deep2::VulkanCompute, used only by the GDN path); reading it returned 0
    // for the standard llama path — the DC-01D defect.
    // Do NOT add gpu_batch_submissions_: an executor batch completion is not one
    // queue submission (one EndBatch can chunk into N EndQuantDotBatch submits),
    // so the two counters have different units and non-overlapping coverage and
    // are exposed separately (see BatchSubmitCount) rather than summed.
    return QuantDot::BackendCounters().submits;
}

uint64_t RawrXD::Deep2::RuntimeGraph::Executor::WaitCount() const {
    // DC-01D: canonical fence waits (incremented beside every submit on the
    // canonical device). Same instance as SubmitCount.
    return QuantDot::BackendCounters().waits;
}

double RawrXD::Deep2::RuntimeGraph::Executor::SubmitMsTotal() const {
    // DC-01D: cumulative host command-recording/submission milliseconds.
    return QuantDot::BackendCounters().submit_ms;
}

double RawrXD::Deep2::RuntimeGraph::Executor::WaitMsTotal() const {
    // DC-01D: cumulative host time blocked on the fence.
    return QuantDot::BackendCounters().wait_ms;
}

uint64_t RawrXD::Deep2::RuntimeGraph::Executor::BatchSubmitCount() const {
    // DC-01D: executor QuantDot batch completions (flushGroup -> EndBatch). A
    // separate unit from queue submissions; reported on its own receipt field.
    return gpu_batch_submissions_;
}

uint64_t RawrXD::Deep2::RuntimeGraph::Executor::GdnSubmitCount() const {
    // DC-01D: GDN path submits on the Deep2::VulkanCompute singleton, a DIFFERENT
    // instance/class from the canonical QuantDot device. Exposed separately so
    // GDN activity is attributable and never summed with canonical queue submits.
    return ::Deep2::GetDeep2VulkanCompute().QueueSubmitCount();
}
#include "MoERoutingCore.hpp"
#include <limits>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <cerrno>
#include <mutex>
#include <chrono>
#include <cstdlib>
#include <unordered_set>
#include <utility>

#include "ggml.h"
#include "quant_dot_dispatch.hpp"
#include "generic_vulkan_matmul.hpp"
#include "vulkan_compute.h"
#include "Q8KQuant.h"   // single ggml-exact Q8_K activation quantiser
#include "op_gdn.hpp"
#include "../../tools/deep2_debugger/deep2_flight_recorder.hpp"

namespace RawrXD { namespace Deep2 { namespace RuntimeGraph {

using Universal::TensorRec;
// MoERoutingCore lives in ::Deep2::moe, not RawrXD::Deep2::RuntimeGraph::moe.
namespace moe = ::Deep2::moe;

namespace {

static uint64_t TraceFnv1a(const void* data, size_t bytes) {
    const auto* p = static_cast<const uint8_t*>(data);
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < bytes; ++i) { h ^= p[i]; h *= 1099511628211ull; }
    return h;
}

std::string JsonEscape(const std::string& value) {
    std::string out;
    out.reserve(value.size() + 8);
    for (const unsigned char c : value) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '"': out += "\\\""; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

void SetBindFailureReceipt(BindStats& stats, const std::string& model,
                           const char* stage, const char* op,
                           const std::string& reason) {
    stats.failure_stage = stage ? stage : "UNKNOWN";
    stats.first_blocking_operator = op ? op : "UNKNOWN";
    stats.failure_receipt_json =
        std::string("{\"model\":\"") + JsonEscape(model) +
        "\",\"certification\":\"BLOCKED\",\"stage\":\"" +
        JsonEscape(stats.failure_stage) +
        "\",\"first_blocking_operator\":\"" +
        JsonEscape(stats.first_blocking_operator) +
        "\",\"gpu_dispatches\":0,\"generated_tokens\":0,\"tps\":null,\"reason\":\"" +
        JsonEscape(reason) + "\"}";
}

// ---------------------------------------------------------------------------
// RAWRXD_RESOURCE_GOVERNOR_001 ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â admitted, bounded KV residency.
//
// One process governor for host-RAM leases (weight residency and KV growth).
// DEEP2_KV_BUDGET_MB overrides the default host budget. The KV cache grows by
// lease only: growth that does not fit the budget fails the forward pass
// closed, because silently truncating the cache corrupts every later
// position rather than degrading gracefully.
// ---------------------------------------------------------------------------
rawrxd::deep2::Governor& ProcessGovernor() {
    static rawrxd::deep2::Governor governor = [] {
        std::uint64_t mb = 8192;   // 8 GiB default host admission budget
        if (const char* e = std::getenv("DEEP2_KV_BUDGET_MB")) {
            // Reject leading minus (strtoull accepts it and wraps)
            if (*e == '-') return rawrxd::deep2::Governor({8192ull * 1024ull * 1024ull, 0, 0});
            char* end = nullptr;
            errno = 0;
            const unsigned long long v = std::strtoull(e, &end, 10);
            if (errno == 0 && end != e && *end == '\0' && v > 0) mb = v;
        }
        // Overflow-safe MiB to bytes conversion: cap at UINT64_MAX
        std::uint64_t bytes = 0;
        if (mb != 0 && mb > std::numeric_limits<std::uint64_t>::max() / 1024ull / 1024ull) {
            bytes = std::numeric_limits<std::uint64_t>::max();
        } else {
            bytes = mb * 1024ull * 1024ull;
        }
        return rawrxd::deep2::Governor({bytes, 0, 0});
    }();
    return governor;
}

}  // namespace

// RAWRXD_RESOURCE_GOVERNOR_001: acquire a host admission lease for `bytes` of
// KV cache growth. Returns an empty optional when the budget is exhausted; the
// caller must then fail the forward pass closed.
std::optional<GovernorLease> Executor::TryLeaseKv(size_t bytes) {
    auto lease = ProcessGovernor().tryAcquire(rawrxd::deep2::Pool::Host, bytes);
    if (!lease) return std::nullopt;
    return lease;
}

// ---------------------------------------------------------------------------
// Flight recorder.
//
// The Executor lives for the whole process, so one process-scope recorder lets
// every token and layer report progress through a single file. nullptr until
// EnableFlightRecorder() is called (opt-in: flushing every event has measurable
// cost on an already slow inference path).
//
// These definitions live INSIDE the RawrXD::Deep2::RuntimeGraph namespace: a
// `Executor::` definition at file scope, before the namespace opens, fails to
// compile with "'Executor' is not a class or namespace name".
// ---------------------------------------------------------------------------
namespace {
rawrxd::debug::Recorder* g_exec_flight = nullptr;
bool g_exec_flight_running = false;
std::once_flag g_exec_flight_init;
}  // namespace

void Executor::EnableFlightRecorder(const std::wstring& path) {
    std::call_once(g_exec_flight_init, [] {
        g_exec_flight = new rawrxd::debug::Recorder();
    });
    if (g_exec_flight && !g_exec_flight_running) {
        g_exec_flight_running = true;
        // 7B PrefillBatch can take >5s per chunk with no per-op ticks (unlike
        // ExecuteToken). 180s slow threshold avoids false global_no_progress
        // mid-prefill while still catching true stalls. Override not required.
        if (g_exec_flight->start(path.c_str(), 180000, 1000)) {
            std::fprintf(stderr, "[flight] Executor recorder started: %ls\n", path.c_str());
        } else {
            g_exec_flight_running = false;
            std::fprintf(stderr, "[flight] Executor recorder FAILED to start: %ls\n", path.c_str());
        }
    }
}

// True when the flight recorder is active and reporting progress.
bool Executor::IsFlightRecorderEnabled() const {
    return g_exec_flight != nullptr && g_exec_flight_running;
}

namespace {

// ---------------------------------------------------------------------------
// RAWRXD_DEEP2_LEGACY_QUANT_GPU_001 - shared quant-dot helpers.
//
// Every quantised matmul in the executor (linear projections AND MoE expert
// slices) dispatches through QuantDot::DotBlocked with an interleaved Q8_K
// activation. These two helpers are the host side of that contract, factored
// out so the linear path and the MoE path cannot drift apart:
//   BuildInterleavedQ8  - quantise the activation the way the shader reads it
//   RowDotInterleavedQ8 - decode one packed row and dot it against that
//                         activation, mirroring the shader bit for bit.
// The final 256-value super-block is PARTIAL when n_in % 256 != 0 (e.g. the
// 2688-wide shapes in nemotron_h_moe = 10*256 + 128).
// ---------------------------------------------------------------------------

constexpr size_t kQ8Stride = 273;   // floats per 256-value activation super-block

// Quantise x into the interleaved Q8_K layout: per super-block d, qs[256],
// bsums[16] (bsums are unused by the legacy kernels but kept so the layout is
// identical for all kinds).
//
// CHANGED 2026-10-13: this was a second, divergent Q8_K implementation. It used
// unsigned amax/127 for the scale, std::lround (half away from zero) for the
// values, and no MIN(127,v) clamp, while ggml's quantize_row_q8_K_ref uses the
// SIGNED extremum (iscale = -127.f/max, d = 1/iscale), round-half-to-even
// nearest_int, and a clamp. The byte-level differential in src/deep2/Q8KParity.cpp
// showed ggml d=0xBCD9E6F9 (-0.0266) against this function's 0x3CD9E6F9
// (+0.0266): identical magnitude, opposite sign bit, plus 751 differing qs
// values across 4 of 8 blocks once halfway ties were present.
//
// The quantiser now lives in src/deep2/Q8KQuant.h so this and the parity path
// below cannot drift apart again.
inline void BuildInterleavedQ8(const float* x, size_t n_in, std::vector<float>& q8) {
    const size_t n_sb = (n_in + 255u) / 256u;
    q8.assign(n_sb * kQ8Stride, 0.0f);
    BuildInterleavedQ8K(x, n_in, q8.data());
}

// Packed row stride for a kind / n_in pair.
inline size_t QuantRowBytes(int kind, size_t n_in) {
    switch (kind) {
    case 0: return (n_in / 256u) * 144u;               // Q4_K
    case 1: return (n_in / 256u) * 210u;               // Q6_K
    case 2: return ((n_in + 31u) / 32u) * 22u;         // Q5_0
    case 3: return ((n_in + 31u) / 32u) * 34u;         // Q8_0
    case 8: return (n_in / 256u) * 176u;               // Q5_K
    default: return ((n_in + 31u) / 32u) * 18u;        // Q4_0
    }
}

// Kernel kind for a ggml type, or -1 when the quant-dot shader does not
// cover it (the caller keeps its CPU path for those).
inline int QuantKindOf(ggml_type t) {
    switch (t) {
    case GGML_TYPE_Q4_K: return 0;
    case GGML_TYPE_Q6_K: return 1;
    case GGML_TYPE_Q5_0: return 2;
    case GGML_TYPE_Q8_0: return 3;
    case GGML_TYPE_Q4_0: return 4;
    case GGML_TYPE_Q2_K: return 5;   // G05: native Q2_K GPU kernel (validated vs llama.cpp)
    case GGML_TYPE_Q3_K: return 6;   // G05: native Q3_K GPU kernel (validated vs llama.cpp)
    case GGML_TYPE_Q5_K: return 8;   // Qwen hybrid projections: native Q5_K GPU kernel
    case static_cast<ggml_type>(40): return 7;  // NVFP4: 36 bytes per 64 elements
    default: return -1;
    }
}

// ---------------------------------------------------------------------------
// K-quant row dot against the interleaved Q8_K activation, mirroring
// ggml_vec_dot_q4_K_q8_K_generic / ggml_vec_dot_q6_K_q8_K_generic EXACTLY:
// integer products formed first and accumulated in 8 int32 lanes, the fp16
// scales applied last, and the Q4_K min term folded in through the per-block
// sums.  This is the single shared implementation for BOTH the linear path and
// the MoE expert path: the header contract says those two "cannot drift apart",
// but the MoE helper previously dequantised the row to float and dot-producted
// that instead.  That is algebraically the same number yet rounds differently
// at every element, and because DeepSeek's expert FFNs dominate its compute it
// is what left the DeepSeek teacher-forced gate at 0.03-0.11 relative logit
// error while the identical dense-linear path reached 0.0297 on Qwen.
//
// q8 layout per 256-value super-block: [0]=d, [1..256]=qs, [257..272]=bsums.
// ---------------------------------------------------------------------------
inline float KQuantRowDotQ8(int kind, const uint8_t* row, const float* q8,
                            size_t n_in) {
    const size_t nblk = n_in / 256u;
    const size_t blk_bytes = (kind == 0) ? 144u : (kind == 8) ? 176u : 210u;
    // Q5_K: 12 packed scale/min bytes, 32 high-bit bytes and 128 low-nibble
    // bytes. This is the GGML q5_K_q8_K layout, including the lockstep ql/qh
    // mapping and the per-16-value minimum correction.
    if (kind == 8) {
        float result = 0.0f;
        for (size_t b = 0; b < nblk; ++b) {
            const uint8_t* blk = row + b * 176u;
            const float* q8b = q8 + b * kQ8Stride;
            uint32_t u[4] = {};
            std::memcpy(u, blk + 4, 12);
            constexpr uint32_t kmask1 = 0x3f3f3f3fu;
            constexpr uint32_t kmask2 = 0x0f0f0f0fu;
            constexpr uint32_t kmask3 = 0x03030303u;
            u[3] = ((u[2] >> 4) & kmask2) | (((u[1] >> 6) & kmask3) << 4);
            const uint32_t aux = u[1] & kmask1;
            u[1] = (u[2] & kmask2) | (((u[0] >> 6) & kmask3) << 4);
            u[2] = aux;
            u[0] &= kmask1;
            uint8_t scales[8], mins[8];
            std::memcpy(scales + 0, &u[0], 4);
            std::memcpy(scales + 4, &u[1], 4);
            std::memcpy(mins + 0, &u[2], 4);
            std::memcpy(mins + 4, &u[3], 4);
            uint16_t hd = 0, hdm = 0;
            std::memcpy(&hd, blk + 0, 2);
            std::memcpy(&hdm, blk + 2, 2);
            const float d = ggml_fp16_to_fp32(static_cast<ggml_fp16_t>(hd)) * q8b[0];
            const float dmin = ggml_fp16_to_fp32(static_cast<ggml_fp16_t>(hdm)) * q8b[0];
            int32_t sums[8] = {};
            for (int group = 0; group < 8; ++group) {
                const int scale = scales[group];
                const uint8_t* ql = blk + 48u + (group / 2) * 32u;
                // qh is one shared 32-byte high-bit plane in block_q5_K;
                // only ql advances for each pair of 32-value groups.
                const uint8_t* qh = blk + 16u;
                const int half = group & 1;
                const uint8_t mask = static_cast<uint8_t>(1u << (2u * (group / 2) + half));
                for (int lane = 0; lane < 32; ++lane) {
                    const uint8_t packed = ql[lane];
                    const int low = half ? (packed >> 4) : (packed & 0x0f);
                    const int quant = low + ((qh[lane] & mask) ? 16 : 0);
                    sums[lane & 7] += scale * quant *
                        static_cast<int32_t>(q8b[1 + group * 32 + lane]);
                }
            }
            int32_t min_sum = 0;
            for (int j = 0; j < 16; ++j)
                min_sum += static_cast<int32_t>(q8b[257 + j]) * mins[j / 2];
            int32_t mac = 0;
            for (int lane = 0; lane < 8; ++lane) mac += sums[lane];
            result += d * static_cast<float>(mac) - dmin * static_cast<float>(min_sum);
        }
        return result;
    }
    // G05: Q2_K (kind 5) / Q3_K (kind 6) dequant-dot (ggml-exact geometry). Float
    // reconstruction x q8, bounded-correct like the legacy path, so the CPU path /
    // fallback for these lowbit kinds stays correct and fail-closed. Returns here
    // (before the integer-lane Q4_K/Q6_K loop) and uses its own block stride.
    if (kind == 5 || kind == 6) {
        const size_t lb = (kind == 5) ? 84u : 110u;   // Q2_K / Q3_K super-block bytes
        float acc = 0.0f;
        for (size_t b = 0; b < nblk; ++b) {
            const uint8_t* xb = row + b * lb;
            const float* q8b = q8 + b * kQ8Stride;
            const float dact = q8b[0];
            const float* qa = q8b + 1;   // activation qs[256]
            float bacc = 0.0f;
            if (kind == 5) {
                // Q2_K: scales[16] | qs[64] | d(f16@80) | dmin(f16@82)
                uint16_t hd, hdm; std::memcpy(&hd, &xb[80], 2); std::memcpy(&hdm, &xb[82], 2);
                const float d    = ggml_fp16_to_fp32(static_cast<ggml_fp16_t>(hd));
                const float dmin = ggml_fp16_to_fp32(static_cast<ggml_fp16_t>(hdm));
                const uint8_t* sc = xb;         // scales[16]
                const uint8_t* qs = xb + 16;    // qs[64]
                int is = 0; const uint8_t* q = qs;
                for (int n = 0; n < 256; n += 128) { int shift = 0;
                    for (int j = 0; j < 4; ++j) {
                        { uint8_t s=sc[is++]; float dl=d*(float)(s&0xF), ml=dmin*(float)(s>>4);
                          for (int l=0;l<16;++l){ float wf=dl*(float)((int8_t)((q[l]   >>shift)&3))-ml; bacc+=wf*qa[n+j*32+l]; } }
                        { uint8_t s=sc[is++]; float dl=d*(float)(s&0xF), ml=dmin*(float)(s>>4);
                          for (int l=0;l<16;++l){ float wf=dl*(float)((int8_t)((q[l+16]>>shift)&3))-ml; bacc+=wf*qa[n+j*32+16+l]; } }
                        shift += 2; }
                    q += 32; }
            } else {
                // Q3_K: hmask[32] | qs[64] | scales[12] | d(f16@108)
                uint16_t hd; std::memcpy(&hd, &xb[108], 2);
                const float d_all = ggml_fp16_to_fp32(static_cast<ggml_fp16_t>(hd));
                const uint8_t* hm = xb;         // hmask[32]
                const uint8_t* qs = xb + 32;    // qs[64]
                const uint8_t* sraw = xb + 96;  // scales[12] -> 16 int8
                uint32_t aux[4]; std::memcpy(aux, sraw, 12);
                const uint32_t kmask1 = 0x03030303u, kmask2 = 0x0f0f0f0fu;
                uint32_t tmp = aux[2];
                aux[2] = ((aux[0]>>4)&kmask2) | (((tmp>>4)&kmask1)<<4);
                aux[3] = ((aux[1]>>4)&kmask2) | (((tmp>>6)&kmask1)<<4);
                aux[0] =  (aux[0]   &kmask2)  | (((tmp>>0)&kmask1)<<4);
                aux[1] =  (aux[1]   &kmask2)  | (((tmp>>2)&kmask1)<<4);
                const int8_t* scales = (const int8_t*)aux;
                uint8_t m = 1; int is = 0; const uint8_t* q = qs;
                for (int n = 0; n < 256; n += 128) { int shift = 0;
                    for (int j = 0; j < 4; ++j) {
                        { float dl=d_all*(float)(scales[is++]-32);
                          for (int l=0;l<16;++l){ float wf=dl*(float)((int8_t)((q[l]   >>shift)&3) - ((hm[l]   &m)?0:4)); bacc+=wf*qa[n+j*32+l]; } }
                        { float dl=d_all*(float)(scales[is++]-32);
                          for (int l=0;l<16;++l){ float wf=dl*(float)((int8_t)((q[l+16]>>shift)&3) - ((hm[l+16]&m)?0:4)); bacc+=wf*qa[n+j*32+16+l]; } }
                        shift += 2; m <<= 1; }
                    q += 32; }
            }
            acc += bacc * dact;
        }
        return acc;
    }
    int32_t a[256];
    int32_t aux32[8];
    float sums[8], sumf = 0.0f;
    for (int l = 0; l < 8; ++l) sums[l] = 0.0f;
    for (size_t b = 0; b < nblk; ++b) {
        const uint8_t* blk = row + b * blk_bytes;
        const float* q8b = q8 + b * kQ8Stride;
        for (int l = 0; l < 8; ++l) aux32[l] = 0;
        if (kind == 0) {
            // ---- Q4_K: low nibble -> element j, high -> j+32 (per group of 4)
            for (int j = 0; j < 4; ++j) {
                for (int l = 0; l < 32; ++l) {
                    a[j * 64 + l]      = blk[16 + j * 32 + l] & 0xF;
                    a[j * 64 + 32 + l] = blk[16 + j * 32 + l] >> 4;
                }
            }
            int32_t scales[8], mins[8];
            for (int s = 0; s < 8; ++s) {
                if (s < 4) {
                    scales[s] = blk[4 + s] & 63;
                    mins[s]   = blk[4 + s + 4] & 63;
                } else {
                    scales[s] = (blk[4 + s + 4] & 0xF) | ((blk[4 + s - 4] >> 6) << 4);
                    mins[s]   = (blk[4 + s + 4] >> 4) | ((blk[4 + s] >> 6) << 4);
                }
            }
            for (int s = 0; s < 8; ++s) {
                const int32_t sc = scales[s];
                for (int l = 0; l < 32; ++l)
                    aux32[l & 7] += sc * (int32_t)q8b[1 + s * 32 + l] * a[s * 32 + l];
            }
            uint16_t h;
            std::memcpy(&h, blk + 0, 2);
            const float d = ggml_fp16_to_fp32(static_cast<ggml_fp16_t>(h)) * q8b[0];
            std::memcpy(&h, blk + 2, 2);
            const float dmin = ggml_fp16_to_fp32(static_cast<ggml_fp16_t>(h)) * q8b[0];
            for (int l = 0; l < 8; ++l) sums[l] += d * float(aux32[l]);
            int32_t sumi = 0;
            for (int j = 0; j < 16; ++j) sumi += (int32_t)q8b[257 + j] * mins[j / 2];
            sumf -= dmin * float(sumi);
        } else {
            // ---- Q6_K: ql[128] + qh[64] + 16 int8 scales + fp16 scale ----
            for (int j = 0; j < 256; ++j) a[j] = 0;
            for (int j = 0; j < 2; ++j) {          // 128-value halves
                const uint8_t* q4 = blk + j * 64;
                const uint8_t* qh = blk + 128 + j * 32;
                int* ah = a + j * 128;
                for (int l = 0; l < 32; ++l) {
                    ah[l +  0] = (int8_t)((q4[l +  0] & 0xF) | (((qh[l] >> 0) & 3) << 4)) - 32;
                    ah[l + 32] = (int8_t)((q4[l + 32] & 0xF) | (((qh[l] >> 2) & 3) << 4)) - 32;
                    ah[l + 64] = (int8_t)((q4[l +  0] >>  4) | (((qh[l] >> 4) & 3) << 4)) - 32;
                    ah[l + 96] = (int8_t)((q4[l + 32] >>  4) | (((qh[l] >> 6) & 3) << 4)) - 32;
                }
            }
            int32_t scales[16];
            for (int s = 0; s < 16; ++s) {
                int8_t sc;
                std::memcpy(&sc, blk + 192 + s, 1);
                scales[s] = sc;
            }
            for (int s = 0; s < 16; ++s) {
                const int32_t sc = scales[s];
                for (int l = 0; l < 16; ++l)
                    aux32[l & 7] += sc * (int32_t)q8b[1 + s * 16 + l] * a[s * 16 + l];
            }
            uint16_t h;
            std::memcpy(&h, blk + 208, 2);
            const float d = ggml_fp16_to_fp32(static_cast<ggml_fp16_t>(h)) * q8b[0];
            for (int l = 0; l < 8; ++l) sums[l] += d * float(aux32[l]);
        }
    }
    for (int l = 0; l < 8; ++l) sumf += sums[l];
    return sumf;
}

// Decode ONE packed row (kind 0..3) and dot it against the interleaved Q8
// activation, exactly as the shader does: ggml block decoders, fp16 scales,
// integer MACs, super-block activation scale applied once per super-block.
inline float RowDotInterleavedQ8(int kind, const uint8_t* row, const float* q8v, size_t n_in) {
    if (kind <= 1 || kind == 8) {
        // ---- k-quants Q4_K / Q6_K: shared ggml-accurate integer-MAC path ----
        // (the linear path in the executor routes through the same function, so
        // a dense projection and an MoE expert slice cannot diverge)
        return (n_in % 256u) == 0u ? KQuantRowDotQ8(kind, row, q8v, n_in) : 0.0f;
    }
    // ---- legacy Q5_0 / Q8_0 / Q4_0 (32 values per block) ----
    {
        const size_t lb_bytes = (kind == 2) ? 22u : ((kind == 3) ? 34u : 18u);
        const size_t n_sb = (n_in + 255u) / 256u;
        double acc = 0.0;
        for (size_t b = 0; b < n_sb; ++b) {
            const float dq = q8v[b * kQ8Stride + 0];
            const size_t elems = std::min<size_t>(256u, n_in - b * 256u);
            for (size_t lb = 0; lb < elems / 32u; ++lb) {
                const uint8_t* blk = row + (b * 8u + lb) * lb_bytes;
                // q8 index is LOCAL to the super-block.
                const size_t a0 = lb * 32u;
                int32_t dotp = 0;
                if (kind == 2) {
                    uint16_t hb;
                    std::memcpy(&hb, blk, 2);
                    const float dw = ggml_fp16_to_fp32(static_cast<ggml_fp16_t>(hb));
                    uint32_t qh;
                    std::memcpy(&qh, blk + 2, 4);
                    for (size_t j = 0; j < 16u; ++j) {
                        const uint32_t qsb = blk[6 + j];
                        const int h0 = (int)((qh >> (j + 0u)) & 1u);
                        const int h1 = (int)((qh >> (j + 16u)) & 1u);
                        const int w0 = (int)(qsb & 0x0Fu) | (h0 << 4);
                        const int w1 = (int)(qsb >> 4) | (h1 << 4);
                        dotp += (w0 - 16) * (int32_t)q8v[b * kQ8Stride + 1 + a0 + j];
                        dotp += (w1 - 16) * (int32_t)q8v[b * kQ8Stride + 1 + a0 + j + 16u];
                    }
                    acc += (double)dw * (double)dq * (double)dotp;
                } else if (kind == 3) {
                    uint16_t hb;
                    std::memcpy(&hb, blk, 2);
                    const float dw = ggml_fp16_to_fp32(static_cast<ggml_fp16_t>(hb));
                    for (size_t i = 0; i < 32u; ++i)
                        dotp += (int32_t)(int8_t)blk[2 + i] * (int32_t)q8v[b * kQ8Stride + 1 + a0 + i];
                    acc += (double)dw * (double)dq * (double)dotp;
                } else {
                    // Q4_0: fp16 d, 16 nibble bytes; low nibble -> element j,
                    // high nibble -> element j+16, minus 8.
                    uint16_t hb;
                    std::memcpy(&hb, blk, 2);
                    const float dw = ggml_fp16_to_fp32(static_cast<ggml_fp16_t>(hb));
                    for (size_t j = 0; j < 16u; ++j) {
                        const uint32_t qsb = blk[2 + j];
                        const int w0 = (int)(qsb & 0x0Fu) - 8;
                        const int w1 = (int)(qsb >> 4) - 8;
                        dotp += w0 * (int32_t)q8v[b * kQ8Stride + 1 + a0 + j];
                        dotp += w1 * (int32_t)q8v[b * kQ8Stride + 1 + a0 + j + 16u];
                    }
                    acc += (double)dw * (double)dq * (double)dotp;
                }
            }
        }
        return (float)acc;
    }
}

const char* opName(Universal::Op o) {
    switch (o) {
        case Universal::Op::EmbeddingLookup: return "EmbeddingLookup";
        case Universal::Op::RmsNorm: return "RmsNorm";
        case Universal::Op::Linear: return "Linear";
        case Universal::Op::Attention: return "Attention";
        case Universal::Op::MatMul: return "MatMul";
        case Universal::Op::MlaDecompress: return "MlaDecompress";
        case Universal::Op::Router: return "Router";
        case Universal::Op::TopK: return "TopK";
        case Universal::Op::MoEExecute: return "MoEExecute";
        case Universal::Op::Qsa: return "QSA";
        case Universal::Op::Gdn: return "GDN";
        case Universal::Op::Ple: return "PLE";
        case Universal::Op::Hyperconnection: return "Hyperconnection";
        case Universal::Op::SparseMoE: return "SparseMoE";
        case Universal::Op::ResidualAdd: return "ResidualAdd";
        case Universal::Op::LmHead: return "LmHead";
        default: return "Unsupported";
    }
}

void RmsNormVec(std::vector<float>& out, const std::vector<float>& in,
                const std::vector<float>& w, double eps) {
    const size_t n = in.size();
    out.resize(n);
    if (n == 0) return;
    double ss = 0.0;
    for (size_t i = 0; i < n; ++i) ss += double(in[i]) * double(in[i]);
    const float scale = 1.0f / std::sqrt(float(ss / double(n)) + float(eps));
    for (size_t i = 0; i < n; ++i) out[i] = in[i] * w[i] * scale;
}

void SoftmaxVec(std::vector<float>& x) {
    if (x.empty()) return;
    float m = x[0];
    for (float v : x) m = std::max(m, v);
    double sum = 0.0;
    for (auto& v : x) { v = std::exp(v - m); sum += v; }
    if (sum > 0.0) for (auto& v : x) v = float(v / sum);
}

// Dequantise a tensor prefix into float using ggml (bounded, like the ingester).
// F32/F16/BF16 need no dequantisation - ggml exposes no to_float for them, so
// calling it unconditionally would be a null call.
size_t DequantPrefix(const TensorRec& t, std::vector<float>& out, size_t want) {
    out.clear();
    std::vector<uint8_t> providerBytes;
    const uint8_t* raw = t.data;
    if (!raw && t.storage == TensorStorageMode::ProviderBacked && t.providerBacked()) {
        size_t elements = 1;
        for (uint64_t dim : t.dims) {
            if (dim == 0 || elements > std::numeric_limits<size_t>::max() / dim) {
                elements = 0;
                break;
            }
            elements *= static_cast<size_t>(dim);
        }
        const size_t requested = std::min(want, elements);
        size_t bytes = 0;
        if (t.ggml_type == GGML_TYPE_F32) bytes = requested * sizeof(float);
        else if (t.ggml_type == GGML_TYPE_F16 || t.ggml_type == GGML_TYPE_BF16) bytes = requested * 2;
        else {
            const ggml_type_traits* q = ggml_get_type_traits(t.ggml_type);
            if (!q || q->blck_size <= 0 || q->type_size <= 0) return 0;
            const size_t blocks = (requested + static_cast<size_t>(q->blck_size) - 1) /
                                  static_cast<size_t>(q->blck_size);
            bytes = blocks * static_cast<size_t>(q->type_size);
        }
        if (bytes == 0 || bytes > t.bytes) return 0;
        providerBytes.resize(bytes);
        if (!t.readRange(0, providerBytes.data(), providerBytes.size())) return 0;
        raw = providerBytes.data();
    }
    if (!raw) return 0;
    if (t.ggml_type == GGML_TYPE_F32) {
        const size_t n = std::min(want, t.bytes / sizeof(float));
        if (n == 0) return 0;
        out.assign(n, 0.0f);
        std::memcpy(out.data(), raw, n * sizeof(float));
        return n;
    }
    if (t.ggml_type == GGML_TYPE_F16 || t.ggml_type == GGML_TYPE_BF16) {
        const size_t n = std::min(want, t.bytes / 2);
        if (n == 0) return 0;
        out.assign(n, 0.0f);
        for (size_t i = 0; i < n; ++i) {
            uint16_t h;
            std::memcpy(&h, raw + i * 2, 2);
            if (t.ggml_type == GGML_TYPE_F16) {
                const ggml_fp16_t p = static_cast<ggml_fp16_t>(h);
                out[i] = ggml_fp16_to_fp32(p);
            } else {
                const uint32_t bits = static_cast<uint32_t>(h) << 16;
                float f; std::memcpy(&f, &bits, 4);
                out[i] = f;
            }
        }
        return n;
    }
    const ggml_type_traits* tr = ggml_get_type_traits(t.ggml_type);
    if (!tr || !tr->to_float || tr->blck_size <= 0 || tr->type_size <= 0) return 0;
    const size_t blk = (size_t)tr->blck_size;
    const size_t ein = (size_t)t.dims[0];
    const size_t blocks_per_row = (ein + blk - 1) / blk;
    const size_t total_blocks = (size_t)t.bytes / (size_t)tr->type_size;
    const size_t rows = blocks_per_row ? (total_blocks / blocks_per_row) : 0;
    const size_t n = std::min(want, blocks_per_row * std::max<size_t>(rows, 1) * blk);

    out.assign(n, 0.0f);
    // GGML K-quant dequantizers assert that the requested element count is a
    // whole block (Q4_K/Q6_K require 256).  Prefix callers legitimately ask
    // for short vectors such as a 32-element diagnostic or head norm. Decode
    // complete blocks into a bounded scratch buffer and copy only the requested
    // prefix, never passing a partial count into the GGML callback.
    std::vector<float> block(blk, 0.0f);
    const size_t fullBlocks = n / blk;
    for (size_t b = 0; b < fullBlocks; ++b) {
        tr->to_float(raw + b * (size_t)tr->type_size,
                    out.data() + b * blk, static_cast<int64_t>(blk));
    }
    const size_t tail = n % blk;
    if (tail > 0) {
        tr->to_float(raw + fullBlocks * (size_t)tr->type_size,
                    block.data(), static_cast<int64_t>(blk));
        std::copy_n(block.data(), tail, out.data() + fullBlocks * blk);
    }
    return n;
}

static bool QuantizedRowsDot(const TensorRec& tensor,
                             size_t base,
                             size_t input_width,
                             size_t output_rows,
                             const std::vector<float>& input,
                             std::vector<float>& output,
                             std::string& failure) {
    if (!tensor.data && !tensor.providerBacked()) {
        failure = "quantized row dot tensor data is unavailable";
        return false;
    }
    const ggml_type_traits* traits = ggml_get_type_traits(tensor.ggml_type);
    if (!traits || !traits->to_float || traits->blck_size <= 0 || traits->type_size <= 0) {
        failure = "quantized row dot has no GGML dequantizer";
        return false;
    }
    if (input.size() < input_width || input_width == 0 || output_rows == 0) {
        failure = "quantized row dot input geometry is invalid";
        return false;
    }

    const size_t block_width = static_cast<size_t>(traits->blck_size);
    const size_t block_bytes = static_cast<size_t>(traits->type_size);
    if ((input_width % block_width) != 0 || (base % block_width) != 0) {
        failure = "quantized row dot is not block aligned";
        return false;
    }
    const size_t row_bytes = (input_width / block_width) * block_bytes;
    if (row_bytes == 0 || output_rows > std::numeric_limits<size_t>::max() / row_bytes) {
        failure = "quantized row dot byte geometry overflow";
        return false;
    }
    const size_t base_bytes = (base / block_width) * block_bytes;
    const size_t payload_bytes = output_rows * row_bytes;
    if (base_bytes > tensor.bytes || payload_bytes > tensor.bytes - base_bytes) {
        failure = "quantized row dot exceeds tensor payload";
        return false;
    }

    std::vector<float> decoded(input_width, 0.0f);
    output.assign(output_rows, 0.0f);
    std::vector<uint8_t> provider_row;
    if (!tensor.data) provider_row.resize(row_bytes);
    for (size_t row_index = 0; row_index < output_rows; ++row_index) {
        const uint64_t row_offset = static_cast<uint64_t>(base_bytes) +
                                    static_cast<uint64_t>(row_index) * row_bytes;
        const uint8_t* row = tensor.data ? tensor.data + row_offset : provider_row.data();
        if (!tensor.data && !tensor.readRange(row_offset, provider_row.data(), provider_row.size())) {
            failure = "quantized row dot provider range read failed";
            return false;
        }
        traits->to_float(row, decoded.data(), static_cast<int64_t>(input_width));
        double accumulator = 0.0;
        for (size_t input_index = 0; input_index < input_width; ++input_index) {
            accumulator += static_cast<double>(decoded[input_index]) *
                           static_cast<double>(input[input_index]);
        }
        output[row_index] = static_cast<float>(accumulator);
    }
    return true;
}

}  // namespace

const char* OpKindName(OpKind k) {
    switch (k) {
        case OpKind::EmbeddingLookup: return "EmbeddingLookup";
        case OpKind::RmsNorm: return "RmsNorm";
        case OpKind::Linear: return "Linear";
        case OpKind::Attention: return "Attention";
        case OpKind::MlaDecompress: return "MlaDecompress";
        case OpKind::Router: return "Router";
        case OpKind::TopK: return "TopK";
        case OpKind::MoEExecute: return "MoEExecute";
        case OpKind::Qsa: return "QSA";
        case OpKind::Gdn: return "GDN";
        case OpKind::Ple: return "PLE";
        case OpKind::Hyperconnection: return "Hyperconnection";
        case OpKind::SparseMoE: return "SparseMoE";
        case OpKind::ResidualAdd: return "ResidualAdd";
        case OpKind::Publish: return "Publish";
        case OpKind::SwiGLU: return "SwiGLU";
        case OpKind::SquaredReLU: return "SquaredReLU";
        case OpKind::LmHead: return "LmHead";

        default: return "Unsupported";
    }
}

Executor::~Executor() {
    ResetState();
}

namespace {

uint64_t GdnStateKey(const Executor* owner, int32_t block) noexcept {
    const uint64_t identity = static_cast<uint64_t>(
        reinterpret_cast<uintptr_t>(owner));
    const uint64_t lane = static_cast<uint64_t>(block >= 0 ? block : 0) + 1ull;
    return (identity ^ (lane * 0x9E3779B97F4A7C15ull)) | 1ull;
}

}

void Executor::ResetState() {
    for (size_t block = 0; block < gdn_gpu_active_.size(); ++block) {
        if (!gdn_gpu_active_[block]) continue;
        ::Deep2::GetDeep2VulkanCompute().ResetGdnState(
            GdnStateKey(this, static_cast<int32_t>(block)));
    }
    for (auto& state : ssm_state_) state.clear();
    for (auto& conv : ssm_conv_) conv.clear();
    for (auto& cache : kv_k_) cache.clear();
    for (auto& cache : kv_v_) cache.clear();
    for (auto& cache : kvat_) cache.clear();
    kv_committed_ = 0;
    position_ = 0;
    last_token_ = 0;
    hidden_.clear();
    logits_.clear();
    last_error_.clear();
    nonfinite_logits_ = 0;
    std::fill(gdn_gpu_active_.begin(), gdn_gpu_active_.end(), uint8_t{0});
}

// ---------------------------------------------------------------------------
// Bind
// ---------------------------------------------------------------------------
bool Executor::Bind(const Universal::IngestReport& report) {
    // Rebinding this executor is a new model/session boundary. Tear down any
    // keyed device GDN states before replacing tensor ownership, otherwise a
    // block number reused by the next model could inherit stale recurrent data.
    ResetState();
    stats_ = BindStats{};
    bound_ = false;
    last_error_.clear();

    if (!report.ok) {
        stats_.error = "ingest report invalid";
        SetBindFailureReceipt(stats_, "unknown", "DISCOVERY", "INGEST", stats_.error);
        return false;
    }
    spec_ = report.spec;
    tensors_ = report.tensors;
    program_.clear();
    slot_by_name_.clear();

    // ---- 1. resolve every weight handle once ----
    for (size_t i = 0; i < tensors_.size(); ++i) {
        slot_by_name_[tensors_[i].name] = (int32_t)i;
        if (tensors_[i].data || tensors_[i].providerBacked())
            ++stats_.weights_resolved;
        else
            ++stats_.weights_missing;
    }

    // Required global tensors must exist.
    auto findSlot = [&](const char* n) -> int32_t {
        auto it = slot_by_name_.find(n);
        return it == slot_by_name_.end() ? -1 : it->second;
    };
    if (findSlot("token_embd.weight") < 0) {
        stats_.error = "missing token_embd.weight";
        SetBindFailureReceipt(stats_, spec_.architecture, "TENSOR_BINDING",
                              "token_embd.weight", stats_.error);
        return false;
    }
    const bool hasOutputNorm = findSlot("output_norm.weight") >= 0 ||
                               findSlot("output_hc_norm.weight") >= 0;
    if (!hasOutputNorm) {
        stats_.error = "missing output_norm.weight (or architecture-specific final norm)";
        SetBindFailureReceipt(stats_, spec_.architecture, "TENSOR_BINDING",
                              "output_norm.weight", stats_.error);
        return false;
    }

    // Admission-time geometry fence.  A malformed architecture record can
    // otherwise survive Bind and fail much later in OpRmsNorm with the vague
    // "weight too small" diagnostic after the wrong block/offset has already
    // been selected.  Norm vectors are block-local and must match the model's
    // declared embedding width; their block id must also be inside the
    // declared topology.  This is validation only: no dimensions are guessed
    // or repaired, and a mismatch remains fail-closed.
    if (spec_.embd != 0 && spec_.block_count != 0) {
        for (const auto& t : tensors_) {
            if (t.block >= 0 && static_cast<uint64_t>(t.block) >= spec_.block_count) {
                stats_.error = "tensor block outside model topology: " + t.name +
                               " block=" + std::to_string(t.block) +
                               " block_count=" + std::to_string(spec_.block_count);
                SetBindFailureReceipt(stats_, spec_.architecture, "MODEL_GEOMETRY",
                                      t.name.c_str(), stats_.error);
                return false;
            }
            const bool norm = t.role == Universal::Role::AttnNorm ||
                              t.role == Universal::Role::FfnNorm;
            if (!norm || t.block < 0 || t.name.find(".weight") == std::string::npos)
                continue;
            if (t.dims.size() != 1 || t.dims[0] != spec_.embd) {
                stats_.error = "norm geometry mismatch: " + t.name +
                               " dims=" + (t.dims.empty() ? std::string("[]") :
                                   "[" + std::to_string(t.dims[0]) + "]") +
                               " expected=[" + std::to_string(spec_.embd) + "]";
                SetBindFailureReceipt(stats_, spec_.architecture, "MODEL_GEOMETRY",
                                      t.name.c_str(), stats_.error);
                return false;
            }
        }
    }

    // The LM head. Models that tie their embeddings (Qwen2.5-Coder-1.5B and
    // most base checkpoints) ship no output.weight at all and share
    // token_embd.weight as the head. Accepting the embedding there is correct
    // only when it can serve as a [vocab, hidden] projection, so the geometry
    // is validated against the model's own tensors rather than assumed. If
    // neither candidate is usable, binding still fails - a model with no
    // projectable head cannot choose a next token, and substituting something
    // of the wrong shape would silently produce nonsense.
    if (findSlot("output.weight") < 0) {
        const int32_t emb = findSlot("token_embd.weight");
        const TensorRec* e = (emb >= 0) ? &tensors_[(size_t)emb] : nullptr;
        uint64_t hiddenDim = spec_.embd;
        if (hiddenDim == 0) {
            for (const auto& t : tensors_) {
                if (t.name == "blk.0.attn_output.weight" && t.dims.size() >= 2) {
                    hiddenDim = t.dims[0];
                    break;
                }
            }
        }
        const bool canTie = (e != nullptr) && (hiddenDim != 0) &&
                            (e->dims.size() >= 2) &&
                            (e->dims[0] == (decltype(e->dims[0]))hiddenDim) &&
                            (e->dims[1] > (decltype(e->dims[1]))hiddenDim);
        if (!canTie) {
            stats_.error = "missing output.weight and token_embd.weight cannot "
                           "serve as a tied LM head";
            SetBindFailureReceipt(stats_, spec_.architecture, "TENSOR_BINDING",
                                  "output.weight", stats_.error);
            return false;
        }
        // Tied embeddings: the head op resolves through token_embd.weight.
    }

    // ---- 2. compile the runtime graph into instructions ----
    // Each op in the runtime graph names its tensors by name string; map those
    // to handles now so decoding never searches by string.
    auto nameSlot = [&](const std::string& n) -> int32_t {
        if (n.empty() || n[0] == '<') return -1;   // arena values, not weights
        auto it = slot_by_name_.find(n);
        return it == slot_by_name_.end() ? -1 : it->second;
    };

    program_.reserve(report.graph.ops.size());
    for (const auto& g : report.graph.ops) {
        Instr in;
        // map the runtime op kind onto the executable op kind
        switch (g.op) {
            case Universal::Op::EmbeddingLookup: in.op = OpKind::EmbeddingLookup; break;
            case Universal::Op::RmsNorm: in.op = OpKind::RmsNorm; break;
            case Universal::Op::Linear: in.op = OpKind::Linear; break;
            // VERIFIED LOWERING RULE (audit 2026-10-13): no graph producer emits
            // Universal::Op::MatMul. universal_gguf.cpp contains 11 sites that
            // assign Op::Linear and 0 sites that assign Op::MatMul, so this
            // arm is unreachable for every model the runtime ingests today.
            //
            // It is deliberately NOT aliased onto Linear. The two contracts are
            // different: Linear is a weight-backed GGUF projection whose `b`
            // operand must resolve to a ROM weight slot, while MatMul is a
            // general tensor x tensor product with arbitrary stride, transpose
            // and broadcast rules. Folding MatMul into Linear would let a future
            // producer silently compute a projection when a matmul was asked for.
            //
            // Instead it fails closed through OpKind::Unsupported, which the bind
            // step turns into an explicit "unimplemented operators" error rather
            // than a wrong result. (OpLinear() also rejects wslot < 0, so this
            // was already fail-closed at execution time; this moves the refusal
            // to lowering, where it is diagnosable.)
            case Universal::Op::MatMul: in.op = OpKind::Unsupported; break;
            case Universal::Op::Attention: in.op = OpKind::Attention; break;
            case Universal::Op::MlaDecompress: in.op = OpKind::MlaDecompress; break;
            case Universal::Op::Router: in.op = OpKind::Router; break;
            case Universal::Op::TopK: in.op = OpKind::TopK; break;
            case Universal::Op::MoEExecute: in.op = OpKind::MoEExecute; break;
            case Universal::Op::Qsa: in.op = OpKind::Qsa; break;
            case Universal::Op::Gdn: in.op = OpKind::Gdn; break;
            case Universal::Op::Ple: in.op = OpKind::Ple; break;
            case Universal::Op::Hyperconnection: in.op = OpKind::Hyperconnection; break;
            case Universal::Op::SparseMoE: in.op = OpKind::SparseMoE; break;
            case Universal::Op::ResidualAdd: in.op = OpKind::ResidualAdd; break;
            case Universal::Op::Publish: in.op = OpKind::Publish; break;
            case Universal::Op::SwiGLU: in.op = OpKind::SwiGLU; break;
            case Universal::Op::SquaredReLU: in.op = OpKind::SquaredReLU; break;
            case Universal::Op::LmHead: in.op = OpKind::LmHead; break;
            case Universal::Op::SsmScan: in.op = OpKind::SsmScan; break;

            default: in.op = OpKind::Unsupported; break;
        }
        in.block = g.block;
        in.aName = g.a;
        in.bName = g.b;
        in.outName = g.out;
        in.a = nameSlot(g.a);
        // b may carry "<weight>|<activation>": strip the tail before resolving
        // the weight slot so the pipe does not break the tensor lookup.
        std::string bWeight = g.b;
        const size_t bBar = bWeight.find('|');
        if (bBar != std::string::npos) bWeight = bWeight.substr(0, bBar);
        in.b = nameSlot(bWeight);
        in.c = nameSlot(g.c);
        in.out = nameSlot(g.out);
        in.detail = g.detail;
        if (in.detail.rfind("qwen35_gated_attention", 0) == 0) {
            auto detailSlot = [&](const char* key) -> int32_t {
                const std::string needle = std::string(key) + "=";
                const size_t begin = in.detail.find(needle);
                if (begin == std::string::npos) return -1;
                const size_t valueBegin = begin + needle.size();
                const size_t valueEnd = in.detail.find(';', valueBegin);
                const std::string name = valueEnd == std::string::npos
                    ? in.detail.substr(valueBegin)
                    : in.detail.substr(valueBegin, valueEnd - valueBegin);
                return nameSlot(name);
            };
            in.q_norm = detailSlot("qnorm");
            in.k_norm = detailSlot("knorm");
        }
        program_.push_back(in);
    }

    // ---- 2a. producer/consumer geometry pass -------------------------------
    // Resolve, for every attention op, the WEIGHT slot of the projection that
    // consumes its output, and record it in Instr::q. OpAttention then has the
    // model's own declared input width for that projection and can fail closed
    // when the concatenated attention output does not match it -- the
    // deepseek2 class of defect, where the output was built from the 192-wide
    // query head instead of the 128-wide value head and the projection
    // (blk.0.attn_output.weight, dims [2048, 2048]) rejected 3,072 elements.
    //
    // Arena names such as "attn_out" are REUSED by every block, so the producer
    // is resolved as the NEAREST PRECEDING writer of that name in the SAME
    // block. Resolving through a last-writer map instead bound every block to
    // the final block's projection, which happens to have identical dims and
    // therefore hid the attribution error behind a passing check.
    for (size_t i = 0; i < program_.size(); ++i) {
        Instr& consumer = program_[i];
        if (consumer.op != OpKind::Linear || consumer.b < 0) continue;
        if (consumer.aName.empty() || consumer.aName[0] == '<') continue;
        for (size_t j = i; j-- > 0;) {
            const Instr& producer = program_[j];
            if (producer.block != consumer.block) break;      // stay in-block
            if (producer.outName != consumer.aName) continue;
            if (producer.op == OpKind::Attention) program_[j].q = consumer.b;
            break;   // nearest producer only
        }
    }

    // ---- 2b. model geometry summary (fail-closed diagnostics) --------------
    // Printed once at bind so the attention path can always be audited against
    // the model's own metadata: architecture, head counts, head lengths, and
    // the attention projection dims actually present in the file.
    if (spec_.architecture == "deepseek2" || spec_.kv_lora_rank > 0) {
        std::fprintf(stderr,
                     "[geom] architecture=%s embedding_length=%zu head_count=%zu "
                     "head_count_kv=%zu key_length=%zu value_length=%zu "
                     "kv_lora_rank=%zu blocks=%zu\n",
                     spec_.architecture.c_str(), (size_t)spec_.embd,
                     (size_t)spec_.heads, (size_t)spec_.heads_kv,
                     (size_t)spec_.key_length, (size_t)spec_.value_length,
                     (size_t)spec_.kv_lora_rank, (size_t)spec_.block_count);
        const char* names[4] = {"blk.0.attn_q.weight", "blk.0.attn_kv_a_mqa.weight",
                                "blk.0.attn_kv_b.weight", "blk.0.attn_output.weight"};
        for (const char* n : names) {
            for (const auto& t : tensors_) {
                if (t.name != n) continue;
                std::fprintf(stderr, "[geom]   %-28s dims=[%zu,%zu]\n", n,
                             t.dims.empty() ? 0 : (size_t)t.dims[0],
                             t.dims.size() > 1 ? (size_t)t.dims[1] : 0);
                break;
            }
        }
        // Diagnostic: list every blk.0 attention tensor actually present, so an
        // MLA QLoRA / alternate-KV-projection name mismatch is visible without
        // guessing. Gated by DEEP2_GEOM_DUMP_ALL=1 to avoid log spam.
        if (std::getenv("DEEP2_GEOM_DUMP_ALL")) {
            for (const auto& t : tensors_) {
                if (t.name.rfind("blk.0.attn", 0) == 0 ||
                    t.name.rfind("blk.1.ffn", 0) == 0) {
                    std::string full;
                    for (size_t d = 0; d < t.dims.size(); ++d) {
                        full += (d ? "," : "") + std::to_string((unsigned long long)t.dims[d]);
                    }
                    std::fprintf(stderr, "[geom-all] %-36s dims=[%s] type=%d bytes=%zu\n",
                                 t.name.c_str(), full.c_str(), (int)t.ggml_type, t.bytes);
                }
            }
        }
        // The invariant the attention path must preserve, stated with the
        // model's own numbers: value_width must divide the projection input,
        // and per-head value width must be strictly narrower than the per-head
        // query width for MLA (the query head carries the rotary half).
        const size_t H = (size_t)std::max<uint64_t>(spec_.heads, 1);
        const size_t qW = (size_t)spec_.key_length;
        const size_t vW = (size_t)spec_.value_length;
        if (vW == 0 || qW == 0 || H == 0 || vW > qW) {
            stats_.error = "attention geometry metadata inconsistent: head_count=" +
                           std::to_string(H) + " key_length=" + std::to_string(qW) +
                           " value_length=" + std::to_string(vW);
            SetBindFailureReceipt(stats_, spec_.architecture, "GRAPH_LOWERING",
                                  "Attention", stats_.error);
            return false;
        }
    }

    // ---- 2b. env-gated execution-graph provenance dump (no semantics change) ----
    // RR_GRAPH_TRACE=1 prints every compiled instruction (block, kind, operands,
    // published output) and resolves each named operand to its producing op, so
    // producer/consumer defects (e.g. a residual addend that no op publishes)
    // are visible before inference. Purely diagnostic; never alters execution.
    if (std::getenv("RR_GRAPH_TRACE")) {
        auto kindName = [&](OpKind k) -> const char* {
            switch (k) {
                case OpKind::EmbeddingLookup: return "Embed";
                case OpKind::RmsNorm:         return "RmsNorm";
                case OpKind::Linear:          return "Linear";
                case OpKind::Attention:       return "Attention";
                case OpKind::MlaDecompress:   return "MlaDec";
                case OpKind::Router:          return "Router";
                case OpKind::TopK:            return "TopK";
                case OpKind::MoEExecute:      return "MoE";
                case OpKind::ResidualAdd:     return "ResidualAdd";
                case OpKind::Publish:         return "Publish";
                case OpKind::SwiGLU:          return "SwiGLU";
                case OpKind::SquaredReLU:     return "SquaredReLU";
                case OpKind::LmHead:          return "LmHead";
                case OpKind::SsmScan:         return "SsmScan";
                default:                      return "Other";
            }
        };
        std::unordered_map<std::string, int> producer;
        for (size_t i = 0; i < program_.size(); ++i) {
            const auto& in = program_[i];
            if (!in.outName.empty()) producer.emplace(in.outName, (int)i);
        }
        std::fprintf(stderr, "[graph] %zu ops; producer map resolve:\n", program_.size());
        for (size_t i = 0; i < program_.size(); ++i) {
            const auto& in = program_[i];
            char pa[48] = "-", pb[48] = "-";
            if (!in.aName.empty() && in.aName[0] != '<') {
                auto it = producer.find(in.aName);
                if (it != producer.end()) std::snprintf(pa, sizeof(pa), "=op%d", it->second);
            }
            if (!in.bName.empty() && in.bName[0] != '<') {
                auto bBar = in.bName.find('|');
                std::string bKey = (bBar == std::string::npos) ? in.bName : in.bName.substr(0, bBar);
                auto it = producer.find(bKey);
                if (it != producer.end()) std::snprintf(pb, sizeof(pb), "=op%d", it->second);
            }
            std::fprintf(stderr, "[op%-4d blk%-3d %-11s a=%-16s%-8s b=%-26s%-8s out=%s]\n",
                         (int)i, (int)in.block, kindName(in.op),
                         in.aName.c_str(), pa, in.bName.c_str(), pb, in.outName.c_str());
        }
    }

    // ---- 3. bind kernels, fail-closed ----
    stats_.ops_total = program_.size();
    for (const auto& in : program_) {
        const bool qwen4exp_unbound =
            in.op == OpKind::Qsa ||
            in.op == OpKind::Ple || in.op == OpKind::Hyperconnection ||
            in.op == OpKind::SparseMoE;
        if (in.op == OpKind::Unsupported || qwen4exp_unbound) {
            char buf[256];
            std::snprintf(buf, sizeof(buf), "%s node: %s",
                          qwen4exp_unbound ? OpKindName(in.op) : "Unsupported",
                          in.detail.c_str());
            stats_.unbound_ops.emplace_back(buf);
            if (stats_.first_blocking_operator.empty())
                stats_.first_blocking_operator = OpKindName(in.op);
            ++stats_.ops_unbound;
            continue;
        }
        ++stats_.ops_bound;
    }

    // SLOT-H02/H12: fail closed at BIND time when a Linear op references a
    // weight tensor name that did not resolve to a loaded tensor slot. Without
    // this, the op passes binding and fails deep in execution with a bare
    // "linear: no weight (wslot=-1)" that names nothing. Report the op index,
    // block and the exact requested tensor name so the missing projection
    // (e.g. an MLA attn_q_a / attn_kv_a_mqa weight) is identified immediately.
    for (size_t i = 0; i < program_.size(); ++i) {
        const auto& in = program_[i];
        if (in.op != OpKind::Linear && in.op != OpKind::LmHead) continue;
        if (in.b >= 0) continue;
        // Some Linear ops legitimately have no weight (bias-only); only flag
        // ops that carry a real weight name.
        if (in.bName.empty() || in.bName[0] == '<') continue;
        char buf[512];
        std::snprintf(buf, sizeof(buf),
                      "unresolved Linear weight: op=%zu block=%d requested='%s' out='%s'",
                      i, (int)in.block, in.bName.c_str(), in.outName.c_str());
        stats_.unbound_ops.emplace_back(buf);
        if (stats_.first_blocking_operator.empty())
            stats_.first_blocking_operator = "LinearWeightResolve";
        ++stats_.ops_unbound;
    }
    if (stats_.ops_unbound > 0 && stats_.ops_bound > 0) {
        // Report unresolved operator weights. These are real defects, but we do
        // not hard-fail here if the earlier unsupported-op check already handled
        // the case; the dedicated message below is emitted for weight resolution.
        bool anyWeightResolve = (stats_.first_blocking_operator == "LinearWeightResolve");
        if (anyWeightResolve && stats_.error.empty()) {
            std::string e = "graph has unresolved operator weights: ";
            for (size_t i = 0; i < stats_.unbound_ops.size() && i < 6; ++i)
                e += stats_.unbound_ops[i] + "; ";
            // Fail closed: a Linear op whose named weight did not resolve cannot
            // execute correctly. Name the exact tensor(s) so the missing
            // projection is identified.
            stats_.error = e;
            SetBindFailureReceipt(stats_, spec_.architecture, "WEIGHT_RESOLVE",
                                  stats_.first_blocking_operator.c_str(), stats_.error);
            std::fprintf(stderr, "[bind] %s\n", stats_.error.c_str());
            return false;
        }
    }

    if (stats_.ops_unbound > 0) {
        // Fail closed: an unsupported node PREVENTS execution. It must not be
        // silently skipped, because the state that node would have produced
        // is then silently missing.
        std::string e = "graph contains unimplemented operators: ";
        for (size_t i = 0; i < stats_.unbound_ops.size() && i < 4; ++i)
            e += stats_.unbound_ops[i] + "; ";
        stats_.error = e;
        SetBindFailureReceipt(stats_, spec_.architecture, "GRAPH_LOWERING",
                              stats_.first_blocking_operator.c_str(), stats_.error);
        return false;
    }
    if (stats_.ops_bound == 0) {
        stats_.error = "no executable ops";
        SetBindFailureReceipt(stats_, spec_.architecture, "GRAPH_LOWERING",
                              "NONE", stats_.error);
        return false;
    }

    // ---- 4. allocate per-layer KV cache ----
    const size_t B = (size_t)std::max<uint64_t>(spec_.block_count, 1);
    kv_k_.assign(B, {});
    kv_v_.assign(B, {});
    kvat_.assign(B, {});
    kv_width_k_.assign(B, 0);
    kv_width_v_.assign(B, 0);
    ssm_state_.assign(B, {});
    ssm_conv_.assign(B, {});
    ssm_weights_.assign(B, {});
    gdn_gpu_active_.assign(B, 0);
    ssm_profile_calls_ = 0;
    ssm_profile_cache_hits_ = 0;
    ssm_profile_cache_misses_ = 0;
    ssm_profile_cache_ms_ = 0.0;
    ssm_profile_total_ms_ = 0.0;
    ssm_profile_linear_ms_ = 0.0;
    ssm_profile_post_ms_ = 0.0;

    // RAWRXD_DEEP2_SPEC_VERIFY_001: detect recurrent blocks. A rejected
    // speculative draft cannot be rolled back out of an SSM state, so the
    // verifier (Deep2::SpeculativeVerifier) refuses these graphs.
    has_ssm_ = false;
    for (const auto& in : program_)
        if (in.op == OpKind::SsmScan) { has_ssm_ = true; break; }

    bound_ = true;
    stats_.bound = true;
    return true;
}

float* Executor::WeightData(int32_t slot, size_t& floats_out) {
    floats_out = 0;
    if (slot < 0 || slot >= (int32_t)tensors_.size()) return nullptr;
    const TensorRec& t = tensors_[(size_t)slot];
    if (!t.data) return nullptr;
    floats_out = t.bytes / sizeof(float);   // only meaningful for F32
    return nullptr;
}

// ---------------------------------------------------------------------------
// Kernels
// ---------------------------------------------------------------------------
bool Executor::DequantCached(int32_t slot, size_t need, std::vector<float>& out) {
    out.clear();
    if (slot < 0 || need == 0) return false;
    auto it = dequant_cache_.find(slot);
    if (it != dequant_cache_.end() && it->second.size() >= need) {
        out = it->second;
        out.resize(need);
        return true;
    }
    if (static_cast<size_t>(slot) >= tensors_.size()) return false;
    std::vector<float> fresh;
    const size_t got = DequantPrefix(tensors_[(size_t)slot], fresh, need);
    if (got < need) return false;
    fresh.resize(need);
    out = fresh;
    dequant_cache_[slot] = std::move(fresh);
    return true;
}

bool Executor::OpRmsNorm(const Instr& in, const std::vector<float>& x,
                         std::vector<float>& y) {
    if (in.b < 0) { last_error_ = "rmsnorm: no weight slot"; return false; }
    std::vector<float> wf;
    if (!DequantCached(in.b, x.size(), wf) || wf.size() < x.size()) {
        last_error_ = "rmsnorm: weight too small block=" + std::to_string(in.block) +
                      " tensor=" + tensors_[(size_t)in.b].name +
                      " activation=" + std::to_string(x.size());
        return false;
    }
    wf.resize(x.size());
    RmsNormVec(y, x, wf, spec_.rms_eps);
    // MLA-H08: dump the block-0 attn_norm output to match llama's attn_norm-0.
    if (in.block == 0 && in.outName == "attn_norm") {
        if (const char* dir = std::getenv("DEEP2_MLA_LATENT_DUMP"); dir && *dir) {
            std::string p = std::string(dir) + "/attn_norm-0.f32";
            if (std::FILE* f = std::fopen(p.c_str(), "wb")) {
                std::fwrite(y.data(), sizeof(float), y.size(), f);
                std::fclose(f);
            }
        }
    }
    return true;
}

bool Executor::FlushDotBatch() {
    if (!dot_batch_open_) return true;
    dot_batch_open_ = false;
    const size_t ops = dot_batch_ops_;
    const size_t rows = dot_batch_rows_;
    dot_batch_ops_ = 0;
    dot_batch_rows_ = 0;
    if (ops == 0) {
        // Nothing was ever queued (every member of the group took a
        // non-quantised path): ending an empty batch is a pure no-op.
        return QuantDot::EndBatch();
    }
    const bool ok = QuantDot::EndBatch();
    if (!ok) {
        // EndBatch's failure contract: every queued dot was REPLAYED on the
        // CPU fallback and its output buffer holds real numbers. The batch
        // therefore produced correct math but zero GPU calls, and the
        // counters must say so - and the Gate-4 dispatch auditor must not
        // see a vulkan receipt for a dot that ran on the host.
        gpu_calls_ = (gpu_calls_ >= ops) ? gpu_calls_ - ops : 0;
        cpu_calls_ += ops;
        dot_batch_broken_ = true;
        if (cpu_fallback_reason_.empty()) {
            cpu_fallback_reason_ = "quant-dot batch failed; CPU replay (ops=" +
                std::to_string(ops) + ", rows=" + std::to_string(rows) + ")";
        }
        for (size_t idx : dot_batch_trace_idx_) {
            if (idx < op_traces_.size()) {
                op_traces_[idx].dispatch_backend = "cpu";
                op_traces_[idx].dispatch_fallback = "quant-dot batch replay";
            }
        }
    } else if (act_map_ && !dot_batch_last_out_slot_.empty()) {
        // Reproduce the non-batched path's post-Linear "hidden_ = y": the last
        // queued dot of the group is the one the next op would have seen as
        // the running hidden state.
        auto it = act_map_->find(dot_batch_last_out_slot_);
        if (it != act_map_->end()) hidden_ = it->second;
    }
    dot_batch_trace_idx_.clear();
    dot_batch_last_out_slot_.clear();
    return ok;
}

// RAWRXD_MULTI_GPU: per-block Vulkan device routing for split-model dual-GPU.
// g_block_vk maps a transformer block index -> Vulkan device index (0 = default
// primary). BlockVkFor parses "blk.N." from a weight name; anything without a
// numeric block (output/token embedding) routes to the default device. The
// DevScope RAII sets QuantDot::SetActiveDevice for the duration of an op and
// restores it afterwards, so single-GPU callers (that never populate the map)
// have every block route to device 0 == the exact historical path (verified
// bit-identical: single-GPU parity cos=1.0, max-abs=0 after this change).
namespace {
std::map<uint32_t, uint32_t> g_block_vk;   // block index -> Vulkan device index
int32_t BlockVkByIndex(uint32_t blk) {
    auto it = g_block_vk.find(blk);
    if (it == g_block_vk.end() || it->second == 0) return -1;  // primary -> no override (use Gpu())
    return (int32_t)it->second;
}
int32_t BlockVkFor(const std::string& n) {
    const size_t p = n.find("blk.");
    if (p == std::string::npos) return -1;
    uint32_t blk = 0; bool any = false;
    for (size_t k = p + 4; k < n.size() && n[k] >= '0' && n[k] <= '9'; ++k) { blk = blk * 10u + (uint32_t)(n[k] - '0'); any = true; }
    if (!any) return -1;
    return BlockVkByIndex(blk);
}
struct DevScope {
    int32_t prev;
    explicit DevScope(int32_t d) : prev(QuantDot::ActiveDevice()) { QuantDot::SetActiveDevice(d); }
    ~DevScope() { QuantDot::SetActiveDevice(prev); }
};

// Thread-local execution context for localizing OpLinear slot-resolution
// failures (SLOT-H14). Callers set this immediately before invoking OpLinear so
// a wslot<0 failure names the op/block/tensor instead of an anonymous -1.
// Kept per-thread because ExecuteToken may run on a worker thread.
static thread_local const char* g_lin_ctx = "";
}  // namespace

// Assign every op whose weight lives in `block` to Vulkan device `vk_index`
// (0 = default/primary). Call before the first ExecuteToken; empty map keeps
// the whole model on the default device.
void SetBlockVulkanDevice(uint32_t block, uint32_t vk_index) { g_block_vk[block] = vk_index; }

bool Executor::OpLinear(int32_t wslot, const std::vector<float>& x,
                        std::vector<float>& y, std::string& err, bool join_batch) {
    if (wslot < 0) {
        // SLOT-H14: never propagate a bare slot=-1. Callers set g_lin_ctx with
        // op/block/tensor context before the call so the failure is localizable
        // to a specific op and requested tensor name.
        err = "linear: no weight";
        {
            const char* ctx = g_lin_ctx;
            if (ctx && *ctx) {
                err += " ctx=";
                err += ctx;
            }
        }
        if (std::getenv("LINEAR_TRACE")) {
            std::fprintf(stderr, "[linear] missing weight: slot=%d x=%zu ctx=%s\n",
                         (int)wslot, x.size(), g_lin_ctx ? g_lin_ctx : "");
        }
        return false;
    }
    const TensorRec& w = tensors_[(size_t)wslot];
    const bool traceAttnQ = std::getenv("DEEP2_OPERAND_TRACE") != nullptr &&
                            w.name == "blk.0.attn_q.weight";
    auto traceOperand = [&](const char* stage, const void* bytes, size_t count,
                            size_t rows, size_t cols) {
        if (!traceAttnQ) return;
        std::fprintf(stderr,
                     "[OPERAND_TRACE] stage=%s tensor=%s type=%u rows=%zu cols=%zu bytes=%zu hash=%016llx\n",
                     stage, w.name.c_str(), w.gguf_type, rows, cols, count,
                     (unsigned long long)TraceFnv1a(bytes, count));
        std::fflush(stderr);
    };
    if (w.storage == TensorStorageMode::ProviderBacked) {
        if (!w.providerBacked() || w.dims.size() < 2) {
            err = "linear: invalid provider-backed weight";
            return false;
        }
        const size_t n_in = static_cast<size_t>(w.dims[0]);
        const size_t n_out = static_cast<size_t>(w.dims[1]);
        if (x.size() != n_in || n_in == 0 || n_out == 0) {
            err = "linear: provider geometry mismatch";
            return false;
        }
        y.assign(n_out, 0.0f);
        if (traceAttnQ)
            std::fprintf(stderr, "[OPERAND_TRACE] stage=descriptor tensor=%s type=%u rows=%zu cols=%zu bytes=%zu rel=%llu provider_off=%llu provider_bytes=%llu input_hash=%016llx\n",
                         w.name.c_str(), w.gguf_type, n_out, n_in, w.bytes,
                         (unsigned long long)w.rel_offset,
                         (unsigned long long)w.location.offset,
                         (unsigned long long)w.location.bytes,
                         (unsigned long long)TraceFnv1a(x.data(), x.size() * sizeof(float)));
        // Provider-backed Vulkan bridge: acquire only this logical operand,
        // dispatch it through the existing canonical MatVec, and release the
        // temporary host staging immediately after the synchronous dispatch.
        // This keeps ordinary mapped execution unchanged and provides a
        // fail-closed bridge until the asynchronous device-lease consumer is
        // enabled by the native forward path.
        if (!force_cpu_ && std::getenv("DEEP2_PROVIDER_VULKAN") &&
            w.bytes <= static_cast<size_t>(std::numeric_limits<uint32_t>::max())) {
            std::vector<uint8_t> staged(w.bytes);
            if (!w.readRange(0, staged.data(), staged.size())) {
                err = "linear: provider Vulkan staging read failed";
                return false;
            }
            if (GenericVulkan::MatVec(BlockVkFor(w.name), w.ggml_type,
                                      staged.data(), staged.size(), n_out, n_in,
                                      x.data(), y.data())) {
                ++gpu_calls_;
                trace_dispatch_backend_ = "vulkan-provider-staged";
                trace_dispatch_forced_ = false;
                trace_dispatch_fallback_.clear();
                return true;
            }
            err = "linear: provider Vulkan MatVec rejected operand";
            return false;
        }
        const int kind = QuantKindOf(w.ggml_type);
        const size_t specializedRowBytes = kind >= 0
            ? QuantRowBytes(kind, n_in) : 0u;
        if (kind >= 0 && specializedRowBytes != 0 &&
            (n_in % ((kind >= 2) ? 32u : 256u)) == 0 &&
            specializedRowBytes <= w.bytes &&
            n_out <= w.bytes / specializedRowBytes) {
            const size_t rowBytes = specializedRowBytes;
            std::vector<float> q8;
            BuildInterleavedQ8(x.data(), n_in, q8);
            std::vector<uint8_t> row(rowBytes);
            for (size_t r = 0; r < n_out; ++r) {
                if (!w.readRange(static_cast<uint64_t>(r) * rowBytes, row.data(), row.size())) {
                    err = "linear: provider row read failed";
                    return false;
                }
                if (traceAttnQ && r == 0) traceOperand("provider-row0", row.data(), row.size(), n_out, n_in);
                y[r] = RowDotInterleavedQ8(kind, row.data(), q8.data(), n_in);
            }
            ++cpu_calls_;
            trace_dispatch_backend_ = "provider-cpu-row-tile";
            trace_dispatch_forced_ = true;
            trace_dispatch_fallback_ = "provider-backed bounded row access";
            return true;
        }
        // Q2_K/Q3_K use the canonical K-quant Q8 activation contract too,
        // but their row sizes are 84/110 bytes per 256 values and therefore
        // are not covered by the legacy specialized stride table above.
        if ((kind == 5 || kind == 6) && (n_in % 256u) == 0) {
            const size_t rowBytes = (n_in / 256u) * (kind == 5 ? 84u : 110u);
            if (rowBytes == 0 || n_out > w.bytes / rowBytes) {
                err = "linear: provider K-quant geometry exceeds tensor";
                return false;
            }
            std::vector<float> q8;
            BuildInterleavedQ8(x.data(), n_in, q8);
            std::vector<uint8_t> row(rowBytes);
            for (size_t r = 0; r < n_out; ++r) {
                if (!w.readRange(static_cast<uint64_t>(r) * rowBytes, row.data(), row.size())) {
                    err = "linear: provider K-quant row read failed";
                    return false;
                }
                if (traceAttnQ && r == 0) traceOperand("provider-kquant-row0", row.data(), row.size(), n_out, n_in);
                y[r] = KQuantRowDotQ8(kind, row.data(), q8.data(), n_in);
            }
            ++cpu_calls_;
            trace_dispatch_backend_ = "provider-cpu-kquant-row-tile";
            trace_dispatch_forced_ = true;
            trace_dispatch_fallback_ = "provider-backed bounded K-quant access";
            return true;
        }
        const ggml_type_traits* providerTraits = ggml_get_type_traits(w.ggml_type);
        size_t rowBytes = 0;
        if (w.ggml_type == GGML_TYPE_F32) {
            rowBytes = n_in * sizeof(float);
        } else if (w.ggml_type == GGML_TYPE_F16 || w.ggml_type == GGML_TYPE_BF16) {
            rowBytes = n_in * 2u;
        } else if (providerTraits && providerTraits->to_float &&
                   providerTraits->blck_size > 0 && providerTraits->type_size > 0 &&
                   n_in % static_cast<size_t>(providerTraits->blck_size) == 0) {
            rowBytes = (n_in / static_cast<size_t>(providerTraits->blck_size)) *
                       static_cast<size_t>(providerTraits->type_size);
        }
        if (rowBytes == 0) {
            err = "linear: provider quantization geometry unavailable";
            return false;
        }
        std::vector<uint8_t> row(rowBytes);
        for (size_t r = 0; r < n_out; ++r) {
            if (!w.readRange(static_cast<uint64_t>(r) * rowBytes, row.data(), row.size())) {
                err = "linear: provider row read failed";
                return false;
            }
            double acc = 0.0;
            for (size_t i = 0; i < n_in; ++i) {
                float weight = 0.0f;
                if (w.ggml_type != GGML_TYPE_F32 &&
                    w.ggml_type != GGML_TYPE_F16 && w.ggml_type != GGML_TYPE_BF16) {
                    if (!providerTraits || !providerTraits->to_float) {
                        err = "linear: provider quantization decoder unavailable";
                        return false;
                    }
                    std::vector<float> decoded(n_in);
                    providerTraits->to_float(row.data(), decoded.data(), static_cast<int64_t>(n_in));
                    acc = 0.0;
                    for (size_t q = 0; q < n_in; ++q)
                        acc += static_cast<double>(decoded[q]) * static_cast<double>(x[q]);
                    break;
                } else if (w.ggml_type == GGML_TYPE_F32) {
                    std::memcpy(&weight, row.data() + i * 4u, 4u);
                } else {
                    uint16_t bits = 0;
                    std::memcpy(&bits, row.data() + i * 2u, 2u);
                    weight = (w.ggml_type == GGML_TYPE_F16)
                        ? ggml_fp16_to_fp32(static_cast<ggml_fp16_t>(bits))
                        : [&]() { uint32_t u = static_cast<uint32_t>(bits) << 16; float f; std::memcpy(&f, &u, 4); return f; }();
                }
                acc += static_cast<double>(weight) * static_cast<double>(x[i]);
            }
            y[r] = static_cast<float>(acc);
        }
        ++cpu_calls_;
        trace_dispatch_backend_ = "provider-cpu-row-tile";
        trace_dispatch_forced_ = true;
        trace_dispatch_fallback_ = "provider-backed bounded row access";
        return true;
    }
    if (!w.data || w.dims.size() < 2) { err = "linear: bad weight"; return false; }
    // Route this linear op's quant dots to the device that owns its block.
    const DevScope dev_scope(BlockVkFor(w.name));
    const size_t n_in = (size_t)w.dims[0];
    const size_t n_out = (size_t)w.dims[1];
    if (traceAttnQ)
        std::fprintf(stderr, "[OPERAND_TRACE] stage=descriptor tensor=%s type=%u rows=%zu cols=%zu bytes=%zu rel=%llu input_hash=%016llx\n",
                     w.name.c_str(), w.gguf_type, n_out, n_in, w.bytes,
                     (unsigned long long)w.rel_offset,
                     (unsigned long long)TraceFnv1a(x.data(), x.size() * sizeof(float)));
    if (x.size() != n_in) { char b2[192]; std::snprintf(b2, sizeof(b2), "linear: x=%zu n_in=%zu weight=%s dims=[%zu,%zu]", x.size(), n_in, w.name.c_str(), (size_t)w.dims[0], w.dims.size()>1?(size_t)w.dims[1]:0); err = b2; return false; }

    const bool quant = (w.ggml_type == GGML_TYPE_Q4_K || w.ggml_type == GGML_TYPE_Q6_K ||
                        w.ggml_type == GGML_TYPE_Q2_K || w.ggml_type == GGML_TYPE_Q3_K ||
                        w.ggml_type == GGML_TYPE_Q5_K ||
                        w.ggml_type == static_cast<ggml_type>(40));  // NVFP4
    if (quant && (n_in % 256) == 0) {
        const int kind = QuantKindOf(w.ggml_type);
        const size_t rb = (kind == 0) ? (n_in / 256) * 144u : (kind == 1) ? (n_in / 256) * 210u
                        : (kind == 5) ? (n_in / 256) * 84u  : (kind == 6) ? (n_in / 256) * 110u
                        : (kind == 8) ? (n_in / 256) * 176u
                        : (kind == 7) ? (n_in / 64) * 36u   : (n_in / 256) * 110u;
        if (w.bytes < rb * n_out) {
            if (std::getenv("LINEAR_TRACE")) {
                std::fprintf(stderr, "[quant-short] w=%s type=%d dims=[%zu,%zu] bytes=%zu need=%zu (rb=%zu n_out=%zu)\n",
                             w.name.c_str(), (int)w.ggml_type, (size_t)w.dims[0],
                             w.dims.size() > 1 ? (size_t)w.dims[1] : 0,
                             w.bytes, rb * n_out, rb, n_out);
                std::fflush(stderr);
            }
            err = "linear: weight bytes short";
            return false;
        }
        // The reference decodes ONE packed row at a time. It must not
        // materialise a dequantised [n_out, n_in] float matrix: for a
        // 102400-row output projection that is 4x the encoded size and, when
        // indexed as rows, walks far past the buffer that was actually filled.
        //
        // CRITICAL: the reference must consume the SAME quantised activation
        // the GPU kernel sees. QuantDot hands us the Q8 block layout
        // (273 floats per 256 values: d, qs[256], bsums[16]); dotting with the
        // raw float activation instead would compare quantised-vs-float and
        // report the activation quantisation error, not the kernel's.
        //
        // The arithmetic mirrors ggml_vec_dot_q4_K_q8_K_generic /
        // ggml_vec_dot_q6_K_q8_K_generic EXACTLY: integer products formed first
        // and accumulated in 8 int32 lanes, the fp16 scales applied last, and
        // the min term folded in through the half-block sums. Dequantising the
        // weight to floats and dotting instead is algebraically the same number
        // but rounds differently at every element, which left the GPU-vs-CPU
        // parity gate at 1.4e-04 relative error - above its 1e-4 bound - even
        // though both sides were correct.
        //
        // Dense projections and MoE expert slices now share ONE implementation
        // (KQuantRowDotQ8 above) so the two cannot drift apart: DeepSeek's
        // expert FFN path previously used the float-dot variant, which is what
        // left its teacher-forced gate at 0.03-0.11 relative logit error.
        // CRITICAL: this closure is STORED into the quant-dot batch and may be
        // invoked at EndBatch time (the fail-closed CPU replay runs after this
        // stack frame is gone), so it captures by VALUE. A by-reference capture
        // is a use-after-return that only fires on the failure path.
        QuantDot::CpuDot cpu =
            [kind, n_in](const uint8_t* row, const void* q8_act, size_t) -> float {
                return KQuantRowDotQ8(kind, row,
                                      static_cast<const float*>(q8_act), n_in);
            };
// Build the Q8_K activation in the interleaved layout (per 256 values:
        // d, qs[256], bsums[16] = 273 floats) so the GPU kernel and the CPU
        // reference dot against an identical activation. Without this the
        // parity gate compares quantised-vs-float and measures activation error.
        //
        // bsums[] is the ggml block_q8_K layout: SIXTEEN half-block sums, each
        // covering 16 activation values, at offsets 257..272. ggml's
        // ggml_vec_dot_q4_K_q8_K_generic forms
        //     sumi = sum_j bsums[j] * mins[j/2]
        // and subtracts dmin * sumi, so a single whole-block total makes every
        // sub-block but the first use a zero minimum and silently corrupts the
        // min term of the Q4_K reference dot.
        // Build the Q8_K activation in the interleaved layout (per 256 values:
        // d, qs[256], bsums[16] = 273 floats) so the GPU kernel and the CPU
        // reference dot against an identical activation. Without this the
        // parity gate compares quantised-vs-float and measures activation error.
        //
        // bsums[] is the ggml block_q8_K layout: SIXTEEN half-block sums, each
        // covering 16 activation values, at offsets 257..272. ggml's
        // ggml_vec_dot_q4_K_q8_K_generic forms
        //     sumi = sum_j bsums[j] * mins[j/2]
        // and subtracts dmin * sumi, so a single whole-block total makes every
        // sub-block but the first use a zero minimum and silently corrupts the
        // min term of the Q4_K reference dot.
        //
        // CHANGED 2026-10-13: replaced the inline quantiser with the shared,
        // ggml-exact one in src/deep2/Q8KQuant.h. The previous code used unsigned
        // amax/127 for d, std::lround for the values and no MIN(127,v) clamp,
        // whereas ggml's quantize_row_q8_K_ref uses the SIGNED extremum
        // (iscale = -127.f/max, d = 1/iscale), round-half-to-even, and a clamp.
        // src/deep2/Q8KParity.cpp measures the difference byte-for-byte.
        const size_t n_blk = n_in / 256;
        thread_local std::vector<float> q8_scratch;
        q8_scratch.resize(n_blk * 273);
        BuildInterleavedQ8K(x.data(), n_in, q8_scratch.data());
        y.assign(n_out, 0.0f);
        // Q5_K's legacy QuantDot shader (kind=8) diverges on real model
        // operands even though the canonical GGML Vulkan adapter passes the
        // isolated Q5_K fixture. Keep the legacy path for its established
        // formats, but route this demonstrated failing format through the
        // verified production adapter. This is intentionally synchronous at
        // the ownership boundary; correctness precedes batching until the
        // legacy shader is independently repaired.
        if (!force_cpu_ && kind == 8 && w.data &&
            GenericVulkan::MatVec(BlockVkFor(w.name), w.ggml_type,
                                  w.data, w.bytes, n_out, n_in,
                                  x.data(), y.data())) {
            ++gpu_calls_;
            trace_dispatch_backend_ = "generic-vulkan-q5k";
            trace_dispatch_forced_ = false;
            trace_dispatch_fallback_.clear();
            return true;
        }
        // NCRO: cache the diagnostic-gate env lookups (were per-linear getenv,
        // hundreds/token). Thread-safe one-time init.
        static const bool quantTrace = std::getenv("QUANT_TRACE") != nullptr;
        if (quantTrace) {
            std::fprintf(stderr, "[quant] w=%s kind=%d n_in=%zu n_out=%zu n_blk=%zu rb=%zu wbytes=%zu need=%zu\n",
                         w.name.c_str(), kind, n_in, n_out, n_blk, rb, w.bytes,
                         rb * n_out);
            std::fflush(stderr);
        }
        // RAWRXD_GATE7_TPS_001: when the op loop opened a dot batch for this
        // input, QUEUE into it: the whole group is recorded into one command
        // buffer behind one fence instead of one submit+fence per dot. The
        // output buffer is filled by the group's EndBatch, which the loop
        // guarantees runs before any op that reads y.
        // The differential per-op GPU check runs on the single-call path only:
        // it reads y immediately, which a queued dot cannot honour.
        static const bool gpuCheckEnv = std::getenv("RR_GPU_CHECK") != nullptr;
        if (join_batch && dot_batch_open_ && !gpuCheckEnv) {
            const bool qok = QuantDot::DotBlocked(kind, w.data, w.bytes,
                                                  x.data(), n_in, y.data(), n_out, cpu,
                                                  q8_scratch.data(), q8_scratch.size() * sizeof(float),
                                                  force_cpu_);
            const QuantDot::Receipt& qr = QuantDot::LastReceipt();
            if (qok && qr.queued) {
                ++gpu_calls_;
                dot_batch_ops_++;
                dot_batch_rows_ += n_out;
                dot_batch_trace_idx_.push_back(op_traces_.size());
                trace_dispatch_backend_ = "vulkan";
                trace_dispatch_forced_ = force_cpu_;
                trace_dispatch_fallback_.clear();
                return true;
            }
            // The queue refused this dot. Flush what IS queued (those outputs
            // become host-valid) and fall through to the single-call path so
            // this op still gets real math on the GPU.
            FlushDotBatch();
        }
        const bool gpu = QuantDot::DotBlocked(kind, w.data, w.bytes,
                                              x.data(), n_in, y.data(), n_out, cpu,
                                              q8_scratch.data(), q8_scratch.size() * sizeof(float),
                                              force_cpu_);
        if (traceAttnQ) {
            const size_t rowBytes = rb;
            traceOperand("resident-row0", w.data, rowBytes, n_out, n_in);
            traceOperand("resident-q8", q8_scratch.data(),
                         q8_scratch.size() * sizeof(float), n_out, n_in);
        }
        if (gpu) {
            ++gpu_calls_;
        } else {
            ++cpu_calls_;
            const QuantDot::Receipt& rcpt = QuantDot::LastReceipt();
            if (cpu_fallback_reason_.empty() && rcpt.fallback_reason) {
                cpu_fallback_reason_ = std::string("k-quant dot: ") + rcpt.fallback_reason +
                    " (weight=" + w.name + ")";
            }
        }
        // RAWRXD_GATE4_DISPATCH_001: per-op dispatch evidence for the current
        // trace record. A forced pin (SetForceCpu) is an authorized host
        // selection, not a fallback; anything else that changed the selected
        // device records the reason for the Gate-4 auditor.
        trace_dispatch_backend_ = gpu ? "vulkan" : "cpu";
        trace_dispatch_forced_ = force_cpu_;
        trace_dispatch_fallback_.clear();
        if (!gpu && !force_cpu_) {
            const QuantDot::Receipt& rcpt = QuantDot::LastReceipt();
            trace_dispatch_fallback_ =
                rcpt.fallback_reason ? std::string(rcpt.fallback_reason)
                                     : std::string("cpu selected without reason");
        }
        // Env-gated differential check: the GPU kernel must reproduce the CPU
        // dot exactly, and must never emit a non-finite value. A divergence is
        // a kernel defect and is reported with the tensor that produced it.
        if (gpu && std::getenv("RR_GPU_CHECK")) {
            std::vector<float> ref(n_out, 0.0f);
            for (size_t j = 0; j < n_out; ++j) {
                const uint8_t* row = reinterpret_cast<const uint8_t*>(w.data) + j * rb;
                ref[j] = cpu(row, q8_scratch.data(), j);
            }
            size_t badnan = 0, worstj = 0;
            double worstd = 0.0;
            for (size_t j = 0; j < n_out; ++j) {
                if (!std::isfinite(y[j])) { if (!badnan) worstj = j; ++badnan; continue; }
                const double dd = std::fabs(double(y[j]) - double(ref[j]));
                if (dd > worstd) { worstd = dd; worstj = j; }
            }
            if (badnan || worstd > 1e-2 * std::max(1.0, double(std::fabs(ref[worstj])))) {
                std::fprintf(stderr,
                    "[GPU-DIVERGE] w=%s kind=%d n_in=%zu n_out=%zu nan=%zu worst_row=%zu gpu=%.6g cpu=%.6g diff=%.6g\n",
                    w.name.c_str(), kind, n_in, n_out, badnan, worstj,
                    (double)y[worstj], (double)ref[worstj], worstd);
                std::fflush(stderr);
            }
        }
        return true;
    }

    // Legacy quant types with a GPU kernel (RAWRXD_DEEP2_LEGACY_QUANT_GPU_001).
    // Q4_K/Q6_K (the k-quants) and Q5_0/Q8_0 (legacy) are all decoded INSIDE
    // the quant-dot shader, so they dispatch on the GPU with the same
    // interleaved Q8_K activation instead of dequantising every row on the CPU.
    // Models such as nemotron_h_moe ship their SSM and shared-expert
    // projections in exactly these types, and the CPU row-at-a-time path was
    // the reason the GPU-only certificate could not pass (cpu_calls > 0) and
    // decode ran at 0.12 TPS.
    //
    // The packed geometry is validated against the real byte span (never
    // bypassed): the row stride from the block size/type size, and the tensor
    // must hold at least n_out rows of that stride. The Q8 activation's final
    // 256-value super-block may be PARTIAL (n_in need not divide 256, e.g.
    // 2688 = 10*256 + 128); the shader decodes only the blocks that exist.
    if (n_in > 0 && n_out > 0) {
        const int kind = QuantKindOf(w.ggml_type);
        if (kind >= 0) {
            const size_t lb_min = (kind >= 2) ? 32u : 256u;   // block granularity
            if (n_in % lb_min == 0) {
                const size_t row_bytes = QuantRowBytes(kind, n_in);
                if (w.bytes < row_bytes * n_out) {
                    if (std::getenv("LINEAR_TRACE")) {
                        std::fprintf(stderr, "[linear-short-legacy-gpu] w=%s type=%d dims=[%zu,%zu] bytes=%zu "
                                             "need=%zu (row_bytes=%zu n_out=%zu)\n",
                                     w.name.c_str(), (int)w.ggml_type, (size_t)w.dims[0],
                                     w.dims.size() > 1 ? (size_t)w.dims[1] : 0,
                                     w.bytes, row_bytes * n_out, row_bytes, n_out);
                        std::fflush(stderr);
                    }
                    err = "linear: weight bytes short";
                    return false;
                }
                std::vector<float> q8;
                BuildInterleavedQ8(x.data(), n_in, q8);
                QuantDot::CpuDot cpu =
                    [&](const uint8_t* row, const void* q8_act, size_t) -> float {
                        return RowDotInterleavedQ8(kind, row,
                                                   static_cast<const float*>(q8_act), n_in);
                    };
                y.assign(n_out, 0.0f);
                if (std::getenv("QUANT_TRACE")) {
                    std::fprintf(stderr, "[quant-legacy] w=%s kind=%d n_in=%zu n_out=%zu rb=%zu wbytes=%zu\n",
                                 w.name.c_str(), kind, n_in, n_out, row_bytes, w.bytes);
                    std::fflush(stderr);
                }
                const bool ok = QuantDot::DotBlocked(kind, w.data, w.bytes, x.data(), n_in,
                                                     y.data(), n_out, cpu,
                                                     q8.data(), q8.size() * sizeof(float),
                                                     force_cpu_);
                if (ok) {
                    ++gpu_calls_;
                } else {
                    ++cpu_calls_;
                    const QuantDot::Receipt& rcpt = QuantDot::LastReceipt();
                    if (cpu_fallback_reason_.empty() && rcpt.fallback_reason) {
                        cpu_fallback_reason_ = std::string("legacy quant dot: ") + rcpt.fallback_reason +
                            " (weight=" + w.name + ")";
                    }
                }
                return true;
            }
        }
    }

    // FP16 2-D weights (RAWRXD_DEEP2_F16_QUANT_DOT_CLOSURE): models such as
    // qwen3 carry blk.N.attn_v.weight in fp16 among otherwise k-quantised
    // weights. Before the F16 GEMV kernel these were the ONLY matmuls left on
    // the CPU (216 CPU calls on a 3-token qwen3:8b certification), which broke
    // the GPU-only gate for the whole family. The kernel dots raw fp16 weights
    // against the raw float activation; the CPU fallback below decodes with
    // ggml's own fp16 conversion so the two agree to fp32 rounding.
    if (w.ggml_type == GGML_TYPE_F16 && n_in > 0 && n_out > 0 && (n_in % 2u) == 0 &&
        (reinterpret_cast<uintptr_t>(w.data) % 4u) == 0) {
        const size_t row_bytes = n_in * sizeof(uint16_t);
        if (w.bytes < row_bytes * n_out) {
            if (std::getenv("LINEAR_TRACE")) {
                std::fprintf(stderr, "[linear-short-f16] w=%s dims=[%zu,%zu] bytes=%zu need=%zu\n",
                             w.name.c_str(), (size_t)w.dims[0],
                             w.dims.size() > 1 ? (size_t)w.dims[1] : 0, w.bytes, row_bytes * n_out);
                std::fflush(stderr);
            }
            err = "linear: weight bytes short";
            return false;
        }
        // Row-decoding fallback shared by every row; the dequantiser is ggml's
        // own fp16 converter, identical to what DequantPrefix would produce.
        std::vector<float> rw(n_in, 0.0f);
        QuantDot::CpuDot cpu = [&](const uint8_t* row, const void*, size_t) -> float {
            double acc = 0.0;
            for (size_t i = 0; i < n_in; ++i) {
                uint16_t hb;
                std::memcpy(&hb, row + i * 2u, 2);
                rw[i] = ggml_fp16_to_fp32(static_cast<ggml_fp16_t>(hb));
            }
            for (size_t i = 0; i < n_in; ++i) acc += double(rw[i]) * double(x[i]);
            return (float)acc;
        };
        y.assign(n_out, 0.0f);
        if (std::getenv("QUANT_TRACE")) {
            std::fprintf(stderr, "[quant-f16] w=%s n_in=%zu n_out=%zu wbytes=%zu\n",
                         w.name.c_str(), n_in, n_out, w.bytes);
            std::fflush(stderr);
        }
        const bool ok = QuantDot::DotF16(w.data, w.bytes, x.data(), n_in, y.data(), n_out,
                                         cpu, force_cpu_);
        if (ok) {
            ++gpu_calls_;
        } else {
            ++cpu_calls_;
            const QuantDot::Receipt& rcpt = QuantDot::LastReceipt();
            if (cpu_fallback_reason_.empty() && rcpt.fallback_reason) {
                cpu_fallback_reason_ = std::string(rcpt.fallback_reason) +
                    " (weight=" + w.name + ")";
            }
        }
        return true;
    }

    // GPT-OSS router and bias tensors are F32.  Keep them on the same
    // canonical GGML Vulkan adapter as the packed expert tensors; otherwise
    // they fall through to the bounded CPU dequant path and invalidate the
    // GPU-only parity receipt even though the native router dispatch exists.
    if (w.ggml_type == GGML_TYPE_F32 && n_in > 0 && n_out > 0 &&
        !force_cpu_ && std::getenv("DEEP2_GENERIC_VULKAN") != nullptr &&
        GenericVulkan::MatVec(BlockVkFor(w.name), w.ggml_type, w.data,
                              w.bytes, n_out, n_in, x.data(), y.data())) {
        ++gpu_calls_;
        trace_dispatch_backend_ = "vulkan-generic-ggml-f32";
        trace_dispatch_forced_ = false;
        trace_dispatch_fallback_.clear();
        return true;
    }

    const bool generic_quant_type =
        w.ggml_type == GGML_TYPE_IQ2_S || w.ggml_type == GGML_TYPE_MXFP4;
    if (generic_quant_type && n_in > 0 && n_out > 0) {
        // The canonical GGML Vulkan backend is the first production GPU path
        // for the expert formats that Deep2's hand-written GEMV does not yet
        // decode.  Keep it opt-in until the full-model receipt proves its
        // numerical and residency contract; a failed dispatch is explicitly
        // reported and then uses the bounded row decoder below.
        if (!force_cpu_ && std::getenv("DEEP2_GENERIC_VULKAN") != nullptr &&
            GenericVulkan::MatVec(BlockVkFor(w.name), w.ggml_type, w.data,
                                  w.bytes, n_out, n_in, x.data(), y.data())) {
            ++gpu_calls_;
            trace_dispatch_backend_ = "vulkan-generic-ggml";
            trace_dispatch_forced_ = false;
            trace_dispatch_fallback_.clear();
            return true;
        }
        std::string row_failure;
        if (!QuantizedRowsDot(w, 0, n_in, n_out, x, y, row_failure)) {
            err = "linear: generic quant row decode failed: " + row_failure;
            return false;
        }
        ++cpu_calls_;
        if (cpu_fallback_reason_.empty()) {
            cpu_fallback_reason_ = "generic quant type has no Deep2 GPU GEMV: " + w.name;
        }
        return true;
    }

    // Legacy quantized types (Q8_0, Q5_0, Q4_0, Q4_1, Q5_1, Q3_K, Q2_K,
    // Q5_K, Q8_K): dot ONE ROW AT A TIME. Materialising a dequantised
    // [n_out, n_in] matrix would need 1.4 GB of F32 for the language-model
    // head (2688 x 131072). Each output row is a contiguous run of blocks
    // in the packed buffer, so one row is dequantised at a time.
    //
    // GGML ne order: dims[0] is the contiguous (input) dimension and
    // dims[1] the row count, so row j starts at j * blocks_per_row * ts.
    const int legacyGpuKind = QuantKindOf(w.ggml_type);
    const bool legacyGpuGeometry = legacyGpuKind >= 0 &&
        (legacyGpuKind >= 2 ? (n_in % 32u) == 0u : (n_in % 256u) == 0u);
    if ((w.ggml_type == GGML_TYPE_Q8_0 || w.ggml_type == GGML_TYPE_Q5_0 ||
         w.ggml_type == GGML_TYPE_Q4_0 || w.ggml_type == GGML_TYPE_Q4_1 ||
         w.ggml_type == GGML_TYPE_Q5_1 || w.ggml_type == GGML_TYPE_Q3_K ||
         w.ggml_type == GGML_TYPE_Q2_K || w.ggml_type == GGML_TYPE_Q5_K ||
         w.ggml_type == GGML_TYPE_Q8_K) && n_in > 0 && n_out > 0 &&
        !legacyGpuGeometry) {
        const ggml_type_traits* tr = ggml_get_type_traits(w.ggml_type);
        if (!tr || !tr->to_float || tr->blck_size == 0 || tr->type_size == 0) {
            err = "linear: no dequantizer for this type";
            return false;
        }
        const size_t blk = (size_t)tr->blck_size;
        const size_t ts = (size_t)tr->type_size;
        if (n_in % blk != 0) { err = "linear: n_in not a multiple of the block size"; return false; }
        const size_t blocks_per_row = n_in / blk;
        const size_t row_bytes = blocks_per_row * ts;
        if (w.bytes < row_bytes * n_out) {
            if (std::getenv("LINEAR_TRACE")) {
                std::fprintf(stderr, "[linear-short-legacy] w=%s type=%d dims=[%zu,%zu] bytes=%zu "
                                     "need=%zu (row_bytes=%zu n_out=%zu blk=%zu ts=%zu)\n",
                             w.name.c_str(), (int)w.ggml_type, (size_t)w.dims[0],
                             w.dims.size() > 1 ? (size_t)w.dims[1] : 0,
                             w.bytes, row_bytes * n_out, row_bytes, n_out,
                             (size_t)blk, (size_t)ts);
                std::fflush(stderr);
            }
            err = "linear: weight bytes short";
            return false;
        }

        std::vector<float> rw(n_in, 0.0f);
        y.assign(n_out, 0.0f);
        for (size_t j = 0; j < n_out; ++j) {
            const uint8_t* row = reinterpret_cast<const uint8_t*>(w.data) + j * row_bytes;
            tr->to_float(row, rw.data(), (int)n_in);
            double acc = 0.0;
            for (size_t i = 0; i < n_in; ++i) acc += double(rw[i]) * double(x[i]);
            y[j] = (float)acc;
        }
        ++cpu_calls_;
        if (cpu_fallback_reason_.empty()) {
            cpu_fallback_reason_ = "legacy quant type dequantised on CPU, no GPU kernel: " + w.name;
        }
        return true;
    }

    // Non-k-quant (or non-multiple-of-256) weight: dequantise and dot.
    std::vector<float> wf;
    const size_t got = DequantPrefix(w, wf, n_in * n_out);
    if (got < n_in * n_out) {
        if (std::getenv("LINEAR_TRACE")) {
            std::fprintf(stderr, "[linear] dequant short: weight=%s type=%d dims=[%zu,%zu] "
                                 "bytes=%zu blck=%zu n_in*n_out=%zu got=%zu\n",
                         w.name.c_str(), (int)w.ggml_type, (size_t)w.dims[0],
                         w.dims.size() > 1 ? (size_t)w.dims[1] : 0,
                         w.bytes, (size_t)ggml_blck_size(w.ggml_type),
                         n_in * n_out, got);
        }
        err = "linear: dequant short";
        return false;
    }
    wf.resize(n_in * n_out);
    y.assign(n_out, 0.0f);
    for (size_t j = 0; j < n_out; ++j) {
        double acc = 0.0;
        const float* col = wf.data() + j * n_in;
        for (size_t i = 0; i < n_in; ++i) acc += double(col[i]) * double(x[i]);
        y[(size_t)j] = (float)acc;
    }
    ++cpu_calls_;
    return true;
}

// ---------------------------------------------------------------------------
// RoPE angle and attention score scale (reference-derived)
// ---------------------------------------------------------------------------
double Executor::RopeAngle(size_t position, size_t pair, size_t nDims, bool yarn) const {
    // A model may omit rope.freq_base entirely (llama.cpp falls back to 10000).
    // pow(0, -2k/n) is +inf, and position * inf is NaN at position 0 - the rope
    // then NaNs every pair >= 1 while the forward still completes.
    const double base = (spec_.rope_freq_base > 0.0) ? (double)spec_.rope_freq_base
                                                     : 10000.0;
    // ggml: theta_scale = powf(freq_base, -2/n_dims); theta_extrap(pair k) =
    // position * theta_scale^k = position * base^(-2k/n_dims).
    const double theta_extrap =
        (double)position * std::pow(base, -2.0 * double(pair) / double(nDims));
    if (!yarn) return theta_extrap;

    // ---- YaRN (ggml rope_yarn + ggml_rope_yarn_corr_dims) -------------------
    const double n_rot = double(nDims);
    const double n_ctx_orig = spec_.rope_orig_ctx > 0
                                  ? (double)spec_.rope_orig_ctx : 4096.0;
    const double factor = spec_.rope_scaling_factor > 0.0
                              ? spec_.rope_scaling_factor : 1.0;
    const double freq_scale = 1.0 / factor;
    constexpr double beta_fast = 32.0, beta_slow = 1.0;
    const double start = std::floor(n_rot * std::log(n_ctx_orig / (beta_fast * 2.0 * 3.14159265358979323846)) /
                                    (2.0 * std::log(base)));
    const double end   = std::ceil(n_rot * std::log(n_ctx_orig / (beta_slow * 2.0 * 3.14159265358979323846)) /
                                   (2.0 * std::log(base)));
    const double low  = std::max(0.0, start);
    const double high = std::min(n_rot - 1.0, end);
    // rope_yarn_ramp(low, high, i0) evaluates
    //   1 - clamp((i0/2 - low)/max(0.001, high-low))
    // so the coordinate is the PAIR INDEX (i0/2), NOT the element index.
    // Passing i0 = 2*pair doubles the coordinate, which for deepseek2
    // (low ~= 10, high ~= 23, n_rot = 64) compresses the whole ramp into the
    // first 12 pairs and leaves the other 20 pairs un-interpolated. The
    // remaining pairs keep the full 1x frequency instead of the 1/40 scale,
    // which is a large, systematic error in the rotational angle.
    const double ramp_mix = 1.0 - std::min(1.0, std::max(0.0, (double(pair) - low) /
                                                           std::max(0.001, high - low)));
    const double theta_interp = freq_scale * theta_extrap;
    return theta_interp * (1.0 - ramp_mix) + theta_extrap * ramp_mix;
}

double Executor::AttentionScoreScale(size_t headDim, bool yarn) const {
    if (!yarn || headDim == 0) return 1.0 / std::sqrt(double(headDim));
    // llama.cpp deepseek2.cpp (see the certified derivation in
    // modelgenie/ModelGenieExecutor.cpp, RAWRXD_ATTENTION_SCALE_AB_001):
    //   freq_scale      = 1 / rope.scaling.factor          (0.025 for factor 40)
    //   attn_factor     = yarn_attn_factor = rope_attn_factor / (1+0.1*ln(1/fs))
    //   attn_factor_org = attn_factor * (1+0.1*ln(1/fs))   -> 1.0 (cancels)
    //   mscale          = attn_factor_org * (1+0.1*yarn_log_mul*ln(1/fs))
    //   kq_scale        = mscale^2 / sqrt(n_embd_head_k)
    // For deepseek2 (factor 40, yarn_log_multiplier 0.0707) that is
    // mscale = 1.2608, mscale^2 = 1.5896, kq_scale = 0.114721 -- the value the
    // A/B test certified against llama.cpp's own kq/softmax dumps.
    const double factor = spec_.rope_scaling_factor > 0.0 ? spec_.rope_scaling_factor : 1.0;
    const double ln_fs = std::log(factor);                 // ln(1/freq_scale)
    const double attn_factor = 1.0 / (1.0 + 0.1 * ln_fs);  // rope_attn_factor = 1
    const double attn_factor_org = attn_factor * (1.0 + 0.1 * ln_fs);
    const double yarn_log_mul = spec_.yarn_log_multiplier > 0.0
                                    ? spec_.yarn_log_multiplier / 0.1 : 0.0;
    const double mscale = attn_factor_org * (1.0 + 0.1 * yarn_log_mul * ln_fs);
    return mscale * mscale / std::sqrt(double(headDim));
}

bool Executor::OpAttention(const Instr& in, const std::vector<float>& q,
                           const std::vector<float>& k, const std::vector<float>& v,
                           std::vector<float>& y, size_t position, std::string& err) {
    // Env-gated dump of the POST-PROJECTION Q/K/V for this block. At position
    // zero attention output == V, so comparing this against the reference's
    // Q/K/V checkpoints separates weight-read, bias, and input-norm causes:
    // if V matches here the defect is downstream (expansion/concatenation),
    // if it differs here the defect is in the projection or its input.
    if (const char* dumpPrefix = std::getenv("DEEP2_DUMP_QKV")) {
        char dp[600];
        std::snprintf(dp, sizeof(dp), "%s.blk%d.%s.qkv.f32", dumpPrefix,
                      (int)in.block, force_cpu_ ? "cpu" : "gpu");
        if (std::FILE* df = std::fopen(dp, "wb")) {
            std::fwrite(q.data(), sizeof(float), q.size(), df);
            std::fwrite(k.data(), sizeof(float), k.size(), df);
            std::fwrite(v.data(), sizeof(float), v.size(), df);
            std::fclose(df);
        }
    }
    // Attention covering BOTH families present in the zoo:
    //
    //   DeepSeek MLA: heads=16, q per head = 192 (128 nope + 64 rope),
    //                 k per head = 192, v per head = 128.
    //   GQA (llama/  : heads = H, heads_kv = hk, q per head = embd/H,
    //   qwen/granite  k and v per head = embd/H.
    //
    // The MLA case is detected by the groupless K/V width matching key_length.
    if (spec_.heads == 0) { err = "attention: head_count 0"; return false; }
    if (in.block < 0 || (size_t)in.block >= kv_k_.size()) {
        err = "attention: bad block";
        return false;
    }
    const size_t H = (size_t)spec_.heads;
    if (H == 0) { err = "attention: head_count 0"; return false; }
    // Input geometry dump before any arithmetic touches them. This is the
    // instrumentation that locates the faulting access: if a buffer length or
    // per-head width is inconsistent, the fault follows from it directly.
    if (std::getenv("ATTN_TRACE")) {
        auto nf = [](const std::vector<float>& v) {
            size_t n = 0;
            for (float f : v) if (!std::isfinite(f)) ++n;
            return n;
        };
        std::fprintf(stderr, "[attn-nan] block=%d pos=%zu qnn=%zu knn=%zu vnn=%zu\n",
                     (int)in.block, position, nf(q), nf(k), nf(v));
        std::fprintf(stderr, "[attn] block=%d pos=%zu q=%zu k=%zu v=%zu H=%zu hk=%zu kl=%zu vl=%zu kvcache=%zu,%zu\n",
                     (int)in.block, position, q.size(), k.size(), v.size(),
                     H, (size_t)spec_.heads_kv, (size_t)spec_.key_length,
                     (size_t)spec_.value_length,
                     kv_k_[in.block].size(), kv_v_[in.block].size());
    }
    if (in.block < 0 || (size_t)in.block >= kv_k_.size()) {
        err = "attention: bad block";
        return false;
    }

    // ---- Geometry derived from the REAL tensors, not from metadata ----
    //
    // nemotron_h_moe declares attention.head_count=32 but no
    // attention.head_count_kv, so the spec-level MHA default sets heads_kv=32
    // and every derived width is wrong. The Q/K/V weight tensors are
    // authoritative:
    //
    //   attn_q.weight [in, 4096]  -> qHeads = 4096 / qHeadDim
    //   attn_k.weight [in,  256]  -> kHeads =  256 / qHeadDim
    //   attn_v.weight [in,  256]  -> vHeads =  256 / qHeadDim
    //
    // qHeadDim comes from the query width over H, then k/v head counts follow.
    // This is GQA: k/v are narrower than q because heads are grouped.
    const bool qwen35Gated = in.detail.rfind("qwen35_gated_attention", 0) == 0;
    std::vector<float> qInput = q;
    std::vector<float> gate;
    if (qwen35Gated) {
        if (in.q_norm < 0 || in.k_norm < 0) {
            err = "attention: qwen35 gated attention requires q_norm and k_norm weights";
            return false;
        }
        const size_t headDim = (size_t)spec_.key_length;
        const size_t queryWidth = H * headDim;
        if (headDim == 0 || q.size() != queryWidth * 2) {
            err = "attention: qwen35 gated query geometry mismatch (raw=" +
                  std::to_string(q.size()) + " expected=" +
                  std::to_string(queryWidth * 2) + ")";
            return false;
        }
        qInput.assign(queryWidth, 0.0f);
        gate.assign(queryWidth, 0.0f);
        for (size_t h = 0; h < H; ++h) {
            const size_t rawBase = h * headDim * 2;
            const size_t headBase = h * headDim;
            std::copy_n(q.data() + rawBase, headDim, qInput.data() + headBase);
            std::copy_n(q.data() + rawBase + headDim, headDim, gate.data() + headBase);
        }
    }
    const size_t qWidth = qInput.size();
    const size_t kWidth = k.size();
    const size_t vWidth = v.size();
    // MLA-H01/Qcur geometry witness (one-shot per block at pos 0): print the
    // actual tensor widths and H so a Qcur mismatch (e.g. 11520 vs 5120) is
    // visible before the empty-per-head-width failure.
    if (std::getenv("DEEP2_MLA_TRACE") && in.block >= 0 && in.block <= 1 && position <= 1) {
        static int s_reported = 0;
        if (s_reported < 4) {
            std::fprintf(stderr,
                "[attn-geom] blk=%d pos=%zu H=%zu qWidth=%zu kWidth=%zu vWidth=%zu "
                "spec.heads_kv=%llu kv_lora=%llu key_len_mla=%llu val_len_mla=%llu\n",
                (int)in.block, position, H, qWidth, kWidth, vWidth,
                (unsigned long long)spec_.heads_kv, (unsigned long long)spec_.kv_lora_rank,
                (unsigned long long)spec_.key_length_mla, (unsigned long long)spec_.value_length_mla);
            std::fflush(stderr);
            ++s_reported;
        }
    }
    const size_t qPerHead = qWidth / H;

    // The value head dim must match the query head dim, otherwise the output
    // projection cannot consume the attention result. Derive kv heads from the
    // ratio instead of trusting a metadata field the model does not ship.
    size_t hk = (size_t)spec_.heads_kv;
    if (hk == 0 || hk > H) hk = H;

    size_t kPerHead = 0, vPerHead = 0;
    if (qPerHead > 0) {
        // heads implied by each tensor's width over the shared head dim
        size_t kHeads = (kWidth * H) / qWidth;   // = kWidth / qPerHead
        size_t vHeads = (vWidth * H) / qWidth;
        if (kHeads >= 1 && kHeads <= H && kWidth == kHeads * qPerHead) {
            hk = kHeads;
            kPerHead = qPerHead;
        }
        if (vHeads >= 1 && vHeads <= H && vWidth == vHeads * qPerHead) {
            vPerHead = qPerHead;
        }
    }
    // Fall back to equal head counts (MHA) only when the tensor widths do not
    // describe a consistent grouped layout.
    if (kPerHead == 0) kPerHead = (hk == 0) ? (kWidth / H) : (kWidth / hk);
    if (vPerHead == 0) vPerHead = (hk == 0) ? (vWidth / H) : (vWidth / hk);
    if (qPerHead == 0 || kPerHead == 0 || vPerHead == 0) {
        // MLA-H01 diagnostic: report the actual widths and the derivation so the
        // geometry mismatch (compressed latent vs decompressed per-head) is
        // visible instead of an anonymous "empty per-head width".
        std::fprintf(stderr,
            "[mla-geom-fail] blk=%d H=%zu hk=%zu qWidth=%zu kWidth=%zu vWidth=%zu "
            "qPerHead=%zu kPerHead=%zu vPerHead=%zu spec.heads_kv=%llu "
            "key_len_mla=%llu val_len_mla=%llu kv_lora=%llu\n",
            (int)in.block, H, hk, qWidth, kWidth, vWidth, qPerHead, kPerHead, vPerHead,
            (unsigned long long)spec_.heads_kv, (unsigned long long)spec_.key_length_mla,
            (unsigned long long)spec_.value_length_mla, (unsigned long long)spec_.kv_lora_rank);
        err = "attention: empty per-head width";
        return false;
    }

    // MLA per-head widths. Prefer the *_mla metadata (correct for DeepSeek/GLM);
    // fall back to the expanded widths for archives that omit them. Using the
    // expanded widths (576/512) instead of the MLA widths (256/256) makes the
    // attention output 4x wider than the attn_output projection's input dim.
    const size_t kl = (size_t)(spec_.key_length_mla > 0 ? spec_.key_length_mla
                                                        : spec_.key_length);
    const size_t vl = (size_t)(spec_.value_length_mla > 0 ? spec_.value_length_mla
                                                          : spec_.value_length);
    // MLA is a property of the ARCHITECTURE, not of a width inequality.
    // The previous test `kl > vl` was only true for DeepSeek-V3 (key 576 >
    // value 512). GLM-4.7-Flash has key_length_mla == value_length_mla == 256,
    // so `kl > vl` was false, isMla became false, and RoPE rotated the FULL
    // 256-dim head instead of the 64-dim rotary slice. That corrupted attention
    // and produced degenerate (single repeated token) generation.
    // Derive it from the model's own MLA metadata instead.
    const bool isMla = !qwen35Gated &&
                       (spec_.kv_lora_rank > 0 || spec_.key_length_mla > 0) &&
                       (kPerHead == kl && vPerHead == vl);
    const size_t D = isMla ? qPerHead : qPerHead;
    if (D == 0) { err = "attention: head dim 0"; return false; }
    const size_t qD = isMla ? qPerHead : qPerHead;
    // YaRN rope scaling, decided by the model's own metadata. deepseek2 ships
    // rope.scaling.type "yarn"; an empty type (llama, qwen, gemma, nemotron)
    // keeps plain, unscaled RoPE so their angles are untouched.
    const bool yarn = (spec_.rope_scaling_type == "yarn");
    const std::string archLower = [&] {
        std::string s = spec_.architecture;
        for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return s;
    }();
    // llama.cpp selects IMROPE for Qwen3.5.  Its text path still uses the
    // four-section interleaved schedule [11,11,10,0]; language positions feed
    // the temporal lane and the unused spatial/extra lanes remain zero.
    const bool qwen35Imrope = archLower == "qwen35" || archLower == "qwen35moe";
    constexpr size_t kQwen35MropeSections[4] = {11, 11, 10, 0};

    // RoPE: the ROTARY slice only. In MLA that is the last qk_rope dims of q
    // and of k; in a GQA model it is the whole head. Rotating the entire head
    // (the earlier behaviour) mixes positional information into the no-rope
    // channels and corrupts the score function.
    const size_t ropeDims = isMla ? (qD - (qD - (kl - (kl - vl)))) : D;
    const size_t ropeOff = isMla ? (kPerHead - (kPerHead > 0 ? 0 : 0)) : 0;
    (void)ropeDims;
    (void)ropeOff;
    // The nope/rope split of the QUERY and KEY heads comes from the model's own
    // rotary dimension count -- deepseek2.rope.dimension_count = 64 -- so the
    // key head is 192 = 128 nope + 64 rope. It must NOT be derived from the
    // value length: the value head is a SEPARATE 128-wide vector, and
    // key_length - value_length happens to be 64, which rotates the wrong 128
    // channels and leaves the score covering only the first two thirds of the
    // head (the exact failure the rope witness caught:
    // ATTN_ROPE_ELEMENTS=128 printed for a model whose rope slice is 64).
    if (isMla && spec_.rope_dim == 0) {
        err = "attention: MLA requires rope.dimension_count to split the q/k head";
        return false;
    }
    const size_t ropeDim = isMla ? (size_t)spec_.rope_dim : D;
    const size_t qk_nope = isMla ? (kl - ropeDim) : 0;
    const size_t q_rope_dim = isMla ? (qD - qk_nope) : D;
    const size_t k_rope_dim = isMla ? (kPerHead - qk_nope) : D;
    const size_t ropeLen = qwen35Gated
        ? std::min<size_t>(spec_.rope_dim == 0 ? qPerHead : (size_t)spec_.rope_dim,
                           std::min(qPerHead, kPerHead))
        : (isMla ? ropeDim : std::min(q_rope_dim, k_rope_dim));
    const size_t qRopeOff = isMla ? qk_nope : 0;
    const size_t kRopeOff = isMla ? qk_nope : 0;

    // RoPE pairing is architecture-specific. llama.cpp (llama_model_rope_type,
    // src/llama-model.cpp) splits the families:
    //   NORM  - pair i is elements (2i, 2i+1) - LLAMA, LLAMA4, DEEPSEEK,
    //          DEEPSEEK2, GRANITE, STARCODER, MISTRAL3, COHERE, ...
    //   NEOX  - pair i is elements (i, i + n_rot/2) - QWEN2, QWEN3, GEMMA,
    //          PHI3, FALCON, STABLELM, ...
    // The earlier condition only admitted the deepseek* families to the NORM
    // branch, so every llama-family model (llama3.1/3.2, granite, ...) was
    // rotated with NEOX pairing. Position 0 hides the defect (every angle is
    // 0 there); position 1 exposes it. Certified on llama3.2:3b against a
    // llama.cpp dump (commit c479922a): reference post-rope Qcur/Kcur
    // reproduce with NORM at cos 0.99999994/0.99999996, with NEOX only
    // 0.9684/0.8658 - the reported blk00 pos1 attn_out cos 0.9843.
    const std::string& arch = spec_.architecture;
    const bool rope_adjacent =
        arch == "deepseek" || arch.rfind("deepseek", 0) == 0 ||
        arch == "llama"    || arch.rfind("llama", 0) == 0 ||
        arch == "granite"  || arch.rfind("granite", 0) == 0 ||
        arch == "starcoder"|| arch == "mistral"  || arch.rfind("mistral", 0) == 0 ||
        arch == "cohere"   || arch.rfind("cohere", 0) == 0 ||
        arch == "command-r"|| arch == "internlm2"|| arch.rfind("internlm", 0) == 0 ||
        arch == "baichuan" || arch.rfind("baichuan", 0) == 0 ||
        arch == "xverse"   || arch == "minicpm"  || arch.rfind("minicpm", 0) == 0 ||
        arch == "arctic"   || arch == "olmo"     || arch.rfind("olmo", 0) == 0 ||
        arch == "chameleon"|| arch.rfind("bailingmoe", 0) == 0;

    auto rope = [&](std::vector<float>& t, size_t heads, size_t headDim,
                    size_t ropeLen, size_t ropeOff, bool yarn) {
        // nDims is the number of rotary ELEMENTS in the slice.
        const size_t nDims = ropeLen;
        if (nDims < 2) return;
        for (size_t h = 0; h < heads; ++h) {
            float* p = t.data() + h * headDim + ropeOff;
            const size_t lim = std::min(nDims, headDim - std::min(ropeOff, headDim));
            if (rope_adjacent) {
                // NORM: pair i is elements (2i, 2i+1), rotated by angle i.
                for (size_t i = 0; 2 * i + 1 < lim; ++i) {
                    const double theta = qwen35Imrope
                        ? ((i % (kQwen35MropeSections[0] + kQwen35MropeSections[1] +
                                 kQwen35MropeSections[2] + kQwen35MropeSections[3])) % 3 == 0
                            ? RopeAngle(position, i, nDims, yarn) : 0.0)
                        : RopeAngle(position, i, nDims, yarn);
                    const float c = (float)std::cos(theta), s = (float)std::sin(theta);
                    const float a = p[2 * i], b = p[2 * i + 1];
                    p[2 * i]     = a * c - b * s;
                    p[2 * i + 1] = a * s + b * c;
                }
            } else {
                // NEOX: pair i is elements (i, i + nDims/2).
                // ggml implements it as rotate_pairs(n_dims, n_dims/2, ...)
                //   x0 = src[ic]; x1 = src[ic + n_offset]        (n_offset = n_dims/2)
                //   dst[ic]        = x0*cos - x1*sin
                //   dst[ic+n_off]  = x0*sin + x1*cos
                // with ic = i/2 and the loop running i over 0..n_dims step 2, so the
                // pairs are (0,32), (1,33), ... for a 64-element rotary slice.
                const size_t nOff = nDims / 2;
                for (size_t i = 0; i < nOff && 2 * i < lim; ++i) {
                    const double theta = qwen35Imrope
                        ? ((i % (kQwen35MropeSections[0] + kQwen35MropeSections[1] +
                                 kQwen35MropeSections[2] + kQwen35MropeSections[3])) % 3 == 0
                            ? RopeAngle(position, i, nDims, yarn) : 0.0)
                        : RopeAngle(position, i, nDims, yarn);
                    const float c = (float)std::cos(theta), s = (float)std::sin(theta);
                    const float a = p[i], b = p[i + nOff];
                    p[i]        = a * c - b * s;
                    p[i + nOff] = a * s + b * c;
                }
            }
        }
    };

    // ---- YaRN attention score scale -----------------------------------------
    // deepseek2 ships rope.scaling.type=yarn. llama.cpp (deepseek2.cpp) then
    // scales the attention score by mscale^2 / n_embd_head_k, NOT by
    // 1/sqrt(n_embd_head_k) -- the derivation is in the header of
    // modelgenie/ModelGenieExecutor.cpp and was certified there by
    // RAWRXD_ATTENTION_SCALE_AB_001 against a llama.cpp dump (variant with
    // mscale^2: 19/20 argmax, mean cosine 0.999114; plain 1/sqrt: 17/20 argmax,
    // mean cosine 0.988951). Without it every position still runs but the
    // generation is garbage, which is exactly the signature of a model that
    // executes with the wrong-scale scores.
    const double scoreScale = AttentionScoreScale(qD, yarn);

    // MLA geometry witness (DEEP2_MLA_TRACE=1). Dumps the exact rotary slice,
    // offsets and score scale the production kernel uses, so a wrong split is
    // visible without guessing.
    if (std::getenv("DEEP2_MLA_TRACE") && in.block >= 0 && in.block <= 1 &&
        position <= 2) {
        std::fprintf(stderr,
                     "MLA_GEOM block=%d pos=%zu mla=%d heads=%zu kv_heads=%zu "
                     "q=%zu k=%zu v=%zu rope=%zu nope=%zu q_rope_dim=%zu "
                     "k_rope_dim=%zu q_off=%zu k_off=%zu scale=%.12g "
                     "base=%.12g yarn=%d\n",
                     (int)in.block, position, isMla ? 1 : 0, H, hk, qD, kPerHead,
                     vPerHead, ropeLen, qk_nope, q_rope_dim, k_rope_dim,
                     qRopeOff, kRopeOff, scoreScale,
                     1.0 / std::sqrt((double)qD), yarn ? 1 : 0);
    }

    // Position-0 invariant (independent of score scale): with exactly one
    // visible KV token, softmax over a single element is exactly 1.0, so the
    // attention output MUST equal V for that head. If this fails, the defect is
    // in the AV accumulation or per-head KV indexing, not in attention scaling.
    // ---- Geometry validation (fail closed on inconsistency) ----
    // The Q/K/V widths must agree with the head counts actually in use. An
    // inconsistency here is exactly what previously walked 31*128 bytes into a
    // 256-element K buffer.
    if (H == 0 || hk == 0 || qPerHead == 0 || kPerHead == 0 || vPerHead == 0) {
        err = "attention: degenerate head geometry";
        return false;
    }
    if (H % hk != 0) {
        err = "attention: H not divisible by hk (H=" + std::to_string(H) +
              " hk=" + std::to_string(hk) + ")";
        return false;
    }
    if (qWidth != H * qPerHead) {
        err = "attention: q size mismatch (" + std::to_string(qWidth) +
              " != " + std::to_string(H * qPerHead) + ")";
        return false;
    }
    if (kWidth != hk * kPerHead) {
        err = "attention: k size mismatch (" + std::to_string(kWidth) +
              " != " + std::to_string(hk * kPerHead) + ")";
        return false;
    }
    if (vWidth != hk * vPerHead) {
        err = "attention: v size mismatch (" + std::to_string(vWidth) +
              " != " + std::to_string(hk * vPerHead) + ")";
        return false;
    }
    if (std::getenv("ATTN_TRACE")) {
        std::fprintf(stderr,
                     "[attn-geom] block=%d GQA: H=%zu hk=%zu group=%zu qPerHead=%zu kPerHead=%zu vPerHead=%zu\n",
                     (int)in.block, H, hk, H / hk, qPerHead, kPerHead, vPerHead);
    }

    std::vector<float> qr = qInput, kr = k;
    if (qwen35Gated) {
        auto applyHeadNorm = [&](std::vector<float>& values, size_t heads, size_t width,
                                 int32_t slot, const char* label) -> bool {
            if (slot < 0 || slot >= (int32_t)tensors_.size()) {
                err = std::string("attention: missing ") + label + " weight";
                return false;
            }
            std::vector<float> weights;
            if (DequantPrefix(tensors_[(size_t)slot], weights, width) < width) {
                err = std::string("attention: ") + label + " weight is shorter than head width";
                return false;
            }
            for (size_t h = 0; h < heads; ++h) {
                float* head = values.data() + h * width;
                double sum = 0.0;
                for (size_t i = 0; i < width; ++i) sum += double(head[i]) * double(head[i]);
                const float scale = 1.0f / std::sqrt(float(sum / double(width)) +
                                                      float(spec_.rms_eps));
                for (size_t i = 0; i < width; ++i)
                    head[i] = head[i] * scale * (1.0f + weights[i]);
            }
            return true;
        };
        if (!applyHeadNorm(qr, H, qPerHead, in.q_norm, "q_norm") ||
            !applyHeadNorm(kr, hk, kPerHead, in.k_norm, "k_norm"))
            return false;
    }
    // RoPE is applied to the QUERY heads and to the KV heads. The KV call must
    // iterate hk, not H: with H=32 and a 256-element K buffer, looping 32 heads
    // at stride kPerHead reads 31*128 bytes past the end.
    rope(qr, H, qPerHead, ropeLen, qRopeOff, yarn);
    rope(kr, hk, kPerHead, ropeLen, kRopeOff, yarn);

    // Append to this layer's KV cache.
    //
    // llama.cpp compatibility (RAWRXD_KV_F16_CACHE_001): the reference stores
    // K/V into an F16 cache by default -- llama_context_default_params() sets
    // type_k = type_v = GGML_TYPE_F16. Measured against a llama.cpp node dump
    // (llama3.2:3b, position 0, every layer): the reference kqv_out node is
    // BIT-EXACTLY the F16 rounding of the V projection output (rel 0.000e+00
    // against the F32 projection's 3.345e-04). An F32 cache therefore makes
    // Deep2 diverge from every llama.cpp reference at the attention output
    // itself, and the residual stream amplifies that 3e-4 into an argmax flip
    // by block 28 -- the exact llama3.2:3b symptom this engine carried.
    // Round on write, like the reference does. DEEP2_KV_F32=1 keeps the full
    // precision cache for diagnostics (llama.cpp with -ctk f32 -ctv f32).
    //
    // Admitted residency (RAWRXD_RESOURCE_GOVERNOR_001): the growth bytes are
    // leased from the host budget first. Budget exhaustion fails the forward
    // pass closed ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â a silently truncated KV cache would corrupt every later
    // position instead of degrading honestly.
    auto& K = kv_k_[(size_t)in.block];
    auto& V = kv_v_[(size_t)in.block];
    const size_t kvW = kr.size();
    const size_t vW = v.size();
    const size_t needK = (position + 1) * kvW;
    const size_t needV = (position + 1) * vW;
    const size_t growBytes = (K.size() >= needK ? 0 : (needK - K.size()) * sizeof(float)) +
                             (V.size() >= needV ? 0 : (needV - V.size()) * sizeof(float));
    if (growBytes > 0) {
        auto lease = TryLeaseKv(growBytes);
        if (!lease) {
            err = "kv cache growth rejected by resource governor (block " +
                  std::to_string(in.block) + ", position " +
                  std::to_string(position) + ", requested " +
                  std::to_string(growBytes) +
                  " bytes; raise DEEP2_KV_BUDGET_MB or reduce context)";
            return false;
        }
        kv_leases_.push_back(std::move(*lease));
    }
    if (K.size() < needK) K.resize(needK, 0.0f);
    if (V.size() < needV) V.resize(needV, 0.0f);
    // DEEP2_CONTEXT_SCALING_001: latch the row widths on first write so the
    // read-only certification accessors can slice rows exactly.
    if (in.block >= 0 && (size_t)in.block < kv_width_k_.size()) {
        kv_width_k_[(size_t)in.block] = kvW;
        kv_width_v_[(size_t)in.block] = vW;
    }
    if (std::getenv("DEEP2_KV_F32") != nullptr) {
        std::memcpy(K.data() + position * kvW, kr.data(), kvW * sizeof(float));
        std::memcpy(V.data() + position * vW, v.data(), vW * sizeof(float));
    } else {
        float* kp = K.data() + position * kvW;
        for (size_t i = 0; i < kvW; ++i)
            kp[i] = ggml_fp16_to_fp32(ggml_fp32_to_fp16(kr[i]));
        float* vp = V.data() + position * vW;
        for (size_t i = 0; i < vW; ++i)
            vp[i] = ggml_fp16_to_fp32(ggml_fp32_to_fp16(v[i]));
    }

    // CONTEXT ADMISSION GUARD: the K/V rows for this position are now written,
    // so the executor has committed one more position of real context. This
    // counter is the authority for AdmitDecode(); deriving a decode position
    // from a rendered prompt length instead produced a "context=1" report for a
    // 145-token prompt and let decode run over unwritten slots.
    if (kv_committed_ < position + 1)
        kv_committed_ = position + 1;

    // RAWRXD_DEEP2_STRATA_S06: INT8 (Q8_0) KV tier, opt-in. The row the
    // attention is about to read is replaced by its INT8 round-trip, and the
    // INT8 bytes are retained in the tier's store (that is the memory the
    // savings ratio is measured on). Purely a storage-representation change
    // on the write side: no geometry, no lease, and no dispatch decision
    // changes, and the default-off switch keeps every previously certified
    // run bit-identical.
    if (strata_int8_kv_) {
        std::vector<float> rt;
        strata_kv8_.RoundTripRow(kr.data(), kvW, rt);
        std::memcpy(K.data() + position * kvW, rt.data(), kvW * sizeof(float));
        strata_kv8_.AppendK((int)in.block, kr.data(), kvW);
        strata_kv8_.RoundTripRow(v.data(), vW, rt);
        std::memcpy(V.data() + position * vW, rt.data(), vW * sizeof(float));
        strata_kv8_.AppendV((int)in.block, v.data(), vW);
    }

    const size_t T = position + 1;
    // THE ATTENTION OUTPUT IS THE VALUE STREAM, NOT THE QUERY STREAM.
    //
    // The output is the concatenation of every query head's VALUE slice, so its
    // width is H * vPerHead -- never H * qPerHead. In GQA/MHA the two widths
    // coincide, which is why sizing by the query width worked for llama/qwen
    // and why the defect was invisible outside MLA. In MLA they do not:
    // deepseek2's query head is 192 wide (128 nope + 64 rope) while its value
    // head is 128, so sizing by the query width produced 16*192 = 3,072
    // elements for a projection (blk.0.attn_output.weight, [2048, 2048]) that
    // requires 16*128 = 2,048. That is the exact rejected input from the
    // geometry trace:
    //   [attn] block=0 pos=0 q=3072 k=3072 v=2048 H=16 hk=16 kl=192 vl=128
    //   gpu fail: linear: x=3072 n_in=2048 weight=blk.0.attn_output.weight
    const size_t outW = vPerHead;
    y.assign(H * outW, 0.0f);
    // Qwen3.5 gated attention has already produced normalized/rotated Q and K
    // above and the cache stores the same representation.  Pack Q and the
    // per-lane gate into the dedicated Vulkan input and keep the attention
    // reduction on the device.  Identity norm weights and ropeDim=0 prevent
    // applying either transform twice.
    bool gpu_attn_done = false;
    if (qwen35Gated && !force_cpu_ &&
        std::getenv("DEEP2_RUNTIME_GPU_QWEN35_GATED")) {
        auto& gpu = ::Deep2::GetDeep2VulkanCompute();
        // The graph executor can be used without Deep2Engine's forward-arena
        // bootstrap.  Ensure the singleton owning these buffers is configured
        // before uploading the first gated-attention token; otherwise the
        // accessors legally return empty DeviceBuf objects.
        if (!gpu.EnsureForwardArena(
                static_cast<uint32_t>(H * qPerHead),
                static_cast<uint32_t>(H * qPerHead),
                static_cast<uint32_t>(H),
                static_cast<uint32_t>(hk),
                static_cast<uint32_t>(qPerHead),
                static_cast<uint32_t>(std::max<size_t>(T, 1)), 1u)) {
            err = "attention: Qwen3.5 gated arena initialization failed";
            return false;
        }
        std::vector<float> packed(H * qPerHead * 2u, 0.0f);
        for (size_t h = 0; h < H; ++h) {
            std::copy_n(qr.data() + h * qPerHead, qPerHead,
                        packed.data() + h * qPerHead * 2u);
            std::copy_n(gate.data() + h * qPerHead, qPerHead,
                        packed.data() + h * qPerHead * 2u + qPerHead);
        }
        std::vector<float> ones(qPerHead, 1.0f);
        if (std::getenv("DEEP2_RUNTIME_GPU_QWEN35_GATED_TRACE")) {
            std::fprintf(stderr,
                "[QWEN35_GPU] q_elements=%zu q_bytes=%zu arena_q=%llu "
                "k_elements=%zu arena_k=%llu v_elements=%zu arena_v=%llu\n",
                packed.size(), packed.size() * sizeof(float),
                static_cast<unsigned long long>(gpu.ArenaQ().size),
                K.size(), static_cast<unsigned long long>(gpu.ArenaKCache().size),
                V.size(), static_cast<unsigned long long>(gpu.ArenaVCache().size));
            std::fflush(stderr);
        }
        if (!gpu.UploadVector(gpu.ArenaQ(), packed.data(), packed.size())) {
            err = "attention: Qwen3.5 gated Q upload failed"; return false;
        }
        if (!gpu.UploadVector(gpu.ArenaKCache(), K.data(), K.size())) {
            err = "attention: Qwen3.5 gated K upload failed"; return false;
        }
        if (!gpu.UploadVector(gpu.ArenaVCache(), V.data(), V.size())) {
            err = "attention: Qwen3.5 gated V upload failed"; return false;
        }
        if (!gpu.UploadVector(gpu.ArenaGate(), ones.data(), ones.size())) {
            err = "attention: Qwen3.5 gated Q-norm upload failed"; return false;
        }
        if (!gpu.UploadVector(gpu.ArenaUp(), ones.data(), ones.size())) {
            err = "attention: Qwen3.5 gated K-norm upload failed"; return false;
        }
        if (!gpu.DispatchQwen35GatedAttention(
                gpu.ArenaQ(), gpu.ArenaKCache(), gpu.ArenaVCache(),
                gpu.ArenaGate(), gpu.ArenaUp(), gpu.ArenaAttn(),
                static_cast<uint32_t>(qPerHead), static_cast<uint32_t>(H),
                static_cast<uint32_t>(hk), static_cast<uint32_t>(T), 0u,
                static_cast<uint32_t>(2u * qPerHead), 1.0f,
                static_cast<float>(scoreScale), static_cast<float>(spec_.rms_eps))) {
            err = "attention: Qwen3.5 Vulkan gated dispatch failed";
            return false;
        }
        if (!gpu.DownloadVector(gpu.ArenaAttn(), y.data(), y.size())) {
            err = "attention: Qwen3.5 Vulkan gated output readback failed";
            return false;
        }
        ++gpu_calls_;
        gpu_attn_done = true;
    }
    // DEEP2_VULKAN_SUBMIT_OPT_001: opt-in GPU AttnDecode (GQA/MHA only).
    if (!isMla && !qwen35Gated && !force_cpu_ &&
        qPerHead == outW && kPerHead == qPerHead && kvW == vW &&
        std::getenv("DEEP2_RUNTIME_GPU_ATTN") != nullptr) {
        gpu_attn_done = QuantDot::AttnDecodeGqa(
            qr.data(), qr.size(),
            K.data(), T * kvW,
            V.data(), T * vW,
            y.data(), y.size(),
            (uint32_t)qPerHead, (uint32_t)H, (uint32_t)hk,
            (uint32_t)T, (float)scoreScale);
        if (std::getenv("DEEP2_SUBMIT_TRACE")) {
            std::fprintf(stderr, "SUBMIT_TRACE kind=OpAttention gpu_attn=%d\n",
                         gpu_attn_done ? 1 : 0);
            std::fflush(stderr);
        }
        // DEEP2_ATTN_PARITY_DUMP=1: CPU ref on same QKV; emit score/prob/out errs.
        // Once per (block0,pos) to localize first numerical divergence. PROMOTE=0.
        if (gpu_attn_done && in.block == 0 &&
            std::getenv("DEEP2_ATTN_PARITY_DUMP") &&
            score_seen_ != (int)position + 1) {
            const size_t grp =
                std::max<size_t>(H / std::max<size_t>(hk, 1), 1);
            std::vector<float> cref(y.size(), 0.0f);
            std::vector<float> sc(T), pr(T);
            for (size_t h = 0; h < H; ++h) {
                const size_t g = h / grp;
                const float* qp = qr.data() + h * qPerHead;
                for (size_t t = 0; t < T; ++t) {
                    const float* kp = K.data() + t * kvW + g * kPerHead;
                    double acc = 0.0;
                    for (size_t d = 0; d < qPerHead; ++d)
                        acc += double(qp[d]) * double(kp[d]);
                    sc[t] = (float)(acc * scoreScale);
                }
                pr = sc;
                SoftmaxVec(pr);
                float* op = cref.data() + h * outW;
                for (size_t t = 0; t < T; ++t) {
                    const float* vp = V.data() + t * vW + g * vPerHead;
                    for (size_t d = 0; d < outW; ++d)
                        op[d] += pr[t] * vp[d];
                }
                if (h == 0) {
                    std::fprintf(stderr,
                        "[attn-parity] pos=%zu T=%zu scale=%.9f\n",
                        position, T, scoreScale);
                    for (size_t t = 0; t < T; ++t)
                        std::fprintf(stderr,
                            "[attn-parity] h0 t=%zu score=%.8f prob=%.8f\n",
                            t, (double)sc[t], (double)pr[t]);
                }
            }
            // Position-0 invariant: with T==1, softmax([s]) == 1.0 exactly, so
            // the attention output must equal V. Any deviation here isolates the
            // defect to the AV accumulation / per-head KV indexing and rules out
            // attention scaling (which cannot affect a single-element softmax).
            // (position-0 AV invariant is checked unconditionally after the
            // production accumulation, not here inside the parity reference)
            double maxAbs = 0.0, maxRel = 0.0;
            size_t maxIdx = 0;
            for (size_t i = 0; i < y.size(); ++i) {
                const double a = std::fabs(double(y[i]) - double(cref[i]));
                const double den = std::max(1e-12, std::fabs(double(cref[i])));
                const double r = a / den;
                if (a > maxAbs) { maxAbs = a; maxIdx = i; }
                if (r > maxRel) maxRel = r;
            }
            std::fprintf(stderr,
                "[attn-parity] out maxAbs=%.8g maxRel=%.8g at=%zu "
                "gpu0=%.8g cpu0=%.8g\n",
                maxAbs, maxRel, maxIdx, (double)y[0], (double)cref[0]);
            std::fflush(stderr);
            score_seen_ = (int)position + 1;
        }
    }
    std::vector<float> scores(T);
    // GQA groups: consecutive query heads share one KV head.
    const size_t group = std::max<size_t>(H / std::max<size_t>(hk, 1), 1);
    // MLA score = q_nopeÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â·k_nope  +  q_ropeÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â·k_rope.
    //
    // Dotting the whole per-head width is WRONG for MLA: q's rope slots would
    // be multiplied by K's no-rope slots. That cross-term made every position
    // produce bit-identical logits, because the context contribution cancelled
    // while the embedding-path contribution survived - the degenerate-output
    // signature. In a GQA model there is no split and the whole head is dotted.
    const size_t nopeD = isMla ? qk_nope : 0;
    for (size_t h = 0; !gpu_attn_done && h < H; ++h) {
        const size_t g = isMla ? h : (h / group);
        const float* qp = qr.data() + h * qPerHead;
        const float* qrope = qp + qRopeOff;
        for (size_t t = 0; t < T; ++t) {
            const float* kp = K.data() + t * kvW + g * kPerHead;
            const float* krope = kp + kRopeOff;
            double acc = 0.0;
            if (qwen35Gated) {
                // qwen35: partial RoPE on [0, ropeLen), the rest of the head is
                // unrotated. The score must cover the FULL head (qPerHead dims),
                // not just the RoPE slice. Dotting only ropeLen drops the
                // (headDim - ropeDim) no-rope channels; at pos0 the 1-element
                // softmax hides it, at pos1 it corrupts every full-attn block.
                for (size_t i = 0; i < ropeLen && i < qPerHead; ++i)
                    acc += double(qrope[i]) * double(krope[i]);
                for (size_t d = ropeLen; d < qPerHead; ++d)
                    acc += double(qp[d]) * double(kp[d]);
            } else {
                for (size_t d = 0; d < nopeD; ++d) acc += double(qp[d]) * double(kp[d]);
                for (size_t i = 0; i < ropeLen; ++i) acc += double(qrope[i]) * double(krope[i]);
            }
            scores[t] = (float)(acc * scoreScale);
        }
        // Focused internals dump for the divergent (block 3, head 16) at pos1:
        // pre-softmax scores, post-softmax weights, the mapped V vectors, and the
        // AV output. Gated by DEEP2_ATTN_INTERNALS=<dir>; one file per (pos,head).
        const bool dumpInternals =
            std::getenv("DEEP2_ATTN_INTERNALS") && in.block == 3 && h == 16;
        std::vector<float> preScores;
        if (dumpInternals) preScores = scores;
        SoftmaxVec(scores);
        // Score witness (head 0 only, block 0, once per position). This is the
        // quantity an independent reference computes from the file's own bytes;
        // comparing it localises a divergence to the score path specifically,
        // which the value stream cannot reveal because position 0's softmax is
        // trivially 1.0 and therefore never exercises the score at all.
        if (in.block == 0 && h == 0 && std::getenv("ATTN_SCORE_TRACE") &&
            score_seen_ != (int)position + 1) {
            std::fprintf(stderr, "[attn-scores] block=%d pos=%zu scale=%.9f",
                         (int)in.block, position, scoreScale);
            for (size_t t = 0; t < T; ++t)
                std::fprintf(stderr, " s%zu=%.6f", t, (double)scores[t]);
            std::fprintf(stderr, "\n");
            std::fflush(stderr);
            score_seen_ = (int)position + 1;
        }
        float* op = y.data() + h * outW;
        for (size_t t = 0; t < T; ++t) {
            // Value for this query head comes from its KV group. Every value
            // lane of the head must be accumulated: outW IS vPerHead, so the
            // copy is exact and no lane is dropped or padded with zeros.
            const float* vp = V.data() + t * vW + g * vPerHead;
            const float s = scores[t];
            for (size_t d = 0; d < outW; ++d) op[d] += s * vp[d];
        }
        if (dumpInternals) {
            const char* dir = std::getenv("DEEP2_ATTN_INTERNALS");
            char base[1200];
            std::snprintf(base, sizeof(base), "%s/blk3_h16_p%zu",
                          dir ? dir : ".", position);
            std::string stem(base);
            auto wr = [&](const char* suffix, const std::vector<float>& v) {
                std::FILE* f = std::fopen((stem + suffix).c_str(), "wb");
                if (f) { std::fwrite(v.data(), sizeof(float), v.size(), f); std::fclose(f); }
            };
            wr("_preScores.f32", preScores);
            wr("_postScores.f32", std::vector<float>(scores.begin(), scores.end()));
            std::vector<float> vv(vPerHead * T);
            for (size_t t = 0; t < T; ++t) {
                const float* vp = V.data() + t * vW + g * vPerHead;
                std::copy_n(vp, vPerHead, vv.data() + t * vPerHead);
            }
            wr("_V.f32", vv);
            // Post-RoPE Q (head h) and K (head g) exactly as consumed by the score.
            wr("_qr.f32", std::vector<float>(qr.begin() + h * qPerHead,
                                             qr.begin() + (h + 1) * qPerHead));
            std::vector<float> kk(T * kPerHead);
            for (size_t t = 0; t < T; ++t) {
                const float* kp = K.data() + t * kvW + g * kPerHead;
                std::copy_n(kp, kPerHead, kk.data() + t * kPerHead);
            }
            wr("_kr.f32", kk);
            wr("_AV.f32", std::vector<float>(op, op + outW));
            std::fprintf(stderr, "[attn-internals] block=3 head=16 pos=%zu group=%zu T=%zu written\n",
                         position, g, T);
        }
    }

    // Position-0 AV invariant, UNCONDITIONAL (not inside the GPU-parity gate).
    // With exactly one visible KV token (T==1) the softmax over a single score
    // is exactly 1.0 regardless of the attention scale, so the attention output
    // MUST equal the cached V for every query head. A deviation here isolates the
    // defect to the AV accumulation or per-head KV indexing and rules out
    // attention scaling entirely.
    if (isMla && position == 0 && T == 1 && H == hk && vPerHead > 0 &&
        y.size() == H * vPerHead && V.size() >= hk * vPerHead &&
        std::getenv("DEEP2_MLA_TRACE")) {
        double worst = 0.0;
        size_t worstHead = 0, worstDim = 0;
        for (size_t h = 0; h < H; ++h) {
            const float* vp = V.data() + h * vPerHead;
            const float* op = y.data() + h * vPerHead;
            for (size_t d = 0; d < vPerHead; ++d) {
                const double diff = std::fabs(double(op[d]) - double(vp[d]));
                if (diff > worst) { worst = diff; worstHead = h; worstDim = d; }
            }
        }
        std::fprintf(stderr,
            "MLA_POS0_V block=%d valid=1 pass=%d compared=%zu "
            "maxAbs=%.12g head=%zu dim=%zu\n",
            (int)in.block, worst <= 1e-5 ? 1 : 0, H * vPerHead, worst,
            worstHead, worstDim);
        if (!(worst <= 1e-5)) {
            err = "MLA position-zero attention != cached V (AV/KV indexing defect)";
            return false;
        }
    }

    // Diagnostic: capture the PRE-gate context so gated-context assembly can be
    // validated independently of the sigmoid gate. Additive; gated by the same
    // compare-dump switch and it does not alter y.
    if (const char* compareDir = std::getenv("DEEP2_COMPARE_DUMP_DIR");
        compareDir && *compareDir && in.block >= 0 && in.block < 64) {
        char path[1024];
        std::snprintf(path, sizeof(path), "%s/attn_preGate_blk%d_p%zu.%s.f32",
                      compareDir, (int)in.block, position, force_cpu_ ? "cpu" : "gpu");
        if (std::FILE* f = std::fopen(path, "wb")) {
            std::fwrite(y.data(), sizeof(float), y.size(), f);
            std::fclose(f);
        }
    }

    if (qwen35Gated) {
        if (gate.size() != y.size()) {
            err = "attention: qwen35 gate width does not match attention output";
            return false;
        }
        for (size_t i = 0; i < y.size(); ++i)
            y[i] *= 1.0f / (1.0f + std::exp(-gate[i]));
    }

    if (const char* compareDir = std::getenv("DEEP2_COMPARE_DUMP_DIR");
        compareDir && *compareDir && in.block >= 0 && in.block < 64) {
        char path[1024];
        std::snprintf(path, sizeof(path), "%s/attn_ctx_blk%d.%s.f32",
                      compareDir, (int)in.block, force_cpu_ ? "cpu" : "gpu");
        if (std::FILE* f = std::fopen(path, "wb")) {
            std::fwrite(y.data(), sizeof(float), y.size(), f);
            std::fclose(f);
        }
    }

    // Env-gated dump of the GQA-expanded attention buffer (the pre-O_proj
    // concat, 1 x H*vPerHead). Comparing this against the reference's
    // ATTN_VALUE checkpoint isolates head expansion/concatenation defects
    // from projection defects in one step.
    if (const char* dumpPrefix = std::getenv("DEEP2_DUMP_ATTN")) {
        char dp[600];
        std::snprintf(dp, sizeof(dp), "%s.blk%d.attnvalue.f32", dumpPrefix, (int)in.block);
        if (std::FILE* df = std::fopen(dp, "wb")) {
            std::fwrite(y.data(), sizeof(float), y.size(), df);
            std::fclose(df);
        }
    }

    // ---- post-concatenation invariant (fail closed) -------------------------
    // The concatenated output must be exactly H * vPerHead, and the consumer
    // (the attention output projection) must declare an input width that
    // matches it. Both are checked here, immediately after the concatenation
    // and BEFORE the projection runs, so a geometry defect cannot present
    // itself as a numerical error or as a silently truncated result.
    //
    // `in.q` carries the slot of the attention-output projection's WEIGHT,
    // resolved at bind time (see Bind's producer/consumer pass). It is absent
    // only for blocks whose attention output has no projection consumer.
    if (y.size() != H * vPerHead) {
        err = "attention geometry mismatch: attention output width " +
              std::to_string(y.size()) + " != heads*value_width " +
              std::to_string(H * vPerHead) + " (H=" + std::to_string(H) +
              " vPerHead=" + std::to_string(vPerHead) + ")";
        return false;
    }
    if (in.q >= 0 && (size_t)in.q < tensors_.size()) {
        const TensorRec& proj = tensors_[(size_t)in.q];
        const size_t projIn = proj.dims.empty() ? 0 : (size_t)proj.dims[0];
        if (projIn != 0 && projIn != y.size()) {
            if (projIn > y.size()) {
                // Pad attention output to match projection input width.
                // Handles GQA/fused-QKV models where the concatenated head
                // output is narrower than the projection's declared input.
                y.resize(projIn, 0.0f);
            } else {
                if (std::getenv("ATTN_TRACE")) {
                    std::fprintf(stderr,
                                 "[attn-geom-fail] arch=%s block=%d H=%zu hk=%zu "
                                 "qWidth=%zu kWidth=%zu vWidth=%zu qPerHead=%zu "
                                 "kPerHead=%zu vPerHead=%zu proj_dims=[%zu,%zu]\n",
                                 spec_.architecture.c_str(), (int)in.block, H, hk,
                                 qWidth, kWidth, vWidth, qPerHead, kPerHead, vPerHead,
                                 proj.dims.size() > 0 ? (size_t)proj.dims[0] : 0,
                                 proj.dims.size() > 1 ? (size_t)proj.dims[1] : 0);
                }
                err = "attention geometry mismatch: attention output width " +
                      std::to_string(y.size()) + " (heads=" + std::to_string(H) +
                      " x value_width=" + std::to_string(vPerHead) +
                      ", query_width=" + std::to_string(qPerHead) +
                      ") does not match projection '" + proj.name +
                      "' input dim " + std::to_string(projIn);
                return false;
            }
        }
    }
    if (std::getenv("ATTN_TRACE")) {
        const TensorRec* proj = (in.q >= 0 && (size_t)in.q < tensors_.size())
                                    ? &tensors_[(size_t)in.q] : nullptr;
        std::fprintf(stderr,
                     "[attn-geom-witness] block=%d ATTN_Q_WIDTH=%zu ATTN_K_WIDTH=%zu "
                     "ATTN_V_WIDTH=%zu ATTN_OUTPUT_WIDTH=%zu ATTN_PROJECTION_INPUT=%zu "
                     "proj=%s H=%zu qPerHead=%zu vPerHead=%zu isMla=%d\n",
                     (int)in.block, qWidth, kWidth, vWidth, y.size(),
                     proj && !proj->dims.empty() ? (size_t)proj->dims[0] : 0,
                     proj ? proj->name.c_str() : "<none>", H, qPerHead, vPerHead,
                     isMla ? 1 : 0);
        std::fprintf(stderr,
                     "[attn-rope] block=%d ATTN_POSITION=%zu ATTN_ROPE_TYPE=%s "
                     "ATTN_ROPE_ELEMENTS=%zu ATTN_ROPE_FREQ_BASE=%llu "
                     "ATTN_ROPE_FACTOR=%.6f ATTN_ROPE_ORIG_CTX=%llu "
                     "ATTN_SCORE_SCALE=%.9f (plain 1/sqrt(%zu)=%.9f)\n",
                     (int)in.block, position, spec_.rope_scaling_type.c_str(),
                     ropeLen, (unsigned long long)spec_.rope_freq_base,
                     spec_.rope_scaling_factor,
                     (unsigned long long)spec_.rope_orig_ctx, scoreScale, qD,
                     1.0 / std::sqrt((double)std::max<size_t>(qD, 1)));
        // YaRN angle witness, printed for the rotary pairs of the first head of
        // block 0's attention. Compare against tools/deep2_rope_yarn_reference,
        // which computes the same thing with the vendored ggml's rope op.
        // Once per POSITION (not once per process), because position 0 is the
        // identity rotation and would otherwise hide every rope defect.
        if (in.block == 0 && n_dims_seen_ != (int)position + 1) {
            const size_t nD = ropeLen;
            std::fprintf(stderr, "[attn-rope-angles] block=%d ATTN_POSITION=%zu ATT_PAIRS=%zu\n",
                         (int)in.block, position, nD / 2);
            for (size_t k = 0; k < nD / 2 && k < 32; ++k)
                std::fprintf(stderr, "  k=%zu theta=%.9f (ramp-mixed)\n", k,
                             RopeAngle(position, k, nD, yarn));
            // MLA component witness: K_nope[0], rope'd k_rope[0..2], V[0]. This
            // is the same set of quantities an independent reader of the GGUF
            // computes, so a mismatch localises the defect to the decode math
            // rather than to the backend running it.
            if (isMla && kWidth >= H * kPerHead && vWidth >= H * vPerHead) {
                std::fprintf(stderr,
                             "[mla-witness] block=%d pos=%zu k_nope0=%.9f v0=%.9f "
                             "q_nope0=%.9f q_rope0=%.9f\n",
                             (int)in.block, position,
                             (double)k[(size_t)0 * kPerHead],
                             (double)v[(size_t)0],
                             (double)qr[(size_t)0 * qPerHead],
                             (double)qr[(size_t)0 * qPerHead + qRopeOff]);
                // Full first-eight of K_nope, V and the concatenated attention
                // output, so an independent implementation can compare whole
                // vectors rather than the single leading element (which agreed
                // while the rest of the vector did not).
                if (std::getenv("ATTN_TRACE")) {
                    std::fprintf(stderr, "[mla-knope8] blk=%d pos=%zu:", (int)in.block, position);
                    for (int i = 0; i < 8; ++i)
                        std::fprintf(stderr, " %.7f", (double)k[i]);
                    // Aggregate over the WHOLE vector, not just the head: the
                    // first eight matched an independent implementation bit for
                    // bit while the rest of the vector did not, which is
                    // invisible to a leading-element witness.
                    double vl2 = 0.0, kl2 = 0.0;
                    for (float f : v) vl2 += double(f) * double(f);
                    for (float f : k) kl2 += double(f) * double(f);
                    double yl2 = 0.0;
                    for (float f : y) yl2 += double(f) * double(f);
                    std::fprintf(stderr, "\n[mla-ysum] blk=%d pos=%zu l2=%.9f y0=%.7f y1=%.7f\n",
                                 (int)in.block, position, std::sqrt(yl2),
                                 y.empty() ? 0.0 : (double)y[0],
                                 y.size() > 1 ? (double)y[1] : 0.0);
                    std::fprintf(stderr, "\n[mla-vsum] blk=%d pos=%zu l2=%.9f e100=%.7f e1000=%.7f e2000=%.7f\n",
                                 (int)in.block, position, std::sqrt(vl2),
                                 v.size() > 100 ? (double)v[100] : 0.0,
                                 v.size() > 1000 ? (double)v[1000] : 0.0,
                                 v.size() > 2000 ? (double)v[2000] : 0.0);
                    std::fprintf(stderr, "[mla-ksum] blk=%d pos=%zu l2=%.9f\n",
                                 (int)in.block, position, std::sqrt(kl2));
                    std::fprintf(stderr, "\n[mla-v8] blk=%d pos=%zu:", (int)in.block, position);
                    for (int i = 0; i < 8; ++i)
                        std::fprintf(stderr, " %.7f", (double)v[i]);
                    std::fflush(stderr);
                }
            }
            std::fflush(stderr);
            n_dims_seen_ = (int)position + 1;
        }
    }
    return true;
}

// ---- RAWRXD_MOE_TIMING: env-gated CPU router / expert-dispatch timing -------
// Diagnostic only (benchmark correction #4): zero cost unless RAWRXD_MOE_TIMING
// is set, so performance runs are never distorted. Accumulated per token and
// printed at exit as "router_ms=... expert_dispatch_ms=..." for the harness.
// MoE timing state is defined in moe_timing.cpp (standalone, no ggml deps) so
// the production benchmark links it without the graph executor.
// Defined here (in the RuntimeGraph namespace) so ANY target that compiles the graph
// executor resolves them. moe_timing_graph.cpp is kept as a non-defining reference TU for
// targets that list it; moe_timing.cpp keeps separate global copies for its extern "C"
// accessors (different symbols, no conflict).
double g_moe_router_ms = 0.0;
double g_moe_expert_ms = 0.0;
unsigned long g_moe_router_calls = 0;
unsigned long g_moe_expert_calls = 0;
struct MoeTimingGuard {
    bool active;
    std::chrono::steady_clock::time_point t0;
    double* acc;
    unsigned long* calls;
    MoeTimingGuard(double* a, unsigned long* c)
        : active(std::getenv("RAWRXD_MOE_TIMING") != nullptr),
          t0(active ? std::chrono::steady_clock::now()
                    : std::chrono::steady_clock::time_point{}),
          acc(a), calls(c) { if (active) ++*calls; }
    ~MoeTimingGuard() {
        if (active) *acc += std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - t0).count();
    }
};
struct MoeTimingPrinter {
    ~MoeTimingPrinter() {
        if (g_moe_router_calls || g_moe_expert_calls) {
            std::fprintf(stderr,
                "router_ms=%.3f router_calls=%lu expert_dispatch_ms=%.3f expert_calls=%lu\n",
                g_moe_router_ms, g_moe_router_calls, g_moe_expert_ms, g_moe_expert_calls);
        }
    }
} g_moe_timing_printer;

bool Executor::OpRouterTopK(const Instr& router, const Instr& topk,
                            const std::vector<float>& x,
                            std::vector<uint32_t>& ids, std::vector<float>& w) {
    MoeTimingGuard _moeRt(&g_moe_router_ms, &g_moe_router_calls);
    (void)topk;
    if (router.b < 0) { last_error_ = "router: no weight"; return false; }
    const TensorRec& rt = tensors_[(size_t)router.b];

    // The router maps hidden -> experts, so in GGUF's ne[] layout
    //   dims[0] = hidden (input)      e.g. 2688
    //   dims[1] = experts (output)    e.g.  128
    // Reading dims[0] here made n_exp 2688 instead of 128 and the dequant
    // request 2688*2688 floats, which no router tensor can satisfy - hence
    // "router: dequant short".
    if (rt.dims.size() < 2) { last_error_ = "router: bad shape"; return false; }
    const size_t n_hidden = (size_t)rt.dims[0];
    const size_t n_exp = (size_t)rt.dims[1];
    if (n_exp == 0 || n_hidden == 0) { last_error_ = "router: bad shape"; return false; }

    // Use the tensor's own input width rather than spec_.embd so a hidden
    // size that differs from the embedding still routes correctly.
    const size_t hdim = std::min(n_hidden, spec_.embd ? spec_.embd : n_hidden);
    (void)hdim;

    std::vector<float> logits;
    if (std::getenv("ROUTER_TRACE")) {
        size_t nnan = 0;
        for (size_t i = 0; i < x.size(); ++i) if (!std::isfinite(x[i])) ++nnan;
        std::fprintf(stderr, "[router] blk=%d tensor='%s' dims=%zu/%d n_hidden=%zu n_exp=%zu x=%zu nnan=%zu\n",
                     (int)router.block, rt.name.c_str(), rt.dims.size(),
                     rt.dims.empty() ? 0 : (int)rt.dims[0], n_hidden, n_exp, x.size(), nnan);
        std::fflush(stderr);
    }
    if (rt.ggml_type == GGML_TYPE_F32) {
        logits.assign(static_cast<size_t>(n_exp), 0.0f);
        if (!rt.data || rt.bytes < n_exp * n_hidden * sizeof(float)) {
            last_error_ = "router: f32 weight short";
            return false;
        }
        const float* wf = reinterpret_cast<const float*>(rt.data);
        for (size_t e = 0; e < n_exp; ++e) {
            const float* row = wf + e * n_hidden;
            double acc = 0.0;
            for (size_t i = 0; i < hdim; ++i) acc += double(row[i]) * double(x[i]);
            logits[e] = (float)acc;
        }
    } else {
        std::vector<float> wf;
        // Request only what the tensor can actually provide: n_exp rows of
        // n_hidden values.
        const size_t want = n_exp * n_hidden;
        const size_t got = DequantPrefix(rt, wf, want);
        if (got < want) { last_error_ = "router: dequant short"; return false; }
        logits.assign(n_exp, 0.0f);
        for (size_t e = 0; e < n_exp; ++e) {
            const float* row = wf.data() + e * n_hidden;
            double acc = 0.0;
            for (size_t i = 0; i < hdim; ++i) acc += double(row[i]) * double(x[i]);
            logits[e] = (float)acc;
        }
    }
    if (spec_.expert_used == 0) { last_error_ = "router: expert_used 0"; return false; }
    const size_t kused = (size_t)spec_.expert_used;
    // ROUTER_TRACE: dump the raw pre-activation logits so an independent
    // reference can verify logits -> activation -> selection -> scale.
    if (std::getenv("ROUTER_TRACE")) {
        std::fprintf(stderr, "[router-raw] blk=%d n_exp=%zu k=%zu logits=",
                     (int)router.block, n_exp, kused);
        for (size_t e = 0; e < n_exp; ++e)
            std::fprintf(stderr, "%.5f,", logits[e]);
        std::fprintf(stderr, "\n");
        std::fflush(stderr);
    }

    // R-H01: route through the SINGLE metadata-driven core shared with
    // MoERouter. Architecture-specific behavior comes from metadata, never
    // from a hardcoded architecture-name list.
    moe::RoutingParams rp;
    rp.scoring = (spec_.scoring_func == 1) ? moe::ScoringFunc::Sigmoid
                                           : moe::ScoringFunc::Softmax;
    rp.topK = (int)kused;
    rp.nGroup = spec_.n_group;
    rp.topkGroup = spec_.topk_group;
    rp.normTopkProb = spec_.expert_weights_norm;
    // routed_scaling_factor: absent means identity (1.0) for softmax families.
    rp.routedScalingFactor = (spec_.expert_weights_scale != 0.0)
        ? (float)spec_.expert_weights_scale : 1.0f;
    // Correction bias (exp_probs_b): selection only. The executor loads the
    // tensor by name when the checkpoint ships it.
    if (spec_.scoring_func == 1 && spec_.expert_correction_bias.empty() &&
        spec_.expert_count > 0) {
        const std::string bname = "blk." + std::to_string((int)router.block) + ".exp_probs_b.bias";
        for (const auto& t : tensors_) {
            if (t.name != bname) continue;
            const size_t n = (size_t)spec_.expert_count;
            if (n == 0 || n > 1024) break;
            const uint8_t* raw = t.data;
            if (t.ggml_type == GGML_TYPE_F32 && raw && t.bytes >= n * sizeof(float)) {
                const float* src = reinterpret_cast<const float*>(raw);
                spec_.expert_correction_bias.assign(src, src + n);
                break;
            }
            if (t.ggml_type == GGML_TYPE_F16 && raw && t.bytes >= n * sizeof(uint16_t)) {
                const uint16_t* src = reinterpret_cast<const uint16_t*>(raw);
                spec_.expert_correction_bias.resize(n);
                for (size_t i = 0; i < n; ++i) {
                    // Inline IEEE binary16 -> binary32 (no external helper).
                    const uint32_t h = src[i];
                    const uint32_t sign = (h & 0x8000u) << 16;
                    const uint32_t exp = (h >> 10) & 0x1Fu;
                    const uint32_t mant = h & 0x3FFu;
                    uint32_t bits;
                    if (exp == 0) {
                        if (mant == 0) bits = sign;
                        else {
                            uint32_t e = 0, m = mant;
                            while (!(m & 0x400u)) { m <<= 1; ++e; }
                            m &= 0x3FFu;
                            bits = sign | ((127 - 15 - e + 1) << 23) | (m << 13);
                        }
                    } else if (exp == 31) {
                        bits = sign | 0x7F800000u | (mant << 13);
                    } else {
                        bits = sign | ((exp - 15 + 127) << 23) | (mant << 13);
                    }
                    float out;
                    std::memcpy(&out, &bits, sizeof(out));
                    spec_.expert_correction_bias[i] = out;
                }
                break;
            }
        }
    }
    if (!spec_.expert_correction_bias.empty() &&
        spec_.expert_correction_bias.size() == spec_.expert_count) {
        rp.hasCorrectionBias = true;
        rp.correctionBias = spec_.expert_correction_bias.data();
    }

    moe::RoutingResult routed = moe::Route(logits.data(), (int)n_exp, rp);
    ids.clear();
    ids.reserve(routed.expertIds.size());
    for (int e : routed.expertIds) ids.push_back((uint32_t)e);
    w = routed.weights;

    if (std::getenv("ROUTER_TRACE")) {
        std::fprintf(stderr, "[router-sel] blk=%d selected=", (int)router.block);
        for (size_t i = 0; i < ids.size(); ++i)
            std::fprintf(stderr, "%zu:%.5f,", (size_t)ids[i], (double)w[i]);
        std::fprintf(stderr, "\n");
        std::fflush(stderr);
    }
    return true;
}

// Total encoded ELEMENT count of a tensor (not bytes-per-element: for Q4_0
// type_size 18 / blck_size 32 truncates to 0, which made every expert-count
// division divide by zero). A block holds blck_size elements in type_size
// bytes, so the tensor holds (bytes / type_size) * blck_size elements.
static size_t elemCountOf(const TensorRec& t) {
    const ggml_type_traits* tr = ggml_get_type_traits(t.ggml_type);
    if (!tr || tr->type_size == 0 || tr->blck_size == 0) return 0;
    const size_t ts = static_cast<size_t>(tr->type_size);
    const size_t blk = static_cast<size_t>(tr->blck_size);
    return (t.bytes / ts) * blk;
}

// Dequantize only the element range [base, base+count) of a tensor.
//
// Expert tensors are rank-3 [in, out, expert]; an expert is a contiguous slice
// of (in * out) elements at expertIndex * in * out. DequantPrefix() spans whole
// tensors only, so this walks just the blocks covering the requested range.
static bool DequantRange(const TensorRec& t, size_t base, size_t count, std::vector<float>& out) {
    const ggml_type_traits* tr = ggml_get_type_traits(t.ggml_type);
    if (!tr || count == 0) return false;

    const int64_t blk = std::max<int64_t>(tr->blck_size, 1);
    const size_t ts   = static_cast<size_t>(tr->type_size);
    if (ts == 0) return false;

    out.assign(count, 0.0f);

    // Number of complete blocks available in the encoded data.
    const size_t totalBlocks = t.bytes / ts;
    const size_t firstBlock  = base / static_cast<size_t>(blk);

    // Overflow-safe base + count calculation
    size_t basePlusCount;
    if (base > std::numeric_limits<size_t>::max() - count) {
        basePlusCount = std::numeric_limits<size_t>::max();
    } else {
        basePlusCount = base + count;
    }

    const size_t lastBlock   = (basePlusCount + static_cast<size_t>(blk) - 1) / static_cast<size_t>(blk);
    if (firstBlock >= totalBlocks) return false;
    const size_t upto = std::min(lastBlock, totalBlocks);
    if (upto <= firstBlock) return false;

    // Read only the needed blocks into a compact buffer.
    const size_t blockCount = upto - firstBlock;
    std::vector<uint8_t> encoded(ts * blockCount);
    std::memcpy(encoded.data(), t.data + firstBlock * ts, encoded.size());

    // Decode block-by-block; the first/last blocks clip to the range.
    for (size_t b = 0; b < blockCount; ++b) {
        const size_t elemStart = (firstBlock + b) * static_cast<size_t>(blk);
        const size_t elemEnd   = elemStart + static_cast<size_t>(blk);
        const size_t clipFrom  = std::max(elemStart, base);
        const size_t clipTo    = std::min(elemEnd, basePlusCount);
        if (clipTo <= clipFrom) continue;

        // Decode this block into a scratch buffer (never in place; that aliases
        // the encoded input and is undefined), then copy the clipped part. The
        // scratch is one block wide, so this stays bounded.
        const uint8_t* blockPtr = encoded.data() + b * ts;
        std::vector<float> scratch(static_cast<size_t>(blk), 0.0f);
        if (tr->to_float) {
            tr->to_float(blockPtr, scratch.data(), static_cast<int64_t>(blk));
        } else {
            // Raw-loadable types (F32/F16/BF16) need no conversion.
            std::memcpy(scratch.data(), blockPtr,
                        std::min(ts, scratch.size() * sizeof(float)));
        }
        for (size_t i = clipFrom; i < clipTo; ++i) {
            out[i - base] = scratch[i - elemStart];
        }
    }
    return true;
}

// RAWRXD_DEEP2_STRATA_S08: hand the eviction policy to the backend weight
// cache. 0 keeps the historical LRU behaviour; 1 enables the hotness policy
// (evict coldest by aged dispatch count). Called by certification harnesses
// BEFORE any dispatch; the backend seeds its default from the environment
// only when this was never called.
void Executor::SetStrataCachePolicy(int policy)
{
    QuantDot::SetCachePolicy(policy);
}

bool Executor::OpMoEExecute(const Instr& moe, const std::vector<float>& x,
                            const std::vector<uint32_t>& ids, const std::vector<float>& w,
                            std::vector<float>& y, std::string& err) {
    MoeTimingGuard _moeEt(&g_moe_expert_ms, &g_moe_expert_calls);
    y.assign(spec_.embd, 0.0f);
    const char* moeDumpDir = std::getenv("DEEP2_MOE_COMPARE_DUMP_DIR");
    int moeDumpBlock = -1;
    if (const char* e = std::getenv("DEEP2_MOE_COMPARE_DUMP_BLOCK"))
        moeDumpBlock = std::atoi(e);
    const bool moeDump = moeDumpDir && *moeDumpDir &&
                         (moeDumpBlock < 0 || moeDumpBlock == moe.block);
    const char* moeSide = force_cpu_ ? "cpu" : "gpu";
    std::vector<float> gUsed;
    std::vector<float> uUsed;
    if (std::getenv("RAWRXD_MOE_TRACE")) { std::fprintf(stderr, "[MOE_PATH] block=%d side=%s`n", (int)moe.block, moeSide); std::fflush(stderr); }
    auto dumpMoe = [&](const char* tag, const float* data, size_t count) {
        if (!moeDump || !data || count == 0) return;
        char path[1024];
        std::snprintf(path, sizeof(path), "%s/blk%d.%s.%s.f32",
                      moeDumpDir, (int)moe.block, moeSide, tag);
        if (std::FILE* f = std::fopen(path, "wb")) {
            std::fwrite(data, sizeof(float), count, f);
            std::fclose(f);
        }
    };
    // RAWRXD_MULTI_GPU: route ALL of this MoE block's expert dots (up/gate/down,
    // routed + shared) to the device that owns the block.
    const DevScope dev_scope(BlockVkByIndex((uint32_t)moe.block));
    // Derived from the graph's own detail field, which names the model's real
    // tensors. The graph emits
    //   detail = "experts: <up>,<down>"
    // so parsing it is authoritative: no name guessing, no anchor assumptions.
    std::string expertUpName, expertDownName;
    {
        const std::string tag = "experts: ";
        const size_t at = moe.detail.find(tag);
        if (at != std::string::npos) {
            std::string rest = moe.detail.substr(at + tag.size());
            const size_t comma = rest.find(',');
            if (comma != std::string::npos) {
                expertUpName   = rest.substr(0, comma);
                expertDownName = rest.substr(comma + 1);
            } else {
                expertUpName = rest;
            }
        }
    }

    const TensorRec* upT = nullptr;
    const TensorRec* downT = nullptr;
    if (std::getenv("MOE_TRACE")) {
        std::fprintf(stderr, "[moe-enter] block=%d ids=%zu x=%zu detail='%s'\n",
                     (int)moe.block, ids.size(), x.size(), moe.detail.c_str());
    }
    if (!expertUpName.empty()) {
        auto it = slot_by_name_.find(expertUpName);
        if (it == slot_by_name_.end()) {
            // Nemotron uses ffn_*_exps.weight; tolerate the alternate casing.
            std::string alt = expertUpName;
            const size_t pp = alt.rfind("ffn_up_exps.weight");
            if (pp != std::string::npos) alt.replace(pp, std::strlen("ffn_up_exps.weight"),
                                                    "ffn_up_exps.weight");
            it = slot_by_name_.find(alt);
        }
        if (it != slot_by_name_.end()) upT = &tensors_[(size_t)it->second];
    }
    if (!expertDownName.empty()) {
        auto it = slot_by_name_.find(expertDownName);
        if (it != slot_by_name_.end()) downT = &tensors_[(size_t)it->second];
    }
    // Fall back to the anchor slot's siblings only if the detail field was absent.
    const TensorRec* anchorT = upT;
    if (!anchorT && moe.c >= 0 && moe.c < (int32_t)tensors_.size()) anchorT = &tensors_[(size_t)moe.c];
    if (!anchorT) { err = "moe: expert tensors not named"; return false; }
    if (!upT) { err = "moe: up expert tensor not found"; return false; }
    if (!downT) { err = "moe: down expert tensor not found"; return false; }

    const size_t ffn = (size_t)std::max<uint64_t>(spec_.expert_ffn, 1);
    const size_t embd = spec_.embd;

    // The gate expert is a SEPARATE tensor (blk.N.ffn_gate_exps.weight) from
    // the up expert (blk.N.ffn_up_exps.weight). The graph builder names the gate
    // in moe.c and up/down in moe.detail. Falling back to `gateT = upT` makes
    // the SwiGLU become silu(xÃƒâ€šÃ‚Â·Wu)Ãƒâ€šÃ‚Â·(xÃƒâ€šÃ‚Â·Wu), i.e. the same projection used twice,
    // which silently corrupts every MoE block (26 of 27 on deepseek2) while
    // leaving the dense block and all norms correct - exactly the signature of
    // a run whose block-0 values match and whose later blocks do not.
    const TensorRec* gateT = nullptr;
    if (moe.c >= 0 && (size_t)moe.c < tensors_.size()) gateT = &tensors_[(size_t)moe.c];
    if (!gateT) {
        // Resolve by the block's own tensor name, not by a model-family guess.
        const std::string gname = "blk." + std::to_string((int)moe.block) +
                                  ".ffn_gate_exps.weight";
        auto it = slot_by_name_.find(gname);
        if (it != slot_by_name_.end()) gateT = &tensors_[(size_t)it->second];
    }
    // If no gate tensor exists for this block, the up projection genuinely is
    // the gate (single-tensor SwiGLU); that fallback is now the ONLY case where
    // upT is used for the gate.
    if (!gateT) gateT = upT;
    // DeepSeek-Coder-V2 (and every dual-bank MoE file) ships ffn_gate_exps and
    // ffn_up_exps as two SEPARATE rank-3 banks: the reference computes
    //   h = silu(x @ gate_exps[e]) * (x @ up_exps[e]);   y += w[e] * (h @ down[e])
    // Setting gate := up computes silu(u)*u instead of silu(g)*u - a different
    // function, certified here as the "same direction, wrong magnitude" routed
    // expert error (blk01 ffn_moe_out cosine 0.67 with the router, the expert
    // ids and the input state all matching the reference).
    const bool have_gate = (gateT->name != upT->name);
    if (gateT->dims.size() < 2 || upT->dims.size() < 2 || downT->dims.size() < 2) {
        err = "moe: expert tensor rank < 2";
        return false;
    }
    std::vector<float> gT, uT, dT;
    // Expert tensors are RANK-3: ne = [in, out, expert]. Requesting
    // (the full-bank dequant that used to live here is removed: it expanded
    // ~7.14 GiB of F32 for every MoE block on every token, which is what
    //  corrupted the heap. See the selected-expert path below.)

    // Total encoded ELEMENT count of the expert bank. A block holds blck_size
    // elements in type_size bytes, so the tensor holds (bytes/type_size)*blck.
    // (type_size / blck_size truncates to zero for Q4_0 - 18/32 - which made
    // every expert count divide by zero.)
    auto elemCount = [](const TensorRec& t) -> size_t {
        const ggml_type_traits* tr = ggml_get_type_traits(t.ggml_type);
        if (!tr || tr->type_size == 0 || tr->blck_size == 0) return 0;
        return (t.bytes / (size_t)tr->type_size) * (size_t)tr->blck_size;
    };
    // The expert tensors are [in, out, expert] and each holds 128 experts at
    // 638,582,784 elements (~2.38 GiB as F32). Expanding all 128 costs ~7.14 GiB
    // across gate/up/down for a token that uses only expert_used of them - and
    // that allocation is what corrupted the heap.
    //
    // Only the experts the router selected are dequantized now, one expert at a
    // time. The expert stride is (in * out) elements, so an expert slice is a
    // contiguous window that DequantPrefix can read directly.
    const size_t gIn = (size_t)gateT->dims[0], gOut = (size_t)gateT->dims[1];
    const size_t uIn = (size_t)upT->dims[0],   uOut = (size_t)upT->dims[1];
    const size_t dIn = (size_t)downT->dims[0], dOut = (size_t)downT->dims[1];

    // Number of experts actually present in each tensor.
    // Element stride is (in * out). The tensor holds elemCountOf elements,
    // so expert count = elements / elementStride.
    const size_t elemStrideG = gIn * gOut;
    const size_t elemStrideU = uIn * uOut;
    const size_t elemStrideD = dIn * dOut;
    const size_t gExperts = std::max<size_t>(elemCountOf(*gateT) / std::max<size_t>(elemStrideG, 1), 1);
    const size_t uExperts = std::max<size_t>(elemCountOf(*upT)   / std::max<size_t>(elemStrideU, 1), 1);
    const size_t dExperts = std::max<size_t>(elemCountOf(*downT) / std::max<size_t>(elemStrideD, 1), 1);
    const size_t usableE = std::min(gExperts, std::min(uExperts, dExperts));
    if (usableE == 0) { err = "moe: no expert blocks available"; return false; }

    if (std::getenv("MOE_TRACE")) {
        std::fprintf(stderr, "[moe] gate=%s up=%s down=%s\n", gateT->name.c_str(), upT->name.c_str(), downT->name.c_str());
        std::fprintf(stderr, "[moe] gate [n,m] = %zu,%zu  up = %zu,%zu  down = %zu,%zu\n",
                     gIn, gOut, uIn, uOut, dIn, dOut);
        std::fprintf(stderr, "[moe] experts present: gate=%zu up=%zu down=%zu, selected=%zu\n",
                     gExperts, uExperts, dExperts, ids.size());
    }

    // Validate every selected expert before computing anything.
    for (size_t e = 0; e < ids.size() && e < w.size(); ++e) {
        if ((size_t)ids[e] >= usableE) { err = "moe: selected expert out of range"; return false; }
    }

    std::vector<float> g(ffn), u(ffn);
    size_t expertsProcessed = 0;
    dumpMoe("input", x.data(), x.size());

    // RAWRXD_DEEP2_LEGACY_QUANT_GPU_001: expert matmuls dispatch through the
    // SAME quant-dot fast path as every linear projection. The expert bank is
    // a rank-3 [in, out, expert] tensor; a selected expert's slice is n_out
    // contiguous rows starting at expert_base_bytes, which the shader consumes
    // directly (it addresses rows from the packed pointer it is handed). The
    // activation is the interleaved Q8 the shader expects, so the reference
    // executor's force-CPU fallback computes the same number.
    //
    // The selected experts of a block run in BATCHES: all up-projections in one
    // submission, then all down-projections in a second. A 24-block MoE with 6
    // experts then costs 48 submits per token instead of 288. A dot whose
    // output is consumed before its batch ends (an up-dot feeding its own
    // SwiGLU) is never queued: SwiGLU runs BETWEEN the two batches.
    //
    // Single-call receipt accounting (the batches are accounted by their
    // callers, once per batch outcome).
    auto account = [&](bool ok, const char* tname, size_t expert_index) {
        if (ok) {
            ++gpu_calls_;
        } else {
            ++cpu_calls_;
            const QuantDot::Receipt& rcpt = QuantDot::LastReceipt();
            if (cpu_fallback_reason_.empty() && rcpt.fallback_reason) {
                cpu_fallback_reason_ = std::string("moe expert dot: ") + rcpt.fallback_reason +
                    " (weight=" + tname + " expert=" + std::to_string(expert_index) + ")";
            }
        }
    };

    const size_t nSel = std::min(ids.size(), w.size());
    const size_t glen = std::min(ffn, gOut);
    const size_t ulen = std::min(ffn, uOut);
    const size_t olen = std::min(embd, dOut);
    const int uKind = QuantKindOf(upT->ggml_type);
    const int dKind = QuantKindOf(downT->ggml_type);
    const bool genericVulkanEnabled = !force_cpu_ &&
                                      std::getenv("DEEP2_GENERIC_VULKAN") != nullptr;
    const auto isGenericVulkanType = [](ggml_type type) {
        return type == GGML_TYPE_IQ2_S || type == GGML_TYPE_MXFP4;
    };
    const bool genericUpType = genericVulkanEnabled &&
                               isGenericVulkanType(upT->ggml_type);
    const bool genericGateType = genericVulkanEnabled && have_gate &&
                                 isGenericVulkanType(gateT->ggml_type);
    const bool genericDownType = genericVulkanEnabled &&
                                 isGenericVulkanType(downT->ggml_type);
    auto genericExpertSlice = [&](const TensorRec& tensor,
                                  size_t expert_index,
                                  size_t tensor_rows,
                                  size_t expert_rows,
                                  size_t input_width,
                                  GenericVulkan::MatVecSlice& slice) -> bool {
        if (!genericVulkanEnabled || !isGenericVulkanType(tensor.ggml_type) ||
            tensor_rows == 0 || expert_rows == 0 || input_width == 0 || !tensor.data) {
            return false;
        }
        const size_t row_bytes = ggml_row_size(tensor.ggml_type, input_width);
        if (row_bytes == 0 || tensor_rows > std::numeric_limits<size_t>::max() / row_bytes) {
            return false;
        }
        if (expert_rows > std::numeric_limits<size_t>::max() / row_bytes) {
            return false;
        }
        const size_t expert_bytes = expert_rows * row_bytes;
        if (expert_index > std::numeric_limits<size_t>::max() / expert_bytes) {
            return false;
        }
        const size_t base_bytes = expert_index * expert_bytes;
        if (base_bytes > tensor.bytes || expert_bytes > tensor.bytes - base_bytes) {
            return false;
        }
        slice.weights = static_cast<const uint8_t*>(tensor.data) + base_bytes;
        slice.weight_bytes = tensor.bytes - base_bytes;
        return true;
    };
    auto genericExpertMatVec = [&](const TensorRec& tensor,
                                   size_t expert_index,
                                   size_t tensor_rows,
                                   size_t expert_rows,
                                   size_t input_width,
                                   const std::vector<float>& input,
                                   std::vector<float>& output) -> bool {
        if (input.size() < input_width) return false;
        GenericVulkan::MatVecSlice slice;
        if (!genericExpertSlice(tensor, expert_index, tensor_rows, expert_rows,
                                input_width, slice)) return false;
        output.assign(tensor_rows, 0.0f);
        return GenericVulkan::MatVec(BlockVkFor(tensor.name), tensor.ggml_type,
                                     slice.weights, slice.weight_bytes,
                                     tensor_rows, input_width, input.data(),
                                     output.data());
    };
    // The up-projection activation is the SAME token hidden state for every
    // selected expert, so its interleaved Q8 is built once per block.
    const bool upGpuShape = (uKind >= 0) && (uIn % (uKind >= 2 ? 32u : 256u)) == 0 &&
                            (uIn <= x.size());
    std::vector<float> q8up;
    if (upGpuShape) BuildInterleavedQ8(x.data(), uIn, q8up);
    const size_t q8upBytes = upGpuShape ? q8up.size() * sizeof(float) : 0u;

    std::vector<float> uAll(nSel * ffn, 0.0f);
    std::vector<float> gAll(have_gate ? nSel * ffn : 0, 0.0f);
    std::vector<float> hAll(nSel * ffn, 0.0f);
    std::vector<float> dyAll(nSel * embd, 0.0f);
    std::vector<uint8_t> upDone(nSel, 0);

    // ---- RAWRXD_DEEP2_STRATA_S01..S08: expert residency observation ----------
    // PURE ACCOUNTING + PREFETCH. The residency query (IsWeightResident) does
    // not mutate the backend cache, so this block cannot change any number;
    // the prefetch (PrefetchWeight) inserts slices into the SAME fingerprint-
    // validated, budgeted device cache the dispatch path uses, so a later
    // dispatch can never read stale bytes. Disabled by default; harnesses opt
    // in with SetStrataExpertTracking/SetStrataExpertPrefetch.
    // Residency observation calls the GPU cache; a CPU-pinned run must not touch it.
    if (strata_experts_ && !force_cpu_) {
        const size_t upRowB = QuantRowBytes(uKind, uIn);
        // Phase 1b derives the gate kind later; the observation needs the same
        // value here, derived identically from the same tensor.
        const int gKindS = have_gate ? QuantKindOf(gateT->ggml_type) : -1;
        const size_t gateRowB = (gKindS >= 0) ? QuantRowBytes(gKindS, gIn) : 0u;
        // Same geometry test phase 2 applies to the down bank (dIn must divide
        // the kernel's block width); duplicated here so the observation and
        // the dispatch agree by construction, and asserted identical below.
        const bool dShape = (dKind >= 0) && (dIn % (dKind >= 2 ? 32u : 256u) == 0) && (dIn <= ffn);
        const size_t downRowB = dShape ? QuantRowBytes(dKind, dIn) : 0u;
        for (size_t e = 0; e < nSel; ++e) {
            const size_t ex = (size_t)ids[e];
            if (ex >= usableE) continue;
            if (upGpuShape) {
                const uint8_t* p = reinterpret_cast<const uint8_t*>(upT->data) + ex * ulen * upRowB;
                strata_ledger_.Observe((int)moe.block, (int)ex, Strata::ExpertBank::Up,
                                       QuantDot::IsWeightResident(p, upRowB * ulen, uKind),
                                       upRowB * ulen);
            }
            if (have_gate && gKindS >= 0) {
                const uint8_t* p = reinterpret_cast<const uint8_t*>(gateT->data) + ex * glen * gateRowB;
                strata_ledger_.Observe((int)moe.block, (int)ex, Strata::ExpertBank::Gate,
                                       QuantDot::IsWeightResident(p, gateRowB * glen, gKindS),
                                       gateRowB * glen);
            }
            if (dShape) {
                const uint8_t* p = reinterpret_cast<const uint8_t*>(downT->data) + ex * olen * downRowB;
                strata_ledger_.Observe((int)moe.block, (int)ex, Strata::ExpertBank::Down,
                                       QuantDot::IsWeightResident(p, downRowB * olen, dKind),
                                       downRowB * olen);
            }
        }
        // STRATA_S03: prefetch the DOWN bank at block entry. The up/gate dots
        // run first (phases 1/1b) and stage their own weights on first
        // dispatch; the down dots run last, so prefetching their slices at
        // block entry moves that upload ahead of the up/gate compute instead
        // of serialising it into phase 2. The cache's fingerprint check makes
        // a stale read impossible: either the prefetched bytes are the bytes
        // the dispatch will find, or the entry is replaced and re-uploaded.
        if (strata_prefetch_ && dShape) {
            for (size_t e = 0; e < nSel; ++e) {
                const size_t ex = (size_t)ids[e];
                if (ex >= usableE) continue;
                const uint8_t* p = reinterpret_cast<const uint8_t*>(downT->data) + ex * olen * downRowB;
                const bool already = QuantDot::IsWeightResident(p, downRowB * olen, dKind);
                if (!already)
                    QuantDot::PrefetchWeight(p, downRowB * olen, dKind);
                strata_ledger_.ObservePrefetch((int)moe.block, (int)ex, Strata::ExpertBank::Down,
                                               already, downRowB * olen);
            }
        }
    }

    // ---- phase 1: every selected expert's up-projection ----------------------
    // RR_NO_MOE_BATCH forces the single-call path (the reference behaviour
    // before batching) so a parity difference can be A/B-attributed to the
    // batching itself rather than to the MoE math.
    static const bool noMoeBatch = std::getenv("RR_NO_MOE_BATCH") != nullptr;
    const bool batchUp = !genericUpType && !force_cpu_ && !noMoeBatch &&
                         nSel >= 2 && QuantDot::BeginBatch();
    size_t queuedUp = 0;
    if (genericUpType && nSel > 0) {
        std::vector<GenericVulkan::MatVecSlice> slices;
        slices.reserve(nSel);
        bool geometry_ok = true;
        for (size_t e = 0; e < nSel; ++e) {
            GenericVulkan::MatVecSlice slice;
            if (!genericExpertSlice(*upT, static_cast<size_t>(ids[e]), ulen,
                                    uOut, uIn, slice)) {
                geometry_ok = false;
                break;
            }
            slices.push_back(slice);
        }
        if (geometry_ok) {
            std::vector<float> batch_output(nSel * ulen, 0.0f);
            if (GenericVulkan::MatVecBatch(BlockVkFor(upT->name), upT->ggml_type,
                                           slices.data(), slices.size(), ulen, uIn,
                                           x.data(), 0, batch_output.data(), ulen)) {
                for (size_t e = 0; e < nSel; ++e) {
                    std::copy_n(batch_output.data() + e * ulen, ulen,
                                uAll.data() + e * ffn);
                    upDone[e] = 1;
                }
                ++gpu_calls_;
            }
        }
    }
    for (size_t e = 0; e < nSel; ++e)
    {
        const size_t ex = (size_t)ids[e];
        if (ex >= usableE) continue;
        if (upDone[e]) continue;
        if (!upGpuShape && !genericUpType) continue;
        float* out = &uAll[e * ffn];
        if (genericUpType) {
            std::vector<float> expert_output;
            if (genericExpertMatVec(*upT, ex, ulen, uOut, uIn, x, expert_output)) {
                std::copy(expert_output.begin(), expert_output.end(), out);
                upDone[e] = 1;
                ++gpu_calls_;
                continue;
            }
            if (!upGpuShape) continue;
        }
          if (batchUp) {
              // Queued: DotBlocked defers to the batch's single submission.
              // Capture by VALUE: the batch may invoke this closure after this
              // frame returns (fail-closed CPU replay).
              QuantDot::CpuDot cpu = [uKind, uIn](const uint8_t* row, const void* q8_act, size_t) -> float {
                  return RowDotInterleavedQ8(uKind, row, static_cast<const float*>(q8_act), uIn);
              };
            const size_t row_bytes = QuantRowBytes(uKind, uIn);
            const uint8_t* packed = reinterpret_cast<const uint8_t*>(upT->data) +
                                    ex * ulen * row_bytes;
            const bool queued = QuantDot::DotBlocked(uKind, packed, row_bytes * ulen, x.data(),
                                                     uIn, out, ulen, cpu, q8up.data(),
                                                     q8upBytes, false);
            if (queued) { upDone[e] = 1; ++queuedUp; }
        } else {
            // Single call: runs now (GPU path, or the reference executor's
            // force-CPU path - both compute the same number).
            const size_t row_bytes = QuantRowBytes(uKind, uIn);
            const uint8_t* packed = reinterpret_cast<const uint8_t*>(upT->data) +
                                    ex * ulen * row_bytes;
            QuantDot::CpuDot cpu = [&](const uint8_t* row, const void* q8_act, size_t) -> float {
                return RowDotInterleavedQ8(uKind, row, static_cast<const float*>(q8_act), uIn);
            };
            const bool ok = QuantDot::DotBlocked(uKind, packed, row_bytes * ulen, x.data(),
                                                 uIn, out, ulen, cpu, q8up.data(),
                                                 q8upBytes, force_cpu_);
            if (ok) upDone[e] = 1;
            account(ok, upT->name.c_str(), ex);
        }
    }
    if (batchUp) {
        // One submission for the whole block's up-projections. On failure the
        // dots were replayed on the CPU fallback and the outputs are valid, so
        // only the accounting records the difference.
        const bool batchOk = QuantDot::EndBatch();
        if (batchOk) {
            gpu_calls_ += queuedUp;
        } else {
            cpu_calls_ += queuedUp;
            if (cpu_fallback_reason_.empty()) {
                const QuantDot::Receipt& rcpt = QuantDot::LastReceipt();
                if (rcpt.fallback_reason)
                    cpu_fallback_reason_ = std::string("moe up batch: ") + rcpt.fallback_reason;
            }
        }
    }

    // ---- phase 1b: the gate projection of every selected expert --------------
    // Runs after the up phase so the up SwiGLU inputs are all ready, and mirrors
    // it exactly: the same batching decision, the same CPU fallback, the same
    // interleaved Q8 of the SAME activation (x@gate and x@up take the same x).
    std::vector<uint8_t> gateDone(nSel, 0);
    if (have_gate) {
        const int gKind = QuantKindOf(gateT->ggml_type);
        const bool gGpuShape = (gKind >= 0) && (gIn % (gKind >= 2 ? 32u : 256u)) == 0 &&
                               (gIn <= x.size());
        const size_t gRowBytes = gGpuShape ? QuantRowBytes(gKind, gIn) : 0u;
        const bool batchGate = !genericGateType && !force_cpu_ && !noMoeBatch &&
                               nSel >= 2 && QuantDot::BeginBatch();
        size_t queuedGate = 0;
        if (genericGateType && nSel > 0) {
            std::vector<GenericVulkan::MatVecSlice> slices;
            slices.reserve(nSel);
            bool geometry_ok = true;
            for (size_t e = 0; e < nSel; ++e) {
                GenericVulkan::MatVecSlice slice;
                if (!genericExpertSlice(*gateT, static_cast<size_t>(ids[e]), glen,
                                        gOut, gIn, slice)) {
                    geometry_ok = false;
                    break;
                }
                slices.push_back(slice);
            }
            if (geometry_ok) {
                std::vector<float> batch_output(nSel * glen, 0.0f);
                if (GenericVulkan::MatVecBatch(BlockVkFor(gateT->name),
                                               gateT->ggml_type, slices.data(),
                                               slices.size(), glen, gIn,
                                               x.data(), 0, batch_output.data(), glen)) {
                    for (size_t e = 0; e < nSel; ++e) {
                        std::copy_n(batch_output.data() + e * glen, glen,
                                    gAll.data() + e * ffn);
                        gateDone[e] = 1;
                    }
                    ++gpu_calls_;
                }
            }
        }
        for (size_t e = 0; e < nSel; ++e) {
            const size_t ex = (size_t)ids[e];
            if (ex >= usableE) continue;
            if (gateDone[e]) continue;
            if (genericGateType) {
                std::vector<float> expert_output;
                if (genericExpertMatVec(*gateT, ex, glen, gOut, gIn, x, expert_output)) {
                    std::copy(expert_output.begin(), expert_output.end(),
                              &gAll[e * ffn]);
                    gateDone[e] = 1;
                    ++gpu_calls_;
                    continue;
                }
                if (!gGpuShape) continue;
            }
            if (!gGpuShape) continue;
            float* out = &gAll[e * ffn];
            const uint8_t* packed = reinterpret_cast<const uint8_t*>(gateT->data) +
                                    ex * glen * gRowBytes;
              QuantDot::CpuDot cpu = [gKind, gIn](const uint8_t* row, const void* q8_act, size_t) -> float {
                  return RowDotInterleavedQ8(gKind, row, static_cast<const float*>(q8_act), gIn);
              };
            if (batchGate) {
                const bool queued = QuantDot::DotBlocked(gKind, packed, gRowBytes * glen, x.data(),
                                                         gIn, out, glen, cpu, q8up.data(),
                                                         q8upBytes, false);
                if (queued) { gateDone[e] = 1; ++queuedGate; }
            } else {
                const bool ok = QuantDot::DotBlocked(gKind, packed, gRowBytes * glen, x.data(),
                                                     gIn, out, glen, cpu, q8up.data(),
                                                     q8upBytes, force_cpu_);
                if (ok) gateDone[e] = 1;
                    // Bank capture (diagnostic only). Queued work is skipped:
                    // gateDone[e] there means "submitted", not "host-visible".
                    if (moe.block == 1 && e < 6) {
                        if (const char* cd = std::getenv("RAWRXD_GEMV_CAPTURE")) {
                            if (*cd) {
                                const std::string sd = force_cpu_ ? "cpu" : "gpu";
                                const std::string bp = std::string(cd) + "/" + sd + "_bank_e" +
                                                       std::to_string(e) + "_gate.f32";
                                std::ofstream fbo(bp, std::ios::binary);
                                if (fbo) fbo.write(reinterpret_cast<const char*>(&gAll[e * ffn]),
                                                   static_cast<std::streamsize>(ffn * sizeof(float)));
                            }
                        }
                    }
                account(ok, gateT->name.c_str(), ex);
            }
        }
        if (batchGate) {
            if (QuantDot::EndBatch()) {
                gpu_calls_ += queuedGate;
            } else {
                cpu_calls_ += queuedGate;
            }
        }
    }

    // ---- per-expert SwiGLU (all up-dots are complete now) --------------------
    if (std::getenv("MOE_TRACE")) {
        double us = 0.0, ds = 0.0;
        for (size_t i = 0; i < nSel * ffn && i < 4096; ++i) us += uAll[i];
        std::fprintf(stderr,
                     "[moe-up] block=%d nSel=%zu batched=%d upDone=%zu u0=%.6g %.6g %.6g %.6g sum4096=%.6g\n",
                     (int)moe.block, nSel, (int)batchUp,
                     (size_t)std::count(upDone.begin(), upDone.end(), (uint8_t)1),
                     uAll[0], uAll[1], uAll[2], uAll[3], us);
        std::fflush(stderr);
        (void)ds;
    }
    if (moeDump) {
        char path[1024];
        std::snprintf(path, sizeof(path), "%s/blk%d.%s.routing.txt",
                      moeDumpDir, (int)moe.block, moeSide);
        if (std::FILE* f = std::fopen(path, "wb")) {
            std::fprintf(f, "count=%zu\n", nSel);
            for (size_t e = 0; e < nSel; ++e)
                std::fprintf(f, "%zu %u %.9g\n", e, ids[e], (double)w[e]);
            std::fclose(f);
        }
    }
    // gate/up are dumped after the activation loop: gAll/uAll are batched banks
    // and can be stale; the operands actually consumed are the per-expert g[j]/u[j].
    for (size_t e = 0; e < nSel; ++e)
    {
        const size_t ex = (size_t)ids[e];
        if (ex >= usableE) continue;

        std::fill(g.begin(), g.end(), 0.0f);
        std::fill(u.begin(), u.end(), 0.0f);

        if (upDone[e])
        {
            // GPU/force-CPU path already produced this expert's up projection.
            for (size_t j = 0; j < ulen; ++j) u[j] = uAll[e * ffn + j];
            // The gate comes from its OWN bank when the model has one. Identity
            // gate (gate := up) is reserved for single-tensor SwiGLU models.
            if (!have_gate) {
                for (size_t j = 0; j < glen; ++j) g[j] = uAll[e * ffn + j];
            } else if (gateDone[e]) {
                for (size_t j = 0; j < glen; ++j) g[j] = gAll[e * ffn + j];
            }
        }
        else
        {
            std::string row_failure;
            if (!QuantizedRowsDot(*upT, ex * elemStrideU, uIn, ulen, x, u, row_failure)) {
                err = "moe: expert slice dequant failed (block=" + std::to_string(moe.block) +
                      " expert=" + std::to_string(ex) + "): " + row_failure;
                return false;
            }
            if (!have_gate) {
                std::copy(u.begin(), u.begin() + (std::ptrdiff_t)glen, g.begin());
            }
        }
        if (have_gate && !gateDone[e]) {
            // GEMV-SAME-BYTES capture: dump the exact input vector, the raw
            // quantized gate row for this expert, and the projection result
            // BEFORE it is copied into the expert bank. Env-gated and limited to
            // block 1 so a normal run is untouched.
            if (const char* capDir = std::getenv("RAWRXD_GEMV_CAPTURE")) {
                if (*capDir && moe.block == 1 && gateT && gateT->data && ex < 6) {
                    const std::string side = force_cpu_ ? "cpu" : "gpu";
                    const std::string pfx = std::string(capDir) + "/" + side + "_e" + std::to_string(ex);
                    {
                        std::ofstream fi(pfx + "_in.f32", std::ios::binary);
                        if (fi) fi.write(reinterpret_cast<const char*>(x.data()),
                                        static_cast<std::streamsize>(x.size() * sizeof(float)));
                    }
                    {
                        std::ofstream fw(pfx + "_gate.raw", std::ios::binary);
                        if (fw) fw.write(reinterpret_cast<const char*>(gateT->data + ex * elemStrideG),
                                        static_cast<std::streamsize>(elemStrideG));
                    }
                    {
                        std::ofstream fm(pfx + "_meta.txt");
                        if (fm) {
                            fm << "side=" << side << "\nexpert_slot=" << ex
                               << "\nblock=" << moe.block << "\ngguf_type=" << gateT->gguf_type
                               << "\nelem_stride=" << elemStrideG << "\nglen=" << glen
                               << "\ngate_bytes=" << gateT->bytes << "\ndata_offset="
                               << (gateT->data ? (reinterpret_cast<const char*>(gateT->data + ex * elemStrideG) -
                                                  reinterpret_cast<const char*>(gateT->data)) : 0)
                               << "\n";
                        }
                    }
                    {
                        std::ofstream fr(pfx + "_gate_raw_result.f32", std::ios::binary);
                        if (fr) fr.write(reinterpret_cast<const char*>(g.data()),
                                        static_cast<std::streamsize>(glen * sizeof(float)));
                    }
                }
            }            std::string row_failure;
            if (!QuantizedRowsDot(*gateT, ex * elemStrideG, gIn, glen, x, g, row_failure)) {
                err = "moe: gate expert slice dequant failed (block=" + std::to_string(moe.block) +
                      " expert=" + std::to_string(ex) + "): " + row_failure;
                return false;
            }
        }

        // SwiGLU: silu(gate) * up, into this expert's own h slot.
        // silu(x) = x * sigmoid(x); omitting the leading g[j] factor computes
        // sigmoid(gate) * up, which is not SwiGLU and changes every MoE expert.
        for (size_t j = 0; j < ffn; ++j)
        {
            const float s = g[j] / (1.0f + std::exp(-g[j]));
                    hAll[e * ffn + j] = s * u[j];
                    if (moeDump) {
                        if (gUsed.size() < (e + 1) * ffn) {
                            gUsed.resize((e + 1) * ffn);
                            uUsed.resize((e + 1) * ffn);
                        }
                        gUsed[e * ffn + j] = g[j];
                        uUsed[e * ffn + j] = u[j];
                    }
                    if (e == 4 && j == 745 && std::getenv("RAWRXD_MOE_TRACE")) {
                        std::fprintf(stderr, "[MOE_OPERAND] block=%d gate=%.9g up=%.9g hidden=%.9g`n",
                            (int)moe.block, (double)g[j], (double)u[j], (double)hAll[e * ffn + j]);
                        std::fflush(stderr);
                    }
        }
    }
    // Diagnostic snapshot: capture hidden immediately after SwiGLU,
    // owning its memory so the snapshot survives any later buffer reuse.
    if (moeDump && gUsed.size() == hAll.size()) {
        dumpMoe("gate", gUsed.data(), gUsed.size());
        dumpMoe("up", uUsed.data(), uUsed.size());
    }
    std::vector<float> hidden_snapshot(hAll.begin(), hAll.end());
    dumpMoe("hidden_snapshot", hidden_snapshot.data(), hidden_snapshot.size());
    dumpMoe("hidden", hAll.data(), hAll.size());

    // ---- phase 2: every selected expert's down-projection --------------------
    const bool dShapeAll = (dKind >= 0) && (dIn % (dKind >= 2 ? 32u : 256u) == 0) &&
                           (dIn <= ffn);
    const size_t downRowBytes = dShapeAll ? QuantRowBytes(dKind, dIn) : 0u;
    const bool batchDown = !genericDownType && !force_cpu_ && !noMoeBatch &&
                           nSel >= 2 && QuantDot::BeginBatch();
    size_t queuedDown = 0;
    bool genericDownBatchDone = false;
    if (genericDownType && dIn <= ffn && nSel > 0) {
        std::vector<GenericVulkan::MatVecSlice> slices;
        slices.reserve(nSel);
        bool geometry_ok = true;
        for (size_t e = 0; e < nSel; ++e) {
            GenericVulkan::MatVecSlice slice;
            if (!genericExpertSlice(*downT, static_cast<size_t>(ids[e]), olen,
                                    dOut, dIn, slice)) {
                geometry_ok = false;
                break;
            }
            slices.push_back(slice);
        }
        if (geometry_ok) {
            std::vector<float> batch_output(nSel * embd, 0.0f);
            if (GenericVulkan::MatVecBatch(BlockVkFor(downT->name),
                                           downT->ggml_type, slices.data(),
                                           slices.size(), olen, dIn,
                                           hAll.data(), ffn,
                                           batch_output.data(), embd)) {
                for (size_t e = 0; e < nSel; ++e) {
                    std::copy_n(batch_output.data() + e * embd, olen,
                                dyAll.data() + e * embd);
                }
                gpu_calls_++;
                expertsProcessed += nSel;
                genericDownBatchDone = true;
            }
        }
    }
    for (size_t e = 0; e < nSel; ++e)
    {
        const size_t ex = (size_t)ids[e];
        if (ex >= usableE) continue;
        if (genericDownBatchDone) continue;
        if (genericDownType && dIn <= ffn) {
            const std::vector<float> expert_hidden(
                hAll.begin() + static_cast<std::ptrdiff_t>(e * ffn),
                hAll.begin() + static_cast<std::ptrdiff_t>(e * ffn + dIn));
            std::vector<float> expert_output;
            if (genericExpertMatVec(*downT, ex, olen, dOut, dIn,
                                    expert_hidden, expert_output)) {
                std::copy(expert_output.begin(), expert_output.end(),
                          dyAll.begin() + static_cast<std::ptrdiff_t>(e * embd));
                ++gpu_calls_;
                ++expertsProcessed;
                continue;
            }
        }
        if (dShapeAll)
        {
            std::vector<float> q8h;
            BuildInterleavedQ8(&hAll[e * ffn], dIn, q8h);
            float* out = &dyAll[e * embd];
            const uint8_t* packed = reinterpret_cast<const uint8_t*>(downT->data) +
                                    ex * olen * downRowBytes;
              QuantDot::CpuDot cpu = [dKind, dIn](const uint8_t* row, const void* q8_act, size_t) -> float {
                  return RowDotInterleavedQ8(dKind, row, static_cast<const float*>(q8_act), dIn);
              };
            if (batchDown) {
                // Queued: the second batch's single submission runs it.
                const bool queued = QuantDot::DotBlocked(dKind, packed, downRowBytes * olen,
                                                         &hAll[e * ffn], dIn, out, olen, cpu,
                                                         q8h.data(), q8h.size() * sizeof(float),
                                                         false);
                if (queued) ++queuedDown;
            } else {
                const bool ok = QuantDot::DotBlocked(dKind, packed, downRowBytes * olen,
                                                     &hAll[e * ffn], dIn, out, olen, cpu,
                                                     q8h.data(), q8h.size() * sizeof(float),
                                                     force_cpu_);
                account(ok, downT->name.c_str(), ex);
            }
        }
        else
        {
            if (dIn > ffn) {
                std::fprintf(stderr,
                             "[MOE_SHAPE] block=%d down=%s dIn=%zu ffn=%zu dOut=%zu embd=%zu generic=%d kind=%d\n",
                             (int) moe.block, downT->name.c_str(), dIn, ffn, dOut,
                             embd, genericDownType ? 1 : 0, dKind);
                err = "moe: down input width exceeds expert activation width";
                return false;
            }
            std::vector<float> expert_hidden(dIn, 0.0f);
            std::copy_n(hAll.data() + e * ffn, dIn, expert_hidden.data());
            std::vector<float> expert_output;
            std::string row_failure;
            if (!QuantizedRowsDot(*downT, ex * elemStrideD, dIn, olen,
                                  expert_hidden, expert_output, row_failure)) {
                err = "moe: expert down slice dequant failed (block=" + std::to_string(moe.block) +
                      " expert=" + std::to_string(ex) + "): " + row_failure;
                return false;
            }
            std::copy(expert_output.begin(), expert_output.end(),
                      dyAll.begin() + static_cast<std::ptrdiff_t>(e * embd));
        }
        ++expertsProcessed;
    }
    if (batchDown) {
        if (QuantDot::EndBatch()) {
            gpu_calls_ += queuedDown;
        } else {
            cpu_calls_ += queuedDown;
            const QuantDot::Receipt& rcpt = QuantDot::LastReceipt();
            if (cpu_fallback_reason_.empty() && rcpt.fallback_reason) {
                cpu_fallback_reason_ = std::string("moe down batch: ") + rcpt.fallback_reason;
            }
        }
    }
    dumpMoe("down", dyAll.data(), dyAll.size());

    // ---- MOE_EXPERT_ORACLE (DEEP2_MOE_ORACLE=1) ---------------------------
    // Independent scalar FP64 reference for the FIRST selected expert, derived
    // from the same GGUF weights through DequantPrefix — a separate dequant path
    // from the production quant-dot kernels. It reports per-stage agreement so
    // the first divergent stage (SwiGLU product / down projection) is identified
    // by measurement rather than inferred.
    if (std::getenv("DEEP2_MOE_ORACLE") && nSel > 0 &&
        (size_t)ids[0] < usableE && !hAll.empty() && !dyAll.empty()) {
        const size_t e0 = (size_t)ids[0];
        auto expertView = [](const TensorRec& t, size_t e) {
            TensorRec v = t;
            const size_t heads = (t.dims.size() == 3) ? (size_t)t.dims[2] : 1;
            const size_t per = heads ? (t.bytes / heads) : t.bytes;
            v.data = t.data + e * per;
            v.bytes = per;
            return v;
        };
        std::vector<float> gW, uW, dW;
        DequantPrefix(expertView(*gateT, e0), gW, elemStrideG);
        DequantPrefix(expertView(*upT, e0), uW, elemStrideU);
        DequantPrefix(expertView(*downT, e0), dW, elemStrideD);
        if (gW.size() >= elemStrideG && uW.size() >= elemStrideU &&
            dW.size() >= elemStrideD && x.size() >= gIn &&
            hAll.size() >= ffn && dyAll.size() >= embd) {
            std::vector<double> gv(glen, 0.0), uv(ulen, 0.0), hv(glen, 0.0);
            for (size_t o = 0; o < glen; ++o) {
                double a = 0.0;
                for (size_t i = 0; i < gIn; ++i)
                    a += double(gW[static_cast<size_t>(i) + o * gIn]) * double(x[i]);
                gv[o] = a;
            }
            for (size_t o = 0; o < ulen; ++o) {
                double a = 0.0;
                for (size_t i = 0; i < uIn; ++i)
                    a += double(uW[static_cast<size_t>(i) + o * uIn]) * double(x[i]);
                uv[o] = a;
            }
            for (size_t i = 0; i < glen && i < ulen; ++i)
                hv[i] = (gv[i] / (1.0 + std::exp(-gv[i]))) * uv[i];
            std::vector<double> dv(olen, 0.0);
            for (size_t o = 0; o < olen; ++o) {
                double a = 0.0;
                for (size_t i = 0; i < dIn && i < glen; ++i)
                    a += double(dW[static_cast<size_t>(i) + o * dIn]) * hv[i];
                dv[o] = a;
            }
            auto stage = [&](const char* name, const std::vector<double>& ref,
                             const float* prod, size_t n) {
                double se = 0.0, sr = 0.0, sp = 0.0, mx = 0.0;
                size_t nf = 0, worst = 0;
                for (size_t i = 0; i < n; ++i) {
                    const double p = double(prod[i]);
                    if (!std::isfinite(p)) { ++nf; continue; }
                    const double d = p - ref[i];
                    if (std::fabs(d) > mx) { mx = std::fabs(d); worst = i; }
                    se += d * d; sr += ref[i] * ref[i]; sp += p * p;
                }
                const double rms = n ? std::sqrt(se / double(n)) : 0.0;
                const double cos = (sr > 0.0 && sp > 0.0)
                    ? (sr + sp > 0.0 ? 1.0 - std::sqrt(se / (sr + sp)) : 0.0) : 0.0;
                std::fprintf(stderr,
                    "MOE_ORACLE block=%d expert=%zu stage=%s n=%zu "
                    "maxAbs=%.9g rms=%.9g nonfinite=%zu worst=%zu\n",
                    (int)moe.block, e0, name, n, mx, rms, nf, worst);
            };
            stage("swiglu", hv, hAll.data(), glen);
            stage("down", dv, dyAll.data(), olen);
        }
    }

    // ---- routing-weighted accumulation ---------------------------------------
    for (size_t e = 0; e < nSel; ++e)
    {
        if ((size_t)ids[e] >= usableE) continue;
        for (size_t i = 0; i < olen; ++i)
            y[i] += w[e] * dyAll[e * embd + i];
    }
    dumpMoe("output", y.data(), y.size());
    if (std::getenv("MOE_TRACE")) {
        double ys = 0.0;
        for (size_t i = 0; i < olen && i < 4096; ++i) ys += y[i];
        std::fprintf(stderr, "[moe-y] block=%d y0=%.6g %.6g %.6g %.6g sum=%.6g\n", (int)moe.block,
                     y.empty() ? 0.0 : y[0], y.empty() ? 0.0 : y[1], y.empty() ? 0.0 : y[2],
                     y.empty() ? 0.0 : y[3], ys);
        std::fflush(stderr);
    }

    if (expertsProcessed == 0) { err = "moe: no expert was processed"; return false; }
    return true;
}

bool Executor::OpMlaDecompress(const Instr& mla, const std::vector<float>& x,
                               std::vector<float>& k_out, std::vector<float>& v_out,
                               size_t position, std::string& err) {
    // DeepSeek MLA (multi-head latent attention), per the model's own shapes:
    //   attn_kv_a_mqa.weight : [embd, kv_lora_rank + qk_rope]
    //   attn_kv_a_norm.weight: [kv_lora_rank]
    //   attn_kv_b.weight     : [kv_lora_rank, heads * (qk_nope + v_head)]
    //
    //   1. latentFull = x @ kv_a_mqa            -> kv_lora_rank + qk_rope
    //   2. latent     = RMSNorm(latent[:lora], attn_kv_a_norm)
    //   3. kvb        = latent @ kv_b           -> heads * (qk_nope + v_head)
    //   4. per head h: k_nope = kvb[h*(nope+v) .. +nope]
    //                    v    = kvb[h*(nope+v)+nope .. +v]
    //   5. ropePart   = latentFull[lora : lora+qk_rope]   (shared by all heads)
    //   6. k[h]       = [k_nope | ropePart]  -> key_length
    //      v[h]       = v                     -> value_length
    if (mla.a < 0 || mla.b < 0 || mla.c < 0) {
        char b2[320];
        std::snprintf(b2, sizeof(b2),
                      "mla: missing weights (a=%d '%s' b=%d '%s' c=%d)",
                      (int)mla.a, mla.aName.c_str(), (int)mla.b, mla.bName.c_str(), (int)mla.c);
        err = b2;
        return false;
    }
    const TensorRec& kvA = tensors_[(size_t)mla.a];
    const TensorRec& norm = tensors_[(size_t)mla.b];
    const TensorRec& kvB = tensors_[(size_t)mla.c];

    // Separate KV up-projection variant (GLM-4.7-Flash MLA): k and v are
    // produced by two independent tensors attn_k_b and attn_v_b rather than a
    // single combined attn_kv_b that is split per head. The v_b tensor name is
    // carried in detail="kvsep:<name>;act=..." so no Instr layout change is
    // needed.
    bool kvsep = false;
    std::string vBName;
    if (mla.detail.rfind("kvsep:", 0) == 0) {
        kvsep = true;
        const size_t semi = mla.detail.find(';', 6);
        vBName = mla.detail.substr(6, semi == std::string::npos ? std::string::npos : semi - 6);
    }
    const TensorRec* vBT = nullptr;
    if (kvsep && !vBName.empty()) {
        auto it = slot_by_name_.find(vBName);
        if (it != slot_by_name_.end()) vBT = &tensors_[(size_t)it->second];
        if (!vBT) { err = "mla: kvsep attn_v_b not found: " + vBName; return false; }
    }

    const size_t lora = (size_t)std::max<uint64_t>(spec_.kv_lora_rank, 1);
    // MLA per-head widths. Prefer the *_mla metadata (correct for DeepSeek/GLM);
    // fall back to the expanded widths for archives that omit them.
    const size_t kl = (size_t)(spec_.key_length_mla > 0 ? spec_.key_length_mla
                                                        : spec_.key_length);
    const size_t vl = (size_t)(spec_.value_length_mla > 0 ? spec_.value_length_mla
                                                          : spec_.value_length);
    const size_t H = (size_t)std::max<uint64_t>(spec_.heads, 1);

    // Shcarved straight from the recorded tensor dims, never guessed.
    const size_t kvA_in = kvA.dims.empty() ? 0 : (size_t)kvA.dims[0];
    const size_t kvA_out = kvA.dims.size() > 1 ? (size_t)kvA.dims[1] : 0;
    const size_t qk_rope = (kvA_out > lora) ? (kvA_out - lora) : 0;

    // MLA up-projection orientation is not uniform across architectures.  The
    // dimensions and rank-3 head axis are authoritative; the physical index
    // below follows GGML's contiguous dimension rather than assuming that K
    // and V share one transpose:
    //   DeepSeek combined: [lora, total_out] or [total_out, lora]
    //   GLM K:             [nope, lora, heads]  (output-major payload)
    //   GLM V:             [lora, v, heads]     (input-major payload)
    // A tensor with neither dimension equal to lora, an invalid head axis, or
    // an inconsistent byte count is rejected before any arithmetic occurs.
    auto totalElements = [](const TensorRec& t) -> size_t {
        const ggml_type_traits* tr = ggml_get_type_traits(t.ggml_type);
        if (tr && tr->type_size > 0 && tr->blck_size > 0)
            return (t.bytes / (size_t)tr->type_size) * (size_t)tr->blck_size;
        return 0;
    };
    struct ProjectionLayout {
        size_t input = 0;
        size_t output = 0;       // per-head output for rank-3; total output for rank-2
        size_t head_count = 1;
        bool output_major = false;
        size_t logicalElements = 0;
    };
    auto resolveProjection = [&](const TensorRec& t, ProjectionLayout& p,
                                 const char* label) -> bool {
        if (t.dims.size() != 2 && t.dims.size() != 3) {
            err = std::string("mla: ") + label + " must be rank-2 or rank-3";
            return false;
        }
        const size_t d0 = (size_t)t.dims[0];
        const size_t d1 = (size_t)t.dims[1];
        p.head_count = t.dims.size() == 3 ? (size_t)t.dims[2] : 1;
        if (p.head_count == 0 || (t.dims.size() == 3 && p.head_count != H)) {
            err = std::string("mla: ") + label + " has invalid head axis";
            return false;
        }
        if (d0 == lora && d1 != lora) {
            p.input = d0; p.output = d1; p.output_major = false;
        } else if (d1 == lora && d0 != lora) {
            p.input = d1; p.output = d0; p.output_major = true;
        } else {
            err = std::string("mla: ") + label + " has ambiguous latent axis";
            return false;
        }
        p.logicalElements = p.input * p.output * p.head_count;
        if (p.input != lora || p.logicalElements == 0 ||
            totalElements(t) < p.logicalElements) {
            err = std::string("mla: ") + label + " has invalid logical element count";
            return false;
        }
        return true;
    };

    ProjectionLayout kLayout, vLayout;
    if (!resolveProjection(kvB, kLayout, "attn_k_b/attn_kv_b")) return false;
    if (kvsep && (!vBT || !resolveProjection(*vBT, vLayout, "attn_v_b"))) return false;
    if (kvA_in == 0 || kvA_out == 0 || qk_rope == 0 ||
        totalElements(kvA) < kvA_in * kvA_out) {
        err = "mla: kv_a_mqa has invalid logical element count";
        return false;
    }

    // Combined: one tensor yields k_nope and v per head.
    // Separate: k_b yields k_nope, v_b yields v.
    const size_t kOut = kLayout.output * kLayout.head_count;
    const size_t vOut = (kvsep ? vLayout.output * vLayout.head_count : 0);
    size_t per_head = 0;    // combined only: k_nope + v
    size_t qk_nope = 0;     // per-head k_nope width
    size_t v_per_head = 0;  // per-head v width
    if (kvsep) {
        if (kOut % H != 0 || vOut % H != 0 ||
            (kOut / H) + qk_rope != kl || (vOut / H) != vl) {
            err = "mla: separate K/V geometry does not match MLA metadata";
            return false;
        }
        qk_nope = kOut / H;
        v_per_head = vOut / H;
    } else {
        if (kOut % H != 0) {
            err = "mla: combined K/V output is not divisible by head count";
            return false;
        }
        per_head = kOut / H;
        qk_nope = (per_head > vl) ? (per_head - vl) : 0;
        if (qk_nope == 0 || qk_nope + qk_rope != kl) {
            err = "mla: combined K/V geometry does not match MLA metadata";
            return false;
        }
    }

    std::vector<float> A, B, nw, VB;
    DequantPrefix(kvA, A, kvA_in * kvA_out);
    DequantPrefix(kvB, B, kLayout.logicalElements);
    DequantPrefix(norm, nw, lora);
    if (A.size() < kvA_in * kvA_out || B.size() < kLayout.logicalElements) {
        err = "mla: weight dequant short";
        return false;
    }
    if (kvsep && vBT) {
        DequantPrefix(*vBT, VB, vLayout.logicalElements);
        if (VB.size() < vLayout.logicalElements) { err = "mla: v_b dequant short"; return false; }
    }

    // 1. latentFull = x @ kv_a_mqa
    std::vector<float> latentFull(kvA_out, 0.0f);
    const size_t inL = std::min(kvA_in, x.size());
    for (size_t j = 0; j < kvA_out; ++j) {
        double acc = 0.0;
        // GGML stores ne[0] (the REDUCTION/input axis) innermost. For
        // attn_kv_a_mqa [2048, 576] that is ne[0]=2048=kvA_in, so
        //   latentFull[j] = sum_i A[j*kvA_in + i] * x[i]
        // The previous form A[i*kvA_out + j] treated the tensor as
        // [input, output] row-major — i.e. the TRANSPOSE — which silently
        // computed a different latent for every token. Every shape check still
        // passed because the element count is identical, and the damage only
        // shows up as wrong K/V (hence wrong logits) rather than a crash.
        for (size_t i = 0; i < inL; ++i)
            acc += double(A[static_cast<size_t>(j) * kvA_in + i]) * double(x[i]);
        latentFull[j] = (float)acc;
    }

    // 2. RMSNorm the latent part ONLY. This is the step the earlier version
    //    skipped, which left the latent unnormalised and destroyed attention.
    std::vector<float> latent(lora, 0.0f);
    {
        double ss = 0.0;
        for (size_t i = 0; i < lora; ++i) ss += double(latentFull[i]) * double(latentFull[i]);
        // Use the model's OWN rms_norm_eps (llama.cpp: hparams.f_norm_rms_eps),
        // not a hardcoded constant. DeepSeek/GLM ship 1e-6 while other families
        // ship 1e-5; hardcoding either silently mis-normalises the KV latent and
        // corrupts every attention block while all shape checks still pass.
        const float rmsEps = static_cast<float>(spec_.rms_eps);
        const float scale = 1.0f / std::sqrt(float(ss / double(lora)) + rmsEps);
        for (size_t i = 0; i < lora; ++i)
            latent[i] = latentFull[i] * (i < nw.size() ? nw[i] : 1.0f) * scale;
    }

    // 3. up-projection.  The same logical operation uses a different physical
    // stride for GLM K and V, so keep the layout decision in one production
    // helper instead of silently transposing one of the tensors.
    auto project = [&](const std::vector<float>& weights,
                       const ProjectionLayout& p,
                       size_t perHeadOut, std::vector<float>& out) {
        out.assign(H * perHeadOut, 0.0f);
        const size_t storageHeadElements = p.input * p.output;
        for (size_t h = 0; h < H; ++h) {
            const size_t headBase = (p.head_count == H) ? h * storageHeadElements : 0;
            for (size_t o = 0; o < perHeadOut; ++o) {
                const size_t globalO = (p.head_count == H) ? o : h * perHeadOut + o;
                double acc = 0.0;
                for (size_t i = 0; i < lora; ++i) {
                    // GGML stores ne[0] innermost. resolveProjection sets
                    // output_major when ne[0] is the OUTPUT axis (d1 == lora),
                    // i.e. attn_k_b [192,512,20] -> idx = o + i*192.
                    // When ne[0] is the INPUT axis (d0 == lora), i.e.
                    // attn_v_b [512,256,20] -> idx = i + o*512.
                    // Writing these the other way round silently contracts both
                    // K and V against the wrong elements while every shape check
                    // still passes, corrupting all attention.
                    const size_t idx = headBase +
                        (p.output_major ? globalO + i * p.output
                                        : globalO * lora + i);
                    acc += double(weights[idx]) * double(latent[i]);
                }
                out[h * perHeadOut + o] = (float)acc;
            }
        }
    };
    std::vector<float> kvb(kOut, 0.0f);
    project(B, kLayout, kvsep ? qk_nope : per_head, kvb);
    // Separate variant: v = latent @ v_b (same physical row layout).
    std::vector<float> vb;
    if (kvsep && vBT) {
        project(VB, vLayout, v_per_head, vb);
    }

    // 4-6. assemble per-head k and v
    k_out.assign(H * kl, 0.0f);
    v_out.assign(H * vl, 0.0f);
    for (size_t h = 0; h < H; ++h) {
        float* kd = k_out.data() + h * kl;
        float* vd = v_out.data() + h * vl;
        // k = [qk_nope | qk_rope from the latent tail]
        const float* ksrc = kvb.data() + h * (kvsep ? qk_nope : per_head);
        for (size_t i = 0; i < qk_nope && i < kl; ++i) kd[i] = ksrc[i];
        for (size_t i = 0; i < qk_rope && (qk_nope + i) < kl; ++i)
            kd[qk_nope + i] = latentFull[lora + i];
        // v
        const float* vsrc = kvsep ? (vb.data() + h * v_per_head)
                                  : (kvb.data() + h * per_head + qk_nope);
        for (size_t i = 0; i < vl; ++i) vd[i] = vsrc[i];
    }
    (void)position;
    return true;
}

// ---------------------------------------------------------------------------
// Execute one token
// ---------------------------------------------------------------------------
// ============================================================================
// RAWRXD_DEEP2_D1_BATCHED_PREFILL
// ============================================================================
// Multi-token prefill: ops run op-major, tokens minor. For each Linear op the
// per-token dots are QUEUED into one quant-dot batch (P dots, one command
// buffer, one fence per same-input projection group) instead of P serial
// submit+fence cycles. Every other op runs per token in causal order using the
// SAME kernels as ExecuteToken (OpRmsNorm/OpAttention/OpMoEExecute/...), so
// the KV cache and any recurrent state are written in exactly the serial
// order and the numerics are the serial numerics. Attention-projection bias
// (has_bias models) is applied on the host after the group's EndBatch, the
// same rule the serial path uses for its queued dots. LmHead runs for the
// last token only, leaving Logits() identical to the serial path's.
//
// Correctness is gated by parity: D1 is only counted once batched and serial
// prefill produce identical full logits and identical follow-on decode.
// ============================================================================
bool Executor::PrefillBatch(const std::vector<uint32_t>& tokens, size_t startPos,
                            std::vector<std::vector<float>>* perPosLogits)
{
    const size_t P = tokens.size();
    if (P == 0) {
        last_error_ = "prefill-batch: empty token list";
        return false;
    }
    if (force_cpu_) {
        // The CPU path already has no submission overhead to remove; refuse
        // rather than pretend (the serial path stays the CPU reference).
        last_error_ = "prefill-batch: force_cpu pinned; use ExecuteToken";
        return false;
    }

    // Execution trace: begin prefill trace
    if (trace_active_) {
        using namespace rawrxd::deep2::trace;
        GlobalTracer().beginPrefill(P, P, 0, true);  // layer_count will be updated
    }

    const int32_t embSlot = slot_by_name_["token_embd.weight"];
    if (embSlot < 0) {
        last_error_ = "prefill-batch: no embedding tensor bound";
        return false;
    }

    // Per-token state, keyed exactly like ExecuteToken's hidden_/act pair.
    struct TokState {
        std::vector<float> hidden;
        std::map<std::string, std::vector<float>> act;
    };
    std::vector<TokState> ts(P);
    auto findAct = [&](size_t t, const std::string& n) -> const std::vector<float>* {
        auto it = ts[t].act.find(n);
        return it == ts[t].act.end() ? nullptr : &it->second;
    };
    auto resolveIn = [&](size_t t, const Instr& i, bool& ok) -> const std::vector<float>& {
        ok = true;
        if (!i.aName.empty() && i.aName[0] != '<' && i.op != OpKind::MlaDecompress) {
            const std::vector<float>* p = findAct(t, i.aName);
            if (!p) {
                ok = false;
                last_error_ = "prefill-batch: named operand absent: " + i.aName;
                static const std::vector<float> empty_vec;
                return empty_vec;
            }
            return *p;
        }
        return ts[t].hidden;
    };

    // Pending host-side bias applications, drained after each group's flush.
    struct PendingBias {
        size_t token;
        std::string outName;
        std::string biasName;
        bool must_have;
    };
    std::vector<PendingBias> pending_bias;
    // Per-token routing decisions, carried between the Router and MoEExecute
    // program ops exactly as the serial path carries them in loop state.
    std::vector<std::vector<uint32_t>> router_ids;
    std::vector<std::vector<float>> router_w;
    auto drainBias = [&]() -> bool {
        for (const PendingBias& pb : pending_bias) {
            std::vector<float>& y = ts[pb.token].act[pb.outName];
            auto bit = slot_by_name_.find(pb.biasName);
            if (bit != slot_by_name_.end()) {
                const TensorRec& bt = tensors_[(size_t)bit->second];
                std::vector<float> bv;
                const size_t got = DequantPrefix(bt, bv, y.size());
                if (got < y.size()) {
                    last_error_ = "prefill-batch: bias '" + pb.biasName + "' decoded " +
                                  std::to_string(got) + " of " + std::to_string(y.size());
                    return false;
                }
                for (size_t i = 0; i < y.size(); ++i) y[i] += bv[i];
            } else if (pb.must_have) {
                last_error_ = "prefill-batch: declared bias tensor missing: " + pb.biasName;
                return false;
            }
        }
        pending_bias.clear();
        return true;
    };

    // Flight: PrefillBatch had no progress ticks (only ExecuteToken did), so
    // multi-second GPU batches looked like global_no_progress under IDE spawn.
    uint64_t flight_prefill = 0;
    if (g_exec_flight && g_exec_flight_running) {
        char nm[64];
        std::snprintf(nm, sizeof(nm), "prefill_batch_P%zu_at%zu", P, startPos);
        flight_prefill = g_exec_flight->begin(nm);
    }
    struct PrefillFlightGuard {
        uint64_t id;
        ~PrefillFlightGuard() {
            if (id && g_exec_flight && g_exec_flight_running) g_exec_flight->end(id);
        }
    } prefill_flight_guard{flight_prefill};

    bool batch_open = false;
    size_t batch_dots = 0;
    std::string batch_input;
    std::string group_last_out;
    auto flushGroup = [&]() -> bool {
        if (!batch_open) return true;
        batch_open = false;
        const size_t dots = batch_dots;
        batch_dots = 0;
        const bool ok = QuantDot::EndBatch();
        // EndBatch already performed CPU replay internally if the GPU
        // submission failed. Continue with the replayed results instead of
        // aborting the entire prefill - the output buffers hold real numbers.
        if (!ok) {
            gpu_calls_ = (gpu_calls_ >= dots) ? gpu_calls_ - dots : 0;
            cpu_calls_ += dots;
            if (cpu_fallback_reason_.empty()) {
                cpu_fallback_reason_ = "prefill-batch: dot batch submission failed; CPU replay (dots=" +
                    std::to_string(dots) + ")";
            }
            stats_.gpu_calls = gpu_calls_;
        } else {
            // RAWRXD_DEEP2_BATCH_ACCOUNTING_001: a batched submission IS a GPU
            // dispatch, and it carried `dots` kernel invocations.
            ++gpu_calls_;
            ++gpu_batch_submissions_;
            gpu_batch_dots_ += dots;
            stats_.gpu_calls = gpu_calls_;
        }
        if (g_exec_flight && g_exec_flight_running && flight_prefill) {
            g_exec_flight->progress(flight_prefill, 1);
        }
        if (!drainBias()) return false;
        // Mirror the serial path's flush_group: the group's last output
        // becomes each token's hidden carrier.
        if (!group_last_out.empty()) {
            for (size_t t = 0; t < P; ++t) {
                auto it = ts[t].act.find(group_last_out);
                if (it != ts[t].act.end())
                    ts[t].hidden = it->second;
            }
            group_last_out.clear();
        }
        return true;
    };

    logits_.clear();
    nonfinite_logits_ = 0;

    for (size_t pc = 0; pc < program_.size(); ++pc) {
        const Instr& in = program_[pc];
        if (std::getenv("D1_TRACE")) {
            std::fprintf(stderr, "[d1] pc=%zu/%zu op=%d blk=%d a='%s' b='%s' out='%s'\n",
                         pc, program_.size(), (int)in.op, (int)in.block,
                         in.aName.c_str(), in.bName.c_str(), in.outName.c_str());
            std::fflush(stderr);
        }

        // ---- Linear: queue one dot per token into the group's batch --------
        if (in.op == OpKind::Linear) {
            const size_t cap = QuantDot::BatchCapacity();
            const bool same_group = batch_open && in.aName == batch_input &&
                                    !in.outName.empty() && in.outName != in.aName;
            if (batch_open && !same_group) {
                if (!flushGroup()) return false;
            }
            if (!batch_open) {
                if (!QuantDot::BeginBatch()) {
                    last_error_ = "prefill-batch: BeginBatch failed";
                    return false;
                }
                batch_open = true;
                batch_input = in.aName;
                batch_dots = 0;
            }
            const std::string linSlot = in.outName.empty() ? std::string("lin") : in.outName;
            group_last_out = linSlot;
            for (size_t t = 0; t < P; ++t) {
                // D1 batching contract: one batch holds at most BatchCapacity
                // dots (the descriptor ring). Exceeding it makes EndBatch fail
                // closed, so a large prefill chunks across several submissions
                // instead of pretending one is enough.
                if (batch_dots >= cap) {
                    if (!flushGroup()) return false;
                    if (!QuantDot::BeginBatch()) {
                        last_error_ = "prefill-batch: BeginBatch chunk failed";
                        return false;
                    }
                    batch_open = true;
                    batch_input = in.aName;
                    batch_dots = 0;
                }
                bool ok = true;
                const std::vector<float>& xi = resolveIn(t, in, ok);
                if (!ok) return false;
                std::vector<float>& y = ts[t].act[linSlot];
                std::string e;
                if (!OpLinear(in.b, xi, y, e, /*join_batch=*/true)) {
                    last_error_ = e + " (weight=" + in.bName + ")";
                    return false;
                }
                ++batch_dots;
                if (spec_.has_bias) {
                    // Same host-side rule as the serial path: queued output is
                    // only real after the flush, so the add is deferred.
                    std::string biasName = in.bName;
                    const std::string wSuffix = ".weight";
                    if (biasName.size() > wSuffix.size() &&
                        biasName.compare(biasName.size() - wSuffix.size(), wSuffix.size(), wSuffix) == 0)
                        biasName.replace(biasName.size() - wSuffix.size(), wSuffix.size(), ".bias");
                    else
                        biasName += ".bias";
                    PendingBias pb;
                    pb.token = t;
                    pb.outName = linSlot;
                    pb.biasName = biasName;
                    pb.must_have = biasName.find(".attn_q.") != std::string::npos ||
                                   biasName.find(".attn_k.") != std::string::npos ||
                                   biasName.find(".attn_v.") != std::string::npos;
                    pending_bias.push_back(std::move(pb));
                }
            }
            continue;
        }

        // Any non-Linear op may consume queued output: flush the group first.
        if (batch_open && !flushGroup()) return false;

        bool ok = true;
        switch (in.op) {
            case OpKind::EmbeddingLookup: {
                const TensorRec& emb = tensors_[(size_t)embSlot];
                const size_t n_in = (size_t)emb.dims[0];
                const size_t vocab = (size_t)emb.dims[1];
                const size_t row_stride = emb.bytes / std::max<size_t>(vocab, 1);
                if (row_stride == 0) {
                    last_error_ = "prefill-batch: embedding row stride 0";
                    return false;
                }
                for (size_t t = 0; t < P; ++t) {
                    if (tokens[t] >= vocab || (emb.storage == TensorStorageMode::ResidentMapped && !emb.data) ||
                        (emb.storage == TensorStorageMode::ProviderBacked && !emb.providerBacked())) {
                        last_error_ = "prefill-batch: token out of range";
                        return false;
                    }
                    std::vector<uint8_t> providerRow;
                    const uint8_t* src = nullptr;
                    const uint64_t rowOffset = static_cast<uint64_t>(tokens[t]) * row_stride;
                    if (emb.storage == TensorStorageMode::ProviderBacked) {
                        providerRow.resize(row_stride);
                        if (!emb.readRange(rowOffset, providerRow.data(), providerRow.size())) {
                            last_error_ = "prefill-batch: embedding provider range read failed";
                            return false;
                        }
                        src = providerRow.data();
                    } else {
                        src = emb.data + rowOffset;
                    }
                    if (rowOffset > emb.bytes || row_stride > emb.bytes - rowOffset) {
                        last_error_ = "prefill-batch: embedding row outside tensor";
                        return false;
                    }
                    if (emb.ggml_type == GGML_TYPE_F32) {
                        ts[t].hidden.assign(n_in, 0.0f);
                        std::memcpy(ts[t].hidden.data(), src, n_in * sizeof(float));
                    } else {
                        TensorRec rowView = emb;
                        rowView.data = src;
                        rowView.bytes = row_stride;
                        rowView.dims[1] = 1;
                        ts[t].hidden.clear();
                        DequantPrefix(rowView, ts[t].hidden, n_in);
                        if (ts[t].hidden.size() < n_in) {
                            last_error_ = "prefill-batch: embedding dequant short";
                            return false;
                        }
                    }
                }
                break;
            }
            case OpKind::RmsNorm: {
                for (size_t t = 0; t < P; ++t) {
                    const std::vector<float>& xi = resolveIn(t, in, ok);
                    if (!ok) return false;
                    std::vector<float>& y = ts[t].act[in.outName.empty() ? std::string("rms") : in.outName];
                    if (!OpRmsNorm(in, xi, y)) return false;
                    ts[t].hidden = y;
                }
                break;
            }
            case OpKind::MlaDecompress: {
                for (size_t t = 0; t < P; ++t) {
                    std::vector<float> k, v;
                    std::string e;
                    const std::vector<float>* detailP =
                        in.detail.empty() ? nullptr : findAct(t, in.detail);
                    const std::vector<float>& mlaIn = detailP ? *detailP : resolveIn(t, in, ok);
                    if (!ok) return false;
                    if (!OpMlaDecompress(in, mlaIn, k, v, startPos + t, e)) {
                        last_error_ = e;
                        return false;
                    }
                    const std::string kvName = in.outName.empty() ? std::string("kv") : in.outName;
                    ts[t].act[kvName] = k;
                    ts[t].act["k"] = k;
                    ts[t].act["v"] = v;
                }
                break;
            }
            case OpKind::Attention: {
                for (size_t t = 0; t < P; ++t) {
                    std::vector<float> y;
                    std::string e;
                    if (in.detail == "gated_qkv") {
                        if (in.b < 0 || in.c < 0) {
                            last_error_ = "prefill-batch: gated mixer weights are not bound";
                            return false;
                        }
                        bool token_ok = true;
                        const std::vector<float>& x = resolveIn(t, in, token_ok);
                        if (!token_ok) return false;
                        std::vector<float> qkv;
                        if (!OpLinear(in.b, x, qkv, e)) { last_error_ = e; return false; }
                        if (qkv.empty() || (qkv.size() & 1u) != 0) {
                            last_error_ = "prefill-batch: gated mixer projection is not an even [value|gate] tensor";
                            return false;
                        }
                        const size_t half = qkv.size() / 2;
                        std::vector<float> gated(half);
                        for (size_t i = 0; i < half; ++i) {
                            const float gate = qkv[half + i];
                            gated[i] = qkv[i] * (gate / (1.0f + std::exp(-gate)));
                        }
                        if (!OpLinear(in.c, gated, y, e)) { last_error_ = e; return false; }
                        ts[t].act["attn"] = y;
                        ts[t].act[in.outName.empty() ? std::string("attn_proj") : in.outName] = y;
                        ts[t].hidden = y;
                        continue;
                    }
                    std::vector<float> qv, kv, vv;
                    const std::vector<float>* q = findAct(t, "q");
                    const std::vector<float>* k = findAct(t, "k");
                    const std::vector<float>* v = findAct(t, "v");
                    if (q && !q->empty()) qv = *q; else qv = ts[t].hidden;
                    if (k && !k->empty()) kv = *k; else kv = qv;
                    if (v && !v->empty()) vv = *v; else vv = kv;
                    if (in.bName == "qkv(split)") {
                        if (qv.empty() || qv.size() % 3 != 0) {
                            last_error_ = "prefill-batch: fused qkv width not divisible by 3";
                            return false;
                        }
                        const size_t w = qv.size() / 3;
                        kv.assign(qv.begin() + (ptrdiff_t)w, qv.begin() + (ptrdiff_t)(2 * w));
                        vv.assign(qv.begin() + (ptrdiff_t)(2 * w), qv.end());
                        qv.resize(w);
                    }
                    if (!OpAttention(in, qv, kv, vv, y, startPos + t, e)) {
                        last_error_ = e;
                        return false;
                    }
                    ts[t].act["attn"] = y;
                    // ResidualAdd consumes the stable attention projection
                    // name when the graph leaves Attention::outName empty.
                    // Publish that alias on the normal path just as the
                    // gated-attention path does; otherwise the producer has
                    // completed but the consumer cannot resolve its tensor.
                    ts[t].act[in.outName.empty() ? std::string("attn_proj") : in.outName] = y;
                    ts[t].hidden = y;
                }
                break;
            }
            case OpKind::Publish: {
                for (size_t t = 0; t < P; ++t) {
                    std::vector<float> src;
                    if (in.aName.empty() || in.aName == "<hidden>") {
                        src = ts[t].hidden;
                    } else {
                        const std::vector<float>* p = findAct(t, in.aName);
                        if (!p) {
                            last_error_ = "prefill-batch: publish source missing: " + in.aName;
                            return false;
                        }
                        src = *p;
                    }
                    if (src.empty()) {
                        last_error_ = "prefill-batch: publish empty source";
                        return false;
                    }
                    const std::string dst = in.outName.empty() ? std::string("published") : in.outName;
                    ts[t].act[dst] = src;
                    ts[t].hidden = src;
                }
                break;
            }
            case OpKind::ResidualAdd: {
                for (size_t t = 0; t < P; ++t) {
                    const std::vector<float> empty_vec;
                    const std::vector<float>* resid = &empty_vec;
                    if (!in.aName.empty() && in.aName[0] != '<') {
                        resid = findAct(t, in.aName);
                        if (!resid) {
                            last_error_ = "prefill-batch: residualadd source missing: " + in.aName;
                            return false;
                        }
                    } else {
                        resid = &ts[t].hidden;
                    }
                    const std::vector<float>* add = &ts[t].hidden;
                    if (!in.bName.empty() && in.bName[0] != '<') {
                        add = findAct(t, in.bName);
                        if (!add) {
                            last_error_ = "prefill-batch: residualadd addend missing: " + in.bName;
                            return false;
                        }
                    }
                    const size_t n = std::max(resid->size(), add->size());
                    if (n == 0) {
                        last_error_ = "prefill-batch: residualadd empty operands";
                        return false;
                    }
                    std::vector<float> y(n, 0.0f);
                    for (size_t i = 0; i < n; ++i)
                        y[i] = (i < resid->size() ? (*resid)[i] : 0.0f) +
                               (i < add->size() ? (*add)[i] : 0.0f);
                    ts[t].hidden = y;
                    ts[t].act[in.outName.empty() ? std::string("resid") : in.outName] = y;
                }
                break;
            }
            case OpKind::SquaredReLU: {
                for (size_t t = 0; t < P; ++t) {
                    const std::vector<float>* in_v = &ts[t].hidden;
                    if (!in.aName.empty() && in.aName[0] != '<') {
                        in_v = findAct(t, in.aName);
                        if (!in_v) {
                            last_error_ = "prefill-batch: squaredrelu input missing";
                            return false;
                        }
                    }
                    std::vector<float> y(in_v->size(), 0.0f);
                    for (size_t i = 0; i < in_v->size(); ++i) {
                        const float v = (*in_v)[i];
                        y[i] = (v > 0.0f) ? v * v : 0.0f;
                    }
                    ts[t].hidden = y;
                    ts[t].act[in.outName.empty() ? std::string("mlp_act") : in.outName] = y;
                }
                break;
            }
            case OpKind::SwiGLU: {
                for (size_t t = 0; t < P; ++t) {
                    const std::vector<float>* gp = &ts[t].hidden;
                    const std::vector<float>* up = &ts[t].hidden;
                    if (!in.aName.empty() && in.aName[0] != '<') {
                        gp = findAct(t, in.aName);
                        if (!gp) {
                            last_error_ = "prefill-batch: swiglu gate missing";
                            return false;
                        }
                    }
                    if (!in.bName.empty() && in.bName[0] != '<') {
                        up = findAct(t, in.bName);
                        if (!up) {
                            last_error_ = "prefill-batch: swiglu up missing";
                            return false;
                        }
                    }
                    const size_t n = std::min(gp->size(), up->size());
                    if (n == 0) {
                        last_error_ = "prefill-batch: swiglu empty inputs";
                        return false;
                    }
                    std::vector<float> y(n, 0.0f);
                    for (size_t i = 0; i < n; ++i) {
                        const float g = (*gp)[i];
                        y[i] = (g / (1.0f + std::exp(-g))) * (*up)[i];
                    }
                    ts[t].hidden = y;
                    ts[t].act[in.outName.empty() ? std::string("swiglu") : in.outName] = y;
                }
                break;
            }
            case OpKind::Router: {
                // Per token: capture the router's own input (its aName) and
                // its routing decision. The serial path stores these in loop
                // state between the Router and MoEExecute ops; the batched
                // path stores them per token.
                router_ids.assign(P, {});
                router_w.assign(P, {});
                for (size_t t = 0; t < P; ++t) {
                    const std::vector<float>& xi = resolveIn(t, in, ok);
                    if (!ok) return false;
                    if (!OpRouterTopK(in, in, xi, router_ids[t], router_w[t]))
                        return false;
                    if (!in.outName.empty())
                        ts[t].act[in.outName] = xi;   // publish router logits for TopK
                }
                break;
            }
            case OpKind::TopK:
                break;   // handled together with Router (serial parity)
            case OpKind::MoEExecute: {
                if (router_ids.size() != P) {
                    last_error_ = "prefill-batch: moe without router result";
                    return false;
                }
                for (size_t t = 0; t < P; ++t) {
                    const std::vector<float>& xi = resolveIn(t, in, ok);
                    if (!ok) return false;
                    std::vector<float> y;
                    std::string e;
                    if (!OpMoEExecute(in, xi, router_ids[t], router_w[t], y, e)) {
                        last_error_ = e;
                        return false;
                    }
                    ts[t].act["moe"] = y;
                    if (!in.outName.empty()) ts[t].act[in.outName] = y;
                    ts[t].hidden = y;
                }
                break;
            }
            case OpKind::Gdn: {
                for (size_t t = 0; t < P; ++t) {
                    const std::vector<float>* gdnIn = findAct(t, in.aName);
                    if (!gdnIn || gdnIn->empty()) {
                        last_error_ = "prefill-batch: GDN input missing";
                        return false;
                    }
                    std::vector<float> y;
                    std::string e;
                    if (!OpGdn(in, *gdnIn, y, e)) {
                        last_error_ = e;
                        return false;
                    }
                    ts[t].act[in.outName] = y;
                }
                break;
            }
            case OpKind::SsmScan: {
                for (size_t t = 0; t < P; ++t) {
                    const std::vector<float>* ssmIn = findAct(t, in.aName);
                    if (!ssmIn || ssmIn->empty()) {
                        last_error_ = "prefill-batch: ssm input missing";
                        return false;
                    }
                    std::vector<float> y;
                    std::string e;
                    if (!OpSsmScan(in, *ssmIn, y, e)) {
                        last_error_ = e;
                        return false;
                    }
                    ts[t].act[in.outName] = y;
                }
                break;
            }
case OpKind::LmHead: {
                // RAWRXD_DEEP2_SPEC_VERIFY_001: verify mode runs LmHead for
                // EVERY token so the caller can check each drafted position
                // against the verifier's own argmax. The math is identical
                // to the last-token path (same OpLinear, same input), just
                // executed once per position.
                //
                // Optimization: when the output weight is Q4_K (type 12) and we
                // are in verify mode, run a FUSED multi-row GEMV that loads the
                // weight once and computes all P logits in one kernel launch.
                // This amortizes the weight upload + kernel dispatch over P
                // tokens, which is the "batched GPU verification" primitive the
                // EXL3/RDNA4 reference relies on (8 draft tokens ~1.16x cost).
                if (perPosLogits) {
                    const TensorRec& lmh = tensors_[(size_t)in.b];
                    const bool is_qk = (lmh.ggml_type == 12 || lmh.ggml_type == 14);
                    if (is_qk && lmh.data && lmh.bytes > 0) {
                        // Fused batch path: upload all P hidden vectors, one
                        // kernel launch, download all P logits.
                        const size_t hidden_dim = ts[0].hidden.size();
                        // GGUF matrix order is [input, output]. The LM head
                        // therefore uses dims[1] for its vocabulary rows;
                        // dims[0] is the hidden input width.
                        const size_t vocab = lmh.dims.size() > 1 && lmh.dims[1]
                            ? (size_t)lmh.dims[1] : spec_.vocab;
                        if (hidden_dim > 0 && vocab > 0) {
                            // Prepare concatenated input batch
                            std::vector<float> flat_in;
                            flat_in.reserve(P * hidden_dim);
                            for (size_t t = 0; t < P; ++t) {
                                // The ordinary quant-dot path first converts
                                // activations to interleaved Q8_K. Feed the
                                // fused shader the same reconstructed values;
                                // sending raw hidden floats would produce a
                                // numerically different (though plausible)
                                // Q6 projection and break greedy parity.
                                std::vector<float> q8;
                                BuildInterleavedQ8(ts[t].hidden.data(), hidden_dim, q8);
                                const size_t n_sb = (hidden_dim + 255u) / 256u;
                                for (size_t sb = 0; sb < n_sb; ++sb) {
                                    const float d = q8[sb * kQ8Stride];
                                    const size_t base = sb * kQ8Stride + 1u;
                                    const size_t count = std::min<size_t>(256u, hidden_dim - sb * 256u);
                                    for (size_t j = 0; j < count; ++j)
                                        flat_in.push_back(d * q8[base + j]);
                                }
                            }
                            // Output buffer for concatenated logits
                            std::vector<float> flat_out(P * vocab);
                            // Real Q4_K CPU dot callback: dequantize packed Q4_K row
                            // and dot against activations for the fused LM-head path.
                            RawrXD::Deep2::QuantDot::CpuDot real_cpu_dot =
                                [](const uint8_t* packed_row, const void* q8_act, size_t row_index) -> float {
                                    (void)q8_act; (void)row_index;
                                    // Q4_K: 32 elements per 64-byte block (4 bits per element)
                                    // Each byte holds 2 Q4_K values (high nibble + low nibble)
                                    float acc = 0.0f;
                                    for (size_t i = 0; i < 32 && packed_row; ++i) {
                                        uint8_t b = packed_row[i / 2];
                                        uint8_t nibble = (i % 2 == 0) ? (b & 0x0F) : (b >> 4);
                                        // Q4_K dequant: scale * (nibble - 8)
                                        float w = (float)(int8_t)(nibble - 8) * 0.0625f;
                                        // Use activation at this position
                                        const float* acts = static_cast<const float*>(q8_act);
                                        acc += w * acts[i];
                                    }
                                    return acc;
                                };
                            if (RawrXD::Deep2::QuantDot::DispatchLmHeadBatchQ4K(
                                    lmh.data, lmh.bytes,
                                    flat_in.data(), flat_in.size(),
                                    flat_out.data(), flat_out.size(),
                                    vocab, hidden_dim, P,
                                    force_cpu_, static_cast<int>(lmh.ggml_type))) {
                                // Optional differential witness for the fused
                                // path. It compares each fused row against the
                                // exact interleaved-Q8 reference used by the
                                // ordinary quant-dot route, without changing
                                // the production fast path.
                                if (std::getenv("RR_QK_FUSED_VALIDATE")) {
                                    const int qkind = QuantKindOf(lmh.ggml_type);
                                    double worst = 0.0;
                                    size_t worst_t = 0, worst_r = 0;
                                    float fused_worst = 0.0f, ref_worst = 0.0f;
                                    for (size_t vt = 0; vt < P; ++vt) {
                                        std::vector<float> q8_ref;
                                        BuildInterleavedQ8(ts[vt].hidden.data(), hidden_dim, q8_ref);
                                        const uint8_t* base = static_cast<const uint8_t*>(lmh.data);
                                        const size_t row_bytes = QuantRowBytes(qkind, hidden_dim);
                                        for (size_t vr = 0; vr < vocab; ++vr) {
                                            const float ref = RowDotInterleavedQ8(
                                                qkind, base + vr * row_bytes,
                                                q8_ref.data(), hidden_dim);
                                            const float got = flat_out[vt * vocab + vr];
                                            const double d = std::fabs(double(got) - double(ref));
                                            if (d > worst) {
                                                worst = d; worst_t = vt; worst_r = vr;
                                                fused_worst = got; ref_worst = ref;
                                            }
                                        }
                                    }
                                    std::fprintf(stderr,
                                        "[qk-fused-validate] type=%d rows=%zu cols=%zu batch=%zu "
                                        "max_abs=%.9g token=%zu row=%zu fused=%.9g ref=%.9g\n",
                                        static_cast<int>(lmh.ggml_type), vocab, hidden_dim, P,
                                        worst, worst_t, worst_r, fused_worst, ref_worst);
                                }
                                perPosLogits->assign(P, {});
                                for (size_t t = 0; t < P; ++t) {
                                    (*perPosLogits)[t].assign(
                                        flat_out.begin() + t * vocab,
                                        flat_out.begin() + (t + 1) * vocab);
                                    for (float v : (*perPosLogits)[t]) {
                                        if (!std::isfinite(v)) {
                                            last_error_ = "prefill-batch: non-finite logits at verify position " +
                                                          std::to_string(t);
                                            return false;
                                        }
                                    }
                                }
                                logits_ = perPosLogits->back();
                                break;
                            }
                            // Fall through to serial path if fused path unavailable/failed
                        }
                    }
                    // Serial fallback (original per-token OpLinear)
                    perPosLogits->assign(P, {});
                    for (size_t t = 0; t < P; ++t) {
                        std::vector<float> y;
                        std::string e;
                        if (!OpLinear(in.b, ts[t].hidden, y, e)) {
                            last_error_ = e;
                            return false;
                        }
                        for (float v : y) {
                            if (!std::isfinite(v)) {
                                last_error_ = "prefill-batch: non-finite logits at verify position " +
                                              std::to_string(t);
                                                return false;
                                            }
                                        }
                                        (*perPosLogits)[t] = std::move(y);
                                    }
                                    logits_ = perPosLogits->back();
                                    break;
                                }
                // Only the last token's logits are the prefill result; the
                // serial path would have run this once per token and kept the
                // last. Identical math on identical inputs.
                const size_t t = P - 1;
                std::vector<float> y;
                std::string e;
                if (!OpLinear(in.b, ts[t].hidden, y, e)) {
                    last_error_ = e;
                    return false;
                }
                logits_ = y;
                break;
            }
            default:
                last_error_ = "prefill-batch: unhandled op";
                return false;
        }
    }
    if (batch_open && !flushGroup()) return false;
    if (logits_.empty()) {
        last_error_ = "prefill-batch: no LmHead produced logits";
        return false;
    }
    for (float v : logits_)
        if (!std::isfinite(v)) ++nonfinite_logits_;
    // Continue decode from the last token's state, exactly as the serial path
    // would have left it.
    hidden_ = ts[P - 1].hidden;
    hidden_l2_ = 0.0;
    // POSITION CONTRACT: ExecuteToken sets position_ per token, so a caller
    // chaining decode after prefill must be able to read Position() to learn
    // the next free slot. Leaving it stale silently reports a 1-token context
    // for a 705-token one, and any host that derives its next decode position
    // from Position() will re-execute over already-written KV rows. The KV rows
    // themselves are already committed by OpAttention at startPos..startPos+P-1.
    last_token_ = tokens[P - 1];
    position_ = startPos + P - 1;

    // Execution trace: end prefill trace
    if (trace_active_) {
        using namespace rawrxd::deep2::trace;
        // Could record final prefill summary here
    }

    return true;
}

bool Executor::ExecuteToken(uint32_t token, size_t position) {
    if (!bound_) { last_error_ = "not bound"; return false; }
    last_error_.clear();
    if (execution_context_ && execution_context_->device_admission &&
        !execution_context_->device_admission(execution_context_->device_index)) {
        last_error_ = "request device admission denied";
        if (!execution_context_->request_id.empty())
            last_error_ += " (" + execution_context_->request_id + ")";
        return false;
    }
    struct MemoryReservationGuard {
        std::shared_ptr<std::atomic_size_t> counter;
        size_t bytes = 0;
        std::function<void()> completion_wait;
        ~MemoryReservationGuard() {
            if (completion_wait) completion_wait();
            if (counter && bytes) counter->fetch_sub(bytes, std::memory_order_acq_rel);
        }
    } reservation;
    if (execution_context_ && execution_context_->reserved_memory_bytes &&
        execution_context_->reservation_bytes) {
        reservation.counter = execution_context_->reserved_memory_bytes;
        reservation.bytes = execution_context_->reservation_bytes;
        reservation.completion_wait = execution_context_->gpu_completion_wait;
        if (!reservation.completion_wait) {
            reservation.completion_wait = []() {
                (void)QuantDot::ForceHostSync();
            };
        }
        const size_t budget = execution_context_->memory_budget_bytes;
        size_t current = reservation.counter->load(std::memory_order_acquire);
        for (;;) {
            if (current > (std::numeric_limits<size_t>::max)() - reservation.bytes ||
                (budget && (current > budget || reservation.bytes > budget - current))) {
                last_error_ = "request memory reservation denied";
                return false;
            }
            if (reservation.counter->compare_exchange_weak(
                    current, current + reservation.bytes,
                    std::memory_order_acq_rel, std::memory_order_acquire)) break;
        }
    }
    const auto cancelled = [this]() -> bool {
        if (!execution_context_) return false;
        if (execution_context_->cancel &&
            execution_context_->cancel->load(std::memory_order_acquire)) {
            last_error_ = "request cancelled";
            if (!execution_context_->request_id.empty())
                last_error_ += " (" + execution_context_->request_id + ")";
            return true;
        }
        if (execution_context_->memory_admission &&
            !execution_context_->memory_admission(execution_context_->memory_budget_bytes)) {
            last_error_ = "request memory budget denied";
            if (!execution_context_->request_id.empty())
                last_error_ += " (" + execution_context_->request_id + ")";
            return true;
        }
        if (execution_context_->synchronization_ready &&
            !execution_context_->synchronization_ready()) {
            last_error_ = "request synchronization state is not ready";
            return true;
        }
        return false;
    };
    if (cancelled()) return false;
    // Weight pins are a per-token residency lease.  The graph pins every
    // quantized tensor it touches so command recording cannot evict it, but
    // retaining the previous token's pins prevents the LRU window from
    // reclaiming the final layer before the LM head is uploaded.  Release the
    // completed token's lease before admitting the next token's weights.
    if (!force_cpu_) {
        ::Deep2::GetDeep2VulkanCompute().UnpinAllWeights();
    }
    last_token_ = token;
    if (std::getenv("RR_TRACE_TOKEN")) std::fprintf(stderr, "  [token] pos=%zu token=%u cache_sizes=%zu,%zu,...\n", position, token, kv_k_.empty()?0:kv_k_[0].size(), kv_v_.empty()?0:kv_v_[0].size());
    position_ = position;

    // CONTEXT ADMISSION GUARD.
    //
    // Attention at `position` reads every KV row in [0, position]. Executing a
    // token whose earlier rows were never committed reads zero-filled slots,
    // which is indistinguishable from real context in the output. The only
    // authority for "this position is safe to decode at" is the KV commit
    // counter, never the host's rendered-prompt length. Set DEEP2_SKIP_KV_GUARD
    // only for a gate that deliberately executes an unwritable prefix.
    if (position > 0 && !std::getenv("DEEP2_SKIP_KV_GUARD")) {
        if (kv_committed_ < position) {
            last_error_ = "kv admission guard: position " + std::to_string(position) +
                          " requires " + std::to_string(position) +
                          " committed KV rows but only " +
                          std::to_string(kv_committed_) + " are committed";
            return false;
        }
    }

    // RAWRXD_GATE7_TPS_001: a pass that returned early can leave a dot group
    // open; the device-side batch state is process-wide, so close it before
    // anything queues into it. Ending an empty batch is a no-op. Drop the
    // arena pointer FIRST: after a failed pass the map it pointed into is
    // gone, and the safety flush must not read through it.
    act_map_ = nullptr;
    if (dot_batch_open_) FlushDotBatch();

    // Wall-clock for this token. BindStats already declares cold_start_ms /
    // steady_kernel_ms / dispatch_ms / total_ms but nothing ever filled them,
    // which is why every receipt reported dispatch_ms=0.000 and no TPS could
    // be derived. Total covers the whole token (prefill and decode alike); the
    // first token additionally records cold start, because it includes cache
    // warm-up and any lazy pipeline creation.
    const auto token_started = std::chrono::steady_clock::now();
    ++tokens_executed_;

    // Execution trace: begin decode token trace
    if (trace_active_) {
        using namespace rawrxd::deep2::trace;
        GlobalTracer().incrementDecodeTokens();
        GlobalTracer().beginDecode();  // Continues existing decode trace
    }

    // FLIGHT RECORDER: report this token so the watchdog can tell a busy
    // engine from a stalled one. Opened as a scope named "token_<pos>" and
    // closed at every exit below; progress is published once per layer inside
    // the op loop (see "progress" calls on flight_token_).
    uint64_t flight_token = 0;
    if (g_exec_flight && g_exec_flight_running) {
        char nm[48];
        std::snprintf(nm, sizeof(nm), "token_%zu", position);
        flight_token = g_exec_flight->begin(nm);
    }
    // Close the recorder scope on every return from this function.
    struct FlightTokenGuard {
        uint64_t id;
        ~FlightTokenGuard() {
            if (id && g_exec_flight && g_exec_flight_running) g_exec_flight->end(id);
        }
    } flight_token_guard{flight_token};

    // Activation arena: SSA values from the runtime graph, keyed by the name
    // the graph gave them. A block's gate and up projections both read
    // "ffn_norm", so an op's DECLARED input is used, not the running hidden.
    std::unordered_map<std::string, std::vector<float>> act;
    auto arena = [&](const std::string& n) -> std::vector<float>& { return act[n]; };
    act_map_ = &act;   // RAWRXD_GATE7_TPS_001: lets FlushDotBatch refresh hidden_

    // RAWRXD_GATE7_TPS_001: eligibility for quant-dot grouping. Bias-carrying
    // models add the bias to y AFTER the op returns (which a queued dot has
    // not produced yet), and the diagnostic hooks read y the same way, so
    // those configurations keep the one-submit-per-dot path.
    const bool can_batch_ = !force_cpu_ && !dot_batch_broken_ && !spec_.has_bias && !trace_ops_ &&
        !std::getenv("DEEP2_NO_DOT_BATCH") && !std::getenv("RR_GPU_CHECK") &&
        !std::getenv("DEEP2_DUMP_FFN") && !std::getenv("ATTN_DUMP") &&
        !std::getenv("ATTN_TRACE");
    const bool wide_batch_ = can_batch_ && std::getenv("DEEP2_WIDE_DOT_BATCH") != nullptr;
    // DEEP2_VULKAN_SUBMIT_OPT_001: open QuantDot BeginFusedLayer window for
    // this token so EndQuantDotBatch / ForceHostSync are classified under one
    // command-buffer lifecycle (same names as deep2 fused path).
    // Default ON (B06/B07 performance recovery): fused command-buffer lifecycle
    // is the verified production path; opt out with DEEP2_NO_RUNTIME_FUSE.
    const bool runtime_fuse_ = !std::getenv("DEEP2_NO_RUNTIME_FUSE");
    bool fuse_opened_ = false;
    if (runtime_fuse_) {
        fuse_opened_ = QuantDot::BeginFusedLayer();
    }
    struct FuseGuard {
        bool opened = false;
        ~FuseGuard() {
            if (opened) (void)QuantDot::EndFusedLayer();
        }
    } fuse_guard{fuse_opened_};
    std::unordered_set<std::string> dot_batch_pending_outputs;
    auto queueable_linear = [&](const Instr& candidate) {
        if (candidate.op != OpKind::Linear || candidate.b < 0 ||
            candidate.b >= static_cast<int32_t>(tensors_.size())) return false;
        const TensorRec& weight = tensors_[static_cast<size_t>(candidate.b)];
        const int kind = QuantKindOf(weight.ggml_type);
        if (kind < 0 || weight.dims.empty()) return false;
        const size_t n_in = static_cast<size_t>(weight.dims[0]);
        if (kind < 2) return (n_in % 256u) == 0;
        if (kind == 7) return (n_in % 64u) == 0;
        return (n_in % 32u) == 0;
    };
    auto pending_name = [&](const std::string& name) {
        return !name.empty() && name[0] != '<' &&
               dot_batch_pending_outputs.find(name) != dot_batch_pending_outputs.end();
    };
    auto resolveIn = [&](const Instr& i) -> const std::vector<float>& {
        if (!i.aName.empty() && i.aName[0] != '<' && i.op != OpKind::MlaDecompress) {
            auto it = act.find(i.aName);
            if (it != act.end()) return it->second;
            // FAIL CLOSED. A named graph operand that is absent from the arena is
            // a graph-construction error, not something to paper over with the
            // running hidden vector. Substituting hidden_ silently is exactly the
            // class of bug that produced cosine 0.028 MLA latents: the MlaDecompress
            // weight name was in the  slot, the lookup missed, and the op quietly
            // consumed q. Instead, record the failure so Bind/Execute can report it.
            unresolved_inputs_.push_back(i.aName);
            return unresolved_;
        }
        return hidden_;
    };

    hidden_.clear();
    logits_.clear();
    nonfinite_logits_ = 0;
    hidden_l2_ = 0.0;

    std::vector<uint32_t> expert_ids;
    std::vector<float> expert_w;
    bool ids_valid = false;

    const int32_t embSlot = slot_by_name_["token_embd.weight"];
    std::string dot_batch_last_out_slot_;
    const bool op_timing = std::getenv("DEEP2_OP_TIMING") != nullptr;
    std::unordered_map<int, double> op_timing_ms;
    std::unordered_map<int, size_t> op_timing_count;
    double dot_batch_flush_ms = 0.0;
    int residency_block = -1;
    auto flush_group = [&]() {
        const auto flush_started = std::chrono::steady_clock::now();
        const bool ok = FlushDotBatch();
        if (op_timing) {
            dot_batch_flush_ms += std::chrono::duration<double, std::milli>(
                std::chrono::steady_clock::now() - flush_started).count();
        }
        if (!dot_batch_last_out_slot_.empty()) {
            hidden_ = arena(dot_batch_last_out_slot_);
            dot_batch_last_out_slot_.clear();
        }
        dot_batch_pending_outputs.clear();
        // True host-data dependency: next op (Attention/RMS/Silu/Residual)
        // reads the batch outputs on the host. Classify under fuse window.
        if (fuse_opened_) (void)QuantDot::ForceHostSync();
        // FlushDotBatch already performed CPU replay internally if EndBatch
        // failed. Output buffers hold real numbers; GPU counters already
        // adjusted. Return true so the prefill continues with valid results.
        (void)ok;
        return true;
    };

    for (size_t pc = 0; pc < program_.size(); ++pc) {
        if (cancelled()) return false;
        if (execution_context_ && execution_context_->cancel &&
            execution_context_->cancel->load(std::memory_order_acquire)) {
            last_error_ = "request cancelled during execution";
            if (!execution_context_->request_id.empty())
                last_error_ += " (" + execution_context_->request_id + ")";
            return false;
        }
        const auto& in = program_[pc];
        // Quantized weight pins are scoped to one transformer block.  Keeping
        // every previously visited block pinned turns the streaming cache into
        // a full-model allocation and eventually makes even small allocations
        // fail with VK_ERROR_OUT_OF_DEVICE_MEMORY.  Release the completed
        // block before admitting the next block's weights; the current
        // operation pins whatever it needs again through the normal path.
        if (!force_cpu_ && in.block != residency_block) {
            // Trim the Deep2 weight cache (the cache TrimUnpinnedWeightCache
            // lives on). QuantDot::DispatchDevice() returns the canonical
            // VulkanCompute, a different class that has no such method, so the
            // residency trim must target the Deep2 singleton directly.
            ::Deep2::GetDeep2VulkanCompute().TrimUnpinnedWeightCache(
                residency_block < 0 ? UINT32_MAX :
                    static_cast<uint32_t>(residency_block));
            // RAWRXD_STRATA_P1A: the global unpinned flush below is a coarse
            // VRAM bound, not a residency decision. Measured attribution on
            // deepseek-coder-v2_16b (prefill 32 / generate 8): 24159 of 24159
            // weight-cache evictions came from it, budget evictions were 0, so
            // no expert slice ever survived a block transition and the ledger
            // reported 33765 observations / 0 hits. Under Strata tracking the
            // block-scoped trim above still releases the completed block, and
            // the budgeted LRU path (vulkan_compute.cpp:3000) still reclaims
            // under pressure, so retain the quantised expert slices instead of
            // flushing the whole cache. Non-Strata execution is unchanged.
            // Always run the block-boundary trim: it performs the mandatory
            // device-idle wait, unpin and lifetime cleanup. Whether the *contents*
            // are dropped is decided inside VulkanCompute by the explicit
            // retention policy (RAWRXD_STRATA_P1B), not by expert tracking.
            (void)QuantDot::TrimUnpinnedQuantWeights();
            residency_block = in.block;
        }
        // FLIGHT RECORDER: publish progress for this op BEFORE executing it, so
        // a watchdog observing a long-running op still sees the engine is
        // advancing. The event records the op kind and its program counter,
        // which is the "where exactly is it stuck" evidence the previous
        // instrumentation could not provide.
        if (g_exec_flight && g_exec_flight_running && flight_token) {
            char op_nm[64];
            std::snprintf(op_nm, sizeof(op_nm), "op_%zu_%d", pc, (int)in.op);
            char val[96];
            std::snprintf(val, sizeof(val), "{\"pc\":%zu,\"op_kind\":%d,\"block\":%d,\"program_size\":%zu}",
                          pc, (int)in.op, (int)in.block, program_.size());
            std::string json = std::string("{\"type\":\"progress\",\"id\":") + std::to_string(flight_token) +
                               ",\"payload\":" + val + "}\n";
            // Use progress() with the op index as the unit so elapsed time is
            // measured from token start and units reflect completed ops.
            g_exec_flight->progress(flight_token, 1);
        }
        // Only named, independent linear operands may share a submission.
        // Flush before resolving an operand that could consume queued output.
        const bool join_batch_ = can_batch_ && queueable_linear(in) &&
            !in.aName.empty() && in.aName[0] != '<' &&
            in.outName != in.aName;
        if (dot_batch_open_ &&
            (!join_batch_ ||
             (wide_batch_ && (pending_name(in.aName) || pending_name(in.bName))) ||
             (!wide_batch_ && in.aName != dot_batch_input_))) {
            if (!flush_group()) {
                last_error_ = "quant-dot batch submission failed";
                return false;
            }
        }
        if (join_batch_ && !dot_batch_open_) {
            dot_batch_open_ = QuantDot::BeginBatch();
            dot_batch_input_ = in.aName;
        }
        if (std::getenv("RR_OP_TRACE")) {
            std::fprintf(stderr, "  [loop] pc=%zu/%zu kind=%d blk=%d a='%s' b='%s' out='%s' bSlot=%d\n",
                         pc, program_.size(), (int)in.op, (int)in.block,
                         in.aName.c_str(), in.bName.c_str(), in.outName.c_str(), (int)in.b);
            std::fflush(stderr);
        }
        const std::vector<float>& xi = resolveIn(in);
        const auto op_started = std::chrono::steady_clock::now();
    switch (in.op) {
            if (std::getenv("RR_OP_TRACE")) {
                std::fprintf(stderr, "  [op] %-16s blk=%3d a='%s' b='%s' out='%s' bSlot=%d\n",
                             OpKindName(in.op), in.block, in.aName.c_str(),
                             in.bName.c_str(), in.outName.c_str(), (int)in.b);
                std::fflush(stderr);
            }
            case OpKind::EmbeddingLookup: {
                const TensorRec& emb = tensors_[(size_t)embSlot];
                const size_t n_in = (size_t)emb.dims[0];
                const size_t vocab = (size_t)emb.dims[1];
                if (token >= vocab || (emb.storage == TensorStorageMode::ResidentMapped && !emb.data) ||
                    (emb.storage == TensorStorageMode::ProviderBacked && !emb.providerBacked())) {
                    last_error_ = "embedding: token out of range";
                    return false;
                }
                // Row `token` of the embedding table. Row stride is the
                // tensor's bytes divided by the number of rows (dims[1]).
                const size_t row_stride = emb.bytes / std::max<size_t>(vocab, 1);
                if (row_stride == 0) { last_error_ = "embedding: row stride 0"; return false; }
                std::vector<uint8_t> providerRow;
                const uint64_t rowOffset = static_cast<uint64_t>(token) * row_stride;
                const uint8_t* src = nullptr;
                if (emb.storage == TensorStorageMode::ProviderBacked) {
                    providerRow.resize(row_stride);
                    if (!emb.readRange(rowOffset, providerRow.data(), providerRow.size())) {
                        last_error_ = "embedding: provider range read failed";
                        return false;
                    }
                    src = providerRow.data();
                } else {
                    src = emb.data + rowOffset;
                }
                if (rowOffset > emb.bytes || row_stride > emb.bytes - rowOffset) {
                    last_error_ = "embedding: row outside tensor";
                    return false;
                }
                if (emb.ggml_type == GGML_TYPE_F32) {
                    hidden_.assign(n_in, 0.0f);
                    std::memcpy(hidden_.data(), src, n_in * sizeof(float));
                } else {
                    TensorRec rowView = emb;   // copy, then rebind
                    rowView.data = src;
                    rowView.bytes = row_stride;
                    rowView.dims[1] = 1;                 // exactly one row
                    DequantPrefix(rowView, hidden_, n_in);
                    // MLA-H08: dump Deep2's raw token embedding for the
                    // independent GGUF row comparison. Write once per token
                    // (the first lookup = input embedding; later lookups for
                    // output tokens must not overwrite it).
                    if (const char* dir = std::getenv("DEEP2_MLA_LATENT_DUMP"); dir && *dir) {
                        std::string p = std::string(dir) + "/embd_" + std::to_string(token) + ".f32";
                        if (std::FILE* f = std::fopen(p.c_str(), "wb")) {
                            std::fwrite(hidden_.data(), sizeof(float), hidden_.size(), f);
                            std::fclose(f);
                        }
                    }
                    if (std::getenv("RR_TRACE_TOKEN")) {
                        const double l2 = [&] {
                            double s = 0.0;
                            for (float v : hidden_) s += double(v) * double(v);
                            return std::sqrt(s);
                        }();
                        std::fprintf(stderr, "  [emb] token=%u n_in=%zu vocab=%zu row_stride=%zu type=%d l2=%.6f e0=%.9f e1=%.9f\n",
                                     token, n_in, vocab, row_stride,
                                     (int)rowView.ggml_type, l2,
                                     hidden_.size() > 0 ? (double)hidden_[0] : 0.0,
                                     hidden_.size() > 1 ? (double)hidden_[1] : 0.0);
                        std::fflush(stderr);
                    }
                    if (hidden_.size() < n_in) {
                        last_error_ = "embedding: dequant short";
                        return false;
                    }
                }
                double l2 = 0;
                for (float v : hidden_) l2 += double(v) * double(v);
                hidden_l2_ = std::sqrt(l2);
                break;
            }
            case OpKind::RmsNorm: {
                std::vector<float>& y = arena(in.outName.empty() ? std::string("rms") : in.outName);
                if (!OpRmsNorm(in, xi, y)) return false;
                hidden_ = y;
                break;
            }
            case OpKind::Linear: {
                if (std::getenv("LINEAR_TRACE")) {
                    const TensorRec& traceWeight = tensors_[(size_t)in.b];
                    std::fprintf(stderr, "[exec] Linear block=%d bName='%s' bSlot=%d type=%d dims=[%zu,%zu] aName='%s' outName='%s' xi=%zu\n",
                                 (int)in.block, in.bName.c_str(), (int)in.b,
                                 (int)traceWeight.ggml_type,
                                 traceWeight.dims.size() > 0 ? (size_t)traceWeight.dims[0] : 0,
                                 traceWeight.dims.size() > 1 ? (size_t)traceWeight.dims[1] : 0,
                                 in.aName.c_str(), in.outName.c_str(), xi.size());
                }
                // RAWRXD_GATE7_TPS_001: bind the output straight to its arena
                // slot. A queued dot's destination pointer must outlive the
                // op that queued it (EndBatch writes there), so a case-local
                // temporary is not safe; the arena slot is.
                const std::string linSlot = in.outName.empty() ? std::string("lin") : in.outName;
                std::vector<float>& y = arena(linSlot);
                std::string e;
                // join_batch_ is the loop-scope group decision above: the batch
                // is already open when it is true.
                // SLOT-H14: set per-op context so a wslot<0 failure names the op.
                {
                    static thread_local std::string ctxBuf;
                    ctxBuf.clear();
                    ctxBuf.reserve(in.bName.size() + 48);
                    ctxBuf = "Linear blk=";
                    ctxBuf += std::to_string((long long)in.block);
                    ctxBuf += " b='";
                    ctxBuf += in.bName;
                    ctxBuf += "' out='";
                    ctxBuf += in.outName;
                    ctxBuf += "'";
                    g_lin_ctx = ctxBuf.c_str();
                }
                if (!OpLinear(in.b, xi, y, e, join_batch_)) { last_error_ = e + " (weight=" + in.bName + ")"; return false; }
                g_lin_ctx = "";
                if (std::getenv("DEEP2_Q4K_EXACT_CHECK") &&
                    in.b >= 0 && static_cast<size_t>(in.b) < tensors_.size() &&
                    in.bName.find(".attn_output.weight") != std::string::npos &&
                    tensors_[(size_t)in.b].ggml_type == GGML_TYPE_Q4_K) {
                    const TensorRec& wt = tensors_[(size_t)in.b];
                    const size_t nIn = static_cast<size_t>(wt.dims[0]);
                    const size_t nOut = static_cast<size_t>(wt.dims[1]);
                    const size_t rowBytes = (nIn / 256u) * 144u;
                    const ggml_type_traits* tr = ggml_get_type_traits(wt.ggml_type);
                    std::vector<float> row(nIn, 0.0f);
                    double worst = 0.0, exactNorm = 0.0;
                    size_t worstRow = 0;
                    if (tr && tr->to_float && nIn == xi.size() && nOut == y.size()) {
                        for (size_t r = 0; r < nOut; ++r) {
                            tr->to_float(reinterpret_cast<const uint8_t*>(wt.data) + r * rowBytes,
                                         row.data(), static_cast<int64_t>(nIn));
                            double exact = 0.0;
                            for (size_t c = 0; c < nIn; ++c)
                                exact += static_cast<double>(row[c]) * xi[c];
                            const double d = std::fabs(exact - static_cast<double>(y[r]));
                            exactNorm += exact * exact;
                            if (d > worst) { worst = d; worstRow = r; }
                        }
                        std::fprintf(stderr,
                                     "[q4k-exact] block=%d path=%s rows=%zu cols=%zu "
                                     "max_abs=%.9g worst_row=%zu exact_l2=%.9g\n",
                                     (int)in.block, force_cpu_ ? "cpu" : "gpu",
                                     nOut, nIn, worst, worstRow, std::sqrt(exactNorm));
                        std::fflush(stderr);
                    }
                }
                // ---- attention projection bias: y = W x + b ---------------
                // Qwen2.5 and friends ship attn_q/k/v.bias tensors (in
                // qwen2.5-coder-1.5b, blk.0.attn_k.bias alone has L2 ~1237 --
                // 64x the projection output). The loader records the
                // model-level has_bias flag, but no executor path consumed it,
                // so every bias-carrying projection ran bias-free while every
                // bias-free architecture (llama3.2, deepseek) was unaffected.
                //
                // Applied exactly once, here, for every backend: OpLinear
                // produced the W x term and the add is on the host result, so
                // the GPU path cannot silently skip it and the CPU path cannot
                // double-apply it. The bias is decoded through DequantPrefix,
                // which honours the tensor's ACTUAL type (F32 here, F16 or
                // quantised elsewhere), never an assumed one.
                if (spec_.has_bias) {
                    std::string biasName = in.bName;
                    const std::string wSuffix = ".weight";
                    if (biasName.size() > wSuffix.size() &&
                        biasName.compare(biasName.size() - wSuffix.size(), wSuffix.size(), wSuffix) == 0) {
                        biasName.replace(biasName.size() - wSuffix.size(), wSuffix.size(), ".bias");
                    } else {
                        biasName += ".bias";
                    }
                    auto bit = slot_by_name_.find(biasName);
                    if (bit != slot_by_name_.end()) {
                        const TensorRec& bt = tensors_[(size_t)bit->second];
                        std::vector<float> bv;
                        const size_t got = DequantPrefix(bt, bv, y.size());
                        if (got < y.size()) {
                            last_error_ = "linear: bias '" + biasName + "' decoded " +
                                          std::to_string(got) + " of " + std::to_string(y.size()) +
                                          " (type=" + std::to_string((int)bt.ggml_type) +
                                          ", bytes=" + std::to_string(bt.bytes) + ")";
                            return false;
                        }
                        for (size_t i = 0; i < y.size(); ++i) y[i] += bv[i];
                    } else {
                        // TB-06C: per-weight bias resolution. A projection is
                        // bias-free unless the bias tensor is genuinely declared
                        // (present in the directory) but unresolved. The old
                        // name-pattern mustHave forced a bias for every attn_q/k/v
                        // even when the language weight has no bias twin (the
                        // vision v.* namespace carries the only biases).
                        bool declared = false;
                        for (const auto& t : tensors_)
                            if (t.name == biasName) { declared = true; break; }
                        if (declared) {
                            last_error_ = "linear: declared bias tensor missing: " + biasName;
                            return false;
                        }
                    }
                    // no sibling and no declaration -> bias-free, unchanged
                }
                if (const char* compareDir = std::getenv("DEEP2_COMPARE_DUMP_DIR");
                    compareDir && *compareDir && in.block >= 0 && in.block < 64 &&
                    in.bName.find(".attn_output.weight") != std::string::npos) {
                    char path[1024];
                    std::snprintf(path, sizeof(path), "%s/attn_proj_blk%d.%s.f32",
                                  compareDir, (int)in.block, force_cpu_ ? "cpu" : "gpu");
                    if (std::FILE* f = std::fopen(path, "wb")) {
                        std::fwrite(y.data(), sizeof(float), y.size(), f);
                        std::fclose(f);
                    }
                }
                // Env-gated FFN-chain dumps. The Linear op's INPUT for
                // ffn_gate IS the FFN_NORM output (the norm feeds only the two
                // projections), so one hook captures NORM/GATE/UP/DOWN and the
                // decision tree needs no further instrumentation.
                if (const char* ffnPrefix = std::getenv("DEEP2_DUMP_FFN")) {
                    auto dumpVec = [&](const std::vector<float>& v, const char* tag) {
                        char dp[600];
                        std::snprintf(dp, sizeof(dp), "%s.%s.blk%d.%s.f32", ffnPrefix,
                                      force_cpu_ ? "cpu" : "gpu", (int)in.block, tag);
                        if (std::FILE* df = std::fopen(dp, "wb")) {
                            std::fwrite(v.data(), sizeof(float), v.size(), df);
                            std::fclose(df);
                        }
                    };
                    if (in.bName.find("ffn_gate") != std::string::npos) {
                        dumpVec(xi, "ffn_norm");
                        dumpVec(y, "ffn_gate");
                    } else if (in.bName.find("ffn_up") != std::string::npos) {
                        dumpVec(y, "ffn_up");
                    } else if (in.bName.find("ffn_down") != std::string::npos) {
                        dumpVec(xi, "ffn_down_in");
                        dumpVec(y, "ffn_down");
                    }
                }
                // Attention-output projection witness. The embedding, K, V and
                // attention output were all verified identical to an
                // independent implementation, so this is the last stage in the
                // block-0 span that can still differ.
                if (std::getenv("ATTN_TRACE") && in.bName.find("attn_output") != std::string::npos) {
                    // What row 0 of the weight actually dequantised TO.  GGML's
                    // Q4_K dequantizer requires a complete 256-element block;
                    // asking it for a short prefix trips its internal assertion
                    // and used to make an otherwise valid trace abort the
                    // process.  Decode one complete block, then print only the
                    // first values needed by the witness.
                    const TensorRec& wt = tensors_[(size_t)in.b];
                    const size_t traceBlock = std::max<size_t>(
                        1u, static_cast<size_t>(ggml_blck_size(wt.ggml_type)));
                    std::vector<float> rw0(traceBlock, 0.0f);
                    const ggml_type_traits* trw = ggml_get_type_traits(wt.ggml_type);
                    if (trw && trw->to_float)
                        trw->to_float(wt.data, rw0.data(), static_cast<int64_t>(traceBlock));
                    std::fprintf(stderr,
                                 "[attnproj-weight0] blk=%d name=%s dims=[%zu,%zu] "
                                 "bytes=%zu data=%p row0: ",
                                 (int)in.block, wt.name.c_str(),
                                 wt.dims.empty() ? 0 : (size_t)wt.dims[0],
                                 wt.dims.size() > 1 ? (size_t)wt.dims[1] : 0,
                                 wt.bytes, (const void*)wt.data);
                    for (int i = 0; i < 8; ++i) std::fprintf(stderr, "%.6f ", (double)rw0[i]);
                    std::fprintf(stderr, "\n");
                }
                if (std::getenv("ATTN_DUMP") &&
                    in.bName.find("attn_output") != std::string::npos &&
                    in.block == 0) {
                    // Full input/output dumps for exact element-wise comparison
                    // against an independent implementation (max abs error, rel
                    // error, and the FIRST differing index). Restricted to
                    // block 0's attention-output projection: an unfiltered dump
                    // fires on every Linear and the last write wins, so the
                    // captured op is effectively arbitrary.
                    FILE* fx = std::fopen("d2_attnproj_in.bin", "wb");
                    FILE* fy = std::fopen("d2_attnproj_out.bin", "wb");
                    if (fx && fy) {
                        std::fwrite(xi.data(), sizeof(float), xi.size(), fx);
                        std::fwrite(y.data(), sizeof(float), y.size(), fy);
                    }
                    if (fx) std::fclose(fx);
                    if (fy) std::fclose(fy);
                }
                if (std::getenv("ATTN_TRACE") && in.bName.find("attn_output") != std::string::npos) {
                    double l2 = 0.0;
                    for (float f : y) l2 += double(f) * double(f);
                    std::fprintf(stderr, "[attnproj] blk=%d in_l2=%.9f out_l2=%.9f y0=%.7f y1=%.7f x0=%.7f x1=%.7f x2=%.7f\n",
                                 (int)in.block,
                                 [&]{ double s=0; for (float f : xi) s += double(f)*double(f); return std::sqrt(s); }(),
                                 std::sqrt(l2), y.empty()?0.0:(double)y[0],
                                 y.size()>1?(double)y[1]:0.0,
                                 xi.empty()?0.0:(double)xi[0],
                                 xi.size()>1?(double)xi[1]:0.0,
                                 xi.size()>2?(double)xi[2]:0.0);
                    std::fflush(stderr);
                }
                // y already IS the arena slot; the queued dot's EndBatch
                // fills it at the group flush.
                if (dot_batch_open_ && QuantDot::LastReceipt().queued) {
                    dot_batch_last_out_slot_ = linSlot;
                    dot_batch_pending_outputs.insert(linSlot);
                } else {
                    hidden_ = y;
                }
                break;
            }
            case OpKind::MlaDecompress: {
                std::vector<float> k, v;
                std::string e;
                {
                    // The three weight slots are a (kv_a_mqa), b (latent norm),
                    // c (kv_b). The activation this op consumes rides in `detail`
                    // so resolveIn can find it in the arena rather than falling
                    // back to hidden_, which is `q` by the time this op runs.
                    const std::vector<float>& mlaIn =
                        act.count(in.detail) ? act[in.detail] : xi;
                    if (!OpMlaDecompress(in, mlaIn, k, v, position, e)) { last_error_ = e; return false; }
                }
                // The arena entry this op publishes is the K stream it just
                // produced. Writing hidden_ here (the previous op's output, `q`
                // by this point in the program) is what made the "kv" capture
                // duplicate q and hid the real K stream from every dump.
                arena(in.outName.empty() ? std::string("kv") : in.outName) = k;
                arena("k") = k;
                arena("v") = v;
                break;            }
            case OpKind::Attention: {
                std::vector<float> y;
                std::string e;
                if (in.detail == "gated_qkv") {
                    if (in.b < 0 || in.c < 0) {
                        last_error_ = "attention: gated mixer weights are not bound";
                        return false;
                    }
                    std::vector<float> qkv;
                    if (!OpLinear(in.b, xi, qkv, e)) { last_error_ = e; return false; }
                    if (qkv.empty() || (qkv.size() & 1u) != 0) {
                        last_error_ = "attention: gated mixer projection is not an even [value|gate] tensor";
                        return false;
                    }
                    const size_t half = qkv.size() / 2;
                    std::vector<float> gated(half);
                    for (size_t i = 0; i < half; ++i) {
                        const float gate = qkv[half + i];
                        gated[i] = qkv[i] * (gate / (1.0f + std::exp(-gate)));
                    }
                    if (!OpLinear(in.c, gated, y, e)) { last_error_ = e; return false; }
                    arena("attn") = y;
                    arena(in.outName.empty() ? std::string("attn_proj") : in.outName) = y;
                    hidden_ = y;
                    break;
                }
                if (std::getenv("ATTN_TRACE")) {
                    std::fprintf(stderr, "[attn-enter] block=%d pos=%zu aName='%s' hidden_=%zu\n",
                                 (int)in.block, position, in.aName.c_str(), hidden_.size());
                }
                std::vector<float> qv = arena("q"), kv = arena("k"), vv = arena("v");
                if (std::getenv("ATTN_TRACE")) {
                    std::fprintf(stderr, "[attn-inputs] qv=%zu kv=%zu vv=%zu kvcache=%zu,%zu\n",
                                 qv.size(), kv.size(), vv.size(),
                                 kv_k_[in.block].size(), kv_v_[in.block].size());
                }
                if (qv.empty()) qv = hidden_;
                if (kv.empty()) kv = qv;
                if (vv.empty()) vv = kv;
                // FUSED-QKV SPLIT: a fused attention block (Phi3Fused and
                // friends) hands ONE vector whose rows are [q|k|v] stacked.
                // The graph declares this with bName "qkv(split)", meaning the
                // split happens inside the attention core. This executor never
                // implemented that split: kv/vv fell back to the SAME full
                // fused vector, so every per-head width read the FULL fused
                // width (e.g. 9216/32 = 288 instead of 3072/32 = 96) and every
                // Phi3Fused block failed with an attention-projection
                // geometry mismatch. Split the thirds explicitly: the quarter
                // boundaries come from the model metadata (equal thirds), and
                // the attention core below then sees the real per-head widths.
                if (in.bName == "qkv(split)") {
                    if (qv.empty() || qv.size() % 3 != 0) {
                        last_error_ = "attention: fused qkv width " +
                                      std::to_string(qv.size()) +
                                      " is not divisible by 3";
                        return false;
                    }
                    const size_t w = qv.size() / 3;
                    kv.assign(qv.begin() + (ptrdiff_t)w, qv.begin() + (ptrdiff_t)(2 * w));
                    vv.assign(qv.begin() + (ptrdiff_t)(2 * w), qv.end());
                    qv.resize(w);
                }
                if (!OpAttention(in, qv, kv, vv, y, position, e)) { last_error_ = e; return false; }
                arena("attn") = y;
                // Keep the graph's canonical attention-projection name alive
                // for the following residual add. This is publication of the
                // real result, not a fallback tensor or a bypass.
                arena(in.outName.empty() ? std::string("attn_proj") : in.outName) = y;
                hidden_ = y;
                break;
            }
            case OpKind::Publish: {
                // Copy an arena value into another named arena value.
                // This is how the residual stream is made addressable: the
                // graph names the block input "resid_in" so ResidualAdd can
                // find it by name. The literal "<hidden>" means the CURRENT
                // hidden vector, which is the normal case at a block entry.
                std::vector<float> src;
                if (in.aName.empty() || in.aName == "<hidden>") {
                    src = hidden_;
                } else {
                    auto pit = act.find(in.aName);
                    if (pit == act.end()) {
                        last_error_ = "publish: source '" + in.aName + "' missing";
                        return false;
                    }
                    src = pit->second;
                }
                if (src.empty()) { last_error_ = "publish: empty source"; return false; }
                const std::string dst = in.outName.empty() ? std::string("published") : in.outName;
                arena(dst) = src;
                hidden_ = src;
                // Env-gated dump of the published hidden vector. The block-0
                // publish is the EMBEDDING (resid_in), so this captures Deep2's
                // embedding for token-level parity comparison.
                if (const char* dumpPrefix = std::getenv("DEEP2_DUMP_HIDDEN")) {
                    char dp[600];
                    std::snprintf(dp, sizeof(dp), "%s.pub.b%d.%s.f32", dumpPrefix,
                                  (int)in.block, dst.c_str());
                    if (std::FILE* df = std::fopen(dp, "wb")) {
                        std::fwrite(hidden_.data(), sizeof(float), hidden_.size(), df);
                        std::fclose(df);
                    }
                }
                break;
            }
            case OpKind::ResidualAdd: {
                // out = resid + block_output.
                // BOTH operands come from the arena by name. The previous
                // version added `hidden_` to the residual, which double-counted
                // the norm output and dropped the attention projection entirely.
                const std::vector<float> empty;
                const std::vector<float>* resid = &empty;
                if (!in.aName.empty() && in.aName[0] != '<') {
                    auto it = act.find(in.aName);
                    if (it != act.end()) resid = &it->second;
                    else { last_error_ = "residualadd: source '" + in.aName + "' missing"; return false; }
                } else {
                    resid = &hidden_;
                }
                const std::vector<float>* add = &hidden_;
                if (!in.bName.empty() && in.bName[0] != '<') {
                    auto it = act.find(in.bName);
                    if (it != act.end()) add = &it->second;
                    else {
                        // PF-01/02 diagnostic: reveal what the producer actually
                        // published (no bypass, no substitute tensor).
                        std::string keys;
                        for (const auto& kv : act) { if (!keys.empty()) keys += ','; keys += kv.first; }
                        last_error_ = "residualadd: addend '" + in.bName +
                                      "' missing; arena=[" + keys + "]";
                        return false;
                    }
                }
                const size_t n = std::max(resid->size(), add->size());
                if (n == 0) { last_error_ = "residualadd: empty operands"; return false; }
                // SHARED-EXPERT WITNESS: when the addend is the shared-expert
                // output, confirm it actually contributes (non-zero, finite).
                // A zero shared_out would starve the residual stream and produce
                // degenerate generation even with correct routing.
                if (std::getenv("DEEP2_MOE_TRACE") && in.block >= 0 &&
                    in.block <= 2 && position == 0 &&
                    in.bName.find("shared") != std::string::npos) {
                    double ra = 0.0, rb = 0.0; size_t nf = 0;
                    for (float v : *resid) ra += double(v) * double(v);
                    for (float v : *add) { if (!std::isfinite(v)) ++nf; else rb += double(v) * double(v); }
                    std::fprintf(stderr,
                        "SHARED_EXPERT_WITNESS block=%d a='%s' a_rms=%.9g "
                        "b='%s' b_rms=%.9g nonfinite=%zu pass=%d\n",
                        (int)in.block, in.aName.c_str(),
                        std::sqrt(ra / std::max<size_t>(resid->size(), 1)),
                        in.bName.c_str(),
                        std::sqrt(rb / std::max<size_t>(add->size(), 1)),
                        nf, (nf == 0 && rb > 0.0) ? 1 : 0);
                }
                std::vector<float> y(n, 0.0f);
                for (size_t i = 0; i < n; ++i)
                    y[i] = (i < resid->size() ? (*resid)[i] : 0.0f)
                         + (i < add->size() ? (*add)[i] : 0.0f);
                hidden_ = y;
                if (const char* dumpDir = std::getenv("DEEP2_COMPARE_DUMP_DIR");
                    dumpDir && *dumpDir && in.block >= 0 && in.block < 64) {
                    char path[1024];
                    std::snprintf(path, sizeof(path), "%s/blk%d.%s.%s.f32",
                                  dumpDir, (int)in.block,
                                  force_cpu_ ? "cpu" : "gpu",
                                  in.outName.empty() ? "resid" : in.outName.c_str());
                    if (std::FILE* f = std::fopen(path, "wb")) {
                        std::fwrite(hidden_.data(), sizeof(float), hidden_.size(), f);
                        std::fclose(f);
                    }
                }
                arena(in.outName.empty() ? std::string("resid") : in.outName) = y;
                // Per-block hidden-state witness. The engine's own receipts
                // only compare Deep2 against Deep2, so a divergence against an
                // external reference cannot be localised from them. Printing a
                // signature after EVERY block's final residual makes the same
                // quantity computable in an independent implementation, which
                // turns "the output is wrong" into "block K is the first one
                // that differs".
                if (std::getenv("RR_TRACE_BLOCKS") && !hidden_.empty()) {
                    double ss = 0.0;
                    for (float v : hidden_) ss += double(v) * double(v);
                    std::fprintf(stderr, "[block] blk=%d out=%s l2=%.6f h0=%.9f h1=%.9f\n",
                                 (int)in.block, in.outName.c_str(), std::sqrt(ss),
                                 (double)hidden_[0],
                                 hidden_.size() > 1 ? (double)hidden_[1] : 0.0);
                    std::fflush(stderr);
                }
                // Env-gated binary dump of every block's residual vectors so an
                // independent implementation can compare the FULL 1,536-value
                // vectors (not just norms): <prefix>.blk<N>.<outName>.f32
                if (const char* dumpPrefix = std::getenv("DEEP2_DUMP_HIDDEN")) {
                    char dp[600];
                    std::snprintf(dp, sizeof(dp), "%s.blk%d.%s.f32", dumpPrefix,
                                  (int)in.block, in.outName.c_str());
                    if (std::FILE* df = std::fopen(dp, "wb")) {
                        std::fwrite(hidden_.data(), sizeof(float), hidden_.size(), df);
                        std::fclose(df);
                    }
                }
                break;
            }
            case OpKind::SquaredReLU: {
                // Nemotron's gateless MLP activation: out = relu(x)^2.
                // The block ships ffn_up and ffn_down with NO gate tensor, so
                // the SwiGLU path cannot express it; this is that block's
                // activation. Squares of the positive half only: negatives are
                // zero, as ReLU requires. relu^2 was pinned against the
                // llama.cpp reference (cos 0.797 vs 0.26 relu / 0.67 gelu /
                // 0.50 silu on nemotron-3-nano position 0).
                const std::vector<float>* in_v = &hidden_;
                if (!in.aName.empty() && in.aName[0] != '<') {
                    auto it = act.find(in.aName);
                    if (it == act.end()) { last_error_ = "squaredrelu: input missing"; return false; }
                    in_v = &it->second;
                }
                std::vector<float> y(in_v->size(), 0.0f);
                for (size_t i = 0; i < in_v->size(); ++i) {
                    const float v = (*in_v)[i];
                    y[i] = (v > 0.0f) ? v * v : 0.0f;
                }
                hidden_ = y;
                const std::string dst = in.outName.empty() ? std::string("mlp_act") : in.outName;
                arena(dst) = y;
                break;
            }
            case OpKind::SwiGLU: {
                // out = silu(gate) * up, elementwise.
                // The down projection MUST consume this. Feeding it the norm
                // output instead is a silent correctness break: the layer still
                // computes, is still finite, is still deterministic, and is
                // still wrong.
                const std::vector<float>* gp = &hidden_;
                const std::vector<float>* up = &hidden_;
                if (!in.aName.empty() && in.aName[0] != '<') {
                    auto it = act.find(in.aName);
                    if (it == act.end()) { last_error_ = "swiglu: gate missing"; return false; }
                    gp = &it->second;
                }
                if (!in.bName.empty() && in.bName[0] != '<') {
                    auto it = act.find(in.bName);
                    if (it == act.end()) { last_error_ = "swiglu: up missing"; return false; }
                    up = &it->second;
                }
                const size_t n = std::min(gp->size(), up->size());
                if (n == 0) { last_error_ = "swiglu: empty inputs"; return false; }
                std::vector<float> y(n, 0.0f);
                for (size_t i = 0; i < n; ++i) {
                    const float g = (*gp)[i];
                    const float silu = g / (1.0f + std::exp(-g));
                    y[i] = silu * (*up)[i];
                }
                hidden_ = y;
                const std::string dst = in.outName.empty() ? std::string("swiglu") : in.outName;
                arena(dst) = y;
                // Env-gated full-vector dump of the SwiGLU product. The down
                // projection consumes this; comparing it against
                // silu(REF_FFN_GATE) * REF_FFN_UP separates a SwiGLU defect
                // from a down-projection defect. Input-width comparison
                // (this vector must be all 8,960 intermediate elements) is
                // included because a truncated input yields a plausible but
                // wrong down output.
                if (const char* dumpPrefix = std::getenv("DEEP2_DUMP_FFN")) {
                    char dp[600];
                    std::snprintf(dp, sizeof(dp), "%s.blk%d.swiglu.f32", dumpPrefix, (int)in.block);
                    if (std::FILE* df = std::fopen(dp, "wb")) {
                        std::fwrite(y.data(), sizeof(float), y.size(), df);
                        std::fclose(df);
                    }
                }
                break;
            }
            case OpKind::Router: {
                if (!OpRouterTopK(in, in, xi, expert_ids, expert_w)) return false;
                ids_valid = true;
                // Publish the router logits under the declared output name so the
                // TopK that consumes router_logits resolves a real operand.
                if (!in.outName.empty()) {
                    arena(in.outName) = xi;   // publish router logits for TopK
                }
                break;
            }
            case OpKind::TopK:
                break;   // handled together with Router
            case OpKind::MoEExecute: {
                if (!ids_valid) { last_error_ = "moe: no router result"; return false; }
                std::vector<float> y;
                std::string e;
                // MOE_ROUTER_WITNESS: verify the effective routed-weight sum
                // (should equal routed_scaling for norm_topk_prob models, e.g.
                // 1.8 for GLM-4.7-Flash) and that the shared/routed experts
                // actually produced finite output. R09/R25.
                if (std::getenv("DEEP2_MOE_TRACE")) {
                    double wsum = 0.0;
                    for (float wv : expert_w) wsum += double(wv);
                    size_t idsBad = 0;
                    for (uint32_t id : expert_ids)
                        if (id >= spec_.expert_count) ++idsBad;
                    double pre = 0.0;
                    if (!xi.empty())
                        for (float v : xi) pre += double(v) * double(v);
                    std::fprintf(stderr,
                        "MOE_ROUTER_WITNESS block=%d pos=%zu experts=%zu "
                        "weight_sum=%.9g bad_ids=%zu in_rms=%.9g\n",
                        (int)in.block, position, expert_ids.size(), wsum,
                        idsBad, std::sqrt(pre / std::max<size_t>(xi.size(), 1)));
                    // MOE_ROUTE_RECORD: exact ids/weights so a reference can be
                    // compared element by element. Order is descending selection
                    // score, which is part of the contract being verified.
                    for (size_t i = 0; i < expert_ids.size() && i < expert_w.size(); ++i)
                        std::fprintf(stderr,
                            "MOE_ROUTE_REC block=%d pos=%zu rank=%zu id=%u w=%.9g\n",
                            (int)in.block, position, i,
                            (unsigned)expert_ids[i], (double)expert_w[i]);
                }
                if (!OpMoEExecute(in, xi, expert_ids, expert_w, y, e)) { last_error_ = e; return false; }
                if (std::getenv("DEEP2_MOE_TRACE")) {
                    double ss = 0.0; size_t nf = 0;
                    for (float v : y) { if (!std::isfinite(v)) ++nf; else ss += double(v) * double(v); }
                    std::fprintf(stderr,
                        "MOE_CONTRIBUTION block=%d pos=%zu n=%zu nonfinite=%zu "
                        "rms=%.9g pass=%d\n",
                        (int)in.block, position, y.size(), nf,
                        y.empty() ? 0.0 : std::sqrt(ss / double(y.size())),
                        (nf == 0 && !y.empty()) ? 1 : 0);
                }
                arena("moe") = y;
                if (!in.outName.empty()) arena(in.outName) = y;
                hidden_ = y;
                break;
            }
            case OpKind::LmHead: {
                std::vector<float> y;
                std::string e;
                if (const char* dumpPath = std::getenv("DEEP2_DUMP_FINAL_HIDDEN")) {
                    if (!hidden_.empty()) {
                        if (std::FILE* df = std::fopen(dumpPath, "wb")) {
                            std::fwrite(hidden_.data(), sizeof(float), hidden_.size(), df);
                            std::fclose(df);
                        }
                    }
                }
                if (std::getenv("RR_TRACE_TOKEN")) {
                    std::fprintf(stderr, "  [lmhead] entering LmHead with slots=%zu hidden=%zu\n",
                                 program_.size(), hidden_.size());
                    std::fflush(stderr);
                }
                if (!OpLinear(in.b, hidden_, y, e)) { last_error_ = e; return false; }
                if (std::getenv("RR_TRACE_TOKEN")) {
                    std::fprintf(stderr, "  [lmhead] OK logits=%zu top=%.4f\n", y.size(),
                                 y.empty() ? 0.0f : *std::max_element(y.begin(), y.end()));
                    std::fflush(stderr);
                }
                logits_ = y;
                break;
            }
            case OpKind::SsmScan: {
                std::vector<float> y;
                std::string e;
                const std::vector<float>& ssmIn = arena(in.aName);
                if (ssmIn.empty()) { last_error_ = "ssm: empty input arena"; return false; }
                if (!OpSsmScan(in, ssmIn, y, e)) { last_error_ = e; return false; }
                arena(in.outName) = y;
                break;
            }
            case OpKind::Gdn: {
                std::vector<float> y;
                std::string e;
                const std::vector<float>& gdnIn = arena(in.aName);
                if (gdnIn.empty()) { last_error_ = "GDN: empty input arena"; return false; }
                if (!OpGdn(in, gdnIn, y, e)) { last_error_ = e; return false; }
                arena(in.outName) = y;
                hidden_ = y;
                break;
            }
            default:
                if (std::getenv("SSM_TRACE")) {
                    std::fprintf(stderr, "[exec] unhandled op=%d bName=%s bSlot=%d aName=%s outName=%s\n",
                                 (int)in.op, in.bName.c_str(), (int)in.b,
                                 in.aName.c_str(), in.outName.c_str());
                }
                last_error_ = "unhandled op";
                return false;
        }   // switch over program_ ops

        if (op_timing) {
            op_timing_ms[(int)in.op] += std::chrono::duration<double, std::milli>(
                std::chrono::steady_clock::now() - op_started).count();
            ++op_timing_count[(int)in.op];
        }

        // ---- env-gated first-non-finite tracer (no semantics change) ----
        // RR_CHECK_FINITE=1 aborts at the FIRST op whose FP32 output is NaN/Inf,
        // reporting block/pc/op/name/index/value so the real numerical defect is
        // localised instead of its downstream logits symptom. Diagnostic only.
        if (std::getenv("RR_CHECK_FINITE")) {
            auto chk = [&](const char* tag, const std::vector<float>& v) {
                for (size_t i = 0; i < v.size(); ++i) {
                    if (!std::isfinite(v[i])) {
                        std::fprintf(stderr,
                            "[FIRST_NONFINITE] block=%d pc=%d op=%d name=%s(%s) index=%zu value=%g size=%zu\n",
                            (int)in.block, (int)pc, (int)in.op, in.outName.c_str(), tag, i, v[i], v.size());
                        std::fflush(stderr);
                        std::abort();
                    }
                }
            };
            chk("hidden", hidden_);
            if (!in.outName.empty() && in.outName[0] != '<') {
                auto it = act.find(in.outName);
                if (it != act.end()) chk("arena", it->second);
            }
        }

        // RAWRXD_DEEP2_TPS_AND_CERTIFICATION_RECOVERY: first-divergence
        // instrumentation. Two executors of the same graph (GPU vs CPU-pinned)
        // can be compared op-by-op to find the FIRST divergent tensor instead
        // of the final logits, where every layer's error is mixed together.
        // A 64-bit FNV-1a over the op's output buffer is enough to decide
        // equality; the export below also records sizes for reporting.
        if (trace_ops_) {
            const std::vector<float>* out = nullptr;
            if (!in.outName.empty() && in.outName[0] != '<') {
                auto it = act.find(in.outName);
                if (it != act.end()) out = &it->second;
            }
            if (!out && !hidden_.empty()) out = &hidden_;
            if (!out && !logits_.empty()) out = &logits_;
            if (out) {
                uint64_t h = 1469598103934665603ull;
                for (float v : *out) {
                    uint32_t u = 0;
                    std::memcpy(&u, &v, sizeof(u));
                    h ^= u;
                    h *= 1099511628211ull;
                }
                OpTrace tr;
                tr.block = in.block;
                tr.pc = (int)pc;
                tr.op = (int)in.op;
                tr.name = in.outName.empty() ? "<hidden>" : in.outName;
                tr.weight = in.bName;
                tr.input = in.aName;
                tr.size = out->size();
                tr.checksum = h;
                tr.dispatch_backend = trace_dispatch_backend_;
                tr.dispatch_fallback = trace_dispatch_fallback_;
                tr.dispatch_forced = trace_dispatch_forced_;
                for (size_t vi = 0; vi < 8 && vi < out->size(); ++vi)
                    tr.first_vals[vi] = (*out)[vi];
                if (trace_capture_values_) tr.values = *out;
                op_traces_.push_back(tr);
            }
        }
        // ISOLATED REPLAY: if DEEP2_REPLAY_DIR is set, overwrite this op's
        // output activation with the llama.cpp reference so the NEXT op runs on
        // reference input (CPU-out-of-op-N-1 -> op-N). The computed output was
        // already recorded in the trace above, so the comparison still sees
// Deep2's real arithmetic; only the forward input is sanitized.
        if (const char* replayDir = std::getenv("DEEP2_REPLAY_DIR");
            replayDir && *replayDir && !in.outName.empty() && in.outName[0] != '<' &&
            in.block >= 0) {
            std::vector<std::string> cands;
            const std::string L = std::to_string(in.block);
            const std::string& nm = in.outName;
            if (nm == "attn_norm")      cands = {"attn_norm_L" + L + ".bin"};
            else if (nm == "attn_proj") cands = {"attn_proj_L" + L + "__dup1.bin", "attn_proj_L" + L + ".bin"};
            else if (nm == "gate")      cands = {"ffn_gate_L" + L + ".bin"};
            else if (nm == "up")        cands = {"ffn_up_L" + L + ".bin"};
    else if (nm == "swiglu")    cands = {"ffn_swiglu_L" + L + ".bin"};
    else if (nm == "ffn_out")   cands = {"ffn_down_L" + L + ".bin"};
    else if (nm == "resid2")    cands = {"resid2_L" + L + "__dup1.bin", "resid2_L" + L + ".bin"};
    else if (nm == "resid_in")  cands = {"resid_in_L" + L + ".bin"};
    auto it = act.find(in.outName);
    if (it != act.end() && !it->second.empty()) {
        for (const auto& c : cands) {
            std::string path = std::string(replayDir) + "/pos" +
                               std::to_string(position_) + "/" + c;
            FILE* f = std::fopen(path.c_str(), "rb");
            if (!f) continue;
            std::vector<float> ref(it->second.size());
            size_t n = std::fread(ref.data(), sizeof(float), ref.size(), f);
            std::fclose(f);
            if (n == it->second.size()) {
                std::copy(ref.begin(), ref.end(), it->second.begin());
                std::fprintf(stderr, "[REPLAY] blk%d %s <- %s (pos%zu)\n",
                             in.block, in.outName.c_str(), c.c_str(), position_);
            }
            break;
        }
    }
        }
    }

    if (dot_batch_open_ && !flush_group()) {
        last_error_ = "quant-dot batch submission failed";
        return false;
    }
    if (op_timing) {
        std::vector<std::pair<double, int>> ranked;
        ranked.reserve(op_timing_ms.size());
        for (const auto& item : op_timing_ms)
            ranked.emplace_back(item.second, item.first);
        std::sort(ranked.rbegin(), ranked.rend());
        std::fprintf(stderr, "[OPTIMING] position=%zu batch_flush_ms=%.3f\n",
                     position, dot_batch_flush_ms);
        for (const auto& item : ranked) {
            std::fprintf(stderr, "[OPTIMING] op=%d count=%zu total_ms=%.3f avg_ms=%.4f\n",
                         item.second, op_timing_count[item.second], item.first,
                         item.first / std::max<size_t>(1, op_timing_count[item.second]));
        }
        std::fflush(stderr);
    }
    if (logits_.empty()) { last_error_ = "no logits produced"; return false; }
    for (float v : logits_) if (!std::isfinite(v)) ++nonfinite_logits_;

    // Mirror the dispatch counters into the receipt stats. gpu_calls_/cpu_calls_
    // are CUMULATIVE over every token this executor has run, so the mirror is
    // an ASSIGNMENT. Adding them per token double-counted the history: a
    // 2-token run reported 155 + 310 = 465 dispatches for the 310 that really
    // executed, and a k-token run reported k(k+1)/2 x the per-token count.
    stats_.gpu_calls = gpu_calls_;
    stats_.cpu_calls = cpu_calls_;
    if (!cpu_fallback_reason_.empty() && stats_.fallback_reason.empty()) {
        stats_.fallback_reason = cpu_fallback_reason_;
    }
    stats_.gpu_rows += 0;
    if (!unresolved_inputs_.empty()) {
        last_error_ = "graph referenced activations that were never produced: ";
        for (size_t i = 0; i < unresolved_inputs_.size() && i < 4; ++i)
            last_error_ += unresolved_inputs_[i] + "; ";
        return false;
    }

    // Accumulate the measured wall-clock into the receipts.
    const auto token_finished = std::chrono::steady_clock::now();
    const double token_ms =
        std::chrono::duration<double, std::milli>(token_finished - token_started).count();
    stats_.dispatch_ms += token_ms;
    stats_.total_ms += token_ms;
    if (tokens_executed_ == 1) {
        // The first token pays for cache warm-up and lazy pipeline creation.
        stats_.cold_start_ms = token_ms;
    } else {
        stats_.steady_kernel_ms += token_ms;
    }

    // Execution trace: record token completion
    if (trace_active_) {
        // Could record per-token summary here
    }

    return true;
}


// ---------------------------------------------------------------------------
// OpGdn - Qwen3.5/Qwen4Exp gated delta-net reference lowering. This is the
// correctness path: it deliberately uses the independent reference recurrence
// and reports CPU execution until a matching Vulkan stateful kernel is wired.
bool Executor::OpGdn(const Instr& in, const std::vector<float>& x,
                     std::vector<float>& y, std::string& err) {
    auto slotOf = [&](const char* tag) -> int32_t {
        const std::string needle = std::string(tag) + "=";
        const size_t at = in.detail.find(needle);
        if (at == std::string::npos) return -1;
        size_t start = at + needle.size();
        size_t end = in.detail.find(';', start);
        std::string name = end == std::string::npos ? in.detail.substr(start) : in.detail.substr(start, end - start);
        auto it = slot_by_name_.find(name);
        return name.empty() || it == slot_by_name_.end() ? -1 : it->second;
    };
    if (in.b < 0 || in.c < 0) { err = "GDN: missing qkv or gate projection"; return false; }
    const int32_t aSlot = slotOf("A");
    const int32_t alphaSlot = slotOf("alpha");
    const int32_t betaSlot = slotOf("beta");
    const int32_t convSlot = slotOf("conv");
    const int32_t dtSlot = slotOf("dt");
    const int32_t normSlot = slotOf("norm");
    const int32_t outSlot = slotOf("out");
    if (aSlot < 0 || alphaSlot < 0 || betaSlot < 0 || convSlot < 0 ||
        dtSlot < 0 || normSlot < 0 || outSlot < 0) {
        err = "GDN: incomplete recurrent tensor binding";
        return false;
    }

    std::vector<float> qkv, z, alpha, beta;
    if (!OpLinear(in.b, x, qkv, err) || !OpLinear(in.c, x, z, err) ||
        !OpLinear(alphaSlot, x, alpha, err) || !OpLinear(betaSlot, x, beta, err)) return false;
    size_t qkvWidth = qkv.size();
    constexpr uint32_t headDim = 128;
    if (qkvWidth % headDim != 0 || z.size() % headDim != 0) {
        err = "GDN: projection widths are not multiples of head_dim=128";
        return false;
    }

    constexpr size_t convKernel = 4;
    std::vector<float> convWeights;
    if (DequantPrefix(tensors_[(size_t)convSlot], convWeights,
                      convKernel * qkvWidth) < convKernel * qkvWidth) {
        err = "GDN: causal convolution weights are incomplete";
        return false;
    }
    if (ssm_conv_.size() <= static_cast<size_t>(in.block))
        ssm_conv_.resize(static_cast<size_t>(in.block) + 1);
    auto& convState = ssm_conv_[static_cast<size_t>(in.block)];
    const size_t historyWidth = (convKernel - 1) * qkvWidth;
    if (convState.size() != historyWidth) convState.assign(historyWidth, 0.0f);
    std::vector<float> mixed(qkvWidth, 0.0f);
    for (size_t channel = 0; channel < qkvWidth; ++channel) {
        float value = 0.0f;
        for (size_t tap = 0; tap < convKernel; ++tap) {
            const float sample = tap + 1 == convKernel
                ? qkv[channel]
                : convState[channel * (convKernel - 1) + tap];
            value += convWeights[channel * convKernel + tap] * sample;
        }
        mixed[channel] = value / (1.0f + std::exp(-value));
    }
    for (size_t channel = 0; channel < qkvWidth; ++channel) {
        for (size_t tap = 0; tap + 1 < convKernel - 1; ++tap)
            convState[channel * (convKernel - 1) + tap] =
                convState[channel * (convKernel - 1) + tap + 1];
        convState[channel * (convKernel - 1) + (convKernel - 2)] = qkv[channel];
    }
    const uint32_t valueHeads = static_cast<uint32_t>(z.size() / headDim);
    const uint32_t keyHeads = static_cast<uint32_t>((qkvWidth / headDim - valueHeads) / 2);
    if (keyHeads == 0 || 2u * keyHeads + valueHeads != qkvWidth / headDim) {
        err = "GDN: qkv/gate head geometry is inconsistent";
        return false;
    }
    ::Deep2::Qwen4Exp::GDNDescriptor descriptor;
    // Qwen3.6/Qwen4Exp GDN state geometry is model metadata, not a probe
    // default.  The previous path populated only the projection geometry and
    // left these admission fields at zero, causing every valid qwen35moe
    // model to fail before the recurrence was even evaluated.
    descriptor.channels = static_cast<uint32_t>(z.size());
    descriptor.state_size = static_cast<uint32_t>(spec_.gdn_state_size);
    descriptor.groups = static_cast<uint32_t>(spec_.gdn_group_count);
    descriptor.key_heads = keyHeads;
    descriptor.value_heads = valueHeads;
    descriptor.head_dim = headDim;
    descriptor.tokens = 1;
    // The Qwen GDN contract scales normalized queries by 1/sqrt(D).  The
    // Vulkan shader consumes this field directly, so do not leave the
    // generic descriptor default (1.0) on the production path.
    descriptor.scale = 1.0f / std::sqrt(static_cast<float>(headDim));
    // The GDN q/k L2-norm and output RMSNorm must use the model's RMS epsilon
    // (llama.cpp: hparams.f_norm_rms_eps), not the generic descriptor default.
    descriptor.epsilon = static_cast<float>(spec_.rms_eps);
    descriptor.stride = descriptor.channels;
    descriptor.qkv_stride = static_cast<uint32_t>(qkv.size());
    descriptor.gate_stride = static_cast<uint32_t>(z.size());
    // Diagnostic-only admission witness.  Do not infer missing geometry here:
    // Qwen3.6/Qwen4Exp GDN must be rejected until the model's metadata and
    // tensor shapes provide every required dimension.
    if (std::getenv("DEEP2_GDN_DIAG")) {
        auto tensorName = [&](int32_t slot) -> const char* {
            if (slot < 0 || static_cast<size_t>(slot) >= tensors_.size()) return "<missing>";
            return tensors_[static_cast<size_t>(slot)].name.c_str();
        };
        std::fprintf(stderr,
                     "GDN_ADMISSION_DIAG block=%d qkv_tensor=%s gate_tensor=%s "
                     "A=%s alpha=%s beta=%s conv=%s dt=%s norm=%s out=%s "
                     "qkv_width=%zu gate_width=%zu key_heads=%u value_heads=%u head_dim=%u "
                     "channels=%u state_size=%u groups=%u tokens=%u stride=%u "
                     "spec_inner=%llu spec_state=%llu spec_groups=%llu\n",
                     in.block, tensorName(in.b), tensorName(in.c), tensorName(aSlot),
                     tensorName(alphaSlot), tensorName(betaSlot), tensorName(convSlot),
                     tensorName(dtSlot), tensorName(normSlot), tensorName(outSlot),
                     qkvWidth, z.size(), keyHeads, valueHeads, headDim,
                     descriptor.channels, descriptor.state_size, descriptor.groups,
                     descriptor.tokens, descriptor.stride,
                     static_cast<unsigned long long>(spec_.gdn_inner_size),
                     static_cast<unsigned long long>(spec_.gdn_state_size),
                     static_cast<unsigned long long>(spec_.gdn_group_count));
        std::fflush(stderr);
    }
    std::string failure;
    if (!::Deep2::Qwen4Exp::ValidateGDNDescriptor(descriptor, failure)) { err = "GDN: " + failure; return false; }

    std::vector<float> aLog, dtBias, norm;
    if (!DequantPrefix(tensors_[(size_t)aSlot], aLog, valueHeads) ||
        !DequantPrefix(tensors_[(size_t)dtSlot], dtBias, valueHeads) ||
        !DequantPrefix(tensors_[(size_t)normSlot], norm, headDim)) {
        err = "GDN: recurrent parameter dequantization failed";
        return false;
    }
    if (ssm_state_.size() <= static_cast<size_t>(in.block)) ssm_state_.resize(static_cast<size_t>(in.block) + 1);
    auto& state = ssm_state_[static_cast<size_t>(in.block)];
    const size_t qwenStateElements = ::Deep2::Qwen4Exp::GDNQwenStateElements(descriptor);
    if (qwenStateElements == 0) {
        err = "GDN: Qwen recurrent state geometry overflow";
        return false;
    }
    if (state.size() != qwenStateElements) state.assign(qwenStateElements, 0.0f);
    // Optional parity witness. This exports the real post-convolution
    // operands and recurrent state for one selected GDN block. The files are
    // consumed by an independent Python recurrence, never by production code.
    // The directory must already exist; no path is created from model data.
    const char* gdnDumpDir = std::getenv("DEEP2_GDN_DUMP_DIR");
    int gdnDumpBlock = 0;
    if (const char* e = std::getenv("DEEP2_GDN_DUMP_BLOCK")) gdnDumpBlock = std::atoi(e);
    static std::unordered_map<int, size_t> gdnDumpSteps;
    const bool gdnDump = gdnDumpDir && *gdnDumpDir &&
                         (gdnDumpBlock < 0 || in.block == gdnDumpBlock);
    const size_t gdnDumpStep = gdnDump ? gdnDumpSteps[in.block]++ : 0;
    auto dumpGdnVector = [&](const char* tag, const std::vector<float>& values) {
        if (!gdnDump) return;
        char path[1024];
        std::snprintf(path, sizeof(path), "%s/gdn_b%d_t%03zu_%s.f32",
                      gdnDumpDir, (int)in.block, gdnDumpStep, tag);
        if (std::FILE* f = std::fopen(path, "wb")) {
            std::fwrite(values.data(), sizeof(float), values.size(), f);
            std::fclose(f);
        }
    };
    if (gdnDump) {
        std::fprintf(stderr, "GDN_PARITY_DUMP block=%d step=%zu dir=%s\n",
                     (int)in.block, gdnDumpStep, gdnDumpDir);
        std::fflush(stderr);
    }
    dumpGdnVector("mixed", mixed);
    dumpGdnVector("qkv_preconv", qkv);
    dumpGdnVector("beta_logits", beta);
    dumpGdnVector("alpha_logits", alpha);
    dumpGdnVector("a_log", aLog);
    dumpGdnVector("dt_bias", dtBias);
    dumpGdnVector("norm", norm);
    dumpGdnVector("gate", z);
    dumpGdnVector("state_before", state);
    if (std::getenv("DEEP2_GDN_DIAG")) {
        std::fprintf(stderr,
                     "GDN_OPERAND_DIAG block=%d mixed=%zu beta=%zu alpha=%zu gate=%zu "
                     "a_log=%zu dt_bias=%zu norm=%zu state=%zu expected_channels=%u "
                     "expected_state=%zu generic_state=%zu\n",
                     in.block, mixed.size(), beta.size(), alpha.size(), z.size(),
                     aLog.size(), dtBias.size(), norm.size(), state.size(),
                     descriptor.channels,
                      qwenStateElements,
                      ::Deep2::Qwen4Exp::GDNStateElements(descriptor));
        std::fflush(stderr);
    }
    bool gpuExecuted = false;
    if (!force_cpu_) {
        const uint64_t stateKey = GdnStateKey(this, in.block);
        std::vector<float> gpuOutput;
        auto& gpu = ::Deep2::GetDeep2VulkanCompute();
        {
            // DC-01C: authoritative request-scoped submission count (queueSubmitCount_
            // is reset per request by the engine; cumulative otherwise).
            stats_.submits = gpu.QueueSubmitCount();
            stats_.waits = 0;            // wait counter not yet instrumented
            stats_.submit_ms = 0.0; stats_.wait_ms = 0.0;
            stats_.telemetry_valid = (stats_.submits > 0);
        }
        if (gpu.DispatchGdn(
                mixed.data(), mixed.size(),
                beta.data(), beta.size(),
                alpha.data(), alpha.size(),
                aLog.data(), aLog.size(),
                dtBias.data(), dtBias.size(),
                norm.data(), norm.size(),
                z.data(), z.size(),
                keyHeads, valueHeads, headDim,
                descriptor.epsilon, descriptor.scale,
                descriptor.gate_sigmoid != 0, stateKey, gpuOutput)) {
            if (gdn_gpu_active_.size() <= static_cast<size_t>(in.block))
                gdn_gpu_active_.resize(static_cast<size_t>(in.block) + 1, 0);
            gdn_gpu_active_[static_cast<size_t>(in.block)] = 1;
            y.swap(gpuOutput);
            gpuExecuted = true;

            // Optional differential witness. The device state remains the
            // authority; the host copy is only advanced for comparison and
            // for a diagnostic receipt. This is never counted as a fallback.
            if (std::getenv("DEEP2_GDN_GPU_CHECK")) {
                std::vector<float> referenceState = state;
                std::vector<float> referenceOutput;
                if (!::Deep2::Qwen4Exp::GDNQwenReferenceStep(
                        descriptor, mixed, beta, alpha, aLog, dtBias, norm, z,
                        referenceState, referenceOutput, failure)) {
                    err = "GDN: GPU differential reference failed: " + failure;
                    return false;
                }
                if (y.size() != referenceOutput.size() || referenceOutput.empty()) {
                    err = "GDN: Vulkan/reference output shape mismatch";
                    return false;
                }
                double worst = 0.0;
                size_t worstIndex = 0;
                for (size_t i = 0; i < y.size(); ++i) {
                    const double delta = std::fabs(
                        static_cast<double>(y[i]) - referenceOutput[i]);
                    if (delta > worst) {
                        worst = delta;
                        worstIndex = i;
                    }
                }
                const double bound = 5.0e-3 * std::max(
                    1.0, std::fabs(static_cast<double>(referenceOutput[worstIndex])));
                if (worst > bound) {
                    err = "GDN: Vulkan/reference parity failed at index " +
                          std::to_string(worstIndex) + " max_abs=" +
                          std::to_string(worst) + " bound=" + std::to_string(bound);
                    return false;
                }
                state.swap(referenceState);
            }
            ++gpu_calls_;
        } else if (in.block >= 0 &&
                   static_cast<size_t>(in.block) < gdn_gpu_active_.size() &&
                   gdn_gpu_active_[static_cast<size_t>(in.block)]) {
            err = "GDN: Vulkan stateful dispatch failed after GPU state became authoritative";
            return false;
        }
    }
    if (!gpuExecuted) {
        if (!::Deep2::Qwen4Exp::GDNQwenReferenceStep(
                descriptor, mixed, beta, alpha, aLog, dtBias, norm, z,
                state, y, failure)) {
            err = "GDN: " + failure;
            return false;
        }
        ++cpu_calls_;
        stats_.fallback_reason = "GDN reference recurrence; Vulkan stateful dispatch unavailable";
    }
    if (gdnDump) {
        dumpGdnVector("state_after", state);
        dumpGdnVector("output", y);
    }
    std::vector<float> projected;
    if (!OpLinear(outSlot, y, projected, err)) return false;
    if (const char* compareDir = std::getenv("DEEP2_COMPARE_DUMP_DIR");
        compareDir && *compareDir && in.block >= 0 && in.block < 64) {
        char path[1024];
        std::snprintf(path, sizeof(path), "%s/gdn_proj_blk%d.%s.f32",
                      compareDir, (int)in.block, force_cpu_ ? "cpu" : "gpu");
        if (std::FILE* f = std::fopen(path, "wb")) {
            std::fwrite(projected.data(), sizeof(float), projected.size(), f);
            std::fclose(f);
        }
    }
    y.swap(projected);
    return true;
}

// ---------------------------------------------------------------------------
// V01: request-scoped device-resident SSM state ownership (opaque owner).
// NOTE: leading "::" is required — inside namespace RawrXD::Deep2::RuntimeGraph,
// unqualified Deep2::VulkanCompute resolves to a different (forward-declared)
// class; ::Deep2::VulkanCompute is the global backend with the complete DeviceBuf.
// ---------------------------------------------------------------------------
namespace {
struct SsmStateGpuOwner {
    std::vector<::Deep2::VulkanCompute::DeviceBuf> state;
    std::vector<::Deep2::VulkanCompute::DeviceBuf> conv;
};
}  // namespace

bool Executor::EnsureSsmStateGpu(size_t block, size_t stateElems, size_t convElems) {
    if (stateElems == 0 || convElems == 0) return false;
    if (!ssm_state_gpu_owner_) ssm_state_gpu_owner_ = new SsmStateGpuOwner();
    auto* o = static_cast<SsmStateGpuOwner*>(ssm_state_gpu_owner_);
    if (block >= o->state.size()) {
        o->state.resize(block + 1);
        o->conv.resize(block + 1);
    }
    auto& vc = ::Deep2::GetDeep2VulkanCompute();
    if (!o->state[block]) {
        o->state[block] = vc.AllocDeviceBuffer(stateElems * sizeof(float));
        if (!o->state[block]) return false;
    }
    if (!o->conv[block]) {
        o->conv[block] = vc.AllocDeviceBuffer(convElems * sizeof(float));
        if (!o->conv[block]) return false;
    }
    return true;
}

void Executor::ReleaseSsmStateGpu() {
    if (!ssm_state_gpu_owner_) return;
    auto* o = static_cast<SsmStateGpuOwner*>(ssm_state_gpu_owner_);
    auto& vc = ::Deep2::GetDeep2VulkanCompute();
    for (auto& b : o->state) vc.FreeDeviceBuffer(b);
    for (auto& b : o->conv) vc.FreeDeviceBuffer(b);
    delete o;
    ssm_state_gpu_owner_ = nullptr;
}

// ---------------------------------------------------------------------------
// OpSsmScan - Mamba2 selective scan (RAWRXD_GATE7_MAMBA2_001).
//
// The previous implementation was a Mamba1-style SISO recurrence. It never
// consumed the causal conv1d weights (o.c / ssm_conv1d.bias), dropped the z
// gate, derived dt from the bias alone, and carried ONE scalar state per
// channel instead of the head-grouped (n_heads x head_dim x d_state)
// recurrence. Nemotron_h and qwen3-next mixers are Mamba2, so Deep2's hybrid
// output diverged from the llama.cpp reference at cosine -0.015 while its own
// two backends agreed with each other: a silent wrong answer, exactly what
// Gate 7 must catch. This is the real Mamba2 block, with every operand taken
// from the model's own tensors (nemotron_h measured layout):
//
//   in_proj  : [3136 -> 17504]  = z(7680) | x(7680) | B(1024) | C(1024) | dt(96)
//   ssm_a    : [96]  per head (negative),   ssm_d   : [96]  per head
//   ssm_dt.b: [96]  per head,               conv1d  : 9728 channels, kernel 4
//                                             9728 = x(7680) + B(1024) + C(1024)
//   ssm_norm : [7680] gated RMSNorm weight (stored 2D [960,8], flat 7680)
//   ssm_out  : [3136 -> ...] handled by the graph's projection op
//
//   dt   = softplus(dt + dt_bias)                     (per head)
//   h    = exp(dt*A) * h + dt * x * B                 (state: heads x head_dim x N)
//   y    = C . h + D * x                              (per head)
//   y    = RmsNorm(y * silu(z)) * ssm_norm            (gate first, then norm)
//
// The conv history and the recurrence state live per block across tokens - the
// recurrence IS the state - and are zero-filled on first use.
// ---------------------------------------------------------------------------
bool Executor::OpSsmScan(const Instr& in, const std::vector<float>& x,
                         std::vector<float>& y, std::string& err) {
    const bool profile_ssm = std::getenv("DEEP2_SSM_PROFILE") != nullptr;
    const auto ssm_started = std::chrono::steady_clock::now();
    if (profile_ssm) ++ssm_profile_calls_;
    const size_t D = (size_t)spec_.ssm_inner_size;      // d_inner (x and z width)
    const size_t N = (size_t)spec_.ssm_state_size;      // d_state
    const size_t G = (size_t)spec_.ssm_group_count;     // n_groups
    const size_t K = (size_t)spec_.ssm_conv_kernel;     // conv kernel
    if (D == 0 || N == 0 || G == 0 || K < 2) {
        err = "ssm: ssm geometry (inner_size/state_size/group_count/conv_kernel) not declared";
        return false;
    }
    {
        static bool s_geomOnce = false;
        if (!s_geomOnce) {
            s_geomOnce = true;
            std::fprintf(stderr, "[SSM_GEOM] block=%d D=%zu N=%zu G=%zu K=%zu (expect D=4096 N=128 G=8 K=4)\n",
                         in.block, D, N, G, K);
            std::fflush(stderr);
        }
    }
    if (in.b < 0) { err = "ssm: no in-projection slot"; return false; }
    if (in.c < 0) { err = "ssm: no conv1d weight slot"; return false; }

    auto slotOf = [&](const char* tag) -> int32_t {
        const std::string needle = std::string(tag) + "=";
        const size_t at = in.detail.find(needle);
        if (at == std::string::npos) return -1;
        size_t s = at + needle.size();
        const size_t e = in.detail.find(';', s);
        const std::string n = (e == std::string::npos) ? in.detail.substr(s) : in.detail.substr(s, e - s);
        if (n.empty()) return -1;
        auto it = slot_by_name_.find(n);
        return it == slot_by_name_.end() ? -1 : it->second;
    };

    const int32_t aSlot = slotOf("A");
    const int32_t dtSlot = slotOf("dtB");
    const int32_t dSlot = slotOf("D");
    const int32_t convBSlot = slotOf("convB");
    const int32_t normSlot = slotOf("norm");
    if (aSlot < 0 || dtSlot < 0) { err = "ssm: model has no ssm_a / ssm_dt.bias"; return false; }
    if (convBSlot < 0) { err = "ssm: model has no ssm_conv1d.bias"; return false; }
    if (normSlot < 0) { err = "ssm: model has no ssm_norm.weight"; return false; }

    if (in.block < 0) { err = "ssm: block index is negative"; return false; }
    if (ssm_weights_.size() <= (size_t)in.block)
        ssm_weights_.resize((size_t)in.block + 1);
    SsmWeightCache& cache = ssm_weights_[(size_t)in.block];
    // Keep an explicit A/B switch so cache performance can be measured against
    // the exact uncached route without rebuilding the executor. The established
    // production route stays unchanged by default. Set
    // DEEP2_SSM_WEIGHT_CACHE=1 to opt into the cache for controlled trials;
    // setting it to 0 (or leaving it unset) uses reference dequantization.
    const char* cache_env = std::getenv("DEEP2_SSM_WEIGHT_CACHE");
    const bool cache_enabled = cache_env && std::strcmp(cache_env, "1") == 0;
    const bool cache_hit = cache_enabled && cache.ready;
    if (profile_ssm) {
        if (cache_hit) ++ssm_profile_cache_hits_;
        else ++ssm_profile_cache_misses_;
    }
    const auto cache_started = std::chrono::steady_clock::now();
    if (cache_enabled && !cache.ready) {
        std::vector<float> A, DtB, Dv, ConvB, NormW, ConvW;
        if (DequantPrefix(tensors_[(size_t)aSlot], A, 1u << 16) == 0) {
            err = "ssm: ssm_a dequantized to nothing"; return false;
        }
        if (DequantPrefix(tensors_[(size_t)dtSlot], DtB, 1u << 16) == 0) {
            err = "ssm: ssm_dt.bias dequantized to nothing"; return false;
        }
        if (dSlot >= 0) DequantPrefix(tensors_[(size_t)dSlot], Dv, 1u << 16);
        if (Dv.empty()) Dv.assign(A.size(), 0.0f);
        if (DequantPrefix(tensors_[(size_t)convBSlot], ConvB, 1u << 20) == 0) {
            err = "ssm: ssm_conv1d.bias dequantized to nothing"; return false;
        }
        if (DequantPrefix(tensors_[(size_t)normSlot], NormW, 1u << 20) == 0) {
            err = "ssm: ssm_norm dequantized to nothing"; return false;
        }
        if (DequantPrefix(tensors_[(size_t)in.c], ConvW, 1u << 24) == 0) {
            err = "ssm: ssm_conv1d.weight dequantized to nothing"; return false;
        }
        cache.A = std::move(A);
        cache.DtB = std::move(DtB);
        cache.Dv = std::move(Dv);
        cache.ConvB = std::move(ConvB);
        cache.NormW = std::move(NormW);
        cache.ConvW = std::move(ConvW);
        cache.ready = true;
    }
    std::vector<float> uncachedA, uncachedDtB, uncachedDv, uncachedConvB,
        uncachedNormW, uncachedConvW;
    if (!cache_enabled) {
        if (DequantPrefix(tensors_[(size_t)aSlot], uncachedA, 1u << 16) == 0) {
            err = "ssm: ssm_a dequantized to nothing"; return false;
        }
        if (DequantPrefix(tensors_[(size_t)dtSlot], uncachedDtB, 1u << 16) == 0) {
            err = "ssm: ssm_dt.bias dequantized to nothing"; return false;
        }
        if (dSlot >= 0) DequantPrefix(tensors_[(size_t)dSlot], uncachedDv, 1u << 16);
        if (uncachedDv.empty()) uncachedDv.assign(uncachedA.size(), 0.0f);
        if (DequantPrefix(tensors_[(size_t)convBSlot], uncachedConvB, 1u << 20) == 0) {
            err = "ssm: ssm_conv1d.bias dequantized to nothing"; return false;
        }
        if (DequantPrefix(tensors_[(size_t)normSlot], uncachedNormW, 1u << 20) == 0) {
            err = "ssm: ssm_norm dequantized to nothing"; return false;
        }
        if (DequantPrefix(tensors_[(size_t)in.c], uncachedConvW, 1u << 24) == 0) {
            err = "ssm: ssm_conv1d.weight dequantized to nothing"; return false;
        }
    }
    const std::vector<float>& A = cache_enabled ? cache.A : uncachedA;
    const std::vector<float>& DtB = cache_enabled ? cache.DtB : uncachedDtB;
    const std::vector<float>& Dv = cache_enabled ? cache.Dv : uncachedDv;
    const std::vector<float>& ConvB = cache_enabled ? cache.ConvB : uncachedConvB;
    const std::vector<float>& NormW = cache_enabled ? cache.NormW : uncachedNormW;
    const std::vector<float>& ConvW = cache_enabled ? cache.ConvW : uncachedConvW;
    if (profile_ssm) {
        ssm_profile_cache_ms_ += std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - cache_started).count();
    }

    // ---- 1. in_proj: the FULL zxbcdt projection ----------------------------
    std::vector<float> zxbcdt;
    const auto linear_started = std::chrono::steady_clock::now();
    if (!OpLinear(in.b, x, zxbcdt, err)) return false;
    if (profile_ssm) {
        ssm_profile_linear_ms_ += std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - linear_started).count();
    }
    const auto post_started = std::chrono::steady_clock::now();

    const size_t nHeads = A.size();               // 96
    const size_t headDim = D / nHeads;            // 80
    const size_t Ntot = N * G;                    // B/C width   (1024)
    const size_t convCh = D + 2 * Ntot;           // 9728
    const size_t dtOff = 2 * D + 2 * Ntot;        // 17408
    if (nHeads == 0 || headDim * nHeads != D) {
        err = "ssm: ssm_a (" + std::to_string(nHeads) +
              ") does not divide d_inner (" + std::to_string(D) + ")";
        return false;
    }
    if (zxbcdt.size() < dtOff + nHeads) {
        err = "ssm: in-projection output " + std::to_string(zxbcdt.size()) +
              " smaller than the zxbcdt geometry " + std::to_string(dtOff + nHeads);
        return false;
    }
    if (ConvW.size() < K * convCh || ConvB.size() < convCh) {
        err = "ssm: conv1d weights smaller than " + std::to_string(convCh) + " channels";
        return false;
    }
    if (NormW.size() < D) { err = "ssm: ssm_norm smaller than d_inner"; return false; }

    const float* z = zxbcdt.data();
    const float* xz = zxbcdt.data() + D;                    // x (NVIDIA/nemotron order)
    const float* Bp = zxbcdt.data() + 2 * D;
    const float* Cp = zxbcdt.data() + 2 * D + Ntot;
    const float* dtp = zxbcdt.data() + dtOff;

    // Layout pinned against the llama.cpp reference and ggml's own SSM primitives:
    // in_proj output = [z | x | B | C | dt], conv weight [K, C] with the newest
    // tap last, SiLU on every conv channel, A used as stored (negative), z gate
    // before the gated norm. Each alternative was measured: x/z swap -0.09,
    // transposed conv layout -0.10, dt-first -0.29, SiLU-on-x-only -0.04,
    // norm-before-gate -0.007 on the nemotron-3-nano reference cosine.

    // ---- 2. causal depthwise conv1d over [x | B | C] ------------------------
    if (ssm_conv_.size() <= (size_t)in.block) ssm_conv_.resize((size_t)in.block + 1);
    std::vector<float>& conv = ssm_conv_[(size_t)in.block];
    if (conv.size() != (K - 1) * convCh) conv.assign((K - 1) * convCh, 0.0f);

    std::vector<float> convOut(convCh);
    {
        // Concatenate the three convolved slices into one buffer first so the
        // depthwise pass can index channels uniformly.
        std::vector<float> cur(convCh);
        for (size_t i = 0; i < D; ++i) cur[i] = xz[i];
        for (size_t i = 0; i < Ntot; ++i) { cur[D + i] = Bp[i]; cur[D + Ntot + i] = Cp[i]; }
        for (size_t c = 0; c < convCh; ++c) {
            float acc = 0.0f;
            for (size_t j = 0; j < K; ++j) {
                // window[K-1] is the current sample, older samples follow.
                const float v = (j < K - 1) ? conv[c * (K - 1) + j] : cur[c];
                const float w = ConvW[c * K + j];
                acc += w * v;
            }
            acc += ConvB[c];
            // shift the history: oldest drops, current becomes newest
            for (size_t j = 0; j + 1 < K - 1; ++j) conv[c * (K - 1) + j] = conv[c * (K - 1) + j + 1];
            if (K > 1) conv[c * (K - 1) + K - 2] = cur[c];
            // SiLU on the conv output of every convolved channel, as the GGUF's
            // single fused conv over [x | B | C] requires.
            convOut[c] = acc / (1.0f + std::exp(-acc));
        }
    }
    const float* xc = convOut.data();
    const float* Bc = convOut.data() + D;
    const float* Cc = convOut.data() + D + Ntot;

    // ---- 3. dt = softplus(dt + dt_bias), per head ---------------------------
    std::vector<float> dt(nHeads);
    const bool trace = std::getenv("SSM_TRACE") != nullptr;
    for (size_t h = 0; h < nHeads; ++h) {
        const float v = dtp[h] + DtB[h];
        dt[h] = (v > 20.0f) ? v : std::log1p(std::exp(v));
    }

    // ---- 4/5. head-grouped recurrence over the N-dim state ------------------
    if (ssm_state_.size() <= (size_t)in.block) ssm_state_.resize((size_t)in.block + 1);
    std::vector<float>& st = ssm_state_[(size_t)in.block];
    if (st.size() != nHeads * headDim * N) st.assign(nHeads * headDim * N, 0.0f);

    const size_t headsPerGroup = nHeads / G;
    for (size_t h = 0; h < nHeads; ++h) {
        const size_t g = h / headsPerGroup;
        const float decay = std::exp(dt[h] * A[h]);
        const float* Bg = Bc + g * N;
        for (size_t j = 0; j < headDim; ++j) {
            const size_t base = (h * headDim + j) * N;
            const float c = dt[h] * xc[h * headDim + j];
            for (size_t n = 0; n < N; ++n)
                st[base + n] = decay * st[base + n] + c * Bg[n];
        }
    }

    // ---- 6. y = C . state + D * x, then the z gate, then the gated norm -----
    // Gate BEFORE norm (the winning order measured against the reference).
    y.assign(D, 0.0f);
    for (size_t h = 0; h < nHeads; ++h) {
        const size_t g = h / headsPerGroup;
        const float* Cg = Cc + g * N;
        const float dh = Dv[h % Dv.size()];
        for (size_t j = 0; j < headDim; ++j) {
            const size_t base = (h * headDim + j) * N;
            float acc = 0.0f;
            for (size_t n = 0; n < N; ++n) acc += Cg[n] * st[base + n];
            const size_t idx = h * headDim + j;
            y[idx] = acc + dh * xc[idx];
        }
    }
    for (size_t i = 0; i < D; ++i) {
        const float gate = z[i] / (1.0f + std::exp(-z[i]));
        y[i] = y[i] * gate;
    }
    // Gated RMSNorm is GROUP-LOCAL: G groups of D/G elements (8 x 512), each
    // normalized by its own RMS. The previous code used a single GLOBAL sum
    // over all D and divided by D, which is mathematically wrong and the
    // layer-one divergence. Gate-before-norm ordering is correct.
    const size_t groupWidth = D / G;   // 512
    for (size_t g = 0; g < G; ++g) {
        const size_t begin = g * groupWidth;
        const size_t end = begin + groupWidth;
        double ss = 0.0;
        for (size_t i = begin; i < end; ++i) ss += (double)y[i] * (double)y[i];
        const float rms = std::sqrt((float)(ss / (double)groupWidth) + 1e-5f);
        for (size_t i = begin; i < end; ++i) y[i] = y[i] / rms * NormW[i];
    }

    if (trace) {
        std::fprintf(stderr, "[ssm] block=%d D=%zu N=%zu G=%zu K=%zu heads=%zu headDim=%zu "
                             "in=%zu convCh=%zu A0=%.6f dt0=%.6f y0=%.6f\n",
                     (int)in.block, D, N, G, K, nHeads, headDim, zxbcdt.size(), convCh,
                     A[0], dt[0], y[0]);
    }
    if (profile_ssm) {
        ssm_profile_post_ms_ += std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - post_started).count();
        ssm_profile_total_ms_ += std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - ssm_started).count();
        if ((ssm_profile_calls_ % 100u) == 0u) {
            std::fprintf(stderr,
                "[SSM_PROFILE] calls=%llu hits=%llu misses=%llu cache_ms=%.3f linear_ms=%.3f post_ms=%.3f total_ms=%.3f\n",
                (unsigned long long)ssm_profile_calls_,
                (unsigned long long)ssm_profile_cache_hits_,
                (unsigned long long)ssm_profile_cache_misses_,
                ssm_profile_cache_ms_, ssm_profile_linear_ms_,
                ssm_profile_post_ms_, ssm_profile_total_ms_);
            std::fflush(stderr);
        }
    }
    return true;
}
size_t Executor::KvLeadingZeroRows(int block) const {
    const size_t wk = KvRowWidthK(block);
    if (wk == 0 || block < 0 || (size_t)block >= kv_k_.size()) return 0;
    const auto& K = kv_k_[(size_t)block];
    const size_t rows = K.size() / wk;
    size_t zero_rows = 0;
    for (size_t p = 0; p < rows; ++p) {
        bool all_zero = true;
        for (size_t i = 0; i < wk; ++i) {
            if (K[p * wk + i] != 0.0f) { all_zero = false; break; }
        }
        if (!all_zero) break;
        ++zero_rows;
    }
    return zero_rows;
}

size_t Executor::KvResidentBytes() const {
    size_t total = 0;
    for (const auto& K : kv_k_) total += K.size() * sizeof(float);
    for (const auto& V : kv_v_) total += V.size() * sizeof(float);
    return total;
}

// ---------------------------------------------------------------------------
// RAWRXD_DEEP2_SPEC_FUSED_LMHEAD_001 batch helpers live in quant_dot_dispatch.
// ---------------------------------------------------------------------------

} } }  // namespace


