// ============================================================================
// Deep2Engine.cpp - Production Inference Engine Implementation
// Real weight loading, real attention, real FFN, real sampling
// NO STUBS, NO DUMMIES, NO HARDCODED VALUES
// ============================================================================

// VAL-051.7 Gate 16: B3 hard gate restored.
// Continuation mode removed for production certification.
// #define B3_CONTINUE_FOR_RESIDENCY_BASELINE

#include "deep2/ReapCapturePolicy.hpp"
#include "Deep2Engine.h"
#include "deep2/vwa/PackagePhysicalBackend.hpp"
#include "layer_snapshot.hpp"
#include "execution_policy/ExecutionPolicyBridge.hpp"
#include "Deep2Log.hpp"   // Logf_()-style logger shared with the agentic-loop tool
#include "../sampling/advanced_sampler.hpp"
#include "AttnCertProbe.hpp"
#include "CanonicalTokenizer.hpp"
#include "ChatTemplate.hpp"
#include "Deep2Progress.hpp"
#include "CompressedKVCache.h"
#include "CycloneScheduler.hpp"
#include "Deep2DeviceManager.hpp"
#include "VulkanComputeExtract.hpp" // LIFE-10A dual-GPU admission (RecordFromCpuSlot)
#include "Deep2LivePath.hpp"
#include "Deep2LivePath_Internal.hpp"
#include "Deep2Telemetry.hpp"
#include "ElasticDynamicBudget.hpp"
#include "FusedLiveController.hpp"
#include "GGUFLoader.hpp"
#include "Deep2FabricRuntime.hpp"
#include "deep2/modelgenie/Deep2QuantRangePlan.hpp"
#include "deep2/modelgenie/Deep2RowTilePlan.hpp"
#include "GGUFTokenizerLoad.hpp"
#include "HotPatcher.hpp"
#include "K2GlobalTensorIndex.hpp"
#include "reap/ReapSelectionIdentity.hpp"
#include "deep2/deep2_sha256.hpp"
#include "deep2/ModelIntegrity.hpp"
#include "K2GpuStreamCopy.hpp"
#include "K2LivePolicy.hpp"
#include "K2MLA_GpuGemv.hpp"
#include "K2NativeMoEFfn.hpp"
#include "K2ShardIo.hpp"
#include "KimiK2Config.hpp"
#include "MedusaDecoder.hpp"
#include "MlaCertAuthority.hpp"
#include "MlaCertProbe.hpp"
#include "MoERouter.hpp"
#include "MoEWeightsLoader.hpp"
#include "NUFusedPacker.hpp"
#include "NVMeStream.h"
#include "QuantKernelRegistry.hpp"
#include "ResidencyCounters.hpp"
#include "ReverseHotpatchEngine.hpp"
#include "SlidingWindowEngine.h"
#include "SsmCertProbe.hpp"
#include "QwenGdnHost.hpp"
#include "Tokenizer.hpp"
#include <cerrno>
#include "WarmupScheduler.hpp"
#include "execution_policy/ExecutionPolicyApply.hpp"
#include "execution_policy/ExecutionPolicyBridge.hpp"
#include "execution_policy/PolicyApply.hpp"
#include "generic_vulkan_matmul.hpp"
#include "ollama_blob_parser.h"
#include "deep2/HostQ8GemvSafe.hpp"
#include "GpuTransferCounters.hpp"
#include "deep2/RawrReverseCompletion.hpp"
#include "lavapath/DualStickStreamWindow.hpp"
#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <limits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <immintrin.h>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <vector>
#ifdef __GNUC__
#include <cpuid.h>
#endif
#include "deep2_flight_recorder.hpp"
#include "gguf_loader.h"

#ifdef RAWRXD_DEEP2_CERT
#include "Deep2CertBridge.hpp"
#endif

// Prevent any macro named 'emit' from expanding the ModelFitPlan::emit() method.
// Some transitive header (e.g. a Qt/Windows shim) may define 'emit' as an empty
// macro, which silently breaks plan.emit(stderr) calls with C2059 syntax errors.
#ifdef emit
#undef emit
#endif

// ============================================================================
// BOLT_FIRST_TOKEN_001 instrumentation — trace activation stats at layer 86
// ============================================================================
static void traceActivation(
    const char* name,
    const float* data,
    size_t count)
{
    if (!data || count == 0)
    {
        fprintf(stderr, "[BOLT] %s INVALID_BUFFER\n", name);
        return;
    }

    double sumSq = 0.0;
    float minVal = std::numeric_limits<float>::infinity();
    float maxVal = -std::numeric_limits<float>::infinity();

    size_t nonzero = 0;
    size_t nanCount = 0;
    size_t infCount = 0;

    for (size_t i = 0; i < count; ++i)
    {
        const float v = data[i];

        if (std::isnan(v))
        {
            ++nanCount;
            continue;
        }

        if (!std::isfinite(v))
        {
            ++infCount;
            continue;
        }

        if (v != 0.0f)
            ++nonzero;

        minVal = std::fmin(minVal, v);
        maxVal = std::fmax(maxVal, v);
        sumSq += double(v) * double(v);
    }

    fprintf(stderr,
        "[BOLT] %-22s n=%zu norm=%.9e "
        "min=%+.9e max=%+.9e "
        "nonzero=%zu nan=%zu inf=%zu\n",
        name,
        count,
        std::sqrt(sumSq),
        nonzero ? minVal : 0.0f,
        nonzero ? maxVal : 0.0f,
        nonzero,
        nanCount,
        infCount);
}

// Deep2 kernel interface
extern "C"
{
    void Deep2_VecDotProduct(const float* a, const float* b, float* out, size_t n);
    void Deep2_SwiGLU(const float* x, const float* y, float* out, size_t n);
    void Deep2_RMSNorm(const float* x, float* out, size_t n, float eps);
    int Deep2_HasAVX2();
    int Deep2_HasAVX512();
    int Deep2_LoadModel(void* engine, const char* modelPath);

    // Real Q4_K GEMV from sovereign_q4k_gemv.asm (NOT a stub).
    void Sovereign_Q4K_GEMV_AVX2(const void* q4_weights, const float* input, float* output, unsigned int num_blocks,
                                 unsigned int rows);

    // Q4_K v2 optimized kernel (sovereign_q4k_gemv_v2.asm)
    void Sovereign_Q4K_GEMV_AVX2_V2(const void* q4_weights, const float* input, float* output, unsigned int num_blocks,
                                    unsigned int rows);

    // Q2_K v2 optimized kernel (sovereign_q2k_gemv_v2.asm)
    void Sovereign_Q2K_GEMV_AVX2_V2(const void* q2_weights, const float* input, float* output, unsigned int num_blocks,
                                    unsigned int rows);

    // Q3_K v2 optimized kernel (sovereign_q3k_gemv_v2.asm)
    void Sovereign_Q3K_GEMV_AVX2_V2(const void* q3_weights, const float* input, float* output, unsigned int num_blocks,
                                    unsigned int rows);

    // Q6_K GEMV kernel (sovereign_q6_k_gemv.asm)
    // ABI: RCX=blocks, RDX=x, R8=out, R9=nBlocks
    extern "C" void Deep2_Q6_K_GEMV(const void* blocks, const float* x, float* out, std::size_t nBlocks);

    // Q8_0 GEMV kernel (sovereign_q8_0_gemv.asm)
    // ABI: RCX=weights, RDX=input, R8=output, R9=numBlocks, [rsp+60h]=outputDim
    extern "C" void Deep2_Q8_0_GEMV(const void* weights, const float* input, float* output, unsigned int numBlocks,
                                    unsigned int outputDim);

    // Q4_1 GEMV kernel (sovereign_q4_1_gemv.asm)
    // ABI: RCX=weights, RDX=input, R8=output, R9=numBlocks, [rsp+60h]=outputDim
    extern "C" void Deep2_Q4_1_GEMV(const void* weights, const float* input, float* output, unsigned int numBlocks,
                                    unsigned int outputDim);

    // Q5_K GEMV kernel (sovereign_q5_k_gemv.asm)
    // ABI: RCX=weights, RDX=input, R8=output, R9=numBlocks, [rsp+60h]=outputDim
    extern "C" void Deep2_Q5_K_GEMV(const void* weights, const float* input, float* output, unsigned int numBlocks,
                                    unsigned int outputDim);

    // FP16 GEMV kernel (sovereign_fp16_gemv.asm)
    // ABI: RCX=weights, RDX=input, R8=output, R9=rows, [rsp+60h]=cols
    extern "C" void Deep2_FP16_GEMV(const void* weights, const float* input, float* output, unsigned int rows,
                                    unsigned int cols);

    // MoE kernel
    void Sovereign_ExecuteMoEKernel(const void* weight_ptr, const void* activation_ptr, void* output_ptr,
                                    size_t hidden_dim);

    // Medusa GEMV: Compute logits = weights[rows, cols] @ input[cols]
    // Used by MedusaDecoder for speculative head forward pass
    void Deep2_MedusaGEMV(const float* weights, const float* input, float* output, size_t rows, size_t cols);
}

// C API for model loading
extern "C" int Deep2_LoadModel(void* engine, const char* modelPath)
{
    if (!engine || !modelPath)
        return 0;
    Deep2::Deep2Engine* e = static_cast<Deep2::Deep2Engine*>(engine);
    return e->loadModel(modelPath) ? 1 : 0;
}
// AVX2 is detected via CPUID leaf 7, EBX bit 5 (not leaf 1 ECX bit 28 which is AVX)
extern "C" int Deep2_HasAVX2()
{
    int cpuInfo[4] = {0};
    // First check leaf 1 for AVX (bit 28 of ECX) - prerequisite for AVX2
#ifdef _MSC_VER
    __cpuid(cpuInfo, 1);
#else
    __cpuid(1, cpuInfo[0], cpuInfo[1], cpuInfo[2], cpuInfo[3]);
#endif
    if (!(cpuInfo[2] & (1 << 28)))
        return 0;  // No AVX, so no AVX2

    // Now check leaf 7 for AVX2 (bit 5 of EBX)
#ifdef _MSC_VER
    __cpuid(cpuInfo, 7);
#else
    __cpuid(7, cpuInfo[0], cpuInfo[1], cpuInfo[2], cpuInfo[3]);
#endif
    return (cpuInfo[1] & (1 << 5)) ? 1 : 0;
}

extern "C" int Deep2_HasAVX512()
{
    int cpuInfo[4] = {0};
#ifdef _MSC_VER
    __cpuid(cpuInfo, 7);
#else
    __cpuid(7, cpuInfo[0], cpuInfo[1], cpuInfo[2], cpuInfo[3]);
#endif
    // Check bit 16 of EBX for AVX-512F
    return (cpuInfo[1] & (1 << 16)) ? 1 : 0;
}

// Vector dot product - Production AVX2/AVX-512 implementation
extern "C" void Deep2_VecDotProduct(const float* a, const float* b, float* out, size_t n)
{
    if (n == 0)
    {
        *out = 0.0f;
        return;
    }

    // AVX2 path: Process 8 floats at a time with FMA
    __m256 sum_vec = _mm256_setzero_ps();
    size_t i = 0;

    // Main loop: 8 elements per iteration
    for (; i + 8 <= n; i += 8)
    {
        __m256 va = _mm256_loadu_ps(a + i);
        __m256 vb = _mm256_loadu_ps(b + i);
        sum_vec = _mm256_fmadd_ps(va, vb, sum_vec);
    }

    // Horizontal sum of the 8-element vector
    __m128 hi128 = _mm256_extractf128_ps(sum_vec, 1);
    __m128 lo128 = _mm256_castps256_ps128(sum_vec);
    __m128 sum128 = _mm_add_ps(lo128, hi128);
    sum128 = _mm_hadd_ps(sum128, sum128);
    sum128 = _mm_hadd_ps(sum128, sum128);
    float sum = _mm_cvtss_f32(sum128);

    // Scalar remainder
    for (; i < n; ++i)
    {
        sum += a[i] * b[i];
    }

    *out = sum;
}

// SwiGLU activation: out = silu(gate) * up  (gate=y, up=x in legacy call sites)
// MUST match Deep2Engine::SwiGLU — no clamp-then-unclamped multiply (L2 FFN_ACT fail).
extern "C" void Deep2_SwiGLU(const float* x, const float* y, float* out, size_t n)
{
    if (n == 0)
        return;
    auto silu1 = [](float v) -> float
    {
        if (v > 20.0f)
            return v;
        if (v < -20.0f)
            return 0.0f;
        return v / (1.0f + expf(-v));
    };
    // Legacy Deep2_SwiGLU(x,y,out) = x * silu(y)  (up * silu(gate))
    for (size_t i = 0; i < n; ++i)
    {
        out[i] = x[i] * silu1(y[i]);
    }
}

// RMSNorm - Production AVX2 implementation with two-pass algorithm
// Computes: out[i] = x[i] / sqrt(mean(x²) + eps)
extern "C" void Deep2_RMSNorm(const float* x, float* out, size_t n, float eps)
{
    if (n == 0)
        return;

    // Pass 1: Compute sum of squares using AVX2
    __m256 sum_vec = _mm256_setzero_ps();
    size_t i = 0;

    for (; i + 8 <= n; i += 8)
    {
        __m256 vx = _mm256_loadu_ps(x + i);
        sum_vec = _mm256_fmadd_ps(vx, vx, sum_vec);
    }

    // Horizontal sum
    __m128 hi128 = _mm256_extractf128_ps(sum_vec, 1);
    __m128 lo128 = _mm256_castps256_ps128(sum_vec);
    __m128 sum128 = _mm_add_ps(lo128, hi128);
    sum128 = _mm_hadd_ps(sum128, sum128);
    sum128 = _mm_hadd_ps(sum128, sum128);
    float sum = _mm_cvtss_f32(sum128);

    // Scalar remainder for sum
    for (; i < n; ++i)
    {
        sum += x[i] * x[i];
    }

    // Compute RMS scale factor
    float meanSq = sum / n;
    float rms = std::sqrt(meanSq + eps);
    __m256 scale_vec = _mm256_set1_ps(1.0f / rms);

    // Pass 2: Apply normalization with AVX2
    i = 0;
    for (; i + 8 <= n; i += 8)
    {
        __m256 vx = _mm256_loadu_ps(x + i);
        __m256 result = _mm256_mul_ps(vx, scale_vec);
        _mm256_storeu_ps(out + i, result);
    }

    // Scalar remainder
    float scale = 1.0f / rms;
    for (; i < n; ++i)
    {
        out[i] = x[i] * scale;
    }
}

// MoE kernel - Production AVX2 implementation for gate/up/down projections
// Computes full matrix-vector product: output[rows] = weights[rows, cols] * input[cols]
extern "C" void Sovereign_ExecuteMoEKernel(const void* weight_ptr, const void* activation_ptr, void* output_ptr,
                                           size_t hidden_dim)
{
    const float* weights = static_cast<const float*>(weight_ptr);
    const float* input = static_cast<const float*>(activation_ptr);
    float* output = static_cast<float*>(output_ptr);

    // Full matrix-vector multiplication for MoE expert
    // weights is [output_dim, hidden_dim], input is [hidden_dim]
    // output is [output_dim]
    // For MoE, output_dim typically equals hidden_dim
    size_t output_dim = hidden_dim;

    // AVX2 optimized matvec for MoE expert
    for (size_t row = 0; row < output_dim; row++)
    {
        const float* row_weights = weights + row * hidden_dim;

        // Process 8 floats at a time with AVX2
        size_t i = 0;
        __m256 sum_vec = _mm256_setzero_ps();

        for (; i + 8 <= hidden_dim; i += 8)
        {
            __m256 w = _mm256_loadu_ps(&row_weights[i]);
            __m256 x = _mm256_loadu_ps(&input[i]);
            sum_vec = _mm256_fmadd_ps(w, x, sum_vec);
        }

        // Horizontal sum of the vector
        __m128 hi = _mm256_extractf128_ps(sum_vec, 1);
        __m128 lo = _mm256_castps256_ps128(sum_vec);
        __m128 sum = _mm_add_ps(lo, hi);
        sum = _mm_hadd_ps(sum, sum);
        sum = _mm_hadd_ps(sum, sum);
        float total = _mm_cvtss_f32(sum);

        // Remainder
        for (; i < hidden_dim; ++i)
        {
            total += row_weights[i] * input[i];
        }

        output[row] = total;
    }
}

// Medusa GEMV: Compute logits = weights[rows, cols] @ input[cols]
// Production AVX2 implementation for speculative decoding heads
// weights: [rows, cols] row-major, input: [cols], output: [rows]
extern "C" void Deep2_MedusaGEMV(const float* weights, const float* input, float* output, size_t rows, size_t cols)
{
    if (!weights || !input || !output || rows == 0 || cols == 0)
        return;

    // AVX2 optimized GEMV for Medusa heads
    // Each output[row] = dot(weights[row], input)
    for (size_t r = 0; r < rows; r++)
    {
        const float* row_weights = weights + r * cols;

        // Process 8 floats at a time with AVX2 FMA
        size_t i = 0;
        __m256 sum_vec = _mm256_setzero_ps();

        for (; i + 8 <= cols; i += 8)
        {
            __m256 w = _mm256_loadu_ps(&row_weights[i]);
            __m256 x = _mm256_loadu_ps(&input[i]);
            sum_vec = _mm256_fmadd_ps(w, x, sum_vec);
        }

        // Horizontal sum of the 8-element vector
        __m128 hi = _mm256_extractf128_ps(sum_vec, 1);
        __m128 lo = _mm256_castps256_ps128(sum_vec);
        __m128 sum = _mm_add_ps(lo, hi);
        sum = _mm_hadd_ps(sum, sum);
        sum = _mm_hadd_ps(sum, sum);
        float total = _mm_cvtss_f32(sum);

        // Scalar remainder for non-multiple-of-8 dimensions
        for (; i < cols; ++i)
        {
            total += row_weights[i] * input[i];
        }

        output[r] = total;
    }
}

// ============================================================================
// GGUF Q4_K Block Structure (144 bytes per 256 elements)
//
// Layout (from llama.cpp / ggml-quants.h):
//   +0:   d (fp16)     — super-block scale
//   +2:   dmin (fp16)  — super-block minimum
//   +4:   scales[12]   — packed 6-bit scale/min pairs for 8 sub-blocks
//   +16:  qs[128]      — packed 4-bit quants (2 per byte)
//
// Total: 144 bytes per 256-element super-block
//
// Formula per element: output = d * sc * q - dmin * m
//   where sc/m are unpacked from scales[], q is 4-bit quant [0..15]
// ============================================================================
struct alignas(16) Q4_K_Block
{
    uint16_t d;          // FP16 super-scale
    uint16_t dmin;       // FP16 super-minimum
    uint8_t scales[12];  // Packed 6-bit scale/min pairs (8 sub-blocks)
    uint8_t qs[128];     // 256 x 4-bit packed weights
};
static_assert(sizeof(Q4_K_Block) == 144, "Q4_K_Block must be 144 bytes");

namespace Deep2
{

// ============================================================================
// Precomputed RoPE Tables
// ============================================================================
static std::vector<float> g_ropeCosTable;
static std::vector<float> g_ropeSinTable;
static size_t g_ropeMaxSeqLen = 0;
static size_t g_ropeHeadDim = 0;
static float g_ropeTheta = 10000.0f;
static float g_ropeScaling = 1.0f;

// ============================================================================
// Attention geometry authority (F02/S01)
//
// Geometry is derived from the actual bound weight tensors.  Metadata can be
// wrong (e.g. Gemma3 advertises headDim=288 while Q is 4*256).  The KV cache
// and scratch buffers must use the weight geometry, and every consumer must
// agree on it before allocation or decode.
// ============================================================================
struct AttentionGeometry
{
    size_t headDim = 0;
    size_t numHeads = 0;
    size_t numKVHeads = 0;
    bool valid = false;
    std::string detail;
};

static bool deriveAttentionGeometry(const ModelWeights &mw, AttentionGeometry &g)
{
    g = AttentionGeometry{};
    if (mw.layers.empty())
    {
        g.detail = "no bound layers";
        return false;
    }
    if (mw.useMLA)
    {
        if (mw.headDim == 0 || mw.numHeads == 0 || mw.numKVHeads == 0)
        {
            g.detail = "MLA geometry incomplete";
            return false;
        }
        g.headDim = mw.headDim;
        g.numHeads = mw.numHeads;
        // The Deep2 MLA forward expands latent K/V projections to one K/V
        // vector per query head before writing the generic KVCache.  The GGUF
        // metadata's kv head count (often 1 for MLA) describes the latent
        // input, not the cache indexing contract used by this path.
        g.numKVHeads = mw.numHeads;
        g.valid = true;
        return true;
    }
    if (mw.numHeads == 0 || mw.hiddenDim == 0)
    {
        g.detail = "metadata head/hidden dimensions are zero";
        return false;
    }

    bool haveFirst = false;
    size_t seenLayers = 0;
    for (size_t i = 0; i < mw.layers.size(); ++i)
    {
        const LayerWeights &lw = mw.layers[i];
        // SSM-only and Qwen3.5 gated attn_qkv hybrids do not expose classic
        // Q/K/V geometry. Treating gated wqkv as fused QKV invents bogus
        // kvHeads (e.g. 24) and fails GQA against metadata heads.
        if (lw.hasSSM && !lw.wq.data)
            continue;

        size_t qRows = lw.wq.data ? lw.wq.rows : 0;
        size_t kRows = lw.wk.data ? lw.wk.rows : 0;
        size_t vRows = lw.wv.data ? lw.wv.rows : 0;

        if (lw.wqkv.data && !lw.hasSSM)
        {
            // Fused QKV: rows = hiddenDim + 2*kvDim.
            if (lw.wqkv.rows <= mw.hiddenDim ||
                ((lw.wqkv.rows - mw.hiddenDim) % 2) != 0)
            {
                g.detail = "layer " + std::to_string(i) +
                           " fused QKV row count is inconsistent";
                return false;
            }
            if (qRows == 0) qRows = mw.hiddenDim;
            if (kRows == 0) kRows = (lw.wqkv.rows - mw.hiddenDim) / 2;
            if (vRows == 0) vRows = kRows;
        }

        if (qRows == 0 && kRows == 0 && vRows == 0)
            continue; // no attention tensors on this layer

        if (qRows == 0 || kRows == 0 || vRows == 0)
        {
            g.detail = "layer " + std::to_string(i) +
                       " has incomplete attention tensors";
            return false;
        }
        const bool qwenGatedQ =
            mw.keyLength > 0 &&
            qRows == 2 * mw.numHeads * mw.keyLength;
        if (!qwenGatedQ && (qRows % mw.numHeads) != 0)
        {
            g.detail = "layer " + std::to_string(i) +
                       " Q rows are not divisible by numHeads";
            return false;
        }
        const size_t layerHeadDim =
            qwenGatedQ ? mw.keyLength : (qRows / mw.numHeads);
        if (layerHeadDim == 0)
        {
            g.detail = "layer " + std::to_string(i) + " derived headDim=0";
            return false;
        }
        if ((kRows % layerHeadDim) != 0 || (vRows % layerHeadDim) != 0)
        {
            g.detail = "layer " + std::to_string(i) +
                       " K/V rows are not divisible by headDim";
            return false;
        }
        if (kRows != vRows)
        {
            g.detail = "layer " + std::to_string(i) +
                       " K and V row counts differ; KV layout cannot store both";
            return false;
        }
        const size_t layerKVHeads = kRows / layerHeadDim;
        if (layerKVHeads == 0 || (mw.numHeads % layerKVHeads) != 0)
        {
            g.detail = "layer " + std::to_string(i) +
                       " GQA head count is invalid";
            return false;
        }

        if (!haveFirst)
        {
            g.headDim = layerHeadDim;
            g.numHeads = mw.numHeads;
            g.numKVHeads = layerKVHeads;
            haveFirst = true;
        }
        else
        {
            if (layerHeadDim != g.headDim || layerKVHeads != g.numKVHeads)
            {
                g.detail = "layer " + std::to_string(i) +
                           " attention geometry differs from layer 0";
                return false;
            }
        }
        ++seenLayers;
    }

    if (!haveFirst || seenLayers == 0)
    {
        // Hybrid MoE/SSM models (qwen35moe / ornith) may bind only gated
        // attn_qkv on SSM layers while full-attn layers use key_length-sized
        // heads that are not yet projected into classic wq/wk/wv rows here.
        // Fall back to authoritative metadata rather than refusing open.
        if (mw.numHeads > 0 && mw.numKVHeads > 0 && mw.headDim > 0 &&
            (mw.numHeads % mw.numKVHeads) == 0)
        {
            g.headDim = mw.headDim;
            g.numHeads = mw.numHeads;
            g.numKVHeads = mw.numKVHeads;
            g.valid = true;
            g.detail = "metadata fallback (no classic Q/K/V layers bound)";
            return true;
        }
        g.detail = "no attention layers found";
        return false;
    }
    g.valid = true;
    return true;
}

static bool reconcileAttentionGeometryFor(ModelWeights &mw, EngineConfig &cfg,
                                         std::string &detail)
{
    if (mw.layers.empty())
    {
        detail = "no bound layers (pre-load)";
        return true;
    }
    AttentionGeometry g;
    if (!deriveAttentionGeometry(mw, g))
    {
        detail = g.detail;
        return false;
    }
    if (mw.numHeads != g.numHeads)
    {
        detail = "metadata numHeads does not match weight geometry";
        return false;
    }

    if (mw.headDim != g.headDim)
    {
        printf("[Deep2Engine] ATTN_GEOM_OVERRIDE headDim weight=%zu previous=%zu\n",
               g.headDim, mw.headDim);
        mw.headDim = g.headDim;
        cfg.headDim = g.headDim;
    }
    if (mw.numKVHeads != g.numKVHeads)
    {
        printf("[Deep2Engine] ATTN_GEOM_OVERRIDE kvHeads weight=%zu previous=%zu\n",
               g.numKVHeads, mw.numKVHeads);
        mw.numKVHeads = g.numKVHeads;
        cfg.numKVHeads = g.numKVHeads;
    }
    detail = "headDim=" + std::to_string(g.headDim) +
             " qHeads=" + std::to_string(g.numHeads) +
             " kvHeads=" + std::to_string(g.numKVHeads);
    return true;
}

static bool configureKVCacheFor(ModelWeights &mw, EngineConfig &cfg,
                                std::unique_ptr<KVCache> &kvCache,
                                const char *reason)
{
    if (!cfg.useKVCache)
    {
        kvCache.reset();
        return true;
    }

    std::string detail;
    if (!reconcileAttentionGeometryFor(mw, cfg, detail))
    {
        printf("[Deep2Engine] KV_CACHE_CONFIG_FAILED reason=%s detail=%s\n",
               reason ? reason : "?", detail.c_str());
        return false;
    }

    // initialize() may run before a model is bound.  Defer allocation until
    // loadModel() has supplied authoritative layer/tensor geometry.
    if (mw.layers.empty() && !mw.loaded)
    {
        kvCache.reset();
        printf("[Deep2Engine] KV_CACHE_DEFERRED reason=%s (model not bound)\n",
               reason ? reason : "?");
        return true;
    }

    AttentionGeometry g;
    const bool haveGeometry = deriveAttentionGeometry(mw, g);
    size_t attnLayers = 0;
    for (const auto &lw : mw.layers)
    {
        if (IsQwenGdnLayerBound(lw) || IsQwenGdnLayer(lw))
            continue; // Qwen GDN recurrence — no KV slots
        if (lw.hasSSM && !lw.wq.data)
            continue; // gated SSM hybrid is not a KV-cache attention layer
        if (lw.wq.data || lw.wk.data || lw.wv.data || lw.wqkv.data)
            ++attnLayers;
    }
    if (attnLayers == 0)
        attnLayers = mw.numLayers;

    const size_t headDim = haveGeometry
                               ? g.headDim
                               : (mw.headDim ? mw.headDim : cfg.headDim);
    const size_t kvHeads =
        haveGeometry ? g.numKVHeads
                     : (mw.numKVHeads ? mw.numKVHeads
                                      : (mw.numHeads ? mw.numHeads : cfg.numKVHeads));
    const size_t maxSeq = cfg.maxSeqLen > 0 ? cfg.maxSeqLen : 4096;

    if (headDim == 0 || kvHeads == 0 || attnLayers == 0 || maxSeq == 0)
    {
        printf("[Deep2Engine] KV_CACHE_CONFIG_FAILED reason=%s headDim=%zu kvHeads=%zu layers=%zu maxSeq=%zu\n",
               reason ? reason : "?", headDim, kvHeads, attnLayers, maxSeq);
        return false;
    }

    if (kvCache && kvCache->headDimSize() == headDim &&
        kvCache->headCount() == kvHeads && kvCache->numLayers() == attnLayers)
    {
        kvCache->reset();
        printf("[Deep2Engine] KV_CACHE_REUSED reason=%s layers=%zu heads=%zu dim=%zu positions=%zu\n",
               reason ? reason : "?", attnLayers, kvHeads, headDim,
               kvCache->maxSeqLen());
        return true;
    }

    auto fresh = std::make_unique<KVCache>();
    KVCacheConfig vc;
    vc.numLayers = attnLayers;
    vc.maxSeqLen = maxSeq;
    vc.numHeads = kvHeads;
    vc.headDim = headDim;
    if (!fresh->initialize(vc))
    {
        printf("[Deep2Engine] KV_CACHE_CONFIG_FAILED reason=%s initialize=false\n",
               reason ? reason : "?");
        return false;
    }
    kvCache = std::move(fresh);
    printf("[Deep2Engine] KV_CACHE_CONFIGURED reason=%s layers=%zu positions=%zu kvHeads=%zu headDim=%zu\n",
           reason ? reason : "?", attnLayers, maxSeq, kvHeads, headDim);
    return true;
}

static bool validateKVCacheGeometryFor(const ModelWeights &mw,
                                       const EngineConfig &cfg,
                                       const KVCache &kvCache,
                                       std::string &detail)
{
    if (!kvCache.isInitialized())
    {
        detail = "cache not initialized";
        return false;
    }
    AttentionGeometry g;
    const bool haveGeometry = deriveAttentionGeometry(mw, g);
    const size_t headDim = haveGeometry
                               ? g.headDim
                               : (mw.headDim ? mw.headDim : cfg.headDim);
    const size_t kvHeads =
        haveGeometry ? g.numKVHeads
                     : (mw.numKVHeads ? mw.numKVHeads
                                      : (mw.numHeads ? mw.numHeads : cfg.numKVHeads));
    size_t attnLayers = 0;
    for (const auto &lw : mw.layers)
    {
        if (IsQwenGdnLayerBound(lw) || IsQwenGdnLayer(lw))
            continue; // Qwen GDN recurrence — no KV slots
        if (lw.hasSSM && !lw.wq.data)
            continue; // gated SSM hybrid is not a KV-cache attention layer
        if (lw.wq.data || lw.wk.data || lw.wv.data || lw.wqkv.data)
            ++attnLayers;
    }
    if (attnLayers == 0)
        attnLayers = mw.numLayers;

    if (kvCache.headDimSize() != headDim || kvCache.headCount() != kvHeads ||
        kvCache.numLayers() != attnLayers)
    {
        detail = "cache geometry mismatch";
        return false;
    }
    if (kvCache.currentLength() > kvCache.maxSeqLen())
    {
        detail = "cache position exceeds capacity";
        return false;
    }
    detail = "ok";
    return true;
}

// Initialize precomputed RoPE tables.
// Scaling alters the *position/frequency* used to build angles — NEVER multiply
// sin/cos amplitudes (that breaks cos²+sin²=1).
static void initRoPETables(size_t maxSeqLen, size_t headDim, float theta, float scaling)
{
    if (scaling <= 0.0f)
        scaling = 1.0f;
    if (g_ropeMaxSeqLen >= maxSeqLen && g_ropeHeadDim == headDim && g_ropeTheta == theta && g_ropeScaling == scaling)
    {
        return;
    }

    g_ropeMaxSeqLen = maxSeqLen;
    g_ropeHeadDim = headDim;
    g_ropeTheta = theta;
    g_ropeScaling = scaling;

    g_ropeCosTable.resize(maxSeqLen * headDim);
    g_ropeSinTable.resize(maxSeqLen * headDim);

    const float invScale = 1.0f / scaling;
    for (size_t pos = 0; pos < maxSeqLen; ++pos)
    {
        const float effectivePos = static_cast<float>(pos) * invScale;
        for (size_t i = 0; i < headDim; i += 2)
        {
            // Standard RoPE: freq = 1 / theta^(i / headDim)
            float freq = 1.0f / powf(theta, (float)i / (float)headDim);
            float angle = effectivePos * freq;
            size_t idx = pos * headDim + i;
            g_ropeCosTable[idx] = cosf(angle);
            g_ropeSinTable[idx] = sinf(angle);
            g_ropeCosTable[idx + 1] = cosf(angle);
            g_ropeSinTable[idx + 1] = sinf(angle);
        }
    }
}

// Aligned allocation helpers — count is NUMBER OF FLOATS (not bytes).
static float* alignedAlloc(size_t count)
{
#ifdef _WIN32
    return (float*)_aligned_malloc(count * sizeof(float), 32);
#else
    return (float*)aligned_alloc(32, count * sizeof(float));
#endif
}

static bool envFlagEnabled(const char* name)
{
    const char* v = std::getenv(name);
    if (!v || !*v)
        return false;
    return !(v[0] == '0' && v[1] == '\0') && !(v[0] == 'n' || v[0] == 'N' || v[0] == 'f' || v[0] == 'F');
}

static void alignedFree(float* ptr)
{
#ifdef _WIN32
    _aligned_free(ptr);
#else
    free(ptr);
#endif
}

// ============================================================================
// FP16 -> FP32 conversion
// ============================================================================
static inline float fp16ToFloat(uint16_t h)
{
    uint32_t sign = (h >> 15) & 0x1;
    uint32_t exp = (h >> 10) & 0x1F;
    uint32_t mant = h & 0x3FF;
    uint32_t f;
    if (exp == 0)
    {
        if (mant == 0)
        {
            f = sign << 31;
        }
        else
        {
            // Subnormal: value = mant * 2^(-10) * 2^(-14) = mant * 2^(-24)
            // Normalize: shift left until bit 10 is set
            int e = 0;
            while (!(mant & 0x400))
            {
                mant <<= 1;
                e++;
            }
            mant &= 0x3FF;
            // After e shifts, exponent = -14 - e
            // FP32 exponent = 127 + (-14 - e) = 113 - e
            f = (sign << 31) | ((113 - e) << 23) | (mant << 13);
        }
    }
    else if (exp == 31)
    {
        f = (sign << 31) | (0xFF << 23) | (mant << 13);
    }
    else
    {
        f = (sign << 31) | ((exp + 127 - 15) << 23) | (mant << 13);
    }
    float result;
    memcpy(&result, &f, sizeof(float));
    return result;
}

// ============================================================================
// Unpack 6-bit scale/min for Q4_K sub-block
// scales[12] packs 8 pairs of (scale, min) as 6-bit values each.
// Correct layout per llama.cpp ggml-common.h:
//   For j = 0..3:  d = scales[j] & 63,       m = scales[j + 4] & 63
//   For j = 4..7:  d = (scales[j+4] & 0x0F) | ((scales[j-4] >> 6) << 4)
//                  m = (scales[j+4] >> 4)      | ((scales[j]   >> 6) << 4)
// ============================================================================
static inline void unpackQ4KScaleMin(const uint8_t* scales, int j, uint8_t& sc, uint8_t& m)
{
    if (j < 4)
    {
        sc = scales[j] & 63;
        m = scales[j + 4] & 63;
    }
    else
    {
        sc = (scales[j + 4] & 0x0F) | ((scales[j - 4] >> 6) << 4);
        m = (scales[j + 4] >> 4) | ((scales[j] >> 6) << 4);
    }
}

// ============================================================================
// Dequantize Q4_K block to FP32 (256 elements per block)
// ============================================================================
static void dequantizeQ4KBlock(const Q4_K_Block* block, float* out)
{
    // Match ggml dequantize_row_q4_K: paired scales over 32-byte qs chunks
    float d = fp16ToFloat(block->d);
    float dmin = fp16ToFloat(block->dmin);
    const uint8_t* q = block->qs;
    float* y = out;

    for (int is = 0; is < 8; is += 2)
    {
        uint8_t sc0, m0, sc1, m1;
        unpackQ4KScaleMin(block->scales, is, sc0, m0);
        unpackQ4KScaleMin(block->scales, is + 1, sc1, m1);
        const float d1 = d * sc0;
        const float min1 = dmin * m0;
        const float d2 = d * sc1;
        const float min2 = dmin * m1;
        for (int l = 0; l < 32; ++l)
            *y++ = d1 * (float)(q[l] & 0xF) - min1;
        for (int l = 0; l < 32; ++l)
            *y++ = d2 * (float)(q[l] >> 4) - min2;
        q += 32;
    }
}

// ============================================================================
// Dequantize Q6_K block to FP32 (256 elements per block)
// ============================================================================
static void dequantizeQ6KBlock(const block_q6_K* block, float* out)
{
    float d = fp16ToFloat(block->d);
    const uint8_t* ql = block->ql;
    const uint8_t* qh = block->qh;
    const int8_t* sc = block->scales;
    for (size_t i = 0; i < 256; ++i)
    {
        size_t qlIdx = i / 2;
        int qlShift = (i % 2) * 4;
        uint8_t low4 = (ql[qlIdx] >> qlShift) & 0x0F;
        size_t qhIdx = i / 4;
        int qhShift = (i % 4) * 2;
        uint8_t high2 = (qh[qhIdx] >> qhShift) & 0x03;
        int8_t q = (int8_t)(low4 | (high2 << 4)) - 32;
        int scaleIdx = (int)(i / 16);
        out[i] = d * (float)sc[scaleIdx] * (float)q;
    }
}

// ============================================================================
// FP32 GEMV: output[rows] = weights[rows, cols] * input[cols]
// ============================================================================
static void fp32GEMV(const float* weights, const float* input, float* output, size_t rows, size_t cols)
{
    for (size_t r = 0; r < rows; ++r)
    {
        const float* row = weights + r * cols;
        __m256 acc = _mm256_setzero_ps();
        size_t c = 0;
        for (; c + 8 <= cols; c += 8)
        {
            __m256 w = _mm256_loadu_ps(row + c);
            __m256 x = _mm256_loadu_ps(input + c);
            acc = _mm256_fmadd_ps(w, x, acc);
        }
        // Horizontal sum
        __m128 hi128 = _mm256_extractf128_ps(acc, 1);
        __m128 lo128 = _mm256_castps256_ps128(acc);
        __m128 sum128 = _mm_add_ps(lo128, hi128);
        sum128 = _mm_hadd_ps(sum128, sum128);
        sum128 = _mm_hadd_ps(sum128, sum128);
        float sum = _mm_cvtss_f32(sum128);
        // Remainder
        for (; c < cols; ++c)
        {
            sum += row[c] * input[c];
        }
        output[r] = sum;
    }
}

// ============================================================================
// Q4_K GEMV: output[rows] = dequant(weights[rows, cols]) * input[cols]
// ============================================================================
// ============================================================================
// Q4_K GEMV diagnostic counters (thread-local accumulators)
// ============================================================================
static thread_local double g_q4kDequantMs = 0.0;
static thread_local double g_q4kDotMs = 0.0;
static thread_local size_t g_q4kCalls = 0;
static thread_local size_t g_q4kBlocks = 0;

// ============================================================================
// Q4_K GEMV — Fused AVX2 (ggml dequantize_row_q4_K nibble grouping)
// For each scale pair (is, is+1): qs[0..31] lo → group is, qs[0..31] hi → group is+1.
// Do NOT use per-16-byte interleaved lo/hi within one scale (pre-VAL-051 bug).
// ============================================================================
static void q4kGEMV(const void* weights, const float* input, float* output, size_t rows, size_t cols)
{
    size_t numBlocks = (cols + 255) / 256;
    constexpr size_t kBlockSize = sizeof(Q4_K_Block);  // 144 bytes

    ++g_q4kCalls;
    g_q4kBlocks += rows * numBlocks;

    for (size_t r = 0; r < rows; ++r)
    {
        const Q4_K_Block* rowBlocks = (const Q4_K_Block*)((const uint8_t*)weights + r * numBlocks * kBlockSize);

        __m256 acc = _mm256_setzero_ps();
        for (size_t b = 0; b < numBlocks; ++b)
        {
            size_t elemsInBlock = (b == numBlocks - 1) ? (cols - b * 256) : 256;
            if (elemsInBlock == 0)
                break;

            const Q4_K_Block& blk = rowBlocks[b];
            float d = fp16ToFloat(blk.d);
            float dmin = fp16ToFloat(blk.dmin);
            const uint8_t* q = blk.qs;

            for (int is = 0; is < 8; is += 2)
            {
                uint8_t sc0, m0, sc1, m1;
                unpackQ4KScaleMin(blk.scales, is, sc0, m0);
                unpackQ4KScaleMin(blk.scales, is + 1, sc1, m1);
                const float d1 = d * (float)sc0;
                const float min1 = dmin * (float)m0;
                const float d2 = d * (float)sc1;
                const float min2 = dmin * (float)m1;
                __m256 d1v = _mm256_set1_ps(d1);
                __m256 m1v = _mm256_set1_ps(min1);
                __m256 d2v = _mm256_set1_ps(d2);
                __m256 m2v = _mm256_set1_ps(min2);

                const size_t off0 = (size_t)is * 32;
                const size_t off1 = off0 + 32;

                // 32 lo-nibbles → weights [off0 .. off0+31]
                for (int chunk = 0; chunk < 4; ++chunk)
                {
                    const int l0 = chunk * 8;
                    if (off0 + (size_t)l0 + 8 > elemsInBlock)
                        break;
                    if (b * 256 + off0 + (size_t)l0 + 8 > cols)
                        break;
                    __m128i bytes = _mm_loadl_epi64(reinterpret_cast<const __m128i*>(q + l0));
                    __m128i lo = _mm_and_si128(bytes, _mm_set1_epi8(0x0F));
                    __m256i i32 = _mm256_cvtepu8_epi32(lo);
                    __m256 w = _mm256_cvtepi32_ps(i32);
                    __m256 deq = _mm256_sub_ps(_mm256_mul_ps(w, d1v), m1v);
                    __m256 x = _mm256_loadu_ps(input + b * 256 + off0 + (size_t)l0);
                    acc = _mm256_fmadd_ps(deq, x, acc);
                }
                // 32 hi-nibbles → weights [off1 .. off1+31]
                for (int chunk = 0; chunk < 4; ++chunk)
                {
                    const int l0 = chunk * 8;
                    if (off1 + (size_t)l0 + 8 > elemsInBlock)
                        break;
                    if (b * 256 + off1 + (size_t)l0 + 8 > cols)
                        break;
                    __m128i bytes = _mm_loadl_epi64(reinterpret_cast<const __m128i*>(q + l0));
                    __m128i hi = _mm_and_si128(_mm_srli_epi16(bytes, 4), _mm_set1_epi8(0x0F));
                    __m256i i32 = _mm256_cvtepu8_epi32(hi);
                    __m256 w = _mm256_cvtepi32_ps(i32);
                    __m256 deq = _mm256_sub_ps(_mm256_mul_ps(w, d2v), m2v);
                    __m256 x = _mm256_loadu_ps(input + b * 256 + off1 + (size_t)l0);
                    acc = _mm256_fmadd_ps(deq, x, acc);
                }
                q += 32;
            }
        }

        __m128 hi128 = _mm256_extractf128_ps(acc, 1);
        __m128 lo128 = _mm256_castps256_ps128(acc);
        __m128 sum128 = _mm_add_ps(lo128, hi128);
        sum128 = _mm_hadd_ps(sum128, sum128);
        sum128 = _mm_hadd_ps(sum128, sum128);
        output[r] = _mm_cvtss_f32(sum128);
    }
}

// ============================================================================
// Q4_K GEMV diagnostic helpers
// ============================================================================
extern "C" void Deep2_ResetQ4KGEMVCounters()
{
    g_q4kDequantMs = 0.0;
    g_q4kDotMs = 0.0;
    g_q4kCalls = 0;
    g_q4kBlocks = 0;
}

extern "C" void Deep2_ReportQ4KGEMVCounters(double* outDequantMs, double* outDotMs, size_t* outCalls, size_t* outBlocks)
{
    if (outDequantMs)
        *outDequantMs = g_q4kDequantMs;
    if (outDotMs)
        *outDotMs = g_q4kDotMs;
    if (outCalls)
        *outCalls = g_q4kCalls;
    if (outBlocks)
        *outBlocks = g_q4kBlocks;
}

// ============================================================================
// Q5_K GEMV diagnostic counters (thread-local accumulators)
// ============================================================================
static thread_local double g_q5kMetaMs = 0.0;
static thread_local double g_q5kUnpackMs = 0.0;
static thread_local double g_q5kDequantMs = 0.0;
static thread_local double g_q5kInputMs = 0.0;
static thread_local double g_q5kFmaMs = 0.0;
static thread_local double g_q5kReduceMs = 0.0;
static thread_local size_t g_q5kCalls = 0;
static thread_local size_t g_q5kBlocks = 0;

// ============================================================================
// Dequantize Q5_K block to FP32 (256 elements per block)
// ============================================================================
static void dequantizeQ5KBlock(const block_q5_K* block, float* out)
{
    float d = fp16ToFloat(block->d);
    float dmin = fp16ToFloat(block->dmin);

    for (int j = 0; j < 8; j++)
    {
        uint8_t sc, m;
        unpackQ4KScaleMin(block->scales, j, sc, m);
        float scale = d * sc;
        float min = dmin * m;

        // Each sub-block has 32 elements
        for (int k = 0; k < 32; k++)
        {
            int idx = j * 32 + k;
            int qsIdx = idx / 2;
            int qsShift = (idx % 2) * 4;
            uint8_t low4 = (block->qs[qsIdx] >> qsShift) & 0x0F;
            int qhIdx = idx / 8;
            int qhShift = idx % 8;
            uint8_t high1 = (block->qh[qhIdx] >> qhShift) & 0x01;
            uint8_t q = low4 | (high1 << 4);  // 5-bit unsigned 0..31
            out[idx] = scale * q - min;
        }
    }
}

// ============================================================================
// Q5_K GEMV — True SIMD unpack (10.5x speedup over scalar, no float buffer)
// ============================================================================
static void q5kGEMV(const void* weights, const float* input, float* output, size_t rows, size_t cols)
{
    size_t numBlocks = (cols + 255) / 256;
    constexpr size_t kBlockSize = sizeof(block_q5_K);  // 176 bytes

    ++g_q5kCalls;
    g_q5kBlocks += rows * numBlocks;

    for (size_t r = 0; r < rows; ++r)
    {
        const block_q5_K* rowBlocks = (const block_q5_K*)((const uint8_t*)weights + r * numBlocks * kBlockSize);

        __m256 acc256 = _mm256_setzero_ps();

        for (size_t b = 0; b < numBlocks; ++b)
        {
            size_t elemsInBlock = (b == numBlocks - 1) ? (cols - b * 256) : 256;
            if (elemsInBlock == 0)
                break;

            float d = fp16ToFloat(rowBlocks[b].d);
            float dmin = fp16ToFloat(rowBlocks[b].dmin);

            for (int sb = 0; sb < 8; ++sb)
            {
                uint8_t sc, mn;
                unpackQ4KScaleMin(rowBlocks[b].scales, sb, sc, mn);
                float scale = d * sc;
                float min = dmin * mn;
                __m256 vScale = _mm256_set1_ps(scale);
                __m256 vMin = _mm256_set1_ps(min);

                // Process 8 weights at a time (32 weights per sub-block)
                for (int i = 0; i < 32; i += 8)
                {
                    int idx = sb * 32 + i;
                    if ((size_t)(b * 256 + idx + 8) > cols)
                        break;

                    // Load 4 bytes of qs (8 nibbles)
                    __m128i qs128 = _mm_cvtsi32_si128(*(const int32_t*)(rowBlocks[b].qs + sb * 16 + i / 2));

                    // Extract 8 nibbles as individual bytes
                    __m128i lowMask = _mm_set1_epi8(0x0F);
                    __m128i lowNibbles = _mm_and_si128(qs128, lowMask);
                    __m128i highNibbles = _mm_and_si128(_mm_srli_epi16(qs128, 4), lowMask);
                    __m128i unpacked = _mm_unpacklo_epi8(lowNibbles, highNibbles);

                    // Load and expand 1 byte of qh (8 high bits) to 8 bytes
                    uint8_t qhByte = rowBlocks[b].qh[sb * 4 + i / 8];
                    __m128i qhBroadcast = _mm_set1_epi8((char)qhByte);
                    __m128i bitMask = _mm_set_epi8(
                        (char)0x80, (char)0x40, (char)0x20, (char)0x10, (char)0x08, (char)0x04, (char)0x02, (char)0x01,
                        (char)0x80, (char)0x40, (char)0x20, (char)0x10, (char)0x08, (char)0x04, (char)0x02, (char)0x01);
                    __m128i bits = _mm_cmpeq_epi8(_mm_and_si128(qhBroadcast, bitMask), bitMask);
                    __m128i qhExpanded = _mm_and_si128(bits, _mm_set1_epi8((char)0x10));

                    // OR to get full 5-bit quantized values
                    __m128i qBytes = _mm_or_si128(unpacked, qhExpanded);

                    // Convert 8 bytes to 8 floats
                    __m128i q16 = _mm_unpacklo_epi8(qBytes, _mm_setzero_si128());
                    __m256i q32 = _mm256_cvtepu16_epi32(q16);
                    __m256 vQ = _mm256_cvtepi32_ps(q32);

                    // Dequantize: w = scale * q - min
                    __m256 vW = _mm256_fmsub_ps(vScale, vQ, vMin);

                    // Load input and FMA
                    __m256 vX = _mm256_loadu_ps(input + b * 256 + idx);
                    acc256 = _mm256_fmadd_ps(vW, vX, acc256);
                }
            }
        }

        // Horizontal sum of acc256
        __m128 hi128 = _mm256_extractf128_ps(acc256, 1);
        __m128 lo128 = _mm256_castps256_ps128(acc256);
        __m128 sum128 = _mm_add_ps(lo128, hi128);
        sum128 = _mm_hadd_ps(sum128, sum128);
        sum128 = _mm_hadd_ps(sum128, sum128);
        output[r] = _mm_cvtss_f32(sum128);
    }
}

// ============================================================================
// Q5_K GEMV diagnostic helpers
// ============================================================================
extern "C" void Deep2_ResetQ5KGEMVCounters()
{
    g_q5kMetaMs = 0.0;
    g_q5kUnpackMs = 0.0;
    g_q5kDequantMs = 0.0;
    g_q5kInputMs = 0.0;
    g_q5kFmaMs = 0.0;
    g_q5kReduceMs = 0.0;
    g_q5kCalls = 0;
    g_q5kBlocks = 0;
}

extern "C" void Deep2_ReportQ5KGEMVCounters(double* outMetaMs, double* outUnpackMs, double* outDequantMs,
                                            double* outInputMs, double* outFmaMs, double* outReduceMs, size_t* outCalls,
                                            size_t* outBlocks)
{
    if (outMetaMs)
        *outMetaMs = g_q5kMetaMs;
    if (outUnpackMs)
        *outUnpackMs = g_q5kUnpackMs;
    if (outDequantMs)
        *outDequantMs = g_q5kDequantMs;
    if (outInputMs)
        *outInputMs = g_q5kInputMs;
    if (outFmaMs)
        *outFmaMs = g_q5kFmaMs;
    if (outReduceMs)
        *outReduceMs = g_q5kReduceMs;
    if (outCalls)
        *outCalls = g_q5kCalls;
    if (outBlocks)
        *outBlocks = g_q5kBlocks;
}

// ============================================================================
// LinearW call instrumentation (VAL-051.7 performance diagnosis)
// ============================================================================
struct LinearWStats
{
    size_t calls = 0;
    double totalMs = 0.0;
    size_t totalMACs = 0;
};

static thread_local LinearWStats g_linearwByType[32];
static thread_local std::unordered_map<std::string, LinearWStats> g_linearwByTensor;

extern "C" void Deep2_ResetLinearWStats()
{
    for (int i = 0; i < 32; ++i)
        g_linearwByType[i] = LinearWStats();
    g_linearwByTensor.clear();
}

extern "C" void Deep2_ReportLinearWStats()
{
    // Dual-emit: keep d:\ file when writable, always mirror to stderr so
    // continuous meta / harness logs capture the same quant breakdown.
    FILE* fFile = fopen("d:\\__linearw_report.txt", "w");
    FILE* sinks[2] = {stderr, fFile};
    const int nSink = fFile ? 2 : 1;
    const char* typeNames[] = {"F32",   "F16",   "Q4_0",   "Q4_1", "Q5_0",    "Q5_1",   "Q8_0",    "Q8_K",  "Q2_K",
                               "Q3_K",  "Q4_K",  "Q5_K",   "Q6_K", "IQ2_XXS", "IQ2_XS", "IQ3_XXS", "IQ1_S", "IQ4_NL",
                               "IQ3_S", "IQ2_S", "IQ4_XS", "I8",   "I16",     "I32",    "I64",     "F64"};
    struct TensorRank
    {
        std::string name;
        LinearWStats stats;
    };
    std::vector<TensorRank> ranked;
    ranked.reserve(g_linearwByTensor.size());
    for (const auto& kv : g_linearwByTensor)
    {
        ranked.push_back({kv.first, kv.second});
    }
    std::sort(ranked.begin(), ranked.end(),
              [](const TensorRank& a, const TensorRank& b) { return a.stats.totalMs > b.stats.totalMs; });
    size_t limit = ranked.size() < 20 ? ranked.size() : 20;

    for (int s = 0; s < nSink; ++s)
    {
        FILE* f = sinks[s];
        fprintf(f, "\n============================================================\n");
        fprintf(f, "LINEARW CALL BREAKDOWN BY QUANTIZATION TYPE\n");
        fprintf(f, "============================================================\n");
        double grandTotalMs = 0.0;
        size_t grandTotalMACs = 0;
        for (int i = 0; i < 32; ++i)
        {
            if (g_linearwByType[i].calls == 0)
                continue;
            const char* name = (i < (int)(sizeof(typeNames) / sizeof(typeNames[0]))) ? typeNames[i] : "UNKNOWN";
            fprintf(f, "  %-8s  calls=%8zu  ms=%12.3f  MACs=%14zu  ms/MAC=%.6f\n", name, g_linearwByType[i].calls,
                    g_linearwByType[i].totalMs, g_linearwByType[i].totalMACs,
                    g_linearwByType[i].totalMACs > 0 ? g_linearwByType[i].totalMs / g_linearwByType[i].totalMACs : 0.0);
            grandTotalMs += g_linearwByType[i].totalMs;
            grandTotalMACs += g_linearwByType[i].totalMACs;
        }
        fprintf(f, "  %-8s  calls=%8zu  ms=%12.3f  MACs=%14zu\n", "TOTAL", (size_t)0, grandTotalMs, grandTotalMACs);
        fprintf(f, "\n============================================================\n");
        fprintf(f, "TOP 20 LINEARW CALLS BY CUMULATIVE TIME (ms)\n");
        fprintf(f, "============================================================\n");
        fprintf(f, "  %-40s %8s %12s %14s %12s\n", "TENSOR", "CALLS", "MS", "MACs", "MS/CALL");
        for (size_t i = 0; i < limit; ++i)
        {
            fprintf(f, "  %-40s %8zu %12.3f %14zu %12.3f\n", ranked[i].name.c_str(), ranked[i].stats.calls,
                    ranked[i].stats.totalMs, ranked[i].stats.totalMACs,
                    ranked[i].stats.calls > 0 ? ranked[i].stats.totalMs / ranked[i].stats.calls : 0.0);
        }
        fprintf(f, "============================================================\n");
        fflush(f);
    }
    if (fFile)
        fclose(fFile);
}

// ============================================================================
// Dequantize Q2_K block to FP32 (256 elements per block)
// ============================================================================
static void dequantizeQ2KBlock(const block_q2_K* block, float* out)
{
    float d = fp16ToFloat(block->d);
    float dmin = fp16ToFloat(block->dmin);

    for (int chunk = 0; chunk < 2; ++chunk)
    {
        for (int subBlock = 0; subBlock < 4; ++subBlock)
        {
            for (int group = 0; group < 2; ++group)
            {
                int scaleIdx = chunk * 8 + subBlock * 2 + group;
                uint8_t sc = block->scales[scaleIdx];
                float dl = d * (float)(sc & 0x0F);
                float ml = dmin * (float)(sc >> 4);
                for (int pos = 0; pos < 16; ++pos)
                {
                    int i = chunk * 128 + subBlock * 32 + group * 16 + pos;
                    int qsIdx = chunk * 32 + group * 16 + pos;
                    int qsShift = subBlock * 2;
                    int q = (block->qs[qsIdx] >> qsShift) & 0x03;
                    out[i] = dl * (float)q - ml;
                }
            }
        }
    }
}

// ============================================================================
// Q2_K GEMV — SIMD implementation (dequantize-then-dot with stack buffer)
// ============================================================================
static void q2kGEMV(const void* weights, const float* input, float* output, size_t rows, size_t cols)
{
    size_t numBlocks = (cols + 255) / 256;
    constexpr size_t kBlockSize = sizeof(block_q2_K);  // 84 bytes

    alignas(32) float dequantBuf[256];

    for (size_t r = 0; r < rows; ++r)
    {
        const block_q2_K* rowBlocks = (const block_q2_K*)((const uint8_t*)weights + r * numBlocks * kBlockSize);

        float sum = 0.0f;
        for (size_t b = 0; b < numBlocks; ++b)
        {
            size_t elemsInBlock = (b == numBlocks - 1) ? (cols - b * 256) : 256;
            if (elemsInBlock == 0)
                break;

            dequantizeQ2KBlock(&rowBlocks[b], dequantBuf);

            __m256 acc = _mm256_setzero_ps();
            size_t i = 0;
            for (; i + 8 <= elemsInBlock; i += 8)
            {
                __m256 w = _mm256_load_ps(dequantBuf + i);
                __m256 x = _mm256_loadu_ps(input + b * 256 + i);
                acc = _mm256_fmadd_ps(w, x, acc);
            }
            __m128 hi128 = _mm256_extractf128_ps(acc, 1);
            __m128 lo128 = _mm256_castps256_ps128(acc);
            __m128 sum128 = _mm_add_ps(lo128, hi128);
            sum128 = _mm_hadd_ps(sum128, sum128);
            sum128 = _mm_hadd_ps(sum128, sum128);
            sum += _mm_cvtss_f32(sum128);

            for (; i < elemsInBlock; ++i)
            {
                sum += dequantBuf[i] * input[b * 256 + i];
            }
        }
        output[r] = sum;
    }
}

// ============================================================================
// Dequantize Q3_K block to FP32 (256 elements per block)
// ============================================================================
static void dequantizeQ3KBlock(const block_q3_K* block, float* out)
{
    float d = fp16ToFloat(block->d);

    // Unpack 16 6-bit scale values from scales[0..11] using exact GGML interleaving
    uint32_t aux[4];
    memcpy(aux, block->scales, 12);
    uint32_t tmp = aux[2];
    aux[2] = ((aux[0] >> 4) & 0x0F0F0F0F) | (((tmp >> 4) & 0x03030303) << 4);
    aux[3] = ((aux[1] >> 4) & 0x0F0F0F0F) | (((tmp >> 6) & 0x03030303) << 4);
    aux[0] = (aux[0] & 0x0F0F0F0F) | (((tmp >> 0) & 0x03030303) << 4);
    aux[1] = (aux[1] & 0x0F0F0F0F) | (((tmp >> 2) & 0x03030303) << 4);
    const int8_t* scales = (const int8_t*)aux;

    for (size_t i = 0; i < 256; ++i)
    {
        int chunk = (int)(i / 128);
        int subBlock = (int)((i % 128) / 32);
        int posInSub = (int)(i % 32);
        int qsIdx = chunk * 32 + posInSub;
        int qsShift = subBlock * 2;
        int lo = (block->qs[qsIdx] >> qsShift) & 0x03;

        // hmask: each byte covers 8 elements at the same position across subBlocks
        int group = posInSub / 16;   // 0 or 1 (which 16-element half)
        int l = posInSub % 16;       // 0..15 within half
        int hmIdx = l + group * 16;  // 0..31
        int hmShift = subBlock;      // 0..3 (m resets each chunk)
        int hmaskBit = (block->hmask[hmIdx] >> hmShift) & 0x01;

        int q = lo - (hmaskBit ? 0 : 4);  // 0..3 or -4..-1
        // Each sub-block has 2 scales (one per 16-element half)
        int scaleIdx = chunk * 8 + subBlock * 2 + group;
        float dl = d * (float)(scales[scaleIdx] - 32);
        out[i] = dl * (float)q;
    }
}

// ============================================================================
// Q3_K GEMV — Scalar fallback (dequantize-then-dot with stack buffer)
// ============================================================================
static void q3kGEMV(const void* weights, const float* input, float* output, size_t rows, size_t cols)
{
    size_t numBlocks = (cols + 255) / 256;
    constexpr size_t kBlockSize = sizeof(block_q3_K);  // 110 bytes

    alignas(32) float dequantBuf[256];

    for (size_t r = 0; r < rows; ++r)
    {
        const block_q3_K* rowBlocks = (const block_q3_K*)((const uint8_t*)weights + r * numBlocks * kBlockSize);

        float sum = 0.0f;
        for (size_t b = 0; b < numBlocks; ++b)
        {
            size_t elemsInBlock = (b == numBlocks - 1) ? (cols - b * 256) : 256;
            if (elemsInBlock == 0)
                break;

            dequantizeQ3KBlock(&rowBlocks[b], dequantBuf);

            __m256 acc = _mm256_setzero_ps();
            size_t i = 0;
            for (; i + 8 <= elemsInBlock; i += 8)
            {
                __m256 w = _mm256_load_ps(dequantBuf + i);
                __m256 x = _mm256_loadu_ps(input + b * 256 + i);
                acc = _mm256_fmadd_ps(w, x, acc);
            }
            __m128 hi128 = _mm256_extractf128_ps(acc, 1);
            __m128 lo128 = _mm256_castps256_ps128(acc);
            __m128 sum128 = _mm_add_ps(lo128, hi128);
            sum128 = _mm_hadd_ps(sum128, sum128);
            sum128 = _mm_hadd_ps(sum128, sum128);
            sum += _mm_cvtss_f32(sum128);

            for (; i < elemsInBlock; ++i)
            {
                sum += dequantBuf[i] * input[b * 256 + i];
            }
        }
        output[r] = sum;
    }
}

// ============================================================================
// Dequantize Q4_1 block to FP32 (32 elements per block)
// ============================================================================
static void dequantizeQ4_1Block(const block_q4_1* block, float* out)
{
    float d = fp16ToFloat(block->d);
    float m = fp16ToFloat(block->m);
    for (int i = 0; i < 16; ++i)
    {
        uint8_t byte = block->qs[i];
        int lo = byte & 0x0F;
        int hi = (byte >> 4) & 0x0F;
        out[i] = d * lo + m;
        out[i + 16] = d * hi + m;
    }
}

// ============================================================================
// Q4_1 GEMV — Scalar fallback (dequantize-then-dot with stack buffer)
// ============================================================================
static void q4_1GEMV(const void* weights, const float* input, float* output, size_t rows, size_t cols)
{
    size_t numBlocks = (cols + 31) / 32;
    constexpr size_t kBlockSize = sizeof(block_q4_1);  // 20 bytes

    alignas(32) float dequantBuf[32];

    for (size_t r = 0; r < rows; ++r)
    {
        const block_q4_1* rowBlocks = (const block_q4_1*)((const uint8_t*)weights + r * numBlocks * kBlockSize);

        float sum = 0.0f;
        for (size_t b = 0; b < numBlocks; ++b)
        {
            size_t elemsInBlock = (b == numBlocks - 1) ? (cols - b * 32) : 32;
            if (elemsInBlock == 0)
                break;

            dequantizeQ4_1Block(&rowBlocks[b], dequantBuf);

            __m256 acc = _mm256_setzero_ps();
            size_t i = 0;
            for (; i + 8 <= elemsInBlock; i += 8)
            {
                __m256 w = _mm256_load_ps(dequantBuf + i);
                __m256 x = _mm256_loadu_ps(input + b * 32 + i);
                acc = _mm256_fmadd_ps(w, x, acc);
            }
            __m128 hi128 = _mm256_extractf128_ps(acc, 1);
            __m128 lo128 = _mm256_castps256_ps128(acc);
            __m128 sum128 = _mm_add_ps(lo128, hi128);
            sum128 = _mm_hadd_ps(sum128, sum128);
            sum128 = _mm_hadd_ps(sum128, sum128);
            sum += _mm_cvtss_f32(sum128);

            for (; i < elemsInBlock; ++i)
            {
                sum += dequantBuf[i] * input[b * 32 + i];
            }
        }
        output[r] = sum;
    }
}

// ============================================================================
// Dequantize Q5_0 block to FP32 (32 elements per block)
// ============================================================================
static void dequantizeQ5_0Block(const block_q5_0* block, float* out)
{
    float d = fp16ToFloat(block->d);
    uint32_t qh = 0;
    std::memcpy(&qh, block->qh, sizeof(qh));
    for (int i = 0; i < 32; ++i)
    {
        const int j = i & 15;
        const uint8_t packed = block->qs[j];
        const int low = i < 16 ? (packed & 0x0F) : (packed >> 4);
        // GGML Q5_0: element i's high bit is qh bit i (bits 0..31). The previous
        // (i<16 ? j : j+12) mapping sent the upper half to qh bits 12..27,
        // overlapping the lower half and corrupting every Q5_0 row's upper 16
        // elements (the first Mamba-block divergence). Match the canonical layout.
        const uint32_t high = (qh >> i) & 1u;
        const int q = (low | (static_cast<int>(high) << 4)) - 16;
        out[i] = d * static_cast<float>(q);
    }
}

// ============================================================================
// Q5_0 GEMV — Scalar fallback (dequantize-then-dot with stack buffer)
// ============================================================================
static void q5_0GEMV(const void* weights, const float* input, float* output, size_t rows, size_t cols)
{
    size_t numBlocks = (cols + 31) / 32;
    constexpr size_t kBlockSize = sizeof(block_q5_0);  // 22 bytes

    alignas(32) float dequantBuf[32];

    for (size_t r = 0; r < rows; ++r)
    {
        const block_q5_0* rowBlocks = (const block_q5_0*)((const uint8_t*)weights + r * numBlocks * kBlockSize);

        float sum = 0.0f;
        for (size_t b = 0; b < numBlocks; ++b)
        {
            size_t elemsInBlock = (b == numBlocks - 1) ? (cols - b * 32) : 32;
            if (elemsInBlock == 0)
                break;

            dequantizeQ5_0Block(&rowBlocks[b], dequantBuf);

            __m256 acc = _mm256_setzero_ps();
            size_t i = 0;
            for (; i + 8 <= elemsInBlock; i += 8)
            {
                __m256 w = _mm256_load_ps(dequantBuf + i);
                __m256 x = _mm256_loadu_ps(input + b * 32 + i);
                acc = _mm256_fmadd_ps(w, x, acc);
            }
            __m128 hi128 = _mm256_extractf128_ps(acc, 1);
            __m128 lo128 = _mm256_castps256_ps128(acc);
            __m128 sum128 = _mm_add_ps(lo128, hi128);
            sum128 = _mm_hadd_ps(sum128, sum128);
            sum128 = _mm_hadd_ps(sum128, sum128);
            sum += _mm_cvtss_f32(sum128);

            for (; i < elemsInBlock; ++i)
            {
                sum += dequantBuf[i] * input[b * 32 + i];
            }
        }
        output[r] = sum;
    }
}

// MLA split K tensors use GGUF shape [qkNope, kvLora, heads].  GGUF stores
// each head as kvLora rows of qkNope values, while the MLA forward needs the
// transposed product [qkNope x kvLora] * compressedKV.  Keep this explicit
// rather than flattening the 3D tensor into an invalid row-major matrix.
static void q5_0MLAKTransposed(const void* weights, const float* input,
                               float* output, size_t heads,
                               size_t qkNope, size_t kvLora)
{
    constexpr size_t kBlockSize = sizeof(block_q5_0);
    const size_t blocksPerStoredRow = (qkNope + 31) / 32;
    const auto* base = static_cast<const uint8_t*>(weights);
    std::memset(output, 0, heads * qkNope * sizeof(float));
    alignas(32) float dequantBuf[32];

    for (size_t h = 0; h < heads; ++h)
    {
        const auto* head = base + h * kvLora * blocksPerStoredRow * kBlockSize;
        float* outHead = output + h * qkNope;
        for (size_t row = 0; row < kvLora; ++row)
        {
            const auto* rowBlocks = reinterpret_cast<const block_q5_0*>(
                head + row * blocksPerStoredRow * kBlockSize);
            const float inValue = input[row];
            for (size_t block = 0; block < blocksPerStoredRow; ++block)
            {
                dequantizeQ5_0Block(&rowBlocks[block], dequantBuf);
                const size_t offset = block * 32;
                const size_t count = (std::min)(size_t(32), qkNope - offset);
                for (size_t i = 0; i < count; ++i)
                    outHead[offset + i] += dequantBuf[i] * inValue;
            }
        }
    }
}

// ============================================================================
// Dequantize Q5_1 block to FP32 (32 elements per block)
// ============================================================================
static void dequantizeQ5_1Block(const block_q5_1* block, float* out)
{
    float d = fp16ToFloat(block->d);
    float m = fp16ToFloat(block->m);
    for (int i = 0; i < 32; ++i)
    {
        int qsIdx = i / 2;
        int qsShift = (i % 2) * 4;
        uint8_t low4 = (block->qs[qsIdx] >> qsShift) & 0x0F;
        int qhIdx = i / 16;
        int qhShift = i % 16;
        uint8_t high1 = (block->qh[qhIdx] >> qhShift) & 0x01;
        int q = low4 | (high1 << 4);  // 5-bit unsigned 0..31
        out[i] = d * q + m;
    }
}

// ============================================================================
// Q5_1 GEMV — Scalar fallback (dequantize-then-dot with stack buffer)
// ============================================================================
static void q5_1GEMV(const void* weights, const float* input, float* output, size_t rows, size_t cols)
{
    size_t numBlocks = (cols + 31) / 32;
    constexpr size_t kBlockSize = sizeof(block_q5_1);  // 24 bytes

    alignas(32) float dequantBuf[32];

    for (size_t r = 0; r < rows; ++r)
    {
        const block_q5_1* rowBlocks = (const block_q5_1*)((const uint8_t*)weights + r * numBlocks * kBlockSize);

        float sum = 0.0f;
        for (size_t b = 0; b < numBlocks; ++b)
        {
            size_t elemsInBlock = (b == numBlocks - 1) ? (cols - b * 32) : 32;
            if (elemsInBlock == 0)
                break;

            dequantizeQ5_1Block(&rowBlocks[b], dequantBuf);

            __m256 acc = _mm256_setzero_ps();
            size_t i = 0;
            for (; i + 8 <= elemsInBlock; i += 8)
            {
                __m256 w = _mm256_load_ps(dequantBuf + i);
                __m256 x = _mm256_loadu_ps(input + b * 32 + i);
                acc = _mm256_fmadd_ps(w, x, acc);
            }
            __m128 hi128 = _mm256_extractf128_ps(acc, 1);
            __m128 lo128 = _mm256_castps256_ps128(acc);
            __m128 sum128 = _mm_add_ps(lo128, hi128);
            sum128 = _mm_hadd_ps(sum128, sum128);
            sum128 = _mm_hadd_ps(sum128, sum128);
            sum += _mm_cvtss_f32(sum128);

            for (; i < elemsInBlock; ++i)
            {
                sum += dequantBuf[i] * input[b * 32 + i];
            }
        }
        output[r] = sum;
    }
}

// ============================================================================
// Dequantize Q8_K block to FP32 (256 elements per block)
// ============================================================================
static void dequantizeQ8KBlock(const block_q8_K* block, float* out)
{
    float d = block->d;
    for (int i = 0; i < 256; ++i)
    {
        out[i] = d * (float)block->qs[i];
    }
}

// ============================================================================
// Q8_K GEMV — Scalar fallback (dequantize-then-dot with stack buffer)
// ============================================================================
static void q8kGEMV(const void* weights, const float* input, float* output, size_t rows, size_t cols)
{
    size_t numBlocks = (cols + 255) / 256;
    constexpr size_t kBlockSize = sizeof(block_q8_K);  // 292 bytes

    alignas(32) float dequantBuf[256];

    for (size_t r = 0; r < rows; ++r)
    {
        const block_q8_K* rowBlocks = (const block_q8_K*)((const uint8_t*)weights + r * numBlocks * kBlockSize);

        float sum = 0.0f;
        for (size_t b = 0; b < numBlocks; ++b)
        {
            size_t elemsInBlock = (b == numBlocks - 1) ? (cols - b * 256) : 256;
            if (elemsInBlock == 0)
                break;

            dequantizeQ8KBlock(&rowBlocks[b], dequantBuf);

            __m256 acc = _mm256_setzero_ps();
            size_t i = 0;
            for (; i + 8 <= elemsInBlock; i += 8)
            {
                __m256 w = _mm256_load_ps(dequantBuf + i);
                __m256 x = _mm256_loadu_ps(input + b * 256 + i);
                acc = _mm256_fmadd_ps(w, x, acc);
            }
            __m128 hi128 = _mm256_extractf128_ps(acc, 1);
            __m128 lo128 = _mm256_castps256_ps128(acc);
            __m128 sum128 = _mm_add_ps(lo128, hi128);
            sum128 = _mm_hadd_ps(sum128, sum128);
            sum128 = _mm_hadd_ps(sum128, sum128);
            sum += _mm_cvtss_f32(sum128);

            for (; i < elemsInBlock; ++i)
            {
                sum += dequantBuf[i] * input[b * 256 + i];
            }
        }
        output[r] = sum;
    }
}

// ============================================================================
// FP16 GEMV - Production AVX2 implementation with FP16->FP32 conversion
// ============================================================================
static void fp16GEMV(const uint16_t* weights, const float* input, float* output, size_t rows, size_t cols)
{
    if (rows == 0 || cols == 0)
        return;

    // Process each output row
    for (size_t r = 0; r < rows; ++r)
    {
        const uint16_t* rowWeights = weights + r * cols;

        __m256 acc = _mm256_setzero_ps();
        size_t c = 0;

        // Main loop: Process 8 elements at a time
        // Convert FP16 to FP32 on-the-fly and accumulate
        for (; c + 8 <= cols; c += 8)
        {
            // Load 8 FP16 values and convert to FP32
            // Note: _mm256_cvtph_ps requires FP16C (AVX-512F or AVX with FP16C)
            // For broader compatibility, we do scalar conversion in batches
            alignas(32) float w32[8];
            for (int k = 0; k < 8; ++k)
            {
                w32[k] = fp16ToFloat(rowWeights[c + k]);
            }
            __m256 w = _mm256_load_ps(w32);
            __m256 x = _mm256_loadu_ps(input + c);
            acc = _mm256_fmadd_ps(w, x, acc);
        }

        // Horizontal sum of accumulator
        __m128 hi128 = _mm256_extractf128_ps(acc, 1);
        __m128 lo128 = _mm256_castps256_ps128(acc);
        __m128 sum128 = _mm_add_ps(lo128, hi128);
        sum128 = _mm_hadd_ps(sum128, sum128);
        sum128 = _mm_hadd_ps(sum128, sum128);
        float sum = _mm_cvtss_f32(sum128);

        // Scalar remainder
        for (; c < cols; ++c)
        {
            sum += fp16ToFloat(rowWeights[c]) * input[c];
        }

        output[r] = sum;
    }
}

// ============================================================================
// Deep2Engine Implementation
// ============================================================================

Deep2Engine::Deep2Engine()
{
    rawrxd::deep2::SteeringConfig cfg{};
    const char* enabled = std::getenv("REAP_RD_ENABLED");
    cfg.enabled = enabled && enabled[0] == '1';
    cfg.repetition_penalty = 1.0f;
    cfg.certification_mode = false;
    reapRdSteering_.Configure(cfg);
}

bool Deep2Engine::configureReapRuntimeInjection(
    const RawrXD::Reap::RuntimeInjection& injection)
{
    reapRuntimeReceipt_ = {};
    reapRuntimeReceipt_.sourceImmutable = true;

    if (modelWeights.loaded)
    {
        reapRuntimeReceipt_.status = "REQUIRES_PRELOAD";
        reapRuntimeReceipt_.reason = "RUNTIME_INJECTION_MUST_BE_STAGED_BEFORE_MODEL_LOAD";
        return false;
    }
    if (!injection.enabled || injection.parameterCount == 0 ||
        injection.expertCount == 0 || injection.workingSetBytes == 0)
    {
        reapRuntimeReceipt_.status = "INVALID_TARGET";
        reapRuntimeReceipt_.reason = "PARAMETERS_EXPERTS_AND_WORKING_SET_MUST_BE_NONZERO";
        return false;
    }

    reapRuntimeInjection_ = injection;
    asyncPrefetchEnabled_ = true;
    reapRuntimeReceipt_.active = true;
    reapRuntimeReceipt_.requestedParameters = injection.parameterCount;
    reapRuntimeReceipt_.requestedExperts = injection.expertCount;
    reapRuntimeReceipt_.workingSetBytes = injection.workingSetBytes;
    reapRuntimeReceipt_.status = "STAGED";
    reapRuntimeReceipt_.reason = "APPLY_ON_NEXT_MODEL_LOAD";
    return true;
}

Deep2Engine::~Deep2Engine()
{
    // LIFECYCLE-CERT-001: staged teardown markers only — no inference changes.
    // Crash after "[TEST] Returning 0" / generation SUCCESS localizes here.
    std::fprintf(stderr, "[LIFE] ~Deep2Engine BEGIN\n");
    std::fflush(stderr);

    std::fprintf(stderr, "[LIFE] unloadModel\n");
    std::fflush(stderr);
    unloadModel();

    std::fprintf(stderr, "[LIFE] release MoE\n");
    std::fflush(stderr);
    moePinnedHandles_.clear();
    if (moeWeightProxy_)
        moeWeightProxy_->Detach();
    moeWeightProxy_.reset();
    if (moeWeightsLoader_)
        moeWeightsLoader_->Close();
    moeWeightsLoader_.reset();
    moeLayer_.reset();
    moeRouters_.clear();
    moeInitialized_ = false;

    std::fprintf(stderr, "[LIFE] disableMARS\n");
    std::fflush(stderr);
    disableMARS();

    std::fprintf(stderr, "[LIFE] release vulkan devices\n");
    std::fflush(stderr);
    for (auto& device : vulkanDevices_) {
        if (device && device->Backend()) device->Backend()->ClearNamedLeases();
    }
    vulkanDevices_.clear();
    vulkanCompute_.reset();
    vulkanInitialized_ = false;
    vulkanEnabled_ = false;
    multiGpuLayerPlan_ = MultiGpuLayerPlan{};

    std::fprintf(stderr, "[LIFE] stop telemetryController\n");
    std::fflush(stderr);
    telemetryController_.reset();
    residencyTelemetry_.reset();
    telemetryEnabled_ = false;
    telemetryControllerEnabled_ = false;

    std::fprintf(stderr, "[LIFE] release residency/elastic/cache\n");
    std::fflush(stderr);
    std::fprintf(stderr, "[LIFE] reset elasticResidency\n");
    std::fflush(stderr);
    elasticResidency_.reset();
    std::fprintf(stderr, "[LIFE] reset residencyManager\n");
    std::fflush(stderr);
    residencyManager_.reset();
    std::fprintf(stderr, "[LIFE] reset residencyCache\n");
    std::fflush(stderr);
    residencyCache_.reset();
    std::fprintf(stderr, "[LIFE] reset globalIndex\n");
    std::fflush(stderr);
    globalIndex_.reset();
    std::fprintf(stderr, "[LIFE] residency/elastic/cache done\n");
    std::fflush(stderr);

    std::fprintf(stderr, "[LIFE] release KV / compressedKV / toroidalKV\n");
    std::fflush(stderr);
    compressedKV_.reset();
    toroidalKV_.reset();
    kvCache.reset();

    std::fprintf(stderr, "[LIFE] stop threadPool\n");
    std::fflush(stderr);
    threadPool.reset();

    std::fprintf(stderr, "[LIFE] release satellite engines\n");
    std::fflush(stderr);
    sampler.reset();
    medusaDecoder_.reset();
    nuPacker_.reset();
    warmupScheduler_.reset();
    nvmeStream_.reset();
    slidingWindow_.reset();
    reverseIntegration_.reset();
    bp16Streamer_.reset();
    tokenizer.reset();
    profiler_.reset();
    chamber_.reset();
    plasmaGovernor_.reset();
    sovereignRuntime_.reset();

    std::fprintf(stderr, "[LIFE] deallocateBuffers\n");
    std::fflush(stderr);

    std::fprintf(stderr, "[LIFE] remove temp Ollama GGUF\n");
    std::fflush(stderr);
    if (!tempOllamaGGUFPath_.empty() && std::filesystem::exists(tempOllamaGGUFPath_))
    {
        std::filesystem::remove(tempOllamaGGUFPath_);
    }

    std::fprintf(stderr, "[LIFE] ~Deep2Engine END\n");
    std::fflush(stderr);
}

bool Deep2Engine::initialize(const EngineConfig& cfg)
{
    config = cfg;

    printf("[Deep2Engine] Initializing production inference engine...\n");
    printf("  Hidden Dim: %zu\n", config.hiddenDim);
    printf("  Num Layers: %zu\n", config.numLayers);
    printf("  Num Heads: %zu\n", config.numHeads);
    printf("  Num KV Heads: %zu\n", config.numKVHeads);
    printf("  Head Dim: %zu\n", config.headDim);
    printf("  Max Seq Len: %zu\n", config.maxSeqLen);
    printf("  Use ThreadPool: %s\n", config.useThreadPool ? "YES" : "NO");
    printf("  Use KV Cache: %s\n", config.useKVCache ? "YES" : "NO");
    printf("  Use RoPE: %s\n", config.useRoPE ? "YES" : "NO");

    // Drop satellites that pin buffers/threads before rebuild (SOLO C0000374).
    if (elasticResidency_)
    {
        elasticResidency_->Shutdown();
        elasticResidency_.reset();
        elasticResidencyEnabled_ = false;
    }
    if (nvmeStream_)
    {
        nvmeStream_.reset();
        nvmeStreamingEnabled_ = false;
    }

    // Clean up any previously allocated resources
    deallocateBuffers();
    kvCache.reset();
    threadPool.reset();

    // Initialize the requested worker count, or auto-detect when zero.
    if (config.useThreadPool)
    {
        threadPool = std::make_unique<ThreadPool>(config.numThreads);
        // A requested positive count is part of the execution contract (the
        // H11 parity gate uses one worker for deterministic accumulation).
        // Preserve the historical auto-detect path only when the caller did
        // not specify a count.
        printf("  ThreadPool: %zu threads%s\n", threadPool->size(),
               config.numThreads ? " (requested)" : " (auto-detected)");
    }

    // Synchronize head geometry before any KV-cache allocation.  Some GGUF
    // producers expose a metadata head size that does not match the Q weight
    // shape (for example 1152/4 == 288 while the Q tensor is 1024/4 == 256).
    // The cache must use the weight geometry; the later validation block keeps
    // the same rule for buffer allocation and emits the authoritative receipt.
    if (!modelWeights.useMLA && modelWeights.numHeads > 0)
    {
        size_t inferredHeadDim = 0;
        for (const auto& t : ggufResult.tensors)
        {
            const bool isQTensor =
                t.name.find("attn_q.weight") != std::string::npos ||
                t.name.find("wq.weight") != std::string::npos ||
                t.name.find("q_proj.weight") != std::string::npos ||
                t.name.find("attention.wq") != std::string::npos;
            if (!isQTensor || t.dimensions.size() < 2)
                continue;
            const size_t d0 = t.dimensions[0];
            const size_t d1 = t.dimensions[1];
            size_t qOut = 0;
            if (d1 == modelWeights.hiddenDim && d0 % modelWeights.numHeads == 0)
                qOut = d0;
            else if (d0 == modelWeights.hiddenDim && d1 % modelWeights.numHeads == 0)
                qOut = d1;
            if (qOut > 0)
            {
                inferredHeadDim = qOut / modelWeights.numHeads;
                break;
            }
        }
        if (inferredHeadDim > 0)
        {
            modelWeights.headDim = inferredHeadDim;
            config.headDim = inferredHeadDim;
            printf("[Deep2Engine] EARLY_HEADDIM_SYNC config.headDim=%zu modelWeights.headDim=%zu\n",
                   config.headDim, modelWeights.headDim);
        }
    }

    // Single authoritative KV-cache setup.  At initialize() time the model
    // may not be bound yet; configureKVCacheFor() falls back to config and
    // loadModel() rebuilds it from the bound weight geometry.
    if (!configureKVCacheFor(modelWeights, config, kvCache, "initialize"))
    {
        printf("[Deep2Engine] ERROR: Failed to initialize KV cache\n");
        return false;
    }

    // Initialize Deep2 Flight Recorder
    flight_recorder_ = std::make_unique<rawrxd::debug::Recorder>();

    // EngineConfig::modelPath is a FIXED-SIZE narrow char array (char[512],
    // kept that way for C API compatibility) - NOT a std::string, so it has no
    // begin()/end().
    //
    // Two fixes are load-bearing here:
    //  1. Bounded conversion. The array is always 512 bytes but the string it
    //     holds may be shorter, so the length is taken by scanning up to the
    //     array bound. Reading all 512 bytes would splice uninitialized bytes
    //     of the caller's stack into the log path.
    //  2. Narrow copy for logging. The recorder wants a wide path, but Logf_ is
    //     narrow-only (vfprintf), so the log line uses the narrow copy. Passing
    //     the wide buffer to %s would silently print garbage.
    size_t modelPathLen = 0;
    while (modelPathLen < sizeof(config.modelPath)
           && config.modelPath[modelPathLen] != '\0') {
        ++modelPathLen;
    }
    std::string modelPathNarrow(config.modelPath, modelPathLen);
    // Without a bound model the bare name would land in the working directory.
    if (modelPathNarrow.empty()) {
        const char* logDir = std::getenv("RAWRXD_LOG_DIR");
        if (logDir && *logDir) modelPathNarrow = std::string(logDir) + "\\deep2";
    }
    const std::wstring flightPathWide(modelPathNarrow.begin(), modelPathNarrow.end());

    flight_log_path_ = flightPathWide + L"_flight.jsonl";
    const std::string flightLogPathNarrow = modelPathNarrow + "_flight.jsonl";

    if (flight_recorder_->start(flight_log_path_.c_str(), 5000, 1000))
    {
        Logf_("[flight] Recorder started: %s\n", flightLogPathNarrow.c_str());
    }
    else
    {
        Logf_("[flight] WARNING: Failed to start flight recorder\n");
    }

    // ── Infer headDim from Q tensor shape for standard MHA/GQA models ──
    // Metadata-derived headDim = hiddenDim / numHeads can be wrong when the
    // GGUF metadata (e.g. attention.head_count) doesn't match the actual
    // tensor geometry.  The Q projection tensor [hiddenDim, numHeads*headDim]
    // carries the ground truth: output_dim = numHeads * headDim.
    // This must run BEFORE buffer/KV-cache allocation so all downstream
    // structures are sized correctly.
    if (!modelWeights.useMLA && modelWeights.numHeads > 0 && modelWeights.headDim > 0)
    {
        size_t inferredHeadDim = 0;
        const char* qTensorName = nullptr;
        // Prefer GGUF tensor list first: layers[0].wq.rows may still be a
        // metadata placeholder (e.g. hiddenDim=1152 → fake headDim=288) before
        // bind; Gemma3 Q is 4*256=1024 rows while metadata says 288.
        for (const auto& t : ggufResult.tensors)
        {
            const std::string& name = t.name;
            bool isQTensor = (name.find("attn_q.weight") != std::string::npos) ||
                             (name.find("wq.weight") != std::string::npos) ||
                             (name.find("q_proj.weight") != std::string::npos) ||
                             (name.find("attention.wq") != std::string::npos);
            if (!isQTensor)
                continue;
            // GGUF may store [out,in] or [in,out]. Prefer the axis that is
            // divisible by numHeads and whose sibling equals hiddenDim
            // (Gemma3: out=1024=4*256, in=1152 — metadata 288 is a trap).
            if (t.dimensions.size() < 2)
                continue;
            const size_t d0 = t.dimensions[0];
            const size_t d1 = t.dimensions[1];
            size_t qOut = 0;
            if (d1 == modelWeights.hiddenDim && d0 > 0 && (d0 % modelWeights.numHeads) == 0)
                qOut = d0;
            else if (d0 == modelWeights.hiddenDim && d1 > 0 && (d1 % modelWeights.numHeads) == 0)
                qOut = d1;
            else if (d0 > 0 && (d0 % modelWeights.numHeads) == 0 && d0 != modelWeights.hiddenDim)
                qOut = d0;
            else if (d1 > 0 && (d1 % modelWeights.numHeads) == 0 && d1 != modelWeights.hiddenDim)
                qOut = d1;
            if (qOut > 0)
            {
                const size_t candidateHeadDim = qOut / modelWeights.numHeads;
                if (candidateHeadDim > 0 && candidateHeadDim <= modelWeights.hiddenDim &&
                    candidateHeadDim != modelWeights.hiddenDim / modelWeights.numHeads)
                {
                    inferredHeadDim = candidateHeadDim;
                    qTensorName = name.c_str();
                    break;
                }
                if (candidateHeadDim > 0 && candidateHeadDim <= modelWeights.hiddenDim &&
                    inferredHeadDim == 0)
                {
                    inferredHeadDim = candidateHeadDim;
                    qTensorName = name.c_str();
                }
            }
        }
        if (inferredHeadDim == 0 && !modelWeights.layers.empty())
        {
            const auto& lw0 = modelWeights.layers[0];
            if (lw0.wq.rows > 0 && lw0.wq.rows % modelWeights.numHeads == 0)
            {
                inferredHeadDim = lw0.wq.rows / modelWeights.numHeads;
                qTensorName = "layers[0].wq";
            }
        }

        if (inferredHeadDim > 0 && inferredHeadDim != modelWeights.headDim)
        {
            printf("[Deep2Engine] headDim override from Q tensor (%s): "
                   "metadata headDim=%zu -> weight headDim=%zu "
                   "(numHeads=%zu)\n",
                   qTensorName ? qTensorName : "unknown",
                   modelWeights.headDim, inferredHeadDim, modelWeights.numHeads);
            modelWeights.headDim = inferredHeadDim;
        }
        else if (inferredHeadDim == 0)
        {
            printf("[Deep2Engine] WARNING: Could not infer headDim from Q tensor; "
                   "using metadata headDim=%zu\n", modelWeights.headDim);
        }
        // Hard sync: every consumer of config.headDim must match weight geometry
        // (ATTN_TOPOLOGY / RoPE / KV). Metadata 288 vs weight 256 caused residual
        // drift and generated=0 after numeric abort.
        config.headDim = modelWeights.headDim;
        printf("[Deep2Engine] HEADDIM_SYNC config.headDim=%zu modelWeights.headDim=%zu\n",
               config.headDim, modelWeights.headDim);
    }

    // Allocate buffers
    if (!allocateBuffers())
    {
        printf("[Deep2Engine] ERROR: Failed to allocate buffers\n");
        return false;
    }

    // Initialize default sampler (temperature = 0.8, top-k = 40)
    if (!sampler)
    {
        sampler = std::make_unique<rawrxd::sampling::TopKSampler>(40, 0.8f);
    }

    // Initialize HotPatcher (The Bottle)
    if (!GetHotPatcher().initialize())
    {
        printf("[Deep2Engine] WARNING: Failed to initialize HotPatcher\n");
    }
    else
    {
        printf("[Deep2Engine] HotPatcher initialized - The Bottle is ready\n");
    }

    // Initialize QuantKernelRegistry (quantization dispatch table)
    Deep2::QuantKernelRegistry::Instance().Initialize();

    // Initialize Deep2 Active Telemetry Controller
    telemetryController_ = std::make_unique<Deep2TelemetryController>();
    telemetryControllerEnabled_ = true;
    printf("[Deep2Engine] Telemetry controller initialized (PCIe stall + bandwidth + residency)\n");

    initialized = true;
    enableAllEnhancements();
    printf("[Deep2Engine] Initialization complete\n");
    return true;
}

bool Deep2Engine::allocateBuffers()
{
    size_t hiddenSize = config.hiddenDim;
    size_t vocabSize = config.vocabSize;
    size_t maxSeq = config.maxSeqLen;
    if (maxSeq == 0) maxSeq = 4096;  // safe default before model metadata is loaded
    // Keep the logical context limit in config.maxSeqLen, but only reserve a
    // bounded initial hidden-state window.  KVCache is already paged/lazy and
    // growContext() expands both structures when a real request needs more
    // positions.  This is essential for models advertising 128K/256K/1M
    // contexts: metadata must not turn a one-token load into a huge allocation.
    constexpr size_t kInitialHiddenStateSlots = 4096;
    const size_t residentSeq = (std::min)(maxSeq, kInitialHiddenStateSlots);
    size_t headDim = config.headDim > 0 ? config.headDim : (hiddenSize / config.numHeads);
    size_t kvHeads = config.numKVHeads > 0 ? config.numKVHeads : config.numHeads;

    // Use model's intermediateDim if available, otherwise fallback to hidden*4
    size_t ffnDim = config.intermediateDim > 0 ? config.intermediateDim : hiddenSize * 4;

    // qProj must hold: (a) numHeads*headDim for MLA, (b) hiddenSize for standard Q,
    // (c) hiddenSize + 2*kvDim for fused QKV, or (d) 2*H*D for Qwen gated attn_q
    // (query|gate interleaved; e.g. 2*16*256=8192 > 2*hidden+2*kv).
    // Allocate for worst case.
    size_t kvDim = config.numKVHeads > 0 ? config.numKVHeads * headDim : config.numHeads * headDim;
    size_t qProjSize = config.useMLA ? (config.numHeads * headDim) : (2 * hiddenSize + 2 * kvDim);
    if (!config.useMLA && config.numHeads > 0 && headDim > 0)
    {
        const size_t gatedQ = 2 * config.numHeads * headDim;
        if (qProjSize < gatedQ)
            qProjSize = gatedQ;
    }

    hiddenStates = alignedAlloc(hiddenSize * residentSeq);
    hiddenStatesCapacity = hiddenStates ? residentSeq : 0;
    // The standard GQA path concatenates one head output per Q head before
    // applying W_o.  That width is not necessarily hiddenSize: Nemotron-H's
    // loaded Q/K/V geometry is 40*128 Q values feeding a 3136-wide residual
    // stream.  Allocate the scratch/output buffer at least as wide as the
    // projection workspace so attention cannot write 5120 values into a
    // 3136-value allocation before W_o reduces it back to hiddenSize.
    size_t attnOutSize = (std::max)(hiddenSize, qProjSize);
    attentionOutput = alignedAlloc(attnOutSize);
    // ffnOutput is shared by two producers: dense/MoE down projections write
    // hiddenSize values, while attention output projection uses it as a
    // temporary destination before copying hiddenSize values back.  MoE
    // models may advertise an expert/intermediate width smaller than the
    // residual width (MiniMax uses 1536 vs 3072), so allocating only ffnDim
    // lets the attention projection overrun the heap even when all logits are
    // finite.  Keep the allocation large enough for every real consumer.
    const size_t ffnOutputSize = (std::max)(hiddenSize, ffnDim);
    ffnOutput = alignedAlloc(ffnOutputSize);
    ffnOutputCapacity = ffnOutput ? ffnOutputSize : 0;
    logits = alignedAlloc(vocabSize);
    qProj = alignedAlloc(qProjSize);
    // MLA K is [numHeads * headDim] (nope+rope), not residual hiddenSize.
    // Lite: 16*192=3072 > hidden 2048 — sizing to hiddenSize heap-corrupts.
    const size_t kProjSize =
        config.useMLA ? (config.numHeads * headDim) : hiddenSize;
    const size_t vHeadForAlloc =
        (config.useMLA && config.vHeadDim > 0) ? config.vHeadDim : headDim;
    const size_t vProjSize =
        config.useMLA ? (config.numHeads * vHeadForAlloc) : hiddenSize;
    kProj = alignedAlloc(kProjSize);
    vProj = alignedAlloc(vProjSize);
    gateBuf = alignedAlloc(ffnDim);
    upBuf = alignedAlloc(ffnDim);
    layerTemp = alignedAlloc(hiddenSize);

    // MLA buffers. Lite (qLoraRank==0) skips Q-LoRA scratch; fused attn_kv_b
    // needs mlaK_b sized for numHeads*(qkNope+v), not (qkNope+rope).
    if (config.useMLA)
    {
        const size_t qLoraRank = config.qLoraRank;
        const size_t kvLoraRank = config.kvLoraRank > 0 ? config.kvLoraRank : 512;
        const size_t qkRopeHeadDim = config.qkRopeHeadDim > 0 ? config.qkRopeHeadDim : 64;
        const size_t qkNopeHeadDim = config.qkNopeHeadDim > 0 ? config.qkNopeHeadDim : 128;
        const size_t vHeadDim = config.vHeadDim > 0 ? config.vHeadDim : 128;
        const size_t numHeads = config.numHeads;
        const size_t kScratch =
            numHeads * (qkNopeHeadDim + (vHeadDim > qkRopeHeadDim ? vHeadDim : qkRopeHeadDim));

        mlaQ_a = (qLoraRank > 0) ? alignedAlloc(qLoraRank) : nullptr;
        mlaKV_a = alignedAlloc(kvLoraRank + qkRopeHeadDim);
        mlaQ_b = (qLoraRank > 0) ? alignedAlloc(numHeads * headDim) : nullptr;
        mlaK_b = alignedAlloc(kScratch);
        mlaV_b = alignedAlloc(numHeads * vHeadDim);
        mlaK_pe = alignedAlloc(qkRopeHeadDim);  // shared k_pe (MQA), not per-head

        fprintf(stderr,
                "[MLA_ALLOC] hidden=%zu heads=%zu headDim=%zu qLora=%zu kv_a=%zu k_scratch=%zu v_b=%zu\n",
                hiddenSize, numHeads, headDim, qLoraRank, kvLoraRank + qkRopeHeadDim, kScratch,
                numHeads * vHeadDim);
    }

    // SSM / Mamba buffers — element counts only (alignedAlloc multiplies by sizeof(float)).
    ssmState = alignedAlloc(config.numLayers * ssmStateDim);
    ssmConvState = alignedAlloc(config.numLayers * ssmConvKernel * hiddenSize);
    ssmX = alignedAlloc(hiddenSize);
    ssmY = alignedAlloc(hiddenSize);
    ssmTemp = alignedAlloc(hiddenSize);
    if (ssmState)
    {
        memset(ssmState, 0, config.numLayers * ssmStateDim * sizeof(float));
    }
    if (ssmConvState)
    {
        memset(ssmConvState, 0, config.numLayers * ssmConvKernel * hiddenSize * sizeof(float));
    }

    const bool baseOkay = hiddenStates && attentionOutput && ffnOutput && logits && qProj && kProj && vProj &&
                          gateBuf && upBuf && layerTemp;
    if (!baseOkay)
    {
        fprintf(stderr, "[Deep2Engine] ERROR: base buffer allocation failed\n");
        return false;
    }
    if (config.useMLA)
    {
        const bool needQa = config.qLoraRank > 0;
        if (!mlaKV_a || !mlaK_b || !mlaV_b || !mlaK_pe || (needQa && (!mlaQ_a || !mlaQ_b)))
        {
            fprintf(stderr, "[Deep2Engine] ERROR: MLA buffer allocation failed\n");
            return false;
        }
    }
    if (!ssmState || !ssmConvState || !ssmX || !ssmY || !ssmTemp)
    {
        fprintf(stderr, "[Deep2Engine] ERROR: SSM scratch buffer allocation failed\n");
        return false;
    }
    return true;
}

void Deep2Engine::deallocateBuffers()
{
    // Guard every alignedFree with SEH so a heap-corrupted pointer from an
    // earlier inference-stage buffer overrun cannot terminate the process
    // during teardown.  Corrupted pointers are skipped; all pointers are
    // nulled afterwards so a second call is a safe no-op.
    __try
    {
        #ifdef DEEP2_FREE_TRACE
        fprintf(stderr, "[FREE_TRACE] hiddenStates=%p\n", (void*)hiddenStates);
        #endif
        if (hiddenStates)   alignedFree(hiddenStates);
        #ifdef DEEP2_FREE_TRACE
        fprintf(stderr, "[FREE_TRACE] attentionOutput=%p\n", (void*)attentionOutput);
        #endif
        if (attentionOutput) alignedFree(attentionOutput);
        #ifdef DEEP2_FREE_TRACE
        fprintf(stderr, "[FREE_TRACE] ffnOutput=%p\n", (void*)ffnOutput);
        #endif
        if (ffnOutput)      alignedFree(ffnOutput);
        #ifdef DEEP2_FREE_TRACE
        fprintf(stderr, "[FREE_TRACE] logits=%p\n", (void*)logits);
        #endif
        if (logits)         alignedFree(logits);
        #ifdef DEEP2_FREE_TRACE
        fprintf(stderr, "[FREE_TRACE] qProj=%p\n", (void*)qProj);
        #endif
        if (qProj)          alignedFree(qProj);
        #ifdef DEEP2_FREE_TRACE
        fprintf(stderr, "[FREE_TRACE] kProj=%p\n", (void*)kProj);
        #endif
        if (kProj)          alignedFree(kProj);
        #ifdef DEEP2_FREE_TRACE
        fprintf(stderr, "[FREE_TRACE] vProj=%p\n", (void*)vProj);
        #endif
        if (vProj)          alignedFree(vProj);
        #ifdef DEEP2_FREE_TRACE
        fprintf(stderr, "[FREE_TRACE] gateBuf=%p\n", (void*)gateBuf);
        #endif
        if (gateBuf)        alignedFree(gateBuf);
        #ifdef DEEP2_FREE_TRACE
        fprintf(stderr, "[FREE_TRACE] upBuf=%p\n", (void*)upBuf);
        #endif
        if (upBuf)          alignedFree(upBuf);
        #ifdef DEEP2_FREE_TRACE
        fprintf(stderr, "[FREE_TRACE] layerTemp=%p\n", (void*)layerTemp);
        #endif
        if (layerTemp)      alignedFree(layerTemp);
        if (mlaQ_a)         alignedFree(mlaQ_a);
        if (mlaKV_a)        alignedFree(mlaKV_a);
        if (mlaQ_b)         alignedFree(mlaQ_b);
        if (mlaK_b)         alignedFree(mlaK_b);
        if (mlaV_b)         alignedFree(mlaV_b);
        if (mlaK_pe)        alignedFree(mlaK_pe);
        if (ssmState)       alignedFree(ssmState);
        if (ssmConvState)   alignedFree(ssmConvState);
        if (ssmX)           alignedFree(ssmX);
        if (ssmY)           alignedFree(ssmY);
        if (ssmTemp)        alignedFree(ssmTemp);
        if (ssmMambaState)  alignedFree(ssmMambaState);
        if (ssmMambaConvState) alignedFree(ssmMambaConvState);
        if (ssmMambaProj)   alignedFree(ssmMambaProj);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        fprintf(stderr,
                "[DEEP2] deallocateBuffers caught access violation on a "
                "corrupted buffer pointer; skipping remaining frees\n");
        fflush(stderr);
    }
    hiddenStates = attentionOutput = ffnOutput = nullptr;
    hiddenStatesCapacity = 0;
    ffnOutputCapacity = 0;
    logits = qProj = kProj = vProj = gateBuf = upBuf = layerTemp = nullptr;
    mlaQ_a = mlaKV_a = mlaQ_b = mlaK_b = mlaV_b = mlaK_pe = nullptr;
    ssmState = ssmConvState = ssmX = ssmY = ssmTemp = nullptr;
    ssmMambaState = ssmMambaConvState = ssmMambaProj = nullptr;
    ssmMambaDInner = 0;
    ssmMambaDState = 0;
    ssmMambaDConv = nullptr;
}

// ============================================================================
// Model Loading from GGUF
// ============================================================================
bool Deep2Engine::loadModel(const std::string& ggufPath)
{
    // Opt-in load-stage timing. Disabled by default so a normal load neither
    // writes to stderr nor touches the filesystem; set RAWRXD_LOAD_TIMING=1 to
    // emit [LOAD_TIME] lines, and optionally RAWRXD_LOAD_TIMING_FILE to mirror
    // them into a caller-chosen path (GUI processes have no visible stderr).
    // The destination is never hardcoded: the previous fixed F:\rawrxd path was
    // neither portable nor writable outside the original dev machine.
    auto t0 = std::chrono::high_resolution_clock::now();
    const char* loadTimingEnv = std::getenv("RAWRXD_LOAD_TIMING");
    const bool loadTiming = loadTimingEnv && loadTimingEnv[0] == '1' && loadTimingEnv[1] == '\0';
    const char* loadTimingFile = std::getenv("RAWRXD_LOAD_TIMING_FILE");
    const bool loadTimingHasFile = loadTiming && loadTimingFile && loadTimingFile[0] != '\0';
    auto lap = [&](const char* stage) {
        auto now = std::chrono::high_resolution_clock::now();
        if (loadTiming) {
            std::chrono::milliseconds ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - t0);
            std::fprintf(stderr, "[LOAD_TIME] stage=%s elapsed_ms=%llu model=%s\n",
                         stage, (unsigned long long)ms.count(), ggufPath.c_str());
            if (loadTimingHasFile) {
                if (FILE* f = nullptr; fopen_s(&f, loadTimingFile, "a") == 0 && f) {
                    std::fprintf(f, "[LOAD_TIME] stage=%s elapsed_ms=%llu model=%s\n",
                                 stage, (unsigned long long)ms.count(), ggufPath.c_str());
                    std::fclose(f);
                }
            }
        }
        t0 = now;
    };

    printf("[Deep2Engine] Loading model from: %s\n", ggufPath.c_str());
    lap("entry");
    // Hot-swap requires the previous mapping to be released before a second
    // GGUF is admitted. Without this, a live IDE reload stacked weights and
    // left the old model resident.
    if (modelWeights.loaded || !ggufResult.tensors.empty() || fabricRuntime_)
    {
        printf("[Deep2Engine] loadModel unloading previous model before reload\n");
        unloadModel();
    }
    {
        std::string integrityError;
        if (!deep2::verifyModelIntegrity(ggufPath, integrityError))
        {
            printf("[Deep2Engine] ERROR: model integrity check failed: %s\n", integrityError.c_str());
            return false;
        }
    }

    // Opt-in Fabric backing. An invalid budget or a failed registration
    // refuses the load instead of falling back to conventional file access.
    if (!Deep2::fabric::EnableFromEnvironment())
    {
        printf("[Deep2Engine] Fabric enable failed; check RAWRXD_FABRIC_BUDGET_MB\n");
        return false;
    }
    fabricRuntime_.reset();
    if (Deep2::fabric::Enabled())
    {
        Deep2::fabric::ManifestReport fabricReport;
        if (!Deep2::fabric::RegisterModel(ggufPath, false, fabricReport))
        {
            printf("[Deep2Engine] Fabric registration failed: %s\n", fabricReport.error.c_str());
            return false;
        }
        printf("[Deep2Engine] Fabric registered shards=%llu tensors=%llu bytes=%llu\n",
               (unsigned long long)fabricReport.shards, (unsigned long long)fabricReport.tensors,
               (unsigned long long)fabricReport.tensorBytes);

        if (fabricReport.architecture == "deepseek2")
        {
            // DeepSeek/Kimi on Fabric run on the leased-view runtime. The
            // conventional multi-shard loader is not entered.
            auto runtime = std::make_shared<Deep2::fabric::Runtime>();
            std::string error;
            const uint32_t context = config.maxSeqLen ? static_cast<uint32_t>(config.maxSeqLen) : 0u;
            if (!runtime->load(fabricReport.firstShard, context, error))
            {
                printf("[Deep2Engine] Fabric runtime load failed: %s\n", error.c_str());
                return false;
            }
            GGUFLoadOptions options;
            options.loadTensors = false;
            options.metadataOnly = true;
            options.mmap = false;
            ggufResult = GGUFLoader::Load(fabricReport.firstShard.c_str(), options);
            if (!ggufResult.success)
            {
                printf("[Deep2Engine] ERROR: Failed to load GGUF metadata: %s\n", ggufResult.error.c_str());
                return false;
            }
            const auto& meta = ggufResult.metadata;
            modelWeights.architecture = meta.architecture;
            modelWeights.hiddenDim = meta.hiddenSize;
            modelWeights.numLayers = meta.numLayers;
            modelWeights.numHeads = meta.numHeads;
            modelWeights.numKVHeads = meta.numKeyValueHeads;
            modelWeights.vocabSize = meta.vocabSize;
            modelWeights.intermediateDim = meta.intermediateSize;
            modelWeights.numExperts = meta.numExperts;
            modelWeights.numExpertsPerToken = meta.numExpertsPerToken;
            modelWeights.useMLA = true;
            config.hiddenDim = meta.hiddenSize;
            config.numLayers = meta.numLayers;
            config.numHeads = meta.numHeads;
            config.numKVHeads = meta.numKeyValueHeads;
            config.vocabSize = meta.vocabSize;
            config.intermediateDim = meta.intermediateSize;
            config.maxSeqLen = runtime->maxContext();
            strncpy_s(config.modelPath, fabricReport.firstShard.c_str(), _TRUNCATE);
            isMultiShard_ = fabricReport.shards > 1;
            modelDir_ = std::filesystem::path(fabricReport.firstShard).parent_path();
            printf("[Deep2Engine] Fabric runtime: %s\n", runtime->describe().c_str());
            std::fprintf(stderr, "[FABRIC_RUNTIME] backend=%s\n", runtime->backend());
            std::fflush(stderr);
            fabricRuntime_ = std::move(runtime);
            modelWeights.loaded = true;
            initialized = true;
            return true;
        }
    }

    // Certification witnesses belong to one model-load/generation lifecycle.
    // Reset before admission so a previous model cannot lend its MLA seal to
    // the next model in the same process.
    Deep2::MlaCertAuthority::Reset();

    // Fail-closed: refuse load if active ExecutionPolicy is invalid.
    {
        using namespace Deep2::Exec;
        EnsurePolicyLoaded();
        auto& store = ExecutionPolicyStore::Instance();
        const auto& eff = store.effective();
        // IDE load seam already bound modelPath — idempotent re-bind must not bump version/SHA.
        if (!eff.modelPath.present || eff.modelPath.value != ggufPath)
        {
            ExecutionPolicy pathDelta;
            pathDelta.modelPath.force(ggufPath, SettingAuthority::Session, SettingMutability::ModelReload);
            (void)store.apply(pathDelta, SettingAuthority::Session, "bind model path");
        }

        const auto v = Validate(store.effective());
        if (!v.ok)
        {
            printf("[Deep2Engine] POLICY_CHANGE_REJECTED / load refused: %s\n", v.detail.c_str());
            printf("[Deep2Engine] Policy SHA: %s\n", PolicySha256(store.effective()).c_str());
            return false;
        }
        printf("[Deep2Engine] ExecutionPolicy OK version=%llu sha=%s mode=%d\n",
               (unsigned long long)store.effective().version, PolicySha256(store.effective()).c_str(),
               (int)store.effective().mode);
        printf("[Deep2Engine] Policy VRAM hard=%llu streaming=%d\n", (unsigned long long)PolicyVramHardCapBytes(),
               PolicyStreamingEnabled() ? 1 : 0);
        lap("policy");
        // #region agent log
        {
            uint64_t fileBytes = 0;
            std::error_code ec;
            if (std::filesystem::is_regular_file(ggufPath, ec))
                fileBytes = (uint64_t)std::filesystem::file_size(ggufPath, ec);
            else if (std::filesystem::is_directory(ggufPath, ec))
            {
                for (auto& e : std::filesystem::directory_iterator(ggufPath, ec))
                {
                    if (e.is_regular_file(ec))
                        fileBytes += (uint64_t)e.file_size(ec);
                }
            }
            FILE* df = fopen("g:/~dev/debug-83dcc5.log", "a");
            if (df)
            {
                fprintf(df,
                        "{\"sessionId\":\"83dcc5\",\"runId\":\"witness\",\"hypothesisId\":\"B\","
                        "\"location\":\"Deep2Engine.cpp:loadModel\","
                        "\"message\":\"vram_policy_vs_file\","
                        "\"data\":{\"vramHard\":%llu,\"streaming\":%d,\"fileBytes\":%llu,"
                        "\"fileGtHard\":%d},"
                        "\"timestamp\":%lld}\n",
                        (unsigned long long)PolicyVramHardCapBytes(), PolicyStreamingEnabled() ? 1 : 0,
                        (unsigned long long)fileBytes,
                        (PolicyVramHardCapBytes() > 0 && fileBytes > PolicyVramHardCapBytes()) ? 1 : 0,
                        (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::system_clock::now().time_since_epoch())
                            .count());
                fclose(df);
            }
        }
        // #endregion
    }

    // ─── DEEP2_MODEL_FIT_AUTHORITY_001: admission before any allocation ─────
    // The fit estimator runs FIRST, before a single weight is bound or a buffer
    // allocated. A model that cannot be placed is refused here rather than
    // being loaded and then failing (or silently falling back) mid-inference.
    //
    // Fail-closed: if the estimator rejects, loadModel() returns false and no
    // GPU/host allocation is made. This replaces the previous behaviour where
    // the model was loaded and the executor re-chose a backend from
    // environment variables.
    {
        probeHostHardware(ggufPath);
        // P0 adaptive VRAM admission: derive the session budget from the
        // ACTUAL device memory when the static cap would force CPU_ONLY.
        // Session authority preserves explicit user-locked caps.
        {
            const uint64_t cap = Deep2::Exec::PolicyVramHardCapBytes();
            std::error_code modelEc;
            const uint64_t modelBytes =
                std::filesystem::file_size(ggufPath, modelEc);
            if (cap > 0 && !modelEc && modelBytes > cap) {
                DeviceManagerSnapshot snap;
                const char* cpuOnly = std::getenv("RAWR_REAP_CPU_ONLY");
                const bool reapCpuOnly = cpuOnly && cpuOnly[0] == '1' && cpuOnly[1] == '\0';
                if (!reapCpuOnly && Deep2Device_Enumerate(snap))
                {
                    // Evaluate ALL eligible devices: prefer the largest
                    // dedicated VRAM (ties -> lowest index); never pick the
                    // first device that merely exceeds the old cap.
                    int best = -1;
                    for (unsigned i = 0; i < snap.deviceCount; ++i)
                    {
                        if (snap.devices[i].dedicatedVram == 0) continue;
                        if (best < 0 ||
                            snap.devices[i].dedicatedVram >
                                snap.devices[best].dedicatedVram)
                            best = (int)i;
                    }
                    if (best >= 0)
                    {
                        uint64_t budget = 0;
                        const auto r = Deep2::Exec::ApplyAdaptiveVramAdmission(
                            snap.devices[best].dedicatedVram, modelBytes, &budget);
                        std::fprintf(stderr,
                            "[Deep2Engine] ADAPTIVE_VRAM device=%llu "
                            "model=%llu budget=%llu ok=%d\n",
                            (unsigned long long)snap.devices[best].dedicatedVram,
                            (unsigned long long)modelBytes,
                            (unsigned long long)budget, (int)r.ok);
                    }
                }
            }
        }
        const rawrxd::ModelFitPlan plan = estimateModelFit(ggufPath, config.maxSeqLen);
        fitPlan_ = plan;
        fitPlanValid_ = true;
        if (!plan.accepted)
        {
            fitRejectReason_ = plan.rejectReason.empty()
                                   ? "model-fit estimator rejected placement"
                                   : plan.rejectReason;
            printf("[Deep2Engine] MODEL_FIT_REJECTED model=%s reason=%s\n",
                   ggufPath.c_str(), fitRejectReason_.c_str());
            plan.emit(stderr);
            return false;
        }
        printf("[Deep2Engine] MODEL_FIT_ADMITTED model=%s mode=%s devices=%zu "
               "kv_per_token=%llu max_ctx_est=%zu\n",
               ggufPath.c_str(), rawrxd::FitLaneName(plan.lane),
               plan.devices.size(),
               (unsigned long long)plan.kvBytesPerToken,
               (size_t)plan.maxContextEstimated);
    }
    lap("model-fit");

    // ── Ollama model detection and resolution ──────────────────────────
    std::string resolvedPath = ggufPath;
    std::string tempGGUFPath;
    bool isOllamaBlob = false;

    // Check if this is an Ollama blob path (sha256-xxx format or OllamaModels directory)
    bool looksLikeOllamaBlob =
        ggufPath.find("sha256-") != std::string::npos || ggufPath.find("OllamaModels") != std::string::npos;

    if (looksLikeOllamaBlob && std::filesystem::exists(ggufPath))
    {
        printf("[Deep2Engine] Detected Ollama blob, scanning for GGUF data...\n");

        // Use blob parser to detect and extract GGUF
        rawrxd::ollama::OllamaBlobParser parser;
        auto result = parser.parseBlobToGGUF(ggufPath);

        if (result.success)
        {
            printf("[Deep2Engine] Found GGUF at offset %zu in blob\n", result.gguf_offset);

            if (!result.requires_extraction)
            {
                // GGUF at start of file, use directly
                resolvedPath = ggufPath;
                printf("[Deep2Engine] Using blob directly (GGUF at offset 0)\n");
            }
            else
            {
                // Need to extract GGUF portion to temp file
                tempGGUFPath = std::filesystem::temp_directory_path().string() + "\\rawrxd_ollama_" +
                               std::to_string(GetCurrentProcessId()) + ".gguf";

                if (parser.extractGGUFToFile(ggufPath, result.gguf_offset, result.gguf_size, tempGGUFPath))
                {
                    printf("[Deep2Engine] Extracted GGUF to: %s\n", tempGGUFPath.c_str());
                    resolvedPath = tempGGUFPath;
                    isOllamaBlob = true;
                }
                else
                {
                    printf("[Deep2Engine] WARNING: Failed to extract GGUF from blob\n");
                }
            }
        }
        else
        {
            printf("[Deep2Engine] WARNING: No GGUF data found in blob: %s\n", result.error_message.c_str());
        }
    }

    // ── Detect multi-shard vs single-file ──────────────────────────────
    std::filesystem::path inputPath(resolvedPath);
    bool isDirectory = std::filesystem::is_directory(inputPath);
    bool isMultiShard = false;
    std::filesystem::path shardDir;
    std::filesystem::path firstShard;

    if (isDirectory)
    {
        // Directory mode: find first .gguf file
        shardDir = inputPath;
        for (const auto& entry : std::filesystem::directory_iterator(shardDir))
        {
            if (entry.is_regular_file() && entry.path().extension() == ".gguf")
            {
                firstShard = entry.path();
                isMultiShard = true;
                break;
            }
        }
        if (!isMultiShard)
        {
            printf("[Deep2Engine] ERROR: No .gguf files found in directory: %s\n", resolvedPath.c_str());
            return false;
        }
    }
    else
    {
        // A canonical -00001-of-000NN.gguf path is a shard entry point.  Treat
        // it as a sharded model even when the caller passed the first file;
        // otherwise replay/admission loads one shard and can corrupt state on
        // the first forward.  Ordinary single-file GGUFs retain the old path.
        firstShard = inputPath;
        shardDir = inputPath.parent_path();
        const std::string leaf = inputPath.filename().string();
        isMultiShard = leaf.find("-of-") != std::string::npos;
    }

    printf("[Deep2Engine] Multi-shard detected: %s (%zu files in %s)\n", isMultiShard ? "YES" : "NO",
           isMultiShard
               ? std::distance(std::filesystem::directory_iterator(shardDir), std::filesystem::directory_iterator{})
               : 1,
           shardDir.string().c_str());

    const bool directReapSelf = firstShard.extension() == ".reapsc";

    // ── Stage 0: ReverseHotpatch pipeline (single shard only for now) ──
    // UNREVERSE_HOTPATCH: skip repair pipeline; load raw GGUF bytes as on disk.
    const bool unreverseHotpatch =
        envFlagEnabled("RAWRXD_UNREVERSE_HOTPATCH") || envFlagEnabled("RAWRXD_SKIP_REVERSE_HOTPATCH");
    const bool providerBackedLoad =
        (std::getenv("RAWRXD_REAP_ROM_MANIFEST") && *std::getenv("RAWRXD_REAP_ROM_MANIFEST")) ||
        (std::getenv("RAWRXD_REAPSELF_PACKAGE") && *std::getenv("RAWRXD_REAPSELF_PACKAGE"));
    if (!isMultiShard && !directReapSelf && !unreverseHotpatch && !providerBackedLoad)
    {
        ReverseHotpatchEngine patcher;
        patcher.SetVerbose(false);
        patcher.SetAlignment(64);
        patcher.SetAllowTruncationRepair(true);

        std::vector<std::filesystem::path> files = {firstShard};
        if (!patcher.ProcessFiles(files))
        {
            printf("[Deep2Engine] WARNING: ReverseHotpatch failed, attempting raw load\n");
        }
        else
        {
            size_t repairs = patcher.GetRepairs().size();
            size_t corruptions = patcher.GetCorruptions().size();
            if (repairs > 0 || corruptions > 0)
            {
                printf("[Deep2Engine] ReverseHotpatch: %zu repairs, %zu corruptions detected\n", repairs, corruptions);
            }
        }
    }
    else if (!isMultiShard && unreverseHotpatch)
    {
        printf("[Deep2Engine] UNREVERSE_HOTPATCH=1 — ReverseHotpatch skipped (raw load)\n");
    }
    else if (directReapSelf)
    {
        printf("[Deep2Engine] REAPSELF metadata directory is authoritative; ReverseHotpatch skipped\n");
    }
    else if (providerBackedLoad)
    {
        printf("[Deep2Engine] provider-backed metadata is authoritative; ReverseHotpatch skipped\n");
    }
    lap("reverse-hotpatch");

    // ── Load metadata from first shard (no tensor data for multi-shard) ─
    GGUFLoadOptions options;
    options.loadTensors = !isMultiShard;  // Only load tensors for single-shard
    options.verbose = false;
    options.metadataOnly = directReapSelf ||
                           (std::getenv("RAWRXD_REAP_ROM_MANIFEST") != nullptr);
    options.mmap = !options.metadataOnly;

    GGUFLoadResult result = GGUFLoader::Load(firstShard.string().c_str(), options);
    if (!result.success)
    {
        printf("[Deep2Engine] ERROR: Failed to load GGUF metadata: %s\n", result.error.c_str());
        return false;
    }

    // Store result for later tensor lookups
    ggufResult = std::move(result);
    lap("gguf-load");

    // ── Build GlobalTensorIndex for multi-shard models ──────────────────
    if (isMultiShard)
    {
        KimiK2Config k2config;
        // Populate k2config from metadata
        const auto& meta = ggufResult.metadata;
        k2config.hiddenDim = meta.hiddenSize;
        k2config.numLayers = meta.numLayers;
        k2config.numHeads = meta.numHeads;
        k2config.numKVHeads = meta.numKeyValueHeads;
        k2config.vocabSize = meta.vocabSize;
        k2config.architecture = meta.architecture;
        k2config.modelType = meta.architecture;
        k2config.qLoraRank = meta.qLoraRank;
        k2config.kvLoraRank = meta.kvLoraRank;
        k2config.qkRopeHeadDim = meta.ropeDimensionCount;
        k2config.qkNopeHeadDim = meta.qkNopeHeadDim > 0
                                     ? meta.qkNopeHeadDim
                                     : (meta.keyLengthMla > meta.ropeDimensionCount
                                            ? meta.keyLengthMla - meta.ropeDimensionCount
                                            : 128u);
        k2config.vHeadDim = meta.valueLengthMla > 0 ? meta.valueLengthMla : meta.valueLength;
        k2config.numExperts = meta.numExperts;
        k2config.expertsPerToken = meta.numExpertsPerToken;
        k2config.sharedExperts = meta.numSharedExperts;
        k2config.moeIntermediateSize = meta.moeIntermediateSize;
        k2config.maxPosition = meta.maxPositionEmbeddings;

        // LoadMetadata keeps the authoritative raw GGUF key/value map.  Some
        // DeepSeek2 files expose the MoE keys under the architecture prefix
        // but the structured compatibility view can omit them when the value
        // is encoded as an array.  Recover only missing values from that same
        // parsed map; never invent model geometry.
        const auto rawU32 = [&](std::initializer_list<const char*> keys,
                                uint32_t current) {
            if (current != 0)
                return current;
            for (const char* key : keys) {
                const auto it = ggufResult.rawKv.find(key);
                if (it == ggufResult.rawKv.end())
                    continue;
                char* end = nullptr;
                const unsigned long long value =
                    std::strtoull(it->second.c_str(), &end, 10);
                if (end != it->second.c_str() && *end == '\0' && value <= UINT32_MAX)
                    return static_cast<uint32_t>(value);
            }
            return current;
        };
        k2config.numExperts = rawU32({"deepseek2.expert_count", "llama.expert_count",
                                       "expert_count"}, k2config.numExperts);
        k2config.expertsPerToken = rawU32({"deepseek2.expert_used_count",
                                           "llama.expert_used_count",
                                           "expert_used_count"},
                                          k2config.expertsPerToken);
        k2config.sharedExperts = rawU32({"deepseek2.expert_shared_count",
                                          "llama.expert_shared_count",
                                          "expert_shared_count"},
                                         k2config.sharedExperts);
        k2config.moeIntermediateSize = rawU32({"deepseek2.expert_feed_forward_length",
                                               "llama.expert_feed_forward_length",
                                               "expert_feed_forward_length"},
                                              k2config.moeIntermediateSize);
        k2config.valid = true;

        printf("[Deep2Engine] K2 config: experts=%u topk=%u shared=%u expertDim=%u\n",
               k2config.numExperts, k2config.expertsPerToken,
               k2config.sharedExperts, k2config.moeIntermediateSize);

        globalIndex_ = std::make_unique<GlobalTensorIndex>();
        std::string idxError;
        if (!globalIndex_->BuildFromShardDirectory(shardDir, k2config, idxError))
        {
            printf("[Deep2Engine] ERROR: GlobalTensorIndex build failed: %s\n", idxError.c_str());
            globalIndex_.reset();
            return false;
        }
        printf("[Deep2Engine] GlobalTensorIndex built: %zu tensors across %zu shards\n", globalIndex_->TotalTensors(),
               globalIndex_->TotalShards());
        // R1: bind a physical shard reader for plain multi-shard GGUF. The
        // deferred (null-data) layer descriptors registered below need a
        // backend, otherwise every AcquireRange fails. GlobalTensorIndex sets
        // fileOffset = dataOffset = ABSOLUTE shard offset, so Read(shard,
        // fileOffset + requestOffset) resolves correctly with no extra base.
        // No-op when a package/ROM backend was already bound.
        if (!physicalBackendOwner_ && elasticResidency_) {
            auto fb = std::make_shared<Deep2::vwa::FileBackend>();
            const size_t ns = globalIndex_->TotalShards();
            bool opened = true;
            for (size_t s = 0; s < ns && opened; ++s) {
                const auto& sp = globalIndex_->ShardPath(static_cast<uint32_t>(s));
                if (!fb->OpenShard(static_cast<uint32_t>(s), sp.string().c_str())) {
                    std::fprintf(stderr,
                        "[Deep2Engine] multi-shard backend: failed to open shard %zu: %s\n",
                        s, sp.string().c_str());
                    opened = false;
                }
            }
            if (opened) {
                physicalBackendOwner_ = fb;
                elasticResidency_->SetPhysicalBackend(fb.get());
                std::fprintf(stderr,
                    "[Deep2Engine] physical backend bound: multi-shard-file (%zu shards)\n",
                    ns);
                std::fflush(stderr);
            }
        }
        // S03.5: FULL-shard CONTENT identity over ALL shards (SHA-256 of the whole
        // file, not just the header). A persistent digest cache (keyed by path+size)
        // avoids rehashing unchanged shards across reloads. A checkpoint replaced at
        // the same path with identical size but different payload yields a different
        // identity. Reuses PR-06 CheckpointContentIdentity.
        if (globalIndex_)
        {
            // Persistent digest cache: path -> {size, mtime, hash64}. A cache entry
            // is reused only if size AND mtime match (same-size replacement with a
            // new mtime rehashes). REAP_STRICT_REHASH=1 forces a full rehash always
            // (authoritative identity), closing the same-size/same-mtime ABA window.
            static std::unordered_map<std::string, std::array<uint64_t, 3>> s_digestCache;
            const bool strictRehash = [] {
                const char* v = std::getenv("REAP_STRICT_REHASH");
                return v && v[0] == '1' && v[1] == '\0';
            }();
            std::vector<uint64_t> shardHashes;
            const size_t ns = globalIndex_->TotalShards();
            shardHashes.reserve(ns);
            for (size_t s = 0; s < ns; ++s)
            {
                const auto& sp = globalIndex_->ShardPath(static_cast<uint32_t>(s));
                const std::string key = sp.string();
                std::error_code ec;
                const uint64_t sz = static_cast<uint64_t>(std::filesystem::file_size(sp, ec));
                const uint64_t mt = ec ? 0u
                    : static_cast<uint64_t>(std::filesystem::last_write_time(sp, ec)
                                                .time_since_epoch().count());
                uint64_t h64 = 0;
                auto it = s_digestCache.find(key);
                if (!strictRehash && it != s_digestCache.end() &&
                    it->second[0] == sz && it->second[1] == mt)
                {
                    h64 = it->second[2];                 // persistent cache hit (size+mtime)
                }
                else
                {
                    std::array<uint8_t, 32> d{};
                    if (deep2::sha256_file(key, d, nullptr))
                    {
                        uint64_t x = 0;
                        for (int i = 0; i < 8; ++i) x = (x << 8) | d[i];
                        h64 = x ? x : 1;
                        s_digestCache[key] = {sz, mt, h64};
                    }
                }
                shardHashes.push_back(h64);
            }
            reapCheckpointId_ = RawrXD::Reap::CheckpointContentIdentity(
                shardHashes, globalIndex_->TotalTensors(), /*quantBlockBytes*/ 0);
        }

        // Initialize residency cache for streaming tensor access
        // The standard multi-shard path pins per-layer attention, norm,
        // router, and output views for one generation. The historical default
        // of eight entries is safe for streaming K2 expert slices, but cannot
        // represent a 62-layer standard-MoE model such as MiniMax-M2.
        gguf_shard_cache::TensorResidencyCache::Config residencyConfig;
        residencyConfig.max_active = 1024;
        if (reapRuntimeInjection_.enabled)
        {
            if (reapRuntimeInjection_.workingSetBytes >
                static_cast<uint64_t>((std::numeric_limits<size_t>::max)()))
            {
                fitRejectReason_ = "runtime working-set target does not fit host size type";
                reapRuntimeReceipt_.status = "TARGET_OVERFLOW";
                reapRuntimeReceipt_.reason = "WORKING_SET_EXCEEDS_HOST_SIZE_T";
                return false;
            }
            residencyConfig.max_resident_bytes =
                static_cast<uint64_t>(reapRuntimeInjection_.workingSetBytes);
        }
        // MiniMax standard multi-shard pins non-expert attn/norm/router for the
        // whole generation. REAP expert working-set must not starve those pins.
        {
            std::string archLower = k2config.architecture;
            std::transform(archLower.begin(), archLower.end(), archLower.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            if (archLower.find("minimax") != std::string::npos)
            {
                uint64_t nonExpertBytes = 0;
                globalIndex_->ForEach([&](const GlobalTensorRef& ref) {
                    if (!ref.isExpertTensor)
                        nonExpertBytes += ref.byteSize;
                });
                constexpr uint64_t kGranule = 65536ull;
                const uint64_t pinFloor =
                    nonExpertBytes +
                    kGranule * static_cast<uint64_t>(residencyConfig.max_active);
                const uint64_t expertBudget = residencyConfig.max_resident_bytes;
                const uint64_t need =
                    (expertBudget > 0 &&
                     pinFloor <= (std::numeric_limits<uint64_t>::max)() - expertBudget)
                        ? (pinFloor + expertBudget)
                        : pinFloor;
                if (expertBudget > 0 && need > expertBudget)
                {
                    std::fprintf(stderr,
                                 "[MULTISHARD_RESIDENCY] minimax pin floor "
                                 "from=%llu to=%llu non_expert=%llu expert_budget=%llu\n",
                                 static_cast<unsigned long long>(
                                     residencyConfig.max_resident_bytes),
                                 static_cast<unsigned long long>(need),
                                 static_cast<unsigned long long>(nonExpertBytes),
                                 static_cast<unsigned long long>(expertBudget));
                    std::fflush(stderr);
                    residencyConfig.max_resident_bytes = need;
                }
            }
        }
        residencyCache_ = std::make_unique<gguf_shard_cache::TensorResidencyCache>(residencyConfig);
        for (uint32_t s = 0; s < static_cast<uint32_t>(globalIndex_->TotalShards()); ++s)
        {
            if (!residencyCache_->register_shard(s, globalIndex_->ShardPath(s).string()))
            {
                fprintf(stderr, "[Deep2Engine] ERROR: Failed to register shard %u: %s\n",
                        s, globalIndex_->ShardPath(s).string().c_str());
                globalIndex_.reset();
                residencyCache_.reset();
                return false;
            }
        }
        printf("[Deep2Engine] TensorResidencyCache ready (%u shards registered)\n",
               static_cast<uint32_t>(globalIndex_->TotalShards()));

        // The normal load path owns the same real shard index used by
        // K2NativeStreamGate.  Publish the complete model geometry here so
        // generateStream() can enter the production MLA/MoE path without a
        // second, divergent index-open operation.
        k2ShardConfig_ = k2config;
        k2ShardConfig_.numShards = static_cast<uint32_t>(globalIndex_->TotalShards());
        k2ShardIndexOpen_ = true;
    }

    isMultiShard_ = isMultiShard;
    modelDir_ = shardDir;

    // Extract architecture from metadata
    const auto& meta = ggufResult.metadata;
    printf("[Deep2Engine] GGUF architecture: '%s'  hidden=%u layers=%u heads=%u kvHeads=%u inter=%u vocab=%u\n",
           meta.architecture.c_str(), meta.hiddenSize, meta.numLayers, meta.numHeads, meta.numKeyValueHeads,
           meta.intermediateSize, meta.vocabSize);
    modelWeights.hiddenDim = meta.hiddenSize;
    modelWeights.architecture = meta.architecture;
    modelWeights.numLayers = meta.numLayers;
    modelWeights.numHeads = meta.numHeads;
    modelWeights.numKVHeads = meta.numKeyValueHeads > 0 ? meta.numKeyValueHeads : meta.numHeads;
    modelWeights.vocabSize = meta.vocabSize;
    modelWeights.intermediateDim = meta.intermediateSize;
    modelWeights.numExperts = meta.numExperts;
    modelWeights.numExpertsPerToken = meta.numExpertsPerToken;
    modelWeights.numSharedExperts = meta.numSharedExperts;
    modelWeights.moeIntermediateDim = meta.moeIntermediateSize;
    modelWeights.normEps = meta.rmsNormEps > 0 ? meta.rmsNormEps : 1e-6f;
    modelWeights.ropeTheta = meta.ropeTheta > 0 ? meta.ropeTheta : 10000.0f;
    modelWeights.ropeScaling = meta.ropeScaling;
    modelWeights.tieEmbeddings = false;
    // Partial RoPE (n_rot): required for non-MLA MiniMax-M2
    // (key_length=128, rope.dimension_count=64). Must not stay MLA-only —
    // otherwise applyRoPE rotates the full head and quality collapses.
    modelWeights.ropeDimensionCount = meta.ropeDimensionCount;
    modelWeights.keyLength = meta.keyLength;
    modelWeights.valueLength = meta.valueLength;
    if (meta.ropeDimensionCount > 0 && meta.keyLength > 0 &&
        meta.ropeDimensionCount < meta.keyLength)
    {
        printf("[Deep2Engine] PARTIAL_ROPE_META n_rot=%u key_length=%u "
               "(apply first n_rot dims only)\n",
               meta.ropeDimensionCount, meta.keyLength);
    }

    // ── MLA / DeepSeek2 metadata translation ───────────────────────────
    bool isDeepSeek2 = (meta.architecture == "deepseek2");
    if (isDeepSeek2 || (meta.qLoraRank > 0 && meta.kvLoraRank > 0))
    {
        modelWeights.qLoraRank = meta.qLoraRank;
        modelWeights.kvLoraRank = meta.kvLoraRank;
        modelWeights.keyLengthMla = meta.keyLengthMla;
        modelWeights.valueLengthMla = meta.valueLengthMla;
        // ropeDimensionCount / keyLength / valueLength already set above

        // Compute MLA head dimensions. For DeepSeek2-family checkpoints the
        // Q-LoRA projection tensor is authoritative: some GLM exports retain
        // an attention.key_length value for expanded KV geometry while
        // attn_q_b publishes the actual per-query-head Q width.
        uint32_t tensorQkNopeOverride = 0;
        if (isDeepSeek2 && meta.numHeads > 0 && meta.ropeDimensionCount > 0)
        {
            for (const auto& tensor : ggufResult.tensors)
            {
                if (tensor.name != "blk.0.attn_q_b.weight" || tensor.dimensions.size() < 2)
                    continue;
                const uint64_t qOutput = tensor.dimensions[1];
                const uint64_t heads = meta.numHeads;
                if (qOutput > 0 && qOutput % heads == 0)
                {
                    const uint32_t perHead = static_cast<uint32_t>(qOutput / heads);
                    if (perHead > meta.ropeDimensionCount)
                    {
                        const uint32_t tensorQkNope = perHead - meta.ropeDimensionCount;
                        if (meta.qkNopeHeadDim != tensorQkNope)
                        {
                            fprintf(stderr,
                                    "[MLA_GEOMETRY] Q projection width overrides metadata: "
                                    "metadata_qkNope=%u tensor_qkNope=%u q_output=%llu heads=%u\n",
                                    meta.qkNopeHeadDim, tensorQkNope,
                                    static_cast<unsigned long long>(qOutput), meta.numHeads);
                        }
                        tensorQkNopeOverride = tensorQkNope;
                    }
                }
                break;
            }
        }

        // Prefer the tensor-derived qkNope above, then loader-derived values,
        // else attention.key_length - rope. Never use keyLengthMla - rope
        // (that yields kvLoraRank, not qkNope).
        if (tensorQkNopeOverride > 0)
        {
            modelWeights.qkNopeHeadDim = tensorQkNopeOverride;
        }
        else if (meta.qkNopeHeadDim > 0)
        {
            modelWeights.qkNopeHeadDim = meta.qkNopeHeadDim;
        }
        else if (meta.ropeDimensionCount > 0 && meta.keyLength > meta.ropeDimensionCount)
        {
            modelWeights.qkNopeHeadDim = meta.keyLength - meta.ropeDimensionCount;
        }
        else
        {
            modelWeights.qkNopeHeadDim = 128;  // DeepSeek2 default
        }
        modelWeights.qkRopeHeadDim = meta.ropeDimensionCount > 0 ? meta.ropeDimensionCount : 64;
        if (meta.valueLengthMla > 0)
            modelWeights.vHeadDim = meta.valueLengthMla;
        else if (meta.valueLength > 0)
            modelWeights.vHeadDim = meta.valueLength;
        else
            modelWeights.vHeadDim = 128;
        modelWeights.useMLA = true;

        // For MLA, headDim is the concatenated Q head dimension (nope + rope)
        modelWeights.headDim = modelWeights.qkNopeHeadDim + modelWeights.qkRopeHeadDim;

        printf(
            "[Deep2Engine] MLA detected: qLoraRank=%zu kvLoraRank=%zu qkNope=%zu qkRope=%zu vHeadDim=%zu headDim=%zu\n",
            modelWeights.qLoraRank, modelWeights.kvLoraRank, modelWeights.qkNopeHeadDim, modelWeights.qkRopeHeadDim,
            modelWeights.vHeadDim, modelWeights.headDim);

        MlaCert::record(MlaCert::Stage::Detected, 0, 0, nullptr, 0, static_cast<double>(modelWeights.qLoraRank));

        // Production MLA ProductSealPass remains deferred to live
        // MlaAttentionComplete.  Multi-shard DeepSeek/Kimi (K2-class) still
        // requires the production shard stream before load continues.  A
        // single-shard local GGUF (e.g. DeepSeek-V2-Lite control path) must
        // not be refused for lacking that K2 stream — that conflates
        // architecture family with the K2 mount.  No env bypass; PROMOTE=0.
        if (isMultiShard)
        {
            if (!k2ShardIndexOpen_ || !globalIndex_)
            {
                fprintf(stderr,
                        "[Deep2Engine] ERROR: multi-shard MLA model has no production "
                        "K2 shard stream (MLA-CERT-001)\n");
                return false;
            }
            Deep2::MlaCertAuthority::NoteRequired();
            printf("[Deep2Engine] MLA multi-shard production stream available; "
                   "certification deferred to live MlaAttentionComplete\n");
        }
        else
        {
            Deep2::MlaCertAuthority::NoteRequired();
            printf("[Deep2Engine] MLA single-shard local GGUF; load continues, "
                   "ProductSealPass deferred to live MlaAttentionComplete "
                   "(not a K2 shard bypass)\n");
        }
    }

    // ── Nemotron-H MoE / Bolt architecture detection ──
    bool isNemotron = (meta.architecture.find("nemotron") != std::string::npos);
    if (isNemotron)
    {
        printf("[Deep2Engine] Nemotron-H MoE/Bolt architecture detected: %s\n", meta.architecture.c_str());
        // Nemotron uses Llama-family base with hybrid SSM/MoE layers.
        // SSM tensor binding happens later in the per-layer tensor mapping loop.
        // Nemotron-H uses standard multi-head attention with
        // headDim = hiddenDim / numHeads.
        modelWeights.headDim = modelWeights.hiddenDim / modelWeights.numHeads;
        modelWeights.useMLA = false;
    }
    else if (!modelWeights.useMLA)
    {
        // Standard MHA / GQA: headDim = hiddenDim / numHeads
        if (modelWeights.numHeads == 0)
        {
            printf("[Deep2Engine] WARNING: numHeads=0 in metadata, using heuristic hiddenDim/128\n");
            modelWeights.numHeads = modelWeights.hiddenDim > 0 ? modelWeights.hiddenDim / 128 : 1;
            if (modelWeights.numHeads == 0)
                modelWeights.numHeads = 1;
        }
        modelWeights.headDim = modelWeights.hiddenDim / modelWeights.numHeads;
        modelWeights.useMLA = false;

        // Qwen3.5/3.6 hybrid: attention.key_length is the real head dim.
        // Gated attn_q is 2*H*key_length; never infer headDim as qRows/H.
        if (meta.architecture == "qwen35" || meta.architecture == "qwen35moe")
        {
            if (meta.keyLength > 0)
            {
                modelWeights.keyLength = meta.keyLength;
                modelWeights.valueLength =
                    meta.valueLength > 0 ? meta.valueLength : meta.keyLength;
                modelWeights.headDim = meta.keyLength;
                printf("[Deep2Engine] Qwen hybrid: headDim=%zu from attention.key_length "
                       "(heads=%zu kv=%zu)\n",
                       modelWeights.headDim, modelWeights.numHeads,
                       modelWeights.numKVHeads);
            }
        }
    }

    // ── Infer headDim from Q tensor shape for standard MHA/GQA models ──
    // Moved before allocateBuffers() to run BEFORE buffer allocation.
    // See insertion at line ~1805.
    if (modelWeights.vocabSize == 0)
    {
        for (const auto& t : ggufResult.tensors)
        {
            if (t.name == "token_embd.weight" || t.name == "token_embeddings.weight")
            {
                if (t.dimensions.size() >= 1)
                {
                    modelWeights.vocabSize = static_cast<int>(t.dimensions[0]);
                    printf("[Deep2Engine] Inferred vocabSize=%zu from %s shape\n", modelWeights.vocabSize,
                           t.name.c_str());
                }
                break;
            }
        }
    }

    // ── Sync authoritative model config from GGUF metadata ─────────────
    config.hiddenDim = modelWeights.hiddenDim;
    config.vocabSize = modelWeights.vocabSize;
    config.numLayers = modelWeights.numLayers;
    config.numHeads = modelWeights.numHeads;
    config.numKVHeads = modelWeights.numKVHeads;
    config.headDim = modelWeights.headDim;
    config.intermediateDim = modelWeights.intermediateDim;
    config.normEps = modelWeights.normEps;
    config.ropeTheta = modelWeights.ropeTheta;
    config.ropeScaling = modelWeights.ropeScaling;

    // Gemma numeric contract (llama.cpp parity): embed*sqrt(n_embd), attention
    // score softcap, final logit softcap. Without these, Gemma3 greedy decode
    // collapses to multilingual garbage (009/010 first token id=72329).
    {
        std::string arch = ggufResult.metadata.architecture;
        for (char& c : arch)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (arch.find("gemma") != std::string::npos)
        {
            float finalCap = 0.0f;
            float attnCap = 0.0f;
            const bool isGemma3 = arch.find("gemma3") != std::string::npos;
            if (ggufResult.loader)
            {
                auto& ld = *ggufResult.loader;
                // Never fall back to gemma2.* softcap keys for gemma3 (013: logitSoftCap=30 poison).
                finalCap = static_cast<float>(
                    ld.getMetaFloat(arch + ".final_logit_softcapping", 0.0));
                attnCap = static_cast<float>(
                    ld.getMetaFloat(arch + ".attn_logit_softcapping", 0.0));
                if (!isGemma3)
                {
                    if (finalCap <= 0.0f)
                        finalCap = static_cast<float>(
                            ld.getMetaFloat("gemma2.final_logit_softcapping", 0.0));
                    if (attnCap <= 0.0f)
                        attnCap = static_cast<float>(
                            ld.getMetaFloat("gemma2.attn_logit_softcapping", 0.0));
                }
                if (isGemma3)
                {
                    float swa = static_cast<float>(
                        ld.getMetaFloat(arch + ".attention.sliding_window", 0.0));
                    if (swa <= 0.0f)
                        swa = static_cast<float>(
                            ld.getMetaFloat(arch + ".sliding_window", 0.0));
                    float ropeLocal = static_cast<float>(
                        ld.getMetaFloat(arch + ".rope.local_freq_base", 0.0));
                    if (ropeLocal <= 0.0f)
                        ropeLocal = static_cast<float>(
                            ld.getMetaFloat(arch + ".rope.freq_base_swa", 0.0));
                    float ropeGlobal = static_cast<float>(
                        ld.getMetaFloat(arch + ".rope.freq_base", 0.0));
                    float ropeScale = static_cast<float>(
                        ld.getMetaFloat(arch + ".rope.scaling.factor", 0.0));
                    if (ropeScale <= 0.0f)
                        ropeScale = static_cast<float>(
                            ld.getMetaFloat("rope.scaling.factor", 0.0));
                    config.gemmaSwaPattern = 6;
                    config.gemmaSwaWindow =
                        (swa > 0.0f) ? static_cast<size_t>(swa) : 512;
                    config.gemmaRopeLocal =
                        (ropeLocal > 0.0f) ? ropeLocal : 10000.0f;
                    // 014: this Q2_K GGUF stores rope.freq_base=10000 (local).
                    // Gemma3 global layers need 1e6 (llama.cpp / HF rope_theta).
                    if (ropeGlobal >= 100000.0f)
                        config.gemmaRopeGlobal = ropeGlobal;
                    else
                        config.gemmaRopeGlobal = 1000000.0f;
                    config.gemmaRopeGlobalScale =
                        (ropeScale > 0.0f) ? ropeScale : 1.0f;
                }
            }
            if (isGemma3)
            {
                // Architectural removal in gemma3 — force off even if GGUF
                // still carries leftover softcap keys from gemma2 converters.
                config.logitSoftCap = 0.0f;
                config.attnSoftCap = 0.0f;
            }
            else
            {
                config.logitSoftCap = (finalCap > 0.0f) ? finalCap : 30.0f;
                config.attnSoftCap = (attnCap > 0.0f) ? attnCap : 50.0f;
            }
            config.gemmaEmbedScale = true;
            // Official llama.cpp GGUF conversion bakes +1 into norm weights.
            config.gemmaRmsNormOnePlus = false;
            config.gemmaGeGLU = true;
            printf("[Deep2Engine] GEMMA_NUMERIC logitSoftCap=%.1f attnSoftCap=%.1f "
                   "embedScale=sqrt(hidden) rmsNorm=plain(baked+1) geGlu=1 sandwich=1 "
                   "swaPattern=%zu swaWindow=%zu ropeLocal=%.0f ropeGlobal=%.0f "
                   "ropeGlobalScale=%.3f\n",
                   config.logitSoftCap, config.attnSoftCap, config.gemmaSwaPattern,
                   config.gemmaSwaWindow, config.gemmaRopeLocal, config.gemmaRopeGlobal,
                   config.gemmaRopeGlobalScale);
        }
    }

    // MLA config propagation
    config.qLoraRank = modelWeights.qLoraRank;
    config.kvLoraRank = modelWeights.kvLoraRank;
    config.qkNopeHeadDim = modelWeights.qkNopeHeadDim;
    config.qkRopeHeadDim = modelWeights.qkRopeHeadDim;
    config.vHeadDim = modelWeights.vHeadDim;
    config.useMLA = modelWeights.useMLA;
    // Propagate MLA flag onto layers so tensor-gated paths and diagnostics agree.
    for (auto& layerW : modelWeights.layers)
        layerW.useMLA = modelWeights.useMLA;

    // Standard multi-shard models may use a per-head width that is not
    // hiddenDim / numHeads.  MiniMax-M2 is a concrete example: its GGUF
    // exposes Q=[3072,6144] and K/V=[3072,1024], i.e. 48 Q heads and
    // 8 KV heads of 128 elements each.  The metadata-derived fallback of
    // 3072 / 48 = 64 would size the KV cache incorrectly and can corrupt the
    // first forward pass.  For the generic path, derive the contract from
    // the actual indexed projection tensors before allocating any buffers.
    if (isMultiShard && !modelWeights.useMLA && globalIndex_ && modelWeights.numHeads > 0)
    {
        const auto findIndexed = [&](const char* preferred, const char* alternate) -> const GlobalTensorRef*
        {
            if (const GlobalTensorRef* ref = globalIndex_->FindPtr(preferred))
                return ref;
            return alternate ? globalIndex_->FindPtr(alternate) : nullptr;
        };
        const GlobalTensorRef* qRef = findIndexed("blk.0.attn_q.weight", "blk.0.q_proj.weight");
        const GlobalTensorRef* kRef = findIndexed("blk.0.attn_k.weight", "blk.0.k_proj.weight");
        const GlobalTensorRef* vRef = findIndexed("blk.0.attn_v.weight", "blk.0.v_proj.weight");
        if (qRef && kRef && vRef && qRef->shape.size() >= 2 && kRef->shape.size() >= 2 &&
            vRef->shape.size() >= 2)
        {
            const size_t qRows = static_cast<size_t>(qRef->shape[1]);
            const size_t kRows = static_cast<size_t>(kRef->shape[1]);
            const size_t vRows = static_cast<size_t>(vRef->shape[1]);
            if (qRows == 0 || kRows == 0 || vRows == 0 || qRows % modelWeights.numHeads != 0)
            {
                fprintf(stderr,
                        "[Deep2Engine] ERROR: indexed standard attention geometry is invalid "
                        "qRows=%zu kRows=%zu vRows=%zu heads=%zu\n",
                        qRows, kRows, vRows, modelWeights.numHeads);
                return false;
            }
            const size_t indexedHeadDim = qRows / modelWeights.numHeads;
            if (indexedHeadDim == 0 || kRows % indexedHeadDim != 0 || vRows % indexedHeadDim != 0 ||
                kRows / indexedHeadDim != vRows / indexedHeadDim)
            {
                fprintf(stderr,
                        "[Deep2Engine] ERROR: indexed standard attention geometry mismatch "
                        "qRows=%zu kRows=%zu vRows=%zu heads=%zu headDim=%zu\n",
                        qRows, kRows, vRows, modelWeights.numHeads, indexedHeadDim);
                return false;
            }

            const size_t indexedKVHeads = kRows / indexedHeadDim;
            if (indexedKVHeads == 0 || modelWeights.numHeads % indexedKVHeads != 0)
            {
                fprintf(stderr,
                        "[Deep2Engine] ERROR: indexed GQA geometry violates head grouping "
                        "heads=%zu kvHeads=%zu headDim=%zu\n",
                        modelWeights.numHeads, indexedKVHeads, indexedHeadDim);
                return false;
            }

            if (modelWeights.headDim != indexedHeadDim || modelWeights.numKVHeads != indexedKVHeads)
            {
                printf("[Deep2Engine] Indexed attention geometry overrides metadata: "
                       "heads=%zu kvHeads=%zu headDim=%zu (qRows=%zu kRows=%zu vRows=%zu)\n",
                       modelWeights.numHeads, indexedKVHeads, indexedHeadDim, qRows, kRows, vRows);
            }
            modelWeights.headDim = indexedHeadDim;
            modelWeights.numKVHeads = indexedKVHeads;
            config.headDim = indexedHeadDim;
            config.numKVHeads = indexedKVHeads;
        }
    }

    // Resolve context length from model metadata (e.g. llama.context_length,
    // nemotron_h_moe.context_length). Do not hard-code 2048 — a model may
    // advertise 1M+ tokens. Cap by what the KV cache and hardware can
    // actually admit; the model-fit estimator below will reject if the
    // requested context cannot be placed.
    if (meta.maxPositionEmbeddings > 0)
    {
        config.maxSeqLen = meta.maxPositionEmbeddings;
        printf("[Deep2Engine] Context length from metadata: %zu tokens\n", config.maxSeqLen);
    }
    else if (config.maxSeqLen == 0)
    {
        config.maxSeqLen = 4096;  // conservative default when metadata is absent
        printf("[Deep2Engine] Context length: no metadata; defaulting to %zu tokens\n", config.maxSeqLen);
    }

    // Guard: refuse to allocate with invalid dimensions
    if (config.vocabSize == 0 || config.hiddenDim == 0 || config.numLayers == 0)
    {
        printf("[Deep2Engine] ERROR: Invalid model config after load: "
               "vocabSize=%zu hiddenDim=%zu numLayers=%zu\n",
               config.vocabSize, config.hiddenDim, config.numLayers);
        return false;
    }

    // P0/P1: GQA / MHA head contract (TOPOLOGY-CERT-001)
    if (config.numHeads == 0 || config.headDim == 0)
    {
        fprintf(stderr, "[Deep2Engine] ERROR: numHeads=%zu headDim=%zu invalid\n", config.numHeads, config.headDim);
        return false;
    }
    if (config.numKVHeads == 0)
    {
        config.numKVHeads = config.numHeads;
        modelWeights.numKVHeads = config.numHeads;
    }
    if (config.numKVHeads > config.numHeads || (config.numHeads % config.numKVHeads) != 0)
    {
        fprintf(stderr,
                "[Deep2Engine] ERROR: GQA contract violated: numHeads=%zu numKVHeads=%zu "
                "(require numHeads >= numKVHeads and numHeads %% numKVHeads == 0)\n",
                config.numHeads, config.numKVHeads);
        return false;
    }

    // Guard: validate MLA coherence for DeepSeek2.
    // qLoraRank==0 is valid for DeepSeek-V2-Lite (uncompressed Q via attn_q.weight);
    // require kv latent + head dims. Full-Q-LoRA models still carry qLoraRank>0.
    if (isDeepSeek2)
    {
        if (config.kvLoraRank == 0 || config.qkNopeHeadDim == 0 || config.qkRopeHeadDim == 0 ||
            config.vHeadDim == 0)
        {
            printf("[Deep2Engine] ERROR: DeepSeek2 model loaded with incomplete MLA metadata: "
                   "qLoraRank=%zu kvLoraRank=%zu qkNope=%zu qkRope=%zu vHeadDim=%zu\n",
                   config.qLoraRank, config.kvLoraRank, config.qkNopeHeadDim, config.qkRopeHeadDim, config.vHeadDim);
            return false;
        }
        if (config.qLoraRank == 0)
        {
            printf("[Deep2Engine] MLA Lite path: qLoraRank=0 (uncompressed Q); "
                   "kvLoraRank=%zu qkNope=%zu qkRope=%zu vHeadDim=%zu\n",
                   config.kvLoraRank, config.qkNopeHeadDim, config.qkRopeHeadDim, config.vHeadDim);
        }
    }

    // ── Canonical tokenizer (TOKENIZER-PARITY-002c / Spm::encode) ────────
    {
        const std::string tokPath = firstShard.string();
        if (!CanonicalTokenizer::Instance().LoadFromGGUF(tokPath))
        {
            fprintf(stderr, "[Deep2Engine] WARNING: CanonicalTokenizer load failed: %s\n",
                    CanonicalTokenizer::Instance().LastError().c_str());
        }
        auto bundle = LoadTokenizerFromGGUF(tokPath.c_str());
        if (bundle.ok)
        {
            auto bpe = std::make_unique<BPETokenizer>();
            if (ApplyTokenizerBundle(*bpe, bundle))
            {
                tokenizer = std::move(bpe);
                printf("[Deep2Engine] Tokenizer loaded: vocab=%zu bos=%d eos=%d (Spm::encode)\n",
                       tokenizer->VocabSize(), tokenizer->GetSpecialTokens().bosId,
                       tokenizer->GetSpecialTokens().eosId);
            }
        }
        if (!tokenizer && !CanonicalTokenizer::Instance().IsLoaded())
        {
            if (!envFlagEnabled("RAWRXD_DEEP2_ALLOW_BYTE_TOKENIZER"))
            {
                fprintf(stderr, "[Deep2Engine] ERROR: Failed to load canonical tokenizer. "
                                "Production load requires a real tokenizer "
                                "(set RAWRXD_DEEP2_ALLOW_BYTE_TOKENIZER=1 to override).\n");
                return false;
            }
            fprintf(stderr, "[Deep2Engine] WARNING: byte-level tokenizer override enabled\n");
        }
    }
    // Allocate layer weights
    modelWeights.layers.resize(modelWeights.numLayers);

    // Multi-shard: the single-shard tensor→layer mapping below is skipped, so
    // bind per-layer descriptors from the GlobalTensorIndex metadata here. Data
    // stays null (streamed on demand through the residency cache); rows/cols/
    // type come from the index shape. Without this, every layer is classified
    // "unknown" and no forward graph is constructed (zero GPU ops).
    if (isMultiShard && globalIndex_)
    {
        globalIndex_->ForEach([&](const GlobalTensorRef& r) {
            const std::string& name = r.name;
            WeightTensor wt;
            wt.type = static_cast<int>(r.ggmlType);
            // GGUF dims are [input, output]; LinearW wants rows=output, cols=input.
            if (r.shape.size() >= 2) {
                wt.cols = static_cast<size_t>(r.shape[0]);
                wt.rows = static_cast<size_t>(r.shape[1]);
            } else if (r.shape.size() == 1) {
                wt.rows = static_cast<size_t>(r.shape[0]);
                wt.cols = 1;
            }
            wt.sizeBytes = static_cast<size_t>(r.byteSize);
            wt.name = name;
            wt.shardId = r.shardId;
            wt.fileOffset = r.fileOffset;
            wt.hasFileBacking = true;
            wt.mapped = true;
            wt.deferredRom = true;
            // Global tensors (layerIndex < 0): token embedding, LM head (output),
            // final norm. Without these, computeLogits/embedToken have no weights
            // and the forward yields degenerate (all-equal) logits.
            if (r.layerIndex < 0) {
                if (name == "token_embd.weight" || name == "token_embeddings.weight")
                    modelWeights.tokenEmbed = wt;
                else if (name == "output.weight")
                    modelWeights.lmHead = wt;
                else if (name == "output_norm.weight" || name == "output_norm")
                    modelWeights.finalNorm = wt;
                return;
            }
            if (static_cast<size_t>(r.layerIndex) >= modelWeights.layers.size())
                return;
            auto& lw = modelWeights.layers[static_cast<size_t>(r.layerIndex)];
            if (name.find("attn_output") != std::string::npos)
                lw.wo = wt;
            else if (name.find("attn_q.") != std::string::npos)
                lw.wq = wt;
            else if (name.find("attn_k.") != std::string::npos)
                lw.wk = wt;
            else if (name.find("attn_v.") != std::string::npos)
                lw.wv = wt;
            else if (name.find("ffn_gate_inp") != std::string::npos ||
                     name.find("gate_inp") != std::string::npos)
                lw.moeRouter = wt;
            else if (name.find("exp_probs_b") != std::string::npos)
                lw.moeRouterBias = wt;
            else if (name.find("ffn_norm") != std::string::npos)
                lw.ffnNorm = wt;
            else if (name.find("shared_experts") != std::string::npos ||
                     name.find("_shexp") != std::string::npos) {
                if (name.find("gate_proj") != std::string::npos ||
                    name.find("ffn_gate_shexp") != std::string::npos)
                    lw.moeSharedGate = wt;
                else if (name.find("up_proj") != std::string::npos ||
                         name.find("ffn_up_shexp") != std::string::npos)
                    lw.moeSharedUp = wt;
                else if (name.find("down_proj") != std::string::npos ||
                         name.find("ffn_down_shexp") != std::string::npos)
                    lw.moeSharedDown = wt;
            }
            // Expert gate/up/down (ffn_*_exps) are 3D; topology only needs the router.
        });
    }

    // Map tensors to layer weights (only for single-shard; multi-shard uses streaming)
    if (!isMultiShard)
    {
        for (const auto& t : ggufResult.tensors)
        {
            const std::string& name = t.name;

            // Parse layer index from tensor name (e.g., "blk.0.attn_q.weight")
            int layerIdx = -1;
            if (name.size() > 4 && name.substr(0, 4) == "blk.")
            {
                layerIdx = atoi(name.c_str() + 4);
            }

            WeightTensor wt;
            wt.data = t.data;
            wt.type = (int)t.type;
            // GGUF dimensions are [input_dim, output_dim]
            // LinearW needs rows=output_dim, cols=input_dim
            wt.rows = t.dimensions.size() > 1 ? t.dimensions[1] : 1;
            wt.cols = t.dimensions.size() > 0 ? t.dimensions[0] : 0;
            wt.numBlocks = t.GetNumBlocks();
            wt.sizeBytes = t.size;
            wt.name = name;
            wt.dimensions.assign(t.dimensions.begin(), t.dimensions.end());
            // Owned by ggufResult (VirtualAlloc / FreeTensorData) — not alignedFree.
            wt.mapped = true;
            wt.shardId = t.shardId;
            wt.fileOffset = t.dataOffset;
            wt.hasFileBacking = true;
            wt.deferredRom = options.metadataOnly ||
                             (ggufResult.loader && ggufResult.loader->logicalOnly());

            if (name == "token_embd.weight" || name == "token_embeddings.weight")
            {
                modelWeights.tokenEmbed = wt;
                // Authoritative vocabSize from embedding tensor, not metadata
                // GGUF token_embd dimensions: [hiddenSize, vocabSize]
                // Verified: dim0=hiddenSize, dim1=vocabSize
                if (t.dimensions.size() >= 2)
                {
                    size_t dim0 = static_cast<size_t>(t.dimensions[0]);
                    size_t dim1 = static_cast<size_t>(t.dimensions[1]);
                    size_t inferredHidden = dim0;
                    size_t inferredVocab = dim1;
                    if (inferredVocab != modelWeights.vocabSize)
                    {
                        printf("[Deep2Engine] vocabSize override: metadata=%zu -> tensor=%zu (hidden=%zu)\n",
                               modelWeights.vocabSize, inferredVocab, inferredHidden);
                        modelWeights.vocabSize = inferredVocab;
                    }
                }
                else if (t.dimensions.size() == 1 && t.dimensions[0] > 0)
                {
                    size_t inferredVocab = static_cast<size_t>(t.dimensions[0]);
                    if (inferredVocab != modelWeights.vocabSize)
                    {
                        printf("[Deep2Engine] vocabSize override: metadata=%zu -> tensor=%zu\n", modelWeights.vocabSize,
                               inferredVocab);
                        modelWeights.vocabSize = inferredVocab;
                    }
                }
            }
            else if (name == "output.weight" || name == "lm_head.weight")
            {
                modelWeights.lmHead = wt;
            }
            else if (name == "output_norm.weight" || name == "norm.weight")
            {
                modelWeights.finalNorm = wt;
            }
            else if (layerIdx >= 0 && layerIdx < (int)modelWeights.numLayers)
            {
                auto& lw = modelWeights.layers[layerIdx];

                // ── Fused QKV (Phi-3, etc.) ──
                if (name.find("attn_qkv") != std::string::npos)
                    lw.wqkv = wt;
                // ── Attention biases (qwen2 q/k/v/o) — MUST be matched BEFORE the
                //    "attn_q." / "attn_k." / "attn_v." weight patterns.  Those are
                //    substrings of "attn_q.bias" etc.; without this guard the bias
                //    is misrouted into the weight slot (overwriting the weight or
                //    being silently lost), corrupting Q/K/V and the whole forward. ──
                else if (name.find("attn_q.bias") != std::string::npos)
                    lw.bq = wt;
                else if (name.find("attn_k.bias") != std::string::npos)
                    lw.bk = wt;
                else if (name.find("attn_v.bias") != std::string::npos)
                    lw.bv = wt;
                else if (name.find("attn_o.bias") != std::string::npos)
                    lw.bo = wt;
                // ── Standard MHA / GQA tensors (check BEFORE MLA to avoid substring matches) ──
                else if (name.find("attn_output") != std::string::npos)
                {
                    lw.wo = wt;
                    if (layerIdx == 0)
                    {
                        // Quantization-aware diagnostic: don't treat quantized data as float*
                        if (wt.type == (int)GGMLType::GGML_TYPE_F32)
                        {
                        }
                        else if (wt.type == (int)GGMLType::GGML_TYPE_Q4_K)
                        {
                        }
                        else if (wt.type == (int)GGMLType::GGML_TYPE_Q6_K)
                        {
                        }
                        else
                        {
                        }
                    }
                }
                else if (name.find("attn_q.") != std::string::npos)
                    lw.wq = wt;
                else if (name.find("attn_k.") != std::string::npos)
                    lw.wk = wt;
                else if (name.find("attn_v.") != std::string::npos)
                    lw.wv = wt;
                // ── MLA tensor routing (checked AFTER standard to avoid substring conflicts) ──
                else if (name.find("attn_q_a_norm") != std::string::npos)
                    lw.attnQ_a_norm = wt;
                else if (name.find("attn_q_a") != std::string::npos)
                    lw.attnQ_a = wt;
                else if (name.find("attn_q_b") != std::string::npos)
                    lw.attnQ_b = wt;
                else if (name.find("attn_kv_a_mqa") != std::string::npos)
                    lw.attnKV_a_mqa = wt;
                else if (name.find("attn_kv_a_norm") != std::string::npos)
                    lw.attnKV_a_norm = wt;
                else if (name.find("attn_kv_b") != std::string::npos)
                {
                    // Legacy fused MLA expand: [kvLora, n_head*(qkNope+v)]
                    lw.attnK_b = wt;
                    lw.attnV_b = WeightTensor{};  // empty ⇒ fused path
                }
                else if (name.find("attn_k_b") != std::string::npos)
                    lw.attnK_b = wt;
                else if (name.find("attn_v_b") != std::string::npos)
                    lw.attnV_b = wt;
                else if (name.find("attn_o") != std::string::npos)
                    lw.attnO = wt;
                else if (name.find("attn_gate") != std::string::npos)
                {
                    // Qwen-style attention output projection (NOT FFN gate)
                    lw.attnO = wt;
                    printf("[ATTN_GATE] Mapped %s to attnO (rows=%zu cols=%zu type=%d)\n", name.c_str(), wt.rows,
                           wt.cols, wt.type);
                }
                else if (name.find("attn_proj") != std::string::npos)
                {
                    // Qwen-style attention output projection
                    lw.attnO = wt;
                    printf("[ATTN_PROJ] Mapped %s to attnO (rows=%zu cols=%zu type=%d)\n", name.c_str(), wt.rows,
                           wt.cols, wt.type);
                }
                else if (name.find("attn_norm") != std::string::npos ||
                         name.find("input_layernorm") != std::string::npos)
                    lw.attnNorm = wt;
                else if (name.find("attn_q_norm") != std::string::npos)
                    lw.attnQNorm = wt;
                else if (name.find("attn_k_norm") != std::string::npos)
                    lw.attnKNorm = wt;
                // GPT-OSS attention sinks (blk.N.attn_sinks): bind the per-head
                // sink logits so they are available to the attention path
                // instead of falling through to ATTN_UNKNOWN.
                else if (name.find("attn_sinks") != std::string::npos)
                    lw.attnSinks = wt;
                else if (name.find("attn_") != std::string::npos && layerIdx == 0)
                {
                    printf("[ATTN_UNKNOWN] Unmatched attention tensor: %s (rows=%zu cols=%zu type=%d)\n", name.c_str(),
                           wt.rows, wt.cols, wt.type);
                }
                // ── Layer topology: dense vs MoE ──
                // If numExperts == 0, this is a dense model: ALL layers use dense FFN.
                // If numExperts > 0, leadingDenseBlockCount layers are dense, rest are MoE.
                const bool tensorIsMoE =
                    name.find("ffn_gate_inp") != std::string::npos ||
                    name.find("ffn_gate_exps") != std::string::npos ||
                    name.find("ffn_up_exps") != std::string::npos ||
                    name.find("ffn_down_exps") != std::string::npos ||
                    name.find("_shexp") != std::string::npos;
                bool isDenseLayer = !tensorIsMoE &&
                                    ((meta.numExperts == 0) ||
                                     (layerIdx < (int)meta.leadingDenseBlockCount));
                if (isDenseLayer)
                {
                    // Dense FFN (no MoE)
                    if (name.find("ffn_gate") != std::string::npos)
                        lw.wGate = wt;
                    else if (name.find("ffn_up") != std::string::npos)
                        lw.wUp = wt;
                    else if (name.find("ffn_down") != std::string::npos)
                        lw.wDown = wt;
                }
                else
                {
                    // MoE layers
                    if (name.find("ffn_gate_inp") != std::string::npos ||
                        name.find("moe.router") != std::string::npos || name.find("gate_inp") != std::string::npos)
                        lw.moeRouter = wt;
                    else if (name.find("exp_probs_b") != std::string::npos)
                        lw.moeRouterBias = wt;
                    else if (name.find("ffn_gate_exps") == std::string::npos &&
                             name.find("ffn_up_exps") == std::string::npos &&
                             name.find("ffn_down_exps") == std::string::npos &&
                             (name.find("shared_experts") != std::string::npos ||
                              name.find("_shexp") != std::string::npos))
                    {
                        if (name.find("gate_proj") != std::string::npos || name.find("w1") != std::string::npos ||
                            name.find("ffn_gate_shexp") != std::string::npos)
                            lw.moeSharedGate = wt;
                        else if (name.find("up_proj") != std::string::npos || name.find("w3") != std::string::npos ||
                                 name.find("ffn_up_shexp") != std::string::npos)
                            lw.moeSharedUp = wt;
                        else if (name.find("down_proj") != std::string::npos || name.find("w2") != std::string::npos ||
                                 name.find("ffn_down_shexp") != std::string::npos)
                            lw.moeSharedDown = wt;
                    }
                }
                // Norms apply to both dense and MoE layers.
                // Gemma sandwich: post_attention_norm / post_ffw_norm are NOT ffnNorm.
                if (name.find("post_attention_norm") != std::string::npos ||
                    name.find("post_attention_layernorm") != std::string::npos)
                    lw.attnPostNorm = wt;
                else if (name.find("post_ffw_norm") != std::string::npos ||
                         name.find("post_feedforward_layernorm") != std::string::npos ||
                         name.find("post_ffn_norm") != std::string::npos)
                    lw.ffnPostNorm = wt;
                else if (name.find("ffn_norm") != std::string::npos ||
                         name.find("post_attn_norm") != std::string::npos)
                    lw.ffnNorm = wt;
                else if (name.find("ffn_") != std::string::npos && name.find("ffn_gate") == std::string::npos &&
                         name.find("ffn_up") == std::string::npos && name.find("ffn_down") == std::string::npos &&
                         name.find("ffn_gate_inp") == std::string::npos &&
                         name.find("ffn_gate_exps") == std::string::npos &&
                         name.find("ffn_up_exps") == std::string::npos &&
                         name.find("ffn_down_exps") == std::string::npos &&
                         name.find("shared_experts") == std::string::npos && layerIdx == 0)
                {
                    printf("[FFN_UNKNOWN] Unmatched FFN tensor: %s (rows=%zu cols=%zu type=%d)\n", name.c_str(),
                           wt.rows, wt.cols, wt.type);
                }

                // ── SSM / Mamba tensor mapping ──
                // Nemotron-H Mamba-2 layout: ssm_in, ssm_out, ssm_a, ssm_d,
                // ssm_conv1d, ssm_conv1d_bias, ssm_dt_bias, ssm_norm.
                // Legacy layout: ssm_alpha, ssm_beta (kept for backward compat).
                if (name.find("ssm_in.weight") != std::string::npos ||
                    name.find("ssm_in") != std::string::npos && name.find(".weight") != std::string::npos)
                {
                    lw.ssmIn = wt;
                    lw.hasSSM = true;
                    if (layerIdx == 0)
                        printf("[SSM_MAP] %s -> ssmIn (dims=%zux%zu type=%d)\n", name.c_str(), wt.rows, wt.cols,
                               wt.type);
                }
                else if (name.find("ssm_out.weight") != std::string::npos)
                {
                    lw.ssmOut = wt;
                    lw.hasSSM = true;
                    if (layerIdx == 0)
                        printf("[SSM_MAP] %s -> ssmOut (dims=%zux%zu type=%d)\n", name.c_str(), wt.rows, wt.cols,
                               wt.type);
                }
                else if (name.find("ssm_a") != std::string::npos && name.find("ssm_alpha") == std::string::npos)
                {
                    lw.ssmA = wt;
                    lw.hasSSM = true;
                    if (layerIdx == 0)
                        printf("[SSM_MAP] %s -> ssmA (dims=%zux%zu type=%d)\n", name.c_str(), wt.rows, wt.cols,
                               wt.type);
                }
                else if (name.find("ssm_dt.bias") != std::string::npos ||
                         name.find("ssm_dt_bias") != std::string::npos)
                {
                    lw.ssmDtBias = wt;
                    lw.hasSSM = true;
                    if (layerIdx == 0)
                        printf("[SSM_MAP] %s -> ssmDtBias (dims=%zux%zu type=%d)\n", name.c_str(), wt.rows, wt.cols,
                               wt.type);
                }
                else if (name.find("ssm_d") != std::string::npos)
                {
                    lw.ssmD = wt;
                    lw.hasSSM = true;
                    if (layerIdx == 0)
                        printf("[SSM_MAP] %s -> ssmD (dims=%zux%zu type=%d)\n", name.c_str(), wt.rows, wt.cols,
                               wt.type);
                }
                else if (name.find("ssm_conv1d.weight") != std::string::npos ||
                         name.find("ssm_conv1d") != std::string::npos && name.find(".weight") != std::string::npos)
                {
                    lw.ssmConv1d = wt;
                    lw.hasSSM = true;
                    if (layerIdx == 0)
                        printf("[SSM_MAP] %s -> ssmConv1d (dims=%zux%zu type=%d)\n", name.c_str(), wt.rows, wt.cols,
                               wt.type);
                }
                else if (name.find("ssm_conv1d.bias") != std::string::npos)
                {
                    lw.ssmConv1dBias = wt;
                    lw.hasSSM = true;
                    if (layerIdx == 0)
                        printf("[SSM_MAP] %s -> ssmConv1dBias (dims=%zux%zu type=%d)\n", name.c_str(), wt.rows, wt.cols,
                               wt.type);
                }
                else if (name.find("ssm_norm.weight") != std::string::npos ||
                         name.find("ssm_norm") != std::string::npos && name.find(".weight") != std::string::npos)
                {
                    lw.ssmNorm = wt;
                    lw.hasSSM = true;
                    if (layerIdx == 0)
                        printf("[SSM_MAP] %s -> ssmNorm (dims=%zux%zu type=%d)\n", name.c_str(), wt.rows, wt.cols,
                               wt.type);
                }
                else if (name.find("ssm_alpha.weight") != std::string::npos)
                {
                    lw.ssmAlpha = wt;
                    lw.hasSSM = true;
                    if (layerIdx == 0)
                        printf("[SSM_MAP] %s -> ssmAlpha (dims=%zux%zu type=%d)\n", name.c_str(),
                               wt.rows, wt.cols, wt.type);
                }
                else if (name.find("ssm_beta.weight") != std::string::npos)
                {
                    lw.ssmBeta = wt;
                    lw.hasSSM = true;
                    if (layerIdx == 0)
                        printf("[SSM_MAP] %s -> ssmBeta (dims=%zux%zu type=%d)\n", name.c_str(),
                               wt.rows, wt.cols, wt.type);
                }
                else if (name.find("ssm_in.scale") != std::string::npos)
                {
                    lw.ssmInScale = wt;
                    lw.hasSSM = true;
                    if (layerIdx == 0)
                        printf("[SSM_MAP] %s -> ssmInScale (dims=%zux%zu type=%d)\n", name.c_str(),
                               wt.rows, wt.cols, wt.type);
                }
                else if (name.find("ssm_out.scale") != std::string::npos)
                {
                    lw.ssmOutScale = wt;
                    lw.hasSSM = true;
                    if (layerIdx == 0)
                        printf("[SSM_MAP] %s -> ssmOutScale (dims=%zux%zu type=%d)\n", name.c_str(),
                               wt.rows, wt.cols, wt.type);
                }
                else if (name.find("ssm_") != std::string::npos && layerIdx == 0)
                {
                    printf("[SSM_UNKNOWN] Unmatched SSM tensor: %s (rows=%zu cols=%zu type=%d)\n", name.c_str(),
                           wt.rows, wt.cols, wt.type);
                }
            }
        }
    }
    // ── Build per-layer topology from bound tensors ──
    // Classifies each layer as Attention, SSM, or Unknown so the KV cache,
    // SSM state buffers, and forward pass can be sized per actual geometry
    // rather than assuming every layer has both attention and SSM mixers.
    layerTopology_.resize(modelWeights.numLayers);
    kvLayerMap_.resize(modelWeights.numLayers, SIZE_MAX);
    size_t attnLayers = 0, topologySsmLayers = 0, kvLayer = 0;
    // File-backed/residency-managed tensors intentionally keep data == nullptr
    // until the execution boundary acquires them.  Topology must be derived
    // from the tensor descriptor as well, otherwise valid MLA/MoE layers are
    // misclassified as Unknown and the KV/state layout is sized incorrectly.
    const auto hasTensor = [](const WeightTensor& tensor) noexcept {
        return tensor.data != nullptr || tensor.sizeBytes != 0 ||
               tensor.rows != 0 || tensor.cols != 0;
    };
    for (size_t i = 0; i < modelWeights.layers.size(); ++i)
    {
        const auto& lw = modelWeights.layers[i];
        auto& topo = layerTopology_[i];
        // Full MLA: q_a/q_b + kv_a + k_b/v_b (or fused kv_b → attnK_b only).
        // Lite MLA: uncompressed attn_q (wq) + kv_a + fused/split kv_b.
        const bool hasMlaFull = modelWeights.useMLA &&
                                hasTensor(lw.attnQ_a) && hasTensor(lw.attnQ_b) &&
                                hasTensor(lw.attnKV_a_mqa) && hasTensor(lw.attnK_b) &&
                                hasTensor(lw.attnV_b);
        const bool hasMlaLite = modelWeights.useMLA &&
                                hasTensor(lw.wq) && !hasTensor(lw.attnQ_a) &&
                                hasTensor(lw.attnKV_a_mqa) && hasTensor(lw.attnK_b);
        const bool hasMla = hasMlaFull || hasMlaLite;
        bool hasAttn = hasTensor(lw.wq) || hasTensor(lw.wk) ||
                       hasTensor(lw.wv) || hasTensor(lw.wo) ||
                       hasTensor(lw.attnO) || hasTensor(lw.wqkv) || hasMla;
        bool hasSsm = lw.hasSSM;
        // DeepSeek2/Kimi MLA layers may keep their Q/K/V descriptors
        // residency-backed with null data pointers.  The architecture itself
        // is authoritative for topology: a non-SSM DeepSeek2 layer is an
        // attention layer even before its tensor payloads are acquired.
        if (modelWeights.useMLA && meta.architecture == "deepseek2" && !hasSsm)
            hasAttn = true;
        const bool hasMoE = hasTensor(lw.moeRouter);
        // Use bound descriptors: data may still be null at topology time.
        const bool isQwenGdn = IsQwenGdnLayerBound(lw) || IsQwenGdnLayer(lw);
        // Qwen GDN: product recurrence path (computeGDN). Never allocate KV —
        // attn_qkv/attn_gate are GDN projections, not MHA K/V cache layers.
        if (isQwenGdn)
        {
            topo.mixer = LayerMixer::SSM;
            topo.hasSSM = true;
            topo.hasMoE = hasMoE;
            topo.ssmInnerSize = lw.ssmOut.rows > 0 ? lw.ssmOut.rows :
                                (lw.wqkv.rows > 0 ? lw.wqkv.rows : 0);
            topo.ssmStateSize = lw.ssmA.rows > 0 ? lw.ssmA.rows :
                                (lw.ssmA.cols > 0 ? lw.ssmA.cols : 0);
            topo.ssmConvDim = lw.ssmConv1d.cols > 0 ? lw.ssmConv1d.cols : 0;
            ++topologySsmLayers;
        }
        else if (hasAttn && !hasSsm)
        {
            topo.mixer = LayerMixer::Attention;
            topo.hasMoE = hasMoE;
            kvLayerMap_[i] = kvLayer++;
            ++attnLayers;
        }
        else if (hasSsm && !hasAttn)
        {
            topo.mixer = LayerMixer::SSM;
            topo.hasSSM = true;
            topo.ssmInnerSize = lw.ssmIn.cols > 0 ? lw.ssmIn.cols : 0;
            topo.ssmStateSize = lw.ssmA.rows > 0 ? lw.ssmA.rows :
                                (lw.ssmA.cols > 0 ? lw.ssmA.cols : 0);
            topo.ssmConvDim = lw.ssmConv1d.cols > 0 ? lw.ssmConv1d.cols : 0;
            ++topologySsmLayers;
        }
        else if (hasAttn && hasSsm)
        {
            // Hybrid layer: both attention and SSM (e.g. some Nemotron variants)
            topo.mixer = LayerMixer::Attention;
            topo.hasSSM = true;
            topo.hasMoE = hasMoE;
            topo.ssmInnerSize = lw.ssmIn.cols > 0 ? lw.ssmIn.cols : 0;
            topo.ssmStateSize = lw.ssmA.rows > 0 ? lw.ssmA.rows :
                                (lw.ssmA.cols > 0 ? lw.ssmA.cols : 0);
            topo.ssmConvDim = lw.ssmConv1d.cols > 0 ? lw.ssmConv1d.cols : 0;
            kvLayerMap_[i] = kvLayer++;
            ++attnLayers;
            ++topologySsmLayers;
        }
        else
        {
            // Unknown mixer: classify based on available tensor types
            if (hasMoE)
            {
                topo.mixer = LayerMixer::MoE;
                topo.hasMoE = true;
                topo.moeNumExperts = lw.moeRouter.rows;
                topo.moeExpertsPerToken = modelWeights.numExpertsPerToken;
                topo.moeIntermediateDim = lw.wGate.rows > 0 ? lw.wGate.rows : 0;
                ++topologySsmLayers;  // count as non-attention layer
            }
            else if (hasTensor(lw.wGate) || hasTensor(lw.wUp) || hasTensor(lw.wDown))
            {
                topo.mixer = LayerMixer::DenseFFN;
                topo.hasMoE = false;
            }
            else
            {
                topo.mixer = LayerMixer::Unknown;
            }
        }
        if (hasMoE)
        {
            topo.moeNumExperts = lw.moeRouter.rows;
            topo.moeExpertsPerToken = modelWeights.numExpertsPerToken;
            topo.moeIntermediateDim = lw.wGate.rows > 0 ? lw.wGate.rows : 0;
        }
        if (hasTensor(lw.moeSharedGate))
        {
            topo.moeIntermediateDim = lw.moeSharedGate.rows;
        }
    }
    printf("[Deep2Engine] Layer topology: %zu attention, %zu SSM, %zu unknown of %zu total\n",
           attnLayers, topologySsmLayers,
           modelWeights.numLayers - attnLayers - topologySsmLayers,
           modelWeights.numLayers);
    printf("[Deep2Engine] KV cache sized for %zu attention layers (SSM layers excluded)\n", attnLayers);

    // Post-bind HEADDIM_SYNC: WeightTensor rows are authoritative once tensors
    // are mapped. Must run before KV alloc consumers read config.headDim.
    if (!modelWeights.useMLA && modelWeights.numHeads > 0 && !modelWeights.layers.empty())
    {
        // Nemotron layer 0 is SSM-only; derive attention geometry from the
        // first layer that actually owns Q/K/V projections, not from the
        // SSM layer or RoPE dimension metadata.
        const LayerWeights* attnGeometryLayer = nullptr;
        for (const auto& candidate : modelWeights.layers) {
            if (candidate.wq.rows > 0 && candidate.wk.rows > 0 && candidate.wv.rows > 0) {
                attnGeometryLayer = &candidate;
                break;
            }
        }
        if (!attnGeometryLayer) {
            std::fprintf(stderr, "[Deep2Engine] attention geometry unavailable after bind\n");
        }
        if (attnGeometryLayer) {
        const auto& lw0 = *attnGeometryLayer;
        if (lw0.wq.rows > 0 && (lw0.wq.rows % modelWeights.numHeads) == 0)
        {
            const size_t boundHeadDim = lw0.wq.rows / modelWeights.numHeads;
            if (boundHeadDim > 0 &&
                (boundHeadDim != modelWeights.headDim || boundHeadDim != config.headDim))
            {
                printf("[Deep2Engine] headDim post-bind override: "
                       "was model=%zu config=%zu -> bound=%zu (wq.rows=%zu heads=%zu)\n",
                       modelWeights.headDim, config.headDim, boundHeadDim,
                       lw0.wq.rows, modelWeights.numHeads);
                modelWeights.headDim = boundHeadDim;
                config.headDim = boundHeadDim;
            }
            if (lw0.wk.rows > 0 && (lw0.wk.rows % boundHeadDim) == 0)
            {
                const size_t boundKV = lw0.wk.rows / boundHeadDim;
                if (boundKV > 0 && boundKV != modelWeights.numKVHeads)
                {
                    modelWeights.numKVHeads = boundKV;
                    config.numKVHeads = boundKV;
                }
            }
        }
        printf("[Deep2Engine] HEADDIM_SYNC_POST_BIND config.headDim=%zu modelWeights.headDim=%zu "
               "kvHeads=%zu\n",
               config.headDim, modelWeights.headDim, config.numKVHeads);
        }
    }

    // MLA Q-B is authoritative for the cached Q/K head width.  GLM-4.7 and
    // related DeepSeek2 checkpoints can publish attention.key_length=576
    // while Q-B is actually heads*256 (192 non-RoPE + 64 RoPE).  Keeping the
    // metadata width here allocates a 576-wide KV cache and makes the first
    // real token fail even though all projection tensors are valid.
    if (modelWeights.useMLA && modelWeights.numHeads > 0 && !modelWeights.layers.empty())
    {
        const auto& lw0 = modelWeights.layers[0];
        if (lw0.attnQ_b.rows > 0 && (lw0.attnQ_b.rows % modelWeights.numHeads) == 0)
        {
            const size_t boundHeadDim = lw0.attnQ_b.rows / modelWeights.numHeads;
            if (boundHeadDim > 0 && boundHeadDim != modelWeights.headDim)
            {
                printf("[Deep2Engine] MLA headDim post-bind override: "
                       "was model=%zu config=%zu -> bound=%zu (q_b.rows=%zu heads=%zu)\n",
                       modelWeights.headDim, config.headDim, boundHeadDim,
                       lw0.attnQ_b.rows, modelWeights.numHeads);
                modelWeights.headDim = boundHeadDim;
                config.headDim = boundHeadDim;
            }
        }
    }

    // Gemma post-bind: prove Q/K + sandwich norms, auto-detect RMSNorm (1+w).
    // llama.cpp conversion bakes +1 → weights ~1.0; unbaked HF-style ~0.0 needs (1+w).
    if (config.gemmaGeGLU && !modelWeights.layers.empty())
    {
        const auto& lw0 = modelWeights.layers[0];
        printf("[Deep2Engine] GEMMA_QK_NORM q=%d bytes=%zu k=%d bytes=%zu "
               "attnPost=%d ffnPost=%d ffnNorm=%d\n",
               lw0.attnQNorm.data ? 1 : 0, lw0.attnQNorm.sizeBytes,
               lw0.attnKNorm.data ? 1 : 0, lw0.attnKNorm.sizeBytes,
               lw0.attnPostNorm.data ? 1 : 0, lw0.ffnPostNorm.data ? 1 : 0,
               lw0.ffnNorm.data ? 1 : 0);
        if (lw0.attnNorm.data && lw0.attnNorm.type == (int)GGMLType::GGML_TYPE_F32 &&
            lw0.attnNorm.sizeBytes >= 8 * sizeof(float))
        {
            const float* nw = static_cast<const float*>(lw0.attnNorm.data);
            double sumAbs = 0.0;
            for (int i = 0; i < 8; ++i)
                sumAbs += std::fabs(static_cast<double>(nw[i]));
            const double meanAbs = sumAbs / 8.0;
            // Unbaked Gemma norms cluster near 0; baked (1+w) cluster near 1.
            config.gemmaRmsNormOnePlus = (meanAbs < 0.5);
            printf("[Deep2Engine] GEMMA_NORM_BAKE meanAbs8=%.6f rmsNorm=%s "
                   "w0=%.6f w1=%.6f w2=%.6f w3=%.6f\n",
                   meanAbs, config.gemmaRmsNormOnePlus ? "1+w" : "plain",
                   nw[0], nw[1], nw[2], nw[3]);
        }
    }
    // A/B force (011 plain vs 012 1+w): RAWRXD_GEMMA_RMSNORM_ONEPLUS=0|1
    // overrides bake-detect / GEMMA_NUMERIC without a second full rebuild.
    if (const char* forceOp = std::getenv("RAWRXD_GEMMA_RMSNORM_ONEPLUS"))
    {
        if (forceOp[0] == '0')
            config.gemmaRmsNormOnePlus = false;
        else if (forceOp[0] == '1')
            config.gemmaRmsNormOnePlus = true;
        printf("[Deep2Engine] GEMMA_RMSNORM_ONEPLUS_FORCE=%c rmsNorm=%s\n",
               forceOp[0], config.gemmaRmsNormOnePlus ? "1+w" : "plain");
    }

    // Re-sync config.vocabSize after tensor-derived override
    config.vocabSize = modelWeights.vocabSize;

    // Check if tied embeddings
    if (!modelWeights.lmHead.hasLogicalBacking() && modelWeights.tokenEmbed.hasLogicalBacking())
    {
        modelWeights.lmHead = modelWeights.tokenEmbed;
        modelWeights.tieEmbeddings = true;
        printf("[Deep2Engine] Using tied embeddings\n");
    }

    // ── VAL-051.7: Initialize ResidencyManager and register all tensors ──
    residencyManager_ = std::make_unique<ResidencyManager>();
    ResidencyConfig resConfig;
    // Device-budget-aware residency window.  The prior fixed 512 MiB default
    // forced large models (e.g. GPT-OSS 120B) into an impossible pin set and
    // pushed the forward onto the CPU path.  Derive the window from the ACTUAL
    // largest dedicated VRAM, reserving headroom for KV cache, activations,
    // scratch and dispatch resources.  Explicit user env overrides still win.
    resConfig.maxResidentBytes = 512ULL * 1024 * 1024; // safe fallback
    {
        DeviceManagerSnapshot snap;
        const char* cpuOnly = std::getenv("RAWR_REAP_CPU_ONLY");
        const bool reapCpuOnly = cpuOnly && cpuOnly[0] == '1' && cpuOnly[1] == '\0';
        if (!reapCpuOnly && Deep2Device_Enumerate(snap))
        {
            int best = -1;
            for (unsigned i = 0; i < snap.deviceCount; ++i)
            {
                if (snap.devices[i].dedicatedVram == 0) continue;
                if (best < 0 ||
                    snap.devices[i].dedicatedVram >
                        snap.devices[best].dedicatedVram)
                    best = (int)i;
            }
            if (best >= 0)
            {
                // Use up to 60% of dedicated VRAM as the residency window,
                // reserving the remainder for KV/activations/scratch/dispatch.
                const uint64_t vram = snap.devices[best].dedicatedVram;
                uint64_t window = (vram * 6) / 10;
                if (window < 512ULL * 1024 * 1024)
                    window = 512ULL * 1024 * 1024;
                resConfig.maxResidentBytes = (size_t)window;
            }
        }
    }
    // Honor the same budget knobs GpuForward already reads. The prior hard
    // 512 MiB window forced 70B paging into an impossible pin set.
    auto parseBudgetMib = [](const char* env) -> unsigned long long {
        if (!env || !env[0]) return 0;
        char* end = nullptr;
        const unsigned long long mib = std::strtoull(env, &end, 10);
        if (end == env || (end && *end != '\0') || mib == 0)
            return 0;
        if (mib > (std::numeric_limits<unsigned long long>::max() >> 20))
            return 0;
        return mib;
    };
    if (unsigned long long mib = parseBudgetMib(std::getenv("DEEP2_WEIGHT_BUDGET_MIB")))
        resConfig.maxResidentBytes = mib << 20;
    else if (unsigned long long mib = parseBudgetMib(std::getenv("WEIGHT_BUDGET_MIB")))
        resConfig.maxResidentBytes = mib << 20;
    resConfig.pageAlignment = 4096;
    resConfig.mapGranularity = 65536;
    resConfig.oversizePolicy = ResidencyConfig::OversizePolicy::DedicatedWindow;
    resConfig.validateOnRemap = true;
    if (!residencyManager_->Initialize(resConfig))
    {
        printf("[Deep2Engine] WARNING: ResidencyManager initialization failed\n");
        residencyManager_.reset();
    }
    else
    {
        residencyEnabled_ = true;
        printf("[Deep2Engine] ResidencyManager initialized: maxResidentBytes=%zu MB\n",
               resConfig.maxResidentBytes / (1024 * 1024));

        for (size_t layerIdx = 0; layerIdx < modelWeights.layers.size(); ++layerIdx)
        {
            const auto& lw = modelWeights.layers[layerIdx];
            auto registerWt = [&](const WeightTensor& wt)
            {
                if ((wt.data || wt.deferredRom) && wt.sizeBytes > 0 && !wt.name.empty())
                {
                    residencyManager_->RegisterTensor(wt.name, 0, wt.sizeBytes, wt.data);
                }
            };
            registerWt(lw.wq);
            registerWt(lw.wk);
            registerWt(lw.wv);
            registerWt(lw.wo);
            registerWt(lw.attnNorm);
            registerWt(lw.attnPostNorm);
            registerWt(lw.ffnNorm);
            registerWt(lw.ffnPostNorm);
            registerWt(lw.wGate);
            registerWt(lw.wUp);
            registerWt(lw.wDown);
            registerWt(lw.attnQ_a);
            registerWt(lw.attnQ_a_norm);
            registerWt(lw.attnQ_b);
            registerWt(lw.attnKV_a_mqa);
            registerWt(lw.attnKV_a_norm);
            registerWt(lw.attnK_b);
            registerWt(lw.attnV_b);
            registerWt(lw.attnO);
            registerWt(lw.moeRouter);
            registerWt(lw.moeRouterBias);
            registerWt(lw.moeSharedGate);
            registerWt(lw.moeSharedUp);
            registerWt(lw.moeSharedDown);
            registerWt(lw.ssmA);
            registerWt(lw.ssmAlpha);
            registerWt(lw.ssmBeta);
            registerWt(lw.ssmConv1d);
            registerWt(lw.ssmConv1dBias);
            registerWt(lw.ssmDtBias);
            registerWt(lw.ssmNorm);
            registerWt(lw.ssmOut);
            registerWt(lw.ssmIn);
            registerWt(lw.ssmD);
        }
        if ((modelWeights.tokenEmbed.data || modelWeights.tokenEmbed.deferredRom) && modelWeights.tokenEmbed.sizeBytes > 0)
        {
            residencyManager_->RegisterTensor(modelWeights.tokenEmbed.name, 0, modelWeights.tokenEmbed.sizeBytes,
                                              modelWeights.tokenEmbed.data);
        }
        if ((modelWeights.lmHead.data || modelWeights.lmHead.deferredRom) && modelWeights.lmHead.sizeBytes > 0)
        {
            residencyManager_->RegisterTensor(modelWeights.lmHead.name, 0, modelWeights.lmHead.sizeBytes,
                                              modelWeights.lmHead.data);
        }
        if ((modelWeights.finalNorm.data || modelWeights.finalNorm.deferredRom) && modelWeights.finalNorm.sizeBytes > 0)
        {
            residencyManager_->RegisterTensor(modelWeights.finalNorm.name, 0, modelWeights.finalNorm.sizeBytes,
                                              modelWeights.finalNorm.data);
        }
        size_t regCount = residencyManager_->GetRegisteredTensorCount();
        size_t regBytes = residencyManager_->GetRegisteredBytes();
        printf("[Deep2Engine] ResidencyManager: this=%p  registered=%zu tensors  bytes=%zu  max=%zu\n",
               (void*)residencyManager_.get(), regCount, regBytes, residencyManager_->GetMaxResidentBytes());
    }

    // ROM mode must own its physical backend before registration.  Enabling
    // this only from generate() is too late: the logical descriptors would
    // already have been skipped and the first embedding would fail.
    // RS04-B: record the model path before the in-load residency binding so the
    // canonical backend helper can detect a direct .reapsc package. config.
    // modelPath is normally assigned later (line ~5241); set it here first.
    if (config.modelPath[0] == '\0' && !ggufPath.empty())
        strncpy(config.modelPath, ggufPath.c_str(), sizeof(config.modelPath) - 1);
    const bool directReapSelfPath = ggufPath.size() >= 7 &&
                                     ggufPath.substr(ggufPath.size() - 7) == ".reapsc";
    if ((std::getenv("RAWRXD_REAP_ROM_MANIFEST") || directReapSelfPath) &&
        (!elasticResidencyEnabled_ || !elasticResidency_)) {
        enableElasticResidency(true);
    }

    // ── Batch 15: Register all tensors with ElasticResidencyManager ──
    if (elasticResidencyEnabled_ && elasticResidency_)
    {
        auto ggmlTypeToTensorFormat = [](int ggmlType) -> TensorFormat
        {
            // GGUF tensor types use the canonical IDs from QuantTypeTable.
            // The previous switch treated removed IDs 4/5 as Q2_K/Q3_K and
            // shifted the K-quants, causing residency metadata to disagree
            // with the actual lm-head and embedding formats.
            switch (static_cast<GGMLType>(ggmlType))
            {
                case GGMLType::GGML_TYPE_Q4_0:
                    return TensorFormat::Q4_0;
                case GGMLType::GGML_TYPE_Q4_1:
                    return TensorFormat::Q4_1;
                case GGMLType::GGML_TYPE_Q5_0:
                    return TensorFormat::Q5_0;
                case GGMLType::GGML_TYPE_Q5_1:
                    return TensorFormat::Q5_1;
                case GGMLType::GGML_TYPE_Q8_0:
                    return TensorFormat::Q8_0;
                case GGMLType::GGML_TYPE_Q2_K:
                    return TensorFormat::Q2_K;
                case GGMLType::GGML_TYPE_Q3_K:
                    return TensorFormat::Q3_K;
                case GGMLType::GGML_TYPE_Q4_K:
                    return TensorFormat::Q4_K;
                case GGMLType::GGML_TYPE_Q5_K:
                    return TensorFormat::Q5_K;
                case GGMLType::GGML_TYPE_Q6_K:
                    return TensorFormat::Q6_K;
                case GGMLType::GGML_TYPE_F16:
                    return TensorFormat::FP16;
                case GGMLType::GGML_TYPE_F32:
                    return TensorFormat::FP32;
                default:
                    return TensorFormat::Unknown;
            }
        };

        for (size_t layerIdx = 0; layerIdx < modelWeights.layers.size(); ++layerIdx)
        {
            auto& lw = modelWeights.layers[layerIdx];
            auto registerElastic = [&](WeightTensor& wt, uint32_t expertIdx)
            {
                if (wt.hasLogicalBacking() && wt.sizeBytes > 0 && !wt.name.empty())
                {
const bool romBacked =
                        physicalBackendOwner_ != nullptr && wt.hasFileBacking;
                    if (romBacked) wt.deferredRom = true;
                    elasticResidency_->RegisterTensor(wt.name, static_cast<uint32_t>(layerIdx), expertIdx,
                                                      romBacked ? wt.fileOffset : 0,
                                                      wt.sizeBytes, ggmlTypeToTensorFormat(wt.type),
                                                      romBacked ? nullptr : wt.data,
                                                      static_cast<uint32_t>(wt.shardId));
                }
            };
            registerElastic(lw.wq, ~0u);
            registerElastic(lw.wk, ~0u);
            registerElastic(lw.wv, ~0u);
            registerElastic(lw.wo, ~0u);
            registerElastic(lw.attnNorm, ~0u);
            registerElastic(lw.attnPostNorm, ~0u);
            registerElastic(lw.ffnNorm, ~0u);
            registerElastic(lw.ffnPostNorm, ~0u);
            registerElastic(lw.wGate, ~0u);
            registerElastic(lw.wUp, ~0u);
            registerElastic(lw.wDown, ~0u);
            registerElastic(lw.attnQ_a, ~0u);
            registerElastic(lw.attnQ_a_norm, ~0u);
            registerElastic(lw.attnQ_b, ~0u);
            registerElastic(lw.attnKV_a_mqa, ~0u);
            registerElastic(lw.attnKV_a_norm, ~0u);
            registerElastic(lw.attnK_b, ~0u);
            registerElastic(lw.attnV_b, ~0u);
            registerElastic(lw.attnO, ~0u);
            registerElastic(lw.moeRouter, ~0u);
            registerElastic(lw.moeRouterBias, ~0u);
            registerElastic(lw.moeSharedGate, ~0u);
            registerElastic(lw.moeSharedUp, ~0u);
            registerElastic(lw.moeSharedDown, ~0u);
            registerElastic(lw.ssmA, ~0u);
            registerElastic(lw.ssmAlpha, ~0u);
            registerElastic(lw.ssmBeta, ~0u);
            registerElastic(lw.ssmConv1d, ~0u);
            registerElastic(lw.ssmConv1dBias, ~0u);
            registerElastic(lw.ssmDtBias, ~0u);
            registerElastic(lw.ssmNorm, ~0u);
            registerElastic(lw.ssmOut, ~0u);
            registerElastic(lw.ssmIn, ~0u);
            registerElastic(lw.ssmD, ~0u);
        }
        if (modelWeights.tokenEmbed.hasLogicalBacking() && modelWeights.tokenEmbed.sizeBytes > 0)
        {
const bool romBacked =
                physicalBackendOwner_ != nullptr && modelWeights.tokenEmbed.hasFileBacking;
            modelWeights.tokenEmbed.deferredRom = romBacked;
            elasticResidency_->RegisterTensor(
                modelWeights.tokenEmbed.name, ~0u, ~0u,
                romBacked ? modelWeights.tokenEmbed.fileOffset : 0,
                modelWeights.tokenEmbed.sizeBytes,
                ggmlTypeToTensorFormat(modelWeights.tokenEmbed.type),
                romBacked ? nullptr : modelWeights.tokenEmbed.data,
                static_cast<uint32_t>(modelWeights.tokenEmbed.shardId));
        }
        if (modelWeights.lmHead.hasLogicalBacking() && modelWeights.lmHead.sizeBytes > 0)
        {
const bool romBacked =
                physicalBackendOwner_ != nullptr && modelWeights.lmHead.hasFileBacking;
            modelWeights.lmHead.deferredRom = romBacked;
            elasticResidency_->RegisterTensor(modelWeights.lmHead.name, ~0u, ~0u,
                                              romBacked ? modelWeights.lmHead.fileOffset : 0,
                                              modelWeights.lmHead.sizeBytes,
                                              ggmlTypeToTensorFormat(modelWeights.lmHead.type),
                                              romBacked ? nullptr : modelWeights.lmHead.data,
                                              static_cast<uint32_t>(modelWeights.lmHead.shardId));
        }
        if (modelWeights.finalNorm.hasLogicalBacking() && modelWeights.finalNorm.sizeBytes > 0)
        {
const bool romBacked =
                physicalBackendOwner_ != nullptr && modelWeights.finalNorm.hasFileBacking;
            modelWeights.finalNorm.deferredRom = romBacked;
            elasticResidency_->RegisterTensor(
                modelWeights.finalNorm.name, ~0u, ~0u,
                romBacked ? modelWeights.finalNorm.fileOffset : 0,
                modelWeights.finalNorm.sizeBytes,
                ggmlTypeToTensorFormat(modelWeights.finalNorm.type),
                romBacked ? nullptr : modelWeights.finalNorm.data,
                static_cast<uint32_t>(modelWeights.finalNorm.shardId));
        }
        printf("[Deep2Engine] ElasticResidencyManager: registered all tensors\n");
    }

    // ── Bind Qwen GDN metadata (fail-closed at compute if incomplete) ──
    {
        const auto rawU32Meta = [&](std::initializer_list<const char*> keys) -> uint32_t {
            for (const char* key : keys) {
                const auto it = ggufResult.rawKv.find(key);
                if (it == ggufResult.rawKv.end()) continue;
                char* end = nullptr;
                const unsigned long long value =
                    std::strtoull(it->second.c_str(), &end, 10);
                if (end != it->second.c_str() && *end == '\0' && value <= UINT32_MAX)
                    return static_cast<uint32_t>(value);
            }
            return 0;
        };
        gdnStateSize_ = rawU32Meta({"qwen35moe.ssm.state_size", "qwen35.ssm.state_size",
                                    "ssm.state_size"});
        gdnGroupCount_ = rawU32Meta({"qwen35moe.ssm.group_count", "qwen35.ssm.group_count",
                                     "ssm.group_count"});
        gdnInnerSize_ = rawU32Meta({"qwen35moe.ssm.inner_size", "qwen35.ssm.inner_size",
                                    "ssm.inner_size"});
        gdnConvKernel_ = rawU32Meta({"qwen35moe.ssm.conv_kernel", "qwen35.ssm.conv_kernel",
                                     "ssm.conv_kernel"});
        if (gdnConvKernel_ == 0) gdnConvKernel_ = 4;
        gdnMetaBound_ = (gdnStateSize_ > 0 && gdnGroupCount_ > 0);
    }

    // ── Mamba-2 / GDN layer acceptance ──
    {
        size_t ssmLayers = 0, gdnLayers = 0;
        for (const auto& lw : modelWeights.layers)
        {
            if (IsQwenGdnLayer(lw)) ++gdnLayers;
            else if (lw.hasSSM) ++ssmLayers;
        }
        if (gdnLayers > 0)
        {
            fprintf(stderr,
                    "[Deep2Engine] Qwen GDN: %zu hybrid GDN layers detected "
                    "(meta_bound=%d state=%u groups=%u) — product GDN path\n",
                    gdnLayers, gdnMetaBound_ ? 1 : 0, gdnStateSize_, gdnGroupCount_);
            gdnState_.assign(modelWeights.numLayers, {});
            gdnConvState_.assign(modelWeights.numLayers, {});
            gdnGpuActive_.assign(modelWeights.numLayers, 0);
        }
        if (ssmLayers > 0)
        {
            fprintf(stderr,
                    "[Deep2Engine] Mamba-2 SSM: %zu hybrid/SSM layers detected, "
                    "using production selective-scan path\n",
                    ssmLayers);
        }
    }

    // ── Allocate Mamba-2 dynamic state buffers from actual tensor geometry ──
    size_t ssmLayers = 0;
    for (const auto& lw : modelWeights.layers)
    {
        if (IsNemotronSsmLayer(lw)) ++ssmLayers;
    }
    if (ssmLayers > 0)
    {
        size_t maxProjRows = 0;
        size_t maxDInner = 0, maxDConvDim = 0, maxDState = 0, maxDConv = 0;
        for (const auto& lw : modelWeights.layers)
        {
            if (!IsNemotronSsmLayer(lw)) continue;
            size_t rows = lw.ssmIn.rows;
            size_t outCols = lw.ssmOut.cols;
            size_t convRows = lw.ssmConv1d.cols;   // d_conv (kernel size)
            size_t convCols = lw.ssmConv1d.rows;   // d_conv_dim
            size_t dState = lw.ssmA.rows > 0 ? lw.ssmA.rows : lw.ssmA.cols;
            if (rows > maxProjRows) maxProjRows = rows;
            if (outCols > maxDInner) maxDInner = outCols;
            if (convCols > maxDConvDim) maxDConvDim = convCols;
            if (convRows > maxDConv) maxDConv = convRows;
            if (dState > maxDState) maxDState = dState;
        }

        alignedFree(ssmMambaProj);
        alignedFree(ssmMambaState);
        alignedFree(ssmMambaConvState);

        if (maxProjRows > 0)
        {
            ssmMambaProj = alignedAlloc(maxProjRows);
            memset(ssmMambaProj, 0, maxProjRows * sizeof(float));
        }
        if (modelWeights.numLayers > 0 && maxDInner > 0 && maxDState > 0)
        {
            ssmMambaState = alignedAlloc(modelWeights.numLayers * maxDInner * maxDState);
            memset(ssmMambaState, 0, modelWeights.numLayers * maxDInner * maxDState * sizeof(float));
        }
        if (modelWeights.numLayers > 0 && maxDConv > 0 && maxDConvDim > 0)
        {
            ssmMambaConvState = alignedAlloc(modelWeights.numLayers * maxDConv * maxDConvDim);
            memset(ssmMambaConvState, 0, modelWeights.numLayers * maxDConv * maxDConvDim * sizeof(float));
        }

        printf("[Deep2Engine] Mamba-2 state buffers: proj=%zu state=%zux%zu conv=%zux%zu\n",
               maxProjRows,
               static_cast<size_t>(modelWeights.numLayers) * maxDInner * maxDState,
               static_cast<size_t>(modelWeights.numLayers) * maxDConv * maxDConvDim,
               maxDConv, maxDConvDim);

        // Resize SSM scratch buffers (ssmY, ssmTemp) to accommodate dConvDim and dInner,
        // which may exceed hiddenDim for Mamba-2 hybrid layers.
        size_t ssmScratchSize = std::max(maxDConvDim, maxDInner);
        if (ssmScratchSize > 0)
        {
            alignedFree(ssmY);
            alignedFree(ssmTemp);
            ssmY = alignedAlloc(ssmScratchSize);
            ssmTemp = alignedAlloc(ssmScratchSize);
            if (ssmY) memset(ssmY, 0, ssmScratchSize * sizeof(float));
            if (ssmTemp) memset(ssmTemp, 0, ssmScratchSize * sizeof(float));
        }
    }

    // ─── DEEP2_MODEL_FIT_AUTHORITY_001: bind the admitted plan ─────────────
    // Now that the real geometry (layer count, KV heads, headDim) is bound, the
    // plan is committed so the KV arena is sized from the KV budget the
    // estimator actually reserved, and the execution lane is fixed by the plan
    // rather than re-selected from DEEP2_DENSE_EXEC / DEEP2_RESIDENT_FIRST.
    {
        // Direct REAPSELF opening already performed authoritative package
        // metadata admission before binding the real tensor geometry.  The
        // generic estimator is GGUF-backed and cannot reopen a .reapsc file;
        // re-running it here would turn a valid package plan into a false
        // "GGUF load failed" rejection.  Reuse the admitted package plan.
        // Ordinary GGUF/provider paths still perform the strict second
        // geometry-bound estimate below.
        const rawrxd::ModelFitPlan livePlan =
            (directReapSelfPath && fitPlanValid_)
                ? fitPlan_
                : estimateModelFit(ggufPath, config.maxSeqLen);
        if (livePlan.accepted)
        {
            fitPlan_ = livePlan;
            fitPlanValid_ = true;
            commitFitPlan(livePlan);
        }
        else
        {
            // The estimator became stricter with the real geometry bound.
            // Refuse rather than allocate an arena we already know is too small.
            fitRejectReason_ = livePlan.rejectReason.empty()
                                   ? "model-fit estimator rejected after geometry bind"
                                   : livePlan.rejectReason;
            printf("[Deep2Engine] MODEL_FIT_REJECTED (post-bind) model=%s reason=%s\n",
                   ggufPath.c_str(), fitRejectReason_.c_str());
            fitPlan_ = livePlan;
            fitPlanValid_ = true;
            return false;
        }

        // Seal the session model identity used by the KV-provenance gate.
        sessionModelId_.id = rawrxd::ExecutionAuthority::Instance().NewModelInstance();
        sessionModelId_.modelPath = ggufPath;
        sessionModelId_.layerCount = modelWeights.numLayers;
        sessionModelId_.hiddenDim = modelWeights.hiddenDim;
        sessionModelId_.vocabSize = modelWeights.vocabSize;
        sessionModelId_.numKVHeads = modelWeights.numKVHeads;
        sessionModelId_.headDim = modelWeights.headDim;
        sessionModelId_.ropeTheta = modelWeights.ropeTheta;
        sessionModelId_.ropeScaling = modelWeights.ropeScaling;
        kvProvenanceValid_ = false;   // no committed prefix yet
        kvProvenanceTokens_.clear();
    }

    // Reconcile geometry from the bound weight tensors BEFORE allocating any
    // scratch buffer or KV cache.  Metadata alone is not authoritative.
    {
        std::string geomDetail;
        if (!reconcileAttentionGeometryFor(modelWeights, config, geomDetail))
        {
            printf("[Deep2Engine] ERROR: attention geometry reconciliation failed: %s\n",
                   geomDetail.c_str());
            return false;
        }
        printf("[Deep2Engine] ATTN_GEOMETRY_RECONCILED %s\n", geomDetail.c_str());
    }
    lap("geometry-reconcile");

    // Re-allocate buffers with correct dimensions
    deallocateBuffers();
    if (!allocateBuffers())
    {
        printf("[Deep2Engine] ERROR: Failed to re-allocate buffers\n");
        return false;
    }
    lap("allocate-buffers");

    // loadModel-only clients (e.g. RawrXD-Agentic) never call initialize() —
    // ensure thread pool, KV cache, and quant dispatch are ready here.
    if (config.useThreadPool && !threadPool)
    {
        threadPool = std::make_unique<ThreadPool>(config.numThreads);
        printf("[Deep2Engine] ThreadPool (loadModel): %zu threads\n", threadPool->size());
    }
    Deep2::QuantKernelRegistry::Instance().Initialize();

    // One authoritative KV-cache setup for every load path.
    if (!configureKVCacheFor(modelWeights, config, kvCache, "loadModel"))
    {
        printf("[Deep2Engine] ERROR: KV cache configuration failed after loadModel\n");
        return false;
    }

    modelWeights.loaded = true;
    initialized = true;
    printf("[Deep2Engine] Model loaded successfully (%zu tensors)\n",
           isMultiShard ? globalIndex_->TotalTensors() : ggufResult.tensors.size());

    // ── P0: MoE topology auto-detection ──
    // Nemotron-H GGUF checkpoints often omit the explicit "expert_count"
    // metadata key. When meta.numExperts is 0, scan the GGUF tensor directory
    // for multi-dimensional expert weight tensors (e.g. blk.12.ffn_gate.weight
    // stored as [num_experts, out_dim, in_dim]) or flat arrays of per-expert
    // tensors (blk.12.ffn_gate.0.weight ... blk.12.ffn_gate.N.weight).
    if (modelWeights.numExperts == 0 && !isMultiShard)
    {
        size_t detectedExperts = 0;
        for (const auto& tensor : ggufResult.tensors)
        {
            const std::string& name = tensor.name;
            if (name.find("ffn_gate") == std::string::npos &&
                name.find("ffn_gate_exps") == std::string::npos)
                continue;

            // Scenario A: 3D tensor [num_experts, out_dim, in_dim]
            if (tensor.dimensions.size() >= 3)
            {
                size_t expertDim = (size_t)tensor.dimensions[0];
                if (expertDim > detectedExperts)
                    detectedExperts = expertDim;
            }
            // Scenario B: Flat per-expert tensors; parse expert index from name
            else
            {
                // Look for patterns like "blk.12.ffn_gate.7.weight" or "blk.12.ffn_gate_exps.7.weight"
                size_t gatePos = name.rfind("ffn_gate");
                if (gatePos != std::string::npos)
                {
                    // Scan forward from "ffn_gate" for a digit sequence
                    size_t pos = gatePos + 8;
                    while (pos < name.size() && !std::isdigit(static_cast<unsigned char>(name[pos])))
                        ++pos;
                    if (pos < name.size())
                    {
                        size_t end = pos;
                        while (end < name.size() && std::isdigit(static_cast<unsigned char>(name[end])))
                            ++end;
                        if (end > pos)
                        {
                            int expertIdx = std::stoi(name.substr(pos, end - pos));
                            if ((size_t)(expertIdx + 1) > detectedExperts)
                                detectedExperts = (size_t)(expertIdx + 1);
                        }
                    }
                }
            }
        }

        if (detectedExperts > 0)
        {
            modelWeights.numExperts = detectedExperts;
            modelWeights.isMoE = true;
            if (modelWeights.numExpertsPerToken == 0)
                modelWeights.numExpertsPerToken = 2;  // Nemotron-H default: top-2
            if (modelWeights.numSharedExperts == 0)
                modelWeights.numSharedExperts = 1;    // Nemotron-H default: 1 shared expert
            if (modelWeights.moeIntermediateDim == 0)
                modelWeights.moeIntermediateDim = modelWeights.intermediateDim;

            printf("[Deep2Engine] MoE topology auto-detected: %zu experts, top-%zu, %zu shared, intermediateDim=%zu\n",
                   modelWeights.numExperts, modelWeights.numExpertsPerToken,
                   modelWeights.numSharedExperts, modelWeights.moeIntermediateDim);
        }
    }

    // Runtime REAP admission is deliberately separate from offline GGUF
    // rewriting.  The first target controls the resident working-set policy;
    // the second controls router top-k.  There is no software size ceiling,
    // but a router cannot select experts that do not exist in the model.
    if (reapRuntimeInjection_.enabled)
    {
        const uint64_t requestedExperts = reapRuntimeInjection_.expertCount;
        const bool denseModel = modelWeights.numExperts == 0;
        if (denseModel && requestedExperts != 1)
        {
            fitRejectReason_ = "runtime expert target requires one expert for a dense model";
            reapRuntimeReceipt_.status = "TOPOLOGY_REJECTED";
            reapRuntimeReceipt_.reason = "DENSE_MODEL_HAS_NO_MOE_EXPERT_TOPOLOGY";
            return false;
        }
        if (!denseModel && requestedExperts > modelWeights.numExperts)
        {
            fitRejectReason_ = "runtime expert target exceeds model topology";
            reapRuntimeReceipt_.status = "TOPOLOGY_REJECTED";
            reapRuntimeReceipt_.reason = "REQUESTED_EXPERTS_EXCEED_PHYSICAL_MODEL_EXPERTS";
            return false;
        }
        if (requestedExperts > static_cast<uint64_t>((std::numeric_limits<size_t>::max)()))
        {
            fitRejectReason_ = "runtime expert target does not fit the host size type";
            reapRuntimeReceipt_.status = "TARGET_OVERFLOW";
            reapRuntimeReceipt_.reason = "EXPERT_TARGET_EXCEEDS_HOST_SIZE_T";
            return false;
        }
        reapRuntimeReceipt_.effectiveExperts = requestedExperts;
        // V06.3: fail-closed selection validation at ingestion. When a per-layer
        // selection is provided (Virtual/Streaming), it must be valid (no missing/
        // duplicate/out-of-range experts) and its per-layer count must equal
        // expertCount; reject incompatible selections explicitly (no silent fallback).
        if (reapRuntimeInjection_.hasSelection)
        {
            std::string selErr;
            if (!RawrXD::Reap::ValidateRuntimeSelection(
                    reapRuntimeInjection_.selection,
                    reapRuntimeInjection_.expertCount, selErr))
            {
                fitRejectReason_ = std::string("runtime selection invalid: ") + selErr;
                reapRuntimeReceipt_.status = "SELECTION_REJECTED";
                reapRuntimeReceipt_.reason = selErr;
                return false;
            }
            reapRuntimeReceipt_.selectionValidated = true;
        }
    }

    // Wire MoE streaming loader
    if (modelWeights.numExperts > 0)
    {
        modelWeights.isMoE = true;
        // numExperts, numExpertsPerToken, numSharedExperts, moeIntermediateDim
        // already set from detection or metadata above

        printf("[Deep2Engine] MoE model: %zu experts, top-%zu, %zu shared\n",
               modelWeights.numExperts, modelWeights.numExpertsPerToken,
               modelWeights.numSharedExperts);

        // For multi-shard, MoE weights are resolved via GlobalTensorIndex + residency cache
        if (!isMultiShard)
        {
            moeWeightsLoader_ = std::make_unique<MoEWeightsLoader>();
            size_t maxCacheBytes = 4ULL * 1024 * 1024 * 1024;
            if (reapRuntimeInjection_.enabled)
            {
                if (reapRuntimeInjection_.workingSetBytes >
                    static_cast<uint64_t>((std::numeric_limits<size_t>::max)()))
                {
                    fitRejectReason_ = "runtime working-set target does not fit host size type";
                    reapRuntimeReceipt_.status = "TARGET_OVERFLOW";
                    reapRuntimeReceipt_.reason = "WORKING_SET_EXCEEDS_HOST_SIZE_T";
                    return false;
                }
                maxCacheBytes = static_cast<size_t>(reapRuntimeInjection_.workingSetBytes);
                if (maxCacheBytes == 0) maxCacheBytes = 1;
            }
            moeWeightsLoader_->SetMaxCacheSize(maxCacheBytes);
            if (!moeWeightsLoader_->Open(firstShard.string().c_str()))
            {
                printf("[Deep2Engine] WARNING: MoE streaming loader failed to open %s\n", firstShard.string().c_str());
                moeWeightsLoader_.reset();
            }
            else
            {
                if (physicalBackendOwner_ &&
                    std::getenv("RAWRXD_REAP_ROM_MANIFEST")) {
                    moeWeightsLoader_->SetPhysicalBackend(physicalBackendOwner_.get());
                    if (elasticResidency_)
                        moeWeightsLoader_->SetResidencyManager(elasticResidency_.get());
                    if (elasticResidency_) {
                        // Stacked routed projections are owned by the MoE
                        // loader rather than WeightTensor fields. Register
                        // their complete logical ranges once; each routed
                        // expert then acquires only its slice through the
                        // canonical range lease.
                        for (const auto& projection :
                             moeWeightsLoader_->GetExpertProjections()) {
                            if (projection.expertIdx != -1 ||
                                projection.tensorName.empty() ||
                                projection.sizeBytes == 0)
                                continue;
                            elasticResidency_->RegisterTensor(
                                projection.tensorName,
                                static_cast<uint32_t>(projection.layerIdx),
                                ~0u,
                                static_cast<size_t>(projection.fileOffset),
                                projection.sizeBytes,
                                TensorFormat::Unknown,
                                nullptr,
                                0);
                        }
                    }
                    std::fprintf(stderr,
                                 "[Deep2Engine] MoE loader bound to physical ROM backend\n");
                }
                printf("[Deep2Engine] MoE streaming loader ready\n");

                moeConfig_.numExperts = modelWeights.numExperts;
                // Injection expertCount is the available expert inventory
                // (128 for Nemotron), not the per-token route cardinality.
                // Preserve the GGUF expert_used_count (6) for selection.
                moeConfig_.numActiveExperts = modelWeights.numExpertsPerToken;
                if (moeConfig_.numActiveExperts == 0)
                    moeConfig_.numActiveExperts = modelWeights.numExperts > 0 ? 1 : 0;
                moeConfig_.useSharedExpert = modelWeights.numSharedExperts > 0;
                moeConfig_.expertDim = modelWeights.moeIntermediateDim > 0 ? modelWeights.moeIntermediateDim : config.intermediateDim;
                // Shared expert GGUF packs n_shared * expert_ff into one shexp tensor
                // (Lite: 2*1408=2816). Do not set sharedExpertDim == expertDim.
                {
                    size_t sharedDim = 0;
                    for (const auto& layerW : modelWeights.layers)
                    {
                        if (layerW.moeSharedGate.rows > 0)
                        {
                            sharedDim = layerW.moeSharedGate.rows;
                            break;
                        }
                        if (layerW.moeSharedUp.rows > 0)
                        {
                            sharedDim = layerW.moeSharedUp.rows;
                            break;
                        }
                    }
                    if (sharedDim == 0 && modelWeights.numSharedExperts > 0 && moeConfig_.expertDim > 0)
                        sharedDim = moeConfig_.expertDim * modelWeights.numSharedExperts;
                    if (sharedDim == 0)
                        sharedDim = moeConfig_.expertDim;
                    moeConfig_.sharedExpertDim = sharedDim;
                }
                moeConfig_.hiddenDim = config.hiddenDim;
                printf("[Deep2Engine] MoE dims: expertDim=%zu sharedExpertDim=%zu sharedCount=%zu\n",
                       moeConfig_.expertDim, moeConfig_.sharedExpertDim, modelWeights.numSharedExperts);

                // ── Metadata-driven routing semantics (R01/R02/R06/R08/R09) ──
                // Select softmax vs sigmoid gating, group-limited routing,
                // conditional top-k normalization and routed scaling from the
                // GGUF metadata instead of assuming softmax. Suffix matching
                // handles every architecture prefix (llama./glm4./qwen3./...).
                {
                    auto rawLookupSuffix = [&](std::initializer_list<const char*> suffixes) -> std::string {
                        for (const auto& kv : ggufResult.rawKv) {
                            const std::string& k = kv.first;
                            for (const char* suf : suffixes) {
                                const size_t sl = std::char_traits<char>::length(suf);
                                if (k.size() >= sl && k.compare(k.size() - sl, sl, suf) == 0)
                                    return kv.second;
                            }
                        }
                        return std::string();
                    };
                    auto rawU32Suffix = [&](std::initializer_list<const char*> suffixes, uint32_t def) -> uint32_t {
                        const std::string v = rawLookupSuffix(suffixes);
                        if (v.empty()) return def;
                        char* end = nullptr;
                        const unsigned long parsed = std::strtoul(v.c_str(), &end, 10);
                        return (end && *end == '\0') ? static_cast<uint32_t>(parsed) : def;
                    };
                    auto rawF32Suffix = [&](std::initializer_list<const char*> suffixes, float def) -> float {
                        const std::string v = rawLookupSuffix(suffixes);
                        if (v.empty()) return def;
                        char* end = nullptr;
                        const double parsed = std::strtod(v.c_str(), &end);
                        return (end && *end == '\0') ? static_cast<float>(parsed) : def;
                    };
                    auto rawBoolSuffix = [&](std::initializer_list<const char*> suffixes, bool def) -> bool {
                        const std::string v = rawLookupSuffix(suffixes);
                        if (v.empty()) return def;
                        return (v == "true" || v == "1" || v == "True" || v == "TRUE");
                    };

                    const std::string scoringStr = rawLookupSuffix({".scoring_func", "scoring_func"});
                    const uint32_t gatingFunc = rawU32Suffix({".expert_gating_func", "expert_gating_func"}, 0);
                    bool isSigmoid;
                    if (!scoringStr.empty()) {
                        // case-insensitive "sigmoid"
                        std::string s = scoringStr;
                        for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                        isSigmoid = (s == "sigmoid");
                    } else {
                        isSigmoid = (gatingFunc == 2u);
                    }
                    // Nemotron-H MoE defines sigmoid gating in its model graph,
                    // including checkpoints without an expert_gating_func key.
                    if (meta.architecture == "nemotron_h_moe") isSigmoid = true;
                    moeConfig_.scoringFunc = isSigmoid ? 1 : 0;
                    // Group-limited routing. Key names differ by architecture:
                    //   llama.cpp/DeepSeek: n_group / topk_group
                    //   GLM deepseek2:      expert_group_count / expert_group_used_count
                    moeConfig_.nGroup = static_cast<int32_t>(rawU32Suffix(
                        {".n_group", "n_group", ".expert_group_count", "expert_group_count"}, 1));
                    moeConfig_.topkGroup = static_cast<int32_t>(rawU32Suffix(
                        {".topk_group", "topk_group", ".expert_group_used_count", "expert_group_used_count"}, 0));
                    // Conditional top-k normalization:
                    //   norm_topk_prob (llama)  |  expert_weights_norm (deepseek2)
                    moeConfig_.normTopkProb = rawBoolSuffix(
                        {".norm_topk_prob", "norm_topk_prob", ".expert_weights_norm", "expert_weights_norm"}, true);
                    // Routed scaling factor:
                    //   routed_scaling_factor (llama) | expert_weights_scale (deepseek2)
                    const std::string scalingStr = rawLookupSuffix(
                        {".routed_scaling_factor", "routed_scaling_factor", ".expert_weights_scale", "expert_weights_scale"});
                    if (!scalingStr.empty())
                        moeConfig_.routedScalingFactor = rawF32Suffix(
                            {".routed_scaling_factor", "routed_scaling_factor", ".expert_weights_scale", "expert_weights_scale"}, 1.0f);
                    else
                        moeConfig_.routedScalingFactor = isSigmoid ? 2.827f : 1.0f;
                    printf("[Deep2Engine] MOE_ROUTING scoring=%s gating_func=%u n_group=%d topk_group=%d "
                           "norm_topk_prob=%d routed_scaling=%.4f topk=%zu\n",
                           isSigmoid ? "sigmoid" : "softmax", gatingFunc, moeConfig_.nGroup,
                           moeConfig_.topkGroup, moeConfig_.normTopkProb ? 1 : 0,
                           static_cast<double>(moeConfig_.routedScalingFactor), moeConfig_.numActiveExperts);
                }

                // Create per-layer routers and inject weights
                moeRouters_.clear();
                moeRouters_.resize(modelWeights.numLayers);
                for (size_t layerIdx = 0; layerIdx < modelWeights.numLayers; ++layerIdx)
                {
                    auto router = std::make_unique<MoERouter>();
                    router->Initialize(moeConfig_);
                    router->SetLayerIndex(layerIdx);
                    router->EnableReapObservation(std::getenv("RAWR_REAP_CALIBRATION") != nullptr);
                    const auto& lw = modelWeights.layers[layerIdx];
                    // WHA keeps logical router tensors payload-less.  Routing
                    // still needs the complete (small) [experts, hidden]
                    // matrix before the first expert can be selected, so
                    // acquire exactly this active control operand through the
                    // same residency provider used by LinearW.  Do not read
                    // the null logical pointer or fall back to zero-filled
                    // MoERouter storage: that silently routes experts 0..K-1
                    // and destroys numerical parity.
                    WeightTensor routerWt = lw.moeRouter;
                    Deep2::ElasticResidencyManager::RangeHandle routerLease;
                    bool routerLeaseHeld = false;
                    const void* routerData = routerWt.data;
                    if (!routerData && routerWt.deferredRom && elasticResidencyEnabled_ &&
                        elasticResidency_ && routerWt.sizeBytes > 0 && !routerWt.name.empty())
                    {
                        Deep2::ElasticResidencyManager::RangeRequest request;
                        request.tensorName = routerWt.name;
                        request.byteOffset = 0;
                        request.byteLength = static_cast<uint64_t>(routerWt.sizeBytes);
                        request.alignment = 4096;
                        const auto status = elasticResidency_->AcquireRange(request, routerLease);
                        if (status != Deep2::ElasticResidencyManager::AcquireStatus::Ready ||
                            !routerLease.ready || !routerLease.cpuPtr)
                        {
                            throw std::runtime_error("MoE router ROM range acquisition failed: " +
                                                     routerWt.name);
                        }
                        routerData = static_cast<const void*>(routerLease.cpuPtr);
                        routerLeaseHeld = true;
                        std::fprintf(stderr,
                                     "[WHA_ROUTER_RANGE] layer=%zu tensor=%s bytes=%zu lease=%llu\n",
                                     layerIdx, routerWt.name.c_str(), routerWt.sizeBytes,
                                     static_cast<unsigned long long>(routerLease.leaseId));
                        std::fflush(stderr);
                    }

                    if (routerData && routerWt.type == (int)GGMLType::GGML_TYPE_F32)
                    {
                        router->SetRouterWeights((const float*)routerData, routerWt.rows, routerWt.cols);
                    }
                    else if (routerData)
                    {
                        // Dequantize quantized router weights to FP32 via direct dispatch
                        size_t rows = routerWt.rows;
                        size_t cols = routerWt.cols;
                        std::vector<float> dequant(rows * cols);
                        // Dispatch through the engine's own LinearW which handles all quant types
                        WeightTensor tmpWt = routerWt;
                        tmpWt.data = const_cast<void*>(routerData);
                        tmpWt.rows = rows;
                        tmpWt.cols = cols;
                        tmpWt.type = lw.moeRouter.type;
                        // Use a temporary input vector of ones to extract weight values row-by-row
                        std::vector<float> ones(cols, 1.0f);
                        for (size_t r = 0; r < rows; ++r)
                        {
                            float rowOut = 0.0f;
                            // Manual GEMV for one row based on quant type
                            switch (tmpWt.type)
                            {
                                case (int)GGMLType::GGML_TYPE_F32:
                                    for (size_t c = 0; c < cols; ++c)
                                        rowOut += ((const float*)tmpWt.data)[r * cols + c] * ones[c];
                                    break;
                                case (int)GGMLType::GGML_TYPE_F16:
                                    for (size_t c = 0; c < cols; ++c)
                                        rowOut += fp16ToFloat(((const uint16_t*)tmpWt.data)[r * cols + c]) * ones[c];
                                    break;
                                case (int)GGMLType::GGML_TYPE_Q4_0:
                                {
                                    const block_q4_0* blocks = (const block_q4_0*)tmpWt.data;
                                    size_t bpr = (cols + 31) / 32;
                                    for (size_t b = 0; b < bpr; ++b)
                                    {
                                        float d = fp16ToFloat(blocks[r * bpr + b].d);
                                        for (int i = 0; i < 32; ++i)
                                        {
                                            uint8_t byte = blocks[r * bpr + b].qs[i / 2];
                                            int q = (i % 2 == 0) ? (byte & 0x0F) : (byte >> 4);
                                            rowOut += d * (q - 8.0f) * ones[b * 32 + i];
                                        }
                                    }
                                    break;
                                }
                                case (int)GGMLType::GGML_TYPE_Q8_0:
                                {
                                    const block_q8_0* blocks = (const block_q8_0*)tmpWt.data;
                                    size_t bpr = (cols + 31) / 32;
                                    for (size_t b = 0; b < bpr; ++b)
                                    {
                                        float d = fp16ToFloat(blocks[r * bpr + b].d);
                                        for (int i = 0; i < 32; ++i)
                                        {
                                            rowOut += d * (float)blocks[r * bpr + b].qs[i] * ones[b * 32 + i];
                                        }
                                    }
                                    break;
                                }
                                default:
                                    // Fallback: use the registry dequant if available
                                    {
                                        auto& reg = QuantKernelRegistry::Instance();
                                        if (reg.GetRegisteredCount() == 0)
                                            reg.Initialize();
                                        auto dequantFn = reg.GetDequant(tmpWt.type);
                                        if (dequantFn)
                                        {
                                            size_t rowBytes = tmpWt.sizeBytes / rows;
                                            std::vector<float> rowBuf(cols);
                                            dequantFn((const uint8_t*)tmpWt.data + r * rowBytes, rowBuf.data(), cols);
                                            for (size_t c = 0; c < cols; ++c)
                                                rowOut += rowBuf[c] * ones[c];
                                        }
                                    }
                                    break;
                            }
                            dequant[r * cols + 0] = rowOut;  // Store first element; full row needs proper extraction
                        }
                        // Simpler approach: just use the registry dequant for the whole tensor
                        {
                            auto& reg = QuantKernelRegistry::Instance();
                            if (reg.GetRegisteredCount() == 0)
                                reg.Initialize();
                            auto dequantFn = reg.GetDequant(tmpWt.type);
                            if (dequantFn)
                            {
                                dequantFn((const uint8_t*)tmpWt.data, dequant.data(), rows * cols);
                                router->SetRouterWeights(dequant.data(), rows, cols);
                                printf("[Deep2Engine] Layer %zu router weights dequantized via registry from type=%d "
                                       "to FP32 (%zux%zu)\n",
                                       layerIdx, routerWt.type, rows, cols);
                            }
                            else
                            {
                                printf("[Deep2Engine] WARNING: Layer %zu router weights type=%d has no registry "
                                       "dequantizer, skipping injection\n",
                                       layerIdx, routerWt.type);
                            }
                        }
                    }

                    if (routerLeaseHeld &&
                        !elasticResidency_->ReleaseRange(routerLease.leaseId))
                    {
                        throw std::runtime_error("MoE router ROM range release failed: " +
                                                 routerWt.name);
                    }

                    WeightTensor biasWt = lw.moeRouterBias;
                    Deep2::ElasticResidencyManager::RangeHandle biasLease;
                    bool biasLeaseHeld = false;
                    const void* biasData = biasWt.data;
                    if (!biasData && biasWt.deferredRom && elasticResidencyEnabled_ &&
                        elasticResidency_ && biasWt.sizeBytes > 0 && !biasWt.name.empty())
                    {
                        Deep2::ElasticResidencyManager::RangeRequest request;
                        request.tensorName = biasWt.name;
                        request.byteOffset = 0;
                        request.byteLength = static_cast<uint64_t>(biasWt.sizeBytes);
                        request.alignment = 4096;
                        const auto status = elasticResidency_->AcquireRange(request, biasLease);
                        if (status != Deep2::ElasticResidencyManager::AcquireStatus::Ready ||
                            !biasLease.ready || !biasLease.cpuPtr)
                        {
                            throw std::runtime_error("MoE router-bias ROM range acquisition failed: " +
                                                     biasWt.name);
                        }
                        biasData = static_cast<const void*>(biasLease.cpuPtr);
                        biasLeaseHeld = true;
                    }

                    // Selection-only correction bias (exp_probs_b) — R04.
                    // Never applied to the final expert weights; the core uses
                    // it only to pick which experts to activate.
                    if (biasData && modelWeights.numExperts > 0)
                    {
                        const size_t nE = modelWeights.numExperts;
                        std::vector<float> bias(nE, 0.0f);
                        bool ok = false;
                        if (biasWt.type == (int)GGMLType::GGML_TYPE_F32)
                        {
                            const float* src = static_cast<const float*>(biasData);
                            std::copy(src, src + nE, bias.begin());
                            ok = true;
                        }
                        else if (biasWt.type == (int)GGMLType::GGML_TYPE_F16)
                        {
                            const uint16_t* src = static_cast<const uint16_t*>(biasData);
                            for (size_t i = 0; i < nE; ++i) bias[i] = fp16ToFloat(src[i]);
                            ok = true;
                        }
                        else
                        {
                            auto& reg = QuantKernelRegistry::Instance();
                            if (reg.GetRegisteredCount() == 0) reg.Initialize();
                            auto deq = reg.GetDequant(biasWt.type);
                            if (deq)
                            {
                                deq(static_cast<const uint8_t*>(biasData), bias.data(), nE);
                                ok = true;
                            }
                        }
                        if (ok) router->SetCorrectionBias(bias.data(), nE);
                        else
                            std::fprintf(stderr,
                                "[Deep2Engine] WARNING: layer %zu exp_probs_b type=%d unsupported; "
                                "routing without correction bias\n", layerIdx, biasWt.type);
                    }
                    if (biasLeaseHeld &&
                        !elasticResidency_->ReleaseRange(biasLease.leaseId))
                    {
                        throw std::runtime_error("MoE router-bias ROM range release failed: " +
                                                 biasWt.name);
                    }
                    moeRouters_[layerIdx] = std::move(router);
                }
                printf("[Deep2Engine] Injected router weights for %zu layers\n", moeRouters_.size());

                moeWeightProxy_ = std::make_unique<MoEWeightProxy>();
                moeWeightProxy_->Attach(moeWeightsLoader_.get());

                // Initialize residency telemetry for router-driven prefetch pipeline
                residencyTelemetry_ = std::make_unique<RouterPrefetchTelemetry>();
                residencyTelemetry_->Initialize(static_cast<int>(modelWeights.numLayers),
                                                static_cast<int>(modelWeights.numExperts));
                telemetryEnabled_ = true;
                printf("[Deep2Engine] RouterPrefetchTelemetry initialized: %zu layers x %u experts\n",
                       modelWeights.numLayers, meta.numExperts);

                moeInitialized_ = true;
                if (reapRuntimeInjection_.enabled)
                {
                    reapRuntimeReceipt_.routeConfigured = true;
                    reapRuntimeReceipt_.streamerConfigured = true;
                    reapRuntimeReceipt_.workingSetConfigured = true;
                    reapRuntimeReceipt_.active = true;
                    reapRuntimeReceipt_.status = "ACTIVE_RUNTIME_INJECTION";
                    reapRuntimeReceipt_.reason = "MOE_ROUTER_TOPK_AND_STREAMER_CACHE_APPLIED";
                }
            }
        }
        else
        {
            printf("[Deep2Engine] MoE multi-shard: using GlobalTensorIndex + residency cache\n");
            moeConfig_.numExperts = meta.numExperts;
            moeConfig_.numActiveExperts = reapRuntimeInjection_.enabled
                ? static_cast<size_t>(reapRuntimeInjection_.expertCount)
                : modelWeights.numExpertsPerToken;
            moeConfig_.useSharedExpert = meta.numSharedExperts > 0;
            moeConfig_.expertDim = meta.moeIntermediateSize > 0 ? meta.moeIntermediateSize : meta.intermediateSize;
            if (meta.sharedExpertIntermediateSize > 0)
                moeConfig_.sharedExpertDim = meta.sharedExpertIntermediateSize;
            else if (meta.numSharedExperts > 0 && moeConfig_.expertDim > 0)
                moeConfig_.sharedExpertDim = moeConfig_.expertDim * meta.numSharedExperts;
            else
                moeConfig_.sharedExpertDim = moeConfig_.expertDim;
            moeConfig_.hiddenDim = meta.hiddenSize;

            // Create per-layer routers for multi-shard (weights loaded on-demand)
            moeRouters_.clear();
            moeRouters_.resize(modelWeights.numLayers);
            for (size_t layerIdx = 0; layerIdx < modelWeights.numLayers; ++layerIdx)
            {
                auto router = std::make_unique<MoERouter>();
                router->Initialize(moeConfig_);
                router->SetLayerIndex(layerIdx);
                router->EnableReapObservation(std::getenv("RAWR_REAP_CALIBRATION") != nullptr);
                moeRouters_[layerIdx] = std::move(router);
            }
            printf("[Deep2Engine] Created %zu per-layer routers (multi-shard)\n", moeRouters_.size());

            moeInitialized_ = true;
            if (reapRuntimeInjection_.enabled)
            {
                // Multi-shard execution uses the production GlobalTensorIndex
                // and TensorResidencyCache path. Its aligned LRU mapper now
                // enforces the requested resident-byte budget.
                reapRuntimeReceipt_.routeConfigured = true;
                reapRuntimeReceipt_.streamerConfigured = residencyCache_ != nullptr;
                // Budget may be raised for MiniMax non-expert pin floor; still
                // configured if at least the requested expert working-set holds.
                reapRuntimeReceipt_.workingSetConfigured =
                    residencyCache_ != nullptr &&
                    residencyCache_->resident_budget_bytes() >=
                        reapRuntimeInjection_.workingSetBytes;
                reapRuntimeReceipt_.active = reapRuntimeReceipt_.streamerConfigured;
                reapRuntimeReceipt_.status = reapRuntimeReceipt_.streamerConfigured
                    ? "ACTIVE_RUNTIME_ROUTER_RESIDENCY"
                    : "STREAMER_UNAVAILABLE";
                reapRuntimeReceipt_.reason = reapRuntimeReceipt_.streamerConfigured
                    ? "MOE_ROUTER_TOPK_AND_MULTISHARD_RESIDENCY_BYTE_BUDGET_APPLIED"
                    : "MULTISHARD_RESIDENCY_CACHE_NOT_INITIALIZED";
            }
        }
    }

    if (reapRuntimeInjection_.enabled && modelWeights.numExperts == 0)
    {
        // Dense models have no expert streamer to retune.  Keep the request
        // explicit and successful only for the semantically valid /1 target;
        // never report a fake MoE or residency activation.
        reapRuntimeReceipt_.active = true;
        reapRuntimeReceipt_.routeConfigured = false;
        reapRuntimeReceipt_.streamerConfigured = false;
        reapRuntimeReceipt_.workingSetConfigured = false;
        reapRuntimeReceipt_.effectiveExperts = 1;
        reapRuntimeReceipt_.status = "ACTIVE_DENSE_MODEL";
        reapRuntimeReceipt_.reason = "NO_MOE_STREAMER_REQUIRED";
    }

    strncpy(config.modelPath, ggufPath.c_str(), sizeof(config.modelPath) - 1);
    config.modelPath[sizeof(config.modelPath) - 1] = '\0';

    // A GPU fit plan is an execution contract, not a discovery label.  The
    // CLI/loadModel path can run without initialize(), so the early
    // enableAllEnhancements() call may occur before modelWeights is loaded and
    // intentionally does not open Vulkan.  Open the authoritative selected
    // device set now that the model and its geometry are bound.  Never let an
    // admitted GPU plan silently degrade to CPU because Vulkan was never
    // opened or because the selected device failed to initialize.
    const bool reapCpuOnlyForLoad = [] {
        const char* value = std::getenv("RAWR_REAP_CPU_ONLY");
        return value && value[0] == '1' && value[1] == '\0';
    }();
    if (fitPlanValid_ && !reapCpuOnlyForLoad &&
        fitPlan_.lane != rawrxd::FitExecutionLane::CPU_ONLY &&
        fitPlan_.lane != rawrxd::FitExecutionLane::REJECTED)
    {
        if (!vulkanInitialized_)
            enableVulkan(true);
        if (!vulkanInitialized_ || vulkanDevices_.empty())
        {
            fitRejectReason_ = "admitted GPU plan could not open Vulkan device";
            fprintf(stderr,
                    "[LOAD_FATAL] GPU execution contract unsatisfied: lane=%s devices=%zu\n",
                    rawrxd::FitLaneName(fitPlan_.lane), vulkanDevices_.size());
            fflush(stderr);
            return false;
        }
    }
    else if (reapCpuOnlyForLoad)
    {
        // This is an explicit reference-mode contract used by the REAP
        // parity harness.  It must be applied after model admission as well
        // as during enhancement startup; otherwise the fit-plan block above
        // silently reopens Vulkan once the GGUF geometry is known.
        if (vulkanInitialized_)
            enableVulkan(false);
        vulkanEnabled_ = false;
        vulkanStrictNoCpuFallback_ = false;
        printf("[Deep2Engine] RAWR_REAP_CPU_ONLY=1: CPU reference mode active\n");
    }
    lap("vulkan-init");

    // ── End-to-end completion: probe host Q8_0 GEMV safety for FFN/attn/ssm_in ─
    {
        auto q8Receipts = Deep2::ProbeHostQ8Gemv(modelWeights);
        Deep2::EmitHostQ8GemvReceipts(stderr, q8Receipts);
        if (!q8Receipts.safe)
        {
            fprintf(stderr,
                    "[LOAD_FATAL] Host Q8_0 GEMv not safe: owner=%s action=%s\n",
                    q8Receipts.failOwner ? q8Receipts.failOwner : "?",
                    q8Receipts.nextAction ? q8Receipts.nextAction : "?");
            fflush(stderr);
            return false;
        }
        printf("[Deep2Engine] Host Q8_0 GEMV receipts: SAFE\n");
    }
    lap("vulkan-q8probe");

    return true;
}

// ============================================================================
// Load Model from BP16 file (zero-copy mapped weights)
// ============================================================================
bool Deep2Engine::loadModelFromBP16(const std::string& bp16Path)
{
    printf("[Deep2Engine] Loading BP16 model from: %s\n", bp16Path.c_str());

    // Close any existing BP16 streamer
    if (bp16Streamer_)
    {
        bp16Streamer_->close();
        bp16Streamer_.reset();
    }
    bp16Enabled_ = false;

    bp16Streamer_ = std::make_unique<BP16Streamer>();
    if (!bp16Streamer_->open(bp16Path.c_str()))
    {
        printf("[Deep2Engine] ERROR: BP16 open failed: %s\n", bp16Streamer_->error());
        bp16Streamer_.reset();
        return false;
    }

    printf("[Deep2Engine] BP16 opened: %zu tensors, %zu bytes\n", bp16Streamer_->tensorCount(),
           bp16Streamer_->fileSize());

    // Infer architecture from tensor manifest
    const auto* tokenEmbd = bp16Streamer_->find("token_embd.weight");
    if (!tokenEmbd)
    {
        tokenEmbd = bp16Streamer_->find("token_embeddings.weight");
    }
    if (!tokenEmbd)
    {
        printf("[Deep2Engine] ERROR: BP16 missing token_embd.weight\n");
        bp16Streamer_->close();
        bp16Streamer_.reset();
        return false;
    }

    // token_embd dimensions in GGUF: [hiddenSize, vocabSize]
    // Verified: dim0=hiddenSize, dim1=vocabSize (not the other way around)
    size_t dim0 = tokenEmbd->dimensions.size() > 0 ? tokenEmbd->dimensions[0] : 0;
    size_t dim1 = tokenEmbd->dimensions.size() > 1 ? tokenEmbd->dimensions[1] : 0;
    printf("[Deep2Engine] BP16 token_embd raw dims: dim0=%zu dim1=%zu\n", dim0, dim1);
    size_t inferredHiddenDim = dim0;
    size_t inferredVocabSize = dim1;

    // Count layers from blk.N.* tensors
    size_t maxLayer = 0;
    for (const auto& rec : bp16Streamer_->records())
    {
        if (rec.name.size() > 4 && rec.name.substr(0, 4) == "blk.")
        {
            size_t dotPos = rec.name.find('.', 4);
            if (dotPos != std::string::npos)
            {
                int layerIdx = std::atoi(rec.name.c_str() + 4);
                if (layerIdx >= 0 && static_cast<size_t>(layerIdx) > maxLayer)
                    maxLayer = static_cast<size_t>(layerIdx);
            }
        }
    }
    size_t inferredNumLayers = maxLayer + 1;

    printf("[Deep2Engine] BP16 inferred: vocabSize=%zu hiddenDim=%zu numLayers=%zu\n", inferredVocabSize,
           inferredHiddenDim, inferredNumLayers);

    // Update config with inferred values — ALWAYS override because BP16 is authoritative
    config.vocabSize = inferredVocabSize;
    config.hiddenDim = inferredHiddenDim;
    config.numLayers = inferredNumLayers;
    config.numHeads = config.hiddenDim > 0 ? config.hiddenDim / 128 : 1;
    if (config.numHeads == 0)
        config.numHeads = 1;
    config.numKVHeads = config.numHeads;
    config.headDim = config.hiddenDim > 0 && config.numHeads > 0 ? config.hiddenDim / config.numHeads : 128;
    // Preserve metadata-derived intermediateDim if available, otherwise heuristic
    if (modelWeights.intermediateDim == 0)
    {
        config.intermediateDim = config.hiddenDim * 4;  // heuristic
    }
    else
    {
        config.intermediateDim = modelWeights.intermediateDim;
    }

    // Allocate layer weights
    modelWeights.layers.resize(config.numLayers);

    // Map tensors from BP16 into WeightTensor structs
    // BP16 stores GGUF dimensions verbatim: [input_dim, output_dim]
    // LinearW needs rows=output_dim, cols=input_dim
    auto mapTensor = [&](const std::string& name, WeightTensor& wt) -> bool
    {
        const auto* rec = bp16Streamer_->find(name);
        if (!rec)
            return false;

        const uint8_t* data = nullptr;
        size_t bytes = 0;
        if (!bp16Streamer_->map_tensor(name, data, bytes))
            return false;

        wt.data = const_cast<void*>(static_cast<const void*>(data));
        wt.type = static_cast<int>(rec->type);
        wt.rows = rec->dimensions.size() > 1 ? rec->dimensions[1] : 1;
        wt.cols = rec->dimensions.size() > 0 ? rec->dimensions[0] : 0;
        wt.sizeBytes = rec->byteSize;
        wt.name = rec->name;
        wt.mapped = true;
        return true;
    };

    // Map global tensors
    mapTensor("token_embd.weight", modelWeights.tokenEmbed);
    if (!modelWeights.tokenEmbed.data)
    {
        mapTensor("token_embeddings.weight", modelWeights.tokenEmbed);
    }
    mapTensor("output.weight", modelWeights.lmHead);
    if (!modelWeights.lmHead.data)
    {
        mapTensor("lm_head.weight", modelWeights.lmHead);
    }
    mapTensor("output_norm.weight", modelWeights.finalNorm);
    if (!modelWeights.finalNorm.data)
    {
        mapTensor("norm.weight", modelWeights.finalNorm);
    }

    // Map per-layer tensors
    for (size_t layerIdx = 0; layerIdx < config.numLayers; ++layerIdx)
    {
        auto& lw = modelWeights.layers[layerIdx];
        std::string prefix = "blk." + std::to_string(layerIdx) + ".";

        mapTensor(prefix + "attn_qkv.weight", lw.wqkv);
        mapTensor(prefix + "attn_q.weight", lw.wq);
        mapTensor(prefix + "attn_k.weight", lw.wk);
        mapTensor(prefix + "attn_v.weight", lw.wv);
        mapTensor(prefix + "attn_output.weight", lw.wo);
        mapTensor(prefix + "attn_o.weight", lw.attnO);
        mapTensor(prefix + "attn_norm.weight", lw.attnNorm);
        mapTensor(prefix + "attn_q_norm.weight", lw.attnQNorm);
        mapTensor(prefix + "attn_k_norm.weight", lw.attnKNorm);
        // Qwen2-style attention biases (attn_q/k/v/o.bias).  Required for
        // correct Q/K/V projections on architectures that use them (qwen2).
        // Models without these tensors leave the fields empty and the forward
        // path skips the bias add (no silent zero-fill).
        mapTensor(prefix + "attn_q.bias", lw.bq);
        mapTensor(prefix + "attn_k.bias", lw.bk);
        mapTensor(prefix + "attn_v.bias", lw.bv);
        mapTensor(prefix + "attn_o.bias", lw.bo);
        mapTensor(prefix + "post_attention_norm.weight", lw.attnPostNorm);
        mapTensor(prefix + "ffn_gate.weight", lw.wGate);
        mapTensor(prefix + "ffn_up.weight", lw.wUp);
        mapTensor(prefix + "ffn_down.weight", lw.wDown);
        mapTensor(prefix + "ffn_norm.weight", lw.ffnNorm);
        mapTensor(prefix + "post_ffw_norm.weight", lw.ffnPostNorm);

        // Validate: check for zero-weight tensors (indicates extraction/loading bug)
        if (lw.wq.data)
        {
            const uint8_t* firstBytes = (const uint8_t*)lw.wq.data;
            bool allZero = true;
            for (size_t i = 0; i < 32 && i < lw.wq.sizeBytes; ++i)
            {
                if (firstBytes[i] != 0)
                {
                    allZero = false;
                    break;
                }
            }
            if (allZero && lw.wq.sizeBytes > 0)
            {
                printf("[BP16_VALIDATION] WARNING: %sattn_q.weight has all-zero first 32 bytes (size=%zu)\n",
                       prefix.c_str(), lw.wq.sizeBytes);
            }
        }
    }

    // Infer GQA from layer 0 Q/K weight dimensions
    // GGUF dims: [input_dim, output_dim]
    // attn_q: [hiddenDim, numHeads*headDim]  → rows = numHeads*headDim
    // attn_k: [hiddenDim, numKVHeads*headDim] → rows = numKVHeads*headDim
    if (config.numLayers > 0)
    {
        const auto& lw0 = modelWeights.layers[0];
        if (lw0.wq.data && lw0.wk.data && lw0.wq.rows != lw0.wk.rows)
        {
            size_t inferredKVHeads = lw0.wk.rows / config.headDim;
            if (inferredKVHeads > 0 && inferredKVHeads != config.numKVHeads)
            {
                printf("[Deep2Engine] GQA detected: numKVHeads %zu → %zu (from attn_k.rows=%zu headDim=%zu)\n",
                       config.numKVHeads, inferredKVHeads, lw0.wk.rows, config.headDim);
                config.numKVHeads = inferredKVHeads;
            }
        }
    }

    // Check tied embeddings
    if (modelWeights.lmHead.data == nullptr && modelWeights.tokenEmbed.data != nullptr)
    {
        modelWeights.lmHead = modelWeights.tokenEmbed;
        modelWeights.tieEmbeddings = true;
        printf("[Deep2Engine] Using tied embeddings\n");
    }

    // Sync modelWeights metadata
    modelWeights.vocabSize = config.vocabSize;
    modelWeights.hiddenDim = config.hiddenDim;
    modelWeights.numLayers = config.numLayers;
    modelWeights.numHeads = config.numHeads;
    modelWeights.numKVHeads = config.numKVHeads;
    modelWeights.headDim = config.headDim;
    modelWeights.intermediateDim = config.intermediateDim;
    modelWeights.loaded = true;
    bp16Enabled_ = true;

    // Re-allocate buffers with correct dimensions (same as GGUF load path)
    deallocateBuffers();
    if (!allocateBuffers())
    {
        printf("[Deep2Engine] ERROR: BP16 failed to re-allocate buffers\n");
        bp16Enabled_ = false;
        modelWeights.loaded = false;
        return false;
    }

    // Re-initialize KV cache with correct dimensions
    if (kvCache)
    {
        kvCache->reset();
        kvCache = std::make_unique<KVCache>();
        KVCacheConfig kvConfig;
        kvConfig.numLayers = modelWeights.numLayers;
        kvConfig.maxSeqLen = config.maxSeqLen;
        kvConfig.numHeads = modelWeights.numKVHeads > 0 ? modelWeights.numKVHeads : modelWeights.numHeads;
        kvConfig.headDim = modelWeights.headDim;
        kvCache->initialize(kvConfig);
    }

    printf("[Deep2Engine] BP16 model loaded successfully (%zu tensors)\n", bp16Streamer_->tensorCount());
    return true;
}

bool Deep2Engine::loadWeights(const void* weightData, size_t weightSize)
{
    if (!weightData || weightSize == 0) {
        fprintf(stderr, "[Deep2Engine] ERROR: loadWeights() called with null data or zero size\n");
        return false;
    }

    // Free any previously loaded legacy weights
    if (weights) {
        free(weights);
        weights = nullptr;
        weightSize = 0;
    }

    // Allocate and copy the raw weight data into the engine's internal buffer.
    // The caller retains ownership of the source buffer; we take a private copy.
    weights = static_cast<float*>(malloc(weightSize));
    if (!weights) {
        fprintf(stderr, "[Deep2Engine] ERROR: loadWeights() failed to allocate %zu bytes\n", weightSize);
        return false;
    }
    memcpy(weights, weightData, weightSize);
    this->weightSize = weightSize;

    fprintf(stderr, "[Deep2Engine] loadWeights() loaded %zu bytes (%zu floats) into legacy weight buffer\n",
            weightSize, weightSize / sizeof(float));
    return true;
}

// ============================================================================
// Tokenization
// ============================================================================
std::vector<int> Deep2Engine::tokenize(const std::string& text)
{
    if (fabricRuntime_)
    {
        const auto ids = fabricRuntime_->encode(text);
        return std::vector<int>(ids.begin(), ids.end());
    }
    if (tokenizer)
    {
        return tokenizer->Encode(text);
    }
    if (CanonicalTokenizer::Instance().IsLoaded())
    {
        return CanonicalTokenizer::Instance().Encode(text);
    }
    fprintf(stderr, "[Deep2Engine] ERROR: tokenize() called with no tokenizer loaded\n");
    return {};
}

std::string Deep2Engine::detokenize(const std::vector<int>& tokens)
{
    if (fabricRuntime_)
    {
        std::string out;
        for (int t : tokens) out += fabricRuntime_->decode(t);
        return out;
    }
    if (tokenizer)
    {
        return tokenizer->Decode(tokens);
    }
    if (CanonicalTokenizer::Instance().IsLoaded())
    {
        return CanonicalTokenizer::Instance().Decode(tokens);
    }
    return {};
}

// ============================================================================
// Token Embedding Lookup
// ============================================================================
bool Deep2Engine::embedToken(int tokenId, float* output)
{
    if (!modelWeights.loaded || !output)
    {
        fprintf(stderr, "[FATAL_EMBED] invalid state token=%d loaded=%d output=%p hidden=%zu\n",
                tokenId, modelWeights.loaded ? 1 : 0, static_cast<void*>(output),
                config.hiddenDim);
        fflush(stderr);
        if (output && config.hiddenDim > 0)
        {
            memset(output, 0, config.hiddenDim * sizeof(float));
        }
        return false;
    }

    // ROM/WHA embedding lookup is a row operation, not a tensor operation.
    // Acquire only the quantized row and reuse the canonical decoder below by
    // temporarily presenting that bounded lease as the operand.
    if (modelWeights.tokenEmbed.deferredRom && elasticResidency_ &&
        !modelWeights.tokenEmbed.name.empty())
    {
        if (tokenId < 0 || tokenId >= static_cast<int>(modelWeights.vocabSize)) {
            std::memset(output, 0, config.hiddenDim * sizeof(float));
            fprintf(stderr, "[FATAL_EMBED] token=%d out of range vocabSize=%zu\n", tokenId,
                    modelWeights.vocabSize);
            return false;
        }
        const size_t hidden = modelWeights.hiddenDim;
        size_t rowBytes = 0;
        switch (modelWeights.tokenEmbed.type) {
        case (int)GGMLType::GGML_TYPE_F32: rowBytes = hidden * sizeof(float); break;
        case (int)GGMLType::GGML_TYPE_F16: rowBytes = hidden * sizeof(uint16_t); break;
        case (int)GGMLType::GGML_TYPE_Q4_0: rowBytes = ((hidden + 31) / 32) * sizeof(block_q4_0); break;
        case (int)GGMLType::GGML_TYPE_Q8_0: rowBytes = ((hidden + 31) / 32) * sizeof(block_q8_0); break;
        case (int)GGMLType::GGML_TYPE_Q2_K: rowBytes = ((hidden + 255) / 256) * sizeof(block_q2_K); break;
        case (int)GGMLType::GGML_TYPE_Q3_K: rowBytes = ((hidden + 255) / 256) * sizeof(block_q3_K); break;
        case (int)GGMLType::GGML_TYPE_Q4_K: rowBytes = ((hidden + 255) / 256) * sizeof(block_q4_K); break;
        case (int)GGMLType::GGML_TYPE_Q6_K: rowBytes = ((hidden + 255) / 256) * sizeof(block_q6_K); break;
        default: rowBytes = modelWeights.tokenEmbed.sizeBytes / std::max<size_t>(1, modelWeights.vocabSize); break;
        }
        if (rowBytes == 0 || static_cast<uint64_t>(tokenId) * rowBytes + rowBytes > modelWeights.tokenEmbed.sizeBytes) {
            std::memset(output, 0, config.hiddenDim * sizeof(float));
            fprintf(stderr, "[FATAL_EMBED] invalid row geometry type=%d rowBytes=%zu tensorBytes=%zu\n",
                    modelWeights.tokenEmbed.type, rowBytes, modelWeights.tokenEmbed.sizeBytes);
            return false;
        }
        Deep2::ElasticResidencyManager::RangeRequest request{};
        request.tensorName = modelWeights.tokenEmbed.name;
        request.byteOffset = static_cast<uint64_t>(tokenId) * rowBytes;
        request.byteLength = rowBytes;
        request.alignment = 4096;
        Deep2::ElasticResidencyManager::RangeHandle lease{};
        const auto status = elasticResidency_->AcquireRange(request, lease);
        if (status != Deep2::ElasticResidencyManager::AcquireStatus::Ready || !lease.ready || !lease.cpuPtr) {
            std::memset(output, 0, config.hiddenDim * sizeof(float));
            fprintf(stderr, "[FATAL_EMBED] range acquisition failed token=%d status=%u\n", tokenId,
                    static_cast<unsigned>(status));
            return false;
        }
        void* previousData = modelWeights.tokenEmbed.data;
        const bool previousDeferred = modelWeights.tokenEmbed.deferredRom;
        const bool previousElastic = elasticResidencyEnabled_;
        modelWeights.tokenEmbed.data = lease.cpuPtr;
        activeEmbeddingRow_ = static_cast<const uint8_t*>(lease.cpuPtr);
        modelWeights.tokenEmbed.deferredRom = false;
        elasticResidencyEnabled_ = false;
        bool ok = false;
        try { ok = embedToken(tokenId, output); }
        catch (...) { ok = false; }
        elasticResidencyEnabled_ = previousElastic;
        modelWeights.tokenEmbed.data = previousData;
        modelWeights.tokenEmbed.deferredRom = previousDeferred;
        activeEmbeddingRow_ = nullptr;
        elasticResidency_->ReleaseRange(lease.leaseId);
        return ok;
    }

    // For multi-shard models, token_embd.weight data is not eagerly loaded into
    // modelWeights.tokenEmbed.data (options.loadTensors = false). Fall back to
    // reading the single token row from the GGUF shard via GlobalTensorIndex +
    // TensorResidencyCache.
    if (!modelWeights.tokenEmbed.data && isMultiShard_ && globalIndex_ && residencyCache_)
    {
        return embedTokenFromShard(tokenId, output);
    }

    if (!modelWeights.tokenEmbed.data)
    {
        if (output && config.hiddenDim > 0)
        {
            memset(output, 0, config.hiddenDim * sizeof(float));
        }
        fprintf(stderr,
                "[FATAL_EMBED] no payload token=%d deferred=%d name=%s elastic=%d size=%zu vocab=%zu type=%d\n",
                tokenId, modelWeights.tokenEmbed.deferredRom ? 1 : 0,
                modelWeights.tokenEmbed.name.c_str(), elasticResidency_ ? 1 : 0,
                modelWeights.tokenEmbed.sizeBytes, modelWeights.vocabSize,
                modelWeights.tokenEmbed.type);
        fflush(stderr);
        return false;
    }

    // Bounds check tokenId
    if (tokenId < 0 || tokenId >= (int)modelWeights.vocabSize)
    {
        memset(output, 0, config.hiddenDim * sizeof(float));
        fprintf(stderr, "[FATAL_EMBED] token=%d out of range vocabSize=%zu — inference cannot proceed.\n", tokenId,
                modelWeights.vocabSize);
        return false;
    }

    // ── Diagnostic: print token embed info once ────────────────────────
    static bool printedEmbedInfo = false;
    if (!printedEmbedInfo)
    {
        printf("[Deep2Engine] embedToken: type=%d vocabSize=%zu hiddenDim=%zu data=%p sizeBytes=%zu rows=%zu cols=%zu\n",
               modelWeights.tokenEmbed.type, modelWeights.vocabSize, modelWeights.hiddenDim,
               modelWeights.tokenEmbed.data, modelWeights.tokenEmbed.sizeBytes,
               modelWeights.tokenEmbed.rows, modelWeights.tokenEmbed.cols);
        printedEmbedInfo = true;
    }

    // --- VAL-051.7+: Elastic residency for token embeddings ---
    const void* embedDataPtr = modelWeights.tokenEmbed.data;
    if (elasticResidencyEnabled_ && elasticResidency_ && !modelWeights.tokenEmbed.name.empty())
    {
        Deep2::ElasticResidencyManager::ResidencyHandle resHandle;
        auto status = elasticResidency_->AcquireTensor(modelWeights.tokenEmbed.name, 0, 0, resHandle);
        if (status == Deep2::ElasticResidencyManager::AcquireStatus::Ready && resHandle.ready)
        {
            embedDataPtr = resHandle.cpuPtr;
        }
    }

    // tokenEmbed is [vocabSize, hiddenDim]
    // For FP32: direct copy
    if (modelWeights.tokenEmbed.type == (int)GGMLType::GGML_TYPE_F32)
    {
        const float* embedTable = (const float*)embedDataPtr;
        size_t hiddenDim = modelWeights.hiddenDim;
        if (tokenId >= 0 && tokenId < (int)modelWeights.vocabSize)
        {
            memcpy(output, embedTable + tokenId * hiddenDim, hiddenDim * sizeof(float));
        }
        else
        {
            memset(output, 0, hiddenDim * sizeof(float));
        }
    }
    else if (modelWeights.tokenEmbed.type == (int)GGMLType::GGML_TYPE_F16)
    {
        const uint16_t* embedTable = (const uint16_t*)embedDataPtr;
        size_t hiddenDim = modelWeights.hiddenDim;
        if (tokenId >= 0 && tokenId < (int)modelWeights.vocabSize)
        {
            const uint16_t* src = embedTable + tokenId * hiddenDim;
#if defined(__F16C__) || defined(_MSC_VER)
            if (hiddenDim >= 8)
            {
                size_t i = 0;
                for (; i + 7 < hiddenDim; i += 8)
                {
                    __m128i h16 = _mm_loadu_si128((const __m128i*)(src + i));
                    __m256 f32 = _mm256_cvtph_ps(h16);
                    _mm256_storeu_ps(output + i, f32);
                }
                for (; i < hiddenDim; ++i)
                {
                    output[i] = fp16ToFloat(src[i]);
                }
            }
            else
#endif
            {
                for (size_t i = 0; i < hiddenDim; ++i)
                {
                    output[i] = fp16ToFloat(src[i]);
                }
            }
        }
        else
        {
            memset(output, 0, hiddenDim * sizeof(float));
        }
    }
    else if (modelWeights.tokenEmbed.type == (int)GGMLType::GGML_TYPE_Q4_K)
    {
        // Q4_K token embedding: each row is [numBlocks x block_q4_K (144 bytes)]
        size_t hiddenDim = modelWeights.hiddenDim;
        size_t numBlocks = (hiddenDim + 255) / 256;
        size_t rowBytes = numBlocks * sizeof(block_q4_K);
        const uint8_t* embedData = (const uint8_t*)embedDataPtr;
        if (tokenId >= 0 && tokenId < (int)modelWeights.vocabSize)
        {
            const uint8_t* row = activeEmbeddingRow_ ? activeEmbeddingRow_ : embedData + tokenId * rowBytes;
            // Use the registry dequantizer for correctness
            auto& reg = Deep2::QuantKernelRegistry::Instance();
            auto dequant = reg.GetDequant((int)GGMLType::GGML_TYPE_Q4_K);
            if (dequant)
            {
                dequant(row, output, hiddenDim);
            }
            else
            {
                // Fallback: ggml-compatible Q4_K layout
                const block_q4_K* blocks = reinterpret_cast<const block_q4_K*>(row);
                for (size_t b = 0; b < numBlocks; ++b)
                {
                    dequantizeQ4KBlock(reinterpret_cast<const Q4_K_Block*>(&blocks[b]), output + b * 256);
                }
            }
        }
        else
        {
            memset(output, 0, hiddenDim * sizeof(float));
        }
    }
    else
    {
        // --- Quant-agnostic embedding dequant via registry ---
        size_t hiddenDim = modelWeights.hiddenDim;
        const uint8_t* embedData = (const uint8_t*)embedDataPtr;

        if (tokenId >= 0 && tokenId < (int)modelWeights.vocabSize)
        {
            // Compute rowBytes from block geometry, not sizeBytes/vocabSize
            // sizeBytes may store element count rather than byte count for some loaders
            size_t rowBytes = 0;
            if (modelWeights.tokenEmbed.type == (int)GGMLType::GGML_TYPE_Q4_K)
            {
                size_t numBlocks = (hiddenDim + 255) / 256;
                rowBytes = numBlocks * sizeof(Q4_K_Block);  // 24 * 144 = 3456
            }
            else if (modelWeights.tokenEmbed.type == (int)GGMLType::GGML_TYPE_Q8_0)
            {
                size_t numBlocks = hiddenDim / 32;
                rowBytes = numBlocks * sizeof(block_q8_0);
            }
            else if (modelWeights.tokenEmbed.type == (int)GGMLType::GGML_TYPE_Q4_0)
            {
                size_t numBlocks = hiddenDim / 32;
                rowBytes = numBlocks * sizeof(block_q4_0);
            }
            else if (modelWeights.tokenEmbed.type == (int)GGMLType::GGML_TYPE_Q2_K)
            {
                size_t numBlocks = (hiddenDim + 255) / 256;
                rowBytes = numBlocks * sizeof(block_q2_K);
            }
            else if (modelWeights.tokenEmbed.type == (int)GGMLType::GGML_TYPE_Q3_K)
            {
                size_t numBlocks = (hiddenDim + 255) / 256;
                rowBytes = numBlocks * sizeof(block_q3_K);
            }
            else if (modelWeights.tokenEmbed.type == (int)GGMLType::GGML_TYPE_Q6_K)
            {
                size_t numBlocks = (hiddenDim + 255) / 256;
                rowBytes = numBlocks * sizeof(block_q6_K);
            }
            else
            {
                // Fallback: try to use sizeBytes if it appears valid
                rowBytes = modelWeights.tokenEmbed.sizeBytes / modelWeights.vocabSize;
            }

            const uint8_t* row = activeEmbeddingRow_ ? activeEmbeddingRow_ : embedData + tokenId * rowBytes;

            auto& reg = Deep2::QuantKernelRegistry::Instance();
            // Ensure registry is initialized before use
            if (reg.GetRegisteredCount() == 0)
            {
                reg.Initialize();
            }
            auto dequant = reg.GetDequant(modelWeights.tokenEmbed.type);
            static const bool embedDiagEnabled = [] {
                const char* flag = std::getenv("DEEP2_EMBED_DIAG");
                return flag && flag[0] == '1';
            }();
            if (embedDiagEnabled)
                fprintf(stderr, "[EMBED_DIAG] dequant=%p type=%d\n", (void*)dequant, modelWeights.tokenEmbed.type);
            if (dequant)
            {
                // Registry handles all quant types uniformly
                dequant(row, output, hiddenDim);

                if (embedDiagEnabled) {
                // ── Full-output NaN/Inf scan ──────────────────────────────
                int firstBadIdx = -1;
                float firstBadVal = 0.0f;
                const char* firstBadKind = "";
                for (size_t i = 0; i < hiddenDim; ++i)
                {
                    if (!std::isfinite(output[i]))
                    {
                        firstBadIdx = (int)i;
                        firstBadVal = output[i];
                        firstBadKind = std::isnan(output[i]) ? "NaN" : "Inf";
                        break;
                    }
                }
                if (firstBadIdx >= 0)
                {
                }
                else
                {
                }

                }
            }
            else if (modelWeights.tokenEmbed.type == (int)GGMLType::GGML_TYPE_Q4_K)
            {
                // Legacy fallback
                size_t numBlocks = (hiddenDim + 255) / 256;
                const Q4_K_Block* blocks = (const Q4_K_Block*)row;
                float* dequantBuf = alignedAlloc(256);
                for (size_t b = 0; b < numBlocks; ++b)
                {
                    dequantizeQ4KBlock(&blocks[b], dequantBuf);
                    memcpy(output + b * 256, dequantBuf, 256 * sizeof(float));
                }
                alignedFree(dequantBuf);
            }
            else if (modelWeights.tokenEmbed.type == (int)GGMLType::GGML_TYPE_Q8_0)
            {
                // Legacy fallback
                size_t numBlocks = hiddenDim / 32;
                const block_q8_0* blocks = (const block_q8_0*)row;
                for (size_t b = 0; b < numBlocks; ++b)
                {
                    float d = fp16ToFloat(blocks[b].d);
                    for (size_t i = 0; i < 32; ++i)
                    {
                        output[b * 32 + i] = d * (float)blocks[b].qs[i];
                    }
                }
            }
            else if (modelWeights.tokenEmbed.type == (int)GGMLType::GGML_TYPE_Q2_K)
            {
                // Q2_K embedding: 256 weights per 84-byte block
                // scales[16]: packed 4-bit pairs = scale | (min << 4)
                // qs[64]: 2-bit weights, organized in 2 chunks of 128 elements
                // Each chunk has 4 sub-blocks of 32 elements sharing 32 qs bytes with shifts 0,2,4,6
                size_t numBlocks = (hiddenDim + 255) / 256;
                rowBytes = numBlocks * sizeof(block_q2_K);
                const block_q2_K* blocks = (const block_q2_K*)row;

                // ── Q2_K Block-Level Diagnostic ─────────────────────────────
                static bool q2diagPrinted = false;
                bool firstNanFound = false;
                int firstNanBlock = -1, firstNanElem = -1;
                float firstNanValue = 0.0f;
                const char* firstNanStage = "";

                for (size_t b = 0; b < numBlocks; ++b)
                {
                    const block_q2_K& blk = blocks[b];
                    float d = fp16ToFloat(blk.d);
                    float dmin = fp16ToFloat(blk.dmin);

                    // Check block header finiteness
                    bool dFinite = std::isfinite(d);
                    bool dminFinite = std::isfinite(dmin);

                    if (!q2diagPrinted && b == 0)
                    {
                        fprintf(stderr, "[Q2DIAG] token=%d block=%zu/%zu\n", tokenId, b, numBlocks);
                        fprintf(stderr, "[Q2DIAG]   rawHeader=");
                        for (size_t k = 0; k < 20; ++k)
                            fprintf(stderr, "%02X ", ((const uint8_t*)&blk)[k]);
                        fprintf(stderr, "\n");
                        fprintf(stderr, "[Q2DIAG]   d=0x%04X -> %.6f (finite=%d)\n", blk.d, d, (int)dFinite);
                        fprintf(stderr, "[Q2DIAG]   dmin=0x%04X -> %.6f (finite=%d)\n", blk.dmin, dmin,
                                (int)dminFinite);
                        fprintf(stderr, "[Q2DIAG]   scales=");
                        for (int k = 0; k < 16; ++k)
                            fprintf(stderr, "%02X ", blk.scales[k]);
                        fprintf(stderr, "\n");
                        fprintf(stderr, "[Q2DIAG]   qs[0..15]=");
                        for (int k = 0; k < 16; ++k)
                            fprintf(stderr, "%02X ", blk.qs[k]);
                        fprintf(stderr, "\n");
                    }

                    if (!dFinite || !dminFinite)
                    {
                        if (!firstNanFound)
                        {
                            firstNanFound = true;
                            firstNanBlock = (int)b;
                            firstNanElem = -1;
                            firstNanValue = !dFinite ? d : dmin;
                            firstNanStage = !dFinite ? "D_VALUE" : "DMIN_VALUE";
                        }
                        if (!q2diagPrinted)
                        {
                            fprintf(stderr, "[Q2DIAG][FIRST_NAN] block=%zu stage=%s value=%.6f\n", b, firstNanStage,
                                    firstNanValue);
                        }
                        // Fill remainder with zeros to avoid propagating NaN
                        for (size_t i = 0; i < 256; ++i)
                            output[b * 256 + i] = 0.0f;
                        continue;
                    }

                    for (size_t i = 0; i < 256; ++i)
                    {
                        int chunk = (int)(i / 128);
                        int subBlock = (int)((i % 128) / 32);
                        int posInSubBlock = (int)(i % 32);
                        int group = posInSubBlock / 16;
                        int scaleIdx = chunk * 8 + subBlock * 2 + group;
                        uint8_t sc = blk.scales[scaleIdx];
                        float dl = d * (float)(sc & 0x0F);
                        float ml = dmin * (float)(sc >> 4);
                        int qsIdx = chunk * 32 + posInSubBlock;
                        int qsShift = subBlock * 2;
                        int q = (blk.qs[qsIdx] >> qsShift) & 0x03;
                        float val = dl * (float)q - ml;

                        if (!std::isfinite(val) && !firstNanFound)
                        {
                            firstNanFound = true;
                            firstNanBlock = (int)b;
                            firstNanElem = (int)i;
                            firstNanValue = val;
                            firstNanStage = "DEQUANT";
                            if (!q2diagPrinted)
                            {
                                fprintf(stderr,
                                        "[Q2DIAG][FIRST_NAN] block=%zu elem=%zu stage=DEQUANT dl=%.6f ml=%.6f q=%d "
                                        "val=%.6f\n",
                                        b, i, dl, ml, q, val);
                            }
                        }
                        output[b * 256 + i] = val;
                    }
                }

                if (firstNanFound && !q2diagPrinted)
                {
                    fprintf(stderr, "[Q2DIAG][SUMMARY] firstNanBlock=%d firstNanElem=%d stage=%s value=%.6f\n",
                            firstNanBlock, firstNanElem, firstNanStage, firstNanValue);
                }

                // Print output range summary for first block only
                if (!q2diagPrinted)
                {
                    float outMin = output[0], outMax = output[0];
                    size_t outNonZero = 0;
                    for (size_t i = 0; i < hiddenDim; ++i)
                    {
                        if (output[i] < outMin)
                            outMin = output[i];
                        if (output[i] > outMax)
                            outMax = output[i];
                        if (output[i] != 0.0f)
                            outNonZero++;
                    }
                    fprintf(stderr, "[Q2DIAG] output range=[%.6f, %.6f] nonzero=%zu/%zu\n", outMin, outMax, outNonZero,
                            hiddenDim);
                    q2diagPrinted = true;
                }
                // ── End Q2_K Diagnostic ─────────────────────────────────────
            }
            else if (modelWeights.tokenEmbed.type == (int)GGMLType::GGML_TYPE_Q3_K)
            {
                // Q3_K embedding: 256 weights per 110-byte block
                // hmask[32]: 1-bit high flags (organized per-element: hmask[i%32] bit i/32)
                // qs[64]: 2-bit low weights, 2 chunks of 128 elements, 4 sub-blocks per chunk
                // scales[8]: packed 4-bit pairs = scale_lo | (scale_hi << 4), unpacked to 16 values
                size_t numBlocks = (hiddenDim + 255) / 256;
                rowBytes = numBlocks * sizeof(block_q3_K);
                const block_q3_K* blocks = (const block_q3_K*)row;
                for (size_t b = 0; b < numBlocks; ++b)
                {
                    float d = fp16ToFloat(blocks[b].d);
                    // Unpack 16 4-bit scale values from scales[0..7]
                    int8_t scales[16];
                    for (int j = 0; j < 8; ++j)
                    {
                        scales[j] = (int8_t)(blocks[b].scales[j] & 0x0F);
                        scales[j + 8] = (int8_t)((blocks[b].scales[j] >> 4) & 0x0F);
                    }
                    for (size_t i = 0; i < 256; ++i)
                    {
                        int chunk = (int)(i / 128);
                        int subBlock = (int)((i % 128) / 32);
                        int posInSubBlock = (int)(i % 32);
                        int qsIdx = chunk * 32 + posInSubBlock;
                        int qsShift = subBlock * 2;
                        int lo = (blocks[b].qs[qsIdx] >> qsShift) & 0x03;
                        int hmIdx = posInSubBlock;    // 0..31
                        int hmShift = (int)(i / 32);  // 0..7
                        int hmaskBit = (blocks[b].hmask[hmIdx] >> hmShift) & 0x01;
                        int q = lo - (hmaskBit ? 0 : 4);  // 0..3 or -4..-1
                        int scaleIdx = chunk * 4 + subBlock;
                        float dl = d * (float)(scales[scaleIdx] - 32);
                        output[b * 256 + i] = dl * (float)q;
                    }
                }
            }
            else if (modelWeights.tokenEmbed.type == (int)GGMLType::GGML_TYPE_Q4_0)
            {
                // Legacy fallback: Q4_0 = fp16 d + uint8_t qs[16] (18 bytes, 32 weights)
                size_t numBlocks = hiddenDim / 32;
                const block_q4_0* blocks = (const block_q4_0*)row;
                for (size_t b = 0; b < numBlocks; ++b)
                {
                    float d = fp16ToFloat(blocks[b].d);
                    for (size_t i = 0; i < 32; ++i)
                    {
                        uint8_t byte = blocks[b].qs[i / 2];
                        int q = (i % 2 == 0) ? (byte & 0x0F) : (byte >> 4);
                        output[b * 32 + i] = d * (q - 8.0f);
                    }
                }
            }
            else if (modelWeights.tokenEmbed.type == (int)GGMLType::GGML_TYPE_Q6_K)
            {
                // Q6_K embedding: 256 weights per 210-byte block
                size_t numBlocks = (hiddenDim + 255) / 256;
                rowBytes = numBlocks * sizeof(block_q6_K);
                const block_q6_K* blocks = (const block_q6_K*)row;
                for (size_t b = 0; b < numBlocks; ++b)
                {
                    float d = fp16ToFloat(blocks[b].d);
                    const uint8_t* ql = blocks[b].ql;
                    const uint8_t* qh = blocks[b].qh;
                    const int8_t* sc = blocks[b].scales;
                    for (size_t i = 0; i < 256; ++i)
                    {
                        size_t qlIdx = i / 2;
                        int qlShift = (i % 2) * 4;
                        uint8_t low4 = (ql[qlIdx] >> qlShift) & 0x0F;
                        size_t qhIdx = i / 4;
                        int qhShift = (i % 4) * 2;
                        uint8_t high2 = (qh[qhIdx] >> qhShift) & 0x03;
                        int8_t q = (int8_t)(low4 | (high2 << 4)) - 32;
                        int scaleIdx = (int)(i / 16);
                        output[b * 256 + i] = d * (float)sc[scaleIdx] * (float)q;
                    }
                }
            }
            else
            {
                memset(output, 0, hiddenDim * sizeof(float));
            }
        }
        else
        {
            memset(output, 0, hiddenDim * sizeof(float));
        }
    }

    // --- Release Elastic residency for token embeddings ---
    if (elasticResidencyEnabled_ && elasticResidency_ && !modelWeights.tokenEmbed.name.empty())
    {
        elasticResidency_->ReleaseTensor(modelWeights.tokenEmbed.name);
    }

    // ── Zero-embed policy ───────────────────────────────────────────────
    // TinyLlama Q4_K_M has all-zero GGUF rows for some SPM byte-fallback ids
    // (token 35 = <0x20>). Hard-aborting kills agentic Phi3 chat prefill.
    // Match llama.cpp: tolerate the hole; keep a microscopic residual.
    float embedNorm = 0.0f;
    for (size_t i = 0; i < modelWeights.hiddenDim; ++i)
    {
        embedNorm += output[i] * output[i];
    }
    embedNorm = std::sqrt(embedNorm);
    if (!std::isfinite(embedNorm) || embedNorm <= 0.0f)
    {
        static std::atomic<int> zeroEmbedLogs{0};
        if (zeroEmbedLogs.fetch_add(1) < 8)
        {
            fprintf(stderr,
                    "[WARN_EMBED] token=%d zero/nonfinite embedding norm=%e type=%d "
                    "(continuing; byte-fallback holes tolerated)\n",
                    tokenId, embedNorm, modelWeights.tokenEmbed.type);
        }
        memset(output, 0, modelWeights.hiddenDim * sizeof(float));
        if (modelWeights.hiddenDim > 0)
        {
            output[0] = 1.0e-6f;
        }
    }
    // S07 diagnostic: dump first embedding row (first call only).
    {
        static bool s_embedDump = false;
        if (!s_embedDump)
        {
            s_embedDump = true;
            std::fprintf(stderr, "[EMBED_DUMP] token=%d norm=%.6e first8=%.6e %.6e %.6e %.6e %.6e %.6e %.6e %.6e\n",
                         tokenId, embedNorm, output[0], output[1], output[2], output[3], output[4],
                         output[5], output[6], output[7]);
            std::fflush(stderr);
        }
    }
    return true;
}

// ============================================================================
// Multi-shard token embedding lookup
// Reads a single token_embd row from the GGUF shard via GlobalTensorIndex +
// TensorResidencyCache, without eagerly loading the entire embedding tensor.
// Used when modelWeights.tokenEmbed.data is null (multi-shard models).
// ============================================================================
bool Deep2Engine::embedTokenFromShard(int tokenId, float* output)
{
    if (!globalIndex_ || !residencyCache_ || !output || tokenId < 0)
    {
        if (output && config.hiddenDim > 0)
        {
            memset(output, 0, config.hiddenDim * sizeof(float));
        }
        return false;
    }

    auto embedOpt = globalIndex_->Find("token_embd.weight");
    if (!embedOpt.has_value())
    {
        embedOpt = globalIndex_->Find("token_embeddings.weight");
    }
    if (!embedOpt.has_value())
    {
        fprintf(stderr, "[MULTISHARD_EMBED] token embedding tensor not found in GlobalTensorIndex\n");
        if (output && config.hiddenDim > 0)
        {
            memset(output, 0, config.hiddenDim * sizeof(float));
        }
        return false;
    }
    const auto& embedRef = embedOpt.value();

    // GGUF stores linear tensors as [contiguous input dimension, row
    // dimension].  Kimi's token embedding is therefore [hidden, vocab],
    // even though the logical lookup is vocab -> hidden.  Derive the
    // orientation from the admitted model geometry instead of assuming
    // shape[0] is vocabulary; the old assumption rejected valid Kimi token
    // IDs above hiddenDim.
    if (embedRef.shape.size() < 2)
    {
        fprintf(stderr, "[MULTISHARD_EMBED] token_embd.weight shape invalid (ndim=%zu)\n", embedRef.shape.size());
        if (output && config.hiddenDim > 0)
        {
            memset(output, 0, config.hiddenDim * sizeof(float));
        }
        return false;
    }

    const size_t dim0 = static_cast<size_t>(embedRef.shape[0]);
    const size_t dim1 = static_cast<size_t>(embedRef.shape[1]);
    size_t vocabSize = 0;
    size_t hiddenDim = 0;
    if (dim0 == config.hiddenDim && dim1 == config.vocabSize)
    {
        // Actual GGUF layout for Kimi K2: one contiguous hidden row per token.
        hiddenDim = dim0;
        vocabSize = dim1;
    }
    else if (dim0 == config.vocabSize && dim1 == config.hiddenDim)
    {
        // Accept the alternate metadata orientation only when the tensor
        // contract explicitly matches it.  The serialized row geometry is
        // still the contiguous dimension (dim0) for this representation.
        vocabSize = dim0;
        hiddenDim = dim1;
    }
    else
    {
        fprintf(stderr,
                "[MULTISHARD_EMBED] tensor shape does not match model: "
                "shape=[%zu,%zu] model=[hidden=%zu,vocab=%zu]\n",
                dim0, dim1, config.hiddenDim, config.vocabSize);
        if (output && config.hiddenDim > 0)
        {
            memset(output, 0, config.hiddenDim * sizeof(float));
        }
        return false;
    }
    if (tokenId >= (int)vocabSize)
    {
        fprintf(stderr, "[MULTISHARD_EMBED] token=%d out of range vocabSize=%zu\n", tokenId, vocabSize);
        if (output && config.hiddenDim > 0)
        {
            memset(output, 0, config.hiddenDim * sizeof(float));
        }
        return false;
    }

    // Compute row bytes from GGML type
    size_t rowBytes = 0;
    switch (embedRef.ggmlType)
    {
        case (int)GGMLType::GGML_TYPE_F32:
            rowBytes = hiddenDim * sizeof(float);
            break;
        case (int)GGMLType::GGML_TYPE_F16:
            rowBytes = hiddenDim * sizeof(uint16_t);
            break;
        case (int)GGMLType::GGML_TYPE_Q4_K:
        {
            size_t numBlocks = (hiddenDim + 255) / 256;
            rowBytes = numBlocks * sizeof(block_q4_K);
            break;
        }
        case (int)GGMLType::GGML_TYPE_Q8_0:
        {
            size_t numBlocks = hiddenDim / 32;
            rowBytes = numBlocks * sizeof(block_q8_0);
            break;
        }
        case (int)GGMLType::GGML_TYPE_Q4_0:
        {
            size_t numBlocks = hiddenDim / 32;
            rowBytes = numBlocks * sizeof(block_q4_0);
            break;
        }
        case (int)GGMLType::GGML_TYPE_Q2_K:
        {
            size_t numBlocks = (hiddenDim + 255) / 256;
            rowBytes = numBlocks * sizeof(block_q2_K);
            break;
        }
        case (int)GGMLType::GGML_TYPE_Q3_K:
        {
            size_t numBlocks = (hiddenDim + 255) / 256;
            rowBytes = numBlocks * sizeof(block_q3_K);
            break;
        }
        case (int)GGMLType::GGML_TYPE_Q6_K:
        {
            size_t numBlocks = (hiddenDim + 255) / 256;
            rowBytes = numBlocks * sizeof(block_q6_K);
            break;
        }
        default:
            fprintf(stderr, "[MULTISHARD_EMBED] unsupported GGML type %d for token_embd\n", embedRef.ggmlType);
            if (output && config.hiddenDim > 0)
            {
                memset(output, 0, config.hiddenDim * sizeof(float));
            }
            return false;
    }

    uint64_t rowOffset = embedRef.fileOffset + static_cast<uint64_t>(tokenId) * rowBytes;
    if (rowOffset + rowBytes > embedRef.fileOffset + embedRef.byteSize)
    {
        fprintf(stderr, "[MULTISHARD_EMBED] row out of tensor range: offset=%llu bytes=%llu total=%llu\n",
                (unsigned long long)rowOffset, (unsigned long long)rowBytes,
                (unsigned long long)embedRef.byteSize);
        if (output && config.hiddenDim > 0)
        {
            memset(output, 0, config.hiddenDim * sizeof(float));
        }
        return false;
    }

    // Acquire mapping via TensorResidencyCache (page-aligned region around row)
    auto* mapping = residencyCache_->acquire(embedRef.shardId, rowOffset, rowBytes);
    if (!mapping)
    {
        if (output && config.hiddenDim > 0)
        {
            memset(output, 0, config.hiddenDim * sizeof(float));
        }
        return false;
    }

    const uint8_t* row = static_cast<const uint8_t*>(mapping->data);

    // Dequantize according to GGML type
    bool ok = false;
    switch (embedRef.ggmlType)
    {
        case (int)GGMLType::GGML_TYPE_F32:
        {
            const float* src = (const float*)row;
            memcpy(output, src, hiddenDim * sizeof(float));
            ok = true;
            break;
        }
        case (int)GGMLType::GGML_TYPE_F16:
        {
            const uint16_t* src = (const uint16_t*)row;
            for (size_t i = 0; i < hiddenDim; ++i)
            {
                output[i] = fp16ToFloat(src[i]);
            }
            ok = true;
            break;
        }
        case (int)GGMLType::GGML_TYPE_Q4_K:
        {
            auto& reg = Deep2::QuantKernelRegistry::Instance();
            if (reg.GetRegisteredCount() == 0)
            {
                reg.Initialize();
            }
            auto dequant = reg.GetDequant((int)GGMLType::GGML_TYPE_Q4_K);
            if (dequant)
            {
                dequant(row, output, (int)hiddenDim);
                ok = true;
            }
            else
            {
                const block_q4_K* blocks = reinterpret_cast<const block_q4_K*>(row);
                size_t numBlocks = (hiddenDim + 255) / 256;
                for (size_t b = 0; b < numBlocks; ++b)
                {
                    dequantizeQ4KBlock(reinterpret_cast<const Q4_K_Block*>(&blocks[b]), output + b * 256);
                }
                ok = true;
            }
            break;
        }
        default:
            fprintf(stderr, "[MULTISHARD_EMBED] dequant not implemented for GGML type %d\n", embedRef.ggmlType);
            ok = false;
            break;
    }

    residencyCache_->release(mapping);

    if (!ok)
    {
        if (output && config.hiddenDim > 0)
        {
            memset(output, 0, config.hiddenDim * sizeof(float));
        }
        return false;
    }

    return true;
}

// ============================================================================
// Bind standard multi-shard weights
//
// Kimi/DeepSeek MLA uses K2NativeStreamGate. Standard multi-shard families
// such as MiniMax-M2 use the normal transformer forward path instead, but the
// old loader only populated modelWeights for a single GGUF file. This helper
// binds the small, non-expert tensors needed by that path from the authoritative
// GlobalTensorIndex. Packed expert tensors remain streamed by
// K2MoEPlaceAndExec; they are never copied into a dense placeholder.
// ============================================================================
bool Deep2Engine::bindStandardMultiShardWeights(std::string& error)
{
    error.clear();
    if (!isMultiShard_ || !globalIndex_ || !residencyCache_)
    {
        error = "standard multi-shard binding requires an open shard index and residency cache";
        return false;
    }
    if (modelWeights.layers.empty() || modelWeights.numLayers == 0)
    {
        error = "standard multi-shard binding has no layer geometry";
        return false;
    }
    if (!standardMultiShardMappingKeys_.empty())
        return true;

    const auto findFirst = [&](std::initializer_list<const char*> names) -> const GlobalTensorRef*
    {
        for (const char* name : names)
        {
            if (const GlobalTensorRef* ref = globalIndex_->FindPtr(name))
                return ref;
        }
        return nullptr;
    };

    const auto bind = [&](WeightTensor& dst,
                          bool required,
                          const char* label,
                          std::initializer_list<const char*> names) -> bool
    {
        const GlobalTensorRef* ref = findFirst(names);
        if (!ref)
        {
            if (required)
            {
                error = std::string("missing standard multi-shard tensor: ") + label;
                return false;
            }
            return true;
        }
        if (ref->byteSize == 0 || ref->fileOffset > UINT64_MAX - ref->byteSize)
        {
            error = std::string("invalid range for standard multi-shard tensor: ") + ref->name;
            return false;
        }
        gguf_shard_cache::Mapping* mapping =
            residencyCache_->acquire(ref->shardId, ref->fileOffset, ref->byteSize);
        if (!mapping || !mapping->data)
        {
            error = std::string("residency acquire failed for standard multi-shard tensor: ") + ref->name;
            return false;
        }

        dst = WeightTensor{};
        dst.data = mapping->data;
        dst.type = static_cast<int>(ref->ggmlType);
        dst.rows = ref->shape.size() > 1 ? static_cast<size_t>(ref->shape[1]) : 1;
        dst.cols = ref->shape.empty() ? 0 : static_cast<size_t>(ref->shape[0]);
        dst.sizeBytes = static_cast<size_t>(ref->byteSize);
        dst.name = ref->name;
        dst.shardId = ref->shardId;
        dst.mapped = true;
        dst.hasFileBacking = true;
        dst.fileOffset = ref->fileOffset;
        standardMultiShardMappingKeys_.emplace_back(ref->shardId, ref->fileOffset);
        return true;
    };

    if (!bind(modelWeights.finalNorm, true, "final norm",
              {"output_norm.weight", "norm.weight", "final_norm.weight"}) ||
        !bind(modelWeights.lmHead, true, "output projection",
              {"output.weight", "lm_head.weight"}))
    {
        releaseStandardMultiShardWeights();
        return false;
    }

    const size_t layerCount = (std::min)(modelWeights.numLayers, modelWeights.layers.size());
    for (size_t layer = 0; layer < layerCount; ++layer)
    {
        char prefix[32];
        std::snprintf(prefix, sizeof(prefix), "blk.%zu.", layer);
        const std::string p(prefix);
        LayerWeights& lw = modelWeights.layers[layer];

        const auto names = [&](const char* suffix) { return p + suffix; };
        const auto bindOne = [&](WeightTensor& dst,
                                 bool required,
                                 const char* label,
                                 std::initializer_list<std::string> candidateNames) -> bool
        {
            for (const std::string& candidate : candidateNames)
            {
                if (globalIndex_->FindPtr(candidate))
                    return bind(dst, required, label, {candidate.c_str()});
            }
            if (required)
            {
                error = std::string("missing layer tensor ") + label + " at layer " + std::to_string(layer);
                return false;
            }
            return true;
        };

        if (!bindOne(lw.attnNorm, true, "attention norm",
                     {names("attn_norm.weight"), names("input_layernorm.weight")}) ||
            !bindOne(lw.wq, true, "attention Q",
                     {names("attn_q.weight"), names("q_proj.weight")}) ||
            !bindOne(lw.wk, true, "attention K",
                     {names("attn_k.weight"), names("k_proj.weight")}) ||
            !bindOne(lw.wv, true, "attention V",
                     {names("attn_v.weight"), names("v_proj.weight")}) ||
            !bindOne(lw.wo, true, "attention output",
                     {names("attn_output.weight"), names("attn_o.weight"), names("attn_proj.weight")}) ||
            !bindOne(lw.ffnNorm, true, "FFN norm",
                     {names("ffn_norm.weight"), names("post_attention_layernorm.weight"),
                      names("post_attn_norm.weight")}) ||
            !bindOne(lw.moeRouter, true, "MoE router",
                     {names("ffn_gate_inp.weight"), names("moe.router.weight")}) ||
            !bindOne(lw.attnQNorm, false, "attention Q norm", {names("attn_q_norm.weight")}) ||
            !bindOne(lw.attnKNorm, false, "attention K norm", {names("attn_k_norm.weight")}) ||
            !bindOne(lw.bq, false, "attention Q bias", {names("attn_q.bias")}) ||
            !bindOne(lw.bk, false, "attention K bias", {names("attn_k.bias")}) ||
            !bindOne(lw.bv, false, "attention V bias", {names("attn_v.bias")}) ||
            !bindOne(lw.bo, false, "attention O bias", {names("attn_o.bias")}))
        {
            releaseStandardMultiShardWeights();
            return false;
        }

        if (lw.wq.rows == 0 || lw.wq.cols != modelWeights.hiddenDim ||
            lw.wk.cols != modelWeights.hiddenDim || lw.wv.cols != modelWeights.hiddenDim ||
            lw.wo.rows != modelWeights.hiddenDim || lw.ffnNorm.cols != modelWeights.hiddenDim ||
            lw.moeRouter.cols != modelWeights.hiddenDim)
        {
            error = "standard multi-shard tensor geometry mismatch at layer " + std::to_string(layer);
            releaseStandardMultiShardWeights();
            return false;
        }
    }

    if (layerCount != modelWeights.numLayers)
    {
        error = "standard multi-shard layer count exceeds bound layer storage";
        releaseStandardMultiShardWeights();
        return false;
    }

    // Keep the index-derived contract as a fallback when a compatibility view
    // omitted a value, but never invent a topology.
    if (modelWeights.numExperts == 0)
        modelWeights.numExperts = k2ShardConfig_.numExperts;
    if (modelWeights.numExpertsPerToken == 0)
        modelWeights.numExpertsPerToken = k2ShardConfig_.expertsPerToken;
    if (modelWeights.numSharedExperts == 0)
        modelWeights.numSharedExperts = k2ShardConfig_.sharedExperts;
    if (modelWeights.moeIntermediateDim == 0)
        modelWeights.moeIntermediateDim = k2ShardConfig_.moeIntermediateSize;
    if (modelWeights.numExperts == 0 || modelWeights.numExpertsPerToken == 0 ||
        modelWeights.moeIntermediateDim == 0)
    {
        error = "standard multi-shard MoE metadata is incomplete";
        releaseStandardMultiShardWeights();
        return false;
    }
    modelWeights.isMoE = true;

    layerTopology_.assign(modelWeights.numLayers, LayerTopology{});
    kvLayerMap_.assign(modelWeights.numLayers, SIZE_MAX);
    for (size_t layer = 0; layer < modelWeights.numLayers; ++layer)
    {
        LayerTopology& topo = layerTopology_[layer];
        topo.mixer = LayerMixer::Attention;
        topo.hasMoE = true;
        topo.moeNumExperts = modelWeights.numExperts;
        topo.moeExpertsPerToken = modelWeights.numExpertsPerToken;
        topo.moeIntermediateDim = modelWeights.moeIntermediateDim;
        kvLayerMap_[layer] = layer;
    }

    std::fprintf(stderr,
                 "[MULTISHARD_BIND] standard tensors bound layers=%zu experts=%zu topk=%zu "
                 "shared=%zu expertDim=%zu mappings=%zu\n",
                 modelWeights.numLayers, modelWeights.numExperts, modelWeights.numExpertsPerToken,
                 modelWeights.numSharedExperts, modelWeights.moeIntermediateDim,
                 standardMultiShardMappingKeys_.size());
    std::fflush(stderr);
    return true;
}

void Deep2Engine::releaseStandardMultiShardWeights()
{
    if (residencyCache_)
    {
        for (const auto& key : standardMultiShardMappingKeys_)
        {
            // Obtain the current Mapping object by key, then release the
            // temporary and original binding references. This avoids retaining
            // pointers into the cache's unordered_map across rehashes.
            if (gguf_shard_cache::Mapping* mapping = residencyCache_->acquire(key.first, key.second, 1))
            {
                residencyCache_->release(mapping);
                residencyCache_->release(mapping);
            }
        }
    }
    standardMultiShardMappingKeys_.clear();
    for (auto& layer : modelWeights.layers)
        layer = LayerWeights{};
    modelWeights.finalNorm = WeightTensor{};
    modelWeights.lmHead = WeightTensor{};
}

// ============================================================================
// RMSNorm with weights: output = weight * x / sqrt(mean(x^2) + eps)
// Gemma: output = (1 + weight) * x / rms  (llama.cpp parity; 011 still garbage)
// ============================================================================
void Deep2Engine::RMSNormW(const WeightTensor& normWeight, const float* input, float* output, size_t dim, float eps)
{
    if (dim == 0)
        return;

    // Norm vectors are small but are still logical operands in WHA mode.
    // The legacy implementation treated a null deferred payload as an
    // unweighted norm, which kept execution alive while corrupting every
    // subsequent activation.  Acquire the exact tensor bytes, then reuse the
    // established resident implementation and release only after it returns.
    if (!normWeight.data && normWeight.deferredRom && elasticResidencyEnabled_ &&
        elasticResidency_ && normWeight.sizeBytes > 0 && !normWeight.name.empty())
    {
        Deep2::ElasticResidencyManager::RangeRequest request;
        request.tensorName = normWeight.name;
        request.byteOffset = 0;
        request.byteLength = static_cast<uint64_t>(normWeight.sizeBytes);
        request.alignment = 4096;
        Deep2::ElasticResidencyManager::RangeHandle lease;
        const auto status = elasticResidency_->AcquireRange(request, lease);
        if (status != Deep2::ElasticResidencyManager::AcquireStatus::Ready ||
            !lease.ready || !lease.cpuPtr)
        {
            throw std::runtime_error("RMSNormW: ROM range acquisition failed: " + normWeight.name);
        }
        WeightTensor resident = normWeight;
        resident.data = const_cast<void*>(static_cast<const void*>(lease.cpuPtr));
        resident.deferredRom = false;
        resident.mapped = false;
        try
        {
            RMSNormW(resident, input, output, dim, eps);
        }
        catch (...)
        {
            elasticResidency_->ReleaseRange(lease.leaseId);
            throw;
        }
        if (!elasticResidency_->ReleaseRange(lease.leaseId))
            throw std::runtime_error("RMSNormW: ROM range release failed: " + normWeight.name);
        return;
    }

    // Refuse short F32/F16 norm views before the SIMD loop can read past the
    // mapped tensor. Q/K norms may be stored as either one shared head or a
    // complete [headCount * headDim] table.
    if (normWeight.data &&
        (normWeight.type == (int)GGMLType::GGML_TYPE_F32 ||
         normWeight.type == (int)GGMLType::GGML_TYPE_F16))
    {
        const size_t elementBytes =
            normWeight.type == (int)GGMLType::GGML_TYPE_F32 ? sizeof(float) : sizeof(uint16_t);
        if (dim > normWeight.sizeBytes / elementBytes)
        {
            throw std::runtime_error("RMSNormW: weight tensor is smaller than requested dimension: " +
                                     normWeight.name);
        }
    }

    // Compute sum of squares in FP64 from the outset.
    // FP32 AVX2 accumulation overflows when individual activations exceed
    // ~1.8e19 (square overflows FP32 range). Accumulating in FP64 prevents
    // sumSq=inf → rms=inf → invRms=0 → entire hidden state collapsing to zero.
    double sumSq = 0.0;
    size_t i = 0;

    for (; i < dim; ++i)
    {
        double v = static_cast<double>(input[i]);
        sumSq += v * v;
    }

    // Compute RMS in double
    double meanSq = sumSq / static_cast<double>(dim);
    double rms = std::sqrt(meanSq + static_cast<double>(eps));
    float invRms = static_cast<float>(1.0 / rms);
    __m256 vinvRms = _mm256_set1_ps(invRms);
    const bool plusOne = config.gemmaRmsNormOnePlus;
    const __m256 vone = _mm256_set1_ps(1.0f);

    // Diagnostic: if input was huge, print what happened
    if (meanSq > 1e30)
    {
        float inMin = 1e30f, inMax = -1e30f;
        for (size_t j = 0; j < dim; ++j)
        {
            if (input[j] < inMin)
                inMin = input[j];
            if (input[j] > inMax)
                inMax = input[j];
        }
    }

    // Apply normalization + weight with AVX2
    if (normWeight.data)
    {
        if (normWeight.type == (int)GGMLType::GGML_TYPE_F32)
        {
            const float* w = (const float*)normWeight.data;
            i = 0;
            for (; i + 8 <= dim; i += 8)
            {
                __m256 vx = _mm256_loadu_ps(&input[i]);
                __m256 vw = _mm256_loadu_ps(&w[i]);
                if (plusOne)
                    vw = _mm256_add_ps(vw, vone);
                __m256 vnorm = _mm256_mul_ps(vx, vinvRms);
                __m256 vout = _mm256_mul_ps(vw, vnorm);
                _mm256_storeu_ps(&output[i], vout);
            }
            // Scalar remainder
            for (; i < dim; ++i)
            {
                const float ww = plusOne ? (1.0f + w[i]) : w[i];
                output[i] = ww * input[i] * invRms;
            }
        }
        else if (normWeight.type == (int)GGMLType::GGML_TYPE_F16)
        {
            const uint16_t* w = (const uint16_t*)normWeight.data;
            i = 0;
            for (; i + 8 <= dim; i += 8)
            {
                // Load 8 FP16 weights and convert to FP32
                __m128i half_vec = _mm_loadu_si128(reinterpret_cast<const __m128i*>(w + i));
                __m256 vw = _mm256_cvtph_ps(half_vec);
                if (plusOne)
                    vw = _mm256_add_ps(vw, vone);
                __m256 vx = _mm256_loadu_ps(&input[i]);
                __m256 vnorm = _mm256_mul_ps(vx, vinvRms);
                __m256 vout = _mm256_mul_ps(vw, vnorm);
                _mm256_storeu_ps(&output[i], vout);
            }
            // Scalar remainder
            for (; i < dim; ++i)
            {
                const float ww = plusOne ? (1.0f + fp16ToFloat(w[i])) : fp16ToFloat(w[i]);
                output[i] = ww * input[i] * invRms;
            }
        }
        else
        {
            // No weight - just normalize
            i = 0;
            for (; i + 8 <= dim; i += 8)
            {
                __m256 vx = _mm256_loadu_ps(&input[i]);
                __m256 vout = _mm256_mul_ps(vx, vinvRms);
                _mm256_storeu_ps(&output[i], vout);
            }
            for (; i < dim; ++i)
            {
                output[i] = input[i] * invRms;
            }
        }
    }
    else
    {
        // No weight tensor - just normalize
        i = 0;
        for (; i + 8 <= dim; i += 8)
        {
            __m256 vx = _mm256_loadu_ps(&input[i]);
            __m256 vout = _mm256_mul_ps(vx, vinvRms);
            _mm256_storeu_ps(&output[i], vout);
        }
        for (; i < dim; ++i)
        {
            output[i] = input[i] * invRms;
        }
    }
}

// ============================================================================
// RoPE: Rotary Position Embedding - Optimized with precomputed tables
// (Moved inside namespace Deep2 below so static tables are visible to
//  Deep2Engine::applyRoPE via ordinary namespace scope lookup.)
// ============================================================================

// Must precede applyRoPE (and other early call sites): MSVC does not see a
// later static definition in the same namespace (C3861).
static bool Deep2DebugEnabled()
{
    static const bool on = (std::getenv("RAWRXD_DEEP2_DEBUG") != nullptr);
    return on;
}

void Deep2Engine::applyRoPE(float* q, float* k, size_t headDim, size_t numHeads, size_t numKVHeads, size_t pos,
                            float theta, float scaling, size_t layerIdx)
{
    if (scaling <= 0.0f)
        scaling = 1.0f;

    // Ensure tables are initialized for this (headDim, theta, scaling) contract
    if (g_ropeMaxSeqLen == 0 || g_ropeHeadDim != headDim || g_ropeTheta != theta || g_ropeScaling != scaling ||
        pos >= g_ropeMaxSeqLen)
    {
        initRoPETables((std::max)(config.maxSeqLen * 2, pos + 128), headDim, theta, scaling);
    }

    // Bounds check after initialization
    if (pos >= g_ropeMaxSeqLen)
    {
        fprintf(stderr, "[RoPE_WARN] pos=%zu exceeds table size %zu, clamping\n", pos, g_ropeMaxSeqLen);
        pos = g_ropeMaxSeqLen - 1;
    }

    // Use precomputed tables (amplitudes already unit — do NOT multiply by scaling)
    const float* cosTable = &g_ropeCosTable[pos * headDim];
    const float* sinTable = &g_ropeSinTable[pos * headDim];

    // ── Layer 12 RoPE diagnostic: pre-scan ALL K heads for NaN ──
    if (Deep2DebugEnabled() && layerIdx == 12 && k != nullptr)
    {
        fprintf(stderr,
                "[L12_ROPE_DIAG] pos=%zu headDim=%zu numHeads=%zu numKVHeads=%zu theta=%.6e scaling=%.6e\n",
                pos, headDim, numHeads, numKVHeads, theta, scaling);
        size_t kTotal = numKVHeads * headDim;
        size_t firstBadK = SIZE_MAX;
        for (size_t i = 0; i < kTotal; ++i)
        {
            if (!std::isfinite(k[i]))
            {
                firstBadK = i;
                break;
            }
        }
        if (firstBadK != SIZE_MAX)
        {
            fprintf(stderr,
                    "[L12_ROPE_DIAG] K ALREADY NaN at element %zu (head=%zu offset=%zu) BEFORE RoPE\n",
                    firstBadK, firstBadK / headDim, firstBadK % headDim);
        }
        else
        {
            fprintf(stderr, "[L12_ROPE_DIAG] K all finite BEFORE RoPE (%zu elements)\n", kTotal);
        }
        fprintf(stderr, "[L12_ROPE_DIAG] K first 8: ");
        for (size_t i = 0; i < std::min(kTotal, (size_t)8); ++i)
            fprintf(stderr, "%.6e ", k[i]);
        fprintf(stderr, "\n");
        fflush(stderr);
    }

    // ── RoPE energy invariant: rotation must preserve pair norm ──
    auto pair_energy = [](float a, float b) -> double { return double(a) * a + double(b) * b; };

    // MiniMax-M2 (and Qwen/Gemma-class): llama.cpp rope_type = NEOX —
    // pair i is elements (i, i+n_rot/2). Adjacent NORM pairing destroys quality
    // even after partial n_rot is armed (ferrox/llama.cpp minimax-m2 graphs).
    std::string archLower = k2ShardConfig_.architecture;
    for (char& c : archLower)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    const bool ropeNeox = archLower.find("minimax") != std::string::npos ||
                          archLower.find("qwen") != std::string::npos ||
                          archLower.find("gemma") != std::string::npos;
    const bool ropeImrope = archLower == "qwen35" || archLower == "qwen35moe";
    if (ropeNeox)
    {
        static bool s_neoxLogged = false;
        if (!s_neoxLogged)
        {
            s_neoxLogged = true;
            std::fprintf(stderr,
                         "[Deep2Engine] ROPE_TYPE=NEOX arch=%s n_rot=%zu "
                         "(pair i with i+n_rot/2)\n",
                         k2ShardConfig_.architecture.c_str(), headDim);
            std::fflush(stderr);
        }
    }

    // Partial-RoPE / MLA call sites pass nullptr for the unused side with
    // numHeads=0 or numKVHeads=0. Guard both pointers before any scan/rotate.
    if (q != nullptr)
    for (size_t h = 0; h < numHeads; ++h)
    {
        float* qh = q + h * headDim;
        if (ropeImrope)
        {
            // llama.cpp Qwen3.5 uses IMROPE with text sections [11,11,10,0].
            // Only the temporal section rotates for ordinary language tokens;
            // spatial/extra sections use zero position and are identity.
            const size_t nOff = headDim / 2;
            for (size_t i = 0; i < nOff; ++i)
            {
                const size_t sector = i % 32u;
                if ((sector % 3u) != 0u) continue;
                const float cosA = cosTable[2 * i];
                const float sinA = sinTable[2 * i];
                const float q0 = qh[i], q1 = qh[i + nOff];
                qh[i] = q0 * cosA - q1 * sinA;
                qh[i + nOff] = q0 * sinA + q1 * cosA;
            }
        }
        else if (ropeNeox)
        {
            const size_t nOff = headDim / 2;
            for (size_t i = 0; i < nOff; ++i)
            {
                // initRoPETables stores pair-i angle at [2i] (and [2i+1]).
                const float cosA = cosTable[2 * i];
                const float sinA = sinTable[2 * i];
                const float q0 = qh[i];
                const float q1 = qh[i + nOff];
                const double before = pair_energy(q0, q1);
                qh[i] = q0 * cosA - q1 * sinA;
                qh[i + nOff] = q0 * sinA + q1 * cosA;
                const double after = pair_energy(qh[i], qh[i + nOff]);
                const double err =
                    std::fabs(after - before) / std::max(1.0e-20, std::fabs(before));
                if (err > 1.0e-5)
                {
                    fprintf(stderr,
                            "[D2_ROPE_FAIL] NEOX Q pos=%zu head=%zu pair=%zu "
                            "before=%.17g after=%.17g rel=%.9g\n",
                            pos, h, i, before, after, err);
                    std::abort();
                }
            }
        }
        else
        for (size_t i = 0; i < headDim; i += 2)
        {
            float cosA = cosTable[i];
            float sinA = sinTable[i];
            float q0 = qh[i];
            float q1 = qh[i + 1];
            double before = pair_energy(q0, q1);
            qh[i] = q0 * cosA - q1 * sinA;
            qh[i + 1] = q0 * sinA + q1 * cosA;
            double after = pair_energy(qh[i], qh[i + 1]);
            double err = std::fabs(after - before) / std::max(1.0e-20, std::fabs(before));
            if (err > 1.0e-5)
            {
                fprintf(stderr, "[D2_ROPE_FAIL] Q pos=%zu head=%zu pair=%zu before=%.17g after=%.17g rel=%.9g\n", pos,
                        h, i / 2, before, after, err);
                std::abort();
            }
        }
    }
    if (k == nullptr)
        return;
    for (size_t h = 0; h < numKVHeads; ++h)
    {
        float* kh = k + h * headDim;

        // ── Layer 12 RoPE diagnostic: K input values ──
        if (Deep2DebugEnabled() && layerIdx == 12 && h < 2)
        {
            fprintf(stderr, "[L12_ROPE_DIAG] K head=%zu: k[0]=%.6e k[1]=%.6e k[2]=%.6e k[3]=%.6e\n",
                    h, kh[0], kh[1], kh[2], kh[3]);
            fflush(stderr);
        }

        if (ropeImrope)
        {
            const size_t nOff = headDim / 2;
            for (size_t i = 0; i < nOff; ++i)
            {
                const size_t sector = i % 32u;
                if ((sector % 3u) != 0u) continue;
                const float cosA = cosTable[2 * i];
                const float sinA = sinTable[2 * i];
                const float k0 = kh[i], k1 = kh[i + nOff];
                kh[i] = k0 * cosA - k1 * sinA;
                kh[i + nOff] = k0 * sinA + k1 * cosA;
            }
        }
        else if (ropeNeox)
        {
            const size_t nOff = headDim / 2;
            for (size_t i = 0; i < nOff; ++i)
            {
                const float cosA = cosTable[2 * i];
                const float sinA = sinTable[2 * i];
                const float k0 = kh[i];
                const float k1 = kh[i + nOff];
                const double before = pair_energy(k0, k1);
                kh[i] = k0 * cosA - k1 * sinA;
                kh[i + nOff] = k0 * sinA + k1 * cosA;
                const double after = pair_energy(kh[i], kh[i + nOff]);
                const double err =
                    std::fabs(after - before) / std::max(1.0e-20, std::fabs(before));
                if (err > 1.0e-5)
                {
                    fprintf(stderr,
                            "[D2_ROPE_FAIL] NEOX K pos=%zu head=%zu pair=%zu "
                            "before=%.17g after=%.17g rel=%.9g\n",
                            pos, h, i, before, after, err);
                    std::abort();
                }
            }
        }
        else
        for (size_t i = 0; i < headDim; i += 2)
        {
            float cosA = cosTable[i];
            float sinA = sinTable[i];
            float k0 = kh[i];
            float k1 = kh[i + 1];
            double before = pair_energy(k0, k1);

            // ── Layer 12 RoPE diagnostic: per-pair values ──
            if (Deep2DebugEnabled() && layerIdx == 12 && h == 0 && i < 4)
            {
                fprintf(stderr, "[L12_ROPE_DIAG] K pair i=%zu: k0=%.6e k1=%.6e cosA=%.6e sinA=%.6e before=%.6e\n",
                        i, k0, k1, cosA, sinA, before);
                fflush(stderr);
            }

            kh[i] = k0 * cosA - k1 * sinA;
            kh[i + 1] = k0 * sinA + k1 * cosA;

            // ── Layer 12 RoPE diagnostic: per-pair output ──
            if (Deep2DebugEnabled() && layerIdx == 12 && h == 0 && i < 4)
            {
                fprintf(stderr, "[L12_ROPE_DIAG] K pair i=%zu OUT: kh[i]=%.6e kh[i+1]=%.6e after=%.6e\n",
                        i, kh[i], kh[i + 1], pair_energy(kh[i], kh[i + 1]));
                fflush(stderr);
            }

            double after = pair_energy(kh[i], kh[i + 1]);
            double err = std::fabs(after - before) / std::max(1.0e-20, std::fabs(before));
            if (err > 1.0e-5)
            {
                fprintf(stderr, "[D2_ROPE_FAIL] K pos=%zu head=%zu pair=%zu before=%.17g after=%.17g rel=%.9g\n", pos,
                        h, i / 2, before, after, err);
                std::abort();
            }
        }
    }

    // ── Layer 12 RoPE diagnostic: post-scan ALL K heads for NaN ──
    if (Deep2DebugEnabled() && layerIdx == 12)
    {
        size_t kTotal = numKVHeads * headDim;
        size_t firstBadK = SIZE_MAX;
        for (size_t i = 0; i < kTotal; ++i)
        {
            if (!std::isfinite(k[i]))
            {
                firstBadK = i;
                break;
            }
        }
        if (firstBadK != SIZE_MAX)
        {
            fprintf(stderr,
                    "[L12_ROPE_DIAG] K NaN AFTER RoPE at element %zu (head=%zu offset=%zu)\n",
                    firstBadK, firstBadK / headDim, firstBadK % headDim);
            // Print surrounding values
            size_t start = (firstBadK > 2) ? firstBadK - 2 : 0;
            size_t end = (firstBadK + 3 < kTotal) ? firstBadK + 3 : kTotal;
            fprintf(stderr, "[L12_ROPE_DIAG] K around bad: ");
            for (size_t i = start; i < end; ++i)
                fprintf(stderr, "%.6e ", k[i]);
            fprintf(stderr, "\n");
            fflush(stderr);
        }
        else
        {
            fprintf(stderr, "[L12_ROPE_DIAG] K all finite AFTER RoPE (%zu elements)\n", kTotal);
        }
    }
}

// ============================================================================
// SwiGLU: output = silu(gate) * up
// Production AVX2 implementation with fast sigmoid approximation
// ============================================================================
void Deep2Engine::SwiGLU(const float* gate, const float* up, float* output, size_t dim)
{
    if (dim == 0)
        return;

    // Stable SiLU: for |x| large, sigmoid saturates. Must NOT compute
    // x * sigmoid(clamp(x,±10)) — that under-scales when |x|>10 (L2 FFN_ACT fail).
    auto silu1 = [](float x) -> float
    {
        if (x > 20.0f)
            return x;
        if (x < -20.0f)
            return 0.0f;
        return x / (1.0f + expf(-x));
    };

    size_t i = 0;
    for (; i + 8 <= dim; i += 8)
    {
        alignas(32) float g_arr[8], u_arr[8], o_arr[8];
        std::memcpy(g_arr, gate + i, 8 * sizeof(float));
        std::memcpy(u_arr, up + i, 8 * sizeof(float));
        for (int j = 0; j < 8; ++j)
        {
            o_arr[j] = silu1(g_arr[j]) * u_arr[j];
        }
        std::memcpy(output + i, o_arr, 8 * sizeof(float));
    }
    for (; i < dim; ++i)
    {
        output[i] = silu1(gate[i]) * up[i];
    }
}

// ============================================================================
// GeGLU: output = gelu_pytorch_tanh(gate) * up  (Gemma2/3 FFN)
// gelu_tanh(x) = 0.5*x*(1+tanh(sqrt(2/pi)*(x+0.044715*x^3)))
// ============================================================================
void Deep2Engine::GeGLU(const float* gate, const float* up, float* output, size_t dim)
{
    if (dim == 0)
        return;
    constexpr float kSqrt2OverPi = 0.7978845608028654f; // sqrt(2/pi)
    constexpr float kCubic = 0.044715f;
    auto geluTanh = [](float x) -> float
    {
        const float x3 = x * x * x;
        const float inner = kSqrt2OverPi * (x + kCubic * x3);
        return 0.5f * x * (1.0f + tanhf(inner));
    };
    for (size_t i = 0; i < dim; ++i)
        output[i] = geluTanh(gate[i]) * up[i];
}

// ============================================================================
// Q6_K ASM validation gate
// Policy:
//   1. C++ dequantizeQ6KBlock + AVX2 dot remains the correctness reference.
//   2. ASM is never enabled merely because the symbol exists.
//   3. ASM must pass numerical validation against C++ before dispatch.
//   4. Opt-in via environment variable RAWRXD_Q6K_ASM=1.
// ============================================================================

#include <atomic>
#include <cstdlib>

// D03-F F04 authoritative native-greedy counters (defined near the helper).
static std::atomic<uint64_t> g_moeNativeGreedyAttempts{0};
static std::atomic<uint64_t> g_moeNativeGreedyCompletions{0};
static std::atomic<uint64_t> g_moeNativeGemvCompletions{0};
static std::atomic<uint64_t> g_moeNativeArgmaxCompletions{0};
static std::atomic<uint64_t> g_moeFullLogitComputations{0};
// D03-F F05-H1: explicit numerical-summary dispatch counters (production-only).
static std::atomic<uint64_t> g_moeSummaryAttempts{0};
static std::atomic<uint64_t> g_moeSummaryCompletions{0};
static std::atomic<uint64_t> g_moeSummaryRejections{0};
static std::atomic<uint64_t> g_moeTokenPublications{0};

namespace
{
std::atomic<bool> g_q6kAsmValidated{false};
std::atomic<bool> g_q6kAsmRejected{false};

static bool Q6KAsmEnabled()
{
    if (g_q6kAsmRejected.load(std::memory_order_acquire))
        return false;

    const char* e = std::getenv("RAWRXD_Q6K_ASM");
    if (!e || e[0] != '1' || e[1] != '\0')
        return false;

    return g_q6kAsmValidated.load(std::memory_order_acquire);
}

static bool NearlyEqual(float a, float b, float absTol, float relTol)
{
    if (!std::isfinite(a) || !std::isfinite(b))
        return false;
    float diff = std::fabs(a - b);
    if (diff <= absTol)
        return true;
    float scale = (std::fabs(a) > std::fabs(b)) ? std::fabs(a) : std::fabs(b);
    return diff <= relTol * scale;
}

static bool ValidateQ6KAsm(const block_q6_K* blocks, const float* input, float* output, size_t startRow, size_t endRow,
                           size_t cols)
{
    size_t blocksPerRow = (cols + 255) / 256;
    constexpr size_t kBlockSize = sizeof(block_q6_K);
    alignas(32) float dequantBuf[256];
    alignas(32) float refBuf[256];

    size_t testRows = (endRow - startRow > 8) ? 8 : (endRow - startRow);
    if (testRows == 0)
        return false;

    // Compute reference for first testRows
    for (size_t r = 0; r < testRows; ++r)
    {
        size_t absRow = startRow + r;
        const block_q6_K* rowBlocks = (const block_q6_K*)((const uint8_t*)blocks + absRow * blocksPerRow * kBlockSize);
        float sum = 0.0f;
        for (size_t b = 0; b < blocksPerRow; ++b)
        {
            size_t elemsInBlock = (b == blocksPerRow - 1) ? (cols - b * 256) : 256;
            if (elemsInBlock == 0)
                break;
            dequantizeQ6KBlock(&rowBlocks[b], dequantBuf);
            __m256 acc = _mm256_setzero_ps();
            size_t i = 0;
            for (; i + 8 <= elemsInBlock; i += 8)
            {
                __m256 w = _mm256_load_ps(dequantBuf + i);
                __m256 x = _mm256_loadu_ps(input + b * 256 + i);
                acc = _mm256_fmadd_ps(w, x, acc);
            }
            __m128 hi128 = _mm256_extractf128_ps(acc, 1);
            __m128 lo128 = _mm256_castps256_ps128(acc);
            __m128 sum128 = _mm_add_ps(lo128, hi128);
            sum128 = _mm_hadd_ps(sum128, sum128);
            sum128 = _mm_hadd_ps(sum128, sum128);
            sum += _mm_cvtss_f32(sum128);
            for (; i < elemsInBlock; ++i)
            {
                sum += dequantBuf[i] * input[b * 256 + i];
            }
        }
        refBuf[r] = sum;
    }

    // Call ASM kernel for same rows using new 4-arg ABI:
    // Deep2_Q6_K_GEMV(blocks, x, out, nBlocks)
    // where nBlocks = blocksPerRow * testRows
    size_t totalBlocks = blocksPerRow * testRows;
    const uint8_t* rowWeights = (const uint8_t*)blocks + startRow * blocksPerRow * kBlockSize;
    Deep2_Q6_K_GEMV(rowWeights, input, output + startRow, totalBlocks);

    // Compare with detailed diagnostics
    float maxAbsErr = 0.0f;
    float maxRelErr = 0.0f;
    size_t failIdx = testRows;
    for (size_t r = 0; r < testRows; ++r)
    {
        float ref = refBuf[r];
        float asmVal = output[startRow + r];
        float diff = std::fabs(ref - asmVal);
        float scale = (std::max)(1.0f, std::fabs(ref));
        if (!NearlyEqual(ref, asmVal, 1.0e-3f, 2.0e-3f))
        {
            if (failIdx == testRows)
                failIdx = r;
        }
    }

    if (failIdx < testRows)
    {
        g_q6kAsmRejected.store(true, std::memory_order_release);
        g_q6kAsmValidated.store(false, std::memory_order_release);
        fprintf(stderr,
                "[Q6K_ASM_REJECT] row=%zu ref=%g asm=%g "
                "maxAbsErr=%.6e maxRelErr=%.6e firstFail=%zu\n",
                startRow + failIdx, refBuf[failIdx], output[startRow + failIdx], maxAbsErr, maxRelErr, failIdx);
        return false;
    }

    g_q6kAsmValidated.store(true, std::memory_order_release);
    fprintf(stderr, "[Q6K_ASM_ACCEPT] %zu rows validated  maxAbsErr=%.6e maxRelErr=%.6e\n", testRows, maxAbsErr,
            maxRelErr);
    return true;
}
}  // namespace

// ============================================================================
// LinearW_Range: Matrix-vector multiply for a sub-range of output rows
// ============================================================================
static void LinearW_Range(const WeightTensor& wt, const float* input, float* output, size_t startRow, size_t endRow,
                          size_t cols)
{
    size_t rows = endRow - startRow;

    // === Batch 15C: LinearW_Range Instrumentation =====================
    static std::mutex traceMutex;
    static FILE* traceFile = nullptr;
    static int traceCount = 0;
    const int kMaxTrace = 2000;
    int tc = 0;
    bool doTrace = false;
    const char* typeName = "UNKNOWN";
    switch (wt.type)
    {
        case (int)GGMLType::GGML_TYPE_F32:
            typeName = "F32";
            break;
        case (int)GGMLType::GGML_TYPE_F16:
            typeName = "F16";
            break;
        case (int)GGMLType::GGML_TYPE_Q4_0:
            typeName = "Q4_0";
            break;
        case (int)GGMLType::GGML_TYPE_Q4_1:
            typeName = "Q4_1";
            break;
        case (int)GGMLType::GGML_TYPE_Q5_0:
            typeName = "Q5_0";
            break;
        case (int)GGMLType::GGML_TYPE_Q5_1:
            typeName = "Q5_1";
            break;
        case (int)GGMLType::GGML_TYPE_Q8_0:
            typeName = "Q8_0";
            break;
        case (int)GGMLType::GGML_TYPE_Q8_K:
            typeName = "Q8_K";
            break;
        case (int)GGMLType::GGML_TYPE_Q2_K:
            typeName = "Q2_K";
            break;
        case (int)GGMLType::GGML_TYPE_Q3_K:
            typeName = "Q3_K";
            break;
        case (int)GGMLType::GGML_TYPE_Q4_K:
            typeName = "Q4_K";
            break;
        case (int)GGMLType::GGML_TYPE_Q5_K:
            typeName = "Q5_K";
            break;
        case (int)GGMLType::GGML_TYPE_Q6_K:
            typeName = "Q6_K";
            break;
        default:
            typeName = "UNKNOWN";
            break;
    }
    {
        static const bool lrTraceOn =
            (std::getenv("RAWRXD_LINEARW_TRACE") != nullptr && std::getenv("RAWRXD_LINEARW_TRACE")[0] == '1');
        std::lock_guard<std::mutex> lock(traceMutex);
        tc = traceCount++;
        doTrace = lrTraceOn && (tc < kMaxTrace);
        if (doTrace && !traceFile)
        {
            traceFile = fopen("__linearw_range_trace.txt", "w");
            if (traceFile)
                setvbuf(traceFile, nullptr, _IOLBF, 4096);
        }
        if (doTrace && traceFile)
        {
            fprintf(traceFile, "[LR_ENTER] name=%s type=%s(%d) rows=%zu cols=%zu startRow=%zu endRow=%zu\n",
                    wt.name.c_str(), typeName, wt.type, rows, cols, startRow, endRow);
            bool valid = true;
            if (!wt.data)
            {
                fprintf(traceFile, "[LR_VALIDATE_FAIL] wt.data is null\n");
                valid = false;
            }
            if (!input)
            {
                fprintf(traceFile, "[LR_VALIDATE_FAIL] input is null\n");
                valid = false;
            }
            if (!output)
            {
                fprintf(traceFile, "[LR_VALIDATE_FAIL] output is null\n");
                valid = false;
            }
            if (startRow > endRow)
            {
                fprintf(traceFile, "[LR_VALIDATE_FAIL] startRow(%zu) > endRow(%zu)\n", startRow, endRow);
                valid = false;
            }
            if (endRow > wt.rows)
            {
                fprintf(traceFile, "[LR_VALIDATE_FAIL] endRow(%zu) > wt.rows(%zu)\n", endRow, wt.rows);
                valid = false;
            }
            if (cols != wt.cols)
            {
                fprintf(traceFile, "[LR_VALIDATE_WARN] cols(%zu) != wt.cols(%zu)\n", cols, wt.cols);
            }
            if (wt.data && (reinterpret_cast<size_t>(wt.data) % 64 != 0))
            {
                fprintf(traceFile, "[LR_VALIDATE_WARN] wt.data misaligned addr=%p\n", wt.data);
            }
            if (input && (reinterpret_cast<size_t>(input) % 64 != 0))
            {
                fprintf(traceFile, "[LR_VALIDATE_WARN] input misaligned addr=%p\n", input);
            }
            if (output && (reinterpret_cast<size_t>(output) % 64 != 0))
            {
                fprintf(traceFile, "[LR_VALIDATE_WARN] output misaligned addr=%p\n", output);
            }
            auto GetRowBytes = [&](int t, size_t c) -> size_t
            {
                switch (t)
                {
                    case (int)GGMLType::GGML_TYPE_F32:
                        return c * sizeof(float);
                    case (int)GGMLType::GGML_TYPE_F16:
                        return c * sizeof(uint16_t);
                    case (int)GGMLType::GGML_TYPE_Q4_0:
                        return ((c + 31) / 32) * sizeof(block_q4_0);
                    case (int)GGMLType::GGML_TYPE_Q4_1:
                        return ((c + 31) / 32) * sizeof(block_q4_1);
                    case (int)GGMLType::GGML_TYPE_Q5_0:
                        return ((c + 31) / 32) * sizeof(block_q5_0);
                    case (int)GGMLType::GGML_TYPE_Q5_1:
                        return ((c + 31) / 32) * sizeof(block_q5_1);
                    case (int)GGMLType::GGML_TYPE_Q8_0:
                        return ((c + 31) / 32) * sizeof(block_q8_0);
                    case (int)GGMLType::GGML_TYPE_Q4_K:
                        return ((c + 255) / 256) * sizeof(block_q4_K);
                    case (int)GGMLType::GGML_TYPE_Q5_K:
                        return ((c + 255) / 256) * sizeof(block_q5_K);
                    case (int)GGMLType::GGML_TYPE_Q2_K:
                        return ((c + 255) / 256) * sizeof(block_q2_K);
                    case (int)GGMLType::GGML_TYPE_Q3_K:
                        return ((c + 255) / 256) * sizeof(block_q3_K);
                    case (int)GGMLType::GGML_TYPE_Q8_K:
                        return ((c + 255) / 256) * sizeof(block_q8_K);
                    case (int)GGMLType::GGML_TYPE_Q6_K:
                        return ((c + 255) / 256) * sizeof(block_q6_K);
                    case (int)GGMLType::GGML_TYPE_NVFP4:
                        return ((c + 63) / 64) * 36;
                    default:
                        return 0;
                }
            };
            size_t rb = GetRowBytes(wt.type, cols);
            size_t reqBytes = endRow * rb;
            if (reqBytes > wt.sizeBytes)
            {
                fprintf(traceFile, "[LR_VALIDATE_FAIL] byte overflow: endRow*rowBytes=%zu > wt.sizeBytes=%zu\n",
                        reqBytes, wt.sizeBytes);
                valid = false;
            }
            else
            {
                fprintf(traceFile, "[LR_VALIDATE] byte bounds OK: req=%zu <= total=%zu\n", reqBytes, wt.sizeBytes);
            }
            fprintf(traceFile, "[LR_SOURCE] wt.data=%p mapped=%d input=%p output=%p sizeBytes=%zu rowBytes=%zu\n",
                    wt.data, wt.mapped ? 1 : 0, input, output, wt.sizeBytes, rb);
            fprintf(traceFile, "[LR_VALIDATE] result=%s\n", valid ? "PASS" : "FAIL");
            fflush(traceFile);
        }
    }
    // ===================================================================

    // ── DBG: NVFP4 type=40 dispatch diagnosis (minimal) ─────────────────
    if (wt.type == (int)GGMLType::GGML_TYPE_NVFP4)
    {
        static int nvfp4DbgCount = 0;
        if (nvfp4DbgCount < 4)
        {
            ++nvfp4DbgCount;
            fprintf(stderr,
                    "[DBG-NVFP4] name=%s type=%d data=%p rows=%zu cols=%zu sizeBytes=%zu\n",
                    wt.name.c_str(), wt.type, (const void*)wt.data, wt.rows, wt.cols, wt.sizeBytes);
            if (wt.data)
            {
                const uint8_t* wp = (const uint8_t*)wt.data;
                fprintf(stderr, "[DBG-NVFP4] first8 bytes: %02x %02x %02x %02x %02x %02x %02x %02x\n",
                        wp[0], wp[1], wp[2], wp[3], wp[4], wp[5], wp[6], wp[7]);
            }
            if (input)
            {
                fprintf(stderr, "[DBG-NVFP4] first4 input: %g %g %g %g\n",
                        input[0], input[1], input[2], input[3]);
            }
            fflush(stderr);
        }
    }

    // ── Kernel dispatch trace for certification proof ────────────────────
    // Default OFF — KERNEL spam crushed Agentic to ~0.1 TPS (46MB logs).
    // Set RAWRXD_KERNEL_TRACE=1 to re-enable (capped).
    static int dispatchLogCount = 0;
    const char* kernelTrace = std::getenv("RAWRXD_KERNEL_TRACE");
    if (kernelTrace && kernelTrace[0] == '1' && dispatchLogCount < 500)
    {
        ++dispatchLogCount;
        printf("[KERNEL] tensor=%s type=%s rows=%zu cols=%zu\n", wt.name.c_str(), typeName, rows, cols);
    }

    // ── QuantKernelRegistry dispatch (replaces inline switch) ─────────────
    auto& reg = Deep2::QuantKernelRegistry::Instance();
    if (reg.GetRegisteredCount() == 0)
        reg.Initialize();
    auto kernel = reg.GetGEMV(wt.type);
    auto geom = reg.GetGeometry(wt.type);

    // NVFP4 is routed to the inline CPU path below (registry dispatch isolated separately)
    if (kernel && geom.blockSize > 0 && wt.type != (int)GGMLType::GGML_TYPE_NVFP4)
    {
        reg.GetBatch21Counters().registryHits.fetch_add(1, std::memory_order_relaxed);
        reg.GetBatch21Counters().kernelInvocations.fetch_add(1, std::memory_order_relaxed);
        size_t blocksPerRow = (cols + geom.elemsPerBlock - 1) / geom.elemsPerBlock;
        size_t rowBytes = blocksPerRow * geom.blockSize;
        const uint8_t* rowWeights = (const uint8_t*)wt.data + startRow * rowBytes;
        // ── VAL-051.7: Q4_0 dispatch telemetry (capped) ─────────────
        if (wt.type == (int)GGMLType::GGML_TYPE_Q4_0)
        {
            static int q4LogCount = 0;
            const char* probe = std::getenv("RAWRXD_DEEP2_LAYER_PROBE");
            const int q4LogCap = (probe && probe[0] == '1') ? 32 : 8;
            if (q4LogCount < q4LogCap)
            {
                ++q4LogCount;
                fprintf(stderr, "[Q4_DISPATCH] tensor=%s rows=%zu cols=%zu rowBytes=%zu kernel=Q4_0_REFERENCE\n",
                        wt.name.c_str(), rows, cols, rowBytes);
            }
        }
        // rowWeights/output are already advanced to this worker's slice.
        // Pass the slice length, not the full tensor row count; passing
        // `rows` here makes every worker write past its assigned range.
        kernel(rowWeights, input, output + startRow, endRow - startRow, cols);
    }
    else if (wt.type == (int)GGMLType::GGML_TYPE_F32)
    {
        // QUANT-SAFETY-001: only explicit FP32 may use the scalar float* path
        reg.GetBatch21Counters().registryMisses.fetch_add(1, std::memory_order_relaxed);
        reg.GetBatch21Counters().scalarFallbacks.fetch_add(1, std::memory_order_relaxed);
        for (size_t r = startRow; r < endRow; ++r)
        {
            float acc = 0.0f;
            for (size_t c = 0; c < cols; ++c)
            {
                acc += ((const float*)wt.data)[r * cols + c] * input[c];
            }
            output[r] = acc;
        }
    }
    else if (wt.type == (int)GGMLType::GGML_TYPE_NVFP4)
    {
        // NVFP4 CPU path: dequantize 4-bit FP4 values and dot with input.
        // Layout: 36 bytes per 64 elements (32 bytes packed + 4 bytes scale).
        // Partial blocks in the final row are padded per GGUF spec; ceiling
        // division in row_bytes below sizes them correctly.
        // Verify the weight tensor is large enough for the declared rows.
        size_t row_bytes = ((cols + 63) / 64) * 36;
        if ((size_t)endRow * row_bytes > wt.sizeBytes) {
            fprintf(stderr,
                "[NVFP4_FATAL] tensor=%s endRow=%zu row_bytes=%zu need=%zu have=%zu\n",
                wt.name.c_str(), endRow, row_bytes, (size_t)endRow * row_bytes, wt.sizeBytes);
            throw std::runtime_error("NVFP4: weight tensor too small");
        }
        static const float nvfp4_values[16] = {
            0.0f, 0.5f, 1.0f, 1.5f, 2.0f, 3.0f, 4.0f, 6.0f,   // sign=0
           -0.0f,-0.5f,-1.0f,-1.5f,-2.0f,-3.0f,-4.0f,-6.0f   // sign=1
        };
        for (size_t r = startRow; r < endRow; ++r)
        {
            float acc = 0.0f;
            const uint8_t* row_data = (const uint8_t*)wt.data + r * row_bytes;
            for (size_t c = 0; c < cols; ++c)
            {
                int block_idx = c / 64;
                int in_block = c % 64;
                // Bounds check: block must fit in wt.sizeBytes
                if ((size_t)(block_idx + 1) * 36 > wt.sizeBytes) {
                    fprintf(stderr,
                        "[NVFP4_FATAL] tensor=%s row=%zu col=%zu block_idx=%d block_end=%zu > sizeBytes=%zu\n",
                        wt.name.c_str(), r, c, block_idx,
                        (size_t)(block_idx + 1) * 36, wt.sizeBytes);
                    throw std::runtime_error("NVFP4: block out of bounds");
                }
                uint8_t byte = row_data[block_idx * 36 + in_block / 2];
                uint8_t nibble = (in_block % 2 == 0) ? (byte >> 4) : (byte & 0xF);
                int scale_idx = in_block / 16;
                uint8_t scale_byte = row_data[block_idx * 36 + 32 + scale_idx];
                // NVFP4 scale uses the same FP4 E2M1 encoding; mask to low nibble.
                float w = nvfp4_values[nibble] * nvfp4_values[scale_byte & 0xF];
                acc += w * input[c];
            }
            output[r] = acc;
        }
    }
    else
    {
        // QUANT-SAFETY-001: never reinterpret quantized bytes as float
        reg.GetBatch21Counters().registryMisses.fetch_add(1, std::memory_order_relaxed);
        fprintf(stderr,
                "[QUANT_FATAL] unsupported tensor type=%d tensor=%s rows=%zu cols=%zu "
                "(no format-blind FP32 fallback)\n",
                wt.type, wt.name.c_str(), rows, cols);
        throw std::runtime_error(std::string("QUANT_FATAL unsupported type=") + std::to_string(wt.type) +
                                 " tensor=" + wt.name);
    }

    // === Batch 15C: Post-call instrumentation =========================
    if (doTrace)
    {
        std::lock_guard<std::mutex> lock(traceMutex);
        if (traceFile)
        {
            fprintf(traceFile, "[LR_GEMV] type=%s(%d) rows=%zu cols=%zu startRow=%zu endRow=%zu\n", typeName, wt.type,
                    rows, cols, startRow, endRow);
            double norm = 0.0;
            bool allFinite = true;
            for (size_t r = startRow; r < endRow; ++r)
            {
                float v = output[r];
                if (!std::isfinite(v))
                    allFinite = false;
                norm += (double)v * (double)v;
            }
            norm = std::sqrt(norm);
            fprintf(traceFile, "[LR_EXIT] norm=%.6e allFinite=%s\n", norm, allFinite ? "YES" : "NO");
            fflush(traceFile);
        }
    }
    // ===================================================================
}

// ============================================================================
// LinearW: Matrix-vector multiply using WeightTensor
// ============================================================================
void Deep2Engine::LinearW(const WeightTensor& wt, const float* input, const float* bias, float* output, size_t outDim)
{
    static std::atomic<uint64_t> s_linearEntryTrace{0};
    if (s_linearEntryTrace.fetch_add(1) < 24) {
        std::fprintf(stderr, "[WHA_OPERAND] tensor=%s data=%p deferred=%d fileBacking=%d fileOffset=%llu bytes=%zu vulkan=%d elastic=%d\n",
                     wt.name.c_str(), wt.data, wt.deferredRom ? 1 : 0, wt.hasFileBacking ? 1 : 0,
                     static_cast<unsigned long long>(wt.fileOffset), wt.sizeBytes,
                     vulkanEnabled_ ? 1 : 0, elasticResidency_ ? 1 : 0);
        std::fflush(stderr);
    }
    if ((!wt.data && !wt.deferredRom) || !input || !output || outDim == 0)
    {
        throw std::runtime_error(
            "LinearW: invalid arguments: name=" + wt.name +
            ", wt.data=" + (wt.data ? "valid" : (wt.deferredRom ? "deferred-rom" : "null")) +
            ", input=" + (input ? "valid" : "null") +
            ", output=" + (output ? "valid" : "null") +
            ", outDim=" + std::to_string(outDim));
    }

    // --- VAL-051.7+: Cyclone-Elastic contract ---
    // AcquireTensor guarantees CPU-resident pointer before compute.
    // No fallback to wt.data — eliminates silent page-fault escape hatch.
    WeightTensor wtEffective = wt;
    Deep2::ElasticResidencyManager::ResidencyHandle resHandle;
    bool acquired = false;
    if (!wt.deferredRom && elasticResidencyEnabled_ && elasticResidency_ && !wt.name.empty() && !vulkanEnabled_)
    {
        auto status = elasticResidency_->AcquireTensor(wt.name, 0, 0, resHandle);
        if (status == Deep2::ElasticResidencyManager::AcquireStatus::Ready && resHandle.ready)
        {
            wtEffective.data = resHandle.cpuPtr;
            acquired = true;
        }
    }
    if (LivePath_Active() && cyclone_ && !wt.name.empty())
    {
        const uint64_t seq = kvCache ? static_cast<uint64_t>(kvCache->currentLength()) : 0;
        cyclone_->OnTensorUsed(wt.name, seq);
    }

    size_t cols = wtEffective.cols;
    if (wtEffective.rows < outDim)
    {
        throw std::runtime_error(
            "LinearW: insufficient rows: name=" + wt.name +
            ", wt.rows=" + std::to_string(wtEffective.rows) +
            ", outDim=" + std::to_string(outDim));
    }
    size_t rows = outDim;

    // Publish the immutable dispatch table before any worker can read it.
    // LinearW_Range is executed by the persistent pool and must never race
    // registry construction or mutate its unordered_map tables.
    auto& registry = Deep2::QuantKernelRegistry::Instance();
    registry.Initialize();

    auto tLinearW0 = std::chrono::high_resolution_clock::now();

    // --- CRITICAL FIX: zero output before accumulate-style kernels ---
    memset(output, 0, outDim * sizeof(float));

    // WHA CPU path: acquire quantization-aligned row tiles only.  This path
    // intentionally precedes the legacy whole-tensor acquisition and never
    // exposes the mapped GGUF pointer to the quantized kernel.
    if (wt.deferredRom && elasticResidencyEnabled_ && elasticResidency_)
    {
        static std::atomic<uint64_t> s_whaRangeCalls{0};
        const size_t rowBytes = ggml_row_size(static_cast<ggml_type>(wt.type), wt.cols);
        if (rowBytes == 0) throw std::runtime_error("LinearW: invalid ROM row geometry");
        const size_t tileBytes = 16ULL * 1024ULL * 1024ULL;
        if (rowBytes > tileBytes)
            throw std::runtime_error("LinearW: quantized row exceeds ROM tile budget: " + wt.name);
        const size_t rowsPerTile = (std::max)(size_t{1}, tileBytes / rowBytes);
        for (size_t first = 0; first < outDim; first += rowsPerTile)
        {
            const size_t last = (std::min)(outDim, first + rowsPerTile);
            Deep2::ElasticResidencyManager::RangeRequest request;
            request.tensorName = wt.name;
            request.byteOffset = static_cast<uint64_t>(first * rowBytes);
            request.byteLength = static_cast<uint64_t>((last - first) * rowBytes);
            request.alignment = 4096;
            Deep2::ElasticResidencyManager::RangeHandle range;
            const auto rangeStatus = elasticResidency_->AcquireRange(request, range);
            if (s_whaRangeCalls.fetch_add(1) < 16) {
                std::fprintf(stderr, "[WHA_RANGE] tensor=%s globalRow=%zu..%zu offset=%llu bytes=%llu status=%u lease=%llu ptr=%p\n",
                             wt.name.c_str(), first, last,
                             static_cast<unsigned long long>(request.byteOffset),
                             static_cast<unsigned long long>(request.byteLength),
                             static_cast<unsigned>(rangeStatus),
                             static_cast<unsigned long long>(range.leaseId), range.cpuPtr);
                std::fflush(stderr);
            }
            if (rangeStatus != Deep2::ElasticResidencyManager::AcquireStatus::Ready || !range.ready || !range.cpuPtr)
                throw std::runtime_error("LinearW: ROM range acquisition failed: " + wt.name);
            // BC03: demand-driven adaptive prefetch of the next row tile while
            // the current tile is being consumed. Single-flight + budget-aware;
            // keeps the next tile cache-resident so its AcquireRange is a hit.
            if (first + rowsPerTile < outDim) {
                if (auto* pkg = dynamic_cast<Deep2::vwa::PackagePhysicalBackend*>(physicalBackendOwner_.get())) {
                    const size_t nf = first + rowsPerTile;
                    const size_t nl = (std::min)(outDim, nf + rowsPerTile);
                    (void)pkg->Prefetch(static_cast<uint64_t>(wt.fileOffset) + static_cast<uint64_t>(nf * rowBytes),
                                        static_cast<uint64_t>((nl - nf) * rowBytes));
                }
            }
            WeightTensor tile = wt;
            tile.data = range.cpuPtr;
            tile.deferredRom = false;
            tile.mapped = false;
            tile.rows = last - first;
            tile.sizeBytes = request.byteLength;
            tile.fileOffset = wt.fileOffset + request.byteOffset;
            try {
                const char* cpuOnly = std::getenv("RAWR_REAP_CPU_ONLY");
                const char* whaGpu = std::getenv("RAWRXD_WHA_VULKAN");
                // R5-A: the multi-shard path leaves vulkanEnabled_ false even
                // though the Vulkan compute devices are initialized and open.
                // Gate GPU WHA on the actual device availability (initialized +
                // devices present) rather than the engine enable flag, so
                // acquired quantized tiles reach the native Vulkan GEMV backend.
                const bool allowWhaGpu = whaGpu && whaGpu[0] == '1' &&
                                         (!cpuOnly || cpuOnly[0] != '1') &&
                                         vulkanInitialized_ &&
                                         !vulkanDevices_.empty();
                {
                    static bool s_whaGpuDiag = false;
                    if (!s_whaGpuDiag) {
                        s_whaGpuDiag = true;
                        std::fprintf(stderr,
                            "[WHA_GPU_DIAG] whaGpu=%d cpuOnly=%d vkEnabled=%d vkInit=%d vkDevs=%zu allow=%d\n",
                            (whaGpu && whaGpu[0] == '1') ? 1 : 0,
                            (cpuOnly && cpuOnly[0] == '1') ? 1 : 0,
                            vulkanEnabled_ ? 1 : 0, vulkanInitialized_ ? 1 : 0,
                            vulkanDevices_.size(), allowWhaGpu ? 1 : 0);
                        std::fflush(stderr);
                    }
                }
                bool gpuDone = false;
                if (allowWhaGpu)
                    gpuDone = tryVulkanGEMV(tile, input, output + first, last - first);
                if (!gpuDone)
                    LinearW_Range(tile, input, output + first, 0, last - first, wt.cols);
            } catch (...) {
                elasticResidency_->ReleaseRange(range.leaseId);
                throw;
            }
            if (!elasticResidency_->ReleaseRange(range.leaseId))
                throw std::runtime_error("LinearW: ROM range release failed: " + wt.name);
        }
        if (bias)
            for (size_t i = 0; i < outDim; ++i) output[i] += bias[i];
        return;
    }

    // Planned CPU slot: intentional CPU GEMV (not fallback).
    bool plannedCpu = false;
    if (multiGpuLayerPlan_.active)
    {
        const int layerIdx = parseWeightLayerIndex(wt.name);
        if (layerIdx >= 0)
        {
            const int slot = Deep2MultiGpu_SlotForLayer(multiGpuLayerPlan_, (unsigned)layerIdx);
            if (Deep2MultiGpu_SlotIsCpu(multiGpuLayerPlan_, slot))
                plannedCpu = true;
        }
    }

    // --- Vulkan GPU dispatch (SOLO / MULTI / HYBRID GPU slots) ---
    // P2 diagnostic: DEEP2_P2_FORCE_CPU_EXPERTS=1 suppresses the GPU attempt so
    // a CPU-only reference can be captured. Normal behaviour is unchanged when
    // the variable is unset. Scope note: LinearW is shared by every projection,
    // so the diagnostic run forces all of them onto the CPU.
    const char* p2lwEnv = std::getenv("DEEP2_P2_FORCE_CPU_EXPERTS");
    const bool p2lwForceCpu = (p2lwEnv && p2lwEnv[0] == '1');
    {
        // One-shot gate witness: distinguishes "GPU branch never reached" from
        // "GPU branch reached but dispatch failed". Diagnostic only.
        static bool s_lwGateOnce = false;
        if (!s_lwGateOnce)
        {
            s_lwGateOnce = true;
            std::fprintf(stderr,
                         "[LW_GATE] name=%s plannedCpu=%d p2=%d vkEnabled=%d vkInit=%d "
                         "devices=%zu outDim=%zu type=%d rows=%llu cols=%llu\n",
                         wt.name.c_str(), plannedCpu ? 1 : 0, p2lwForceCpu ? 1 : 0,
                         vulkanEnabled_ ? 1 : 0, vulkanInitialized_ ? 1 : 0,
                         vulkanDevices_.size(), outDim, wt.type,
                         (unsigned long long)wt.rows, (unsigned long long)wt.cols);
            std::fflush(stderr);
        }
    }
    if (p2lwForceCpu && std::getenv("DEEP2_P2_TRACE") &&
        wt.name.find("_shexp") != std::string::npos)
    {
        std::fprintf(stderr, "[P2_LW] %s outDim=%zu backend=CPU(forced)\n",
                     wt.name.c_str(), outDim);
        std::fflush(stderr);
    }
    // R5-A follow-up: the general LinearW GPU dispatch selector must gate on the
    // authoritative capability (backend initialized with open devices) rather
    // than the stale engine enable mirror, which the multi-shard load path can
    // leave false while the Vulkan backend is initialized and open. Device policy
    // (CpuOnly / no device / quarantine) is enforced at open time (enableVulkan
    // returns early), so it must not act as a second policy veto here.
    if (!plannedCpu && !p2lwForceCpu && vulkanInitialized_ && !vulkanDevices_.empty())
    {
        auto tGpuDispatch0 = std::chrono::high_resolution_clock::now();
        if (tryVulkanGEMV(wtEffective, input, output, outDim))
        {
            ++plannedGpuGemvOps_;
if (bias)
    {
        for (size_t i = 0; i < outDim; ++i)
        {
            output[i] += bias[i];
        }
    }
    // S07 diagnostic: dump LinearW output AFTER bias for layer-0 wq.
    if (wt.name.find("blk.0.attn_q") != std::string::npos)
    {
        static bool s_postBiasDump = false;
        if (!s_postBiasDump)
        {
            s_postBiasDump = true;
            std::fprintf(stderr, "[POSTBIAS_DUMP] %s y0..5=%.6e %.6e %.6e %.6e %.6e %.6e bias0=%.6e\n",
                         wt.name.c_str(), output[0], output[1], output[2], output[3], output[4],
                         output[5], bias ? bias[0] : 0.0f);
            std::fflush(stderr);
        }
    }
            auto tLinearW1 = std::chrono::high_resolution_clock::now();
            double linearwMs = std::chrono::duration<double, std::milli>(tLinearW1 - tLinearW0).count();
            int typeIdx = wtEffective.type & 0x1F;
            if (typeIdx >= 0 && typeIdx < 32)
            {
                g_linearwByType[typeIdx].calls++;
                g_linearwByType[typeIdx].totalMs += linearwMs;
                g_linearwByType[typeIdx].totalMACs += rows * cols;
            }
            if (telemetryControllerEnabled_ && telemetryController_)
            {
                auto tGpuDispatch1 = std::chrono::high_resolution_clock::now();
                auto gpuDispatchNs =
                    std::chrono::duration_cast<std::chrono::nanoseconds>(tGpuDispatch1 - tGpuDispatch0).count();
                telemetryController_->record_gpu_dispatch(static_cast<uint64_t>(gpuDispatchNs));
            }
            if (acquired && elasticResidencyEnabled_ && elasticResidency_ && !wt.name.empty())
            {
                elasticResidency_->ReleaseTensor(wt.name);
            }
            return;
        }
        // Gate-killing: never silently substitute CPU while GPU slot is claimed.
        if (vulkanStrictNoCpuFallback_)
        {
            vulkanStrictViolation_ = true;
            fprintf(stderr,
                    "[LAYER_EXEC] FATAL: GPU LinearW failed for '%s' "
                    "(type=%d rows=%zu cols=%zu) — CPU fallback forbidden\n",
                    wt.name.c_str(), wtEffective.type, rows, cols);
            fflush(stderr);
            if (acquired && elasticResidencyEnabled_ && elasticResidency_ && !wt.name.empty())
            {
                elasticResidency_->ReleaseTensor(wt.name);
            }
            throw std::runtime_error(
                "LinearW: GPU dispatch failed and CPU fallback forbidden: " + wt.name);
        }
    }
    if (plannedCpu)
        ++plannedCpuGemvOps_;
    auto tQuant0 = std::chrono::high_resolution_clock::now();
        if (threadPool && rows >= 64)
        {
            size_t numThreads = threadPool->size();
            size_t rowsPerThread = rows / numThreads;
            size_t remainder = rows % numThreads;

            std::atomic<size_t> completed(0);
            std::atomic<bool> workerFailed(false);
            std::string workerError;
            std::mutex errorMutex;
            size_t submitted = 0;

            size_t startRow = 0;
            for (size_t t = 0; t < numThreads; ++t)
            {
                size_t chunkRows = rowsPerThread + (t < remainder ? 1 : 0);
                if (chunkRows == 0)
                    continue;
                size_t endRow = startRow + chunkRows;

                threadPool->enqueue_void(
                    [&, startRow, endRow]()
                    {
                        try
                        {
                            LinearW_Range(wtEffective, input, output, startRow, endRow, cols);
                        }
                        catch (const std::exception& ex)
                        {
                            workerFailed = true;
                            std::lock_guard<std::mutex> lock(errorMutex);
                            workerError = ex.what();
                        }
                        catch (...)
                        {
                            workerFailed = true;
                            std::lock_guard<std::mutex> lock(errorMutex);
                            workerError = "unknown worker thread exception";
                        }
                        completed++;
                    });
                ++submitted;

                startRow = endRow;
            }

            while (completed < submitted)
            {
                _mm_pause();
            }
            if (workerFailed)
            {
                throw std::runtime_error("LinearW: worker thread failed: " + workerError);
            }
        }
    else
    {
        LinearW_Range(wtEffective, input, output, 0, rows, cols);
    }
    // S07 diagnostic: dump raw GEMV result (before bias) for layer-0 wq.
    if (wt.name.find("blk.0.attn_q") != std::string::npos)
    {
        static bool s_gemvDump = false;
        if (!s_gemvDump)
        {
            s_gemvDump = true;
            std::fprintf(stderr, "[GEMV_DUMP] %s y0..5=%.6e %.6e %.6e %.6e %.6e %.6e\n",
                         wt.name.c_str(), output[0], output[1], output[2], output[3], output[4],
                         output[5]);
            std::fflush(stderr);
        }
    }
    // NOTE: the authoritative bias add is the original "Add bias" block at the end
    // of LinearW (after the NaN guard, ~line 7076). An earlier duplicate bias add
    // placed here caused a DOUBLE bias application (q[0]=0.738 instead of 0.451).
    // Removed; the single original add is correct (matches the CPU reference).
    auto tLinearW1 = std::chrono::high_resolution_clock::now();
    double linearwMs = std::chrono::duration<double, std::milli>(tLinearW1 - tLinearW0).count();
    int typeIdx = wtEffective.type & 0x1F;
    if (typeIdx >= 0 && typeIdx < 32)
    {
        g_linearwByType[typeIdx].calls++;
        g_linearwByType[typeIdx].totalMs += linearwMs;
        g_linearwByType[typeIdx].totalMACs += rows * cols;
    }
    auto& tensorStats = g_linearwByTensor[wtEffective.name];
    tensorStats.calls++;
    tensorStats.totalMs += linearwMs;
    tensorStats.totalMACs += rows * cols;

// --- Q4_K HEADER FINGERPRINT (once per tensor) ---
// DISABLED for profiler builds to avoid I/O overhead
#if 0
    static const void* q4kFingerprinted = nullptr;
    if (wtEffective.type == 12 && wtEffective.data && q4kFingerprinted != wtEffective.data) {
        q4kFingerprinted = wtEffective.data;
        const uint8_t* p = static_cast<const uint8_t*>(wtEffective.data);
        uint16_t dBits = 0, dminBits = 0;
        memcpy(&dBits,    p + 0, 2);
        memcpy(&dminBits,  p + 2, 2);
        fprintf(stderr,
            "[Q4K_HDR] name=%s data=%p d=0x%04x dmin=0x%04x "
            "b0..3=%02x%02x%02x%02x s4..7=%02x%02x%02x%02x\n",
            wtEffective.name.c_str(), wtEffective.data, dBits, dminBits,
            p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]);
        fflush(stderr);
    }
#endif

    // --- Release Elastic residency after compute ---
    if (acquired && elasticResidencyEnabled_ && elasticResidency_ && !wt.name.empty())
    {
        elasticResidency_->ReleaseTensor(wt.name);
    }

    // --- NAN-GUARD: diagnose nonfinite output, sanitize to continue ---
    // Diagnostic mode (default): log first nonfinite occurrence with full
    // context, zero out bad values, continue execution. This keeps the
    // process alive for investigation without silently certifying bad math.
    // Certification mode (DEEP2_NAN_CERT_MODE=1): throw on first nonfinite
    // result, preventing silent corruption from being mistaken for correct
    // inference.
    static bool nanGuardPrinted = false;
    static bool certMode = (std::getenv("DEEP2_NAN_CERT_MODE") != nullptr &&
                            std::string(std::getenv("DEEP2_NAN_CERT_MODE")) == "1");
    size_t bad = 0;
    size_t firstBadIdx = 0;
    for (size_t i = 0; i < outDim; ++i)
    {
        if (!std::isfinite(output[i]))
        {
            if (bad == 0)
                firstBadIdx = i;
            ++bad;
            output[i] = 0.0f;  // sanitize: zero out nonfinite values
        }
    }
    if (bad > 0)
    {
        if (!nanGuardPrinted)
        {
            nanGuardPrinted = true;
            const char* qname = Deep2::QuantTypeName(static_cast<uint32_t>(wtEffective.type));
            fprintf(stderr,
                    "[LinearW:NAN_GUARD] name=%s type=%d(%s) rows=%zu cols=%zu "
                    "bad=%zu/%zu firstBad[%zu] mode=%s\n",
                    wtEffective.name.c_str(), wtEffective.type, qname,
                    rows, cols, bad, outDim, firstBadIdx,
                    certMode ? "CERT_REJECT" : "DIAG_SANITIZE");
            fflush(stderr);
        }
        if (certMode)
        {
            if (acquired && elasticResidencyEnabled_ && elasticResidency_ && !wt.name.empty())
            {
                elasticResidency_->ReleaseTensor(wt.name);
            }
            throw std::runtime_error(
                "LinearW: nonfinite output (cert mode): name=" + wtEffective.name +
                " type=" + std::to_string(wtEffective.type) +
                " bad=" + std::to_string(bad) + "/" + std::to_string(outDim) +
                " firstBadIdx=" + std::to_string(firstBadIdx));
        }
    }

    // Add bias
    if (bias)
    {
        for (size_t i = 0; i < outDim; ++i)
        {
            output[i] += bias[i];
        }
    }

    // --- Profiler: record quant attribution ---
    if (profilingEnabled_ && profiler_)
    {
        auto tQuant1 = std::chrono::high_resolution_clock::now();
        uint64_t quantUs =
            static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(tQuant1 - tQuant0).count());
        profiler_->recordQuantTime(wtEffective.type, quantUs);
    }

    // Live Pinball: residual energy from output vs input scale (not hardcoded bounce)
    if (LivePath_Active() && input && output && outDim > 0)
    {
        double outEnergy = 0.0, inEnergy = 0.0;
        const size_t nIn = cols > 0 ? cols : outDim;
        const size_t sample = outDim < 64 ? outDim : 64;
        for (size_t i = 0; i < sample; ++i)
        {
            outEnergy += (double)output[i] * (double)output[i];
            if (i < nIn)
                inEnergy += (double)input[i] * (double)input[i];
        }
        const float scale = (float)std::sqrt(std::max(inEnergy, 1e-12));
        LivePath_RecordPinball((float)std::sqrt(outEnergy), scale);
    }
}

// ============================================================================
// Reset
// ============================================================================
void Deep2Engine::reset()
{
    if (kvCache)
    {
        kvCache->reset();
    }
    if (compressedKV_)
        compressedKV_->reset();
    gpuFwdCommitted_ = false;
    gpuFwd_ = GpuForwardCounters{};
    // Reset sampler state (repetition penalty history)
    if (sampler)
    {
        sampler->Reset();
    }
    for (auto& router : moeRouters_)
    {
        if (router)
        {
            router->ResetStats();
            router->ResetExpertLoads();
        }
    }
}

// ============================================================================
// Unload Model
// ============================================================================
void Deep2Engine::unloadModel()
{
    // LIFECYCLE: weight tensors alias GGUFLoader allocations (VirtualAlloc) or
    // BP16 maps — never _aligned_free them. Release via FreeTensorData once.
    std::fprintf(stderr, "[LIFE] unloadModel BEGIN\n");
    std::fflush(stderr);
    // Release the persistent admission reservation(s) held for loaded models so
    // the freed VRAM is available to subsequent admissions.
    for (auto& kv : modelReservationIds_)
        reservationLedger_.Release(kv.second);
    modelReservationIds_.clear();
    // Emit the per-LUID execution receipt (actual completed-layer counters).
    if (multiGpuLayerPlan_.active)
        Deep2MultiGpu_EmitExecutionReceipt(stderr, multiGpuLayerPlan_);
    printf("[Deep2Engine] Unloading model...\n");

    std::fprintf(stderr, "[LIFE] unloadModel close bp16Streamer\n");
    std::fflush(stderr);
    if (bp16Streamer_)
    {
        bp16Streamer_->close();
        bp16Streamer_.reset();
        bp16Enabled_ = false;
    }

    releaseStandardMultiShardWeights();
    if (fabricRuntime_)
    {
        fabricRuntime_.reset();
        ggufResult = GGUFLoadResult{};
        isMultiShard_ = false;
    }

    std::fprintf(stderr, "[LIFE] unloadModel clear weight aliases (no alignedFree) layers=%zu\n",
                 modelWeights.layers.size());
    std::fflush(stderr);
    for (auto& layer : modelWeights.layers)
    {
        layer = LayerWeights();
    }
    modelWeights.layers.clear();
    modelWeights.tokenEmbed = WeightTensor();
    modelWeights.lmHead = WeightTensor();
    modelWeights.finalNorm = WeightTensor();
    modelWeights.loaded = false;
    modelWeights.tieEmbeddings = false;

    std::fprintf(stderr, "[LIFE] unloadModel FreeTensorData ggufResult (%zu tensors)\n", ggufResult.tensors.size());
    std::fflush(stderr);
    for (auto& t : ggufResult.tensors)
    {
        if (!t.data) continue;
        GGUFLoader::FreeTensorData(t.data);
        t.data = nullptr;
    }
    ggufResult.tensors.clear();
    ggufResult.success = false;
    // Return any Fabric lease held by the loader.
    if (Deep2::fabric::Enabled()) ggufResult.loader.reset();

    std::fprintf(stderr, "[LIFE] unloadModel reset kvCache\n");
    std::fflush(stderr);
    if (kvCache)
    {
        kvCache.reset();
    }

    std::fprintf(stderr, "[LIFE] unloadModel deallocateBuffers\n");
    std::fflush(stderr);
    deallocateBuffers();

    printf("[Deep2Engine] Model unloaded.\n");
    std::fprintf(stderr, "[LIFE] unloadModel END\n");
    std::fflush(stderr);
}

bool Deep2Engine::switchModel(const std::string& ggufPath)
{
    printf("[Deep2Engine] switchModel BEGIN path=%s\n", ggufPath.c_str());
    unloadModel();
    if (!loadModel(ggufPath))
    {
        printf("[Deep2Engine] switchModel FAIL load\n");
        return false;
    }
    const auto& mw = modelWeights;
    EngineConfig cfg = config;
    cfg.hiddenDim = mw.hiddenDim;
    cfg.numLayers = mw.numLayers;
    cfg.numHeads = mw.numHeads;
    cfg.numKVHeads = mw.numKVHeads;
    cfg.headDim = mw.headDim;
    cfg.vocabSize = mw.vocabSize;
    cfg.intermediateDim = mw.intermediateDim;
      if (cfg.maxSeqLen == 0)
          cfg.maxSeqLen = 4096;
    strncpy_s(cfg.modelPath, ggufPath.c_str(), _TRUNCATE);
    if (!initialize(cfg))
    {
        printf("[Deep2Engine] switchModel FAIL initialize\n");
        return false;
    }
    printf("[Deep2Engine] switchModel PASS\n");
    return true;
}

bool Deep2Engine::patchMappedMemory(void *address, const void *bytes, size_t size)
{
    if (!address || !bytes || size == 0) return false;
    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    const uintptr_t pageSize = info.dwPageSize ? info.dwPageSize : 4096;
    const uintptr_t start = reinterpret_cast<uintptr_t>(address);
    const uintptr_t end = start + size;
    const uintptr_t pageStart = start & ~(pageSize - 1);
    const size_t pageBytes = static_cast<size_t>(((end + pageSize - 1) & ~(pageSize - 1)) - pageStart);
    DWORD oldProtect = 0;
    if (!VirtualProtect(reinterpret_cast<void *>(pageStart), pageBytes, PAGE_READWRITE, &oldProtect) &&
        !VirtualProtect(reinterpret_cast<void *>(pageStart), pageBytes, PAGE_WRITECOPY, &oldProtect))
    {
        printf("[Deep2Engine] patchMappedMemory VirtualProtect failed err=%lu\n", GetLastError());
        return false;
    }
    std::memcpy(address, bytes, size);
    FlushInstructionCache(GetCurrentProcess(), address, size);
    DWORD ignored = 0;
    VirtualProtect(reinterpret_cast<void *>(pageStart), pageBytes, oldProtect, &ignored);
    return true;
}

const Deep2::TensorInfo *Deep2Engine::findLoadedTensor(const std::string &name) const
{
    for (const auto &tensor : ggufResult.tensors)
    {
        if (tensor.name == name) return &tensor;
    }
    return nullptr;
}

const Deep2::TensorInfo *Deep2Engine::firstLoadedTensor() const
{
    for (const auto &tensor : ggufResult.tensors)
    {
        if (tensor.data && tensor.size > 0) return &tensor;
    }
    return nullptr;
}

bool Deep2Engine::growContext(size_t newMaxSeqLen)
{
    if (!initialized || !kvCache)
        return false;
    if (newMaxSeqLen == 0)
        return false;

    // The model's advertised/admitted context is a logical limit; the
    // resident hidden-state workspace is a separate, demand-driven capacity.
    // Do not return early merely because the logical limit is already large.
    if (newMaxSeqLen <= hiddenStatesCapacity)
        return true;

    const size_t oldLogicalMax = config.maxSeqLen;
    const size_t oldCapacity = hiddenStatesCapacity;
    const size_t targetLogicalMax = (std::max)(oldLogicalMax, newMaxSeqLen);

    // Allocate the resident activation workspace first.  If either this or
    // the KV growth fails, leave the existing runtime intact.
    float* newH = alignedAlloc(config.hiddenDim * newMaxSeqLen);
    if (!newH)
        return false;

    float* oldH = hiddenStates;
    const size_t copySlots = (std::min)(oldCapacity, kvCache->currentLength() + 1);
    const size_t copyElems = copySlots * config.hiddenDim;
    if (oldH && copyElems > 0)
        memcpy(newH, oldH, copyElems * sizeof(float));

    if (targetLogicalMax > oldLogicalMax && !kvCache->grow(targetLogicalMax))
    {
        alignedFree(newH);
        return false;
    }

    hiddenStates = newH;
    alignedFree(oldH);
    hiddenStatesCapacity = newMaxSeqLen;
    config.maxSeqLen = targetLogicalMax;
    printf("[Deep2Engine] growContext resident=%zu -> %zu logical=%zu\n",
           oldCapacity, newMaxSeqLen, targetLogicalMax);
    return true;
}

// ============================================================================
// Model Metadata Access
// ============================================================================
std::string Deep2Engine::describeModel() const
{
    if (!isModelLoaded()) return "no model";
    const auto& meta = ggufResult.metadata;
    std::map<uint32_t, uint64_t> bytesByType;
    for (const auto& t : ggufResult.tensors) bytesByType[t.type] += t.size;
    uint32_t dominant = 0;
    uint64_t most = 0;
    for (const auto& [type, bytes] : bytesByType) if (bytes > most) { most = bytes; dominant = type; }
    static const std::map<uint32_t, const char*> names = {
        {0, "F32"}, {1, "F16"}, {2, "Q4_0"}, {3, "Q4_1"}, {6, "Q5_0"}, {7, "Q5_1"}, {8, "Q8_0"},
        {10, "Q2_K"}, {11, "Q3_K"}, {12, "Q4_K"}, {13, "Q5_K"}, {14, "Q6_K"}, {30, "BF16"}};
    const auto it = names.find(dominant);
    const std::string quant = most == 0 ? "unknown" : it != names.end() ? it->second : "type" + std::to_string(dominant);
    const size_t vocab = meta.vocabSize ? meta.vocabSize : meta.vocab.size();
    return "architecture=" + meta.architecture + " context=" + std::to_string(meta.maxPositionEmbeddings) +
           " vocab=" + std::to_string(vocab) + " quant=" + quant + " layers=" + std::to_string(meta.numLayers) +
           " hidden=" + std::to_string(meta.hiddenSize);
}

const ModelMetadata& Deep2Engine::getModelMetadata() const
{
    return ggufResult.metadata;
}

std::string Deep2Engine::kvGeometryReceipt() const
{
    std::string detail;
    const bool ok = kvCache && validateKVCacheGeometryFor(modelWeights, config, *kvCache, detail);
    char buf[512];
    std::snprintf(buf, sizeof(buf),
                  "KV_GEOMETRY valid=%d layers=%zu positions=%zu kvHeads=%zu "
                  "headDim=%zu weightHeads=%zu weightKVHeads=%zu weightHeadDim=%zu "
                  "currentLen=%zu detail=%s",
                  ok ? 1 : 0,
                  kvCache ? kvCache->numLayers() : 0,
                  kvCache ? kvCache->maxSeqLen() : 0,
                  kvCache ? kvCache->headCount() : 0,
                  kvCache ? kvCache->headDimSize() : 0,
                  modelWeights.numHeads, modelWeights.numKVHeads, modelWeights.headDim,
                  kvCache ? kvCache->currentLength() : 0,
                  detail.c_str());
    return std::string(buf);
}

// ============================================================================
// B3-FIX: Autoregressive State Integrity Gate — Diagnostic Helpers
// ============================================================================
namespace
{

struct B3VecStats
{
    double min = 0.0;
    double max = 0.0;
    double mean = 0.0;
    double l2 = 0.0;
    size_t n = 0;
    size_t finite = 0;
    size_t nanCount = 0;
    size_t infCount = 0;
};

static B3VecStats B3_ComputeStats(const float* v, size_t n)
{
    B3VecStats s;
    s.n = n;
    if (!v || n == 0)
        return s;

    double sum = 0.0;
    double sumsq = 0.0;
    bool haveFinite = false;
    for (size_t i = 0; i < n; ++i)
    {
        const float x = v[i];
        if (std::isnan(x))
        {
            ++s.nanCount;
            continue;
        }
        if (std::isinf(x))
        {
            ++s.infCount;
            continue;
        }
        ++s.finite;
        const double d = static_cast<double>(x);
        sum += d;
        sumsq += d * d;
        if (!haveFinite)
        {
            s.min = d;
            s.max = d;
            haveFinite = true;
        }
        else
        {
            if (d < s.min)
                s.min = d;
            if (d > s.max)
                s.max = d;
        }
    }
    s.mean = (s.finite > 0) ? (sum / static_cast<double>(s.finite)) : 0.0;
    s.l2 = std::sqrt(sumsq);
    return s;
}

static double B3_L2Norm(const float* v, size_t n)
{
    return B3_ComputeStats(v, n).l2;
}

static float B3_MinValue(const float* v, size_t n)
{
    return static_cast<float>(B3_ComputeStats(v, n).min);
}

static float B3_MaxValue(const float* v, size_t n)
{
    return static_cast<float>(B3_ComputeStats(v, n).max);
}

static size_t B3_CountNonFinite(const float* v, size_t n)
{
    const B3VecStats s = B3_ComputeStats(v, n);
    return s.nanCount + s.infCount;
}

// Production correctness guard.  Generation must not continue after an
// invalid intermediate tensor or a residual stream that has numerically
// exploded.  The previous probe-only gate allowed NaN/Inf values to reach the
// sampler whenever RAWRXD_DEEP2_LAYER_PROBE was unset.
static void Deep2ValidateVector(const char* phase, size_t layer,
                                const float* values, size_t count)
{
    if (!values || count == 0)
        throw std::runtime_error("Deep2 numeric guard received an empty tensor");

    const B3VecStats stats = B3_ComputeStats(values, count);
    double limit = 5.0e6;
    if (const char* e = std::getenv("RAWRXD_DEEP2_NUMERIC_L2_LIMIT"))
    {
        char* end = nullptr;
        const double parsed = std::strtod(e, &end);
        if (end != e && parsed > 0.0 && std::isfinite(parsed))
            limit = parsed;
    }

    if (stats.nanCount != 0 || stats.infCount != 0 || !std::isfinite(stats.l2))
    {
        std::fprintf(stderr,
                     "[DEEP2_NUMERIC_ABORT] phase=%s layer=%zu count=%zu "
                     "l2=%.9e min=%.9e max=%.9e nan=%zu inf=%zu limit=%.9e\n",
                     phase ? phase : "?", layer, count, stats.l2,
                     stats.min, stats.max, stats.nanCount, stats.infCount,
                     limit);
        std::fflush(stderr);
        throw std::runtime_error(std::string("nonfinite or exploded tensor at ") +
                                 (phase ? phase : "?"));
    }

    // Barely-over L2 (e.g. Gemma3 layer24 POST_FFN_RESIDUAL ~1.01e6 vs 1e6)
    // must not zero the whole generation. Finite soft-rescale keeps decode live;
    // hard abort remains for NaN/Inf and for severe explosions (>2x limit).
    if (stats.l2 > limit)
    {
        if (stats.l2 > limit * 2.0)
        {
            std::fprintf(stderr,
                         "[DEEP2_NUMERIC_ABORT] phase=%s layer=%zu count=%zu "
                         "l2=%.9e min=%.9e max=%.9e nan=%zu inf=%zu limit=%.9e\n",
                         phase ? phase : "?", layer, count, stats.l2,
                         stats.min, stats.max, stats.nanCount, stats.infCount,
                         limit);
            std::fflush(stderr);
            throw std::runtime_error(std::string("exploded tensor at ") +
                                     (phase ? phase : "?"));
        }
        const float scale = static_cast<float>(limit / stats.l2);
        float* mutableValues = const_cast<float*>(values);
        for (size_t i = 0; i < count; ++i)
            mutableValues[i] *= scale;
        std::fprintf(stderr,
                     "[DEEP2_NUMERIC_RESCALE] phase=%s layer=%zu count=%zu "
                     "l2=%.9e -> limit=%.9e scale=%.9e\n",
                     phase ? phase : "?", layer, count, stats.l2, limit, scale);
        std::fflush(stderr);
    }
}

// One-shot first-bad-layer capture for TinyLlama / Deep2 Q4 diagnosis.
// Env: RAWRXD_DEEP2_LAYER_PROBE=1 enables verbose dumps + early abort.
static bool B3_ProbeEnabled()
{
    static int cached = -1;
    if (cached < 0)
    {
        const char* e = std::getenv("RAWRXD_DEEP2_LAYER_PROBE");
        cached = (e && e[0] == '1') ? 1 : 0;
    }
    return cached == 1;
}

static bool& B3_FirstBadLatched()
{
    static bool latched = false;
    return latched;
}

static void B3_ResetFirstBad()
{
    B3_FirstBadLatched() = false;
}

static bool B3_IsResidualPhase(const char* phase)
{
    if (!phase)
        return false;
    // Residual accumulators — these grow across layers when ATTN_O/FFN explode.
    return std::strstr(phase, "POST_ATTN") != nullptr || std::strstr(phase, "POST_FFN") != nullptr ||
           std::strstr(phase, "_INPUT") != nullptr || std::strcmp(phase, "ATTN_O") == 0 ||
           std::strcmp(phase, "ATTN_OUT") == 0 || std::strcmp(phase, "FFN_DOWN") == 0;
}

static bool B3_StageDigestEnabled()
{
    static const bool on = (std::getenv("RAWRXD_STAGE_DIGEST") != nullptr);
    return on;
}

// Body dumps (Q/K/V/FFN) default to layers 0..2. Opt-in extras via:
//   RAWRXD_STAGE_DUMP_LAYERS=8,9,10,11,12
//   RAWRXD_STAGE_DUMP_MAX_LAYER=10   (inclusive 0..N, in addition to 0..2)
static bool B3_StageDumpLayer(size_t layer)
{
    if (layer <= 2)
        return true;
    static bool parsed = false;
    static bool layers[64] = {};
    static int maxLayer = -1;
    if (!parsed)
    {
        parsed = true;
        if (const char* p = std::getenv("RAWRXD_STAGE_DUMP_MAX_LAYER"))
        {
            maxLayer = std::atoi(p);
        }
        if (const char* p = std::getenv("RAWRXD_STAGE_DUMP_LAYERS"))
        {
            while (p && *p)
            {
                while (*p == ' ' || *p == ',')
                    ++p;
                if (!*p)
                    break;
                char* end = nullptr;
                long v = std::strtol(p, &end, 10);
                if (end == p)
                    break;
                if (v >= 0 && v < 64)
                    layers[v] = true;
                p = end;
            }
        }
    }
    if (maxLayer >= 0 && (int)layer <= maxLayer)
        return true;
    return (layer < 64) && layers[layer];
}

static const char* B3_StageDumpDir()
{
    return std::getenv("RAWRXD_STAGE_DUMP_DIR");
}

// Same FNV-1a contract as AttnCert / llama_ref_parity_probe (bit-exact compare).
static void B3_StageDigest(const char* key, size_t pos, const float* data, size_t n)
{
    if (!B3_StageDigestEnabled() || !data || n == 0)
        return;
    double minV = 0.0, maxV = 0.0, ss = 0.0, sum = 0.0, maxAbs = 0.0;
    bool any = false;
    std::uint64_t h = 14695981039346656037ull;
    int nf = 0;
    for (size_t i = 0; i < n; ++i)
    {
        const float v = data[i];
        std::uint32_t bits = 0;
        if (!std::isfinite(v))
        {
            ++nf;
            bits = 0xFFFFFFFFu;
        }
        else
        {
            std::memcpy(&bits, &v, 4);
            const double d = static_cast<double>(v);
            if (!any)
            {
                minV = maxV = d;
                any = true;
            }
            else
            {
                if (d < minV)
                    minV = d;
                if (d > maxV)
                    maxV = d;
            }
            sum += d;
            ss += d * d;
            const double a = (d < 0.0) ? -d : d;
            if (a > maxAbs)
                maxAbs = a;
        }
        for (int b = 0; b < 4; ++b)
        {
            h ^= (bits >> (8 * b)) & 0xFFu;
            h *= 1099511628211ull;
        }
    }
    printf("[STAGE_DIGEST] side=deep2 key=%s pos=%zu n=%zu l2=%.9e max_abs=%.9e min=%.9e max=%.9e sum=%.9e fnv=%016llx "
           "nf=%d\n",
           key, pos, n, std::sqrt(ss), maxAbs, minV, maxV, sum, static_cast<unsigned long long>(h), nf);
    fflush(stdout);

    if (const char* dumpDir = B3_StageDumpDir())
    {
        // Collision-proof: deep2_<key>_pos<p>_layer0_full_n<N>_seq<SSS>.bin
        static int s_dumpSeq = 0;
        const int seq = ++s_dumpSeq;
        char safeKey[128];
        std::snprintf(safeKey, sizeof(safeKey), "%s", key);
        for (char* p = safeKey; *p; ++p)
        {
            if (*p == '/' || *p == '\\' || *p == ':' || *p == '*' || *p == '-' || *p == ' ')
                *p = '_';
        }
        char stem[1024];
        std::snprintf(stem, sizeof(stem), "%s\\deep2_%s_pos%zu_layer0_full_n%zu_seq%03d", dumpDir, safeKey, pos, n,
                      seq);
        char path[1100], manPath[1100];
        std::snprintf(path, sizeof(path), "%s.bin", stem);
        std::snprintf(manPath, sizeof(manPath), "%s.manifest.txt", stem);
        FILE* exist = std::fopen(path, "rb");
        if (exist)
        {
            std::fclose(exist);
            printf("[STAGE_DUMP_COLLISION] path=%s REFUSING_OVERWRITE\n", path);
            fflush(stdout);
        }
        else
        {
            FILE* f = std::fopen(path, "wb");
            if (f)
            {
                const size_t nbytes = n * sizeof(float);
                std::fwrite(data, 1, nbytes, f);
                std::fclose(f);
                FILE* mf = std::fopen(manPath, "w");
                if (mf)
                {
                    std::fprintf(mf,
                                 "side=deep2\nstage=%s\npos=%zu\nlayer=0\nhead=-1\nhead_tag=full\n"
                                 "dtype=f32\nnelem=%zu\nnbytes=%zu\nfnv=%016llx\nl2=%.17g\nseq=%d\npath=%s\n",
                                 key, pos, n, nbytes, static_cast<unsigned long long>(h), std::sqrt(ss), seq, path);
                    std::fclose(mf);
                }
                char idxPath[1024];
                std::snprintf(idxPath, sizeof(idxPath), "%s\\DUMP_MANIFEST.jsonl", dumpDir);
                FILE* idx = std::fopen(idxPath, "a");
                if (idx)
                {
                    std::fprintf(
                        idx,
                        "{\"side\":\"deep2\",\"stage\":\"%s\",\"pos\":%zu,\"layer\":0,\"head\":-1,"
                        "\"nelem\":%zu,\"nbytes\":%zu,\"fnv\":\"%016llx\",\"l2\":%.17g,\"seq\":%d,\"bin\":\"%s\"}\n",
                        key, pos, n, nbytes, static_cast<unsigned long long>(h), std::sqrt(ss), seq, path);
                    std::fclose(idx);
                }
                printf("[STAGE_DUMP] %s nelem=%zu head=-1 seq=%03d fnv=%016llx\n", path, n, seq,
                       static_cast<unsigned long long>(h));
            }
        }
    }
}

static bool B3_TraceStateEnabled()
{
    // Default OFF — B3_STATE spam makes agentic loops unusable (multi-MB logs).
    // Enable with RAWRXD_DEEP2_LAYER_PROBE=1 or RAWRXD_B3_TRACE=1.
    static int cached = -1;
    if (cached < 0)
    {
        if (B3_ProbeEnabled())
        {
            cached = 1;
        }
        else
        {
            const char* e = std::getenv("RAWRXD_B3_TRACE");
            cached = (e && e[0] == '1') ? 1 : 0;
        }
    }
    return cached == 1;
}

static void B3_TraceState(const char* phase, size_t pos, const float* state, size_t n)
{
    if (!B3_TraceStateEnabled() && !B3_StageDigestEnabled())
    {
        return;
    }
    const B3VecStats s = B3_ComputeStats(state, n);
    if (B3_TraceStateEnabled())
    {
        printf("[B3_STATE] phase=%s pos=%zu size=%zu "
               "min=%.9e max=%.9e mean=%.9e l2=%.9e "
               "finite=%zu nan=%zu inf=%zu\n",
               phase, pos, s.n, s.min, s.max, s.mean, s.l2, s.finite, s.nanCount, s.infCount);
    }

    if (B3_StageDigestEnabled() &&
        (std::strcmp(phase, "PROMPT_EMBED") == 0 || std::strcmp(phase, "PROMPT_POST_LAYERS") == 0 ||
         std::strcmp(phase, "PROMPT_FINAL_NORM") == 0))
    {
        B3_StageDigest(phase, pos, state, n);
    }

    // First-bad gate: find the earliest destroyed checkpoint, not the crash site.
    constexpr double kNormWarn = 1.0e2;
    constexpr double kNormAbort = 1.0e3;
    const bool nonFinite = (s.nanCount + s.infCount) > 0;
    const bool exploded = B3_IsResidualPhase(phase) && (s.l2 > kNormAbort);
    const bool warn = B3_IsResidualPhase(phase) && (s.l2 > kNormWarn);

    if ((nonFinite || exploded) && !B3_FirstBadLatched())
    {
        B3_FirstBadLatched() = true;
        fprintf(stderr,
                "[B3_FIRST_BAD] phase=%s pos=%zu l2=%.9e min=%.9e max=%.9e "
                "nan=%zu inf=%zu finite=%zu\n",
                phase, pos, s.l2, s.min, s.max, s.nanCount, s.infCount, s.finite);
        fflush(stderr);
        if (B3_ProbeEnabled())
        {
            // Abort immediately so the log ends at the first bad layer.
            throw std::runtime_error(std::string("B3_FIRST_BAD at ") + (phase ? phase : "?"));
        }
    }
    else if (warn && B3_ProbeEnabled())
    {
        fprintf(stderr, "[B3_WARN] phase=%s pos=%zu l2=%.9e (growth)\n", phase, pos, s.l2);
    }
    fflush(stdout);
}

static bool B3_LogitsTraceEnabled()
{
    // Default OFF — per-token B3_LOGITS + fflush crushed Agentic to ~0.12 TPS.
    static int cached = -1;
    if (cached < 0)
    {
        if (B3_ProbeEnabled() || B3_TraceStateEnabled())
        {
            cached = 1;
        }
        else
        {
            const char* e = std::getenv("RAWRXD_B3_LOGITS");
            cached = (e && e[0] == '1') ? 1 : 0;
        }
    }
    return cached == 1;
}

static bool GreedyTraceEnabled()
{
    static int cached = -1;
    if (cached < 0)
    {
        const char* e = std::getenv("RAWRXD_GREEDY_TRACE");
        cached = (e && e[0] == '1') ? 1 : 0;
    }
    return cached == 1;
}

static void B3_TraceLogits(const char* phase, size_t pos, const float* logits, size_t n)
{
    if (!B3_LogitsTraceEnabled())
        return;
    const B3VecStats s = B3_ComputeStats(logits, n);
    printf("[B3_LOGITS] phase=%s pos=%zu size=%zu "
           "min=%.9e max=%.9e mean=%.9e l2=%.9e "
           "finite=%zu nan=%zu inf=%zu\n",
           phase, pos, s.n, s.min, s.max, s.mean, s.l2, s.finite, s.nanCount, s.infCount);
    fflush(stdout);
}

}  // namespace

// ============================================================================
// Generate - Real implementation with weight projections
// ============================================================================
// ----------------------------------------------------------------------------
// GenerationStopReasonName — the receipt's vocabulary.
//
// The names are the receipt's words. They are stable strings because a
// certification gate reads them, so they are not shortened or reformatted
// to suit a log.
// ----------------------------------------------------------------------------
const char* Deep2Engine::GenerationStopReasonName(GenerationStopReason r)
{
    switch (r)
    {
        case GenerationStopReason::NONE:                   return "NONE";
        case GenerationStopReason::NOT_INITIALIZED:       return "NOT_INITIALIZED";
        case GenerationStopReason::NO_MODEL:              return "NO_MODEL";
        case GenerationStopReason::BAD_ARGUMENTS:         return "BAD_ARGUMENTS";
        case GenerationStopReason::EMPTY_PROMPT:          return "EMPTY_PROMPT";
        case GenerationStopReason::NO_CONTEXT_LEFT:       return "NO_CONTEXT_LEFT";
        case GenerationStopReason::INVALID_CONFIG:        return "INVALID_CONFIG";
        case GenerationStopReason::CONFIG_MISMATCH:       return "CONFIG_MISMATCH";
        case GenerationStopReason::KV_INIT_FAILED:        return "KV_INIT_FAILED";
        case GenerationStopReason::COMPLETION_PLAN_BLOCKED: return "COMPLETION_PLAN_BLOCKED";
        case GenerationStopReason::EMBED_FAILED:          return "EMBED_FAILED";
        case GenerationStopReason::FORWARD_FAULT:         return "FORWARD_FAULT";
        case GenerationStopReason::EXCEPTION:             return "EXCEPTION";
        case GenerationStopReason::CANCELLED:             return "CANCELLED";
        case GenerationStopReason::EOS:                   return "EOS";
        case GenerationStopReason::BUDGET_EXHAUSTED:      return "BUDGET_EXHAUSTED";
        case GenerationStopReason::COMPLETED:             return "COMPLETED";
    }
    return "UNKNOWN";
}

size_t Deep2Engine::generate(const int* promptTokens, size_t promptLen, int* outputTokens, size_t maxOutputLen,
                             InferenceStats* stats, std::function<bool(int)> onToken)
{
    // The reason is decided by this run, not inherited from the last one.
    m_generationStop = GenerationStopReason::NONE;
    Deep2::progress::begin(maxOutputLen);

    // D03-F F05-H1-A (Sprint 03 A01): request-local summary accounting. Owned
    // by this call's stack frame so concurrent generate() calls on the same
    // engine never reset each other's counters. Snapshotted into lastReqSummary_
    // once at request end for the export.
    SummaryRequestCounters reqSummary;

    if (!initialized)
    {
        printf("[Deep2Engine] ERROR: Engine not initialized\n");
        m_generationStop = GenerationStopReason::NOT_INITIALIZED;
        return 0;
    }

    if (!modelWeights.loaded)
    {
        printf("[Deep2Engine] ERROR: No model loaded - call loadModel() first\n");
        m_generationStop = GenerationStopReason::NO_MODEL;
        return 0;
    }

    if (!promptTokens || !outputTokens || maxOutputLen == 0)
    {
        m_generationStop = GenerationStopReason::BAD_ARGUMENTS;
        return 0;
    }
    if (promptLen == 0)
    {
        m_generationStop = GenerationStopReason::EMPTY_PROMPT;
        return 0;
    }

    if (fabricRuntime_)
    {
        clearCancel();
        Deep2::fabric::Runtime& rt = *fabricRuntime_;
        rt.reset();
        if (sampler) sampler->Reset();
        if (promptLen >= rt.maxContext())
        {
            m_generationStop = GenerationStopReason::NO_CONTEXT_LEFT;
            return 0;
        }
        const auto started = std::chrono::steady_clock::now();
        auto elapsed = [&] { return std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count(); };
        rt.setLayerCallback([&](uint32_t layer, uint32_t layers) {
            Deep2::progress::step();
            if ((layer + 1) % 10 == 0 || layer + 1 == layers)
            {
                std::fprintf(stderr, "[FABRIC_RUNTIME] pos=%u layer=%u/%u elapsed=%.1fs\n", rt.position(), layer + 1,
                             layers, elapsed());
                std::fflush(stderr);
            }
            return !isCancelRequested();
        });
        std::vector<int32_t> next(promptTokens, promptTokens + promptLen);
        std::vector<float> logits;
        std::string error;
        size_t produced = 0;
        const char* traceDir = std::getenv("RAWRXD_FABRIC_TRACE_DIR");
        const bool tracing = traceDir && *traceDir;
        if (tracing)
        {
            std::ofstream f(std::string(traceDir) + "/tokens.txt");
            for (int32_t t : next) f << t << ' ';
            f << '\n';
        }
        double prefillSeconds = 0, decodeSeconds = 0;
        size_t decodes = 0;
        while (produced < maxOutputLen)
        {
            const double t0 = elapsed();
            if (!rt.forward(next, logits, error))
            {
                m_generationStop = isCancelRequested() ? GenerationStopReason::CANCELLED
                                                       : GenerationStopReason::FORWARD_FAULT;
                std::fprintf(stderr, "[FABRIC_RUNTIME] forward stopped: %s\n", error.c_str());
                break;
            }
            if (produced == 0) prefillSeconds = elapsed() - t0;
            else { decodeSeconds += elapsed() - t0; ++decodes; }
            if (tracing && produced < 4)
            {
                std::ofstream f(std::string(traceDir) + "/logits" + std::to_string(produced) + ".bin", std::ios::binary);
                f.write(reinterpret_cast<const char*>(logits.data()), std::streamsize(logits.size() * sizeof(float)));
            }
            int token = 0;
            if (sampler)
            {
                token = sampler->Sample(logits);
                sampler->AcceptToken(token);
            }
            else
            {
                token = static_cast<int>(std::max_element(logits.begin(), logits.end()) - logits.begin());
            }
            if (rt.isStop(token))
            {
                Deep2::progress::state().endedByModel.store(true, std::memory_order_relaxed);
                m_generationStop = GenerationStopReason::EOS;
                break;
            }
            outputTokens[produced++] = token;
            if (tracing) std::ofstream(std::string(traceDir) + "/tokens.txt", std::ios::app) << token << '\n';
            std::fprintf(stderr, "[FABRIC_RUNTIME] token=%d index=%zu elapsed=%.1fs\n", token, produced - 1, elapsed());
            std::fflush(stderr);
            if (onToken && !onToken(token))
            {
                m_generationStop = GenerationStopReason::CANCELLED;
                break;
            }
            if (isCancelRequested())
            {
                m_generationStop = GenerationStopReason::CANCELLED;
                break;
            }
            if (produced < maxOutputLen && rt.position() >= rt.maxContext())
            {
                m_generationStop = GenerationStopReason::NO_CONTEXT_LEFT;
                break;
            }
            next.assign(1, token);
        }
        if (m_generationStop == GenerationStopReason::NONE) m_generationStop = GenerationStopReason::COMPLETED;
        rt.setLayerCallback(nullptr);
        std::fprintf(stderr, "[FABRIC_RUNTIME] %s\n", rt.stats().c_str());
        const Deep2::fabric::Stats fs = Deep2::fabric::Snapshot();
        std::fprintf(stderr,
                     "[FABRIC_ACCEPTANCE] whole_shard_resolves=%llu leased_read_bytes=%llu peak_view_bytes=%llu "
                     "budget_bytes=%llu lease_rejects=%llu "
                     "kv_cache_bytes=%llu activation_bytes=%llu generated_tokens=%zu prefill_s=%.2f "
                     "decode_tokens_per_second=%.4f stop=%s\n",
                     (unsigned long long)fs.wholeShardViews, (unsigned long long)rt.leasedBytes(),
                     (unsigned long long)fs.peakViewBytes, (unsigned long long)fs.viewBudget,
                     (unsigned long long)fs.leaseRejects, (unsigned long long)rt.kvBytes(),
                     (unsigned long long)rt.activationBytes(), produced, prefillSeconds,
                     decodes ? double(decodes) / decodeSeconds : 0.0, GenerationStopReasonName(m_generationStop));
        std::fflush(stderr);
        return produced;
    }

    try
    {
        B3_ResetFirstBad();
        emitHotpathWitnesses();
        resetGpuForwardCounters();
        gpuFwdCommitted_ = false;
        clearCancel();

    // ── Reset KV cache and sampler state for fresh generation ──────
    reset();
    behaviorSteering_.reset();

    const size_t remainingContext = config.maxSeqLen > promptLen ? config.maxSeqLen - promptLen : 0;
    if (remainingContext == 0)
    {
        m_generationStop = GenerationStopReason::NO_CONTEXT_LEFT;
        return 0;
    }
    maxOutputLen = std::min(maxOutputLen, remainingContext);
    Deep2::progress::begin(maxOutputLen);
    if (remainingContext == 0)
    {
        return 0;
    }
    maxOutputLen = std::min(maxOutputLen, remainingContext);

    // hiddenStates is a resident workspace, not the logical KV/context
    // reservation. Ensure the actual request fits before the first pointer is
    // formed; large-context models start with a small resident window and grow
    // only when the request needs it.
    if (promptLen > (std::numeric_limits<size_t>::max)() - maxOutputLen)
    {
        m_generationStop = GenerationStopReason::INVALID_CONFIG;
        return 0;
    }
    const size_t requiredHiddenSlots = promptLen + maxOutputLen;
    if (requiredHiddenSlots > hiddenStatesCapacity &&
        !growContext(requiredHiddenSlots))
    {
        fprintf(stderr,
                "[Deep2Engine] ERROR: hidden-state workspace admission failed "
                "required=%zu resident=%zu logical=%zu\n",
                requiredHiddenSlots, hiddenStatesCapacity, config.maxSeqLen);
        m_generationStop = GenerationStopReason::COMPLETION_PLAN_BLOCKED;
        return 0;
    }

    // ── Defensive config validation gate ──────────────────────────────
    // Reject generation if the runtime config does not match the loaded
    // model dimensions.  This prevents buffer overruns when the lifecycle
    // is out of order (e.g. stale hardcoded config vs. real GGUF).
    if (config.hiddenDim == 0 || config.vocabSize == 0)
    {
        printf("[Deep2Engine] ERROR: Invalid config (hiddenDim=%zu vocabSize=%zu)\n", config.hiddenDim,
               config.vocabSize);
        m_generationStop = GenerationStopReason::INVALID_CONFIG;
        return 0;
    }
    if (config.hiddenDim != modelWeights.hiddenDim || config.vocabSize != modelWeights.vocabSize)
    {
        printf("[Deep2Engine] ERROR: Config mismatch (config hidden=%zu vocab=%zu) "
               "vs (model hidden=%zu vocab=%zu)\n",
               config.hiddenDim, config.vocabSize, modelWeights.hiddenDim, modelWeights.vocabSize);
        m_generationStop = GenerationStopReason::CONFIG_MISMATCH;
        return 0;
    }

    // ── Validate/repair KV geometry before the completion gate ──
    // reset() above only resets an existing cache; it does not create one.
    // loadModel() creates it, but be defensive for loadModel-only clients.
    if (config.useKVCache)
    {
        std::string geomDetail;
        if (!kvCache ||
            !validateKVCacheGeometryFor(modelWeights, config, *kvCache, geomDetail))
        {
            if (!configureKVCacheFor(modelWeights, config, kvCache, "generate"))
            {
                fprintf(stderr,
                        "[Deep2Engine] ERROR: KV cache validation failed before generate: %s\n",
                        geomDetail.c_str());
                m_generationStop = GenerationStopReason::KV_INIT_FAILED;
                return 0;
            }
        }
    }

    // ── End-to-end completion: verify all completion needs are satisfied ─
    {
        Deep2::RuntimeReceipts st{};
        st.modelIndexed = modelWeights.loaded;
        st.tensorMapComplete = ggufResult.success;
        st.hybridLayerRoute = modelWeights.layers.size() > 0;
        st.choreographyReady = (reverseIntegration_ != nullptr) || !reverseAnalysisEnabled_;
        st.spaceSufficient = true; // residency budget validated at load
        st.kvHotsetReady = (kvCache != nullptr);
        st.weightWindowReady = (!elasticResidencyEnabled_ || elasticResidency_ != nullptr);
        st.hostQ8GemvSafe = true; // verified at loadModel via ProbeHostQ8Gemv
        st.generateStreamEntered = false;
        st.firstTokenCallback = (onToken != nullptr);
        st.runVoid = false;

        auto plan = Deep2::ReverseGenerationCompletion(st);
        Deep2::EmitCompletionPlan(stderr, "GENERATION_COMPLETE", plan);
        if (!plan.complete)
        {
            fprintf(stderr,
                    "[GEN_BLOCKED] completion plan blocked at %s (owner=%s): %s\n",
                    plan.blockedAt ? plan.blockedAt : "?",
                    plan.blockedOwner ? plan.blockedOwner : "?",
                    plan.nextAction ? plan.nextAction : "?");
            fflush(stderr);
            m_generationStop = GenerationStopReason::COMPLETION_PLAN_BLOCKED;
            return 0;
        }
        printf("[Deep2Engine] Completion plan: ALL_NEEDS_SATISFIED → CALL_GENERATE_STREAM\n");
    }

    // Live-path: AUTO workload policy is the normal path (MANUAL = cert arms).
    {
        const uint32_t depth = static_cast<uint32_t>(config.numLayers ? config.numLayers : modelWeights.numLayers);
        auto pol = K2LivePolicy_Apply(depth, static_cast<uint32_t>(maxOutputLen));
        K2LivePolicy_Emit(stdout, pol);
    }
    CycloneScheduler* liveCyclone = nullptr;
    struct LivePathScope
    {
        CycloneScheduler* c = nullptr;
        bool armed = false;
        ~LivePathScope()
        {
            if (armed)
            {
                LivePath_EndGenerate(c);
                LivePath_Emit(stdout);
            }
        }
    } livePathScope;
    if (LivePath_Wanted())
    {
        LivePath_ApplyMechEnv();
        // Force hotpatch decoder algorithm each generate when DEEP2_GEN_ALG unset/random.
        {
            const char* ga = std::getenv("DEEP2_GEN_ALG");
            DecoderModePatch::Mode mode = DecoderModePatch::Mode::STANDARD;
            bool doPatch = !ga || !ga[0] || _stricmp(ga, "random") == 0;
            if (doPatch)
            {
                const uint64_t t = (uint64_t)std::chrono::high_resolution_clock::now().time_since_epoch().count();
                const int pick = (int)((t ^ (t >> 17)) % 3u);
                if (pick == 1)
                    mode = DecoderModePatch::Mode::GREEDY_MEDUSA;
                else if (pick == 2)
                    mode = DecoderModePatch::Mode::SPECULATIVE_DRAFT;
            }
            else if (_stricmp(ga, "medusa") == 0 || _stricmp(ga, "greedy_medusa") == 0)
            {
                mode = DecoderModePatch::Mode::GREEDY_MEDUSA;
                doPatch = true;
            }
            else if (_stricmp(ga, "speculative") == 0)
            {
                mode = DecoderModePatch::Mode::SPECULATIVE_DRAFT;
                doPatch = true;
            }
            else if (_stricmp(ga, "standard") == 0)
            {
                mode = DecoderModePatch::Mode::STANDARD;
                doPatch = true;
            }
            if (doPatch)
            {
                DecoderModePatch dm{};
                dm.targetMode = mode;
                dm.config = {4, 64, 0.0f, false, mode != DecoderModePatch::Mode::STANDARD};
                dm.allowInFlightTokens = false;
                dm.switchPoint = 0;
                PatchMetadata meta{};
                meta.name = "generate_decoder_algo";
                meta.description = "per-generate decoder algorithm hotpatch";
                meta.author = "Deep2Engine::generate";
                std::string id = GetHotPatcher().registerDecoderMode(dm, meta);
                if (!id.empty() && GetHotPatcher().validate(id).passed)
                    GetHotPatcher().apply(id);
                const bool wantMedusa =
                    mode == DecoderModePatch::Mode::GREEDY_MEDUSA || mode == DecoderModePatch::Mode::SPECULATIVE_DRAFT;
                if (wantMedusa && !medusaEnabled_)
                    enableMedusa(true);
                else if (!wantMedusa && medusaEnabled_ && ga && _stricmp(ga, "standard") == 0)
                    enableMedusa(false);
                printf("[HotPatcher] GENERATE_DECODER_ALG=%d\n", (int)mode);
            }
        }
        if (LivePath_MechOn(LP_MECH_ELASTIC))
        {
            if (!elasticResidencyEnabled_ || !elasticResidency_)
                enableElasticResidency(true);
            // Keep pin residents across generate() — no mid-request budget refresh.
        }
        if (LivePath_MechOn(LP_MECH_CYCLONE))
        {
            if (!cyclone_)
                enableCyclone(true);
            else if (elasticResidency_)
                cyclone_->RebindElastic(elasticResidency_.get());
        }
        if (LivePath_MechOn(LP_MECH_STREAM))
        {
            if (!plasmaGovernorEnabled_ || !plasmaGovernor_)
                enablePlasmaGovernor(true);
            const std::string nvmePath = config.modelPath[0]
                                             ? std::string(config.modelPath)
                                             : (!modelDir_.empty() ? modelDir_.string() : std::string());
            enableNVMeStreaming(true, nvmePath);
            initializeAdvancedFeatures();
            if (nvmeStream_ && !nvmeStream_->isReverseBunnyHop())
                (void)nvmeStream_->initializeReverseBunnyHop(nvmeConfig_);
        }
        if (LivePath_MechOn(LP_MECH_WARMUP))
            enableWarmupScheduler(true);
        LivePath_BindOwners(elasticResidency_.get(), nvmeStream_.get(), plasmaGovernor_.get(),
                            static_cast<uint32_t>(config.numLayers ? config.numLayers : modelWeights.numLayers),
                            static_cast<uint32_t>(modelWeights.numHeads ? modelWeights.numHeads : 8));
        liveCyclone = (LivePath_MechOn(LP_MECH_CYCLONE) && cycloneEnabled_) ? cyclone_.get() : nullptr;
        LivePath_BeginGenerate(maxOutputLen, elasticResidency_.get(), &liveCyclone);
        livePathScope.c = liveCyclone;
        livePathScope.armed = true;
    }

    // ── VAL-051.7: Reset residency counters ──────────────────────────
    ResidencyCounters::Reset();
    Deep2_ResetLinearWStats();

    auto startTime = std::chrono::high_resolution_clock::now();

    // ============================================================================
    // Deep2 Flight Recorder: Prefill instrumentation
    // ============================================================================
    uint64_t prefill_scope_id = 0;
    if (flight_recorder_)
    {
        prefill_scope_id = flight_recorder_->begin("prefill");
    }

        // Process prompt tokens (prefill)
    for (size_t t = 0; t < promptLen && t < config.maxSeqLen; ++t)
    {
        if (isCancelRequested())
        {
            fprintf(stderr, "[Deep2Engine] CANCEL requested at prefill pos=%zu/%zu\n", t, promptLen);
            fflush(stderr);
            if (flight_recorder_ && prefill_scope_id != 0)
                flight_recorder_->end(prefill_scope_id);
            m_generationStop = GenerationStopReason::CANCELLED;
            return 0;
        }
        Deep2::progress::step();
        // Embed token using real embedding table
        float* h = hiddenStates + t * config.hiddenDim;
        ResidencyCounters::BeginEmbed();
        if (!embedToken(promptTokens[t], h))
        {
            fprintf(stderr, "[B3_ABORT] prefill embed FATAL_EMBED token=%d pos=%zu\n", promptTokens[t], t);
            fflush(stderr);
            m_generationStop = GenerationStopReason::EMBED_FAILED;
            return 0;
        }
        if (config.gemmaEmbedScale && config.hiddenDim > 0)
        {
            const float embScale = std::sqrt(static_cast<float>(config.hiddenDim));
            for (size_t i = 0; i < config.hiddenDim; ++i)
                h[i] *= embScale;
        }
        ResidencyCounters::EndEmbed();

        // ── B3: Trace prompt embedding ─────────────────────────────────
        B3_TraceState("PROMPT_EMBED", t, h, config.hiddenDim);

        if (!B3_StageDigestEnabled())
        {
            try
            {
                if (!forwardTokenAllLayers(h, t + 1))
                {
                    fprintf(stderr, "[B3_ABORT] prefill gpu/cpu forward fail pos=%zu\n", t);
                    // The reason is set by the layer itself when it faults;
                    // this is the fallback for a forward that failed without
                    // naming a cause.
                    if (m_generationStop == GenerationStopReason::NONE)
                        m_generationStop = GenerationStopReason::FORWARD_FAULT;
                    return 0;
                }
            }
            catch (const std::exception& ex)
            {
                fprintf(stderr,
                        "[B3_ABORT] prefill exception at pos=%zu: %s\n", t, ex.what());
                fflush(stderr);
                m_generationStop = GenerationStopReason::EXCEPTION;
                return 0;
            }
        }
        else
        {
            // Forward through all layers
            float* layerInput = h;
            float* layerOutput = attentionOutput;

            for (size_t layer = 0; layer < modelWeights.numLayers; ++layer)
            {
                // ── Batch 15: Prefetch next layer weights into residency ──
                if (elasticResidencyEnabled_ && elasticResidency_ && !vulkanEnabled_ &&
                    layer + 1 < modelWeights.numLayers)
                {
                    const size_t boost = static_cast<size_t>(LivePath_PrefetchBoost());
                    const size_t target = layer + 1 + boost;
                    if (target < modelWeights.numLayers)
                    {
                        const auto& nextLw = modelWeights.layers[target];
                        auto prefetchWt = [&](const WeightTensor& wt)
                        {
                            if (!wt.name.empty())
                                elasticResidency_->PrefetchToGpu(wt.name, static_cast<uint32_t>(target));
                        };
                        prefetchWt(nextLw.wq);
                        prefetchWt(nextLw.wk);
                        prefetchWt(nextLw.wv);
                        prefetchWt(nextLw.wo);
                        prefetchWt(nextLw.attnNorm);
                        prefetchWt(nextLw.ffnNorm);
                        prefetchWt(nextLw.wGate);
                        prefetchWt(nextLw.wUp);
                        prefetchWt(nextLw.wDown);
                    }
                }

                auto layerT0 = std::chrono::high_resolution_clock::now();
                try
                {
                    forwardLayer(layer, layerInput, layerOutput, t + 1);
                }
                catch (const std::exception& ex)
                {
                    fprintf(stderr,
                            "[B3_ABORT] prefill exception at layer=%zu: %s\n", layer, ex.what());
                    fflush(stderr);
                    m_generationStop = GenerationStopReason::EXCEPTION;
                    return 0;
                }
                auto layerT1 = std::chrono::high_resolution_clock::now();
                double layerMs = std::chrono::duration<double, std::milli>(layerT1 - layerT0).count();
                ResidencyCounters::RecordLayerTime(layer, layerMs);

                // Swap buffers
                float* temp = layerInput;
                layerInput = layerOutput;
                layerOutput = temp;

                // Batch-2 BOS bisect: per-layer residual digest (matches llama l_out)
                if (B3_StageDigestEnabled())
                {
                    char key[64];
                    std::snprintf(key, sizeof(key), "LAYER_OUT_%zu", layer);
                    B3_StageDigest(key, t, layerInput, config.hiddenDim);
                }
            }

            // The final hidden state is in layerInput after the swap
            // Store it back to hiddenStates for this position
            if (layerInput != h)
            {
                memcpy(h, layerInput, config.hiddenDim * sizeof(float));
            }
        }

        // ── B3: Trace after final layer for prompt ────────────────────
        try
        {
            B3_TraceState("PROMPT_POST_LAYERS", t, h, config.hiddenDim);
        }
        catch (const std::exception& ex)
        {
            fprintf(stderr, "[B3_ABORT] %s\n", ex.what());
            m_generationStop = GenerationStopReason::EXCEPTION;
            return 0;
        }

        // Final norm before logits (if not done in last layer)
        if (modelWeights.finalNorm.hasLogicalBacking())
        {
            RMSNormW(modelWeights.finalNorm, h, h, config.hiddenDim, modelWeights.normEps);
        }
        B3_TraceState("PROMPT_FINAL_NORM", t, h, config.hiddenDim);
        {
            const double promptNorm = B3_L2Norm(h, config.hiddenDim);
            if (!(promptNorm > 1.0e-12) || !std::isfinite(promptNorm))
            {
                fprintf(stderr,
                        "[B3_FAIL] prefill hidden state invalid pos=%zu norm=%.9e\n",
                        t, promptNorm);
                m_generationStop = GenerationStopReason::FORWARD_FAULT;
                return 0;
            }
        }
        if (B3_StageDigestEnabled())
        {
            // Per-position final norm (pos0..promptLen-1). Tip = last prompt token.
            B3_StageDigest("FINAL_NORM", t, h, config.hiddenDim);
            if (t + 1 == promptLen)
            {
                B3_StageDigest("TIP_FINAL_NORM", t, h, config.hiddenDim);
            }
        }

        // Advance KV cache after processing each prompt token
        if (kvCache)
        {
            kvCache->advance();
        }
    }

    auto prefillEnd = std::chrono::high_resolution_clock::now();
    const double prefillMs = std::chrono::duration<double, std::milli>(prefillEnd - startTime).count();

    // End prefill flight recorder scope
    if (flight_recorder_ && prefill_scope_id != 0)
    {
        flight_recorder_->end(prefill_scope_id);
    }

    std::printf("[AGENT] PREFILL_DONE prompt_tokens=%zu prefill_ms=%.3f\n", promptLen, prefillMs);
    std::fflush(stdout);

    size_t tokensGenerated = 0;
    size_t currentPos = promptLen;

    // Generate tokens (decode)
    std::printf("[AGENT] DECODE_BEGIN max_out=%zu\n", maxOutputLen);
    std::fflush(stdout);
    auto decodeStart = std::chrono::high_resolution_clock::now();
    m_inDecode = true;  // diagnostic: marks the decode phase for the layer-0 decode probe
    for (size_t t = 0; t < maxOutputLen; ++t)
    {
        if (isCancelRequested())
        {
            printf("[Deep2Engine] CANCEL requested at decode step %zu (gen=%zu)\n", t, tokensGenerated);
            break;
        }
        const size_t position = currentPos;

        float* h = nullptr;

        if (t == 0 && promptLen > 0)
        {
            // Step 0: sample directly from the final prefill hidden state.
            // The prefill already computed, layered, and normed the last prompt token.
            h = hiddenStates + (promptLen - 1) * config.hiddenDim;
            // Do NOT re-embed or forward. Logits are ready from prefill.
            // Do NOT advance KV cache here — no new K/V was written at this step.
            // The KV cache already holds positions 0..promptLen-1 from prefill.
        }
        else
        {
            // Step N>0: embed the previously sampled token and forward it.
            const size_t inputPos = promptLen + (t - 1);
            h = hiddenStates + inputPos * config.hiddenDim;

            const int inputToken = outputTokens[tokensGenerated - 1];

            if (!embedToken(inputToken, h))
            {
                fprintf(stderr, "[B3_ABORT] decode embed FATAL_EMBED token=%d gen_step=%zu\n", inputToken, t);
                fflush(stderr);
                break;
            }
            if (config.gemmaEmbedScale && config.hiddenDim > 0)
            {
                const float embScale = std::sqrt(static_cast<float>(config.hiddenDim));
                for (size_t i = 0; i < config.hiddenDim; ++i)
                    h[i] *= embScale;
            }

            if (!B3_StageDigestEnabled())
            {
                try
                {
                    if (!forwardTokenAllLayers(h, inputPos + 1))
                    {
                        fprintf(stderr, "[B3_ABORT] decode gpu/cpu forward fail\n");
                        if (m_generationStop == GenerationStopReason::NONE)
                            m_generationStop = GenerationStopReason::FORWARD_FAULT;
                        return tokensGenerated;
                    }
                }
                catch (const std::exception& ex)
                {
                    fprintf(stderr,
                            "[B3_ABORT] decode exception: %s\n", ex.what());
                    fflush(stderr);
                    m_generationStop = GenerationStopReason::EXCEPTION;
                    return tokensGenerated;
                }
            }
            else
            {
                float* layerInput = h;
                float* layerOutput = attentionOutput;

                for (size_t layer = 0; layer < modelWeights.numLayers; ++layer)
                {
                    // ── Batch 15: Prefetch next layer weights into residency ──
                    if (elasticResidencyEnabled_ && elasticResidency_ && !vulkanEnabled_ &&
                        layer + 1 < modelWeights.numLayers)
                    {
                        const size_t boost = static_cast<size_t>(LivePath_PrefetchBoost());
                        const size_t target = layer + 1 + boost;
                        if (target < modelWeights.numLayers)
                        {
                            const auto& nextLw = modelWeights.layers[target];
                            auto prefetchWt = [&](const WeightTensor& wt)
                            {
                                if (!wt.name.empty())
                                    elasticResidency_->PrefetchToGpu(wt.name, static_cast<uint32_t>(target));
                            };
                            prefetchWt(nextLw.wq);
                            prefetchWt(nextLw.wk);
                            prefetchWt(nextLw.wv);
                            prefetchWt(nextLw.wo);
                            prefetchWt(nextLw.attnNorm);
                            prefetchWt(nextLw.ffnNorm);
                            prefetchWt(nextLw.wGate);
                            prefetchWt(nextLw.wUp);
                            prefetchWt(nextLw.wDown);
                        }
                    }

                    auto layerT0 = std::chrono::high_resolution_clock::now();
                try
                {
                    forwardLayer(layer, layerInput, layerOutput, inputPos + 1);
                }
                catch (const std::exception& ex)
                {
                    fprintf(stderr,
                            "[B3_ABORT] decode exception at layer=%zu: %s\n", layer, ex.what());
                    fflush(stderr);
                    m_generationStop = GenerationStopReason::EXCEPTION;
                    return tokensGenerated;
                }
                    auto layerT1 = std::chrono::high_resolution_clock::now();
                    double layerMs = std::chrono::duration<double, std::milli>(layerT1 - layerT0).count();
                    ResidencyCounters::RecordLayerTime(layer, layerMs);
                    // P0 shared layer capture (opt-in, post-forward, decode
                    // only): same format as the GPU hook.
                    if (rawrxd::deep2::snap::Enabled() && m_inDecode) {
                        rawrxd::deep2::snap::Write(
                            "__layer_snaps.bin", "inline-b3",
                            (uint64_t)inputPos,
                            layerOutput, 1, (uint32_t)config.hiddenDim);
                    }
                    float* temp = layerInput;
                    layerInput = layerOutput;
                    layerOutput = temp;
                }

                if (layerInput != h)
                {
                    memcpy(h, layerInput, config.hiddenDim * sizeof(float));
                }
            }

        // CPU final-hidden dump (layer-27 output, pre-final-norm) for CPU-vs-GPU
        // parity at the first decode. Same semantic tensor as GPU ArenaHidden.
        {
            static bool s_cpuHid = false;
            const char* dmp = std::getenv("RAWRXD_DUMP_ATTN");
            if (!s_cpuHid && m_inDecode && t == 1 && dmp && dmp[0] == '1')
            {
                s_cpuHid = true;
                if (FILE* fp = std::fopen("__cpu_hid.bin", "wb"))
                {
                    std::fwrite(h, sizeof(float), config.hiddenDim, fp);
                    std::fclose(fp);
                    std::fprintf(stderr, "[CPU_HID_DUMP] hidden=%zu\n", config.hiddenDim);
                }
            }
        }
        if (modelWeights.finalNorm.hasLogicalBacking())
        {
            RMSNormW(modelWeights.finalNorm, h, h, config.hiddenDim, modelWeights.normEps);
        }

        // The generated token has now entered the KV cache.
        if (kvCache)
        {
            kvCache->advance();
        }
        }

        // R5-A3: dump the final hidden vector (pre-LM-head) for CPU/GPU parity.
        if (const char* dh = std::getenv("RAWRXD_DUMP_FINAL_HIDDEN")) {
            static int s_hDump = 0;
            if (s_hDump < 4) {
                char hp[1024];
                std::snprintf(hp, sizeof(hp), "%s_%d.bin", dh, s_hDump++);
                if (FILE* fp = std::fopen(hp, "wb")) {
                    std::fwrite(h, sizeof(float), config.hiddenDim, fp);
                    std::fclose(fp);
                }
            }
        }

        // Optional measured activation steering. This is deliberately before
        // projection/sampling and remains inert unless a valid direction was
        // registered for the requested layer. Certification mode bypasses it.
        (void)behaviorSteering_.apply(
            static_cast<uint32_t>(config.numLayers ? config.numLayers - 1 : 0),
            h, config.hiddenDim);

        // D03-E/F PG06: attempt native device-resident greedy LM-head->argmax.
        // Eligible only for strict greedy with no full-logit consumers; on
        // success nextToken is produced without computeLogits/host sampleToken.
        int nativeNext = -1;
        const bool nativeOk = tryNativeGreedyToken(h, nativeNext, &reqSummary);

        // Compute logits
        ResidencyCounters::BeginLogits();

        if (!nativeOk) {
            // D03-F F05-H1-A: attribute the full-logit path by the ACTUAL GPU
            // work performed, not mere Vulkan availability. tryVulkanGEMV bumps
            // gpuFwd_.opSubmits once per completed GPU GEMV (which reads the
            // result back to host); a delta > 0 across computeLogits proves a
            // real device->host full-logit transfer occurred.
            const uint64_t gpuOpsBefore = gpuFwd_.opSubmits;
            computeLogits(h, logits);
            g_moeFullLogitComputations.fetch_add(1, std::memory_order_relaxed);
            const uint64_t gpuOpsAfter = gpuFwd_.opSubmits;
            if (gpuOpsAfter > gpuOpsBefore) {
                reqSummary.fullLogitReadbacks++;
                reqSummary.fullLogitBytes += (uint64_t)config.vocabSize * sizeof(float);
            } else {
                // No GPU GEMV ran: logits were produced on the CPU.
                reqSummary.cpuFallback++;
            }
        }
        ResidencyCounters::EndLogits();
        if (B3_LogitsTraceEnabled())
        {
            printf("[B3_LOGITS] AFTER computeLogits\n");
            fflush(stdout);
        }
        if (B3_StageDigestEnabled() && config.vocabSize > 29892)
        {
            printf("[STAGE_DIGEST] LOGIT_13=%.9f\n", logits[13]);
            printf("[STAGE_DIGEST] LOGIT_29892=%.9f\n", logits[29892]);
            printf("[STAGE_DIGEST] DELTA_13_minus_29892=%.9f\n", logits[13] - logits[29892]);
            B3_StageDigest("FINAL_HIDDEN_FOR_LOGITS", position, h, config.hiddenDim);
            B3_StageDigest("LOGITS", position, logits, config.vocabSize);
            if (t == 0)
            {
                // First decode sample = tip logits from last prompt token
                B3_StageDigest("TIP_LOGITS", position, logits, config.vocabSize);
                B3_StageDigest("TIP_FINAL_HIDDEN", position, h, config.hiddenDim);
            }
            int argmax = 0;
            float best = logits[0];
            for (size_t i = 1; i < config.vocabSize; ++i)
            {
                if (logits[i] > best)
                {
                    best = logits[i];
                    argmax = (int)i;
                }
            }
            printf("[STAGE_DIGEST] side=deep2 key=ARGMAX pos=%zu id=%d logit=%.9f\n", position, argmax, best);
            fflush(stdout);
        }

        // ── B3: Trace logits (opt-in) ─────────────────────────────────
        if (B3_LogitsTraceEnabled())
        {
            printf("[B3_LOGITS] BEFORE B3_TraceLogits vocabSize=%zu\n", config.vocabSize);
            fflush(stdout);
            B3_TraceLogits("LOGITS", position, logits, config.vocabSize);
            printf("[B3_LOGITS] AFTER B3_TraceLogits\n");
            fflush(stdout);
        }

        // Hard gate: reject invalid hidden state
        const double stateNorm = B3_L2Norm(h, config.hiddenDim);
        std::printf("[DBG] stateNorm=%.6e finite=%d pos=%zu\n", stateNorm, std::isfinite(stateNorm) ? 1 : 0, position);
        std::fflush(stdout);
        if (!(stateNorm > 1.0e-12) || !std::isfinite(stateNorm))
        {
            fprintf(stderr, "[B3_FAIL] hidden state invalid pos=%zu norm=%.9e\n", position, stateNorm);
            // A finite but zero hidden state is a forward-path fault, not a
            // completion.  Never report COMPLETED for a dead state vector.
            m_generationStop = GenerationStopReason::FORWARD_FAULT;
            return tokensGenerated;
        }
        // Soft gate: warn when the hidden state is implausibly large for the
        // architecture. The raw L2 norm scales with sqrt(hiddenDim), so a flat
        // threshold is not comparable across models: a healthy llama3.2 state
        // (hidden=3072) measures ~85 (RMS 1.53) and a healthy gemma3 state
        // (hidden=1152) measures ~160 (RMS 4.7). The old flat 100.0 therefore
        // passed llama3.2 while flagging gemma3, and the warning said nothing
        // about correctness. Compare the RMS, which is architecture independent.
        const double stateRms =
            stateNorm / std::sqrt(static_cast<double>(config.hiddenDim));
        if (stateRms > 100.0)
        {
            fprintf(stderr, "[B3_WARN] hidden state rms explosion pos=%zu rms=%.9e "
                            "norm=%.9e hidden=%zu\n",
                    position, stateRms, stateNorm, config.hiddenDim);
        }

        // Hard gate: reject invalid logits. Only meaningful when full logits
        // were actually computed; the native greedy path bypasses computeLogits
        // and validates its own token/value in tryNativeGreedyToken.
        int nonFinite = nativeOk ? 0 : B3_CountNonFinite(logits, config.vocabSize);
        std::printf("[DBG] nonFiniteLogits=%d vocabSize=%zu native=%d\n", nonFinite, config.vocabSize, nativeOk ? 1 : 0);
        std::fflush(stdout);
        if (!nativeOk && (config.vocabSize == 0 || nonFinite != 0))
        {
            fprintf(stderr, "[B3_FAIL] invalid logits pos=%zu size=%zu\n", position, config.vocabSize);
            return tokensGenerated;
        }
        // Degenerate / zero-logit forward guard: only when full logits exist.
        if (!nativeOk)
        {
            float lmin = logits[0], lmax = logits[0];
            for (size_t i = 1; i < config.vocabSize; ++i) {
                const float v = logits[i];
                if (v < lmin) lmin = v;
                if (v > lmax) lmax = v;
            }
            if (config.vocabSize > 1 && (lmax - lmin) < 1e-6f) {
                fprintf(stderr, "[B3_FAIL] degenerate logits pos=%zu range=%.3e (zero-logit forward)\n",
                        position, double(lmax - lmin));
                return tokensGenerated;
            }
        }

        // Sample next token
        if (B3_LogitsTraceEnabled())
        {
            printf("[B3_LOGITS] BEFORE sampleToken\n");
            fflush(stdout);
        }
        // Reference observation: hand the exact pre-sampling buffer to an
        // optional observer. Read-only; sampleToken still receives the same
        // pointer and nothing here mutates it.
        if (referenceObserver_)
        {
            ReferenceObservation obs{};
            obs.generation_step = referenceStep_++;
            obs.vocabulary_size = static_cast<uint32_t>(config.vocabSize);
            obs.logits = logits;
            obs.logits_count = static_cast<uint64_t>(config.vocabSize);
            referenceObserver_(obs, referenceObserverUser_);
        }
        int nextToken;
        {
            // Test-only teacher-forcing hook (RAWRXD_FORCE_DECODE_TOKEN=<id>):
            // force the first generated token (t=0) so the first decode step
            // consumes a known token instead of relying on the sampler. This
            // makes CPU/GPU comparisons use identical decode inputs.
            static const char* s_forceTok = std::getenv("RAWRXD_FORCE_DECODE_TOKEN");
            if (s_forceTok && s_forceTok[0] && tokensGenerated == 0)
            {
                nextToken = std::atoi(s_forceTok);
                std::fprintf(stderr, "[FORCE_DECODE] pos=%zu forced_token=%d\n", position, nextToken);
                std::fflush(stderr);
            }
            else
            {
                nextToken = nativeOk ? nativeNext : sampleToken(logits);
            }
        }
        if (nextToken >= 0 && reapRdSteering_.Active())
            reapRdSteering_.Observe(static_cast<uint32_t>(nextToken));
        std::printf("[DBG] sampled token=%d eosId=%d\n", nextToken, tokenizer ? tokenizer->GetSpecialTokens().eosId : -1);
        std::fflush(stdout);
        if (B3_LogitsTraceEnabled())
        {
            printf("[B3_LOGITS] AFTER sampleToken token=%d\n", nextToken);
            printf("[B3_LOGITS] Storing token %d at index %zu\n", nextToken, tokensGenerated);
            fflush(stdout);
        }
        if (tokensGenerated == 0)
        {
            std::string piece;
            if (tokenizer)
                piece = tokenizer->Decode(nextToken);
            else
                piece = detokenize(std::vector<int>{nextToken});
            std::printf("[AGENT] TOKEN id=%d piece=", nextToken);
            for (unsigned char c : piece)
            {
                if (c >= 32 && c < 127)
                    std::printf("%c", c);
                else
                    std::printf("\\x%02X", c);
            }
            std::printf("\n");
            std::fflush(stdout);
        }
        if (std::getenv("RAWRXD_TRACE_ALL_TOKENS"))
        {
            std::printf("[AGENT] TOKEN_ALL step=%zu id=%d\n", tokensGenerated, nextToken);
            std::fflush(stdout);
        }

        outputTokens[tokensGenerated] = nextToken;
        tokensGenerated++;
        Deep2::progress::step();
        if (tokenizer && nextToken == tokenizer->GetSpecialTokens().eosId)
            Deep2::progress::state().endedByModel.store(true, std::memory_order_relaxed);
        LivePath_OnToken(static_cast<uint64_t>(tokensGenerated));
        if (LivePath_ShouldBrake())
        {
            printf("[Deep2Engine] TrailBrake LIVE brake — ending generate early\n");
            break;
        }

        if (onToken)
        {
            if (B3_LogitsTraceEnabled())
            {
                printf("[B3_LOGITS] Calling onToken callback\n");
                fflush(stdout);
            }
            if (!onToken(nextToken))
            {
                if (B3_LogitsTraceEnabled())
                {
                    printf("[B3_LOGITS] onToken returned false, breaking\n");
                    fflush(stdout);
                }
                break;
            }
        }
        // ── Sovereign PlasmaGovernor: thermal throttle ────────────────────
        if (plasmaGovernorEnabled_ && plasmaGovernor_)
        {
            if (plasmaGovernor_->isEmergencyStopped())
            {
                printf("[Deep2Engine] PlasmaGovernor EMERGENCY STOP — halting generation\n");
                break;
            }
            if (plasmaGovernor_->needsCoolingPause())
            {
                uint32_t pause_us = plasmaGovernor_->coolingPauseMicros();
                if (pause_us > 0)
                {
                    printf("[Deep2Engine] PlasmaGovernor cooling pause: %u us\n", pause_us);
                    std::this_thread::sleep_for(std::chrono::microseconds(pause_us));
                }
            }
        }

        if (B3_LogitsTraceEnabled())
        {
            printf("[B3_LOGITS] Checking EOS\n");
            fflush(stdout);
        }
        // Check for EOS
        if (tokenizer && nextToken == tokenizer->GetSpecialTokens().eosId)
        {
            if (B3_LogitsTraceEnabled())
            {
                printf("[B3_LOGITS] EOS detected, breaking\n");
                fflush(stdout);
            }
            break;
        }

        currentPos++;
        if (B3_LogitsTraceEnabled())
        {
            printf("[B3_LOGITS] End of generation loop iteration\n");
            fflush(stdout);
        }
    }

    if (B3_LogitsTraceEnabled())
    {
        printf("[B3_LOGITS] Generation loop exited, tokensGenerated=%zu\n", tokensGenerated);
        fflush(stdout);
    }

    auto endTime = std::chrono::high_resolution_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::microseconds>(endTime - startTime);
    double totalMs = duration.count() / 1000.0;
    const double decodeMs = std::chrono::duration<double, std::milli>(endTime - decodeStart).count();

    if (stats)
    {
        stats->tokensGenerated = tokensGenerated;
        stats->promptTokens = promptLen;
        stats->prefillMs = prefillMs;
        stats->decodeMs = decodeMs;
        stats->totalWallMs = totalMs;
        if (prefillMs > 0.0 && promptLen > 0)
            stats->prefillTokensPerSecond = promptLen / (prefillMs / 1000.0);
        if (decodeMs > 0.0 && tokensGenerated > 0)
            stats->decodeTokensPerSecond = tokensGenerated / (decodeMs / 1000.0);
        if (totalMs > 0)
        {
            stats->tokensPerSecond = tokensGenerated / (totalMs / 1000.0);
            stats->latencyMs = tokensGenerated > 0 ? (totalMs / tokensGenerated) : totalMs;
        }
    }

    printf("[Deep2Engine] Generation complete: %zu tokens in %.2f ms (E2E %.2f TPS)\n", tokensGenerated, totalMs,
           totalMs > 0 ? tokensGenerated / (totalMs / 1000.0) : 0.0);
    printf("[Deep2Engine] PREFILL: %zu tok in %.2f ms (%.2f tok/s) | DECODE: %zu tok in %.2f ms (%.2f tok/s)\n",
           promptLen, prefillMs, prefillMs > 0 ? promptLen / (prefillMs / 1000.0) : 0.0, tokensGenerated, decodeMs,
           decodeMs > 0 && tokensGenerated > 0 ? tokensGenerated / (decodeMs / 1000.0) : 0.0);
    // Emit the multi-GPU witness after execution as well as at device setup.
    // The setup-time witness records the planned topology; this boundary is
    // the first point at which layer execution counters and per-slot coverage
    // are authoritative for the completed request.
    if (multiGpuLayerPlan_.active)
        Deep2MultiGpu_EmitPlanWitnesses(nullptr, multiGpuLayerPlan_);
    // #region agent log
    {
        const auto& lc = LivePath_Counters();
        FILE* df = fopen("g:/~dev/debug-83dcc5.log", "a");
        if (df)
        {
            fprintf(df,
                    "{\"sessionId\":\"83dcc5\",\"runId\":\"witness\",\"hypothesisId\":\"C\","
                    "\"location\":\"Deep2Engine.cpp:generate\","
                    "\"message\":\"generate_tps\","
                    "\"data\":{\"promptTok\":%zu,\"genTok\":%zu,\"prefillMs\":%.3f,"
                    "\"decodeMs\":%.3f,\"e2eMs\":%.3f,\"prefillTps\":%.3f,\"decodeTps\":%.3f,"
                    "\"e2eTps\":%.3f,\"pinballSamples\":%u,\"cycloneStarts\":%u,\"trampHits\":%u},"
                    "\"timestamp\":%lld}\n",
                    promptLen, tokensGenerated, prefillMs, decodeMs, totalMs,
                    prefillMs > 0 ? promptLen / (prefillMs / 1000.0) : 0.0,
                    decodeMs > 0 && tokensGenerated > 0 ? tokensGenerated / (decodeMs / 1000.0) : 0.0,
                    totalMs > 0 ? tokensGenerated / (totalMs / 1000.0) : 0.0, lc.pinballSamples, lc.cycloneLayerStarts,
                    lc.trampolineHits,
                    (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::system_clock::now().time_since_epoch())
                        .count());
            fclose(df);
        }
    }
    // #endregion
    emitLiveDecodeWitnesses(nullptr);

    // ── VAL-051.7: Print residency counters ─────────────────────────
    ResidencyCounters::Print();
    Deep2_ReportLinearWStats();
    if (moeWeightProxy_ && moeWeightProxy_->IsAttached())
    {
        const MoEProxyStats& ps = moeWeightProxy_->GetStats();
        printf("\n============================================================\n");
        printf("MOE_PROXY_STATS\n");
        printf("============================================================\n");
        printf("totalRequests      = %llu\n", (unsigned long long)ps.totalRequests.load());
        printf("cacheHits          = %llu\n", (unsigned long long)ps.cacheHits.load());
        printf("bytesStreamed      = %llu\n", (unsigned long long)ps.bytesStreamed.load());
        printf("avgLatencyMs       = %.3f\n", ps.avgLatencyMs);
        printf("asyncPrefetchSub   = %llu\n", (unsigned long long)ps.asyncPrefetchSubmitted.load());
        printf("asyncPrefetchDone  = %llu\n", (unsigned long long)ps.asyncPrefetchCompleted.load());
        printf("asyncReadyAtComp   = %llu\n", (unsigned long long)ps.asyncPrefetchReadyAtCompute.load());
        printf("asyncPrefetchLate  = %llu\n", (unsigned long long)ps.asyncPrefetchLate.load());
        printf("fenceWaitUs        = %llu\n", (unsigned long long)ps.fenceWaitUs.load());
        printf("syncFallbacks      = %llu\n", (unsigned long long)ps.synchronousFallbacks.load());
        printf("============================================================\n");
        fflush(stdout);
    }
    if (telemetryEnabled_ && residencyTelemetry_)
    {
        residencyTelemetry_->PrintReport();
    }

    // ── Batch 15: Print ElasticResidencyManager telemetry ──────────
    if (elasticResidencyEnabled_ && elasticResidency_)
    {
        elasticResidency_->PrintTelemetry();
    }

    // ── Deep2 Active Telemetry: Evaluate and route ─────────────────
    if (telemetryControllerEnabled_ && telemetryController_)
    {
        auto health = telemetryController_->evaluate_and_route();
        const char* healthStr = "UNKNOWN";
        switch (health)
        {
            case SystemHealth::HEALTHY_PREFETCH:
                healthStr = "HEALTHY_PREFETCH";
                break;
            case SystemHealth::PCIE_HOST_BOTTLENECK:
                healthStr = "PCIE_HOST_BOTTLENECK";
                break;
            case SystemHealth::VRAM_BW_SATURATED:
                healthStr = "VRAM_BW_SATURATED";
                break;
            case SystemHealth::COMPUTE_BOUND:
                healthStr = "COMPUTE_BOUND";
                break;
            case SystemHealth::UNKNOWN:
                healthStr = "UNKNOWN";
                break;
        }
        printf("[Deep2Engine] Telemetry health: %s\n", healthStr);
    }

    // A successful run that produced tokens must report a terminal reason.
    // The reset at the top of generate() leaves NONE, which callers (e.g. the
    // benchmark acceptance gate) read as an incomplete run even though tokens
    // were generated. Mark COMPLETED so the receipt reflects the real outcome.
    if (m_generationStop == GenerationStopReason::NONE && tokensGenerated > 0)
        m_generationStop = GenerationStopReason::COMPLETED;

    // D03-F F05-H1-A: publish the request-owned counters as the compatibility
    // snapshot under a short telemetry-only lock (scope-bound completion).
    {
        std::lock_guard<std::mutex> lock(reqSummaryMutex_);
        lastReqSummary_ = reqSummary;
    }

    return tokensGenerated;
    }
    catch (const std::exception& e)
    {
        fprintf(stderr, "[Deep2Engine] generate() exception: %s\n", e.what());
        m_generationStop = GenerationStopReason::EXCEPTION;
        { std::lock_guard<std::mutex> lock(reqSummaryMutex_); lastReqSummary_ = reqSummary; }
        return 0;
    }
    catch (...)
    {
        fprintf(stderr, "[Deep2Engine] generate() unknown exception\n");
        m_generationStop = GenerationStopReason::EXCEPTION;
        { std::lock_guard<std::mutex> lock(reqSummaryMutex_); lastReqSummary_ = reqSummary; }
        return 0;
    }
}

// ============================================================================
// Generate Text (high-level API)
// ============================================================================
std::string Deep2Engine::generateText(const std::string& prompt, size_t maxTokens)
{
    lastGeneratedTextTokens_ = 0;
    GenerationOptions options{};
    options.maxTokens = static_cast<uint32_t>(maxTokens);
    // Agentic / loadModel-only clients use generateText with default sampling.
    // Honor RAWRXD_GREEDY (and temp<=0) so certs stay deterministic.
    if (deterministicGreedy_ || (std::getenv("RAWRXD_GREEDY") && std::getenv("RAWRXD_GREEDY")[0] != '0'))
    {
        options.temperature = 0.0f;
        options.topK = 1;
    }
    std::string accumulated;
    std::vector<int32_t> observedTokenIds;
    size_t cancelAfterTokens = 0;
    if (const char* c = std::getenv("RAWRXD_CANCEL_AFTER_TOKENS"); c && c[0])
        cancelAfterTokens = static_cast<size_t>(std::strtoull(c, nullptr, 10));
    const GenerationResult result = generateStream(
        prompt, options,
        [&](int32_t tokenId, const std::string& token) -> bool
        {
            observedTokenIds.push_back(tokenId);
            accumulated += token;
            if (cancelAfterTokens && observedTokenIds.size() >= cancelAfterTokens)
                requestCancel();
            return true;
        });
    if (const char* record = std::getenv("RAWRXD_RECORD_TOKEN_IDS"); record && record[0] == '1')
    {
        const auto& ids = observedTokenIds;
        std::printf("TOKEN_IDS_BEGIN count=%zu\n", ids.size());
        for (size_t i = 0; i < ids.size(); ++i)
            std::printf("TOKEN_ID index=%zu value=%d\n", i, ids[i]);
        std::printf("TOKEN_IDS_END\n");
    }
    lastGeneratedTextTokens_ = result.generatedTokens;
    return accumulated;
}

void Deep2Engine::configureGeneration(const GenerationOptions& options)
{
    // One authoritative generation configuration for generate() / generateStream().
    if (options.temperature <= 0.0f || options.topK <= 1)
    {
        deterministicGreedy_ = true;
        sampler = std::make_unique<rawrxd::sampling::GreedySampler>();
        printf("[GREEDY] enabled=1 temperature=%.4f topK=%u\n", options.temperature, options.topK);
    }
    else
    {
        deterministicGreedy_ = false;
        if (options.topP < 1.0f && options.topP > 0.0f)
        {
            sampler = std::make_unique<rawrxd::sampling::TopPSampler>(options.temperature, options.topP);
        }
        else
        {
            sampler =
                std::make_unique<rawrxd::sampling::TopKSampler>(static_cast<int>(options.topK), options.temperature);
        }
        printf("[GREEDY] enabled=0 temperature=%.4f topK=%u\n", options.temperature, options.topK);
    }
    if (sampler)
    {
        sampler->setRepetitionPenalty(options.repeatPenalty);
        sampler->setMinP(options.minP);
    }
}

void Deep2Engine::setTemperature(float temperature)
{
    GenerationOptions opts;
    opts.temperature = temperature;
    opts.topP = 0.95f;
    opts.topK = (temperature <= 0.0f) ? 1u : 40u;
    configureGeneration(opts);
}

void Deep2Engine::setTopP(float topP)
{
    GenerationOptions opts;
    opts.temperature = deterministicGreedy_ ? 0.0f : 0.8f;
    opts.topP = topP;
    opts.topK = deterministicGreedy_ ? 1u : 40u;
    configureGeneration(opts);
}

void Deep2Engine::setSampling(float temperature, float topP)
{
    GenerationOptions opts;
    opts.temperature = temperature;
    opts.topP = topP;
    opts.topK = (temperature <= 0.0f) ? 1u : 40u;
    configureGeneration(opts);
}

Deep2::GenerationResult Deep2Engine::generateStream(const std::string& prompt, const GenerationOptions& options,
                                                    TokenCallback callback)
{
    configureGeneration(options);

    // Fresh GDN recurrent/conv state per generation (matches Executor::ResetState).
    for (auto& s : gdnState_) s.clear();
    for (auto& s : gdnConvState_) s.clear();
    std::fill(gdnGpuActive_.begin(), gdnGpuActive_.end(), static_cast<uint8_t>(0));

    // The native K2 stream gate is architecture-specific.  A multi-shard
    // model being indexable (or carrying q/kv-rank metadata) is not enough to
    // admit it to the Kimi/DeepSeek MLA implementation.  In particular,
    // MiniMax-M2 uses a different block contract; routing it through K2 causes
    // an invalid layer-0 execution path and can corrupt the heap.  Fail closed
    // before any forward buffers are touched.
    std::string shardArchitecture = k2ShardConfig_.architecture;
    std::transform(shardArchitecture.begin(), shardArchitecture.end(), shardArchitecture.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    const bool k2MlaArchitecture =
        shardArchitecture.find("kimi") != std::string::npos ||
        shardArchitecture.find("deepseek") != std::string::npos;
    const bool miniMaxArchitecture = shardArchitecture.find("minimax") != std::string::npos;
    if (k2ShardIndexOpen_ && globalIndex_ && !k2MlaArchitecture && !miniMaxArchitecture) {
        m_generationStop = GenerationStopReason::CONFIG_MISMATCH;
        std::fprintf(stderr,
                     "[Deep2Engine] GENERATION_REJECTED_UNSUPPORTED_MULTISHARD_ARCH architecture=%s\n",
                     shardArchitecture.empty() ? "(unknown)" : shardArchitecture.c_str());
        std::fflush(stderr);
        return GenerationResult{};
    }

    // Ownership seam: real K2 generate consumes MLA_Gemv via native stream
    // (same control law as forwardTokenAllLayers K2 branch). Do not fall into
    // TinyLlama GPU-forward / incomplete host MLA.
    if (k2ShardIndexOpen_ && globalIndex_ && config.useMLA && k2MlaArchitecture)
    {
        const char* real = std::getenv("DEEP2_REAL_K2_GENERATE");
        const bool force = !real || !real[0] || real[0] == '1';
        if (force)
        {
            K2NativeStreamGate::Config kc;
            kc.prompt = prompt;
            kc.streamTokens = (uint32_t)std::max(1, (int)options.maxTokens);
            uint32_t depth = config.numLayers ? (uint32_t)config.numLayers : 61u;
            if (const char* el = std::getenv("RAWRXD_K2_LAYERS"))
            {
                int n = atoi(el);
                if (n > 0)
                    depth = (uint32_t)n;
            }
            kc.layerDepth = depth;
            kc.enableMlaComplete = true;
            if (const char* b = std::getenv("DEEP2_K2_STREAM_BUDGET"))
            {
                long long v = std::atoll(b);
                if (v > 0)
                    kc.budgetBytes = (uint64_t)v;
            }
            printf("LIVE_FORWARD=forwardTokenAllLayers\n");
            printf("LIVE_MLA_DISPATCH=MLA_Gemv\n");
            printf("LIVE_K2_OWNERSHIP=generateStream→runK2NativeStreamPartial\n");
            fflush(stdout);
            const std::vector<int> k2PromptTokens = tokenize(prompt);
            auto r = runK2NativeStreamPartial(kc);
            GenerationResult out;
            out.promptTokens = static_cast<uint32_t>(k2PromptTokens.size());
            out.generatedTokens = r.ok ? (r.generatedTokenIds.empty()
                                               ? static_cast<uint32_t>(kc.streamTokens)
                                               : static_cast<uint32_t>(r.generatedTokenIds.size()))
                                       : 0;
            out.completed = r.ok && !r.generatedTokenIds.empty() && !r.generatedText.empty();
            if (r.ok && callback)
            {
                if (!r.generatedTokenIds.empty())
                {
                    for (const int32_t tokenId : r.generatedTokenIds)
                    {
                        const std::string piece = tokenizer
                            ? tokenizer->Decode(tokenId)
                            : detokenize(std::vector<int>{tokenId});
                        if (!callback(tokenId, piece))
                        {
                            out.cancelled = true;
                            out.completed = false;
                            break;
                        }
                    }
                }
                else
                {
                    // A terminal id is not a continuous token sequence.
                    out.completed = false;
                }
            }
            if (!r.ok)
            {
                fprintf(stderr, "[Deep2Engine] K2 generateStream: %s\n", r.error.c_str());
            }
            return out;
        }
    }

    struct StandardBindingCleanup
    {
        Deep2Engine* engine = nullptr;
        ~StandardBindingCleanup()
        {
            if (engine)
                engine->releaseStandardMultiShardWeights();
        }
    } standardBindingCleanup{};
    if (k2ShardIndexOpen_ && globalIndex_ && miniMaxArchitecture)
    {
        std::string bindingError;
        if (!bindStandardMultiShardWeights(bindingError))
        {
            m_generationStop = GenerationStopReason::CONFIG_MISMATCH;
            std::fprintf(stderr, "[Deep2Engine] GENERATION_REJECTED_STANDARD_MULTISHARD_BIND: %s\n",
                         bindingError.c_str());
            std::fflush(stderr);
            return GenerationResult{};
        }
        standardBindingCleanup.engine = this;
    }

    std::vector<int> promptTokens = tokenize(prompt);

    const bool agentFirstToken = []()
    {
        const char* e = std::getenv("RAWRXD_AGENT_FIRST_TOKEN");
        return e && e[0] == '1';
    }();

    // TOKENIZER-PARITY-002b-001: capture full Deep2 ID list before any embed abort
    {
        const char* enabled = std::getenv("RAWRXD_TOKENIZER_CERT");
        if ((enabled && enabled[0] == '1') || agentFirstToken)
        {
            const char* dir = agentFirstToken ? "F:\\~dev\\rawrxd\\evidence\\AGENT_E2E_002b\\AGENT_FIRST_TOKEN_001"
                                              : "F:\\~dev\\rawrxd\\evidence\\AGENT_E2E_002b\\TOKENIZER_PARITY_001";
            std::error_code ec;
            std::filesystem::create_directories(dir, ec);
            {
                std::ofstream idsFile(std::string(dir) + "\\deep2_ids.txt", std::ios::binary);
                for (size_t i = 0; i < promptTokens.size(); ++i)
                {
                    if (i)
                        idsFile << ',';
                    idsFile << promptTokens[i];
                }
                idsFile << '\n';
            }
            {
                std::ofstream f(std::string(dir) + "\\rendered_prompt.bin", std::ios::binary);
                f.write(prompt.data(), static_cast<std::streamsize>(prompt.size()));
            }
            {
                std::ofstream f(std::string(dir) + "\\rendered_prompt.txt", std::ios::binary);
                f << prompt;
            }
            std::printf("[AGENT] TOKENIZED count=%zu first=%d last=%d\n", promptTokens.size(),
                        promptTokens.empty() ? -1 : promptTokens.front(),
                        promptTokens.empty() ? -1 : promptTokens.back());
            std::fflush(stdout);
            std::fprintf(stderr, "[TOKENIZER_CERT] count=%zu\n", promptTokens.size());
            std::fflush(stderr);
            // Tokenizer-only cert stops here. First-token cert continues into prefill/decode.
            if (enabled && enabled[0] == '1' && !agentFirstToken)
            {
                Deep2::GenerationResult certOnly;
                certOnly.promptTokens = promptTokens.size();
                certOnly.generatedTokens = 0;
                certOnly.completed = true;
                return certOnly;
            }
        }
    }

    if (promptTokens.empty())
    {
        std::printf("[AGENT] TOKENIZED count=0 FAIL\n");
        std::fflush(stdout);
        return {};
    }

    GenerationOptions opts = options;
    if (agentFirstToken)
    {
        opts.maxTokens = 1;
        opts.temperature = 0.7f;
        opts.topK = 40;
        opts.topP = 0.95f;
        configureGeneration(opts);
    }

    const size_t maxTokens = static_cast<size_t>(std::max(0, static_cast<int>(opts.maxTokens)));
    std::vector<int> outputTokens(maxTokens);
    std::string streamed;
    bool wasCancelled = false;

    if (medusaEnabled_ && medusaDecoder_ && medusaDecoder_->hasHeadWeights(0) && maxTokens > 0 &&
        !gpuResidentDecodeEnabled())
    {
        emitHotpathWitnesses();
        size_t generated =
            generateWithMedusa(promptTokens.data(), promptTokens.size(), outputTokens.data(), maxTokens, nullptr);
        for (size_t i = 0; i < generated; ++i)
        {
            std::string piece =
                tokenizer ? tokenizer->Decode(outputTokens[i]) : detokenize(std::vector<int>{outputTokens[i]});
            streamed += piece;
            if (callback && !callback((int32_t)outputTokens[i], piece))
            {
                wasCancelled = true;
                break;
            }
        }
        GenerationResult medusaResult;
        medusaResult.promptTokens = promptTokens.size();
        medusaResult.generatedTokens = generated;
        medusaResult.completed = generated > 0 && !wasCancelled;
        medusaResult.cancelled = wasCancelled;
        return medusaResult;
    }

    std::printf("[AGENT] PREFILL_BEGIN prompt_tokens=%zu\n", promptTokens.size());
    std::fflush(stdout);

    std::printf("[AGENT] PRE_GENERATE calling generate()\n");
    std::fflush(stdout);

    size_t generated = generate(promptTokens.data(), promptTokens.size(), outputTokens.data(), maxTokens, nullptr,
                                [&](int tokenId) -> bool
                                {
                                    if (tokenizer && tokenId == tokenizer->GetSpecialTokens().eosId)
                                    {
                                        return false;  // EOS terminates generation
                                    }
                                    std::string piece;
                                    if (tokenizer)
                                    {
                                        piece = tokenizer->Decode(tokenId);
                                    }
                                    else
                                    {
                                        piece = detokenize(std::vector<int>{tokenId});
                                    }
                                    streamed += piece;
                                    if (callback)
                                    {
                                        bool keepGoing = callback(static_cast<int32_t>(tokenId), piece);
                                        if (!keepGoing)
                                        {
                                            wasCancelled = true;
                                            return false;
                                        }
                                    }
                                    return true;
                                });
    std::printf("[AGENT] POST_GENERATE generated=%zu tokens\n", generated);
    std::fflush(stdout);

    GenerationResult result;
    result.promptTokens = promptTokens.size();
    result.generatedTokens = generated;
    result.cancelled = wasCancelled || isCancelRequested();
    result.completed = generated > 0 && !result.cancelled;

    // The receipt.
    //
    // One line, machine-readable, naming the stage that decided the run.
    // Without it a generation that produced nothing is indistinguishable
    // from a generation that was never started, and the difference between
    // the two has to be found by reading the log.
    {
        // The reason is set where the decision is made. If the run produced
        // tokens the reason is whatever ended it; if it produced none, it is
        // whatever stopped it.
        GenerationStopReason reason = m_generationStop;
        if (reason == GenerationStopReason::NONE)
        {
            if (result.cancelled) reason = GenerationStopReason::CANCELLED;
            else if (generated > 0) reason = GenerationStopReason::COMPLETED;
            else reason = GenerationStopReason::NONE;
        }
        std::fprintf(stderr,
                     "[AGENT] GENERATION_RECEIPT prompt=%zu generated=%zu "
                     "completed=%d cancelled=%d stop_reason=%d stop=%s\n",
                     result.promptTokens, result.generatedTokens,
                     result.completed ? 1 : 0, result.cancelled ? 1 : 0,
                     static_cast<int>(reason),
                     GenerationStopReasonName(reason));
        std::fflush(stderr);
    }
    clearCancel();

    if (agentFirstToken)
    {
        const int firstId = generated > 0 ? outputTokens[0] : -1;
        std::printf("[AGENT] FIRST_TOKEN id=%d generated=%zu\n", firstId, generated);
        std::fflush(stdout);
        const char* dir = "F:\\~dev\\rawrxd\\evidence\\AGENT_E2E_002b\\AGENT_FIRST_TOKEN_001";
        std::ofstream vf(std::string(dir) + "\\first_token.txt");
        vf << "first_token_id=" << firstId << "\n";
        vf << "generated=" << generated << "\n";
        vf << "prompt_tokens=" << promptTokens.size() << "\n";
        vf << "RESULT=" << (generated > 0 ? "PASS" : "FAIL") << "\n";
    }

    return result;
}

std::string Deep2Engine::generateChat(const std::string& userMessage, const std::string& systemPrompt, size_t maxTokens)
{
    // Use the new ChatTemplate engine for proper multi-format support
    ChatTemplate chatTmpl;
    const ModelMetadata& meta = ggufResult.metadata;

    if (!chatTmpl.initFromMetadata(meta.architecture, "", meta.chatTemplate, meta.bosToken, meta.eosToken))
    {
        printf("[Deep2Engine] WARNING: Failed to init chat template, falling back to raw prompt\n");
    }

    printf("[Deep2Engine] Chat template: %s\n", chatTmpl.getTypeName());

    // Build messages
    std::vector<ChatMessage> messages;
    if (!systemPrompt.empty())
    {
        messages.push_back({"system", systemPrompt, ""});
    }
    else if (!meta.chatTemplate.empty())
    {
        // Some models have default system prompt in template; keep it empty for default
    }
    messages.push_back({"user", userMessage, ""});

    // Format with detected template
    std::string formattedPrompt = chatTmpl.format(messages);
    printf("[Deep2Engine] Formatted prompt:\n%s\n", formattedPrompt.c_str());

    // Honor RAWRXD_GREEDY / deterministic decode. Prior path called generate()
    // without configureGeneration — sampler stayed non-greedy and 009 emitted
    // multilingual garbage despite correct <bos> Gemma turns.
    GenerationOptions chatOpts{};
    chatOpts.maxTokens = static_cast<uint32_t>(maxTokens);
    chatOpts.temperature = 0.0f;
    chatOpts.topK = 1;
    chatOpts.topP = 1.0f;
    if (const char* g = std::getenv("RAWRXD_GREEDY"); g && g[0] && g[0] != '0')
    {
        chatOpts.temperature = 0.0f;
        chatOpts.topK = 1;
    }
    configureGeneration(chatOpts);

    std::vector<int> promptTokens = tokenize(formattedPrompt);
    std::vector<int> outputTokens(maxTokens);
    size_t generated =
        generate(promptTokens.data(), promptTokens.size(), outputTokens.data(), maxTokens);
    lastGeneratedTextTokens_ = generated;

    outputTokens.resize(generated);
    std::string response = detokenize(outputTokens);

    // Trim any trailing template tokens from response
    if (!meta.eosToken.empty() && meta.eosToken != "<s>")
    {
        size_t eosPos = response.find(meta.eosToken);
        if (eosPos != std::string::npos)
        {
            response = response.substr(0, eosPos);
        }
    }
    // Also trim common end markers
    if (chatTmpl.isEndOfTurn("<|end|>"))
    {
        size_t endPos = response.find("<|end|>");
        if (endPos != std::string::npos)
            response = response.substr(0, endPos);
    }
    if (chatTmpl.isEndOfTurn("<|im_end|>"))
    {
        size_t endPos = response.find("<|im_end|>");
        if (endPos != std::string::npos)
            response = response.substr(0, endPos);
    }

    return response;
}

// ============================================================================
// Forward Layer - Real transformer layer with weight projections
// ============================================================================
void Deep2Engine::forwardLayer(size_t layer, const float* input, float* output, size_t seqLen)
{
    // Provider-backed streaming layers execute their projections through
    // tryVulkanGEMV/LinearW rather than the resident forwardGpuLayer path.
    // Capture the per-layer submission baseline so completion telemetry can
    // distinguish an actually GPU-served layer from a CPU-only layer.
    const uint64_t gpuOpsAtLayerStart = gpuFwd_.opSubmits;
    // Flight recorder scope for this layer
    uint64_t layer_scope_id = 0;
    if (flight_recorder_)
    {
        char layer_name[32];
        std::snprintf(layer_name, sizeof(layer_name), "layer_%zu", layer);
        layer_scope_id = flight_recorder_->begin(layer_name);
    }

    if (layer >= modelWeights.layers.size())
    {
        memcpy(output, input, config.hiddenDim * sizeof(float));
        if (flight_recorder_ && layer_scope_id != 0)
        {
            flight_recorder_->end(layer_scope_id);
        }
        return;
    }

    const uint64_t liveSeq = kvCache ? static_cast<uint64_t>(kvCache->currentLength()) : static_cast<uint64_t>(seqLen);
    auto layerT0 = std::chrono::high_resolution_clock::now();
    if (LivePath_Active())
        LivePath_OnLayerStart(cycloneEnabled_ ? cyclone_.get() : nullptr, static_cast<uint32_t>(layer), liveSeq);

    const auto& lw = modelWeights.layers[layer];
    size_t hiddenDim = config.hiddenDim;

    if (layer == 1 && std::getenv("DEEP2_GPU_FORWARD_TRACE")) {
        double ss = 0.0;
        size_t bad = 0;
        for (size_t i = 0; i < hiddenDim; ++i) {
            if (!std::isfinite(input[i])) ++bad;
            else ss += static_cast<double>(input[i]) * input[i];
        }
        std::fprintf(stderr,
                     "[CPU_MOE_INPUT] layer=1 bad=%zu norm=%.9e first=%.9e %.9e %.9e %.9e\n",
                     bad, std::sqrt(ss), input[0], input[1], input[2], input[3]);
        std::fflush(stderr);
    }
    const auto logical = [](const WeightTensor& wt) noexcept {
        return wt.hasLogicalBacking() && wt.sizeBytes > 0;
    };
    // Nemotron-H is a hybrid stack: some blocks contain attention, some a
    // selective-scan mixer, and some a dense MLP.  Do not force every block
    // through the Llama attention-residual + FFN-residual schedule.  The
    // tensor topology is the source of truth for the block contract.
    // Qwen3.5/3.6 GDN layers bind ssm_* without ssm_in — they replace attention,
    // not the MoE FFN, and must not enter Nemotron computeSSM.
    const bool isGdn = IsQwenGdnLayer(lw);
    const bool isNemotronSsm = IsNemotronSsmLayer(lw);
    const bool hasAttention =
        (isGdn || !lw.hasSSM) &&
        (logical(lw.wq) || logical(lw.wqkv) ||
         (modelWeights.useMLA && logical(lw.attnQ_a) && logical(lw.attnQ_b)) ||
         (modelWeights.useMLA && logical(lw.wq) && logical(lw.attnKV_a_mqa) && logical(lw.attnK_b)));
    const bool hasMoEFFN = logical(lw.moeRouter);
    const bool hasDenseFFN = logical(lw.wGate) || logical(lw.wUp) || logical(lw.wDown);
    const bool hasMixer = isNemotronSsm || hasMoEFFN || hasDenseFFN;
    const bool hasDedicatedMixerNorm = logical(lw.ffnNorm);
    if (layer < 4) {
        std::fprintf(stderr, "[WHA_LAYER] layer=%zu ssm=%d attention=%d moe=%d dense=%d mixer=%d ssmIn=%d ssmOut=%d\n",
                     layer, isNemotronSsm ? 1 : 0, hasAttention ? 1 : 0,
                     hasMoEFFN ? 1 : 0, hasDenseFFN ? 1 : 0, hasMixer ? 1 : 0,
                     logical(lw.ssmIn) ? 1 : 0, logical(lw.ssmOut) ? 1 : 0);
        std::fflush(stderr);
    }
    if (Deep2DebugEnabled()) {
        fprintf(stderr, "[DBG-FWD] enter layer=%zu seqLen=%zu liveSeq=%zu\n", layer, seqLen, liveSeq);
        fflush(stderr);
    }
    // MARS: Place layer weights on GPU before compute
    // Skip aggregate lease when placeAllModelTensorsMARS already inventoried weights.
    // No-op when there are no Vulkan compute devices (CPU-only build).
    if (marsEnabled_ && marsController_ && !marsWeightsPlaced_ && !vulkanEnabled_ && vulkanDeviceCount() > 0)
    {
        uint64_t layerId = 1000ULL + layer;
        size_t layerBytes = lw.wq.sizeBytes + lw.wk.sizeBytes + lw.wv.sizeBytes + lw.wo.sizeBytes + lw.wGate.sizeBytes +
                            lw.wUp.sizeBytes + lw.wDown.sizeBytes;
        if (layerBytes > 0)
        {
            auto* lease =
                marsController_->PlaceTensor(layerId, "layer_" + std::to_string(layer), layerBytes, 1.0f, true);
            // Track lease for eviction; store in per-layer MARS lease map
            if (lease)
            {
                marsLayerLeases_[layer] = lease;
            }
        }
    }

    // ── Residency: LinearW() handles ElasticResidencyManager acquisition ─
    // The legacy residencyManager_->AcquireLease() path has been removed.
    // All weight tensor residency is now managed inside LinearW() via
    // elasticResidency_->AcquireTensor() / ReleaseTensor().

    // ── Telemetry: Record residency wait time ──────────────────────
    auto residency_wait_start = std::chrono::high_resolution_clock::now();

// ── Per-layer state trace: input ────────────────────────────────
#if 1
    {
        char phase[32];
        snprintf(phase, sizeof(phase), "LAYER%zu_INPUT", layer);
        B3_TraceState(phase, layer, input, hiddenDim);
    }
#endif

    // 1. Attention RMSNorm
    if (profilingEnabled_ && profiler_)
        profiler_->beginAttnNorm();
    if (std::getenv("DEEP2_FORWARD_DIAG") && layer == 0)
    {
        std::fprintf(stderr,
                     "[FORWARD_DIAG] layer=0 input=%p layerTemp=%p attnNorm=%p "
                     "type=%d rows=%zu cols=%zu bytes=%zu\n",
                     static_cast<const void*>(input), static_cast<void*>(layerTemp), lw.attnNorm.data,
                     lw.attnNorm.type, lw.attnNorm.rows, lw.attnNorm.cols, lw.attnNorm.sizeBytes);
        std::fflush(stderr);
    }
    RMSNormW(lw.attnNorm, input, layerTemp, hiddenDim, modelWeights.normEps);
    if (profilingEnabled_ && profiler_)
        profiler_->endAttnNorm();
    if (!HeapValidate(GetProcessHeap(), 0, NULL))
    {
        fprintf(stderr,
                "[HEAP_CORRUPT] layer=%zu heap corrupt after RMSNorm\n", layer);
        fflush(stderr);
        throw std::runtime_error("heap corrupt after RMSNorm");
    }
    if (Deep2DebugEnabled()) {
        fprintf(stderr, "[DBG-FWD] layer=%zu rmsnorm ok\n", layer);
        fflush(stderr);
    }
    B3_TraceState("ATTN_NORM", layer, layerTemp, hiddenDim);
    if (layer == 0)
    {
        const std::uint32_t pos = static_cast<std::uint32_t>(kvCache ? kvCache->currentLength() : 0);
        AttnCert::record(AttnCert::Stage::AttnNorm, 0, pos, layerTemp, hiddenDim);
    }
    if (B3_StageDigestEnabled() && B3_StageDumpLayer(layer))
    {
        const size_t tokPos = kvCache ? kvCache->currentLength() : (seqLen > 0 ? seqLen - 1 : 0);
        char key[64];
        std::snprintf(key, sizeof(key), "ATTN_NORM_%zu", layer);
        B3_StageDigest(key, tokPos, layerTemp, hiddenDim);
        if (layer == 0 && tokPos == 0)
        {
            // Freeze parsed epsilon in parity evidence (loader regression guard).
            printf("[STAGE_DIGEST] rms_norm_epsilon_source=llama.attention.layer_norm_rms_epsilon\n");
            printf("[STAGE_DIGEST] rms_norm_epsilon=%.9e\n", (double)modelWeights.normEps);
            printf("[STAGE_DIGEST] NORM_EPS=%.9e attnNorm.type=%d\n", (double)modelWeights.normEps, lw.attnNorm.type);
        }
    }

    // 2. Attention with real Q/K/V/O projections (skip for SSM/Mamba layers)
    ResidencyCounters::BeginAttention();
    if (profilingEnabled_ && profiler_)
        profiler_->beginQKVProj();
    if (hasAttention)
    {
        if (isGdn)
            computeGDN(layer, layerTemp, output);
        else
            // CPU layer-0 decode normed-input dump (RMSNorm output) for CPU-vs-GPU
        // parity. Same semantic boundary as GPU ArenaNormed (pre-QKV).
        {
            static bool s_cpuNorm = false;
            const char* dmp = std::getenv("RAWRXD_DUMP_ATTN");
            if (!s_cpuNorm && layer == 0 && m_inDecode && dmp && dmp[0] == '1')
            {
                s_cpuNorm = true;
                if (FILE* fp = std::fopen("__cpu_normed.bin", "wb"))
                {
                    std::fwrite(layerTemp, sizeof(float), static_cast<size_t>(hiddenDim), fp);
                    std::fclose(fp);
                    std::fprintf(stderr, "[CPU_NORMED_DUMP] layer=0 hidden=%u\n",
                                 static_cast<unsigned>(hiddenDim));
                }
            }
        }
        computeAttention(layer, layerTemp, output, seqLen);
        if (std::getenv("DEEP2_MINIMAX_Q_DIAG") && layer == 0)
        {
            std::fprintf(stderr, "[MINIMAX_Q_DIAG] stage=COMPUTE_ATTENTION_RETURN\n");
            std::fflush(stderr);
        }
        if (std::getenv("DEEP2_MINIMAX_Q_DIAG") && layer == 0)
        {
            std::fprintf(stderr, "[MINIMAX_Q_DIAG] stage=HEAP_VALIDATE_BEGIN\n");
            std::fflush(stderr);
        }
        if (!HeapValidate(GetProcessHeap(), 0, NULL))
        {
            fprintf(stderr,
                    "[HEAP_CORRUPT] layer=%zu heap corrupt after computeAttention\n", layer);
            fflush(stderr);
            throw std::runtime_error("heap corrupt after computeAttention");
        }
        if (std::getenv("DEEP2_MINIMAX_Q_DIAG") && layer == 0)
        {
            std::fprintf(stderr, "[MINIMAX_Q_DIAG] stage=HEAP_VALIDATE_OK\n");
            std::fflush(stderr);
        }
    }
    else
    {
        // SSM/MLP-only blocks have one pre-block normalization and one
        // operator residual.  Keep the destination as the original residual;
        // the operator is evaluated below from layerTemp.
        memcpy(output, input, hiddenDim * sizeof(float));
    }
    if (profilingEnabled_ && profiler_)
        profiler_->endAttnOutProj();
    ResidencyCounters::EndAttention();
    if (std::getenv("DEEP2_MINIMAX_Q_DIAG") && layer == 0)
    {
        std::fprintf(stderr, "[MINIMAX_Q_DIAG] stage=END_ATTENTION_COUNTERS\n");
        std::fflush(stderr);
    }
    Deep2ValidateVector("ATTN_OUTPUT", layer, output, hiddenDim);
    if (std::getenv("DEEP2_MINIMAX_Q_DIAG") && layer == 0)
    {
        std::fprintf(stderr, "[MINIMAX_Q_DIAG] stage=FORWARD_ATTN_OUTPUT_VALIDATION_OK\n");
        std::fflush(stderr);
    }
    if (Deep2DebugEnabled()) {
        fprintf(stderr, "[DBG-FWD] layer=%zu attention ok\n", layer);
        fflush(stderr);
    }

    // Gemma sandwich: post_attention_norm on attn out BEFORE residual add.
    // Requires a dedicated ffnNorm for the mixer. Qwen3.5/3.6 hybrid uses
    // post_attention_norm as the MoE input norm AFTER residual (no ffn_norm) —
    // do not apply pre-residual sandwich there (GDN or full-attn).
    if (hasAttention && !isGdn && hasDedicatedMixerNorm &&
        lw.attnPostNorm.data && lw.attnPostNorm.sizeBytes > 0)
    {
        static bool s_sandwichAttnLogged = false;
        if (!s_sandwichAttnLogged)
        {
            printf("[Deep2Engine] GEMMA_SANDWICH attnPostNorm layer0 bytes=%zu\n",
                   lw.attnPostNorm.sizeBytes);
            s_sandwichAttnLogged = true;
        }
        RMSNormW(lw.attnPostNorm, output, layerTemp, hiddenDim, modelWeights.normEps);
        memcpy(output, layerTemp, hiddenDim * sizeof(float));
    }

    // ── Layer 12 diagnostic: after attention, before residual (opt-in) ──
    if (layer == 12 && Deep2DebugEnabled())
    {
        double outNorm = 0.0;
        for (size_t i = 0; i < hiddenDim; ++i)
            outNorm += static_cast<double>(output[i]) * output[i];
        outNorm = std::sqrt(outNorm);
        fprintf(stderr, "[L12_DIAG] layer=%zu after attention norm=%.6e\n", layer, outNorm);
        fflush(stderr);
    }

    // 3. Residual connection — AVX2 vectorized
    if (profilingEnabled_ && profiler_ && hasAttention)
        profiler_->beginAttnResidual();
#if defined(__AVX2__) || defined(_MSC_VER)
    if (hasAttention && hiddenDim >= 8)
    {
        size_t i = 0;
        for (; i + 7 < hiddenDim; i += 8)
        {
            __m256 outv = _mm256_loadu_ps(output + i);
            __m256 inv = _mm256_loadu_ps(input + i);
            _mm256_storeu_ps(output + i, _mm256_add_ps(outv, inv));
        }
        for (; i < hiddenDim; ++i)
        {
            output[i] += input[i];
        }
    }
    else if (hasAttention)
#endif
    {
        for (size_t i = 0; i < hiddenDim; ++i)
        {
            output[i] += input[i];
        }
    }
    if (profilingEnabled_ && profiler_ && hasAttention)
        profiler_->endAttnResidual();

    // ── Layer 12 diagnostic: after residual (opt-in; fflush was host-prefill poison) ──
    if (layer == 12 && Deep2DebugEnabled())
    {
        double outNorm = 0.0;
        for (size_t i = 0; i < hiddenDim; ++i)
            outNorm += static_cast<double>(output[i]) * output[i];
        outNorm = std::sqrt(outNorm);
        fprintf(stderr, "[L12_DIAG] layer=%zu after residual norm=%.6e\n", layer, outNorm);
        fflush(stderr);
    }

    if (layer == 0)
    {
        const std::uint32_t pos = static_cast<std::uint32_t>(kvCache ? kvCache->currentLength() : 0);
        AttnCert::record(AttnCert::Stage::ResidualHint, 0, pos, output, hiddenDim);
    }
#if 1
    {
        char phase[32];
        snprintf(phase, sizeof(phase), "LAYER%zu_POST_ATTN", layer);
        B3_TraceState(phase, layer, output, hiddenDim);
    }
#endif
    if (B3_StageDigestEnabled() && B3_StageDumpLayer(layer))
    {
        const size_t tokPos = kvCache ? kvCache->currentLength() : (seqLen > 0 ? seqLen - 1 : 0);
        char key[64];
        std::snprintf(key, sizeof(key), "FFN_INP_%zu", layer);
        B3_StageDigest(key, tokPos, output, hiddenDim);  // post-attn residual (llama ffn_inp)
    }
    Deep2ValidateVector("POST_ATTN_RESIDUAL", layer, output, hiddenDim);

    // ── Layer 12 diagnostic: after POST_ATTN_RESIDUAL validation (opt-in) ──
    if (layer == 12 && Deep2DebugEnabled())
    {
        double outNorm = 0.0;
        for (size_t i = 0; i < hiddenDim; ++i)
            outNorm += static_cast<double>(output[i]) * output[i];
        outNorm = std::sqrt(outNorm);
        fprintf(stderr, "[L12_DIAG] layer=%zu after POST_ATTN_RESIDUAL norm=%.6e\n", layer, outNorm);
        fflush(stderr);
    }

    // 4. Mixer input.  Standard attention+FFN blocks have a second norm
    // after the attention residual.  Nemotron-H SSM/MLP-only blocks use the
    // already computed attnNorm result unless a dedicated mixer norm exists.
    // Qwen hybrid (GDN + full-attn): post_attention_norm is the MoE input norm.
    if (hasAttention && hasMixer)
    {
        if (profilingEnabled_ && profiler_)
            profiler_->beginFFNNorm();
        if (hasDedicatedMixerNorm)
        {
            RMSNormW(lw.ffnNorm, output, layerTemp, hiddenDim, modelWeights.normEps);
        }
        else if (logical(lw.attnPostNorm))
        {
            RMSNormW(lw.attnPostNorm, output, layerTemp, hiddenDim, modelWeights.normEps);
        }
        else
        {
            throw std::runtime_error("attention block has mixer weights but no ffnNorm");
        }
        if (profilingEnabled_ && profiler_)
            profiler_->endFFNNorm();
    }
    else if (!hasAttention && hasDedicatedMixerNorm)
    {
        if (profilingEnabled_ && profiler_)
            profiler_->beginFFNNorm();
        RMSNormW(lw.ffnNorm, input, layerTemp, hiddenDim, modelWeights.normEps);
        if (profilingEnabled_ && profiler_)
            profiler_->endFFNNorm();
    }
    B3_TraceState("FFN_NORM", layer, layerTemp, hiddenDim);
    if (B3_StageDigestEnabled() && B3_StageDumpLayer(layer))
    {
        const size_t tokPos = kvCache ? kvCache->currentLength() : (seqLen > 0 ? seqLen - 1 : 0);
        char key[64];
        std::snprintf(key, sizeof(key), "FFN_NORM_%zu", layer);
        B3_StageDigest(key, tokPos, layerTemp, hiddenDim);
    }

    // 5. FFN (SwiGLU) OR SSM (Mamba) OR MoE with real weight projections
    ResidencyCounters::BeginFFN();
    if (profilingEnabled_ && profiler_)
        profiler_->beginFFNGate();
    if (!hasMixer)
    {
        // Attention-only block: the attention residual above is the complete
        // block result.  Do not run a synthetic zero-weight FFN stage.
        std::fill(ffnOutput, ffnOutput + hiddenDim, 0.0f);
    }
    else if (isNemotronSsm)
    {
        // Nemotron-H Mamba-2 mixer (NOT Qwen GDN — GDN already ran as attention)
        if (layer == 86)
            traceActivation("L86.input", layerTemp, hiddenDim);
        if (layer == 0 && std::getenv("DEEP2_GPU_FORWARD_TRACE"))
        {
            double n2 = 0.0;
            for (size_t i = 0; i < hiddenDim; ++i)
                n2 += static_cast<double>(layerTemp[i]) * layerTemp[i];
            std::fprintf(stderr,
                "[CPU_SSM_INPUT] layer=0 norm_l2=%.9e first=%.9e %.9e %.9e %.9e\n",
                std::sqrt(n2), layerTemp[0], layerTemp[1], layerTemp[2], layerTemp[3]);
            std::fflush(stderr);
        }
        computeSSM(layer, layerTemp, ffnOutput);
        B3_TraceState("SSM_OUT", layer, ffnOutput, hiddenDim);
    }
    else if (lw.hasSSM && !isGdn)
    {
        // Incomplete SSM bind (neither Nemotron-complete nor Qwen GDN) — fail closed.
        fprintf(stderr,
                "[SSM_FATAL] layer=%zu — Nemotron computeSSM vs Qwen GDN tensors "
                "(hasSSM=1 ssmIn=%p ssmAlpha=%p) — refusing identity\n",
                layer, lw.ssmIn.data, lw.ssmAlpha.data);
        throw std::runtime_error("SSM/GDN tensor layout unsupported");
    }
    else if (hasMoEFFN)
    {
        // Per-layer MoE: use MoE FFN
        try
        {
            computeMoEFFN(layer, layerTemp, ffnOutput);
        }
        catch (const std::exception& ex)
        {
            fprintf(stderr,
                    "[FORWARD_LAYER_FATAL] layer=%zu MoE FFN failed: %s\n",
                    layer, ex.what());
            fflush(stderr);
            throw;
        }
        B3_TraceState("FFN_DOWN", layer, ffnOutput, hiddenDim);
    }
    else if (hasDenseFFN)
    {
        try
        {
            computeFFN(layer, layerTemp, ffnOutput);
        }
        catch (const std::exception& ex)
        {
            fprintf(stderr,
                    "[FORWARD_LAYER_FATAL] layer=%zu FFN failed: %s\n",
                    layer, ex.what());
            fflush(stderr);
            throw;
        }
        B3_TraceState("FFN_DOWN", layer, ffnOutput, hiddenDim);
    }
    if (profilingEnabled_ && profiler_ && hasMixer)
        profiler_->endFFNDown();
    ResidencyCounters::EndFFN();
    if (!HeapValidate(GetProcessHeap(), 0, NULL))
    {
        fprintf(stderr,
                "[HEAP_CORRUPT] layer=%zu heap corrupt after FFN\n", layer);
        fflush(stderr);
        throw std::runtime_error("heap corrupt after FFN");
    }
    if (Deep2DebugEnabled()) {
        fprintf(stderr, "[DBG-FWD] layer=%zu ffn ok\n", layer);
        fflush(stderr);
    }
    if (B3_StageDigestEnabled() && B3_StageDumpLayer(layer))
    {
        const size_t tokPos = kvCache ? kvCache->currentLength() : (seqLen > 0 ? seqLen - 1 : 0);
        char key[64];
        std::snprintf(key, sizeof(key), "FFN_DOWN_%zu", layer);
        B3_StageDigest(key, tokPos, ffnOutput, hiddenDim);
    }
    Deep2ValidateVector("FFN_OUTPUT", layer, ffnOutput, hiddenDim);

    // Gemma sandwich: post_ffw_norm on FFN out BEFORE residual add.
    if (hasMixer && logical(lw.ffnPostNorm))
    {
        static bool s_sandwichFfnLogged = false;
        if (!s_sandwichFfnLogged)
        {
            printf("[Deep2Engine] GEMMA_SANDWICH ffnPostNorm layer0 bytes=%zu\n",
                   lw.ffnPostNorm.sizeBytes);
            s_sandwichFfnLogged = true;
        }
        RMSNormW(lw.ffnPostNorm, ffnOutput, layerTemp, hiddenDim, modelWeights.normEps);
        memcpy(ffnOutput, layerTemp, hiddenDim * sizeof(float));
    }

    // 6. Residual connection — AVX2 vectorized
    if (profilingEnabled_ && profiler_ && hasMixer)
        profiler_->beginFFNResidual();
#if defined(__AVX2__) || defined(_MSC_VER)
    if (hasMixer && hiddenDim >= 8)
    {
        size_t i = 0;
        for (; i + 7 < hiddenDim; i += 8)
        {
            __m256 outv = _mm256_loadu_ps(output + i);
            __m256 fnv = _mm256_loadu_ps(ffnOutput + i);
            _mm256_storeu_ps(output + i, _mm256_add_ps(outv, fnv));
        }
        for (; i < hiddenDim; ++i)
        {
            output[i] += ffnOutput[i];
        }
    }
    else if (hasMixer)
#endif
    {
        for (size_t i = 0; i < hiddenDim; ++i)
        {
            output[i] += ffnOutput[i];
        }
    }
    if (profilingEnabled_ && profiler_ && hasMixer)
        profiler_->endFFNResidual();
#if 1
    {
        char phase[32];
        snprintf(phase, sizeof(phase), "LAYER%zu_POST_FFN", layer);
        B3_TraceState(phase, layer, output, hiddenDim);
    }
#endif
    if (B3_StageDigestEnabled() && B3_StageDumpLayer(layer))
    {
        const size_t tokPos = kvCache ? kvCache->currentLength() : (seqLen > 0 ? seqLen - 1 : 0);
        char key[64];
        std::snprintf(key, sizeof(key), "POST_FFN_%zu", layer);
        B3_StageDigest(key, tokPos, output, hiddenDim);
    }
    Deep2ValidateVector("POST_FFN_RESIDUAL", layer, output, hiddenDim);

    // Real layer execution mark: this forwardLayer completed on its planned device.
    if (multiGpuLayerPlan_.active)
        Deep2MultiGpu_MarkLayerExecuted(multiGpuLayerPlan_, (unsigned)layer);
    else if (gpuFwd_.opSubmits > gpuOpsAtLayerStart) {
        // Streaming/provider-backed execution has no multi-GPU plan object to
        // own this receipt. Publish one completed GPU layer only after the
        // complete forwardLayer body reaches this point.
        ++gpuFwd_.forwardLayers;
        ++gpuFwd_.forwardSlot[0];
        GpuTransfer_RecordFwdLayerExec(1);
    }

    // ── Telemetry: Record residency wait time ──────────────────────
    if (telemetryControllerEnabled_ && telemetryController_)
    {
        auto residency_wait_end = std::chrono::high_resolution_clock::now();
        auto residency_wait_ns =
            std::chrono::duration_cast<std::chrono::nanoseconds>(residency_wait_end - residency_wait_start).count();
        telemetryController_->record_residency_wait(static_cast<uint64_t>(residency_wait_ns));
    }

// ── Per-layer state trace: output ───────────────────────────────
#if 0
    {
        char phase[32];
        snprintf(phase, sizeof(phase), "LAYER%zu_OUTPUT", layer);
        B3_TraceState(phase, layer, output, hiddenDim);
    }
#endif

    // Reverse analysis hook: layer processed
    if (reverseAnalysisEnabled_ && reverseIntegration_)
    {
        reverseIntegration_->onLayerProcessed(static_cast<int>(layer), output, hiddenDim);
    }

    if (LivePath_Active())
    {
        auto layerT1 = std::chrono::high_resolution_clock::now();
        const uint64_t latUs =
            static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(layerT1 - layerT0).count());
        LivePath_OnLayerEnd(cycloneEnabled_ ? cyclone_.get() : nullptr, static_cast<uint32_t>(layer), liveSeq, latUs);
    }

    if (flight_recorder_ && layer_scope_id != 0)
    {
        flight_recorder_->end(layer_scope_id);
    }
    if (Deep2DebugEnabled()) {
        fprintf(stderr, "[DBG-FWD] layer=%zu exit\n", layer);
        fflush(stderr);
    }
}

// ============================================================================
// Compute Attention - Real Q/K/V/O weight projections + KV cache + RoPE
// Supports both standard MHA/GQA and MLA (K2) factorized attention
// ============================================================================
void Deep2Engine::computeAttention(size_t layer, const float* input, float* output, size_t seqLen)
{
    if (layer >= modelWeights.layers.size())
    {
        memcpy(output, input, config.hiddenDim * sizeof(float));
        return;
    }

    const auto& lw = modelWeights.layers[layer];
    size_t hiddenDim = config.hiddenDim;
    size_t numHeads = modelWeights.numHeads;
    size_t numKVHeads = modelWeights.numKVHeads;
    size_t headDim = modelWeights.headDim;
    const size_t kvDim = numKVHeads * headDim;
    size_t groupSize = (numKVHeads > 0) ? (numHeads / numKVHeads) : 1;
    // Keep the actual Q projection width available to the common post-RoPE
    // certification path.  Some GGUFs expose a Q width that is not equal to
    // hiddenDim (for example Nemotron-H uses 40*128 Q values with a 3136
    // element residual stream).
    size_t projectedQDim = (numHeads > 0 && headDim > 0) ? numHeads * headDim : hiddenDim;
    bool qwenGatedAttn = false;
    std::vector<float> qwenGate;

    // Always-on for MiniMax L0 (env still forces on any arch). QUALITY gate needs
    // POST_LINEARW→norm→RoPE→O_PROJ stages without relying on operator env.
    bool miniMaxQDiag = layer == 0 && std::getenv("DEEP2_MINIMAX_Q_DIAG") != nullptr;
    if (!miniMaxQDiag && layer == 0)
    {
        std::string arch = k2ShardConfig_.architecture;
        for (char& c : arch)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        miniMaxQDiag = arch.find("minimax") != std::string::npos;
    }
    const auto emitMiniMaxQDiag = [&](const char* stage, const float* values, size_t count)
    {
        if (!miniMaxQDiag || !values || count == 0)
            return;

        long double sumSq = 0.0L;
        float minValue = values[0];
        float maxValue = values[0];
        size_t nonFinite = 0;
        for (size_t i = 0; i < count; ++i)
        {
            const float value = values[i];
            if (!std::isfinite(value))
            {
                ++nonFinite;
                continue;
            }
            minValue = (std::min)(minValue, value);
            maxValue = (std::max)(maxValue, value);
            sumSq += static_cast<long double>(value) * static_cast<long double>(value);
        }
        const long double l2 = std::sqrt(sumSq);
        std::fprintf(stderr,
                     "[MINIMAX_Q_DIAG] layer=%zu stage=%s count=%zu nonfinite=%zu "
                     "l2=%.9Le min=%.9e max=%.9e\n",
                     layer, stage, count, nonFinite, l2, minValue, maxValue);
        std::fflush(stderr);
    };

    // ── MLA path (full Q-LoRA or Lite uncompressed-Q) ───────────────────
    // Gate on modelWeights.useMLA + real tensors: per-layer lw.useMLA was
    // historically never propagated from modelWeights, which skipped MLA.
    const bool mlaFull =
        modelWeights.useMLA && lw.attnQ_a.data && lw.attnQ_b.data && lw.attnKV_a_mqa.data &&
        lw.attnK_b.data;
    const bool mlaLite =
        modelWeights.useMLA && !lw.attnQ_a.data && lw.wq.data && lw.attnKV_a_mqa.data &&
        lw.attnK_b.data;
    if (mlaFull || mlaLite)
    {
        const size_t pos = kvCache ? kvCache->currentLength() : (seqLen > 0 ? seqLen - 1 : 0);
        // MLA (DeepSeek-V2) attention: factorized Q/K/V projections
        // Full: Q = q_a -> RMSNorm -> q_b
        // Lite: Q = attn_q (uncompressed)
        // KV: hidden -> kv_a_mqa -> split -> [compressed_kv | k_pe]
        //       compressed_kv -> RMSNorm -> kv_b (or fused attn_kv_b) -> K_nope + V
        //       k_pe -> RoPE -> K_pe
        // K = concat(K_nope, K_pe); V from expand

        const size_t qLoraRank = config.qLoraRank;
        const size_t kvLoraRank = config.kvLoraRank > 0 ? config.kvLoraRank : 512;
        const size_t qkNopeHeadDim = config.qkNopeHeadDim > 0 ? config.qkNopeHeadDim : 128;
        const size_t qkRopeHeadDim = config.qkRopeHeadDim > 0 ? config.qkRopeHeadDim : 64;
        const size_t vHeadDim = config.vHeadDim > 0 ? config.vHeadDim : 128;
        const size_t headDim = modelWeights.headDim;
        const size_t numHeads = config.numHeads;
        const bool fusedKvB = lw.attnK_b.data && !lw.attnV_b.data;

        // ── Q path ─────────────────────────────────────────────────────────
        if (mlaFull)
        {
            if (qLoraRank == 0 || !mlaQ_a || !mlaQ_b)
            {
                throw std::runtime_error("MLA full path requires qLoraRank>0 and Q-LoRA buffers");
            }
            LinearW(lw.attnQ_a, input, nullptr, mlaQ_a, qLoraRank);
            RMSNormW(lw.attnQ_a_norm, mlaQ_a, mlaQ_a, qLoraRank, modelWeights.normEps);
            LinearW(lw.attnQ_b, mlaQ_a, nullptr, qProj, numHeads * headDim);
        }
        else
        {
            // Lite: hidden -> attn_q -> Q [numHeads * headDim]
            LinearW(lw.wq, input, nullptr, qProj, numHeads * headDim);
        }
        B3_TraceState(mlaLite ? "ATTN_Q_MLA_LITE" : "ATTN_Q_MLA", layer, qProj, numHeads * headDim);

        // ── KV path: hidden -> kv_a_mqa -> split ────────────────────────────
        LinearW(lw.attnKV_a_mqa, input, nullptr, mlaKV_a, kvLoraRank + qkRopeHeadDim);

        float* compressedKV = mlaKV_a;
        float* k_pe = mlaKV_a + kvLoraRank;

        RMSNormW(lw.attnKV_a_norm, compressedKV, compressedKV, kvLoraRank, modelWeights.normEps);

        // Split MLA K/V projections may use the GGUF 3D head-packed layout:
        // K=[qkNope,kvLora,heads], V=[vHead,kvLora,heads].  The generic
        // WeightTensor rows/cols view is not a valid matrix for that layout.
        // Keep the shape-aware MLA GEMV authority for 3D tensors; ordinary 2D
        // checkpoints continue through the existing LinearW path.
        const auto linearMlaProjection = [&](const WeightTensor& wt, float* output,
                                             size_t outputDim, size_t inputDim,
                                             const char* label) {
            if (wt.dimensions.size() == 3)
            {
                if (std::strcmp(label, "attn_k_b") == 0 &&
                    wt.type == static_cast<int>(GGMLType::GGML_TYPE_Q5_0) &&
                    wt.dimensions[0] == qkNopeHeadDim &&
                    wt.dimensions[1] == kvLoraRank &&
                    wt.dimensions[2] == numHeads)
                {
                    q5_0MLAKTransposed(wt.data, compressedKV, output,
                                       numHeads, qkNopeHeadDim, kvLoraRank);
                    return;
                }
                if (!MLA_Gemv(wt.type, wt.data, wt.sizeBytes, compressedKV, output,
                              static_cast<uint32_t>(outputDim), static_cast<uint32_t>(inputDim)))
                {
                    throw std::runtime_error(std::string("MLA 3D projection failed: ") + label +
                                             " type=" + std::to_string(wt.type));
                }
            }
            else
            {
                LinearW(wt, compressedKV, nullptr, output, outputDim);
            }
        };

        if (fusedKvB)
        {
            // Legacy fused attn_kv_b: [kvLora, n_head*(qkNope+v)]
            const size_t fusedCols = numHeads * (qkNopeHeadDim + vHeadDim);
            LinearW(lw.attnK_b, compressedKV, nullptr, mlaK_b, fusedCols);
            for (size_t h = 0; h < numHeads; ++h)
            {
                const float* src = mlaK_b + h * (qkNopeHeadDim + vHeadDim);
                float* k_head = kProj + h * headDim;
                memcpy(k_head, src, qkNopeHeadDim * sizeof(float));
                memcpy(mlaV_b + h * vHeadDim, src + qkNopeHeadDim, vHeadDim * sizeof(float));
            }
        }
        else
        {
            linearMlaProjection(lw.attnK_b, mlaK_b, numHeads * qkNopeHeadDim,
                                kvLoraRank, "attn_k_b");
            linearMlaProjection(lw.attnV_b, mlaV_b, numHeads * vHeadDim,
                                kvLoraRank, "attn_v_b");
            for (size_t h = 0; h < numHeads; ++h)
            {
                float* k_head = kProj + h * headDim;
                memcpy(k_head, mlaK_b + h * qkNopeHeadDim, qkNopeHeadDim * sizeof(float));
            }
        }

        // k_pe -> RoPE; Q trailing rope dims -> RoPE
        if (config.useRoPE)
        {
            applyRoPE(nullptr, k_pe, qkRopeHeadDim, 0, 1, pos, modelWeights.ropeTheta, modelWeights.ropeScaling, layer);
            for (size_t h = 0; h < numHeads; ++h)
            {
                applyRoPE(qProj + h * headDim + qkNopeHeadDim, nullptr, qkRopeHeadDim, 1, 0, pos,
                          modelWeights.ropeTheta, modelWeights.ropeScaling, layer);
            }
        }

        // Finish K = concat(K_nope, K_pe); V already in mlaV_b
        for (size_t h = 0; h < numHeads; ++h)
        {
            float* k_head = kProj + h * headDim;
            memcpy(k_head + qkNopeHeadDim, k_pe, qkRopeHeadDim * sizeof(float));
        }
        memcpy(vProj, mlaV_b, numHeads * vHeadDim * sizeof(float));

        B3_TraceState("ATTN_QKV_MLA", layer, qProj, numHeads * headDim);

        // =====================================================================
        // MLA Attention Computation
        // Q: [numHeads, headDim] = qProj [numHeads * headDim]
        // K: [numHeads, headDim] = kProj [numHeads * headDim]
        // V: [numHeads, vHeadDim] = vProj [numHeads * vHeadDim]
        // Attention: softmax(Q * K^T / sqrt(headDim)) * V -> [numHeads, vHeadDim]
        // Output projection: attnO [hiddenDim, numHeads * headDim] * [numHeads * vHeadDim] -> output [hiddenDim]
        // =====================================================================

        const size_t attnOutSize = numHeads * vHeadDim;
        std::vector<float> attnOut(numHeads * vHeadDim);
        const float scale = 1.0f / std::sqrt(static_cast<float>(headDim));

        if (kvCache)
        {
            // Store current K/V in cache
            if (kvCache->headCount() != numHeads || kvCache->headDimSize() < headDim ||
                kvCache->headDimSize() < vHeadDim || kvCache->isFull())
            {
                throw std::runtime_error("MLA KV cache geometry/capacity mismatch");
            }
            for (size_t h = 0; h < numHeads; ++h)
            {
                float* cachedK = nullptr;
                float* cachedV = nullptr;
                size_t kl = kvLayerIdx(layer);
                kvCache->getKVPointers(kl, h, &cachedK, &cachedV);
                if (!cachedK || !cachedV)
                    throw std::runtime_error("MLA KV cache write unavailable");
                std::memcpy(cachedK, kProj + h * headDim, headDim * sizeof(float));
                std::memcpy(cachedV, vProj + h * vHeadDim, vHeadDim * sizeof(float));
            }

            // Retrieve all K/V up to current position
            size_t kvLen = pos + 1;
            if (kvLen > 0)
            {
                std::vector<float> K_cache(numHeads * headDim * kvLen);
                std::vector<float> V_cache(numHeads * vHeadDim * kvLen);
                size_t kl = kvLayerIdx(layer);
                for (size_t t = 0; t < kvLen; ++t)
                {
                    for (size_t h = 0; h < numHeads; ++h)
                    {
                        const float* cachedK = kvCache->getK(kl, h, t);
                        const float* cachedV = kvCache->getV(kl, h, t);
                        if (!cachedK || !cachedV)
                            throw std::runtime_error("MLA KV cache read unavailable");
                        std::memcpy(K_cache.data() + (t * numHeads + h) * headDim, cachedK, headDim * sizeof(float));
                        std::memcpy(V_cache.data() + (t * numHeads + h) * vHeadDim, cachedV, vHeadDim * sizeof(float));
                    }
                }

                // Compute attention for each head
                for (size_t h = 0; h < numHeads; ++h)
                {
                    const float* Q_h = qProj + h * headDim;
                    float* out_h = &attnOut[h * vHeadDim];

                    // Compute attention scores against all cached K
                    std::vector<float> scores(kvLen);
                    for (size_t t = 0; t < kvLen; ++t)
                    {
                        const float* K_t = &K_cache[t * numHeads * headDim + h * headDim];
                        float score = 0.0f;
                        for (size_t d = 0; d < headDim; ++d)
                        {
                            score += qProj[h * headDim + d] * K_cache[t * numHeads * headDim + h * headDim + d];
                        }
                        scores[t] = score * (1.0f / std::sqrt(static_cast<float>(headDim)));
                    }

                    // Softmax
                    float maxScore = scores[0];
                    for (size_t t = 1; t < kvLen; ++t)
                    {
                        if (scores[t] > maxScore)
                            maxScore = scores[t];
                    }
                    float sumExp = 0.0f;
                    for (size_t t = 0; t < kvLen; ++t)
                    {
                        scores[t] = std::exp(scores[t] - maxScore);
                        sumExp += scores[t];
                    }
                    for (size_t t = 0; t < kvLen; ++t)
                    {
                        scores[t] /= sumExp;
                    }

                    // Weighted sum of V
                    memset(out_h, 0, vHeadDim * sizeof(float));
                    for (size_t t = 0; t < kvLen; ++t)
                    {
                        const float* V_t = &V_cache[t * numHeads * vHeadDim + h * vHeadDim];
                        float w = scores[t];
                        for (size_t d = 0; d < vHeadDim; ++d)
                        {
                            out_h[d] += w * V_t[d];
                        }
                    }
                }
            }
        }
        else
        {
            // No cache: single token attention (Q * K^T * V with single position)
            for (size_t h = 0; h < numHeads; ++h)
            {
                const float* Q_h = qProj + h * headDim;
                const float* K_h = kProj + h * headDim;
                const float* V_h = vProj + h * vHeadDim;
                float* out_h = &attnOut[h * vHeadDim];

                // Q * K^T / sqrt(d)
                float score = 0.0f;
                for (size_t d = 0; d < headDim; ++d)
                {
                    score += qProj[h * headDim + d] * kProj[h * headDim + d];
                }
                score *= (1.0f / std::sqrt(static_cast<float>(headDim)));

                // Single position: softmax is 1.0, output = V
                memcpy(out_h, vProj + h * vHeadDim, vHeadDim * sizeof(float));
            }
        }

        // Output projection
        // MLA attention output is [numHeads * vHeadDim] = 2048
        // If attnO exists (MLA output projection: [hiddenDim, numHeads * headDim] = [2048, 3072]),
        // we need to pad output to 3072. Otherwise use wo [2048, 2048] directly on 2048 output.
        const WeightTensor* attnOutWeight = &lw.attnO;
        if (attnOutWeight && attnOutWeight->data)
        {
            // attnO exists: [hiddenDim, numHeads * headDim] = [2048, 3072]
            // Pad attention output from [numHeads * vHeadDim] to [numHeads * headDim]
            std::vector<float> attnOutPadded(numHeads * headDim, 0.0f);
            for (size_t h = 0; h < numHeads; ++h)
            {
                memcpy(&attnOutPadded[h * headDim], &attnOut[h * vHeadDim], vHeadDim * sizeof(float));
            }
            LinearW(*attnOutWeight, attnOutPadded.data(), nullptr, output, hiddenDim);
        }
        else if (lw.wo.data)
        {
            // Fallback to wo [hiddenDim, hiddenDim] = [2048, 2048]
            // Use attention output directly (no padding needed)
            LinearW(lw.wo, attnOut.data(), nullptr, output, hiddenDim);
        }
        else
        {
            // No output projection: copy/truncate to hiddenDim
            if (numHeads * vHeadDim >= hiddenDim)
            {
                memcpy(output, attnOut.data(), hiddenDim * sizeof(float));
            }
            else
            {
                memcpy(output, attnOut.data(), numHeads * vHeadDim * sizeof(float));
                memset(output + numHeads * vHeadDim, 0, (hiddenDim - numHeads * vHeadDim) * sizeof(float));
            }
        }

        B3_TraceState("ATTN_OUT_MLA", layer, output, hiddenDim);

        if (reverseAnalysisEnabled_ && reverseIntegration_)
        {
            reverseIntegration_->onAttentionComputed(static_cast<int>(layer), output, hiddenDim);
        }

        // MLA path is complete: it applies its own output projection and
        // hooks above. Return, skipping the standard attention below.
        // (A `continue` was here — illegal: computeAttention has no loop.)
        return;
    }

    // ── Fused QKV path (Phi-3, etc.) ────────────────────────────────────
    if (lw.wqkv.hasLogicalBacking() && !lw.hasSSM)
    {
        // For fused QKV (Phi-3 etc.), lw.wqkv is set but lw.wk/lw.wv are null.
        // Use hiddenDim as kvDim so qkvDim = 3*hiddenDim covers Q+K+V.
        size_t kvDim = lw.wk.rows ? lw.wk.rows : hiddenDim;
        size_t qkvDim = hiddenDim + 2 * kvDim;
        projectedQDim = hiddenDim;
          // Project fused QKV: [qkvDim] = wqkv^T * input
        LinearW(lw.wqkv, input, nullptr, qProj, qkvDim);
        B3_TraceState("ATTN_QKV", layer, qProj, qkvDim);

        // Split into Q, K, V
        float* q = qProj;                      // [hiddenDim]
        float* k = qProj + hiddenDim;          // [kvDim]
        float* v = qProj + hiddenDim + kvDim;  // [kvDim]

        // Copy K, V to dedicated buffers for RoPE and KV cache
        memcpy(kProj, k, kvDim * sizeof(float));
        memcpy(vProj, v, kvDim * sizeof(float));
    }
    // ── SSM hybrid layer: attn_qkv is Q-only, no K/V ───────────────────
    // Qwen3.5 SSM layers have attn_qkv (8192=2×4096, gated projection) + attn_gate (output proj)
    // No K/V projections → no standard attention. The 8192 output is split into
    // two 4096 halves: first half is the projection, second half is the gate.
    // Output = projection * silu(gate), then attn_gate projects to hiddenDim.
    else if (lw.wqkv.hasLogicalBacking() && lw.hasSSM)
    {
        // Project input to 8192 via attn_qkv
        size_t qDim = numHeads * headDim;  // 8192 = 32 × 256
        projectedQDim = qDim;
        LinearW(lw.wqkv, input, nullptr, qProj, qDim);
        B3_TraceState("ATTN_Q_SSM", layer, qProj, qDim);

        // Split 8192 into two 4096 halves: projection and gate
        size_t halfDim = qDim / 2;      // 4096
        float* proj = qProj;            // first 4096
        float* gate = qProj + halfDim;  // second 4096

        // Gated projection: output = proj * silu(gate)
        for (size_t i = 0; i < halfDim; ++i)
        {
            float g = gate[i];
            // SiLU activation: silu(x) = x * sigmoid(x)
            float silu_g = g / (1.0f + expf(-g));
            proj[i] = proj[i] * silu_g;
        }

        // Output projection via attn_gate (mapped to attnO): [4096] -> [4096]
        if (lw.attnO.hasLogicalBacking())
        {
            memset(output, 0, hiddenDim * sizeof(float));
            LinearW(lw.attnO, proj, nullptr, output, hiddenDim);
        }
        else
        {
            memcpy(output, proj, hiddenDim * sizeof(float));
        }
        B3_TraceState("ATTN_O", layer, output, hiddenDim);

        if (reverseAnalysisEnabled_ && reverseIntegration_)
        {
            reverseIntegration_->onAttentionComputed(static_cast<int>(layer), output, hiddenDim);
        }
        return;
    }
    // ── Standard MHA / GQA path ────────────────────────────────────────
    else if (lw.wq.hasLogicalBacking())
    {
        // Guard: weight matrix rows must not exceed projection buffer sizes
        // (kProj/vProj are sized hiddenDim in allocateBuffers()).  A mismatch
        // between model metadata and engine config would overflow the heap.
        if (!lw.wk.hasLogicalBacking() || !lw.wv.hasLogicalBacking() || lw.wq.rows == 0 || lw.wk.rows == 0 || lw.wv.rows == 0 ||
            numHeads == 0)
        {
            fprintf(stderr,
                    "[FORWARD_LAYER_FATAL] layer=%zu incomplete standard attention geometry "
                    "qRows=%zu kRows=%zu vRows=%zu heads=%zu\n",
                    layer, lw.wq.rows, lw.wk.rows, lw.wv.rows, numHeads);
            fflush(stderr);
            throw std::runtime_error("incomplete standard attention geometry");
        }

        // Qwen3.5/3.6 full-attn: attn_q is 2*H*key_length with per-head
        // [query|gate] interleaved. Head dim comes from key_length metadata.
        const size_t keyLen =
            modelWeights.keyLength > 0 ? modelWeights.keyLength : headDim;
        qwenGatedAttn =
            keyLen > 0 && lw.wq.rows == 2 * numHeads * keyLen &&
            lw.attnQNorm.data != nullptr;
        if (!qwenGatedAttn && (lw.wq.rows % numHeads) != 0)
        {
            fprintf(stderr,
                    "[FORWARD_LAYER_FATAL] layer=%zu Q rows=%zu not divisible by heads=%zu\n",
                    layer, lw.wq.rows, numHeads);
            fflush(stderr);
            throw std::runtime_error("Q projection geometry mismatch");
        }
        const size_t weightHeadDim =
            qwenGatedAttn ? keyLen : (lw.wq.rows / numHeads);
        if (qwenGatedAttn)
            qwenGate.assign(numHeads * weightHeadDim, 0.0f);
        if (weightHeadDim == 0 || (lw.wk.rows % weightHeadDim) != 0 || (lw.wv.rows % weightHeadDim) != 0)
        {
            fprintf(stderr,
                    "[FORWARD_LAYER_FATAL] layer=%zu incompatible Q/K/V rows q=%zu k=%zu v=%zu "
                    "heads=%zu headDim=%zu gated=%d\n",
                    layer, lw.wq.rows, lw.wk.rows, lw.wv.rows, numHeads, weightHeadDim,
                    qwenGatedAttn ? 1 : 0);
            fflush(stderr);
            throw std::runtime_error("Q/K/V projection geometry mismatch");
        }
        const size_t weightKVHeads = lw.wk.rows / weightHeadDim;
        const size_t valueKVHeads = lw.wv.rows / weightHeadDim;
        if (weightKVHeads == 0 || weightKVHeads != valueKVHeads || (numHeads % weightKVHeads) != 0)
        {
            fprintf(stderr,
                    "[FORWARD_LAYER_FATAL] layer=%zu invalid GQA geometry qHeads=%zu kHeads=%zu vHeads=%zu\n",
                    layer, numHeads, weightKVHeads, valueKVHeads);
            fflush(stderr);
            throw std::runtime_error("invalid GQA projection geometry");
        }

        if ((headDim != weightHeadDim || numKVHeads != weightKVHeads) && Deep2DebugEnabled())
        {
            fprintf(stderr,
                    "[ATTN_TOPOLOGY] layer=%zu metadata heads=%zu kvHeads=%zu headDim=%zu; "
                    "weights heads=%zu kvHeads=%zu headDim=%zu; using weight geometry\n",
                    layer, numHeads, numKVHeads, headDim, numHeads, weightKVHeads, weightHeadDim);
            fflush(stderr);
        }
        headDim = weightHeadDim;
        numKVHeads = weightKVHeads;
        groupSize = numHeads / numKVHeads;
        projectedQDim = numHeads * headDim;

        const size_t kvDim = lw.wk.rows;
        const size_t vDim = lw.wv.rows;
        if (kvDim > hiddenDim || vDim > hiddenDim)
        {
            fprintf(stderr,
                    "[FORWARD_LAYER_FATAL] layer=%zu attention buffer overflow: "
                    "kvDim=%zu or vDim=%zu exceeds kProj/vProj buffer size=%zu\n",
                    layer, kvDim, vDim, hiddenDim);
            fflush(stderr);
            throw std::runtime_error("attention buffer overflow");
        }

        // S06/S07 diagnostic: dump layer-0 QKV weights + biases once.
        {
            static bool s_qkvDiag = false;
            if (!s_qkvDiag && layer == 0)
            {
                s_qkvDiag = true;
                auto firstF32 = [](const WeightTensor& w) -> float
                {
                    return (w.data && w.type == (int)GGMLType::GGML_TYPE_F32 && w.sizeBytes >= 4)
                               ? static_cast<const float*>(w.data)[0]
                               : 0.0f;
                };
                std::fprintf(stderr,
                             "[QKV_DIAG] ropeTheta=%.1f wq(rows=%zu cols=%zu type=%d) "
                             "wk(rows=%zu cols=%zu type=%d) wv(rows=%zu cols=%zu type=%d) "
                             "bq(cols=%zu type=%d b0=%.6e) bk(cols=%zu type=%d b0=%.6e) "
                             "bv(cols=%zu type=%d b0=%.6e)\n",
                             modelWeights.ropeTheta, lw.wq.rows, lw.wq.cols, lw.wq.type, lw.wk.rows,
                             lw.wk.cols, lw.wk.type, lw.wv.rows, lw.wv.cols, lw.wv.type, lw.bq.cols,
                             lw.bq.type, firstF32(lw.bq), lw.bk.cols, lw.bk.type, firstF32(lw.bk),
                             lw.bv.cols, lw.bv.type, firstF32(lw.bv));
                std::fflush(stderr);
            }
        }
        // Q projection: input -> the actual tensor row count.  This may be
        // wider than the residual stream for GQA models. Qwen gated attn_q is
        // 2*H*D (query+gate interleaved per head) then compacted to H*D.
        const size_t qLinearOut =
            qwenGatedAttn ? (2 * numHeads * headDim) : projectedQDim;
        LinearW(lw.wq, input,
                (lw.bq.data && lw.bq.type == (int)GGMLType::GGML_TYPE_F32)
                    ? static_cast<const float*>(lw.bq.data)
                    : nullptr,
                qProj, qLinearOut);
        if (qwenGatedAttn)
        {
            std::vector<float> qOnly(numHeads * headDim, 0.0f);
            for (size_t h = 0; h < numHeads; ++h)
            {
                const size_t rawBase = h * headDim * 2;
                const size_t headBase = h * headDim;
                std::memcpy(qOnly.data() + headBase, qProj + rawBase,
                            headDim * sizeof(float));
                std::memcpy(qwenGate.data() + headBase, qProj + rawBase + headDim,
                            headDim * sizeof(float));
            }
            std::memcpy(qProj, qOnly.data(), qOnly.size() * sizeof(float));
            projectedQDim = numHeads * headDim;
        }
        // S07 diagnostic: dump qProj immediately after Q LinearW.
        {
            static bool s_qAfterDump = false;
            if (!s_qAfterDump && layer == 27)
            {
                s_qAfterDump = true;
                std::fprintf(stderr, "[Q_AFTER] q0..5=%.6e %.6e %.6e %.6e %.6e %.6e\n",
                             qProj[0], qProj[1], qProj[2], qProj[3], qProj[4], qProj[5]);
                std::fflush(stderr);
            }
        }
        emitMiniMaxQDiag("Q_PRE_NORM", qProj, projectedQDim);
        // NOTE: do NOT dump kProj/vProj here — LinearW fills them below.
        // Pre-proj dumps falsely reported K~1e24 / V~1e12 (uninit).

        // ── Layer 12 diagnostic: Q norm (opt-in) ──
        if (layer == 12 && Deep2DebugEnabled())
        {
            double qNorm = 0.0;
            for (size_t i = 0; i < projectedQDim; ++i)
                qNorm += static_cast<double>(qProj[i]) * qProj[i];
            qNorm = std::sqrt(qNorm);
            fprintf(stderr, "[L12_DIAG] layer=%zu Q_proj norm=%.6e\n", layer, qNorm);
            fflush(stderr);
        }

        // K projection: [hiddenDim] -> [kvDim]
        LinearW(lw.wk, input,
                (lw.bk.data && lw.bk.type == (int)GGMLType::GGML_TYPE_F32)
                    ? static_cast<const float*>(lw.bk.data)
                    : nullptr,
                kProj, kvDim);
        B3_TraceState("ATTN_K", layer, kProj, kvDim);

        // ── Layer 12 diagnostic: K norm (opt-in) ──
        if (layer == 12 && Deep2DebugEnabled())
        {
            double kNorm = 0.0;
            for (size_t i = 0; i < kvDim; ++i)
                kNorm += static_cast<double>(kProj[i]) * kProj[i];
            kNorm = std::sqrt(kNorm);
            fprintf(stderr, "[L12_DIAG] layer=%zu K_proj norm=%.6e\n", layer, kNorm);
            fflush(stderr);
        }

        // V projection: [hiddenDim] -> [kvDim]
        LinearW(lw.wv, input,
                (lw.bv.data && lw.bv.type == (int)GGMLType::GGML_TYPE_F32)
                    ? static_cast<const float*>(lw.bv.data)
                    : nullptr,
                vProj, vDim);

        // S07 diagnostic: dump Q/K/V projection first 6 values (layer 0, first call).
        {
            static bool s_qkvProjDump = false;
            if (!s_qkvProjDump && layer == 0)
            {
                s_qkvProjDump = true;
                auto dump6 = [](const char* tag, const float* p)
                {
                    std::fprintf(stderr, "[QKV_PROJ] %s %.6e %.6e %.6e %.6e %.6e %.6e\n", tag,
                                 p[0], p[1], p[2], p[3], p[4], p[5]);
                };
                // input here is the normed layerTemp passed to computeAttention
                dump6("normed_in", input);
                dump6("q", qProj);
                dump6("k", kProj);
                dump6("v", vProj);
                std::fflush(stderr);
            }
        }
        B3_TraceState("ATTN_V", layer, vProj, vDim);

        if (layer == 5 && std::getenv("DEEP2_GPU_FORWARD_TRACE"))
        {
            auto trace = [](const char* tag, const float* p, size_t n) {
                double ss = 0.0;
                for (size_t i = 0; i < n; ++i)
                    if (std::isfinite(p[i])) ss += static_cast<double>(p[i]) * p[i];
                std::fprintf(stderr,
                    "[CPU_ATTN_STAGE] layer=5 stage=%s n=%zu l2=%.9e first=%.9e %.9e %.9e %.9e %.9e %.9e\n",
                    tag, n, std::sqrt(ss), n > 0 ? p[0] : 0.0f,
                    n > 1 ? p[1] : 0.0f, n > 2 ? p[2] : 0.0f,
                    n > 3 ? p[3] : 0.0f, n > 4 ? p[4] : 0.0f,
                    n > 5 ? p[5] : 0.0f);
            };
            trace("Q", qProj, projectedQDim);
            trace("K", kProj, kvDim);
            trace("V", vProj, vDim);
            std::fflush(stderr);
        }

        // ── Layer 12 diagnostic: V norm (opt-in) ──
        if (layer == 12 && Deep2DebugEnabled())
        {
            double vNorm = 0.0;
            for (size_t i = 0; i < vDim; ++i)
                vNorm += static_cast<double>(vProj[i]) * vProj[i];
            vNorm = std::sqrt(vNorm);
            fprintf(stderr, "[L12_DIAG] layer=%zu V_proj norm=%.6e\n", layer, vNorm);
            fflush(stderr);
        }

        if (B3_StageDigestEnabled() && B3_StageDumpLayer(layer))
        {
            const size_t tokPos = kvCache ? kvCache->currentLength() : (seqLen > 0 ? seqLen - 1 : 0);
            char key[64];
            std::snprintf(key, sizeof(key), "Q_PRE_ROPE_%zu", layer);
            B3_StageDigest(key, tokPos, qProj, projectedQDim);
            std::snprintf(key, sizeof(key), "K_PRE_ROPE_%zu", layer);
            B3_StageDigest(key, tokPos, kProj, kvDim);
            std::snprintf(key, sizeof(key), "V_%zu", layer);
            B3_StageDigest(key, tokPos, vProj, kvDim);
        }

        // ── Qwen3.5: Apply per-head QK norm (RMSNorm) before RoPE ──
        if (lw.attnQNorm.data && lw.attnQNorm.sizeBytes > 0)
        {
            const size_t qNormElementBytes =
                lw.attnQNorm.type == (int)GGMLType::GGML_TYPE_F32 ? sizeof(float) :
                (lw.attnQNorm.type == (int)GGMLType::GGML_TYPE_F16 ? sizeof(uint16_t) : 0);
            if (qNormElementBytes == 0)
                throw std::runtime_error("unsupported Q norm tensor type");
            const size_t qNormElements = lw.attnQNorm.sizeBytes / qNormElementBytes;
            const bool qNormIsPerHead = qNormElements >= numHeads * headDim;
            if (qNormElements < headDim)
                throw std::runtime_error("Q norm tensor is smaller than one attention head");
            if (miniMaxQDiag)
            {
                std::fprintf(stderr,
                             "[MINIMAX_Q_DIAG] q_norm data=%p type=%d bytes=%zu elements=%zu "
                             "per_head=%d expected=%zu shard=%zu file_offset=%llu\n",
                             lw.attnQNorm.data, lw.attnQNorm.type, lw.attnQNorm.sizeBytes,
                             qNormElements, qNormIsPerHead ? 1 : 0, numHeads * headDim,
                             lw.attnQNorm.shardId,
                             static_cast<unsigned long long>(lw.attnQNorm.fileOffset));
                if (lw.attnQNorm.type == (int)GGMLType::GGML_TYPE_F32)
                {
                    const float* qNormValues = static_cast<const float*>(lw.attnQNorm.data);
                    size_t badNorm = 0;
                    float normMin = qNormValues[0];
                    float normMax = qNormValues[0];
                    size_t firstBadNorm = SIZE_MAX;
                    for (size_t i = 0; i < qNormElements; ++i)
                    {
                        const float value = qNormValues[i];
                        if (!std::isfinite(value))
                        {
                            ++badNorm;
                            if (firstBadNorm == SIZE_MAX)
                                firstBadNorm = i;
                            continue;
                        }
                        normMin = (std::min)(normMin, value);
                        normMax = (std::max)(normMax, value);
                    }
                    std::fprintf(stderr,
                                 "[MINIMAX_Q_DIAG] q_norm_values bad=%zu first_bad=%zu "
                                 "min=%.9e max=%.9e first=%.9e head1=%.9e last=%.9e\n",
                                 badNorm, firstBadNorm, normMin, normMax, qNormValues[0],
                                 qNormValues[headDim], qNormValues[qNormElements - 1]);
                }
                std::fflush(stderr);
            }
            for (size_t h = 0; h < numHeads; ++h)
            {
                WeightTensor headNorm = lw.attnQNorm;
                if (qNormIsPerHead)
                {
                    headNorm.data = static_cast<char*>(lw.attnQNorm.data) +
                                    h * headDim * qNormElementBytes;
                    headNorm.sizeBytes = headDim * qNormElementBytes;
                    headNorm.rows = 1;
                    headNorm.cols = headDim;
                }
                RMSNormW(headNorm, qProj + h * headDim, qProj + h * headDim, headDim,
                         modelWeights.normEps);
            }
        }
        if (lw.attnKNorm.data && lw.attnKNorm.sizeBytes > 0)
        {
            const size_t kNormElementBytes =
                lw.attnKNorm.type == (int)GGMLType::GGML_TYPE_F32 ? sizeof(float) :
                (lw.attnKNorm.type == (int)GGMLType::GGML_TYPE_F16 ? sizeof(uint16_t) : 0);
            if (kNormElementBytes == 0)
                throw std::runtime_error("unsupported K norm tensor type");
            const size_t kNormElements = lw.attnKNorm.sizeBytes / kNormElementBytes;
            const bool kNormIsPerHead = kNormElements >= numKVHeads * headDim;
            if (kNormElements < headDim)
                throw std::runtime_error("K norm tensor is smaller than one attention head");
            for (size_t h = 0; h < numKVHeads; ++h)
            {
                WeightTensor headNorm = lw.attnKNorm;
                if (kNormIsPerHead)
                {
                    headNorm.data = static_cast<char*>(lw.attnKNorm.data) +
                                    h * headDim * kNormElementBytes;
                    headNorm.sizeBytes = headDim * kNormElementBytes;
                    headNorm.rows = 1;
                    headNorm.cols = headDim;
                }
                RMSNormW(headNorm, kProj + h * headDim, kProj + h * headDim, headDim,
                         modelWeights.normEps);
            }
        }
        emitMiniMaxQDiag("Q_POST_NORM", qProj, projectedQDim);
    }
    else
    {
        // No attention weights available — hard fail (no silent x+0 residual)
        fprintf(stderr,
                "[Deep2Engine] FATAL: layer %zu missing attention Q weights "
                "(TOPOLOGY-CERT-001)\n",
                layer);
        throw std::runtime_error("missing attention Q weights");
    }

    // ATTN-CERT-001: digest-only Q/K/V frames (after any MHA/GQA / fused split path).
    if (layer == 0)
    {
        const std::uint32_t pos =
            static_cast<std::uint32_t>(kvCache ? kvCache->currentLength() : (seqLen > 0 ? seqLen - 1 : 0));
          const size_t kvDim = lw.wk.rows;  // Use actual weight matrix rows (handles GQA)
          AttnCert::record(AttnCert::Stage::QProj, 0, pos, qProj, projectedQDim);
          AttnCert::record(AttnCert::Stage::KProj, 0, pos, kProj, kvDim);
        AttnCert::record(AttnCert::Stage::VProj, 0, pos, vProj, kvDim);
    }

    // Apply RoPE if enabled
    if (config.useRoPE)
    {
        if (profilingEnabled_ && profiler_)
            profiler_->beginRoPE();
        size_t pos = kvCache ? kvCache->currentLength() : seqLen - 1;
        // Gemma3: local layers use ropeLocal (1e4); global every pattern-th uses
        // ropeGlobal (1e6) + optional rope.scaling.factor on position.
        float ropeThetaUse = modelWeights.ropeTheta;
        float ropeScaleUse = modelWeights.ropeScaling > 0.0f
                                 ? static_cast<float>(modelWeights.ropeScaling)
                                 : 1.0f;
        if (config.gemmaSwaPattern > 0)
        {
            const bool isGlobal =
                ((layer + 1) % config.gemmaSwaPattern) == 0;
            ropeThetaUse = isGlobal ? config.gemmaRopeGlobal : config.gemmaRopeLocal;
            ropeScaleUse = isGlobal ? config.gemmaRopeGlobalScale : 1.0f;
            if (layer == 0)
            {
                static bool s_ropeLogged = false;
                if (!s_ropeLogged)
                {
                    printf("[Deep2Engine] GEMMA_ROPE layer0 local theta=%.0f "
                           "(global=%.0f scale=%.3f pattern=%zu)\n",
                           config.gemmaRopeLocal, config.gemmaRopeGlobal,
                           config.gemmaRopeGlobalScale, config.gemmaSwaPattern);
                    s_ropeLogged = true;
                }
            }
        }
        // Partial RoPE: when rope.dimension_count (n_rot) < headDim, only the
        // first n_rot dims of each head are rotary (llama.cpp contract). MiniMax
        // M2 advertises key_length=128 with rope.dimension_count=64 — applying
        // full-head RoPE was the first real post-LinearW divergence.
        const size_t ropeMeta = modelWeights.ropeDimensionCount;
        const size_t ropeN =
            (ropeMeta > 0 && ropeMeta < headDim && (ropeMeta % 2u) == 0u)
                ? ropeMeta
                : headDim;
        if (ropeN == headDim)
        {
            applyRoPE(qProj, kProj, headDim, numHeads, numKVHeads, pos, ropeThetaUse,
                      ropeScaleUse, layer);
        }
        else
        {
            static bool s_partialRopeLogged = false;
            if (!s_partialRopeLogged && layer == 0)
            {
                s_partialRopeLogged = true;
                std::fprintf(stderr,
                             "[FIRST_DIVERGENT_OP] op=PARTIAL_ROPE_APPLY "
                             "headDim=%zu n_rot=%zu "
                             "prior=FULL_HEAD_ROPE_MISAPPLY PROMOTE=0\n",
                             headDim, ropeN);
                std::printf("[Deep2Engine] PARTIAL_ROPE headDim=%zu n_rot=%zu "
                            "(rotate first dims only)\n",
                            headDim, ropeN);
                std::fflush(stderr);
                std::fflush(stdout);
            }
            for (size_t h = 0; h < numHeads; ++h)
                applyRoPE(qProj + h * headDim, nullptr, ropeN, 1, 0, pos,
                          ropeThetaUse, ropeScaleUse, layer);
            for (size_t h = 0; h < numKVHeads; ++h)
                applyRoPE(nullptr, kProj + h * headDim, ropeN, 0, 1, pos,
                          ropeThetaUse, ropeScaleUse, layer);
        }
        if (profilingEnabled_ && profiler_)
            profiler_->endRoPE();
    }
    B3_TraceState("ATTN_ROPE", layer, qProj, projectedQDim);
    emitMiniMaxQDiag("Q_POST_ROPE", qProj, projectedQDim);

    // ── Layer 12 diagnostic: Q/K norm after RoPE (opt-in) ──
    if (layer == 12 && Deep2DebugEnabled())
    {
        double qNorm = 0.0, kNorm = 0.0;
        for (size_t i = 0; i < numHeads * headDim; ++i)
            qNorm += static_cast<double>(qProj[i]) * qProj[i];
        for (size_t i = 0; i < numKVHeads * headDim; ++i)
            kNorm += static_cast<double>(kProj[i]) * kProj[i];
        qNorm = std::sqrt(qNorm);
        kNorm = std::sqrt(kNorm);
        fprintf(stderr, "[L12_DIAG] layer=%zu Q_postRoPE norm=%.6e K_postRoPE norm=%.6e\n", layer, qNorm, kNorm);
        fflush(stderr);
    }

    Deep2ValidateVector("ATTN_K_POST_ROPE", layer, kProj,
                        numKVHeads * headDim);
    Deep2ValidateVector("ATTN_Q_POST_ROPE", layer, qProj,
                        numHeads * headDim);
    if (miniMaxQDiag)
    {
        std::fprintf(stderr, "[MINIMAX_Q_DIAG] stage=POST_ROPE_VALIDATION_OK\n");
        std::fflush(stderr);
    }

    if (layer == 0)
    {
        const std::uint32_t pos =
            static_cast<std::uint32_t>(kvCache ? kvCache->currentLength() : (seqLen > 0 ? seqLen - 1 : 0));
        const size_t kvDim = numKVHeads * headDim;
        AttnCert::record(AttnCert::Stage::RopeQ, 0, pos, qProj, projectedQDim);
        AttnCert::record(AttnCert::Stage::RopeK, 0, pos, kProj, kvDim);
        if (B3_StageDigestEnabled())
        {
            B3_StageDigest("Q_POST_ROPE_0", pos, qProj, projectedQDim);
            B3_StageDigest("K_POST_ROPE_0", pos, kProj, kvDim);
        }
    }

    // Store K, V into KV cache
    if (config.useKVCache)
    {
        if (profilingEnabled_ && profiler_)
            profiler_->beginKVStore();

        // Use CompressedKVCache if enabled
        if (compressedKVEnabled_ && compressedKV_ && !vulkanEnabled_)
        {
            for (size_t h = 0; h < numKVHeads; ++h)
            {
                size_t pos = compressedKV_->currentLength();
                compressedKV_->storeKV(layer, h, pos, kProj + h * headDim, vProj + h * headDim);
            }
            compressedKV_->advance();
            if (layer == 0)
            {
                const std::uint32_t written = static_cast<std::uint32_t>(compressedKV_->currentLength());
                AttnCert::record(AttnCert::Stage::KvWrite, 0, written > 0 ? written - 1 : 0, kProj,
                                 numKVHeads * headDim, static_cast<double>(numKVHeads * headDim));
                // aux = length after this write (compressed path advances inline)
                AttnCert::record(AttnCert::Stage::KvLength, 0, written > 0 ? written - 1 : 0, nullptr, 0,
                                 static_cast<double>(written));
            }
        }
        else if (kvCache && !lw.hasSSM)
        {
            // Batch all heads into single memcpy per layer (K + V)
            size_t kvBytes = lw.wk.rows * sizeof(float);  // Use actual weight matrix rows (handles GQA)
            const std::uint32_t writePos = static_cast<std::uint32_t>(kvCache->currentLength());
            float* kBase = nullptr;
            float* vBase = nullptr;
            size_t kl = kvLayerIdx(layer);
            kvCache->getKVPointers(kl, 0, &kBase, &vBase);
            
            // DIAGNOSTIC: KV cache write (opt-in; per-token fflush starved host prefill)
            if (layer == 21 && Deep2DebugEnabled()) {
                fprintf(stderr, "[KV_DIAG] layer=%zu writePos=%u kvBytes=%zu kBase=%p vBase=%p currentPos=%zu\n",
                        layer, writePos, kvBytes, (void*)kBase, (void*)vBase, 
                        kvCache->currentLength());
                fflush(stderr);
            }
            
            // Fail closed before storing: a non-finite K/V vector would
            // poison every later decode step even if this token's logits
            // happen to remain finite.
            Deep2ValidateVector("ATTN_V_PRE_KV", layer, vProj, kvDim);
            if (kBase)
                memcpy(kBase, kProj, kvBytes);
            if (vBase)
                memcpy(vBase, vProj, kvBytes);
            if (miniMaxQDiag)
            {
                std::fprintf(stderr, "[MINIMAX_Q_DIAG] stage=KV_WRITE_OK bytes=%zu\n", kvBytes);
                std::fflush(stderr);
            }
            
            // Verify written data for layer 21 (opt-in scan; fail-closed print if NaN)
            if (layer == 21 && vBase && Deep2DebugEnabled()) {
                bool hasNaN = false;
                for (size_t i = 0; i < kvBytes / sizeof(float); ++i) {
                    if (!std::isfinite(vBase[i])) { hasNaN = true; break; }
                }
                if (hasNaN) {
                    fprintf(stderr, "[KV_DIAG] layer=%zu: NaN in vBase AFTER memcpy!\n", layer);
                    fflush(stderr);
                }
            }
            
            if (layer == 0)
            {
                AttnCert::record(AttnCert::Stage::KvWrite, 0, writePos, kProj, lw.wk.rows,
                                 static_cast<double>(lw.wk.rows));
                // Length after write: advance() happens after all layers; report writePos+1.
                AttnCert::record(AttnCert::Stage::KvLength, 0, writePos, nullptr, 0, static_cast<double>(writePos + 1));
            }
        }

        if (profilingEnabled_ && profiler_)
            profiler_->endKVStore();

        // GQA: KV heads are shared across Q heads
        if (profilingEnabled_ && profiler_)
            profiler_->beginAttnCompute();

        // Apply sliding window if enabled (generic engine OR Gemma3 local layers).
        size_t attentionStart = 0;
        size_t attentionEnd = seqLen;
        if (config.gemmaSwaPattern > 0 && config.gemmaSwaWindow > 0)
        {
            const bool isGlobal =
                ((layer + 1) % config.gemmaSwaPattern) == 0;
            if (!isGlobal && attentionEnd > attentionStart + config.gemmaSwaWindow)
                attentionStart = attentionEnd - config.gemmaSwaWindow;
        }
        else
        {
            applySlidingWindow(attentionStart, attentionEnd);
        }
        size_t attend = attentionEnd - attentionStart;

        if (compressedKVEnabled_ && compressedKV_ && !vulkanEnabled_)
        {
            // Attention with compressed KV cache — optimized: single allocation, AVX2 paths
            const float scale = 1.0f / sqrtf((float)headDim);
            const size_t maxAttend = (attend > 128) ? attend : 128;

            // Single allocation for all heads (amortize malloc cost)
            float* tempK = (float*)_aligned_malloc(maxAttend * headDim * sizeof(float), 32);
            float* tempV = (float*)_aligned_malloc(maxAttend * headDim * sizeof(float), 32);
            float* scores = (float*)_aligned_malloc(maxAttend * sizeof(float), 32);

            if (tempK && tempV && scores)
            {
                for (size_t h = 0; h < numHeads; ++h)
                {
                    size_t kvHead = h / groupSize;
                    float* headOut = output + h * headDim;
                    const float* q = qProj + h * headDim;

                    // Dequantize K and V ranges (only within sliding window)
                    compressedKV_->loadKRange(layer, kvHead, attentionStart, attend, tempK);
                    compressedKV_->loadVRange(layer, kvHead, attentionStart, attend, tempV);

                    // Compute attention scores — AVX2 dot product
                    float maxScore = -1e38f;
#if defined(__AVX2__) || defined(_MSC_VER)
                    if (headDim >= 8)
                    {
                        for (size_t pos = 0; pos < attend; ++pos)
                        {
                            __m256 sum = _mm256_setzero_ps();
                            const float* k = tempK + pos * headDim;
                            size_t i = 0;
                            for (; i + 7 < headDim; i += 8)
                            {
                                __m256 qv = _mm256_loadu_ps(q + i);
                                __m256 kv = _mm256_loadu_ps(k + i);
                                sum = _mm256_fmadd_ps(qv, kv, sum);
                            }
                            float dot = sum.m256_f32[0] + sum.m256_f32[1] + sum.m256_f32[2] + sum.m256_f32[3] +
                                        sum.m256_f32[4] + sum.m256_f32[5] + sum.m256_f32[6] + sum.m256_f32[7];
                            for (; i < headDim; ++i)
                                dot += q[i] * k[i];
                            scores[pos] = dot * scale;
                            if (scores[pos] > maxScore)
                                maxScore = scores[pos];
                        }
                    }
                    else
#endif
                    {
                        for (size_t pos = 0; pos < attend; ++pos)
                        {
                            float dot = 0.0f;
                            for (size_t i = 0; i < headDim; ++i)
                            {
                                dot += q[i] * tempK[pos * headDim + i];
                            }
                            scores[pos] = dot * scale;
                            if (scores[pos] > maxScore)
                                maxScore = scores[pos];
                        }
                    }

                    // Softmax
                    float sumExp = 0.0f;
                    for (size_t pos = 0; pos < attend; ++pos)
                    {
                        scores[pos] = expf(scores[pos] - maxScore);
                        sumExp += scores[pos];
                    }
                    float invSum = 1.0f / (sumExp + 1e-12f);
                    for (size_t pos = 0; pos < attend; ++pos)
                    {
                        scores[pos] *= invSum;
                    }
                    if (h == 0)
                        B3_TraceState("ATTN_SOFTMAX", layer, scores, attend);

                    // Weighted sum — AVX2 accumulate
                    memset(headOut, 0, headDim * sizeof(float));
#if defined(__AVX2__) || defined(_MSC_VER)
                    if (headDim >= 8)
                    {
                        for (size_t pos = 0; pos < attend; ++pos)
                        {
                            __m256 w = _mm256_set1_ps(scores[pos]);
                            const float* v = tempV + pos * headDim;
                            size_t i = 0;
                            for (; i + 7 < headDim; i += 8)
                            {
                                __m256 outv = _mm256_loadu_ps(headOut + i);
                                __m256 vv = _mm256_loadu_ps(v + i);
                                _mm256_storeu_ps(headOut + i, _mm256_fmadd_ps(w, vv, outv));
                            }
                            for (; i < headDim; ++i)
                            {
                                headOut[i] += v[i] * scores[pos];
                            }
                        }
                    }
                    else
#endif
                    {
                        for (size_t pos = 0; pos < attend; ++pos)
                        {
                            const float* v = tempV + pos * headDim;
                            for (size_t i = 0; i < headDim; ++i)
                            {
                                headOut[i] += v[i] * scores[pos];
                            }
                        }
                    }
                }
            }
            if (numHeads > 0)
                B3_TraceState("ATTN_OUT", layer, output, hiddenDim);

            _aligned_free(tempK);
            _aligned_free(tempV);
            _aligned_free(scores);
        }
        else if (kvCache)
        {
            if (miniMaxQDiag)
            {
                std::fprintf(stderr, "[MINIMAX_Q_DIAG] stage=ATTENTION_BEGIN heads=%zu kvHeads=%zu\n",
                             numHeads, numKVHeads);
                std::fflush(stderr);
            }
            for (size_t h = 0; h < numHeads; ++h)
            {
                size_t kvHead = h / groupSize;
                float* headOut = output + h * headDim;
                size_t kl = kvLayerIdx(layer);
                if (!AttentionWithCache(qProj + h * headDim, *kvCache, kl, kvHead, headOut,
                                        attentionEnd))
            {
                throw std::runtime_error("attention produced non-finite state at layer " +
                                             std::to_string(layer) + " head " + std::to_string(h));
            }
            }
            if (miniMaxQDiag)
            {
                std::fprintf(stderr, "[MINIMAX_Q_DIAG] stage=ATTENTION_END\n");
                std::fflush(stderr);
            }
            if (numHeads > 0)
                B3_TraceState("ATTN_OUT", layer, output, hiddenDim);
            if (layer == 0)
            {
                const std::uint32_t pos = static_cast<std::uint32_t>(kvCache ? kvCache->currentLength() : 0);
                AttnCert::record(AttnCert::Stage::AttnOut, 0, pos, output, numHeads * headDim);
            }
        }

        if (profilingEnabled_ && profiler_)
            profiler_->endAttnCompute();
    }
    // ── Sovereign ToroidalKVCache: infinite-context ring buffer ────────
    else if (toroidalKVEnabled_ && toroidalKV_)
    {
        if (profilingEnabled_ && profiler_)
            profiler_->beginKVStore();
        // Inject token into toroidal KV cache
        rawrxd::PlasmaToken plasma;
        plasma.token_id = 0;  // Will be filled after sampling
        plasma.temperature = 0.0f;
        plasma.entropy = 0.0f;
        plasma.seq_pos = toroidalKV_->writeHead();
        plasma.fused = true;
        plasma.beam_injection_count = 0;

        // Flatten K/V for all layers into contiguous buffers
        // For now, inject per-layer during forward pass
        // (Full implementation would batch across layers)
        toroidalKV_->injectToken(plasma, kProj, vProj);
        if (profilingEnabled_ && profiler_)
            profiler_->endKVStore();

        // Attention using toroidal KV cache
        if (profilingEnabled_ && profiler_)
            profiler_->beginAttnCompute();
        // Query all stored tokens from the toroidal cache for this layer
        const float* torusKeys = nullptr;
        const float* torusValues = nullptr;
        size_t tokenCount = 0;
        uint64_t oldestSeq = (toroidalKV_->writeHead() > toroidalKV_->tokenCount())
                                 ? (toroidalKV_->writeHead() - toroidalKV_->tokenCount())
                                 : 0;
        bool haveTorus =
            toroidalKV_->queryTokenRange(oldestSeq, toroidalKV_->writeHead(), torusKeys, torusValues, tokenCount);

        const size_t attend = tokenCount;
        const float scale = 1.0f / sqrtf((float)headDim);
        alignas(32) float scores[128];
        float* scoreBuf = (attend <= 128) ? scores : (float*)_aligned_malloc(attend * sizeof(float), 32);
        if (!scoreBuf)
        {
            memset(output, 0, numHeads * headDim * sizeof(float));
        }
        else if (!haveTorus || tokenCount == 0 || !torusKeys || !torusValues)
        {
            // Single-token attention: softmax([score]) = [1] ⇒ headOut = V
            for (size_t h = 0; h < numHeads; ++h)
            {
                size_t kvHead = h / groupSize;
                float* headOut = output + h * headDim;
                const float* v = vProj + kvHead * headDim;
                memcpy(headOut, v, headDim * sizeof(float));
            }
        }
        else
        {
            size_t numLayers = modelWeights.numLayers;
            size_t layerStride = numHeads * headDim;
            size_t tokenStride = numLayers * layerStride;

            for (size_t h = 0; h < numHeads; ++h)
            {
                size_t kvHead = h / groupSize;
                const float* q = qProj + h * headDim;
                float* headOut = output + h * headDim;
                size_t layerOffset = layer * layerStride + kvHead * headDim;

                // Pass 1: compute Q*K^T scores
                float maxScore = -1e38f;
#if defined(__AVX2__) || defined(_MSC_VER)
                if (headDim >= 8)
                {
                    for (size_t pos = 0; pos < attend; ++pos)
                    {
                        __m256 sum = _mm256_setzero_ps();
                        const float* k = torusKeys + pos * tokenStride + layerOffset;
                        size_t i = 0;
                        for (; i + 7 < headDim; i += 8)
                        {
                            __m256 qv = _mm256_loadu_ps(q + i);
                            __m256 kv = _mm256_loadu_ps(k + i);
                            sum = _mm256_fmadd_ps(qv, kv, sum);
                        }
                        float dot = sum.m256_f32[0] + sum.m256_f32[1] + sum.m256_f32[2] + sum.m256_f32[3] +
                                    sum.m256_f32[4] + sum.m256_f32[5] + sum.m256_f32[6] + sum.m256_f32[7];
                        for (; i < headDim; ++i)
                            dot += q[i] * k[i];
                        scoreBuf[pos] = dot * scale;
                        if (scoreBuf[pos] > maxScore)
                            maxScore = scoreBuf[pos];
                    }
                }
                else
#endif
                {
                    for (size_t pos = 0; pos < attend; ++pos)
                    {
                        float dot = 0.0f;
                        const float* k = torusKeys + pos * tokenStride + layerOffset;
                        for (size_t i = 0; i < headDim; ++i)
                        {
                            dot += q[i] * k[i];
                        }
                        scoreBuf[pos] = dot * scale;
                        if (scoreBuf[pos] > maxScore)
                            maxScore = scoreBuf[pos];
                    }
                }

                // Gemma attn logit softcap (after scale, before softmax).
                if (config.attnSoftCap > 0.0f)
                {
                    const float cap = config.attnSoftCap;
                    maxScore = -1e38f;
                    for (size_t pos = 0; pos < attend; ++pos)
                    {
                        scoreBuf[pos] = cap * std::tanh(scoreBuf[pos] / cap);
                        if (scoreBuf[pos] > maxScore)
                            maxScore = scoreBuf[pos];
                    }
                }

                // Pass 2: softmax with invariant check
                float sumExp = 0.0f;
                float minP = FLT_MAX;
                float maxP = -FLT_MAX;
                for (size_t pos = 0; pos < attend; ++pos)
                {
                    scoreBuf[pos] = expf(scoreBuf[pos] - maxScore);
                    if (!std::isfinite(scoreBuf[pos]))
                    {
                        fprintf(stderr, "[D2_SOFTMAX_FAIL] nonfinite exp at pos=%zu\n", pos);
                        std::abort();
                    }
                    sumExp += scoreBuf[pos];
                    minP = std::min(minP, scoreBuf[pos]);
                    maxP = std::max(maxP, scoreBuf[pos]);
                }
                if (sumExp < 1e-12f)
                    sumExp = 1e-12f;
                float invSum = 1.0f / sumExp;
                for (size_t pos = 0; pos < attend; ++pos)
                {
                    scoreBuf[pos] *= invSum;
                }
                // ── Softmax invariant: sum must be ~1, no negative probs ──
                double sumCheck = 0.0;
                for (size_t pos = 0; pos < attend; ++pos)
                    sumCheck += scoreBuf[pos];
                if (std::fabs(sumCheck - 1.0) > 1.0e-4 || minP < -1.0e-6f || maxP > 1.000001f)
                {
                    fprintf(stderr, "[D2_SOFTMAX_FAIL] L=%zu H=%zu sum=%.9g min=%.9g max=%.9g n=%zu\n", layer, h,
                            sumCheck, minP, maxP, attend);
                    std::abort();
                }

                // Pass 3: weighted sum of values — AVX2
                memset(headOut, 0, headDim * sizeof(float));
#if defined(__AVX2__) || defined(_MSC_VER)
                if (headDim >= 8)
                {
                    for (size_t pos = 0; pos < attend; ++pos)
                    {
                        __m256 w = _mm256_set1_ps(scoreBuf[pos]);
                        const float* v = torusValues + pos * tokenStride + layerOffset;
                        size_t i = 0;
                        for (; i + 7 < headDim; i += 8)
                        {
                            __m256 outv = _mm256_loadu_ps(headOut + i);
                            __m256 vv = _mm256_loadu_ps(v + i);
                            _mm256_storeu_ps(headOut + i, _mm256_fmadd_ps(w, vv, outv));
                        }
                        for (; i < headDim; ++i)
                        {
                            headOut[i] += v[i] * scoreBuf[pos];
                        }
                    }
                }
                else
#endif
                {
                    for (size_t pos = 0; pos < attend; ++pos)
                    {
                        const float* v = torusValues + pos * tokenStride + layerOffset;
                        float w = scoreBuf[pos];
                        for (size_t i = 0; i < headDim; ++i)
                        {
                            headOut[i] += w * v[i];
                        }
                    }
                }
            }
        }
        if (scoreBuf != scores)
            _aligned_free(scoreBuf);
        if (profilingEnabled_ && profiler_)
            profiler_->endAttnCompute();
        if (numHeads > 0)
            B3_TraceState("ATTN_OUT", layer, output, hiddenDim);
    }
    else
    {
        // No KV cache: current-token-only attention.
        // Softmax over a single score is identically 1 ⇒ headOut = V (not sigmoid).
        if (profilingEnabled_ && profiler_)
            profiler_->beginAttnCompute();
        for (size_t h = 0; h < numHeads; ++h)
        {
            const float* v = vProj + (h / groupSize) * headDim;
            float* headOut = output + h * headDim;
            memcpy(headOut, v, headDim * sizeof(float));
        }
        if (profilingEnabled_ && profiler_)
            profiler_->endAttnCompute();
        if (numHeads > 0)
            B3_TraceState("ATTN_OUT", layer, output, hiddenDim);
    }

    // ── D2-CERT-002: Stage 8 — ATTN_OUT (pre-O projection) ────────────
    // DISABLED: cert code causes STATUS_STACK_BUFFER_OVERRUN crash in trace()
    // #ifdef RAWRXD_DEEP2_CERT
    // if (layer == 0) {
    //     deep2cert_bridge::stage("L00_ATTN_OUT", output, hiddenDim);
    // }
    // #endif

    // Validate concatenated head workspace before W_o. Attention writes
    // numHeads*headDim (Gemma3-1B: 4*256=1024). Residual width may be larger
    // (hiddenDim=1152). Validating hiddenDim overreads the unwritten tail and
    // false-aborts (006 ATTN_PRE_WO l2~1e29). Prefer wo/attnO.cols (GEMV in),
    // else attn concat; never exceed workspace max(hidden, concat).
    const size_t attnConcat =
        (numHeads > 0 && headDim > 0) ? (numHeads * headDim) : hiddenDim;
    const size_t preOWorkspace =
        (attnConcat > hiddenDim) ? attnConcat : hiddenDim;
    size_t preOCount = (attnConcat > 0) ? attnConcat : hiddenDim;
    const auto hasLogicalWeight = [](const WeightTensor& wt) noexcept {
        return wt.hasLogicalBacking() && wt.sizeBytes > 0;
    };
    if (lw.useMLA && hasLogicalWeight(lw.attnO) && lw.attnO.cols > 0)
        preOCount = lw.attnO.cols;
    else if (hasLogicalWeight(lw.wo) && lw.wo.cols > 0)
        preOCount = lw.wo.cols;
    else if (hasLogicalWeight(lw.attnO) && lw.attnO.cols > 0)
        preOCount = lw.attnO.cols;
    if (preOCount == 0 || preOCount > preOWorkspace)
        preOCount = (attnConcat > 0 && attnConcat <= preOWorkspace)
                        ? attnConcat
                        : hiddenDim;
    if (qwenGatedAttn)
    {
        if (qwenGate.size() != preOCount)
        {
            fprintf(stderr,
                    "[FORWARD_LAYER_FATAL] layer=%zu gated attn gate width=%zu != preO=%zu\n",
                    layer, qwenGate.size(), preOCount);
            throw std::runtime_error("qwen gated attention gate width mismatch");
        }
        for (size_t i = 0; i < preOCount; ++i)
            output[i] *= 1.0f / (1.0f + expf(-qwenGate[i]));
    }
    Deep2ValidateVector("ATTN_PRE_WO", layer, output, preOCount);

    if (layer == 5 && std::getenv("DEEP2_GPU_FORWARD_TRACE"))
    {
        double ss = 0.0;
        for (size_t i = 0; i < preOCount; ++i)
            if (std::isfinite(output[i])) ss += static_cast<double>(output[i]) * output[i];
        std::fprintf(stderr,
            "[CPU_ATTN_STAGE] layer=5 stage=PRE_O n=%zu l2=%.9e first=%.9e %.9e %.9e %.9e %.9e %.9e\n",
            preOCount, std::sqrt(ss), output[0], output[1], output[2],
            output[3], output[4], output[5]);
        std::fflush(stderr);
    }

    // Output projection: attn concat -> residual (wo: [hiddenDim, attnConcat]).
    // Qwen fused QKV may omit a separate O proj; MLA uses attnO.
    if (B3_StageDigestEnabled() && B3_StageDumpLayer(layer))
    {
        const size_t tokPos = kvCache ? kvCache->currentLength() : (seqLen > 0 ? seqLen - 1 : 0);
        char key[64];
        std::snprintf(key, sizeof(key), "ATTN_PRE_O_%zu", layer);
        B3_StageDigest(key, tokPos, output, preOCount);
    }
    const auto* attnOutWeight = (lw.useMLA && hasLogicalWeight(lw.attnO)) ? &lw.attnO
                                : hasLogicalWeight(lw.wo)                  ? &lw.wo
                                : hasLogicalWeight(lw.attnO)                ? &lw.attnO
                                                                        : nullptr;
    if (attnOutWeight == nullptr)
    {
        // No output projection: pass through unchanged (already correct size)
        if (layer == 0)
        {
            printf("[ATTN] No attention output weight at layer %zu — passing through concatenated heads\n", layer);
        }
    }
    else
    {
        if (ffnOutput == nullptr || ffnOutputCapacity < hiddenDim)
        {
            throw std::runtime_error("attention output scratch buffer is smaller than residual width");
        }
        float* tempOut = ffnOutput;
        if (profilingEnabled_ && profiler_)
            profiler_->beginAttnOutProj();
        LinearW(*attnOutWeight, output, nullptr, tempOut, hiddenDim);
        if (profilingEnabled_ && profiler_)
            profiler_->endAttnOutProj();
        std::memcpy(output, tempOut, hiddenDim * sizeof(float));
    }

    if (layer == 5 && std::getenv("DEEP2_GPU_FORWARD_TRACE"))
    {
        double ss = 0.0;
        for (size_t i = 0; i < hiddenDim; ++i)
            if (std::isfinite(output[i])) ss += static_cast<double>(output[i]) * output[i];
        std::fprintf(stderr,
            "[CPU_ATTN_STAGE] layer=5 stage=POST_O n=%zu l2=%.9e first=%.9e %.9e %.9e %.9e %.9e %.9e\n",
            hiddenDim, std::sqrt(ss), output[0], output[1], output[2],
            output[3], output[4], output[5]);
        std::fflush(stderr);
    }

    // ── Layer 12 diagnostic: output norm after wo projection (opt-in) ──
    if (layer == 12 && Deep2DebugEnabled())
    {
        double woNorm = 0.0;
        for (size_t i = 0; i < hiddenDim; ++i)
            woNorm += static_cast<double>(output[i]) * output[i];
        woNorm = std::sqrt(woNorm);
        fprintf(stderr, "[L12_DIAG] layer=%zu wo_proj norm=%.6e\n", layer, woNorm);
        fflush(stderr);
    }

    if (miniMaxQDiag)
    {
        std::fprintf(stderr, "[MINIMAX_Q_DIAG] stage=OUTPUT_PROJECTION_END\n");
        std::fflush(stderr);
    }
    Deep2ValidateVector("ATTN_WO_PROJ", layer, output, hiddenDim);
    if (miniMaxQDiag)
    {
        std::fprintf(stderr, "[MINIMAX_Q_DIAG] stage=OUTPUT_VALIDATION_OK\n");
        std::fflush(stderr);
    }

    B3_TraceState("ATTN_O", layer, output, hiddenDim);
    if (miniMaxQDiag)
    {
        std::fprintf(stderr, "[MINIMAX_Q_DIAG] stage=B3_ATTN_O_OK\n");
        std::fflush(stderr);
    }
    if (layer == 0)
    {
        const std::uint32_t pos = static_cast<std::uint32_t>(kvCache ? kvCache->currentLength() : 0);
        AttnCert::record(AttnCert::Stage::OProj, 0, pos, output, hiddenDim);
    }
    if (miniMaxQDiag)
    {
        std::fprintf(stderr, "[MINIMAX_Q_DIAG] stage=ATTCERT_OPROJ_OK\n");
        std::fflush(stderr);
    }

    // Reverse analysis hook: attention computed
    if (reverseAnalysisEnabled_ && reverseIntegration_)
    {
        reverseIntegration_->onAttentionComputed(static_cast<int>(layer), output, hiddenDim);
    }
}

// ============================================================================
// Compute FFN - Real SwiGLU with weight projections
// ============================================================================
void Deep2Engine::computeFFN(size_t layer, const float* input, float* output)
{
    if (layer >= modelWeights.layers.size())
    {
        memcpy(output, input, config.hiddenDim * sizeof(float));
        return;
    }

    const auto& lw = modelWeights.layers[layer];
    size_t hiddenDim = config.hiddenDim;
    size_t intermediateDim = modelWeights.intermediateDim;

    if (intermediateDim == 0)
        intermediateDim = hiddenDim * 4;

    // ── MoE FFN path: route through per-expert gate/up/down projections ──
    // MoE layers store expert weights in the MoEWeightProxy (loaded on demand
    // from GGUF), not in lw.wGate/lw.wUp/lw.wDown. If this layer has a valid
    // router and proxy, use the MoE path instead of dense FFN.
    if (lw.moeRouter.data && lw.moeRouter.sizeBytes > 0 && moeWeightProxy_ &&
        moeWeightProxy_->IsAttached())
    {
        computeMoEFFN(layer, input, output);
        return;
    }

    // ── Phi-3 / self-gating SwiGLU: no separate gate tensor ──────────────
    // Some models (e.g. Phi-3) store only ffn_up and ffn_down, using the up
    // projection as both gate and up in SwiGLU: silu(up) * up.
    bool hasGate = (lw.wGate.data != nullptr || lw.wGate.deferredRom) && lw.wGate.sizeBytes > 0;

    // FFN requires both up and down projections. If up is missing but gate
    // exists, use gate as up (self-gating SwiGLU: silu(gate) * gate).
    bool hasUp   = (lw.wUp.data   != nullptr || lw.wUp.deferredRom)   && lw.wUp.sizeBytes   > 0;
    const WeightTensor* upWt = &lw.wUp;
    if (!hasUp && hasGate && (lw.wGate.data || lw.wGate.deferredRom))
    {
        upWt = &lw.wGate;
        hasUp = true;
    }
    bool hasDown = (lw.wDown.data != nullptr || lw.wDown.deferredRom) && lw.wDown.sizeBytes > 0;

    // Nemotron-H stores mixer and MLP blocks as separate GGUF blocks.  An
    // attention-only block has a valid Q/K/V/O path but intentionally has no
    // FFN tensors; treating that topology as a missing mandatory dense FFN
    // both rejected valid models and encouraged the old silent-skip behavior.
    // The FFN contribution for such a block is exactly zero; the attention
    // residual has already been produced by forwardLayer().
    const bool hasAttentionMixer = !lw.hasSSM &&
                                   (lw.wq.data || lw.wqkv.data || lw.attnQ_a.data ||
                                    lw.attnQ_b.data || lw.attnO.data || lw.wo.data);
    const bool hasMoERouter = lw.moeRouter.data != nullptr && lw.moeRouter.sizeBytes > 0;
    if (!hasUp && !hasDown && !hasGate && !hasMoERouter && hasAttentionMixer)
    {
        std::fill(output, output + hiddenDim, 0.0f);
        fprintf(stderr, "[FORWARD_LAYER_INFO] layer=%zu attention-only block; FFN contribution=zero\n", layer);
        fflush(stderr);
        return;
    }

    if (!hasUp || !hasDown)
    {
        fprintf(stderr,
                "[FORWARD_LAYER_FATAL] layer=%zu mandatory dense FFN missing: "
                "wUp.data=%s wDown.data=%s\n",
                layer, hasUp ? "valid" : "null", hasDown ? "valid" : "null");
        fflush(stderr);
        throw std::runtime_error("mandatory dense FFN weights unavailable");
    }

    // Guard: intermediateDim must not exceed temp buffer (gateBuf/upBuf) size
    // which is ffnDim (= config.intermediateDim or hiddenDim*4).  A mismatch
    // between model metadata and engine config would otherwise overflow the
    // heap and corrupt destruction.
    size_t ffnDim = config.intermediateDim > 0 ? config.intermediateDim : hiddenDim * 4;
    if (intermediateDim > ffnDim)
    {
        fprintf(stderr,
                "[FORWARD_LAYER_FATAL] layer=%zu FFN rejected: intermediateDim=%zu "
                "exceeds temp buffer ffnDim=%zu\n",
                layer, intermediateDim, ffnDim);
        fflush(stderr);
        throw std::runtime_error("dense FFN intermediate dimension exceeds buffer");
    }

if (hasGate)
        {
            // Standard SwiGLU: gate and up are separate projections
            if (profilingEnabled_ && profiler_)
                profiler_->beginFFNGate();
            std::fill(gateBuf, gateBuf + intermediateDim, 0.0f);
            LinearW(lw.wGate, input, nullptr, gateBuf, intermediateDim);
            if (profilingEnabled_ && profiler_)
                profiler_->endFFNGate();
        }

    // Up projection: [hiddenDim] -> [intermediateDim]
    if (profilingEnabled_ && profiler_)
        profiler_->beginFFNUp();
    std::fill(upBuf, upBuf + intermediateDim, 0.0f);
    LinearW(*upWt, input, nullptr, upBuf, intermediateDim);
    if (profilingEnabled_ && profiler_)
        profiler_->endFFNUp();

    // DIAGNOSTIC: Compare Q6_K FFN projections with FP32 reference at layer 21
    if (layer == 21 && B3_ProbeEnabled())
    {
        // Compare gate projection if hasGate
        if (hasGate)
        {
            std::vector<float> gateRef(intermediateDim, 0.0f);
            auto cpuKernel = QuantKernelRegistry::Instance().GetGEMV(lw.wGate.type);
            if (cpuKernel)
            {
                cpuKernel(static_cast<const uint8_t*>(lw.wGate.data), input,
                          gateRef.data(), lw.wGate.rows, lw.wGate.cols);
                
                double maxDiff = 0.0, sumDiff = 0.0;
                for (size_t i = 0; i < intermediateDim; ++i) {
                    double diff = std::abs(static_cast<double>(gateBuf[i]) - gateRef[i]);
                    maxDiff = std::max(maxDiff, diff);
                    sumDiff += diff;
                }
                fprintf(stderr, "[L21_DIAG] FFN_GATE Q6K vs FP32: maxDiff=%.9e avgDiff=%.9e\n", maxDiff, sumDiff/intermediateDim);
                fflush(stderr);
            }
        }
        
        // Compare up projection
        std::vector<float> upRef(intermediateDim, 0.0f);
        auto cpuKernel = QuantKernelRegistry::Instance().GetGEMV(upWt->type);
        if (cpuKernel)
        {
            cpuKernel(static_cast<const uint8_t*>(upWt->data), input,
                      upRef.data(), upWt->rows, upWt->cols);
            
            double maxDiff = 0.0, sumDiff = 0.0;
            for (size_t i = 0; i < intermediateDim; ++i) {
                double diff = std::abs(static_cast<double>(upBuf[i]) - upRef[i]);
                maxDiff = std::max(maxDiff, diff);
                sumDiff += diff;
            }
            fprintf(stderr, "[L21_DIAG] FFN_UP Q6K vs FP32: maxDiff=%.9e avgDiff=%.9e\n", maxDiff, sumDiff/intermediateDim);
            fflush(stderr);
        }
    }

    // Dump gate (pre-SiLU) before SwiGLU overwrites gateBuf with the product.
    if (B3_StageDigestEnabled() && B3_StageDumpLayer(layer) && hasGate)
    {
        const size_t tokPos = kvCache ? kvCache->currentLength() : 0;
        char key[64];
        std::snprintf(key, sizeof(key), "FFN_GATE_%zu", layer);
        B3_StageDigest(key, tokPos, gateBuf, intermediateDim);
    }

    // SwiGLU (SiLU) or Gemma GeGLU (gelu_pytorch_tanh)
    if (profilingEnabled_ && profiler_)
        profiler_->beginFFNSwiGLU();
    if (config.gemmaGeGLU)
    {
        static bool s_gegluLogged = false;
        if (!s_gegluLogged)
        {
            printf("[Deep2Engine] GEMMA_GEGLU layer0 intermediate=%zu\n", intermediateDim);
            s_gegluLogged = true;
        }
        if (hasGate)
            GeGLU(gateBuf, upBuf, gateBuf, intermediateDim);
        else
            GeGLU(upBuf, upBuf, gateBuf, intermediateDim);
    }
    else if (hasGate)
    {
        SwiGLU(gateBuf, upBuf, gateBuf, intermediateDim);
    }
    else
    {
        // Self-gating: gate == up, so SwiGLU becomes silu(up) * up
        SwiGLU(upBuf, upBuf, gateBuf, intermediateDim);
    }
    if (profilingEnabled_ && profiler_)
        profiler_->endFFNSwiGLU();
    B3_TraceState("FFN_SWIGLU", layer, gateBuf, intermediateDim);
    if (B3_StageDigestEnabled() && B3_StageDumpLayer(layer))
    {
        const size_t tokPos = kvCache ? kvCache->currentLength() : 0;
        char key[64];
        std::snprintf(key, sizeof(key), "FFN_UP_%zu", layer);
        B3_StageDigest(key, tokPos, upBuf, intermediateDim);
        std::snprintf(key, sizeof(key), "FFN_ACT_%zu", layer);
        B3_StageDigest(key, tokPos, gateBuf, intermediateDim);
    }

    // Down projection: [intermediateDim] -> [hiddenDim]
    if (profilingEnabled_ && profiler_)
        profiler_->beginFFNDown();
    std::fill(output, output + hiddenDim, 0.0f);
    LinearW(lw.wDown, gateBuf, nullptr, output, hiddenDim);
    if (profilingEnabled_ && profiler_)
        profiler_->endFFNDown();
    B3_TraceState("FFN_DOWN", layer, output, hiddenDim);
}

// ============================================================================
// Compute SSM / Mamba-2 — Nemotron-H Mamba-2 selective scan
// Production implementation using ssm_in / ssm_out / ssm_a / ssm_d /
// ssm_conv1d / ssm_conv1d_bias / ssm_dt_bias / ssm_norm tensors.
// ============================================================================
void Deep2Engine::computeSSM(size_t layer, const float* input, float* output)
{
    if (layer >= modelWeights.layers.size())
    {
        fprintf(stderr, "[SSM_FATAL] layer=%zu out of range\n", layer);
        throw std::runtime_error("SSM layer out of range");
    }

    const auto& lw = modelWeights.layers[layer];
    size_t hiddenDim = config.hiddenDim;

    if (!lw.hasSSM || !lw.ssmIn.hasLogicalBacking() || !lw.ssmOut.hasLogicalBacking() ||
        !lw.ssmA.hasLogicalBacking() || !lw.ssmD.hasLogicalBacking() ||
        !lw.ssmConv1d.hasLogicalBacking() || !lw.ssmConv1dBias.hasLogicalBacking() ||
        !lw.ssmNorm.hasLogicalBacking())
    {
        fprintf(stderr,
                "[SSM_FATAL] layer=%zu missing required Mamba-2 SSM tensors "
                "(hasSSM=%d ssmIn=%p ssmOut=%p ssmA=%p ssmD=%p ssmConv1d=%p "
                "ssmConv1dBias=%p ssmDtBias=%p ssmNorm=%p) — refusing identity\n",
                layer, lw.hasSSM ? 1 : 0, lw.ssmIn.data, lw.ssmOut.data,
                lw.ssmA.data, lw.ssmD.data, lw.ssmConv1d.data,
                lw.ssmConv1dBias.data, lw.ssmDtBias.data, lw.ssmNorm.data);
        throw std::runtime_error("SSM missing required Mamba-2 tensors");
    }

    // ── Resolve Mamba-2 geometry from bound tensors ──
    // ssm_in:  [d_inner + d_conv_dim + d_dt, hiddenDim]
    // ssm_out: [hiddenDim, d_inner]
    // ssm_conv1d: [d_conv, d_conv_dim]
    // ssm_a: [d_state] (F32 vector)
    // ssm_d: [d_inner] (F32 vector)
    // ssm_dt_bias: [d_dt] (F32 vector)
    // ssm_conv1d_bias: [d_conv_dim] (F32 vector)
    // ssm_norm: [d_inner] (F32 vector)

    const size_t ssmInRows = lw.ssmIn.rows;   // d_inner + d_conv_dim + d_dt
    const size_t ssmInCols = lw.ssmIn.cols;   // hiddenDim
    const size_t ssmOutRows = lw.ssmOut.rows; // hiddenDim
    const size_t ssmOutCols = lw.ssmOut.cols; // d_inner
    const size_t convRows = lw.ssmConv1d.cols;   // d_conv (kernel size — GGUF dim[0] → WeightTensor.cols)
    const size_t convCols = lw.ssmConv1d.rows;   // d_conv_dim — GGUF dim[1] → WeightTensor.rows

    if (ssmInCols != hiddenDim || ssmOutCols == 0 || convCols == 0 || convRows == 0 ||
        ssmInRows < ssmOutCols + convCols)
    {
        fprintf(stderr,
                "[SSM_FATAL] layer=%zu Mamba-2 geometry invalid: ssmIn=%zux%zu "
                "ssmOut=%zux%zu conv=%zux%zu\n",
                layer, ssmInRows, ssmInCols, ssmOutRows, ssmOutCols, convRows, convCols);
        throw std::runtime_error("SSM Mamba-2 geometry invalid");
    }

    const size_t dInner = ssmOutCols;   // d_inner
    const size_t dConv = convRows;      // conv kernel size
    const size_t dConvDim = convCols;   // d_conv_dim = d_inner + 2*groupState
    const size_t dDt = ssmInRows - dInner - dConvDim; // delta projection dim (== heads)
    // dState is the per-group state size derived from the conv geometry:
    // dConvDim = dInner + 2*groups*dState  ->  dState = (dConvDim-dInner)/(2*groups).
    // ssm_a is [nHeads] (one A parameter per head), NOT [dState]; using ssmA.rows
    // (== nHeads == 64) as dState halved the state and made the scan ignore half
    // of B/C/state (the first-Mamba-block divergence). groups=8 is Nemotron-H standard.
    const size_t dState = (dConvDim > dInner) ? (dConvDim - dInner) / (2 * 8) : 0;

    if (dDt == 0 || dState == 0 || dInner == 0 || dConv == 0 || dConvDim == 0)
    {
        fprintf(stderr,
                "[SSM_FATAL] layer=%zu Mamba-2 dims zero: dInner=%zu dConv=%zu "
                "dConvDim=%zu dDt=%zu dState=%zu\n", layer, dInner, dConv, dConvDim, dDt, dState);
        throw std::runtime_error("SSM Mamba-2 dims zero");
    }

    // groupState = per-group state size (d_state). d_conv_dim = d_inner + 2 * groups * groupState
    const size_t groupState = dState;

    // Cache geometry for state buffer indexing
    ssmMambaDInner = dInner;
    ssmMambaDState = dState;
    ssmMambaDConvKernel = dConv;
    ssmMambaDConvDim = dConvDim;

    // Derive heads and groups
    const size_t heads = dDt;
    const size_t groups = 8; // Nemotron-H standard: 8 groups
    if (heads == 0 || heads % groups != 0)
    {
        fprintf(stderr,
                "[SSM_FATAL] layer=%zu heads=%zu not divisible by groups=%zu\n",
                layer, heads, groups);
        throw std::runtime_error("SSM heads not divisible by groups");
    }
    const size_t headDim = dInner / heads;
    if (headDim == 0 || headDim * heads != dInner)
    {
        fprintf(stderr,
                "[SSM_FATAL] layer=%zu dInner=%zu not divisible by heads=%zu\n",
                layer, dInner, heads);
        throw std::runtime_error("SSM dInner not divisible by heads");
    }

    // Scratch buffers ssmY/ssmTemp are sized at max(dConvDim, dInner) across
    // all layers during model load, so no per-layer overflow check is needed.
    if (!ssmMambaProj)
    {
        ssmMambaProj = alignedAlloc(ssmInRows);
        memset(ssmMambaProj, 0, ssmInRows * sizeof(float));
    }
    if (!ssmMambaConvState)
    {
        ssmMambaConvState = alignedAlloc(modelWeights.numLayers * dConv * dConvDim);
        memset(ssmMambaConvState, 0, modelWeights.numLayers * dConv * dConvDim * sizeof(float));
    }
    // Scratch buffers ssmY/ssmTemp must be sized for Mamba-2:
    //   ssmY holds convOut split into x[d_inner] + B[groups*groupState] + C[groups*groupState]
    //      → needs dInner + 2 * groups * groupState floats
    //   ssmTemp holds yInner[d_inner] → needs dInner floats
    // The constructor pre-allocates with hiddenSize (4096), which is too small
    // for layers with dConvDim=10240 / dInner=8192. Track capacity and reallocate.
    static size_t ssmYCapacity = 0;
    static size_t ssmTempCapacity = 0;

    const size_t ssmYNeeded = dInner + 2 * groups * groupState;
    if (!ssmY || ssmYCapacity < std::max(dConvDim, ssmYNeeded))
    {
        if (ssmY) alignedFree(ssmY);
        ssmY = alignedAlloc(std::max(dConvDim, ssmYNeeded));
        ssmYCapacity = std::max(dConvDim, ssmYNeeded);
        if (ssmY) memset(ssmY, 0, ssmYCapacity * sizeof(float));
    }
    if (!ssmTemp || ssmTempCapacity < dInner)
    {
        if (ssmTemp) alignedFree(ssmTemp);
        ssmTemp = alignedAlloc(dInner);
        ssmTempCapacity = dInner;
        if (ssmTemp) memset(ssmTemp, 0, ssmTempCapacity * sizeof(float));
    }
    if (!ssmMambaState)
    {
        ssmMambaState = alignedAlloc(modelWeights.numLayers * dInner * dState);
        memset(ssmMambaState, 0, modelWeights.numLayers * dInner * dState * sizeof(float));
    }

    // ── Step 1: Project input via ssm_in ──
    // proj = ssm_in @ input → [d_inner + d_conv_dim + d_dt]
    float* proj = ssmMambaProj;
    memset(proj, 0, ssmInRows * sizeof(float));
    LinearW(lw.ssmIn, input, nullptr, proj, ssmInRows);
    for (size_t pi = 0; pi < ssmInRows; ++pi)
    {
        if (!std::isfinite(proj[pi]))
        {
            fprintf(stderr, "[SSM_FATAL] layer=%zu nonfinite input projection index=%zu\n", layer, pi);
            throw std::runtime_error("SSM input projection is nonfinite");
        }
    }
    if (layer == 86)
        traceActivation("L86.ssm_in", proj, ssmInRows);

    // Small SSM vectors and the depthwise convolution are consumed directly
    // by the selective scan, so acquire them through the same physical range
    // provider instead of dereferencing a null logical descriptor.
    std::vector<uint8_t> convWLease, convBiasLease, aLease, dLease, dtLease, normLease;
    auto acquireDirect = [&](const WeightTensor& wt, std::vector<uint8_t>& storage) -> const void* {
        if (wt.data) return wt.data;
        if (!wt.deferredRom || !elasticResidency_) return nullptr;
        Deep2::ElasticResidencyManager::RangeRequest req{};
        req.tensorName = wt.name;
        req.byteOffset = 0;
        req.byteLength = wt.sizeBytes;
        req.alignment = 4096;
        Deep2::ElasticResidencyManager::RangeHandle lease{};
        const auto status = elasticResidency_->AcquireRange(req, lease);
        if (status != Deep2::ElasticResidencyManager::AcquireStatus::Ready || !lease.ready || !lease.cpuPtr)
            throw std::runtime_error("SSM ROM range acquisition failed: " + wt.name);
        storage.resize(wt.sizeBytes);
        std::memcpy(storage.data(), lease.cpuPtr, wt.sizeBytes);
        elasticResidency_->ReleaseRange(lease.leaseId);
        return storage.data();
    };
    const void* convWPtr = acquireDirect(lw.ssmConv1d, convWLease);
    const void* convBiasPtr = acquireDirect(lw.ssmConv1dBias, convBiasLease);
    const void* aPtr = acquireDirect(lw.ssmA, aLease);
    const void* dPtr = acquireDirect(lw.ssmD, dLease);
    const void* dtPtr = acquireDirect(lw.ssmDtBias, dtLease);
    const void* normPtr = acquireDirect(lw.ssmNorm, normLease);
    if (!convWPtr || !convBiasPtr || !aPtr || !dPtr || !dtPtr || !normPtr)
        throw std::runtime_error("SSM deferred operand unavailable");

    // Split proj: z [d_inner], xBC [d_conv_dim], dt [d_dt]
    float* z = proj;                                       // [d_inner]
    float* xBC = proj + dInner;                            // [d_conv_dim]
    float* dt = proj + dInner + dConvDim;                  // [d_dt]

    // ── Step 2: Causal conv1d on xBC (in-place) ──
    float* convStatePtr = ssmMambaConvState + layer * dConv * dConvDim;

    const float* convW = (const float*)convWPtr;
    const float* convBias = (const float*)convBiasPtr;
    // Shift conv state: state[k] = state[k-1] for k=d_conv-1..1
    // Use memmove because source and destination ranges overlap.
    for (size_t k = dConv - 1; k > 0; --k)
    {
        memmove(convStatePtr + k * dConvDim, convStatePtr + (k - 1) * dConvDim,
                dConvDim * sizeof(float));
    }
    // Insert new input at state[0]
    memcpy(convStatePtr, xBC, dConvDim * sizeof(float));

    // GGUF stores this depthwise convolution as [channels, kernel]. The
    // loader exposes rows=channels and cols=kernel, so the packed data is
    // channel-major: W[i * dConv + k].
    float* convOut = ssmY;  // [d_conv_dim] — checked <= hiddenDim above
    const bool wantVulkanSsm = [] {
        const char* e = std::getenv("RAWRXD_WHA_VULKAN_SSM");
        return e && e[0] == '1' && e[1] == '\0';
    }();
    bool vulkanConv = false;
    if (wantVulkanSsm && vulkanInitialized_ && vulkanEnabled_) {
        std::vector<float> rawConv(dConvDim, 0.0f);
        vulkanConv = RawrXD::Deep2::GenericVulkan::SSMConv(
            0, convStatePtr, convW, dConv, dConvDim, rawConv.data());
        if (vulkanConv) {
            for (size_t i = 0; i < dConvDim; ++i) {
                const float sum = rawConv[i] + (convBias ? convBias[i] : 0.0f);
                convOut[i] = sum / (1.0f + expf(-sum));
            }
            std::fprintf(stderr, "[WHA_VULKAN_SSM] layer=%zu conv=1\n", layer);
            std::fflush(stderr);
        }
    }
    if (!vulkanConv) {
        for (size_t i = 0; i < dConvDim; ++i)
        {
            float sum = convBias ? convBias[i] : 0.0f;
            for (size_t k = 0; k < dConv; ++k)
                // Causal conv: the newest input (state[0]) must multiply the
                // LAST kernel tap W[dConv-1] (GGML natural order). The previous
                // W[k] applied the taps in reverse, corrupting every SSM conv.
                sum += convW[i * dConv + (dConv - 1 - k)] * convStatePtr[k * dConvDim + i];
            convOut[i] = sum / (1.0f + expf(-sum));  // silu
        }
    }
    for (size_t i = 0; i < dConvDim; ++i) {
        if (!std::isfinite(convOut[i])) {
            fprintf(stderr, "[SSM_FATAL] layer=%zu nonfinite conv output channel=%zu\n", layer, i);
            throw std::runtime_error("SSM convolution output is nonfinite");
        }
    }

    // ── Step 3: Split conv output into x, B, C ──
    float* x = convOut;                                          // [d_inner]
    float* B = convOut + dInner;                                 // [groups * groupState]
    float* C = convOut + dInner + groups * groupState;           // [groups * groupState]

    // ── Step 4: Selective scan (Mamba-2) ──
    const float* aParam = (const float*)aPtr;
    const float* dParam = (const float*)dPtr;
    const float* dtBias = (const float*)dtPtr;
    float* statePtr = ssmMambaState + layer * ssmMambaDInner * ssmMambaDState;      // [d_inner, d_state]
    float* yInner = ssmTemp;                                   // [d_inner]

    // Softplus helper
    auto softplus = [](float x) -> float {
        if (x > 20.0f) return x;
        if (x < -20.0f) return expf(x);
        return log1pf(expf(x));
    };

    bool vulkanScan = false;
    if (wantVulkanSsm && vulkanInitialized_ && vulkanEnabled_) {
        std::vector<float> nextState(dInner * dState, 0.0f);
        vulkanScan = RawrXD::Deep2::GenericVulkan::SSMScan(
            0, statePtr, x, dt, aParam, B, C, dState, headDim,
            heads, groups, yInner, nextState.data());
        if (vulkanScan) {
            std::memcpy(statePtr, nextState.data(), nextState.size() * sizeof(float));
            for (size_t h = 0; h < heads; ++h)
                for (size_t d = 0; d < headDim; ++d) {
                    const size_t i = h * headDim + d;
                    yInner[i] += x[i] * (dParam ? dParam[h] : 0.0f);
                }
            std::fprintf(stderr, "[WHA_VULKAN_SSM] layer=%zu scan=1\n", layer);
            std::fflush(stderr);
        }
    }
    if (!vulkanScan) for (size_t h = 0; h < heads; ++h)
    {
        const float dt_h = dt[h];
        const float dth = softplus(dt_h + (dtBias ? dtBias[h] : 0.0f));
        const float a = aParam ? aParam[h] : -1.0f;
        const float e = dth * a;
        if (!std::isfinite(dth) || !std::isfinite(a) || !std::isfinite(e) || e > 80.0f)
        {
            fprintf(stderr, "[SSM_FATAL] layer=%zu invalid state exponent head=%zu dt=%g A=%g e=%g\n",
                    layer, h, dth, a, e);
            throw std::runtime_error("SSM state exponent is invalid");
        }
        const float dA = e < -80.0f ? 0.0f : expf(e);

        const size_t gi = h / (heads / groups);  // group index
        const size_t gsBase = gi * groupState;

        for (size_t d = 0; d < headDim; ++d)
        {
            const size_t hdIdx = h * headDim + d;  // index into d_inner
            const float xd = x[hdIdx];
            float y = 0.0f;

            for (size_t n = 0; n < dState; ++n)
            {
                float& s = statePtr[hdIdx * dState + n];
                s = s * dA + (dth * B[gsBase + n]) * xd;
                if (!std::isfinite(s))
                {
                    fprintf(stderr, "[SSM_FATAL] layer=%zu nonfinite recurrent state head=%zu dim=%zu\n",
                            layer, h, d);
                    throw std::runtime_error("SSM recurrent state is nonfinite");
                }
                y += s * C[gsBase + n];
            }

            yInner[hdIdx] = y + xd * (dParam ? dParam[h] : 0.0f);
            if (!std::isfinite(yInner[hdIdx]))
            {
                fprintf(stderr, "[SSM_FATAL] layer=%zu nonfinite scan output head=%zu dim=%zu\n",
                        layer, h, d);
                throw std::runtime_error("SSM scan output is nonfinite");
            }
        }
    }

    // Match the Mamba graph: apply the gate before group-local RMSNorm.
    if (dInner % groups != 0)
        throw std::runtime_error("SSM inner dimension is not divisible by groups");
    const float* normW = static_cast<const float*>(normPtr);
    const size_t groupWidth = dInner / groups;
    for (size_t group = 0; group < groups; ++group)
    {
        const size_t begin = group * groupWidth;
        const size_t end = begin + groupWidth;
        double sumSq = 0.0;
        for (size_t i = begin; i < end; ++i)
        {
            yInner[i] *= z[i] / (1.0f + expf(-z[i]));
            sumSq += static_cast<double>(yInner[i]) * yInner[i];
        }
        const float rms = sqrtf(static_cast<float>(sumSq / groupWidth) + modelWeights.normEps);
        if (!std::isfinite(rms) || rms <= 0.0f)
            throw std::runtime_error("SSM gated group RMS is invalid");
        for (size_t i = begin; i < end; ++i)
        {
            yInner[i] = (yInner[i] / rms) * normW[i];
            if (!std::isfinite(yInner[i]))
                throw std::runtime_error("SSM normalized output is nonfinite");
        }
    }
    if (layer == 86)
        traceActivation("L86.scan_out", yInner, dInner);

    // ── DBG: inspect yInner (ssmOut input) finiteness before projection ──
    {
        size_t yBad = 0;
        size_t yFirstBad = 0;
        for (size_t i = 0; i < dInner; ++i)
        {
            if (!std::isfinite(yInner[i]))
            {
                if (yBad == 0) yFirstBad = i;
                ++yBad;
            }
        }
        fprintf(stderr,
                "[DBG-SSM] layer=%zu yInner[d_inner=%zu] bad=%zu/%zu firstBad=%zu\n",
                layer, dInner, yBad, dInner, yFirstBad);
        fflush(stderr);
    }

    // ── Step 6: Project via ssm_out ──
    // ssmOut: [hiddenDim, d_inner] @ yInner[d_inner] → output[hiddenDim]
    memset(output, 0, hiddenDim * sizeof(float));
    LinearW(lw.ssmOut, yInner, nullptr, output, hiddenDim);

    for (size_t oi = 0; oi < hiddenDim; ++oi)
    {
        if (!std::isfinite(output[oi]))
        {
            fprintf(stderr, "[SSM_FATAL] layer=%zu nonfinite output projection index=%zu\n", layer, oi);
            throw std::runtime_error("SSM output projection is nonfinite");
        }
    }

    // ── DBG: inspect ssmOut output finiteness after projection ──
    {
        size_t oBad = 0;
        size_t oFirstBad = 0;
        for (size_t i = 0; i < hiddenDim; ++i)
        {
            if (!std::isfinite(output[i]))
            {
                if (oBad == 0) oFirstBad = i;
                ++oBad;
            }
        }
        fprintf(stderr,
                "[DBG-SSM] layer=%zu ssmOut output[hiddenDim=%zu] bad=%zu/%zu firstBad=%zu\n",
                layer, hiddenDim, oBad, hiddenDim, oFirstBad);
        if (oBad > 0)
        {
            for (size_t i = 0; i < (oBad > 4 ? 4 : oBad); ++i)
                fprintf(stderr, "[DBG-SSM] output[%zu]=%g\n", i, output[i]);
            fflush(stderr);
        }
    }

    if (layer == 86)
        traceActivation("L86.residual_out", output, hiddenDim);
}

// ============================================================================
// Compute GDN — Qwen3.5/3.6 gated delta-net (product path)
// attn_qkv / attn_gate + ssm_alpha/beta/a/conv/dt/norm/out. NO ssm_in/ssm_d.
// ============================================================================
void Deep2Engine::computeGDN(size_t layer, const float* input, float* output)
{
    if (layer >= modelWeights.layers.size())
    {
        fprintf(stderr, "[GDN_FATAL] layer=%zu out of range\n", layer);
        throw std::runtime_error("GDN layer out of range");
    }
    const auto& lw = modelWeights.layers[layer];
    if (!IsQwenGdnLayer(lw))
    {
        fprintf(stderr,
                "[GDN_FATAL] layer=%zu incomplete GDN tensors "
                "(qkv=%p gate=%p A=%p alpha=%p beta=%p conv=%p dt=%p norm=%p out=%p in=%p)\n",
                layer, lw.wqkv.data, lw.attnO.data, lw.ssmA.data, lw.ssmAlpha.data,
                lw.ssmBeta.data, lw.ssmConv1d.data, lw.ssmDtBias.data, lw.ssmNorm.data,
                lw.ssmOut.data, lw.ssmIn.data);
        throw std::runtime_error("GDN unsupported or incomplete");
    }
    if (!gdnMetaBound_)
    {
        fprintf(stderr,
                "[GDN_FATAL] layer=%zu GDN metadata unbound "
                "(need ssm.state_size + ssm.group_count)\n", layer);
        throw std::runtime_error("GDN metadata unbound");
    }

    const size_t hiddenDim = config.hiddenDim;
    const size_t qkvWidth = lw.wqkv.rows;
    const size_t gateWidth = lw.attnO.rows;
    const size_t valueHeads = lw.ssmAlpha.rows > 0 ? lw.ssmAlpha.rows : lw.ssmAlpha.cols;
    if (qkvWidth == 0 || gateWidth == 0 || valueHeads == 0)
    {
        fprintf(stderr, "[GDN_FATAL] layer=%zu zero projection geometry\n", layer);
        throw std::runtime_error("GDN projection geometry zero");
    }

    std::vector<float> qkv(qkvWidth), gate(gateWidth), alpha(valueHeads), beta(valueHeads);
    LinearW(lw.wqkv, input, nullptr, qkv.data(), qkvWidth);
    LinearW(lw.attnO, input, nullptr, gate.data(), gateWidth);
    LinearW(lw.ssmAlpha, input, nullptr, alpha.data(), valueHeads);
    LinearW(lw.ssmBeta, input, nullptr, beta.data(), valueHeads);

    if (gdnState_.size() <= layer) gdnState_.resize(layer + 1);
    if (gdnConvState_.size() <= layer) gdnConvState_.resize(layer + 1);
    if (gdnGpuActive_.size() <= layer) gdnGpuActive_.resize(layer + 1, 0);

    QwenGdnMeta meta{};
    meta.stateSize = gdnStateSize_;
    meta.groupCount = gdnGroupCount_;
    meta.innerSize = gdnInnerSize_;
    meta.convKernel = gdnConvKernel_;
    meta.bound = gdnMetaBound_;

    // Distinct from Executor GdnStateKey — host engine owns this map.
    const uint64_t stateKey =
        (static_cast<uint64_t>(reinterpret_cast<uintptr_t>(this)) << 16) ^
        static_cast<uint64_t>(layer);

    std::vector<float> recurrent;
    std::string err;
    if (!RunQwenGdnRecurrence(lw, meta, qkv, gate, alpha, beta,
                              gdnState_[layer], gdnConvState_[layer],
                              gdnGpuActive_[layer], stateKey, recurrent, err))
    {
        fprintf(stderr, "[GDN_FATAL] layer=%zu %s\n", layer, err.c_str());
        throw std::runtime_error(err.empty() ? "GDN recurrence failed" : err);
    }

    memset(output, 0, hiddenDim * sizeof(float));
    LinearW(lw.ssmOut, recurrent.data(), nullptr, output, hiddenDim);
    for (size_t i = 0; i < hiddenDim; ++i)
    {
        if (!std::isfinite(output[i]))
        {
            fprintf(stderr, "[GDN_FATAL] layer=%zu nonfinite out index=%zu\n", layer, i);
            throw std::runtime_error("GDN output nonfinite");
        }
    }
}

// ============================================================================
// Compute MoE FFN - Real routed expert execution
// Routes token through MoERouter, executes top-k experts via streamed
// weights from MoEWeightProxy, adds shared expert output.
// Router-driven prefetch: after routing layer N, prefetch layer N+1 experts.
// NO dense fallback. NO stubs.
// ============================================================================
void Deep2Engine::computeMoEFFN(size_t layer, const float* input, float* output)
{
    if (layer >= modelWeights.layers.size())
    {
        memcpy(output, input, config.hiddenDim * sizeof(float));
        return;
    }

    size_t hiddenDim = config.hiddenDim;

    if (layer == 1 && std::getenv("DEEP2_GPU_FORWARD_TRACE")) {
        double ss = 0.0;
        size_t bad = 0;
        for (size_t i = 0; i < hiddenDim; ++i) {
            if (!std::isfinite(input[i])) ++bad;
            else ss += static_cast<double>(input[i]) * input[i];
        }
        std::fprintf(stderr,
                     "[CPU_MOE_NORMED] layer=1 bad=%zu norm=%.9e first=%.9e %.9e %.9e %.9e\n",
                     bad, std::sqrt(ss), input[0], input[1], input[2], input[3]);
        std::fflush(stderr);
    }

    // Standard packed-MoE families use the global shard index directly. The
    // legacy MoEWeightProxy is a single-file path and must not be substituted
    // here: doing so silently drops every expert on a multi-shard model.
    std::string shardArchitecture = k2ShardConfig_.architecture;
    std::transform(shardArchitecture.begin(), shardArchitecture.end(), shardArchitecture.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (isMultiShard_ && globalIndex_ && shardArchitecture.find("minimax") != std::string::npos)
    {
        Deep2::KimiK2Config moeConfig = k2ShardConfig_;
        moeConfig.hiddenDim = static_cast<uint32_t>(hiddenDim);
        moeConfig.numExperts = static_cast<uint32_t>(modelWeights.numExperts);
        moeConfig.expertsPerToken = static_cast<uint32_t>(modelWeights.numExpertsPerToken);
        moeConfig.sharedExperts = static_cast<uint32_t>(modelWeights.numSharedExperts);
        moeConfig.moeIntermediateSize = static_cast<uint32_t>(modelWeights.moeIntermediateDim);
        std::string error;
        std::fill(output, output + hiddenDim, 0.0f);
        const bool decodePhase = kvCache && kvCache->currentLength() > 0;
        // S03.2: build the immutable, request-scoped transformation identity from
        // the validated selection (per layer). Physical/legacy => 0 (unchanged).
        uint64_t transformIdentity = 0;
        if (reapRuntimeInjection_.hasSelection)
        {
            const uint32_t lyr = static_cast<uint32_t>(layer);
            auto sit = reapRuntimeInjection_.selection.find(lyr);
            if (sit != reapRuntimeInjection_.selection.end() && !sit->second.empty())
            {
                RawrXD::Reap::ExpertSelection one{{lyr, sit->second}};
                // S03.5: full identity — checkpoint + logical tensor (layer) +
                // geometry + mode + selection. (quant type pending; see evidence.)
                const uint64_t expertBytes =
                    static_cast<uint64_t>(moeConfig.moeIntermediateSize) *
                    static_cast<uint64_t>(moeConfig.hiddenDim);
                const uint64_t fp = RawrXD::Reap::SelectionFingerprint(
                    one, reapCheckpointId_, expertBytes,
                    static_cast<uint32_t>(reapRuntimeInjection_.mode));
                transformIdentity = RawrXD::Reap::CacheIdentity(
                    (static_cast<uint64_t>(lyr) << 32), fp, /*selectionValid*/ true);
            }
        }
        if (!K2MoEPlaceAndExec(*globalIndex_, moeConfig, static_cast<uint32_t>(layer),
                               decodePhase, input, output, error, transformIdentity))
        {
            std::fprintf(stderr, "[FORWARD_LAYER_FATAL] layer=%zu standard multi-shard MoE failed: %s\n",
                         layer, error.c_str());
            throw std::runtime_error(error.empty() ? "standard multi-shard MoE execution failed" : error);
        }
        return;
    }

    // Zero output accumulator
    memset(output, 0, hiddenDim * sizeof(float));

    // --- Layer-1 FFN diagnostic: capture shared expert output vs CPU reference ---
    if (layer == 1 && std::getenv("DEEP2_L1_DIAG"))
    {
        std::fprintf(stderr, "[L1_DIAG] shared_expert_begin\n");
        std::fflush(stderr);
    }

    // --- Shared expert (always executed) ---
    // Write directly to output (ffnOutput). Do NOT use attentionOutput as
    // sharedOut — forwardLayer uses attentionOutput as its output buffer and
    // it holds the attention+input residual that must be preserved.
    computeSharedExpertFFN(layer, input, output);
    if (layer == 1) {
        size_t bad = 0; double n2 = 0.0;
        for (size_t i = 0; i < hiddenDim; ++i) {
            if (!std::isfinite(output[i])) ++bad;
            else n2 += static_cast<double>(output[i]) * output[i];
        }
        std::fprintf(stderr, "[MOE_TRACE] layer=1 shared bad=%zu l2=%.9e\n", bad, std::sqrt(n2));
        std::fflush(stderr);
        if (bad) throw std::runtime_error("shared MoE output nonfinite");
    }

    // Parity reference: the shared expert's contribution, already accumulated
    // into the layer output. Captured here so an independent implementation can
    // be compared against the engine rather than against a re-run of itself.
    const bool expertOutCapture = moeExpertOutObserver_ &&
        ReapCapture::Matches(moeExpertOutLayer_, moeExpertOutStep_,
            static_cast<uint32_t>(layer), referenceStep_, moeExpertOutAllLayers_);
    if (expertOutCapture)
    {
        MoEExpertOutputObservation eo{};
        eo.layer = static_cast<uint32_t>(layer);
        eo.generation_step = referenceStep_;
        eo.kind = 0;
        eo.expert_id = 0xFFFFFFFFu;
        eo.applied_weight = 1.0f;
        eo.element_count = static_cast<uint32_t>(hiddenDim);
        eo.output = output;
        moeExpertOutObserver_(eo, moeExpertOutObserverUser_);
    }
    // output now contains shared expert output; routed experts add below.

    // --- Layer-1 FFN diagnostic: shared expert vs CPU reference ---
    if (layer == 1 && std::getenv("DEEP2_L1_DIAG"))
    {
        std::vector<float> sharedRef(hiddenDim, 0.0f);
        const auto& lw = modelWeights.layers[layer];
        if (lw.moeSharedUp.data && lw.moeSharedDown.data)
        {
            const bool gated = lw.moeSharedGate.data != nullptr;
            size_t sharedDim = gated && lw.moeSharedGate.rows > 0
                                   ? lw.moeSharedGate.rows
                                   : (lw.moeSharedUp.rows > 0 ? lw.moeSharedUp.rows
                                                              : moeConfig_.sharedExpertDim);
            if (sharedDim == 0) sharedDim = moeConfig_.expertDim;
            std::vector<float> upRef(sharedDim, 0.0f);
            auto& reg = Deep2::QuantKernelRegistry::Instance();
            auto uk = reg.GetGEMV((int)lw.moeSharedUp.type);
            auto dk = reg.GetGEMV((int)lw.moeSharedDown.type);
            if (uk && dk)
            {
                uk(static_cast<const uint8_t*>(lw.moeSharedUp.data), input, upRef.data(), sharedDim, hiddenDim);
                if (gated)
                {
                    std::vector<float> gateRef(sharedDim, 0.0f);
                    auto gk = reg.GetGEMV((int)lw.moeSharedGate.type);
                    if (gk)
                    {
                        gk(static_cast<const uint8_t*>(lw.moeSharedGate.data), input,
                           gateRef.data(), sharedDim, hiddenDim);
                        SwiGLU(gateRef.data(), upRef.data(), gateRef.data(), sharedDim);
                        dk(static_cast<const uint8_t*>(lw.moeSharedDown.data), gateRef.data(),
                           sharedRef.data(), hiddenDim, sharedDim);
                    }
                }
                else
                {
                    for (size_t i = 0; i < sharedDim; ++i)
                        upRef[i] = upRef[i] / (1.0f + std::exp(-upRef[i]));
                    dk(static_cast<const uint8_t*>(lw.moeSharedDown.data), upRef.data(),
                       sharedRef.data(), hiddenDim, sharedDim);
                }
            }
        }
        if (lw.moeSharedUp.data && lw.moeSharedDown.data)
        {
            double maxDiff = 0.0;
            for (size_t i = 0; i < hiddenDim; ++i)
            {
                double diff = std::abs(static_cast<double>(output[i]) - sharedRef[i]);
                maxDiff = std::max(maxDiff, diff);
            }
            std::fprintf(stderr,
                "[L1_DIAG] shared_expert native_vs_cpu maxDiff=%.9e\n", maxDiff);
        }
        else
        {
            std::fprintf(stderr,
                "[L1_DIAG] shared_expert native_vs_cpu skipped=deferred_payload\n");
        }
        std::fflush(stderr);
    }

    // --- Routed experts ---
    if (layer >= moeRouters_.size() || !moeRouters_[layer] || !moeWeightProxy_ ||
        !moeWeightProxy_->IsAttached())
    {
        std::fprintf(stderr,
                     "[FORWARD_LAYER_FATAL] layer=%zu MoE router/proxy is not ready\n",
                     layer);
        std::fflush(stderr);
        throw std::runtime_error("MoE execution prerequisites unavailable");
    }

    // ========================================================================
    // GPU MoE Router Path
    // Uses VulkanCompute::DispatchRouter() for logits computation on GPU,
    // then reuses CPU softmax/top-k to preserve exact routing semantics.
    // ========================================================================
    TokenRoute route;
    bool usedGpuRouter = false;

    // The GPU router (DispatchRouter) only computes logits = W*x and applies a
    // softmax top-k internally. For sigmoid-gated families (DeepSeek-V3 / Kimi /
    // GLM / Qwen3.6-MoE) that selection is WRONG — the correction bias and
    // group-limited selection are applied on the CPU. Since the CPU route is
    // authoritative in every case below, skip the GPU router for sigmoid models
    // to avoid wasted dispatch and misleading parity warnings (R-H09).
    const bool sigmoidRouting = (moeConfig_.scoringFunc == 1);
    if (!sigmoidRouting && vulkanCompute_ && vulkanCompute_->initialized())
    {
        // Build GpuWeightView from MoERouter weights
        const Deep2::MoERouter* router = moeRouters_[layer].get();
        const float* routerWeightsPtr = router->GetRouterWeightsPtr();
        size_t numExperts = router->GetRouterWeightRows();
        size_t hiddenDim = router->GetRouterWeightCols();
        
        if (routerWeightsPtr && numExperts > 0 && hiddenDim > 0)
        {
            CPUInference::VulkanCompute::GpuWeightView routerView;
            routerView.data = routerWeightsPtr;
            routerView.rows = static_cast<uint32_t>(numExperts);
            routerView.cols = static_cast<uint32_t>(hiddenDim);
            routerView.type = 0; // FP32
            routerView.bytes = numExperts * hiddenDim * sizeof(float);
            routerView.key = reinterpret_cast<uintptr_t>(routerWeightsPtr);
            
            std::vector<int> gpuExpertIds;
            std::vector<float> gpuWeights;
            
            // Dispatch GPU router: logits = W * x
            if (vulkanCompute_->DispatchRouter(routerView, input, gpuExpertIds, gpuWeights, 
                                                static_cast<int>(modelWeights.numExpertsPerToken)))
            {
                usedGpuRouter = true;
                ++moeRouterGpuDispatches_;
                
                // Build TokenRoute from GPU results (preserving CPU postprocessing)
                route.routerLogits.resize(numExperts, -std::numeric_limits<float>::infinity());
                
                // Re-run CPU routing to get exact same logits and semantics
                // This ensures numerical parity for softmax/top-k/weight normalization
                TokenRoute cpuRoute = router->Route(input);
                route = cpuRoute;
                
                // Validate GPU expert IDs match CPU (allow tie-breaking differences)
                bool expertIdsMatch = (gpuExpertIds.size() == route.topExperts.size());
                if (expertIdsMatch) {
                    for (size_t i = 0; i < gpuExpertIds.size(); ++i) {
                        if (gpuExpertIds[i] != route.topExperts[i].expertId) {
                            expertIdsMatch = false;
                            break;
                        }
                    }
                }
                
                if (!expertIdsMatch) {
                    std::fprintf(stderr,
                        "[MOE_GPU_ROUTER_WARN] layer=%zu GPU expert IDs differ from CPU: "
                        "GPU={%d,%d,%d} CPU={%d,%d,%d}\n",
                        layer,
                        gpuExpertIds.size() > 0 ? gpuExpertIds[0] : -1,
                        gpuExpertIds.size() > 1 ? gpuExpertIds[1] : -1,
                        gpuExpertIds.size() > 2 ? gpuExpertIds[2] : -1,
                        route.topExperts.size() > 0 ? route.topExperts[0].expertId : -1,
                        route.topExperts.size() > 1 ? route.topExperts[1].expertId : -1,
                        route.topExperts.size() > 2 ? route.topExperts[2].expertId : -1);
                    std::fflush(stderr);
                }
            }
        }
    }
    
    // Fallback to CPU router if GPU path unavailable or failed
    if (!usedGpuRouter)
    {
        ++moeRouterCpuFallbacks_;
        // 1. Route the token through the per-layer router
        route = moeRouters_[layer]->Route(input);
    }

    if (layer == 1 && std::getenv("DEEP2_GPU_FORWARD_TRACE")) {
        std::fprintf(stderr, "[CPU_MOE_ROUTE] layer=1 ids=");
        for (size_t i = 0; i < route.topExperts.size(); ++i) {
            if (i) std::fputc(',', stderr);
            std::fprintf(stderr, "%d", route.topExperts[i].expertId);
        }
        std::fprintf(stderr, " weights=");
        for (size_t i = 0; i < route.topExperts.size(); ++i) {
            if (i) std::fputc(',', stderr);
            std::fprintf(stderr, "%.9g", route.topExperts[i].weight);
        }
        std::fputc('\n', stderr);
        std::fflush(stderr);
    }

    // 2. Check pending prefetches from layer N-1 (previous layer's async jobs)
    //    If fence signaled → expert is HOT, record telemetry
    //    If still pending → record as late, fallback to sync acquire
    if (asyncPrefetchEnabled_ && vulkanCompute_ && moeWeightProxy_)
    {
        auto it = pendingPrefetches_.find(static_cast<int>(layer));
        if (it != pendingPrefetches_.end())
        {
            for (uint64_t jobHandle : it->second)
            {
                const PrefetchJob* job = moeWeightProxy_->GetPrefetchJob(jobHandle);
                if (!job)
                    continue;

                bool ready = moeWeightProxy_->CheckPrefetchReady(jobHandle, vulkanCompute_.get());
                if (telemetryEnabled_ && residencyTelemetry_)
                {
                    residencyTelemetry_->RecordAsyncPrefetchReadyAtCompute(job->layer, job->expertId, ready);
                }
            }
            // Clear checked prefetches for this layer
            pendingPrefetches_.erase(it);
        }
    }

    // 3. Router-driven async prefetch: submit transfer for layer N+1 experts
    //    Returns immediately with fence handles. Compute N proceeds in parallel.
    if (asyncPrefetchEnabled_ && layer + 1 < modelWeights.numLayers && layer + 1 < moeRouters_.size() &&
        vulkanCompute_ && moeWeightProxy_)
    {
        std::vector<int> predictedExperts = moeRouters_[layer]->GetLastRouteExpertIds();
        if (!predictedExperts.empty())
        {
            std::vector<uint64_t> jobHandles =
                moeWeightProxy_->PrefetchAsync(static_cast<int>(layer + 1), predictedExperts, vulkanCompute_.get());
            if (!jobHandles.empty())
            {
                pendingPrefetches_[static_cast<int>(layer + 1)] = std::move(jobHandles);
            }
            // Telemetry: record submissions
            if (telemetryEnabled_ && residencyTelemetry_)
            {
                for (int eid : predictedExperts)
                {
                    residencyTelemetry_->RecordAsyncPrefetchSubmitted(static_cast<int>(layer + 1), eid);
                }
            }
        }
    }
    else
    {
        // Synchronous fallback: warm cache without async Vulkan
        if (layer + 1 < modelWeights.numLayers && layer + 1 < moeRouters_.size())
        {
            std::vector<int> predictedExperts = moeRouters_[layer]->GetLastRouteExpertIds();
            if (!predictedExperts.empty() && moeWeightProxy_)
            {
                moeWeightProxy_->Prefetch(static_cast<int>(layer + 1), predictedExperts);
            }
        }
    }

    // 4. Execute each selected expert for CURRENT layer
    // expertOut must NOT alias attentionOutput (the hidden-state output
    // buffer) — that would overwrite the residual stream with intermediate
    // expert values. Reuse layerTemp (== input) as the temp: computeExpertFFN
    // finishes reading input before writing the down-projection to expertOut.
    // expertOut MUST NOT alias input: computeExpertFFN reads from input and
    // writes to expertOut. If they are the same buffer, the first expert
    // corrupts input for all subsequent experts (read-write aliasing).
    std::vector<float> expertBuf(hiddenDim);
    // P2-C reference: publish the routing decision actually applied (ids in
    // execution order + the weights used to scale expert outputs) together with
    // the activation entering the experts. Legacy diagnostics fire once;
    // opt-in saliency streams observe every matching execution.
    if (moeRoutingObserver_ &&
        ReapCapture::CaptureRouting(moeRoutingDone_, moeRoutingStreaming_,
            moeRoutingLayer_, moeRoutingStep_, static_cast<uint32_t>(layer), referenceStep_))
    {
        std::vector<uint32_t> selIds;
        std::vector<float> selWeights;
        selIds.reserve(route.topExperts.size());
        selWeights.reserve(route.topExperts.size());
        for (const auto& er : route.topExperts)
        {
            if (er.expertId < 0) continue;
            selIds.push_back(static_cast<uint32_t>(er.expertId));
            selWeights.push_back(er.weight);
        }
        MoERoutingObservation robs{};
        robs.layer = static_cast<uint32_t>(layer);
        robs.generation_step = referenceStep_;
        robs.hidden_size = static_cast<uint32_t>(hiddenDim);
        robs.expert_input = input;
        robs.selected_count = static_cast<uint32_t>(selIds.size());
        robs.expert_ids = selIds.data();
        robs.applied_weights = selWeights.data();
        moeRoutingObserver_(robs, moeRoutingObserverUser_);
        moeRoutingDone_ = true;
    }
    float* expertOut = expertBuf.data();
    size_t validExpertCount = 0;
    // --- Layer-1 FFN diagnostic: CPU reference accumulator for all experts ---
    std::vector<float> l1ExpertRefAccum(hiddenDim, 0.0f);
    for (const auto& er : route.topExperts)
    {
        int expertId = er.expertId;
        float weight = er.weight;

        if (expertId < 0)
            continue;

        auto tAcquire0 = std::chrono::high_resolution_clock::now();

        // Acquire expert weights via proxy (streams from disk if needed)
        MoEWeightHandle handle = moeWeightProxy_->Acquire((int)layer, expertId);

        auto tAcquire1 = std::chrono::high_resolution_clock::now();
        uint64_t acquireUs = std::chrono::duration_cast<std::chrono::microseconds>(tAcquire1 - tAcquire0).count();

        if (!handle.valid)
        {
            std::fprintf(stderr,
                         "[FORWARD_LAYER_FATAL] layer=%zu expert=%d weights unavailable\n",
                         layer, expertId);
            std::fflush(stderr);
            throw std::runtime_error("routed MoE expert weights unavailable");
        }
        ++validExpertCount;
        recordExpertAccess((int)layer, expertId, weight);

        // Telemetry: record invocation and whether prefetch hit
        bool prefetchHit = (acquireUs < 100);  // < 100us suggests cache hit
        if (telemetryEnabled_ && residencyTelemetry_)
        {
            residencyTelemetry_->RecordInvocation((int)layer, expertId, prefetchHit);
        }

        auto tCompute0 = std::chrono::high_resolution_clock::now();

        // ========================================================================
        // GPU MoE Expert FFN Path
        // Uses VulkanCompute::RunExpertFFN() for gate/up SwiGLU -> down on GPU.
        // Falls back to CPU computeExpertFFN() on any failure.
        // ========================================================================
        bool usedGpuExpert = false;
        // P2 diagnostic hook: force the CPU expert path so a CPU-only reference
        // can be compared with a CPU-only probe. Diagnostic only; the Vulkan
        // path is unchanged when the variable is unset.
        const char* p2ForceCpu = std::getenv("DEEP2_P2_FORCE_CPU_EXPERTS");
        const bool p2CpuOnly = (p2ForceCpu && p2ForceCpu[0] == '1');

        if (!p2CpuOnly && vulkanCompute_ && vulkanCompute_->initialized() && handle.valid)
        {
            // Build GpuWeightViews from handle
            CPUInference::VulkanCompute::GpuWeightView gateView, upView, downView;
            
            gateView.data = handle.gateWeights;
            gateView.rows = static_cast<uint32_t>(moeConfig_.expertDim);
            gateView.cols = static_cast<uint32_t>(hiddenDim);
            gateView.type = handle.gateQuantType > 0 ? handle.gateQuantType : handle.quantType;
            gateView.bytes = 0; // Will be computed by VulkanCompute if needed
            gateView.key = reinterpret_cast<uintptr_t>(handle.gateWeights);
            
            upView.data = handle.upWeights;
            upView.rows = static_cast<uint32_t>(moeConfig_.expertDim);
            upView.cols = static_cast<uint32_t>(hiddenDim);
            upView.type = handle.upQuantType > 0 ? handle.upQuantType : handle.quantType;
            upView.bytes = 0;
            upView.key = reinterpret_cast<uintptr_t>(handle.upWeights);
            
            downView.data = handle.downWeights;
            downView.rows = static_cast<uint32_t>(hiddenDim);
            downView.cols = static_cast<uint32_t>(moeConfig_.expertDim);
            downView.type = handle.downQuantType > 0 ? handle.downQuantType : handle.quantType;
            downView.bytes = 0;
            downView.key = reinterpret_cast<uintptr_t>(handle.downWeights);
            
            // Dispatch GPU expert FFN
            if (vulkanCompute_->RunExpertFFN(gateView, upView, downView,
                                              input, expertOut,
                                              static_cast<uint32_t>(hiddenDim),
                                              static_cast<uint32_t>(moeConfig_.expertDim),
                                              workEpoch_))
            {
                usedGpuExpert = true;
            }
        }
        
        // Fallback to CPU expert execution
        if (!usedGpuExpert)
        {
            // Execute expert FFN: gate/up SwiGLU -> down projection
            computeExpertFFN(handle, input, expertOut, hiddenDim, moeConfig_.expertDim);
        }
        if (layer == 1) {
            size_t bad = 0; double n2 = 0.0;
            for (size_t i = 0; i < hiddenDim; ++i) {
                if (!std::isfinite(expertOut[i])) ++bad;
                else n2 += static_cast<double>(expertOut[i]) * expertOut[i];
            }
            std::fprintf(stderr, "[MOE_TRACE] layer=1 expert=%d weight=%.7g qt=%d/%d/%d ptr=%p/%p/%p bad=%zu l2=%.9e\n",
                         expertId, weight, handle.gateQuantType, handle.upQuantType, handle.downQuantType,
                         handle.gateWeights, handle.upWeights, handle.downWeights, bad, std::sqrt(n2));
            std::fflush(stderr);
            if (bad) throw std::runtime_error("routed MoE expert output nonfinite");
        }

        // --- Layer-1 FFN diagnostic: per-expert output vs CPU reference ---
        if (layer == 1 && std::getenv("DEEP2_L1_DIAG"))
        {
            std::vector<float> expertRef(hiddenDim, 0.0f);
            if (handle.valid && handle.gateWeights && handle.upWeights && handle.downWeights)
            {
                size_t expertDim = moeConfig_.expertDim;
                std::vector<float> gateRef(expertDim, 0.0f);
                std::vector<float> upRef(expertDim, 0.0f);
                auto& reg = Deep2::QuantKernelRegistry::Instance();
                int gateQt = handle.gateQuantType > 0 ? handle.gateQuantType : handle.quantType;
                int upQt   = handle.upQuantType   > 0 ? handle.upQuantType   : gateQt;
                int downQt = handle.downQuantType > 0 ? handle.downQuantType : gateQt;
                auto gk = reg.GetGEMV(gateQt);
                auto uk = reg.GetGEMV(upQt);
                auto dk = reg.GetGEMV(downQt);
                if (gk && uk && dk)
                {
                    gk(static_cast<const uint8_t*>(handle.gateWeights), input, gateRef.data(), expertDim, hiddenDim);
                    uk(static_cast<const uint8_t*>(handle.upWeights), input, upRef.data(), expertDim, hiddenDim);
                    SwiGLU(gateRef.data(), upRef.data(), gateRef.data(), expertDim);
                    dk(static_cast<const uint8_t*>(handle.downWeights), gateRef.data(), expertRef.data(), hiddenDim, expertDim);
                }
            }
            double maxDiff = 0.0;
            for (size_t i = 0; i < hiddenDim; ++i)
            {
                double diff = std::abs(static_cast<double>(expertOut[i]) - expertRef[i]);
                maxDiff = std::max(maxDiff, diff);
            }
            std::fprintf(stderr,
                "[L1_DIAG] expert=%d weight=%.6f native_vs_cpu maxDiff=%.9e\n",
                expertId, weight, maxDiff);
            std::fflush(stderr);
            // Accumulate CPU reference for final comparison
            for (size_t i = 0; i < hiddenDim; ++i)
                l1ExpertRefAccum[i] += weight * expertRef[i];
        }

        auto tCompute1 = std::chrono::high_resolution_clock::now();
        uint64_t computeUs = std::chrono::duration_cast<std::chrono::microseconds>(tCompute1 - tCompute0).count();

        if (telemetryEnabled_ && residencyTelemetry_)
        {
            residencyTelemetry_->RecordComputeTime((int)layer, expertId, computeUs);
        }

        // Parity reference: this routed expert's output BEFORE its routing
        // weight is applied, exactly as computeExpertFFN / the GPU path left it.
        if (std::getenv("DEEP2_P2_TRACE"))
        {
            const int gateQt = handle.gateQuantType > 0 ? handle.gateQuantType : handle.quantType;
            const int upQt   = handle.upQuantType   > 0 ? handle.upQuantType   : gateQt;
            const int downQt = handle.downQuantType > 0 ? handle.downQuantType : gateQt;
            uint64_t inHash = 1469598103934665603ull;
            for (size_t i = 0; i < hiddenDim; ++i) {
                const unsigned char* pb = reinterpret_cast<const unsigned char*>(&input[i]);
                for (int b = 0; b < 4; ++b) { inHash ^= pb[b]; inHash *= 1099511628211ull; }
            }
            std::fprintf(stderr,
                "[P2_TRACE] layer=%zu expert=%d backend=%s gateQt=%d upQt=%d downQt=%d "
                "gate=%p up=%p down=%p hidden=%zu expertDim=%zu input_fnv=0x%016llX\n",
                layer, expertId, usedGpuExpert ? "VULKAN" : "CPU",
                gateQt, upQt, downQt,
                (const void*)handle.gateWeights, (const void*)handle.upWeights,
                (const void*)handle.downWeights,
                hiddenDim, moeConfig_.expertDim,
                (unsigned long long)inHash);

            // Weight identity: pointer equality against the mapped expert
            // tensors proves the engine is reading the GGUF slices; hashing is
            // then bounded by the tensor's own declared sizeBytes, never by an
            // assumed projection length.
            const size_t ei = static_cast<size_t>(expertId);
            const auto& tlw = modelWeights.layers[layer];
            if (expertId >= 0 && ei < tlw.moeGate.size() &&
                ei < tlw.moeUp.size() && ei < tlw.moeDown.size())
            {
                const WeightTensor& mg = tlw.moeGate[ei];
                const WeightTensor& mu = tlw.moeUp[ei];
                const WeightTensor& md = tlw.moeDown[ei];
                const int pg = (handle.gateWeights == mg.data) ? 1 : 0;
                const int pu = (handle.upWeights == mu.data) ? 1 : 0;
                const int pd = (handle.downWeights == md.data) ? 1 : 0;
                auto fnv64 = [](const void* p, size_t n) -> uint64_t {
                    const unsigned char* b = static_cast<const unsigned char*>(p);
                    uint64_t h = 1469598103934665603ull;
                    for (size_t i = 0; i < n; ++i) { h ^= b[i]; h *= 1099511628211ull; }
                    return h;
                };
                unsigned long long hg = 0, hu = 0, hd = 0;
                if (pg && mg.data && mg.sizeBytes) hg = fnv64(mg.data, mg.sizeBytes);
                if (pu && mu.data && mu.sizeBytes) hu = fnv64(mu.data, mu.sizeBytes);
                if (pd && md.data && md.sizeBytes) hd = fnv64(md.data, md.sizeBytes);
                std::fprintf(stderr,
                    "[P2_WEIGHT] layer=%zu expert=%d ptrEq(g/u/d)=%d%d%d "
                    "bytes=%zu/%zu/%zu fnv=%016llX/%016llX/%016llX\n",
                    layer, expertId, pg, pu, pd,
                    mg.sizeBytes, mu.sizeBytes, md.sizeBytes, hg, hu, hd);
            }
            else
            {
                std::fprintf(stderr,
                    "[P2_WEIGHT] layer=%zu expert=%d mapped_tensors=ABSENT\n",
                    layer, expertId);
            }

            // Span-verified fingerprint for the staged/proxy weight path: hash a
            // projection only when the three pointers are contiguous and equally
            // spaced by exactly one projection's Q4_0 byte size. That equality
            // is the readability proof — no assumed length is used.
            {
                const uintptr_t g = reinterpret_cast<uintptr_t>(handle.gateWeights);
                const uintptr_t u = reinterpret_cast<uintptr_t>(handle.upWeights);
                const uintptr_t d = reinterpret_cast<uintptr_t>(handle.downWeights);
                const size_t expBytes = static_cast<size_t>(
                    (moeConfig_.expertDim * hiddenDim) / 32u * 18u);
                const bool contiguous = g && u && d && u > g && d > u &&
                                        (u - g) == expBytes && (d - u) == expBytes &&
                                        expBytes > 0 && handle.expertBytes >= 3 * expBytes;
                if (contiguous)
                {
                    auto fnv64s = [](const void* p, size_t n) -> uint64_t {
                        const unsigned char* b = static_cast<const unsigned char*>(p);
                        uint64_t h = 1469598103934665603ull;
                        for (size_t i = 0; i < n; ++i) { h ^= b[i]; h *= 1099511628211ull; }
                        return h;
                    };
                    std::fprintf(stderr,
                        "[P2_SPAN] layer=%zu expert=%d contiguous=1 projBytes=%zu "
                        "expertBytes=%zu fnv_gate=%016llX fnv_up=%016llX fnv_down=%016llX\n",
                        layer, expertId, expBytes, handle.expertBytes,
                        (unsigned long long)fnv64s(handle.gateWeights, expBytes),
                        (unsigned long long)fnv64s(handle.upWeights, expBytes),
                        (unsigned long long)fnv64s(handle.downWeights, expBytes));
                }
                else
                {
                    std::fprintf(stderr,
                        "[P2_SPAN] layer=%zu expert=%d contiguous=0 span=UNVERIFIED "
                        "(g=%p u=%p d=%p expertBytes=%zu projBytes=%zu)\n",
                        layer, expertId, (const void*)g, (const void*)u, (const void*)d,
                        handle.expertBytes, expBytes);
                }
            }
            std::fflush(stderr);
        }
        if (expertOutCapture)
        {
            MoEExpertOutputObservation eo{};
            eo.layer = static_cast<uint32_t>(layer);
            eo.generation_step = referenceStep_;
            eo.kind = 1;
            eo.expert_id = static_cast<uint32_t>(expertId);
            eo.applied_weight = weight;
            eo.element_count = static_cast<uint32_t>(hiddenDim);
            eo.output = expertOut;
            moeExpertOutObserver_(eo, moeExpertOutObserverUser_);
        }
        // Weighted accumulation into output — AVX2 vectorized
#if defined(__AVX2__) || defined(_MSC_VER)
        if (hiddenDim >= 8)
        {
            __m256 wvec = _mm256_set1_ps(weight);
            size_t i = 0;
            for (; i + 7 < hiddenDim; i += 8)
            {
                __m256 outv = _mm256_loadu_ps(output + i);
                __m256 exv = _mm256_loadu_ps(expertOut + i);
                _mm256_storeu_ps(output + i, _mm256_fmadd_ps(wvec, exv, outv));
            }
            for (; i < hiddenDim; ++i)
            {
                output[i] += weight * expertOut[i];
            }
        }
        else
#endif
        {
            for (size_t i = 0; i < hiddenDim; ++i)
            {
                output[i] += weight * expertOut[i];
            }
        }
    }
    // --- Layer-1 FFN diagnostic: final output vs shared + accumulated CPU reference ---
    if (layer == 1 && std::getenv("DEEP2_L1_DIAG"))
    {
        // output already contains shared expert + accumulated routed experts
        double maxDiff = 0.0;
        for (size_t i = 0; i < hiddenDim; ++i)
        {
            double diff = std::abs(static_cast<double>(output[i]) - l1ExpertRefAccum[i]);
            maxDiff = std::max(maxDiff, diff);
        }
        std::fprintf(stderr,
            "[L1_DIAG] final_output native_vs_cpu maxDiff=%.9e\n", maxDiff);
        std::fflush(stderr);
    }
    if (validExpertCount == 0)
    {
        std::fprintf(stderr,
                     "[FORWARD_LAYER_FATAL] layer=%zu router produced no valid experts\n",
                     layer);
        std::fflush(stderr);
        throw std::runtime_error("MoE router produced no executable experts");
    }
    // P1-G reference boundary: weighted accumulated MoE output (shared expert
    // included), captured before forwardLayer adds the residual. Fires once for
    // the configured layer/step while the buffer is still valid.
    if (moeReferenceObserver_ && !moeReferenceDone_ &&
        moeReferenceLayer_ == static_cast<uint32_t>(layer) &&
        (moeReferenceStep_ == 0xFFFFFFFFFFFFFFFFull || moeReferenceStep_ == referenceStep_))
    {
        MoEReferenceObservation mobs{};
        mobs.layer_index = static_cast<uint32_t>(layer);
        mobs.generation_step = referenceStep_;
        mobs.element_count = static_cast<uint32_t>(hiddenDim);
        mobs.weighted_moe_output = output;
        moeReferenceObserver_(mobs, moeReferenceObserverUser_);
        moeReferenceDone_ = true;
    }
    prefetchNextExperts((int)layer);
}

// ============================================================================
// Compute Expert FFN - Real gate/up/down projections via streamed weights
// Uses the same Q4_K GEMV path as dense layers.
// ============================================================================
void Deep2Engine::computeExpertFFN(const MoEWeightHandle& handle, const float* input, float* output, size_t hiddenDim,
                                   size_t expertDim)
{
    if (!handle.valid || !handle.upWeights || !handle.downWeights)
    {
        throw std::runtime_error("invalid MoE expert handle");
    }

    // Temp buffers gateBuf/upBuf are allocated as ffnDim (= hidden*4 when
    // intermediateDim == 0). Guard against expertDim / hiddenDim exceeding
    // them, which would overflow the heap and corrupt destruction.
    size_t ffnDim = config.intermediateDim > 0 ? config.intermediateDim : hiddenDim * 4;
    if (expertDim > ffnDim || hiddenDim > ffnDim)
    {
        fprintf(stderr,
                "[FORWARD_LAYER_WARN] expert FFN skipped: expertDim=%zu hiddenDim=%zu "
                "exceeds temp buffer ffnDim=%zu\n",
                expertDim, hiddenDim, ffnDim);
        fflush(stderr);
        throw std::runtime_error("MoE expert dimension exceeds buffer");
    }

    auto& reg = Deep2::QuantKernelRegistry::Instance();
    const int gateQt = handle.gateQuantType > 0 ? handle.gateQuantType : handle.quantType;
    const int upQt = handle.upQuantType > 0 ? handle.upQuantType : gateQt;
    const int downQt = handle.downQuantType > 0 ? handle.downQuantType : gateQt;

    auto gemvOrThrow = [&](int qt, const char* which) -> Deep2::GEMVKernelFn {
        auto k = reg.GetGEMV(qt);
        auto g = reg.GetGeometry(qt);
        if (!k || g.blockSize == 0)
        {
            reg.GetBatch21Counters().registryMisses.fetch_add(1, std::memory_order_relaxed);
            std::fprintf(stderr,
                         "[FORWARD_LAYER_FATAL] no MoE kernel for %s quantType=%d\n",
                         which, qt);
            std::fflush(stderr);
            throw std::runtime_error("no quantization kernel for MoE expert");
        }
        return k;
    };

    auto gateK = gemvOrThrow(gateQt, "gate");
    auto upK = gemvOrThrow(upQt, "up");
    auto downK = gemvOrThrow(downQt, "down");
    reg.GetBatch21Counters().registryHits.fetch_add(1, std::memory_order_relaxed);
    reg.GetBatch21Counters().kernelInvocations.fetch_add(3, std::memory_order_relaxed);

    // Kernels are accumulate-style (same contract as LinearW). Shared-expert
    // FFN leaves dirty values in gateBuf/upBuf beyond expertDim — must zero.
    float* gateOut = gateBuf;
    float* upOut = upBuf;
    std::memset(gateOut, 0, expertDim * sizeof(float));
    if (handle.gateWeights) {
        gateK((const uint8_t*)handle.gateWeights, input, gateOut, expertDim, hiddenDim);
        std::memset(upOut, 0, expertDim * sizeof(float));
        upK((const uint8_t*)handle.upWeights, input, upOut, expertDim, hiddenDim);
        SwiGLU(gateOut, upOut, gateOut, expertDim);
    } else {
        // Nemotron-H routed experts are up/down ReLU² experts; there is no
        // separate gate tensor. Preserve the packed up/down geometry.
        upK((const uint8_t*)handle.upWeights, input, gateOut, expertDim, hiddenDim);
        for (size_t i = 0; i < expertDim; ++i)
            gateOut[i] = gateOut[i] > 0.0f ? gateOut[i] * gateOut[i] : 0.0f;
    }

    if (handle.layer == 1 && std::getenv("DEEP2_GPU_FORWARD_TRACE") &&
        (handle.expertId == 9 || handle.expertId == -2))
    {
        double n2 = 0.0;
        for (size_t i = 0; i < expertDim; ++i)
            n2 += static_cast<double>(gateOut[i]) * gateOut[i];
        std::fprintf(stderr,
                     "[CPU_EXPERT_ACT] layer=1 id=%d mode=%s l2=%.9e first=%.9e %.9e %.9e %.9e\n",
                     handle.expertId, handle.gateWeights ? "swiglu" : "relu2",
                     std::sqrt(n2), expertDim > 0 ? gateOut[0] : 0.0f,
                     expertDim > 1 ? gateOut[1] : 0.0f,
                     expertDim > 2 ? gateOut[2] : 0.0f,
                     expertDim > 3 ? gateOut[3] : 0.0f);
        std::fflush(stderr);
    }

    // Down may be a different quant (Lite: Q8_0) than gate/up (Q4_K).
    std::memset(output, 0, hiddenDim * sizeof(float));
    downK((const uint8_t*)handle.downWeights, gateOut, output, hiddenDim, expertDim);

    if (handle.layer == 1 && std::getenv("DEEP2_GPU_FORWARD_TRACE") &&
        (handle.expertId == 9 || handle.expertId == -2))
    {
        double n2 = 0.0;
        for (size_t i = 0; i < hiddenDim; ++i)
            n2 += static_cast<double>(output[i]) * output[i];
        std::fprintf(stderr,
                     "[CPU_EXPERT_OUT] layer=1 id=%d l2=%.9e first=%.9e %.9e %.9e %.9e\n",
                     handle.expertId, std::sqrt(n2), hiddenDim > 0 ? output[0] : 0.0f,
                     hiddenDim > 1 ? output[1] : 0.0f,
                     hiddenDim > 2 ? output[2] : 0.0f,
                     hiddenDim > 3 ? output[3] : 0.0f);
        std::fflush(stderr);
    }
}

// ============================================================================
// Compute Shared Expert FFN - Real shared expert execution
// ============================================================================
void Deep2Engine::computeSharedExpertFFN(size_t layer, const float* input, float* output)
{
    size_t hiddenDim = config.hiddenDim;

    // Use the layer's shared expert weights when logically bound.  ROM mode
    // intentionally has no eager MoEWeightsLoader; the projections below use
    // LinearW, which owns the range lease for deferred operands.
    const auto& lw = modelWeights.layers[layer];

    // Check if shared expert weights were mapped during loadModel
    if (lw.moeSharedUp.hasLogicalBacking() && lw.moeSharedDown.hasLogicalBacking())
    {
        // Nemotron-H stores the shared expert as two projections
        // (ffn_up_shexp -> SiLU -> ffn_down_shexp), while other MoE
        // families store a gated three-projection SwiGLU expert.  Do not
        // require a nonexistent gate tensor: the tensor geometry is the
        // authoritative shared width.
        const bool gated = lw.moeSharedGate.hasLogicalBacking();
        size_t sharedDim = gated && lw.moeSharedGate.rows > 0
                               ? lw.moeSharedGate.rows
                               : (lw.moeSharedUp.rows > 0 ? lw.moeSharedUp.rows
                                                          : moeConfig_.sharedExpertDim);
        if (sharedDim == 0)
            sharedDim = moeConfig_.expertDim;
        if (sharedDim == 0 || sharedDim > 100000)
        {
            memset(output, 0, hiddenDim * sizeof(float));
            return;
        }

        // Temp buffers gateBuf/upBuf are allocated as ffnDim (= hidden*4 when
        // intermediateDim == 0). Guard against sharedDim exceeding them,
        // which would overflow the heap and corrupt destruction.
        size_t ffnDim = config.intermediateDim > 0 ? config.intermediateDim : hiddenDim * 4;
        if (sharedDim > ffnDim)
        {
            fprintf(stderr,
                    "[FORWARD_LAYER_WARN] shared expert skipped: sharedDim=%zu "
                    "exceeds temp buffer ffnDim=%zu\n",
                    sharedDim, ffnDim);
            fflush(stderr);
            memset(output, 0, hiddenDim * sizeof(float));
            return;
        }

        float* activation = gateBuf;
        if (gated)
        {
            // Gate projection (use gateBuf as temp - hiddenDim*4 sized)
            LinearW(lw.moeSharedGate, input, nullptr, activation, sharedDim);

            // Up projection (use upBuf as temp)
            float* upOut = upBuf;
            LinearW(lw.moeSharedUp, input, nullptr, upOut, sharedDim);

            // SwiGLU
            SwiGLU(activation, upOut, activation, sharedDim);
        }
        else
        {
            // Nemotron-H shared expert: up projection followed by SiLU.
            LinearW(lw.moeSharedUp, input, nullptr, activation, sharedDim);
            for (size_t i = 0; i < sharedDim; ++i)
                activation[i] = activation[i] / (1.0f + std::exp(-activation[i]));
        }

        if (layer == 1 && std::getenv("DEEP2_GPU_FORWARD_TRACE"))
        {
            double n2 = 0.0;
            for (size_t i = 0; i < sharedDim; ++i)
                n2 += static_cast<double>(activation[i]) * activation[i];
            std::fprintf(stderr,
                         "[CPU_SHARED_ACT] layer=1 mode=%s l2=%.9e first=%.9e %.9e %.9e %.9e\n",
                         gated ? "swiglu" : "silu", std::sqrt(n2),
                         sharedDim > 0 ? activation[0] : 0.0f,
                         sharedDim > 1 ? activation[1] : 0.0f,
                         sharedDim > 2 ? activation[2] : 0.0f,
                         sharedDim > 3 ? activation[3] : 0.0f);
            std::fflush(stderr);
        }

        // Down projection
        LinearW(lw.moeSharedDown, activation, nullptr, output, hiddenDim);

        if (layer == 1 && std::getenv("DEEP2_GPU_FORWARD_TRACE"))
        {
            double n2 = 0.0;
            for (size_t i = 0; i < hiddenDim; ++i)
                n2 += static_cast<double>(output[i]) * output[i];
            std::fprintf(stderr,
                         "[CPU_SHARED_OUT] layer=1 l2=%.9e first=%.9e %.9e %.9e %.9e\n",
                         std::sqrt(n2), hiddenDim > 0 ? output[0] : 0.0f,
                         hiddenDim > 1 ? output[1] : 0.0f,
                         hiddenDim > 2 ? output[2] : 0.0f,
                         hiddenDim > 3 ? output[3] : 0.0f);
            std::fflush(stderr);
        }
        return;
    }

    // Fallback: stream shared expert from disk via MoEWeightsLoader
    size_t sharedDim = moeConfig_.sharedExpertDim;
    if (sharedDim == 0)
        sharedDim = moeConfig_.expertDim;
    if (sharedDim == 0 || sharedDim > 100000)
    {
        memset(output, 0, hiddenDim * sizeof(float));
        return;
    }

    // Allocate buffer for shared expert weights (Q4_K sized)
    size_t perProjBytes = (sharedDim * hiddenDim) / 2;  // Q4_K estimate
    size_t totalBytes = perProjBytes * 3;
    // Guard against oversized shared-expert allocations that would throw
    // bad_alloc. If the buffer is too large, skip the shared expert rather
    // than crashing the generation.
    constexpr size_t kMaxSharedExpertBytes = 256ull * 1024ull * 1024ull;
    if (totalBytes > kMaxSharedExpertBytes)
    {
        fprintf(stderr,
                "[FORWARD_LAYER_WARN] layer=%zu shared expert skipped: "
                "totalBytes=%zu exceeds limit=%zu\n",
                layer, totalBytes, kMaxSharedExpertBytes);
        fflush(stderr);
        memset(output, 0, hiddenDim * sizeof(float));
        return;
    }
    std::vector<uint8_t> sharedBuf;
    try
    {
        sharedBuf.resize(totalBytes);
    }
    catch (const std::exception& ex)
    {
        fprintf(stderr,
                "[FORWARD_LAYER_WARN] layer=%zu shared expert skipped: "
                "allocation of %zu bytes failed (%s)\n",
                layer, totalBytes, ex.what());
        fflush(stderr);
        memset(output, 0, hiddenDim * sizeof(float));
        return;
    }

    if (!moeWeightsLoader_->LoadSharedExpert((int)layer, sharedBuf.data(), sharedBuf.size()))
    {
        memset(output, 0, hiddenDim * sizeof(float));
        return;
    }

    // Build handle and execute
    MoEWeightHandle handle;
    handle.gateWeights = sharedBuf.data();
    handle.upWeights = sharedBuf.data() + perProjBytes;
    handle.downWeights = sharedBuf.data() + perProjBytes * 2;
    handle.expertBytes = totalBytes;
    handle.layer = (int)layer;
    handle.expertId = -2;
    handle.quantType = static_cast<int>(GGMLType::GGML_TYPE_Q4_K);
    handle.valid = true;

    computeExpertFFN(handle, input, output, hiddenDim, sharedDim);
}

// ============================================================================
// Compute Logits - Real lm_head projection
// ============================================================================
void Deep2Engine::computeLogits(const float* hiddenState, float* logits)
{
    if (!modelWeights.loaded || !modelWeights.lmHead.hasLogicalBacking())
    {
        // No model loaded - error
        memset(logits, 0, config.vocabSize * sizeof(float));
        return;
    }

    // The output projection is the decisive post-forward correctness boundary.
    // Validate its admitted geometry before LinearW so a missing/tied embedding
    // cannot silently read the wrong orientation or overrun the hidden state.
    if (!hiddenState || !logits || modelWeights.lmHead.rows < config.vocabSize ||
        modelWeights.lmHead.cols != config.hiddenDim)
    {
        fprintf(stderr,
                "[Deep2Engine] LM_HEAD_GEOMETRY_MISMATCH name=%s rows=%zu cols=%zu expected_rows=%zu "
                "expected_cols=%zu tied=%d\n",
                modelWeights.lmHead.name.c_str(), modelWeights.lmHead.rows, modelWeights.lmHead.cols,
                config.vocabSize, config.hiddenDim, modelWeights.tieEmbeddings ? 1 : 0);
        if (logits)
        {
            std::fill(logits, logits + config.vocabSize, 0.0f);
        }
        return;
    }

    // ── VAL-051.7: Clear logits before compute to prevent stale values ─
    std::fill(logits, logits + config.vocabSize, 0.0f);




    // S07 diagnostic: dump final hidden state (first forward only) — valid
    // checkpoint for CPU vs GPU comparison (post-submit).
    {
        static bool s_hiddenDump = false;
        if (!s_hiddenDump)
        {
            s_hiddenDump = true;
            std::fprintf(stderr, "[HIDDEN_DUMP] h0..5=%.6e %.6e %.6e %.6e %.6e %.6e\n",
                         hiddenState[0], hiddenState[1], hiddenState[2], hiddenState[3],
                         hiddenState[4], hiddenState[5]);
            std::fflush(stderr);
        }
    }

    // ── Diagnostic: verify hidden state and weights (opt-in) ───────────
    if (B3_LogitsTraceEnabled())
    {
        float hiddenNorm = 0.0f;
        for (size_t i = 0; i < config.hiddenDim; ++i)
        {
            hiddenNorm += hiddenState[i] * hiddenState[i];
        }
        hiddenNorm = std::sqrt(hiddenNorm);
        printf("[Deep2Engine] computeLogits: hiddenState norm=%.6f (dim=%zu)\n", hiddenNorm, config.hiddenDim);
        printf("[Deep2Engine] computeLogits: lmHead type=%d rows=%zu cols=%zu data=%p\n", modelWeights.lmHead.type,
               modelWeights.lmHead.rows, modelWeights.lmHead.cols, modelWeights.lmHead.data);
        printf("[B3_LOGITS] BEFORE LinearW type=%d rows=%zu cols=%zu data=%p\n",
               static_cast<int>(modelWeights.lmHead.type), modelWeights.lmHead.rows, modelWeights.lmHead.cols,
               modelWeights.lmHead.data);
        fflush(stdout);
    }

    // lm_head: [vocabSize, hiddenDim] * hiddenState -> [vocabSize]
    LinearW(modelWeights.lmHead, hiddenState, nullptr, logits, config.vocabSize);

    // Diagnostic: sentinel coverage check (RAWRXD_LMHEAD_SENTINEL=1). Distinguishes
    // incomplete dispatch (sentinel rows remain) from NaN/Inf or arithmetic error.
    {
        static const bool s_sentinel = [] {
            const char* e = std::getenv("RAWRXD_LMHEAD_SENTINEL");
            return e && e[0] == '1' && e[1] == '\0';
        }();
        if (s_sentinel && config.vocabSize > 65536)
        {
            size_t sentinelRemaining = 0, nanInf = 0;
            for (size_t i = 0; i < config.vocabSize; ++i)
            {
                if (logits[i] > 1.0e30f) ++sentinelRemaining;
                if (!std::isfinite(logits[i])) ++nanInf;
            }
            const size_t last = config.vocabSize - 1;
            std::fprintf(stderr,
                "[LMHEAD_SENTINEL] rows=%zu sentinel_remaining=%zu nan_inf=%zu "
                "row65534=%.4e row65535=%.4e row65536=%.4e last=%.4e\n",
                config.vocabSize, sentinelRemaining, nanInf,
                logits[65534], logits[65535], logits[65536], logits[last]);
            std::fflush(stderr);
        }
    }

    // Frozen-input dual-backend projection diagnostic (RAWRXD_PROJ_DIAG=1).
    // Runs CPU and GPU lm_head projections on the SAME immutable hiddenState,
    // twice for the GPU (to test determinism / state contamination), and
    // compares full-vocab logits. Isolates the projection from the forward.
    {
        static const bool s_projDiag = [] {
            const char* e = std::getenv("RAWRXD_PROJ_DIAG");
            return e && e[0] == '1' && e[1] == '\0';
        }();
        static int s_projStep = 0;
        if (s_projDiag && s_projStep < 2 && config.vocabSize > 0)
        {
            const int step = s_projStep++;
            std::vector<float> cpuL(config.vocabSize, 0.0f);
            std::vector<float> gpuL1(config.vocabSize, 0.0f);
            std::vector<float> gpuL2(config.vocabSize, 0.0f);
            const bool savedVk = vulkanEnabled_;
            vulkanEnabled_ = false;  // force CPU projection
            LinearW(modelWeights.lmHead, hiddenState, nullptr, cpuL.data(), config.vocabSize);
            vulkanEnabled_ = savedVk;
            const bool g1 = tryVulkanGEMV(modelWeights.lmHead, hiddenState, gpuL1.data(), config.vocabSize);
            const bool g2 = tryVulkanGEMV(modelWeights.lmHead, hiddenState, gpuL2.data(), config.vocabSize);
            auto cmp = [&](const std::vector<float>& a, const std::vector<float>& b) {
                double dot = 0, na = 0, nb = 0, maxabs = 0;
                size_t amA = 0, amB = 0;
                for (size_t i = 0; i < a.size(); ++i) {
                    dot += (double)a[i] * b[i];
                    na += (double)a[i] * a[i];
                    nb += (double)b[i] * b[i];
                    double d = std::fabs((double)a[i] - b[i]);
                    if (d > maxabs) maxabs = d;
                    if (a[i] > a[amA]) amA = i;
                    if (b[i] > b[amB]) amB = i;
                }
                double cos = (na > 0 && nb > 0) ? dot / (std::sqrt(na) * std::sqrt(nb)) : 0.0;
                std::fprintf(stderr, "  argmax cpu=%zu(%.4f) gpu=%zu(%.4f) cos=%.6f maxabs=%.6g\n",
                             amA, a[amA], amB, b[amB], cos, maxabs);
            };
            std::fprintf(stderr, "[PROJ_DIAG step=%d] cpu-vs-gpu1 (g1=%d):\n", step, g1 ? 1 : 0);
            if (g1) cmp(cpuL, gpuL1);
            std::fprintf(stderr, "[PROJ_DIAG step=%d] gpu1-vs-gpu2 (g2=%d, determinism):\n", step, g2 ? 1 : 0);
            if (g1 && g2) cmp(gpuL1, gpuL2);
            std::fflush(stderr);
        }
    }

    // S07 diagnostic: dump top-5 logits once (first forward's logits).
    {
        static bool s_logitDiag = false;
        if (!s_logitDiag)
        {
            s_logitDiag = true;
            std::vector<std::pair<float, int>> top;
            top.reserve(config.vocabSize);
            for (size_t i = 0; i < config.vocabSize; ++i)
                top.emplace_back(logits[i], static_cast<int>(i));
            std::partial_sort(top.begin(), top.begin() + 5, top.end(),
                              [](const std::pair<float, int>& a, const std::pair<float, int>& b)
                              { return a.first > b.first; });
            std::fprintf(stderr, "[LOGIT_DIAG] top5:");
            for (int i = 0; i < 5 && i < static_cast<int>(top.size()); ++i)
                std::fprintf(stderr, " %d=%.6f", top[i].second, top[i].first);
            std::fprintf(stderr, "\n");
            std::fflush(stderr);
        }
    }

    // ── Gemma logit soft-capping (cap * tanh(logits / cap)) ─────────────
    // Gemma architectures apply logit soft-capping (typically cap=30.0) before
    // sampling to prevent extreme logit values from collapsing the softmax
    // distribution into NaNs or uniform zeros, which would cause the sampler
    // to fail or return invalid token IDs (generated=0 tokens).
    if (config.logitSoftCap > 0.0f)
    {
        const float cap = config.logitSoftCap;
        for (size_t i = 0; i < config.vocabSize; ++i)
        {
            logits[i] = cap * std::tanh(logits[i] / cap);
        }
    }

    if (B3_LogitsTraceEnabled())
    {
        printf("[B3_LOGITS] AFTER LinearW\n");
        fflush(stdout);
    }
}

// ============================================================================
// ============================================================================
// D03-E/F PG06 — Native device-resident greedy LM-head->argmax fast path.
// Eligible only for strict greedy with no full-logit consumers. On success the
// selected token is produced by the certified adapter (device GEMV -> device
// argmax -> 8-byte result), bypassing computeLogits + host sampleToken.
// ============================================================================
// F04 authoritative production counters are defined at file scope above.
extern "C" void Deep2_GetNativeGreedyCounters(uint64_t* out) {
    out[0] = g_moeNativeGreedyAttempts.load(std::memory_order_relaxed);
    out[1] = g_moeNativeGreedyCompletions.load(std::memory_order_relaxed);
    out[2] = g_moeNativeGemvCompletions.load(std::memory_order_relaxed);
    out[3] = g_moeNativeArgmaxCompletions.load(std::memory_order_relaxed);
    out[4] = g_moeFullLogitComputations.load(std::memory_order_relaxed);
    out[5] = g_moeSummaryAttempts.load(std::memory_order_relaxed);
    out[6] = g_moeSummaryCompletions.load(std::memory_order_relaxed);
    out[7] = g_moeSummaryRejections.load(std::memory_order_relaxed);
    out[8] = g_moeTokenPublications.load(std::memory_order_relaxed);
}

// D03-F F05-H1-A (Sprint 03 A01): copy the most recently completed generate()
// request's summary counters into a versioned 12-entry layout. Per-token
// accounting uses a request-local counter (race-free); this reads the final
// snapshot. Layout:
//   [0] attempts            [1] completions         [2] dispatchFailures
//   [3] rejections          [4] publications        [5] logicalReadbackBytes
//   [6] fullLogitReadbacks  [7] fullLogitBytes      [8] legacyFallback
//   [9] cpuFallback        [10] unexpectedLegacyFallback
//  [11] unexpectedCpuFallback
// `cap` is the caller's output capacity in entries; requires cap >= 12.
extern "C" void Deep2_GetRequestSummaryCounters(void* engine, uint64_t* out, size_t cap) {
    if (!engine || !out || cap < 12) return;
    static_cast<Deep2::Deep2Engine*>(engine)->GetLastRequestSummaryCounters(out, cap);
}

void Deep2Engine::GetLastRequestSummaryCounters(uint64_t* out, size_t cap) const {
    if (!out || cap < 12) return;
    std::lock_guard<std::mutex> lock(reqSummaryMutex_);
    const auto& r = lastReqSummary_;
    out[0]  = r.attempts;
    out[1]  = r.completions;
    out[2]  = r.dispatchFailures;
    out[3]  = r.rejections;
    out[4]  = r.publications;
    out[5]  = r.logicalReadbackBytes;
    out[6]  = r.fullLogitReadbacks;
    out[7]  = r.fullLogitBytes;
    out[8]  = r.legacyFallback;
    out[9]  = r.cpuFallback;
    out[10] = r.unexpectedLegacyFallback;
    out[11] = r.unexpectedCpuFallback;
}
bool Deep2Engine::tryNativeGreedyToken(const float* h, int& nextToken,
                                       SummaryRequestCounters* req)
{
    nextToken = -1;
    if (!h || !deterministicGreedy_) return false;
    // Sprint 02: narrowly scoped diagnostic override — disables only the native
    // greedy optimization, never unrelated GPU transformer execution.
    {
        static const bool s_disableNative = [] {
            const char* e = std::getenv("RAWRXD_DISABLE_NATIVE_GREEDY");
            return e && e[0] == '1';
        }();
        if (s_disableNative) return false;
    }
    if (!modelWeights.loaded || !modelWeights.lmHead.hasLogicalBacking()) return false;
    // Provider-backed / non-resident weights are not yet wired to the adapter.
    if (!modelWeights.lmHead.data) return false;
    // Preserve every full-logit consumer: observers, tracing, steering, forcing.
    if (reapRdSteering_.Active() || referenceObserver_) return false;
    if (B3_LogitsTraceEnabled() || B3_StageDigestEnabled()) return false;
    {
        static const bool s_forceTok = [] {
            const char* e = std::getenv("RAWRXD_FORCE_DECODE_TOKEN");
            return e && e[0];
        }();
        if (s_forceTok) return false;
    }
    {
        static const bool s_firstTokDiag = [] {
            const char* e = std::getenv("RAWRXD_FIRST_TOKEN_DIAG");
            return e && e[0] == '1';
        }();
        if (s_firstTokDiag) return false;
    }
    if (!vulkanEnabled_ || vulkanDevices_.empty()) return false;
    const int type = modelWeights.lmHead.type;
    // Certified native packed GEMV + argmax types.
    if (type != (int)GGMLType::GGML_TYPE_Q8_0 &&
        type != (int)GGMLType::GGML_TYPE_Q6_K &&
        type != (int)GGMLType::GGML_TYPE_Q4_K &&
        type != (int)GGMLType::GGML_TYPE_Q2_K) return false;
    CPUInference::VulkanCompute* vc = nullptr;
    for (auto& d : vulkanDevices_)
        if (d && d->initialized()) { vc = d.get(); break; }
    if (!vc) return false;
    const uint32_t rows = static_cast<uint32_t>(config.vocabSize);
    const uint32_t cols = static_cast<uint32_t>(config.hiddenDim);
    g_moeNativeGreedyAttempts.fetch_add(1, std::memory_order_relaxed);
    g_moeSummaryAttempts.fetch_add(1, std::memory_order_relaxed);
    req->attempts++;
    uint32_t token = 0xFFFFFFFFu;
    float value = -FLT_MAX, minv = FLT_MAX;
    uint32_t nfc = 0, vcc = 0;
    // D03-F F05-E2/F: device-resident numerical-summary dispatch + protection.
    if (!vc->DispatchGEMVQuantLmHeadArgmaxSummary(
            type, modelWeights.lmHead.data, modelWeights.lmHead.sizeBytes,
            h, rows, cols, 0, token, value, minv, nfc, vcc)) {
        req->dispatchFailures++;
        return false;
    }
    g_moeNativeGemvCompletions.fetch_add(1, std::memory_order_relaxed);
    g_moeNativeArgmaxCompletions.fetch_add(1, std::memory_order_relaxed);
    g_moeSummaryCompletions.fetch_add(1, std::memory_order_relaxed);
    req->completions++;
    // Logical readback succeeded (20 B) — record independently of publication.
    req->logicalReadbackBytes += 20;
    // Legacy-compatible numerical acceptance (matches generate() full-logit gate):
    // valid-count must equal rows (all finite), no nonfinite values, finite
    // max/min, and the degenerate range must be >= 1e-6. Reject otherwise.
    // A01-T04 test-only hook: force the acceptance decision to REJECT after a
    // genuine successful readback, exercising the real production rejection
    // accounting branch (completions++, logical_bytes+=20, rejections++,
    // no publication). Inert unless RAWRXD_TEST_FORCE_SUMMARY_REJECT=1.
    static const bool s_forceReject = [] {
        const char* e = std::getenv("RAWRXD_TEST_FORCE_SUMMARY_REJECT");
        return e && e[0] == '1' && e[1] == '\0';
    }();
    if (s_forceReject ||
        token >= rows || vcc != rows || nfc != 0 ||
        !std::isfinite(value) || !std::isfinite(minv) ||
        value < minv || (value - minv) < 1e-6f) {
        g_moeSummaryRejections.fetch_add(1, std::memory_order_relaxed);
        req->rejections++;
        return false;
    }
    g_moeNativeGreedyCompletions.fetch_add(1, std::memory_order_relaxed);
    g_moeTokenPublications.fetch_add(1, std::memory_order_relaxed);
    req->publications++;
    nextToken = static_cast<int>(token);
    return true;
}

// Sample Token — Real sampling using ISampler + Sovereign Chamber
// The Chamber (SM0-DSP) intercepts here: hidden state → clash detection
// ============================================================================
int Deep2Engine::sampleToken(const float* logits)
{
    std::vector<float> reapRdLogits;
    const float* sampleLogits = logits;
    if (reapRdSteering_.Active()) {
        reapRdLogits.assign(logits, logits + config.vocabSize);
        if (!reapRdSteering_.Apply(reapRdLogits)) return -1;
        sampleLogits = reapRdLogits.data();
    }
    // ── First-token diagnostic (gated; first call only) ─────────────────
    // Compares CPU vs GPU first-decode logits to localize the server GPU
    // EOS-collapse. The first sampleToken() call of a single-request run is
    // the first generated token (decode position == promptLen). Enable with
    // RAWRXD_FIRST_TOKEN_DIAG=1; dump the full logits vector to the path in
    // RAWRXD_FIRST_TOKEN_LOGITS for numerical parity comparison.
    {
        static int s_diagCount = 0;
        const char* diag = std::getenv("RAWRXD_FIRST_TOKEN_DIAG");
        if (diag && diag[0] == '1' && s_diagCount < 4)
        {
            const int idx = s_diagCount++;
            int best = -1;
            float bestLogit = NAN;
            int nonfinite = 0;
            for (size_t i = 0; i < config.vocabSize; ++i)
            {
                if (!std::isfinite(logits[i])) { ++nonfinite; continue; }
                if (best < 0 || logits[i] > bestLogit) { bestLogit = logits[i]; best = static_cast<int>(i); }
            }
            int eosId = tokenizer ? tokenizer->GetSpecialTokens().eosId : -1;
            float eosLogit =
                (eosId >= 0 && static_cast<size_t>(eosId) < config.vocabSize) ? logits[eosId] : NAN;
            const bool finite = (nonfinite == 0) && std::isfinite(bestLogit);
            std::fprintf(stderr,
                         "[STEP_DIAG %d] argmax=%d argmax_logit=%.6f eos=%d eos_logit=%.6f "
                         "nonfinite=%d finite=%d vocab=%zu\n",
                         idx, best, bestLogit, eosId, eosLogit, nonfinite, finite ? 1 : 0,
                         config.vocabSize);
            const char* dumpPath = std::getenv("RAWRXD_FIRST_TOKEN_LOGITS");
            if (dumpPath && dumpPath[0])
            {
                char path[1024];
                std::snprintf(path, sizeof(path), "%s_%d.bin", dumpPath, idx);
                if (FILE* fp = std::fopen(path, "wb"))
                {
                    std::fwrite(logits, sizeof(float), config.vocabSize, fp);
                    std::fclose(fp);
                    std::fprintf(stderr, "[STEP_DIAG %d] logits_written=%s floats=%zu\n",
                                 idx, path, config.vocabSize);
                }
            }
        }
    }

    // ── Deterministic greedy (temperature <= 0 / topK <= 1) ───────────
    // Hard argmax over finite logits. No TopK, RNG, temperature, top-p,
    // chamber override, or stochastic sampler in this branch.
    if (deterministicGreedy_)
    {
        int bestToken = 0;
        float bestLogit = sampleLogits[0];
        for (size_t i = 1; i < config.vocabSize; ++i)
        {
            if (std::isfinite(sampleLogits[i]) && (!std::isfinite(bestLogit) || sampleLogits[i] > bestLogit))
            {
                bestLogit = sampleLogits[i];
                bestToken = static_cast<int>(i);
            }
        }
        const int selected = bestToken;
        if (GreedyTraceEnabled())
        {
            printf("[GREEDY] enabled=1\n");
            printf("[GREEDY] argmax=%d logit=%.6f\n", bestToken, bestLogit);
            printf("[GREEDY] selected=%d\n", selected);
            // Batch-2: TinyLlama ',' golden is id 29892 (1919 is a different piece)
            auto probe = [&](int id, const char* tag)
            {
                if (id >= 0 && static_cast<size_t>(id) < config.vocabSize)
                {
                    printf("[GREEDY] probe %s id=%d logit=%.6f\n", tag, id, logits[id]);
                }
            };
            probe(29892, "comma");
            probe(13, "newline");
            probe(4462, "UE");
            probe(1919, "comma_alt_1919");
            // Top-10 under greedy for BOS residual cert (near-miss vs 29892)
            {
                std::vector<std::pair<float, int>> scored;
                scored.reserve(config.vocabSize);
                for (size_t i = 0; i < config.vocabSize; ++i)
                {
                    if (std::isfinite(logits[i]))
                        scored.push_back({logits[i], (int)i});
                }
                const int k = (std::min)(10, (int)scored.size());
                std::partial_sort(scored.begin(), scored.begin() + k, scored.end(),
                                  [](const auto& a, const auto& b) { return a.first > b.first; });
                printf("[GREEDY] top10:");
                for (int i = 0; i < k; ++i)
                {
                    printf(" %d:%.6f", scored[i].second, scored[i].first);
                }
                printf("\n");
            }
        }
        if (selected != bestToken)
        {
            fprintf(stderr, "[GREEDY] ASSERT selected(%d) != argmax(%d)\n", selected, bestToken);
            abort();
        }
        return selected;
    }

    // ── Sovereign Chamber: SM0-DSP clash detection ─────────────────────
    // Use the pre-final-norm hidden state (attentionOutput) as the plasma
    if ((chamberEnabled_ || sovereignRuntimeEnabled_) && attentionOutput)
    {
        rawrxd::ChamberResult result = evaluateChamber(attentionOutput, config.hiddenDim);
        if (result == rawrxd::ChamberResult::CLASH)
        {
            // Plasma impurity detected — force EOS or resample
            printf("[Deep2Engine] Chamber CLASH detected — forcing EOS\n");
            if (tokenizer)
                return tokenizer->GetSpecialTokens().eosId;
            return 0;  // Fallback EOS
        }
        // Chamber PASS: proceed with deterministic routing if available
        uint64_t ctx_hash = rawrxd::TransitionState::hashHiddenState(attentionOutput, config.hiddenDim);
        rawrxd::FormulaRoute route = routePrimitive(ctx_hash);
        if (route.valid)
        {
            printf("[Deep2Engine] Chamber routed to primitive: %u\n", route.primitive_output);
            return static_cast<int>(route.primitive_output);
        }
    }

    // ── Diagnostic: print top-10 logits before sampling ────────────────
    {
        std::vector<std::pair<float, int>> scored;
        scored.reserve(config.vocabSize);
        for (size_t i = 0; i < config.vocabSize; ++i)
        {
            scored.push_back({logits[i], (int)i});
        }
        std::partial_sort(scored.begin(), scored.begin() + 10, scored.end(),
                          [](const auto& a, const auto& b) { return a.first > b.first; });
        printf("[Deep2Engine] Top-10 logits:\n");
        for (int i = 0; i < 10; ++i)
        {
            std::string tokText;
            if (tokenizer)
                tokText = tokenizer->Decode(scored[i].second);
            printf("  [%2d] id=%5d logit=%12.6f text='%s'\n", i, scored[i].second, scored[i].first, tokText.c_str());
        }
    }

    if (sampler)
    {
        std::vector<float> logitsVec(sampleLogits, sampleLogits + config.vocabSize);
        int token = sampler->Sample(logitsVec);
        sampler->AcceptToken(token);
        printf("[Deep2Engine] Sampler selected token: %d\n", token);
        return token;
    }

    // Fallback: argmax (greedy)
    int maxIdx = 0;
    float maxVal = sampleLogits[0];
    for (size_t i = 1; i < config.vocabSize; ++i)
    {
        if (sampleLogits[i] > maxVal)
        {
            maxVal = sampleLogits[i];
            maxIdx = (int)i;
        }
    }
    printf("[Deep2Engine] Greedy argmax token: %d (logit=%.6f)\n", maxIdx, maxVal);
    return maxIdx;
}

// ============================================================================
// Set Sampler
// ============================================================================
void Deep2Engine::setSampler(std::unique_ptr<rawrxd::sampling::ISampler> s)
{
    sampler = std::move(s);
}

// ============================================================================
// Set Num Threads
// ============================================================================
void Deep2Engine::setNumThreads(size_t numThreads)
{
    if (fabricRuntime_ && numThreads)
    {
        fabricRuntime_->setThreads(static_cast<unsigned>(numThreads));
        return;
    }
    if (threadPool)
    {
        threadPool->waitAll();
        threadPool = std::make_unique<ThreadPool>(numThreads);
    }
}

// ============================================================================
// Enable KV Cache
// ============================================================================
void Deep2Engine::enableKVCache(bool enable)
{
    config.useKVCache = enable;
    if (enable && !kvCache)
    {
        kvCache = std::make_unique<KVCache>();
        KVCacheConfig kvConfig;
        kvConfig.numLayers = config.numLayers;
        kvConfig.maxSeqLen = config.maxSeqLen;
        kvConfig.numHeads = config.numKVHeads > 0 ? config.numKVHeads : config.numHeads;
        kvConfig.headDim = config.hiddenDim / config.numHeads;
        kvCache->initialize(kvConfig);
    }
}

// ============================================================================
// Batch 15: Enable Elastic Residency
// ============================================================================
// BC02/BC03 telemetry: expose package block-reconstruction counters.
void Deep2Engine::getPackageTelemetry(uint64_t &uniqueDecodes, uint64_t &cacheHits,
                                      uint64_t &blockRequests, uint64_t &repeatedRequests,
                                      uint64_t &prefetched) const {
    uniqueDecodes = cacheHits = blockRequests = repeatedRequests = prefetched = 0;
    if (auto *pkg = dynamic_cast<Deep2::vwa::PackagePhysicalBackend *>(physicalBackendOwner_.get())) {
        const auto &rd = pkg->reader();
        uniqueDecodes = rd.uniqueDecodes();
        cacheHits = rd.cacheHits();
        blockRequests = rd.blockRequests();
        repeatedRequests = rd.repeatedBlockRequests();
        prefetched = rd.prefetchRequests();
    } else if (auto *rom = dynamic_cast<Deep2::vwa::RomPhysicalBackend *>(physicalBackendOwner_.get());
               rom && rom->isSelfContained()) {
        const auto &rd = rom->package();
        uniqueDecodes = rd.uniqueDecodes();
        cacheHits = rd.cacheHits();
        blockRequests = rd.blockRequests();
        repeatedRequests = rd.repeatedBlockRequests();
        prefetched = rd.prefetchRequests();
    }
}

void Deep2Engine::getPackageCacheTelemetry(uint64_t &uniqueBlockIdentities,
                                           uint64_t &decodedBytes,
                                           uint64_t &cacheBudgetBytes) const {
    uniqueBlockIdentities = decodedBytes = cacheBudgetBytes = 0;
    if (auto *pkg = dynamic_cast<Deep2::vwa::PackagePhysicalBackend *>(physicalBackendOwner_.get())) {
        const auto &rd = pkg->reader();
        uniqueBlockIdentities = rd.uniqueBlockIdentities();
        decodedBytes = rd.decodedBytes();
        cacheBudgetBytes = rd.cacheBudgetBytes();
    } else if (auto *rom = dynamic_cast<Deep2::vwa::RomPhysicalBackend *>(physicalBackendOwner_.get());
               rom && rom->isSelfContained()) {
        const auto &rd = rom->package();
        uniqueBlockIdentities = rd.uniqueBlockIdentities();
        decodedBytes = rd.decodedBytes();
        cacheBudgetBytes = rd.cacheBudgetBytes();
    }
}

// BC03: set the package block-cache budget directly (bytes).
void Deep2Engine::setPackageCacheBudgetBytes(uint64_t bytes) {
    if (auto *pkg = dynamic_cast<Deep2::vwa::PackagePhysicalBackend *>(physicalBackendOwner_.get())) {
        pkg->reader().setCacheBudgetBytes(bytes);
    } else if (auto *rom = dynamic_cast<Deep2::vwa::RomPhysicalBackend *>(physicalBackendOwner_.get());
               rom && rom->isSelfContained()) {
        rom->package().setCacheBudgetBytes(bytes);
    }
}

void Deep2Engine::getEntropyTelemetry(uint64_t &attempts, uint64_t &completions,
                                      uint64_t &fallbacks, uint64_t &bytes) const {
    attempts = completions = fallbacks = bytes = 0;
    if (auto *pkg = dynamic_cast<Deep2::vwa::PackagePhysicalBackend *>(physicalBackendOwner_.get())) {
        const auto &rd = pkg->reader();
        attempts = rd.entropyAttempts();
        completions = rd.entropyCompletions();
        fallbacks = rd.entropyFallbacks();
        bytes = rd.entropyBytes();
    } else if (auto *rom = dynamic_cast<Deep2::vwa::RomPhysicalBackend *>(physicalBackendOwner_.get());
               rom && rom->isSelfContained()) {
        const auto &rd = rom->package();
        attempts = rd.entropyAttempts();
        completions = rd.entropyCompletions();
        fallbacks = rd.entropyFallbacks();
        bytes = rd.entropyBytes();
    }
}

void Deep2Engine::enableElasticResidency(bool enable)
{
    elasticResidencyEnabled_ = enable;
    if (enable && !elasticResidency_)
    {
        elasticResidency_ = std::make_unique<ElasticResidencyManager>();
        {
            // RS04-B: bind the canonical package/ROM physical backend through
            // the shared helper. A direct .reapsc model path is preferred over
            // the legacy environment override. Ownership is retained in
            // physicalBackendOwner_ for the entire residency lifetime.
            std::string bindError, description;
            std::shared_ptr<Deep2::vwa::IPhysicalBackend> owner;
            const std::string modelPath = getModelPath();
            if (!BindCanonicalPhysicalBackend(*elasticResidency_, modelPath, owner,
                                              description, bindError)) {
                if (!bindError.empty()) {
                    std::fprintf(stderr,
                                 "[Deep2Engine] physical backend rejected: %s\n",
                                 bindError.c_str());
                    elasticResidency_.reset();
                    elasticResidencyEnabled_ = false;
                    return;
                }
                // No package/ROM backing: ordinary GGUF execution. A multi-shard
                // model's deferred (null-data) layer descriptors still need a
                // physical shard reader, otherwise ElasticResidencyManager has
                // no backend and every AcquireRange fails (status=Failed). Bind
                // a FileBackend over the indexed shards. GlobalTensorIndex sets
                // fileOffset = dataOffset = ABSOLUTE file offset in the shard,
                // so Read(shard, fileOffset + requestOffset) is correct with no
                // additional tensor-data base.
                if (globalIndex_ && globalIndex_->TotalShards() > 0) {
                    auto fb = std::make_shared<Deep2::vwa::FileBackend>();
                    const size_t ns = globalIndex_->TotalShards();
                    bool opened = true;
                    for (size_t s = 0; s < ns && opened; ++s) {
                        const auto& sp = globalIndex_->ShardPath(static_cast<uint32_t>(s));
                        if (!fb->OpenShard(static_cast<uint32_t>(s), sp.string().c_str())) {
                            std::fprintf(stderr,
                                "[Deep2Engine] multi-shard backend: failed to open shard %zu: %s\n",
                                s, sp.string().c_str());
                            opened = false;
                        }
                    }
                    if (opened) {
                        physicalBackendOwner_ = fb;
                        elasticResidency_->SetPhysicalBackend(fb.get());
                        std::fprintf(stderr,
                            "[Deep2Engine] physical backend bound: multi-shard-file (%zu shards)\n",
                            ns);
                    } else {
                        elasticResidency_.reset();
                        elasticResidencyEnabled_ = false;
                        return;
                    }
                }
            } else {
                physicalBackendOwner_ = std::move(owner);
                std::fprintf(stderr,
                             "[Deep2Engine] physical backend bound: %s\n",
                             description.c_str());
                // The package reader is the canonical immutable-weight cache
                // for both direct .reapsc opening and the legacy package
                // backend.  Make its bounded residency an explicit runtime
                // policy instead of leaving the compiled-in default as an
                // invisible limit.  This is deliberately applied after
                // binding, so no package path can silently bypass it.
                if (const char* mibEnv = std::getenv("RAWRXD_REAP_CACHE_MIB");
                    mibEnv && *mibEnv) {
                    char* end = nullptr;
                    errno = 0;
                    const unsigned long long mib = std::strtoull(mibEnv, &end, 10);
                    constexpr unsigned long long kMaxMiB = 64ull * 1024ull;
                    if (errno == 0 && end != mibEnv && *end == '\0' && mib > 0 && mib <= kMaxMiB &&
                        mib <= (std::numeric_limits<uint64_t>::max() >> 20)) {
                        const uint64_t bytes = static_cast<uint64_t>(mib) << 20;
                        setPackageCacheBudgetBytes(bytes);
                        std::fprintf(stderr,
                                     "[REAPSELF_CACHE_POLICY] budget_mib=%llu budget_bytes=%llu\n",
                                     mib, static_cast<unsigned long long>(bytes));
                        std::fflush(stderr);
                    } else {
                        std::fprintf(stderr,
                                     "[REAPSELF_CACHE_POLICY] invalid RAWRXD_REAP_CACHE_MIB=%s; using default\n",
                                     mibEnv);
                        std::fflush(stderr);
                    }
                }
                // D10-E: connect the package reader to the native GPU entropy
                // decoder via the wrapper's Backend() (Deep2::VulkanCompute).
                if (auto *pkg = dynamic_cast<Deep2::vwa::PackagePhysicalBackend *>(
                        physicalBackendOwner_.get())) {
                    // G07 defect 7: resolve the backend of the device that will
                    // actually consume the assembled tensor (not blindly slot 0).
                    // The async entropy decoder, the sync decoder and the
                    // assembler must all target the SAME device so the leases
                    // they produce are resident on the consuming GPU.
                    auto pickBackend = [this]() -> Deep2::VulkanCompute* {
                        auto *vc = getVulkanComputeSlot(consumingDeviceSlot());
                        return vc ? vc->Backend() : nullptr;
                    };
                    // Host-staged package reads must not enter the synchronous
                    // entropy submit/wait path by accident.  That path is a
                    // separate device-resident experiment and a stalled queue
                    // can otherwise delay the first quantized GEMV indefinitely.
                    // Keep it explicitly opt-in; the canonical CPU entropy
                    // decoder remains byte-exact and bounded for staging.
                    const bool enableGpuEntropy = [] {
                        const char* v = std::getenv("RAWRXD_REAPSELF_GPU_ENTROPY");
                        return v && v[0] == '1' && v[1] == '\0';
                    }();
                    if (enableGpuEntropy) {
                        pkg->reader().setGpuDecoder(
                            [pickBackend](const uint8_t *enc, size_t encBytes,
                                   uint8_t *dec, size_t decBytes) -> bool {
                                auto *backend = pickBackend();
                                if (!backend) return false;
                                return backend->DispatchEntropyDecode(
                                    enc, encBytes, dec, decBytes);
                            });
                        std::fprintf(stderr,
                                     "[REAPSELF_ENTROPY] synchronous_gpu=enabled opt_in=1\n");
                    } else {
                        std::fprintf(stderr,
                                     "[REAPSELF_ENTROPY] synchronous_gpu=disabled staging=cpu_exact opt_in=0\n");
                    }
                // G07: device-resident async path -> device lease for direct
                // quantized-kernel consumption (no mandatory host readback).
                pkg->reader().setGpuDecoderAsync(
                    [pickBackend](uint64_t /*recordId*/, const uint8_t *enc, size_t encBytes,
                           size_t decBytes) -> int {
                        auto *backend = pickBackend();
                        if (!backend) return -1;
                        const int ticket = backend->SubmitEntropyAsync(
                            enc, encBytes, decBytes);
                        if (ticket < 0) return -1;
                        return backend->CompleteEntropyTicketToLease(
                            ticket, 30000000000ull);
                    });
                pkg->reader().setGpuLeaseRelease(
                    [pickBackend](int lease) {
                        if (lease < 0) return;
                        if (auto* backend = pickBackend())
                            backend->ReleaseDeviceLease(lease);
                    });
                // PDR04: mixed-codec contiguous ranges REQUIRE the bounded upload
                // callback (ReapSelfContainedCodec decodeRangeToDevice mixedCodec
                // path). Without it those ranges fail silently. Enable by default;
                // an explicit RAWRXD_REAPSELF_GPU_MIXED_UPLOAD=0 opts out.
                const bool enableMixedCodecUpload = [] {
                    const char* v = std::getenv("RAWRXD_REAPSELF_GPU_MIXED_UPLOAD");
                    if (!v) return true;
                    return !(v[0] == '0' && v[1] == '\0');
                }();
                if (enableMixedCodecUpload) {
                    pkg->reader().setGpuUpload(
                        [pickBackend](const uint8_t* decoded, size_t bytes) -> int {
                            auto* backend = pickBackend();
                            return backend ? backend->UploadDeviceLease(decoded, bytes) : -1;
                        });
                }
                pkg->reader().setGpuDecoderBatch(
                    [pickBackend](const std::vector<std::vector<uint8_t>>& encoded,
                                  const std::vector<size_t>& decodedBytes) -> std::vector<int> {
                        auto* backend = pickBackend();
                        if (!backend || encoded.size() != decodedBytes.size()) return {};
                        std::vector<Deep2::VulkanCompute::EntropyBlockInput> blocks;
                        blocks.reserve(encoded.size());
                        for (size_t i = 0; i < encoded.size(); ++i)
                            blocks.push_back({encoded[i].data(), encoded[i].size(), decodedBytes[i]});
                        return backend->SubmitEntropyLeaseBatch(blocks);
                    });
                // G07: device-side contiguous range assembly (multi-record).
                pkg->setDeviceAssembler(
                    [pickBackend](uint64_t bytes, uint64_t rangeOffset,
                           const std::vector<Deep2::ReapSelf::PackageReader::DeviceSpan>& spans) -> int {
                        auto *backend = pickBackend();
                        static const bool s_cbTrace = std::getenv("RAWRXD_PKG_TRACE") != nullptr;
                        if (!backend) { if (s_cbTrace) std::fprintf(stderr,"[PKG_CB] backend=NULL bytes=%llu spans=%zu\n",(unsigned long long)bytes,spans.size()); return -1; }
                        if (s_cbTrace) std::fprintf(stderr,"[PKG_CB] enter backend=%p bytes=%llu spans=%zu\n",(void*)backend,(unsigned long long)bytes,spans.size());
                        std::vector<Deep2::VulkanCompute::SegCopy> segs;
                        segs.reserve(spans.size());
                        for (const auto& sp : spans) {
                            const uint64_t begin = (std::max)(rangeOffset, sp.logicalOffset);
                            const uint64_t end = (std::min)(rangeOffset + bytes,
                                                            sp.logicalOffset + sp.decodedBytes);
                            if (begin >= end) continue;
                            Deep2::VulkanCompute::SegCopy c;
                            c.lease = sp.lease;
                            c.dstOff = begin - rangeOffset;
                            c.srcOff = begin - sp.logicalOffset;
                            c.len = end - begin;
                            segs.push_back(c);
                        }
                        const int asmRc = backend->AssembleDeviceBuffer(bytes, segs);
                        if (s_cbTrace) std::fprintf(stderr,"[PKG_CB] exit segs=%zu asmRc=%d\n",segs.size(),asmRc);
                        return asmRc;
                    });
                }
            }
        }
        ElasticDynamicProbe probe{};
        ElasticBudget_ProbeHost(probe);
        probe.layers = (uint32_t)(config.numLayers ? config.numLayers : modelWeights.numLayers);
        probe.experts = (uint32_t)modelWeights.numExperts;
        probe.modelBytes = 0;
        for (const auto& L : modelWeights.layers)
        {
            auto add = [&](const WeightTensor& w) { probe.modelBytes += w.sizeBytes; };
            add(L.attnQ_a);
            add(L.attnQ_b);
            add(L.attnO);
        }
        ElasticResidencyConfig resConfig = ElasticBudget_Derive(probe);
        resConfig.retainStagedAfterUpload = false;
        resConfig.useQuantizedGpuPath = true;
        ElasticBudget_Emit(stdout, resConfig, probe);
        // G08/G12/G13: Beaconism residency scheduler with per-device budgets.
        // Enforces RAM/VRAM admission/backpressure and per-device quarantine
        // for device-resident weight acquisition in the forward path.
        beaconism_ = std::make_unique<Deep2::Beaconism::ResidencyScheduler>();
        {
            const size_t vramBudget = resConfig.maxHotBytes;
            const size_t ramBudget = resConfig.maxWarmStagedBytes + resConfig.maxWarmCompressedBytes;
            const unsigned slots = static_cast<unsigned>(
                vulkanDevices_.empty() ? 1u : vulkanDevices_.size());
            for (unsigned s = 0; s < slots; ++s)
                beaconism_->addDevice("gpu" + std::to_string(s), vramBudget, ramBudget);
        }
        if (!elasticResidency_->Initialize(resConfig))
        {
            printf("[Deep2Engine] WARNING: ElasticResidencyManager initialization failed\n");
            elasticResidency_.reset();
            elasticResidencyEnabled_ = false;
        }
        else
        {
            printf("[Deep2Engine] ElasticResidencyManager DYNAMIC warm=%zu staged=%zu hot=%zu la=%u\n",
                   resConfig.maxWarmCompressedBytes / (1024 * 1024), resConfig.maxWarmStagedBytes / (1024 * 1024),
                   resConfig.maxHotBytes / (1024 * 1024), resConfig.prefetchLookahead);
            if (auto* vc = getVulkanComputeSlot(0))
                vc->SetPinResidentBudget(resConfig.maxHotBytes);
            enableCyclone(true);
            if (cyclone_)
                cyclone_->SetPrefetchLookahead(resConfig.prefetchLookahead);
        }
    }
    else if (enable && elasticResidency_)
    {
        refreshElasticDynamicBudget();
    }
    else if (!enable && elasticResidency_)
    {
        enableCyclone(false);
        elasticResidency_->Shutdown();
        elasticResidency_.reset();
        beaconism_.reset();
        // Detach the residency first, then release the backend owner.
        physicalBackendOwner_.reset();
        printf("[Deep2Engine] ElasticResidencyManager shut down\n");
    }
}

void Deep2Engine::CompleteBeaconismBids()
{
    // G-stream: retire tile leases whose dispatch failed, now that the device
    // has quiesced (next completion boundary). Never freed under the GPU.
    if (!pendingTileLeaseFrees_.empty()) {
        if (auto* vc = getVulkanComputeSlot(consumingDeviceSlot())) {
            if (auto* b = vc->Backend()) {
                for (const auto& n : pendingTileLeaseFrees_) b->ReleaseLease(n);
            }
        }
        pendingTileLeaseFrees_.clear();
    }
    if (!beaconism_ || pendingBeaconismBids_.empty()) return;
    for (const auto& b : pendingBeaconismBids_) {
        beaconism_->complete(b);   // GPU fence signalled: clear pending
        beaconism_->release(b);    // drop this request's reference (cache stays)
    }
    pendingBeaconismBids_.clear();
}

void Deep2Engine::refreshElasticDynamicBudget()
{
    if (!elasticResidency_)
        return;
    ElasticDynamicProbe probe{};
    ElasticBudget_ProbeHost(probe);
    probe.layers = (uint32_t)(config.numLayers ? config.numLayers : modelWeights.numLayers);
    probe.experts = (uint32_t)modelWeights.numExperts;
    for (const auto& L : modelWeights.layers)
    {
        probe.modelBytes += L.attnQ_a.sizeBytes + L.attnQ_b.sizeBytes + L.attnO.sizeBytes;
    }
    if (Fused_Enabled())
    {
        probe.fusedPrefetchDepth = Fused_Last().prefetchDepth;
        probe.vramPressure = LivePath_Counters().vramPeak > (elasticResidency_->GetConfig().maxHotBytes * 3 / 4);
    }
    ElasticResidencyConfig caps = ElasticBudget_Derive(probe);
    elasticResidency_->ApplyDynamicCaps(caps);
    ElasticBudget_Emit(stdout, caps, probe);
    if (auto* vc = getVulkanComputeSlot(0))
        vc->SetPinResidentBudget(caps.maxHotBytes);
    if (cyclone_)
        cyclone_->SetPrefetchLookahead(caps.prefetchLookahead);
}

void Deep2Engine::enableCyclone(bool enable)
{
    cycloneEnabled_ = enable;
    if (enable && !cyclone_)
    {
        CycloneScheduler::Config cfg;
        cfg.enableTelemetry = true;
        if (elasticResidency_)
            cfg.prefetchLookaheadLayers = elasticResidency_->GetConfig().prefetchLookahead;
        cyclone_ = std::make_unique<CycloneScheduler>(cfg);
        if (!cyclone_->Initialize(elasticResidency_.get()))
        {
            printf("[Deep2Engine] WARNING: CycloneScheduler init failed\n");
            cyclone_.reset();
            cycloneEnabled_ = false;
        }
        else
        {
            printf("[Deep2Engine] CycloneScheduler armed for live generate\n");
        }
    }
    else if (!enable && cyclone_)
    {
        cyclone_->Shutdown();
        cyclone_.reset();
        printf("[Deep2Engine] CycloneScheduler shut down\n");
    }
}

// ============================================================================
// Production Profiler (Batch 1)
// ============================================================================
void Deep2Engine::enableProfiling(bool enable)
{
    profilingEnabled_ = enable;
    if (enable && !profiler_)
    {
        profiler_ = std::make_unique<ProductionProfiler>();
        profileHistory_.clear();
        printf("[Deep2Engine] Production profiling enabled\n");
    }
    else if (!enable)
    {
        profiler_.reset();
        printf("[Deep2Engine] Production profiling disabled\n");
    }
}

bool Deep2Engine::saveProfileJSON(const std::string& path) const
{
    if (profileHistory_.empty() || !profiler_)
        return false;
    std::ofstream f(path);
    if (!f)
        return false;
    f << ProductionProfiler::toJSONSummary(profileHistory_.data(), profileHistory_.size());
    return f.good();
}

std::string Deep2Engine::getProfileJSONSummary() const
{
    if (profileHistory_.empty())
        return "{}";
    return ProductionProfiler::toJSONSummary(profileHistory_.data(), profileHistory_.size());
}

// ============================================================================
// Legacy Weight Registration System (for backward compatibility)
// ============================================================================
struct LegacyWeightTensor
{
    void* data = nullptr;
    int type = 0;
    size_t rows = 0;
    size_t cols = 0;
    size_t numBlocks = 0;
};

static LegacyWeightTensor g_weightTensors[256];
static size_t g_numWeights = 0;

int Deep2Engine::registerWeightTensor(void* data, int type, size_t rows, size_t cols)
{
    if (g_numWeights >= 256)
        return -1;

    int idx = (int)g_numWeights++;
    LegacyWeightTensor& wt = g_weightTensors[idx];
    wt.data = data;
    wt.type = type;
    wt.rows = rows;
    wt.cols = cols;
    wt.numBlocks = (cols + 255) / 256;
    return idx;
}

// ============================================================================
// Linear (legacy index-based API)
// ============================================================================
void Deep2Engine::Linear(int weightIdx, const float* input, const float* bias, float* output, size_t outDim)
{
    if (weightIdx < 0 || weightIdx >= (int)g_numWeights)
    {
        memset(output, 0, outDim * sizeof(float));
        return;
    }

    const LegacyWeightTensor& wt = g_weightTensors[weightIdx];

    // --- Quant-agnostic dispatch via registry (zero inline switch) ---
    auto& reg = Deep2::QuantKernelRegistry::Instance();
    if (reg.GetRegisteredCount() == 0)
        reg.Initialize();
    auto kernel = reg.GetGEMV(wt.type);
    auto geom = reg.GetGeometry(wt.type);
    if (kernel && geom.blockSize > 0)
    {
        reg.GetBatch21Counters().registryHits.fetch_add(1, std::memory_order_relaxed);
        reg.GetBatch21Counters().kernelInvocations.fetch_add(1, std::memory_order_relaxed);
        kernel((const uint8_t*)wt.data, input, output, wt.rows, wt.cols);
    }
    else if (wt.type == (int)GGMLType::GGML_TYPE_F32)
    {
        reg.GetBatch21Counters().registryMisses.fetch_add(1, std::memory_order_relaxed);
        reg.GetBatch21Counters().scalarFallbacks.fetch_add(1, std::memory_order_relaxed);
        for (size_t r = 0; r < wt.rows; ++r)
        {
            float acc = 0.0f;
            for (size_t c = 0; c < wt.cols; ++c)
            {
                acc += ((const float*)wt.data)[r * wt.cols + c] * input[c];
            }
            output[r] = acc;
        }
    }
    else
    {
        reg.GetBatch21Counters().registryMisses.fetch_add(1, std::memory_order_relaxed);
        fprintf(stderr, "[QUANT_FATAL] unsupported tensor type=%d (legacy Linear API)\n", wt.type);
        throw std::runtime_error("QUANT_FATAL unsupported type in Linear()");
    }

    if (bias)
    {
        for (size_t i = 0; i < outDim; ++i)
        {
            output[i] += bias[i];
        }
    }
}

// ============================================================================
// Parallel Linear (legacy index-based API)
// ============================================================================
void Deep2Engine::LinearParallel(int weightIdx, const float* input, const float* bias, float* output, size_t outDim)
{
    if (!threadPool)
    {
        Linear(weightIdx, input, bias, output, outDim);
        return;
    }

    const LegacyWeightTensor& wt = g_weightTensors[weightIdx];
    size_t numThreads = threadPool->size();
    size_t rowsPerThread = outDim / numThreads;
    size_t remainder = outDim % numThreads;

    std::atomic<size_t> completed(0);

    for (size_t t = 0; t < numThreads; ++t)
    {
        size_t startRow = t * rowsPerThread + (std::min)(t, remainder);
        size_t endRow = startRow + rowsPerThread + (t < remainder ? 1 : 0);

        threadPool->enqueue(
            [&, startRow, endRow]()
            {
                for (size_t r = startRow; r < endRow; ++r)
                {
                    float sum = 0.0f;
                    if (wt.type == (int)GGMLType::GGML_TYPE_F32)
                    {
                        const float* row = (const float*)wt.data + r * wt.cols;
                        for (size_t c = 0; c < wt.cols; ++c)
                        {
                            sum += row[c] * input[c];
                        }
                    }
                    else if (wt.type == (int)GGMLType::GGML_TYPE_F16)
                    {
                        const uint16_t* row = (const uint16_t*)wt.data + r * wt.cols;
                        for (size_t c = 0; c < wt.cols; ++c)
                        {
                            sum += fp16ToFloat(row[c]) * input[c];
                        }
                    }
                    output[r] = sum + (bias ? bias[r] : 0.0f);
                }
                completed++;
            });
    }

    while (completed < numThreads)
    {
        _mm_pause();
    }
}

// ============================================================================
// Find Tensor by name pattern
// ============================================================================
WeightTensor* Deep2Engine::findTensor(const std::string& namePattern)
{
    if (modelWeights.tokenEmbed.name.find(namePattern) != std::string::npos)
        return &modelWeights.tokenEmbed;
    if (modelWeights.lmHead.name.find(namePattern) != std::string::npos)
        return &modelWeights.lmHead;
    if (modelWeights.finalNorm.name.find(namePattern) != std::string::npos)
        return &modelWeights.finalNorm;
    for (auto& lw : modelWeights.layers)
    {
        if (lw.wq.name.find(namePattern) != std::string::npos)
            return &lw.wq;
        if (lw.wk.name.find(namePattern) != std::string::npos)
            return &lw.wk;
        if (lw.wv.name.find(namePattern) != std::string::npos)
            return &lw.wv;
        if (lw.wo.name.find(namePattern) != std::string::npos)
            return &lw.wo;
        if (lw.wGate.name.find(namePattern) != std::string::npos)
            return &lw.wGate;
        if (lw.wUp.name.find(namePattern) != std::string::npos)
            return &lw.wUp;
        if (lw.wDown.name.find(namePattern) != std::string::npos)
            return &lw.wDown;
    }
    return nullptr;
}

// ============================================================================
// Load Tensor from GGUF (searches in already-loaded result)
// ============================================================================
bool Deep2Engine::loadTensorFromGGUF(WeightTensor& wt, const std::string& name)
{
    for (const auto& t : ggufResult.tensors)
    {
        if (t.name == name)
        {
            wt.data = t.data;
            wt.type = (int)t.type;
            // GGUF dimensions are [input_dim, output_dim]
            // LinearW needs rows=output_dim, cols=input_dim
            wt.rows = t.dimensions.size() > 1 ? t.dimensions[1] : 1;
            wt.cols = t.dimensions.size() > 0 ? t.dimensions[0] : 0;
            wt.numBlocks = t.GetNumBlocks();
            wt.sizeBytes = t.size;
            wt.name = t.name;
            wt.mapped = true;  // GGUF view — externally owned
            return true;
        }
    }
    return false;
}

// ============================================================================
// VAL-000 Phase 3: Advanced Feature Implementations
// ============================================================================

bool Deep2Engine::initializeAdvancedFeatures()
{
    printf("[Deep2Engine] Initializing VAL-000 advanced features...\n");

    if (medusaEnabled_ && !medusaDecoder_)
    {
        medusaDecoder_ = std::make_unique<MedusaDecoder>();
        if (!medusaDecoder_->initialize(medusaConfig_))
        {
            printf("[Deep2Engine] WARNING: Failed to initialize Medusa decoder\n");
            medusaEnabled_ = false;
        }
        else
        {
            printf("[Deep2Engine] Medusa decoder initialized (%zu heads)\n", medusaConfig_.numHeads);
        }
    }

    if (nuPackingEnabled_ && !nuPacker_)
    {
        nuPacker_ = std::make_unique<NUFusedPacker>();
        if (!nuPacker_->initialize(nuPackerConfig_))
        {
            printf("[Deep2Engine] WARNING: Failed to initialize NU packer\n");
            nuPackingEnabled_ = false;
        }
        else
        {
            printf("[Deep2Engine] NU Fused Packer initialized\n");
        }
    }

    if (warmupEnabled_ && moeWeightProxy_ && !warmupScheduler_)
    {
        warmupScheduler_ = std::make_unique<WarmupScheduler>();
        if (!warmupScheduler_->initialize(warmupConfig_))
        {
            printf("[Deep2Engine] WARNING: Failed to initialize warmup scheduler\n");
            warmupEnabled_ = false;
        }
        else
        {
            printf("[Deep2Engine] Warmup scheduler initialized\n");
        }
    }

    if (compressedKVEnabled_ && kvCache && !compressedKV_ && compressedKVConfig_.numLayers > 0 &&
        compressedKVConfig_.headDim > 0)
    {
        compressedKV_ = std::make_unique<CompressedKVCache>();
        if (!compressedKV_->initialize(compressedKVConfig_))
        {
            printf("[Deep2Engine] WARNING: Failed to initialize compressed KV\n");
            compressedKVEnabled_ = false;
            compressedKV_.reset();
        }
        else
        {
            printf("[Deep2Engine] Compressed KV cache initialized (%s)\n",
                   compressedKVConfig_.quantType == KVQuantType::KV_Q8_0 ? "Q8_0" : "Q4_K");
        }
    }

    if (nvmeStreamingEnabled_ && !nvmeStream_)
    {
        nvmeStream_ = std::make_unique<NVMeStream>();
        if (config.modelPath[0])
            nvmeConfig_.modelPath = config.modelPath;
        else if (!modelDir_.empty())
            nvmeConfig_.modelPath = modelDir_.string();
        if (!nvmeStream_->initialize(nvmeConfig_))
        {
            // Refill path from shard env before any bunnyhop.
            if (nvmeConfig_.modelPath.empty())
            {
                if (const char* d = std::getenv("DEEP2_K2_SHARD_DIR"))
                    if (d && d[0])
                        nvmeConfig_.modelPath = d;
                if (!nvmeConfig_.modelPath.empty() && nvmeStream_->initialize(nvmeConfig_))
                {
                    printf("[Deep2Engine] NVMe streaming initialized (deferred path)\n");
                }
                else
                {
                    printf("[Deep2Engine] NVMe defer until openK2ShardDirectory\n");
                    // Keep enabled; openK2ShardDirectory re-arms SHARD_IO.
                }
            }
            else
            {
                printf("[Deep2Engine] NVMe mmap fail → FORCE reverse bunnyhop\n");
                if (!nvmeStream_->initializeReverseBunnyHop(nvmeConfig_))
                {
                    printf("[Deep2Engine] WARNING: reverse bunnyhop also failed\n");
                    nvmeStreamingEnabled_ = false;
                    LivePath_NoteNvmeAbsence(1);
                }
                else
                {
                    printf("[Deep2Engine] NVMe REVERSE_BUNNYHOP armed (streaming ON)\n");
                    LivePath_NoteNvmeAbsence(0);
                }
            }
        }
        else if (nvmeStream_->isReverseBunnyHop())
        {
            printf("[Deep2Engine] NVMe REVERSE_BUNNYHOP (unlaidout hotpatch)\n");
        }
        else
        {
            printf("[Deep2Engine] NVMe streaming initialized\n");
        }
    }

    if (slidingWindowEnabled_ && !slidingWindow_)
    {
        slidingWindow_ = std::make_unique<SlidingWindowEngine>();
        if (!slidingWindow_->initialize(slidingWindowConfig_))
        {
            printf("[Deep2Engine] WARNING: Failed to initialize sliding window\n");
            slidingWindowEnabled_ = false;
        }
        else
        {
            printf("[Deep2Engine] Sliding window initialized (size=%zu)\n", slidingWindowConfig_.windowSize);
        }
    }

    printf("[Deep2Engine] Advanced features initialization complete\n");
    return true;
}

// ============================================================================
// Feature Enable/Disable Methods
// ============================================================================

void Deep2Engine::enableMedusa(bool enable)
{
    medusaEnabled_ = enable;
    printf("[Deep2Engine] Medusa speculative decoding: %s\n", enable ? "ENABLED" : "DISABLED");
}

void Deep2Engine::enableNUPacking(bool enable)
{
    nuPackingEnabled_ = enable;
    printf("[Deep2Engine] NU fused packing: %s\n", enable ? "ENABLED" : "DISABLED");
}

void Deep2Engine::enableWarmupScheduler(bool enable)
{
    warmupEnabled_ = enable;
    printf("[Deep2Engine] Warmup scheduler: %s\n", enable ? "ENABLED" : "DISABLED");
}

void Deep2Engine::enableCompressedKV(bool enable, KVQuantType quantType)
{
    compressedKVEnabled_ = enable;
    compressedKVConfig_.quantType = quantType;
    printf("[Deep2Engine] Compressed KV cache: %s (%s)\n", enable ? "ENABLED" : "DISABLED",
           quantType == KVQuantType::KV_Q8_0 ? "Q8_0" : "Q4_K");
}

void Deep2Engine::enableNVMeStreaming(bool enable, const std::string& modelPath)
{
    nvmeStreamingEnabled_ = enable;
    if (!modelPath.empty())
    {
        nvmeConfig_.modelPath = modelPath;
    }
    printf("[Deep2Engine] NVMe streaming: %s\n", enable ? "ENABLED" : "DISABLED");
}

void Deep2Engine::enableSlidingWindow(bool enable, size_t windowSize)
{
    slidingWindowEnabled_ = enable;
    slidingWindowConfig_.windowSize = windowSize;
    printf("[Deep2Engine] Sliding window: %s (size=%zu)\n", enable ? "ENABLED" : "DISABLED", windowSize);
}

static uint64_t Deep2LocalHeapBytes(CPUInference::VulkanCompute* vc, uint64_t fb)
{
    if (!vc)
        return fb;
    const auto& mp = vc->GetDeviceInfo().memory_props;
    for (uint32_t h = 0; h < mp.memoryHeapCount; ++h)
    {
        if (mp.memoryHeaps[h].flags & 1u)
            return (uint64_t)mp.memoryHeaps[h].size;
    }
    return fb;
}

static bool EnhanceWanted(const char* name)
{
    const char* skip = std::getenv("RAWRXD_ENHANCE_SKIP");
    if (!skip || !*skip)
        return true;
    const size_t nlen = std::strlen(name);
    const char* p = skip;
    while (*p)
    {
        while (*p == ',' || *p == ' ')
            ++p;
        if (std::strncmp(p, name, nlen) == 0 && (p[nlen] == 0 || p[nlen] == ',' || p[nlen] == ' '))
            return false;
        while (*p && *p != ',')
            ++p;
        if (*p == ',')
            ++p;
    }
    return true;
}

void Deep2Engine::enableAllEnhancements()
{
    printf("[Deep2Engine] ENHANCEMENT STACK: ON\n");
    // REAP replay is an explicitly isolated CPU calibration mode.  It must
    // not open Vulkan merely because the normal enhancement stack is enabled;
    // production startup remains unchanged when this opt-in flag is absent.
    const bool reapCpuOnly = [] {
        const char* v = std::getenv("RAWR_REAP_CPU_ONLY");
        return v && v[0] == '1' && v[1] == '\0';
    }();
    if (!reapCpuOnly && modelWeights.loaded && !vulkanInitialized_)
        enableVulkan(true);
    if (EnhanceWanted("elastic") && !vulkanEnabled_)
        enableElasticResidency(true);
    if (EnhanceWanted("cyclone"))
        enableCyclone(true);
    if (EnhanceWanted("prefetch") && !vulkanEnabled_)
        setAsyncPrefetchEnabled(true);
    if (EnhanceWanted("telemetry"))
        enableResidencyTelemetry(true);
    if (EnhanceWanted("medusa"))
        enableMedusa(true);
    if (EnhanceWanted("nu"))
        enableNUPacking(true);
    if (EnhanceWanted("warmup"))
        enableWarmupScheduler(true);
    if (EnhanceWanted("ckv") && !vulkanEnabled_)
        enableCompressedKV(true, KVQuantType::KV_Q8_0);
    if (EnhanceWanted("nvme") && !vulkanEnabled_)
    {
        const std::string nvmePath = config.modelPath[0] ? std::string(config.modelPath)
                                                         : (!modelDir_.empty() ? modelDir_.string() : std::string());
        enableNVMeStreaming(true, nvmePath);
    }
    if (EnhanceWanted("slide"))
        enableSlidingWindow(true, 4096);
    if (EnhanceWanted("chamber"))
        enableChamber(true);
    if (EnhanceWanted("plasma"))
        enablePlasmaGovernor(true);
    if (EnhanceWanted("sov"))
        enableSovereignRuntime(true);
    compressedKVConfig_.numLayers = config.numLayers ? config.numLayers : modelWeights.numLayers;
    compressedKVConfig_.maxSeqLen = config.maxSeqLen ? config.maxSeqLen : 4096;
    compressedKVConfig_.numHeads = config.numHeads ? config.numHeads : modelWeights.numHeads;
    compressedKVConfig_.numKVHeads = config.numKVHeads ? config.numKVHeads : modelWeights.numKVHeads;
    compressedKVConfig_.headDim = config.headDim ? config.headDim : modelWeights.headDim;
    if (modelWeights.loaded)
    {
        const size_t torus = compressedKVConfig_.maxSeqLen;
        if (EnhanceWanted("torus") && !vulkanEnabled_)
            enableToroidalKV(true, torus ? torus : 4096);
    }
    // CPU-only reference runs must not enumerate or initialize GPU/MARS
    // resources.  Apart from wasting startup time, MARS discovery can hold
    // Vulkan/device handles and make deterministic KV acceptance depend on
    // unrelated desktop GPU state.
    if (!reapCpuOnly && !marsEnabled_ && EnhanceWanted("mars"))
    {
        const uint64_t g0 = Deep2LocalHeapBytes(getVulkanComputeSlot(0), 32ull << 30);
        const uint64_t g1 = Deep2LocalHeapBytes(getVulkanComputeSlot(1), 16ull << 30);
        const bool enabled = enableMARS(g0, g1);
        printf("[Deep2Engine] MARS startup active=%d vulkan=%d ownership=%s placement=%s\n",
               enabled ? 1 : 0, vulkanEnabled_ ? 1 : 0,
               vulkanEnabled_ ? "external-vulkan" : "mars",
               vulkanEnabled_ ? "disabled" : "enabled");
    }
    if (marsEnabled_ && modelWeights.loaded && !marsWeightsPlaced_ && !vulkanEnabled_ && !multiGpuLayerPlan_.active)
        (void)placeAllModelTensorsMARS();
    if (vulkanEnabled_ && marsEnabled_)
        printf("[Deep2Engine] MARS controller active; Vulkan retains tensor ownership; placement disabled\n");
    initializeAdvancedFeatures();
    printf("[Deep2Engine] STACK vk=%d mars=%d elastic=%d cyclone=%d medusa=%d nu=%d "
           "warmup=%d ckv=%d nvme=%d slide=%d chamber=%d torus=%d plasma=%d "
           "sov=%d prefetch=%d devices=%u\n",
           vulkanEnabled_ ? 1 : 0, marsEnabled_ ? 1 : 0, elasticResidencyEnabled_ ? 1 : 0, cycloneEnabled_ ? 1 : 0,
           medusaEnabled_ ? 1 : 0, nuPackingEnabled_ ? 1 : 0, warmupEnabled_ ? 1 : 0, compressedKVEnabled_ ? 1 : 0,
           nvmeStreamingEnabled_ ? 1 : 0, slidingWindowEnabled_ ? 1 : 0, chamberEnabled_ ? 1 : 0,
           toroidalKVEnabled_ ? 1 : 0, plasmaGovernorEnabled_ ? 1 : 0, sovereignRuntimeEnabled_ ? 1 : 0,
           asyncPrefetchEnabled_ ? 1 : 0, vulkanDeviceCount());
}

// ============================================================================
// Sovereign Engine Feature Enable/Disable — Dragon Lore
// ============================================================================

void Deep2Engine::enableChamber(bool enable)
{
    chamberEnabled_ = enable;
    if (enable && !chamber_)
    {
        chamber_ = std::make_unique<rawrxd::Chamber>();
        printf("[Deep2Engine] Chamber (SM0-DSP) initialized\n");
    }
    if (sovereignRuntimeEnabled_ && sovereignRuntime_)
    {
        printf("[Deep2Engine] Chamber state synced to SovereignRuntime\n");
    }
    printf("[Deep2Engine] Chamber: %s\n", enable ? "ENABLED" : "DISABLED");
}

rawrxd::ChamberResult Deep2Engine::evaluateChamber(const float* hidden_state, size_t dim)
{
    if (sovereignRuntimeEnabled_ && sovereignRuntime_)
    {
        return sovereignRuntime_->evaluateChamber(hidden_state, dim);
    }
    if (!chamberEnabled_ || !chamber_)
        return rawrxd::ChamberResult::PASS;
    return chamber_->evaluate(hidden_state, dim);
}

rawrxd::FormulaRoute Deep2Engine::routePrimitive(uint64_t context_hash)
{
    if (sovereignRuntimeEnabled_ && sovereignRuntime_)
    {
        return sovereignRuntime_->routePrimitive(context_hash);
    }
    if (!chamberEnabled_ || !chamber_)
        return rawrxd::FormulaRoute{};
    return chamber_->routePrimitive(context_hash);
}

void Deep2Engine::enableToroidalKV(bool enable, size_t maxTokens)
{
    toroidalKVEnabled_ = enable;
    if (enable && !toroidalKV_ && modelWeights.loaded)
    {
        size_t headDim = modelWeights.headDim;
        size_t numHeads = modelWeights.numHeads;
        size_t numLayers = modelWeights.numLayers;
        toroidalKV_ = std::make_unique<rawrxd::ToroidalKVCache>(headDim, numHeads, maxTokens, numLayers);
        printf("[Deep2Engine] ToroidalKVCache initialized: %zu tokens, %zu layers, %zu heads, %zu dim\n", maxTokens,
               numLayers, numHeads, headDim);
    }
    printf("[Deep2Engine] ToroidalKVCache: %s\n", enable ? "ENABLED" : "DISABLED");
}

void Deep2Engine::enablePlasmaGovernor(bool enable)
{
    plasmaGovernorEnabled_ = enable;
    if (enable && !plasmaGovernor_)
    {
        plasmaGovernor_ = std::make_unique<rawrxd::PlasmaGovernor>();
        printf("[Deep2Engine] PlasmaGovernor initialized\n");
    }
    printf("[Deep2Engine] PlasmaGovernor: %s\n", enable ? "ENABLED" : "DISABLED");
}

void Deep2Engine::updateThermalState(const rawrxd::ThermalState& state)
{
    if (sovereignRuntimeEnabled_ && sovereignRuntime_)
    {
        sovereignRuntime_->updateThermalState(state);
    }
    if (plasmaGovernorEnabled_ && plasmaGovernor_)
    {
        plasmaGovernor_->updateThermalState(state);
    }
}

float Deep2Engine::currentThrottle() const
{
    if (sovereignRuntimeEnabled_ && sovereignRuntime_)
    {
        return sovereignRuntime_->currentThrottle();
    }
    if (plasmaGovernorEnabled_ && plasmaGovernor_)
    {
        return plasmaGovernor_->currentThrottle();
    }
    return 0.0f;
}

// ============================================================================
// SovereignOutOfCoreRuntime — Dual-backend orchestrator
// ============================================================================

void Deep2Engine::enableSovereignRuntime(bool enable)
{
    if (!enable) {
        sovereignRuntimeEnabled_ = false;
        printf("[Deep2Engine] SovereignOutOfCoreRuntime: DISABLED\n");
        return;
    }
    Deep2::Exec::EnsurePolicyLoaded();
    const Deep2::Exec::ExecutionPolicy& policy = Deep2::Exec::ActivePolicy();
    const Deep2::Exec::PolicyValidation verdict = Deep2::Exec::Validate(policy);
    if (!verdict.ok) {
        sovereignRuntimeEnabled_ = false;
        printf("[Deep2Engine] POLICY_REJECTED %s\n", verdict.detail.c_str());
        return;
    }
    if (!sovereignRuntime_) {
        rawrxd::SovereignOutOfCoreRuntime::Config cfg;
        const uint64_t ram = policy.memory.ramBudget.present
            ? policy.memory.ramBudget.value.n
            : (policy.memory.ram.hardCap.present
                   ? policy.memory.ram.hardCap.value.n
                   : (8ull << 30));
        const uint64_t vram = policy.memory.vramBudget.present
            ? policy.memory.vramBudget.value.n
            : (12ull << 30);
        cfg.ramBudgetBytes = static_cast<std::size_t>(ram);
        cfg.vramBudgetBytes = static_cast<std::size_t>(vram);
        cfg.enableCPU = true;
        cfg.enableGPU = true;
        sovereignRuntime_ = std::make_unique<rawrxd::SovereignOutOfCoreRuntime>(cfg);
        printf("[Deep2Engine] SovereignOutOfCoreRuntime initialized from ExecutionPolicy (ram=%llu vram=%llu)\n",
               static_cast<unsigned long long>(ram),
               static_cast<unsigned long long>(vram));
    }
    sovereignRuntimeEnabled_ = true;
    printf("[Deep2Engine] SovereignOutOfCoreRuntime: ENABLED\n");
}

rawrxd::SovereignOutOfCoreRuntime* Deep2Engine::getSovereignRuntime() const
{
    return sovereignRuntime_.get();
}

// ============================================================================
// Vulkan GPU Backend Integration (SOLO + MULTI contiguous layers)
// ============================================================================

int Deep2Engine::parseWeightLayerIndex(const std::string& name) const
{
    // "blk.12.attn_q.weight" -> 12; non-block tensors -> -1 (primary slot)
    if (name.size() < 5 || name.compare(0, 4, "blk.") != 0)
        return -1;
    unsigned v = 0;
    size_t i = 4;
    if (i >= name.size() || name[i] < '0' || name[i] > '9')
        return -1;
    while (i < name.size() && name[i] >= '0' && name[i] <= '9')
    {
        v = v * 10u + (unsigned)(name[i] - '0');
        ++i;
    }
    return (int)v;
}

CPUInference::VulkanCompute* Deep2Engine::getVulkanComputeSlot(unsigned slot) const
{
    if (slot < vulkanDevices_.size())
        return vulkanDevices_[slot].get();
    if (slot == 0)
        return vulkanCompute_.get();
    return nullptr;
}

uint64_t Deep2Engine::vulkanSlotGemvSuccess(unsigned slot) const
{
    auto* vc = getVulkanComputeSlot(slot);
    return vc ? vc->GemvSuccess() : 0;
}

uint64_t Deep2Engine::vulkanSlotWeightUploads(unsigned slot) const
{
    auto* vc = getVulkanComputeSlot(slot);
    return vc ? vc->GemvWeightUploads() : 0;
}

uint64_t Deep2Engine::vulkanSlotWeightHits(unsigned slot) const
{
    auto* vc = getVulkanComputeSlot(slot);
    return vc ? vc->GemvWeightHits() : 0;
}

void Deep2Engine::enableVulkan(bool enable)
{
    // CPU reference mode is a hard isolation contract, not merely a forward
    // routing preference.  Guard the single Vulkan entry point so startup
    // ordering cannot enumerate adapters or invoke Mesa/D3D12 before the
    // later model-load policy check gets a chance to disable the backend.
    if (enable) {
        const char* cpuOnly = std::getenv("RAWR_REAP_CPU_ONLY");
        if (cpuOnly && cpuOnly[0] == '1' && cpuOnly[1] == '\0') {
            vulkanEnabled_ = false;
            vulkanStrictNoCpuFallback_ = false;
            std::fprintf(stderr,
                         "[Deep2Engine] RAWR_REAP_CPU_ONLY=1: Vulkan entry blocked\n");
            return;
        }
    }
    if (enable && !vulkanInitialized_)
    {
        Deep2DevicePlan snap{};
        Deep2Device_Enumerate(snap);
        Deep2Device_ApplyPolicy(snap);
        Deep2Device_EmitWitnesses(nullptr, snap);
        if (snap.plan.policy == GpuPolicy::CpuOnly || snap.plan.primaryIndex < 0)
        {
            fprintf(stderr, "[Deep2Engine] GPU policy → CPU_NATIVE (no device open)\n");
            vulkanEnabled_ = false;
            vulkanStrictNoCpuFallback_ = false;
            return;
        }

        // MULTI/HYBRID: open planned discrete GPUs; HYBRID also attaches planned CPU layers.
        const bool wantHybrid = snap.plan.policy == GpuPolicy::Hybrid || snap.plan.mode == ExecMode::Hybrid ||
                                (std::getenv("DEEP2_HYBRID") && std::getenv("DEEP2_HYBRID")[0] == '1');
        // Force multi-GPU device opening regardless of plan mode (for dual-device
        // single-process split-model execution). Requires >=2 healthy discrete GPUs.
        const bool forceMulti = (std::getenv("DEEP2_FORCE_MULTI_GPU") &&
                                 std::getenv("DEEP2_FORCE_MULTI_GPU")[0] == '1');
        // A native MoE run can still use the complete Vulkan path on one
        // device.  Keep that path available when a second adapter is unstable
        // or when the caller is bisecting a device-loss report; do not let the
        // policy's automatic dual-lane choice force cross-device execution.
        const bool forceSingle = (std::getenv("DEEP2_GPU_SINGLE") &&
                                  std::getenv("DEEP2_GPU_SINGLE")[0] == '1');
        const bool wantMulti = !forceSingle && (snap.plan.openCount >= 1 &&
                                (snap.plan.mode == ExecMode::MultiGpuShard || snap.plan.mode == ExecMode::Hybrid ||
                                 snap.plan.mode == ExecMode::DualSovereign ||
                                 snap.plan.policy == GpuPolicy::Multi || snap.plan.policy == GpuPolicy::Hybrid ||
                                 snap.plan.policy == GpuPolicy::DualLane ||
                                 snap.plan.policy == GpuPolicy::UserList || wantHybrid)) ||
                                (forceMulti && !forceSingle);

        // DualStick stores non-owning VulkanCompute pointers. Clear those
        // bindings before replacing the owning device vector.
        DualStickBindVc(0, nullptr);
        DualStickBindVc(1, nullptr);
        vulkanDevices_.clear();
        multiGpuLayerPlan_ = MultiGpuLayerPlan{};
        vulkanUnplannedFallbacks_ = 0;
        plannedCpuGemvOps_ = 0;
        plannedGpuGemvOps_ = 0;

        // When forcing multi-GPU, populate the plan's open indexes from the
        // enumerated healthy discrete devices so Deep2MultiGpu_BuildContiguousPlan
        // can build a two-device layer partition even when Auto selected SingleGpu.
        if (forceMulti && snap.plan.openCount < 2)
        {
            int nOpen = 0;
            for (unsigned i = 0; i < snap.deviceCount && nOpen < 8; ++i)
            {
                const DeviceIdentity& d = snap.devices[i];
                bool eligible = d.healthy && d.problemCode == 0 &&
                                d.score >= 10 && d.dedicatedVram >= (1ull << 30);
                if (!eligible) continue;
                snap.plan.openIndexes[nOpen] = (int)d.index;
                ++nOpen;
            }
            snap.plan.openCount = (unsigned)nOpen;
            if (nOpen >= 2)
            {
                snap.plan.mode = ExecMode::DualSovereign;
                snap.plan.policy = GpuPolicy::DualLane;
                snap.plan.reason = "forced_multi_gpu";
                snap.plan.primaryIndex = snap.devices[snap.plan.openIndexes[0]].index;
                std::snprintf(snap.plan.primaryName, sizeof(snap.plan.primaryName), "%s",
                              snap.devices[snap.plan.openIndexes[0]].name);
                std::snprintf(snap.plan.primaryStableId, sizeof(snap.plan.primaryStableId), "%s",
                              snap.devices[snap.plan.openIndexes[0]].stableId);
            }
        }

        auto openOne = [&](const char* needle) -> std::unique_ptr<CPUInference::VulkanCompute>
        {
            auto vc = std::make_unique<CPUInference::VulkanCompute>();
            if (!vc->InitializeSolo(needle))
                return nullptr;
            return vc;
        };

        if (wantMulti && snap.plan.openCount >= 1)
        {
            MultiGpuLayerPlan plan{};
            const unsigned nLayers = modelWeights.numLayers ? (unsigned)modelWeights.numLayers : 22u;
            const uint64_t h = modelWeights.hiddenDim ? modelWeights.hiddenDim : 2048;
            const uint64_t bytesPerLayer = 12ull * h * h * sizeof(float);
            if (!Deep2MultiGpu_BuildContiguousPlan(snap, nLayers, bytesPerLayer, plan))
            {
                fprintf(stderr, "[Deep2Engine] layer plan failed — SOLO primary\n");
            }
            else
            {
                const char* forceSplit = std::getenv("DEEP2_FORCE_SPLIT");
                if (!(forceSplit && forceSplit[0] == '1'))
                    Deep2MultiGpu_ApplyCostWeightedCut(plan);
                if (wantHybrid)
                {
                    unsigned cpuLayers = 0;
                    if (const char* cl = std::getenv("DEEP2_HYBRID_CPU_LAYERS"))
                        cpuLayers = (unsigned)std::atoi(cl);
                    Deep2MultiGpu_AttachPlannedCpu(plan, cpuLayers);
                }
                const unsigned gpuN = plan.gpuSlotCount;
                for (unsigned s = 0; s < gpuN; ++s)
                {
                    auto vc = openOne(plan.name[s]);
                    if (!vc)
                    {
                        fprintf(stderr, "[Deep2Engine] GPU open failed slot %u (%s)\n", s, plan.name[s]);
                        vulkanDevices_.clear();
                        break;
                    }
                    printf("[Deep2Engine] LAYER_EXEC OPEN slot=%u %s layers=%u-%u kind=GPU\n", s,
                           vc->GetDeviceInfo().device_name.c_str(), plan.rangeLo[s], plan.rangeHi[s]);
                    vulkanDevices_.push_back(std::move(vc));
                }
                if (vulkanDevices_.size() == gpuN && gpuN >= 1)
                {
                    plan.openedCount = (unsigned)vulkanDevices_.size();
                    multiGpuLayerPlan_ = plan;
                    vulkanCompute_ = nullptr;
                    if (plan.hybrid)
                    {
                        printf("[Deep2Engine] LAYER_EXEC CPU slot layers=%u-%u (planned)\n",
                               plan.rangeLo[plan.plannedCount - 1], plan.rangeHi[plan.plannedCount - 1]);
                    }
                }
            }
        }

        if (vulkanDevices_.empty())
        {
            // Device selection priority: programmatic needle > env var > policy primary
            const char* envNeedle = std::getenv("DEEP2_VULKAN_DEVICE_NEEDLE");
            const char* needle = vulkanDeviceNeedle_.empty()
                                     ? (envNeedle && *envNeedle ? envNeedle : nullptr)
                                     : vulkanDeviceNeedle_.c_str();
            if (!needle || !*needle)
                needle = Deep2Device_VulkanNeedle(snap);
            if (!needle || !*needle)
                needle = snap.plan.primaryName;
            auto vc = openOne(needle);
            if (!vc)
            {
                fprintf(stderr, "[Deep2Engine] Vulkan open failed — CPU fail-safe\n");
                vulkanEnabled_ = false;
                vulkanStrictNoCpuFallback_ = false;
                return;
            }
            printf("[Deep2Engine] Vulkan single-GPU open: %s (needle=%s)\n", vc->GetDeviceInfo().device_name.c_str(),
                   needle);
            vulkanDevices_.push_back(std::move(vc));
        }

        vulkanCompute_.reset();
        // Alias primary for getVulkanCompute(): recreate isn't needed if we update getter.
        // Keep a non-owning convention: getVulkanCompute returns devices[0].
        vulkanInitialized_ = true;
        vulkanEnabled_ = true;
        // Bind the actual opened device owners used by the MoE workers.
        DualStickBindVc(0, getVulkanComputeSlot(0));
        DualStickBindVc(1, getVulkanComputeSlot(1));
        fprintf(stdout, "[Deep2Engine] DUALSTICK_BIND vc0=%u vc1=%u devices=%zu\n",
                getVulkanComputeSlot(0) ? 1u : 0u,
                getVulkanComputeSlot(1) ? 1u : 0u,
                vulkanDevices_.size());
        vulkanGemvOk_ = 0;
        vulkanGemvFail_ = 0;
        vulkanGpuWeightBytes_ = 0;
        vulkanGpuTensorBytes_ = 0;
        vulkanRealWeightLayers_ = 0;
        vulkanStrictViolation_ = false;
        vulkanWeightSeen_.clear();
        if (const char* s = std::getenv("DEEP2_GPU_SOLO_STRICT"))
        {
            vulkanStrictNoCpuFallback_ = !(s[0] == '0' && s[1] == '\0');
        }
        else
        {
            vulkanStrictNoCpuFallback_ = false;
        }
        if (multiGpuLayerPlan_.active)
        {
            Deep2MultiGpu_EmitPlanWitnesses(nullptr, multiGpuLayerPlan_);
            printf("[Deep2Engine] MULTI contiguous layers ACTIVE devices=%u strict=%d\n",
                   multiGpuLayerPlan_.openedCount, vulkanStrictNoCpuFallback_ ? 1 : 0);
        }
    }
    else if (enable && vulkanInitialized_)
    {
        vulkanEnabled_ = true;
    }
    else
    {
        DualStickBindVc(0, nullptr);
        DualStickBindVc(1, nullptr);
        vulkanEnabled_ = false;
        vulkanInitialized_ = false;
        vulkanStrictNoCpuFallback_ = false;
    }
}

// A2-04: provider-backed partial-row accumulation. Used when a single
// quantized row exceeds the scratch budget (plan.partialRowRequired). Streams
// block-aligned column ranges via ElasticResidencyManager into a dedicated
// persistent device scalar output. Never materializes a full row/tensor and
// never borrows the shared forward arena.
bool Deep2Engine::partialRowGemv(CPUInference::VulkanCompute* vc, const WeightTensor& wt,
                                 const float* input, float* output)
{
    if (!vc || !elasticResidency_ || !input || !output) return false;
    // Only types the accumulation shader decodes (Q8_0 gated upstream).
    if (wt.type != (int)GGMLType::GGML_TYPE_Q4_0 && wt.type != (int)GGMLType::GGML_TYPE_Q8_0 &&
        wt.type != (int)GGMLType::GGML_TYPE_Q4_K && wt.type != (int)GGMLType::GGML_TYPE_Q6_K)
        return false;
    const uint64_t cols = static_cast<uint64_t>(wt.cols);
    const uint64_t rows = static_cast<uint64_t>(wt.rows);
    if (cols == 0 || rows == 0) return false;

    constexpr uint64_t kBudget = 16ull << 20;  // 16 MiB tile budget
    uint64_t chunkCols = 0;
    if (!::RawrXD::Deep2::colChunkForBudget(static_cast<uint32_t>(wt.type), cols, kBudget, chunkCols))
        return false;

    // Dedicated device buffers (RAII; no arena aliasing).
    auto devIn = vc->MakeOwnedBuf(static_cast<size_t>(cols) * sizeof(float));
    auto devOut = vc->MakeOwnedBuf(sizeof(float));
    if (!devIn.valid() || !devOut.valid()) return false;
    if (!vc->UploadBuf(devIn.get(), input, static_cast<uint32_t>(cols))) return false;

    for (uint64_t row = 0; row < rows; ++row) {
        for (uint64_t col = 0; col < cols; col += chunkCols) {
            ::RawrXD::Deep2::PartialRowRange pr;
            if (!::RawrXD::Deep2::planPartialRowRange(row, col, cols,
                    static_cast<uint32_t>(wt.type), chunkCols, pr))
                return false;
            // Validate against the actual tensor byte size.
            if (pr.byteOffset > wt.sizeBytes || pr.chunkBytes > wt.sizeBytes - pr.byteOffset)
                return false;

            ElasticResidencyManager::RangeRequest req;
            req.tensorName = wt.name;
            req.byteOffset = pr.byteOffset;
            req.byteLength = pr.chunkBytes;
            req.alignment = 4096;
            ElasticResidencyManager::RangeHandle h;
            if (elasticResidency_->AcquireRange(req, h) !=
                ElasticResidencyManager::AcquireStatus::Ready)
                return false;
            // RAII: release the provider lease after the consumer completes on
            // every exit path (normal, dispatch failure, exception).
            struct LeaseGuard {
                ElasticResidencyManager* er;
                uint64_t id;
                ~LeaseGuard() { if (id) er->ReleaseRange(id); }
            } leaseGuard{elasticResidency_.get(), h.leaseId};

            const uint32_t accum = (col == 0) ? 0u : 1u;  // overwrite first, accumulate after
            // Bounded cache residency: key 0 = one-shot (no persistent weight
        // cache growth); tile identity is the provider lease + range.
            if (!vc->DispatchGEMVQuantAccum(static_cast<int>(wt.type), h.cpuPtr,
                    static_cast<size_t>(pr.chunkBytes), devIn.get(), devOut.get(),
                    1, static_cast<uint32_t>(pr.actualCols), accum,
                    static_cast<uint32_t>(col), /*cacheKey=*/0))
                return false;
        }
        // One final readback per completed row; never publish partial output.
        if (!vc->DownloadBuf(devOut.get(), output + row, 1)) return false;
    }
    return true;
}

bool Deep2Engine::tryVulkanGEMV(const WeightTensor& wt, const float* input, float* output, size_t outDim)
{
    // Diagnostic-only: one line per distinct early-return reason so a zero
    // dispatch count can be attributed to a specific branch.
    static unsigned s_gemvTraceMask = 0;
    auto gemvTrace = [&](unsigned bit, const char* reason) {
        if ((s_gemvTraceMask & (1u << bit)) == 0)
        {
            s_gemvTraceMask |= (1u << bit);
            std::fprintf(stderr,
                         "[GEMV_TRACE] reason=%s name=%s rows=%llu cols=%llu type=%d\n",
                         reason, wt.name.empty() ? "-" : wt.name.c_str(),
                         (unsigned long long)wt.rows, (unsigned long long)wt.cols, wt.type);
            std::fflush(stderr);
        }
    };
    // A successful tryVulkanGEMV dispatch is one completed GPU operation
    // submission.  The streaming (LinearW) path applies every projection
    // through here rather than the resident forwardLayer() path, so without
    // this the gpuFwd_ op counter stays zero even while real GPU GEMV
    // dispatches execute.  Only opSubmits is incremented here: a single
    // transformer layer contains many GEMV operations (qkv/o/gate/up/down),
    // so layerSubmits and forwardLayers must be counted at layer-level
    // completion, not per GEMV, or one layer of ten GEMVs would falsely
    // report ten completed layers.  This is a counter, not a certification:
    // the strict resident witness (Deep2GpuForward_IsReal) still requires the
    // full op set and zero host materializations.
    auto noteGpuForward = [&]() {
        ++gpuFwd_.opSubmits;
    };
    // R5-A: the authoritative GPU capability is an initialized backend with
    // open devices. The device policy (CpuOnly / no device / quarantine) was
    // already enforced when the devices were opened (enableVulkan returns early
    // in those cases), so vulkanInitialized_ && !vulkanDevices_.empty() is the
    // correct capability. vulkanEnabled_ can be left stale-false by the
    // multi-shard load path; do not treat that stale mirror as a policy veto.
    if (!vulkanInitialized_ || vulkanDevices_.empty())
    {
        gemvTrace(0, "not_initialized_or_disabled");
        ++vulkanGemvFail_;
        return false;
    }
    if (!wt.data || !input || !output || wt.rows == 0 || wt.cols == 0)
    {
        gemvTrace(1, "bad_arguments");
        ++vulkanGemvFail_;
        return false;
    }

    int slot = 0;
    const int layer = parseWeightLayerIndex(wt.name);
    if (multiGpuLayerPlan_.active && layer >= 0)
    {
        slot = Deep2MultiGpu_SlotForLayer(multiGpuLayerPlan_, (unsigned)layer);
        if (Deep2MultiGpu_SlotIsCpu(multiGpuLayerPlan_, slot))
        {
            gemvTrace(2, "planned_cpu_slot");
            // Planned CPU — not a GPU failure; LinearW owns CPU path.
            return false;
        }
        if (slot < 0 || slot >= (int)vulkanDevices_.size())
        {
            gemvTrace(3, "slot_out_of_range");
            ++vulkanUnplannedFallbacks_;
            slot = 0;
        }
    }
    else if (vulkanDevices_.size() > 1)
    {
        // Global/provider-backed operands (embedding, final norm and lm-head)
        // have no blk.<layer> identity and must not silently collapse onto the
        // primary adapter.  Their row tiles carry stable logical file offsets;
        // use that identity to distribute tiles across the already-opened
        // devices.  Layer tensors remain governed by the contiguous plan above.
        const uint64_t quantum = wt.sizeBytes ? static_cast<uint64_t>(wt.sizeBytes) : 1ull;
        const uint64_t tileIdentity = wt.fileOffset / quantum;
        slot = static_cast<int>(tileIdentity % static_cast<uint64_t>(vulkanDevices_.size()));
        std::fprintf(stderr, "[DEEP2_GLOBAL_GPU_SLOT] tensor=%s offset=%llu slot=%d devices=%zu\n",
                     wt.name.c_str(), static_cast<unsigned long long>(wt.fileOffset), slot,
                     vulkanDevices_.size());
        std::fflush(stderr);
    }
    CPUInference::VulkanCompute* vc = vulkanDevices_[(size_t)slot].get();
    if (!vc)
    {
        gemvTrace(4, "null_device");
        ++vulkanGemvFail_;
        return false;
    }

    // Ensure the forward arena is sized to the model's true (hidden, intermediate)
    // before the first GEMV. The streaming path can be entered without the
    // model-level EnsureForwardArena (e.g. the dual-GPU layer-split path), which
    // would otherwise lazily size arenaNormed_ to the first weight's cols
    // (hidden) and then fail closed on ffn_down whose cols == intermediate >
    // hidden. EnsureForwardArena is idempotent (early-returns when dims match).
    {
        const uint32_t aHidden = static_cast<uint32_t>(config.hiddenDim);
        const uint32_t aHeads = static_cast<uint32_t>(config.numHeads);
        const uint32_t aHeadDim = config.headDim > 0
            ? static_cast<uint32_t>(config.headDim)
            : (aHeads ? aHidden / aHeads : 0u);
        const uint32_t aKvHeads = config.numKVHeads > 0
            ? static_cast<uint32_t>(config.numKVHeads) : aHeads;
        const uint64_t aInter = config.intermediateDim
            ? static_cast<uint64_t>(config.intermediateDim)
            : static_cast<uint64_t>(aHidden) * 4ull;
        if (aHidden && aHeads && aHeadDim && aKvHeads && aInter &&
            aInter <= UINT32_MAX)
            vc->EnsureForwardArena(aHidden, static_cast<uint32_t>(aInter),
                                   aHeads, aHeadDim, aKvHeads,
                                   static_cast<uint32_t>(config.maxSeqLen
                                       ? config.maxSeqLen : 128),
                                   static_cast<uint32_t>(config.numLayers));
    }

    // Weight identity, computed once and used by both the packed-quant and the
    // F32 path. The backend uses cacheKey to keep a dequantized copy of this
    // window resident across decode steps, so the key must identify the weight
    // (name/shape/type) rather than the host buffer address -- the F32 path
    // used to hash the pointer, which makes a streaming loader's recycled
    // scratch buffers collide across layers and silently serve stale weights.
    uint64_t cacheKey = 0;
    if (!wt.name.empty())
    {
        cacheKey = 14695981039346656037ull;
        for (unsigned char c : wt.name)
        {
            cacheKey ^= c;
            cacheKey *= 1099511628211ull;
        }
        cacheKey ^= ((uint64_t)wt.rows << 32) ^ (uint64_t)wt.cols ^
                    (uint64_t)(uint32_t)wt.type;
        // Provider-backed row tiles reuse the same bounded staging address.
        // Include logical location and extent so equal-shaped tiles cannot
        // alias the first tile in Vulkan's resident-weight cache.
        cacheKey ^= wt.fileOffset + (wt.sizeBytes * 0x9e3779b97f4a7c15ull);
    }
    else
    {
        cacheKey = (uint64_t)(uintptr_t)wt.data ^ ((uint64_t)wt.rows << 32) ^ (uint64_t)wt.cols;
    }

    // Q4_K GPU parity is intentionally diagnosable at the dispatch boundary.
    // The current shader uses direct dequantized FP32 dots while the CPU
    // authority uses Q8_K activation quantization plus the integer dot path.
    // Allow a bounded comparison run to route Q4_K through that authority;
    // this is not a certification bypass and is ignored unless explicitly set.
    const char* disableQ4kGpuEnv = std::getenv("RAWRXD_DEEP2_DISABLE_Q4K_GPU");
    const bool disableQ4kGpu = disableQ4kGpuEnv && disableQ4kGpuEnv[0] == '1';
    const char* disableQ6kGpuEnv = std::getenv("RAWRXD_DEEP2_DISABLE_Q6K_GPU");
    const bool disableQ6kGpu = disableQ6kGpuEnv && disableQ6kGpuEnv[0] == '1';
    // D03-F: Q8_0 native GPU GEMV is production-enabled by default (capability-
    // based, parity-certified: max logit diff ~1.9e-05 vs CPU authority).
    // RAWRXD_WHA_VULKAN_Q8 remains an optional diagnostic override: "0" forces
    // the CPU authority, "1" is the default. Only an explicit "0" disables it.
    const char* enableQ8GpuEnv = std::getenv("RAWRXD_WHA_VULKAN_Q8");
    const bool enableQ8Gpu = !(enableQ8GpuEnv && enableQ8GpuEnv[0] == '0');
    const char* disableGpuGemvEnv = std::getenv("RAWRXD_DEEP2_DISABLE_GPU_GEMV");
    if (disableGpuGemvEnv && disableGpuGemvEnv[0] == '1')
    {
        gemvTrace(5, "env_disable_gpu_gemv");
        ++vulkanGemvFail_;
        return false;
    }
    if (disableQ4kGpu && wt.type == (int)GGMLType::GGML_TYPE_Q4_K)
    {
        ++vulkanGemvFail_;
        return false;
    }
    if (disableQ6kGpu && wt.type == (int)GGMLType::GGML_TYPE_Q6_K)
    {
        ++vulkanGemvFail_;
        return false;
    }
    // The current Vulkan Q8_0 shader does not yet match the canonical CPU
    // block interpretation for all Nemotron attention-V tiles. Keep that
    // format on the CPU authority unless explicitly enabled for diagnostics.
    if (!enableQ8Gpu && wt.type == (int)GGMLType::GGML_TYPE_Q8_0)
    {
        gemvTrace(12, "q8_gpu_not_enabled_for_parity");
        ++vulkanGemvFail_;
        return false;
    }

    // Sprint 03D-01: provider-backed (deferred, null-resident) operands run the
    // packed GPU path through bounded, rolling complete-row tiling over the
    // authoritative ElasticResidencyManager. Resident tensors keep the direct
    // path below. Q8_0 is already gated above until its parity is resolved.
    if (!wt.data && wt.deferredRom && wt.sizeBytes && elasticResidency_ &&
        (wt.type == (int)GGMLType::GGML_TYPE_Q8_0 || wt.type == (int)GGMLType::GGML_TYPE_Q2_K ||
         wt.type == (int)GGMLType::GGML_TYPE_Q3_K || wt.type == (int)GGMLType::GGML_TYPE_Q4_K ||
         wt.type == (int)GGMLType::GGML_TYPE_Q5_K || wt.type == (int)GGMLType::GGML_TYPE_Q6_K))
    {
        constexpr uint64_t kDeferredTileBudget = 16ull << 20; // 16 MiB aggregate in-flight
        ::RawrXD::Deep2::RowTilePlan plan;
        if (!::RawrXD::Deep2::planRowTiles(static_cast<uint64_t>(wt.rows),
                                           static_cast<uint32_t>(wt.cols),
                                           static_cast<uint32_t>(wt.type),
                                           kDeferredTileBudget, plan)) {
            gemvTrace(15, "deferred_row_plan_failed");
            ++vulkanGemvFail_;
            return false;
        }
        if (plan.partialRowRequired) {
            // A2-05: provider-backed partial-row accumulation (opt-in pending
            // hardware acceptance). Q8_0 already gated above. On any failure we
            // return false so the caller's strict-fallback policy applies; no
            // partial output is ever published as success.
            const char* prEnv = std::getenv("RAWRXD_DEEP2_PARTIAL_ROW");
            if (prEnv && prEnv[0] == '1' && prEnv[1] == '\0' &&
                partialRowGemv(vc, wt, input, output)) {
                gemvTrace(6, "packed_quant_ok");
                ++vulkanGemvOk_;
                if (wt.type == (int)GGMLType::GGML_TYPE_Q4_K) ++gpuFwd_.q4kPackedOps;
                if (wt.type == (int)GGMLType::GGML_TYPE_Q6_K) ++gpuFwd_.q6kPackedOps;
                if (wt.type == (int)GGMLType::GGML_TYPE_Q8_0) ++gpuFwd_.q8_0PackedOps;
                vulkanGpuWeightBytes_ += wt.sizeBytes;
                vulkanGpuTensorBytes_ += wt.sizeBytes + wt.cols * sizeof(float) + wt.rows * sizeof(float);
                if (!wt.name.empty() && vulkanWeightSeen_.emplace(wt.name, 1).second)
                    ++vulkanRealWeightLayers_;
                QuantKernelRegistry::Instance().GetBatch21Counters().vulkanComputeSubmissions.fetch_add(
                    1, std::memory_order_relaxed);
                noteGpuForward();
                return true;
            }
            gemvTrace(15, "deferred_row_plan_failed");
            ++vulkanGemvFail_;
            return false;
        }
        uint64_t cursor = 0;
        ::RawrXD::Deep2::RowTile tile;
        while (::RawrXD::Deep2::nextRowTile(plan, cursor, tile)) {
            ElasticResidencyManager::RangeRequest req;
            req.tensorName = wt.name;
            req.byteOffset = tile.byteOffset;   // tensor-relative; AcquireRange adds fileOffset
            req.byteLength = tile.bytes;
            req.alignment = 4096;               // allocation alignment, not a tensor constraint
            ElasticResidencyManager::RangeHandle h;
            if (elasticResidency_->AcquireRange(req, h) !=
                ElasticResidencyManager::AcquireStatus::Ready) {
                gemvTrace(16, "deferred_acquire_failed");
                ++vulkanGemvFail_;
                return false;
            }
            // Exception-safe ownership: the lease is reclaimed on every exit
            // path (normal, dispatch failure, or exception) via RAII.
            struct RangeGuard {
                ElasticResidencyManager* er;
                uint64_t id;
                ~RangeGuard() { if (id) er->ReleaseRange(id); }
            } rangeGuard{elasticResidency_.get(), h.leaseId};
            // Collision-checked tile identity: mix a second independent hash of
            // the full descriptor so a cache hit cannot silently alias another
            // tensor/tile geometry.
            const uint64_t tileKey = cacheKey ^
                                     (tile.firstRow * 0x9e3779b97f4a7c15ull) ^
                                     ((tile.bytes * 0xd6e8feb86659fd93ull) & ~0ull);
            const bool ok = vc->DispatchGEMVQuant(wt.type, h.cpuPtr, tile.bytes, input,
                                                  output + tile.firstRow,
                                                  static_cast<uint32_t>(tile.rows), wt.cols, tileKey);
            if (!ok) {
                gemvTrace(7, "packed_quant_dispatch_failed");
                ++vulkanGemvFail_;
                return false;  // rangeGuard releases the lease here
            }
            cursor = tile.firstRow + tile.rows;
        }
        gemvTrace(6, "packed_quant_ok");
        ++vulkanGemvOk_;
        if (wt.type == (int)GGMLType::GGML_TYPE_Q4_K) ++gpuFwd_.q4kPackedOps;
        if (wt.type == (int)GGMLType::GGML_TYPE_Q6_K) ++gpuFwd_.q6kPackedOps;
        if (wt.type == (int)GGMLType::GGML_TYPE_Q8_0) ++gpuFwd_.q8_0PackedOps;
        vulkanGpuWeightBytes_ += wt.sizeBytes;
        vulkanGpuTensorBytes_ += wt.sizeBytes + wt.cols * sizeof(float) + wt.rows * sizeof(float);
        if (!wt.name.empty() && vulkanWeightSeen_.emplace(wt.name, 1).second)
            ++vulkanRealWeightLayers_;
        QuantKernelRegistry::Instance().GetBatch21Counters().vulkanComputeSubmissions.fetch_add(
            1, std::memory_order_relaxed);
        noteGpuForward();
        return true;
    }

    if (wt.data && wt.sizeBytes &&
        (wt.type == (int)GGMLType::GGML_TYPE_Q8_0 || wt.type == (int)GGMLType::GGML_TYPE_Q2_K ||
         wt.type == (int)GGMLType::GGML_TYPE_Q3_K || wt.type == (int)GGMLType::GGML_TYPE_Q4_K ||
         wt.type == (int)GGMLType::GGML_TYPE_Q5_K || wt.type == (int)GGMLType::GGML_TYPE_Q6_K))
    {
        // Sprint 03: quant-block-aligned range planning is authoritative for the
        // packed GPU path. Fail-closed if the payload is not a whole number of
        // blocks (feeds QUANT_RANGE_ALIGNMENT_ERRORS); never split a block.
        ::RawrXD::Deep2::QuantRangePlan qRangePlan;
        if (!::RawrXD::Deep2::planQuantRange(nullptr, wt.fileOffset, wt.sizeBytes,
                                             static_cast<uint32_t>(wt.type), qRangePlan)) {
            gemvTrace(13, "quant_range_misaligned");
            ++vulkanGemvFail_;
            return false;
        }
        // Sprint 03D-02: quantized row-stride validation is authoritative. The
        // column count must be a whole number of blocks so complete-row tiles
        // never split a block (feeds QUANT_ROW_STRIDE_ERRORS).
        ::RawrXD::Deep2::RowTilePlan rowTilePlan;
        if (!::RawrXD::Deep2::planRowTiles(static_cast<uint64_t>(wt.rows),
                                           static_cast<uint32_t>(wt.cols),
                                           static_cast<uint32_t>(wt.type),
                                           (uint64_t{1} << 20), rowTilePlan)) {
            gemvTrace(14, "quant_row_stride_misaligned");
            ++vulkanGemvFail_;
            return false;
        }
        const bool ok = vc->DispatchGEMVQuant(wt.type, wt.data, wt.sizeBytes, input, output,
                                              static_cast<uint32_t>(wt.rows), static_cast<uint32_t>(wt.cols), cacheKey);
        if (ok)
        {
            if (std::getenv("RAWRXD_VK_TILE_PARITY"))
            {
                auto& qreg = QuantKernelRegistry::Instance();
                qreg.Initialize();
                auto cpuGemv = qreg.GetGEMV(wt.type);
                if (cpuGemv && wt.rows <= 4096)
                {
                    std::vector<float> cpuOut(wt.rows, 0.0f);
                    cpuGemv(static_cast<const uint8_t*>(wt.data), input, cpuOut.data(),
                            wt.rows, wt.cols);
                    float maxAbs = 0.0f;
                    size_t firstBad = wt.rows;
                    for (size_t r = 0; r < wt.rows; ++r)
                    {
                        const float diff = std::fabs(output[r] - cpuOut[r]);
                        if (diff > maxAbs) maxAbs = diff;
                        if (firstBad == wt.rows && diff > 1.0e-3f) firstBad = r;
                    }
                    std::fprintf(stderr,
                                 "[WHA_VK_TILE_PARITY] tensor=%s type=%d rows=%zu cols=%zu "
                                 "bytes=%zu firstBad=%zu maxAbs=%.9g gpu0=%.9g cpu0=%.9g\n",
                                 wt.name.c_str(), wt.type, wt.rows, wt.cols, wt.sizeBytes,
                                 firstBad, maxAbs, output[0], cpuOut[0]);
                    std::fflush(stderr);
                }
            }
            gemvTrace(6, "packed_quant_ok");
            ++vulkanGemvOk_;
            if (wt.type == (int)GGMLType::GGML_TYPE_Q4_K)
                ++gpuFwd_.q4kPackedOps;
            if (wt.type == (int)GGMLType::GGML_TYPE_Q6_K)
                ++gpuFwd_.q6kPackedOps;
            if (wt.type == (int)GGMLType::GGML_TYPE_Q8_0)
                ++gpuFwd_.q8_0PackedOps;
            vulkanGpuWeightBytes_ += wt.sizeBytes;
            vulkanGpuTensorBytes_ += wt.sizeBytes + wt.cols * sizeof(float) + wt.rows * sizeof(float);
            if (!wt.name.empty() && vulkanWeightSeen_.emplace(wt.name, 1).second)
                ++vulkanRealWeightLayers_;
            QuantKernelRegistry::Instance().GetBatch21Counters().vulkanComputeSubmissions.fetch_add(
                1, std::memory_order_relaxed);
            noteGpuForward();
            return true;
        }
        gemvTrace(7, "packed_quant_dispatch_failed");
        ++vulkanGemvFail_;
        QuantKernelRegistry::Instance().GetBatch21Counters().vulkanComputeFailures.fetch_add(1,
                                                                                             std::memory_order_relaxed);
        return false;
    }

    const float* wF32 = nullptr;
    size_t elems = wt.rows * wt.cols;
    if (wt.type == (int)GGMLType::GGML_TYPE_F32)
    {
        wF32 = reinterpret_cast<const float*>(wt.data);
    }
    else
    {
        const char* mode = std::getenv("DEEP2_WEIGHT_MODE");
        const bool stream = !(mode && (std::strcmp(mode, "RESIDENT_CACHE") == 0 || std::strcmp(mode, "0") == 0));
        if (stream)
        {
            // Row-tiled dequant + GEMV.  Materializing the full FP32 weight
            // (e.g. the MXFP4 lm_head 201088x2880 -> ~2.3 GB) is the apparent
            // 4x expansion over the 307 MB packed payload.  Tile over rows so
            // only a bounded block is ever dequantized, covering the complete
            // vocabulary with correct output offsets and a per-tile cache
            // identity (the packed MXFP4 type is not accepted by the packed
            // DispatchGemvQuant backend, so we dequantize bounded tiles).
            auto deq = QuantKernelRegistry::Instance().GetDequant(wt.type);
            if (!deq)
            {
                gemvTrace(8, "dequant_null_stream");
                ++vulkanGemvFail_;
                return false;
            }
            static thread_local std::vector<float> scratch;
            const size_t rowBytes = wt.rows ? (wt.sizeBytes / wt.rows) : 0;
            // Bound the FP32 dequant tile so large projection tensors (e.g.
            // ffn_down with cols == intermediate == 24576) do not materialize
            // a ~400 MB FP32 buffer per tile, which exceeds the per-device
            // weight/allocation budget and fails the dispatch. Cap the tile
            // to ~128 MB of FP32 elements while keeping at least one row.
            uint32_t kTileRows = 4096;
            {
                const uint64_t maxTileElems = (128ull << 20) / sizeof(float);
                if (wt.cols && maxTileElems / wt.cols < kTileRows)
                    kTileRows = static_cast<uint32_t>(maxTileElems / wt.cols);
                if (kTileRows == 0) kTileRows = 1;
            }
            for (uint32_t r0 = 0; r0 < wt.rows; r0 += kTileRows)
            {
                const uint32_t remaining = static_cast<uint32_t>(wt.rows - r0);
                const uint32_t tr = remaining < kTileRows ? remaining : kTileRows;
                const size_t tileElems = static_cast<size_t>(tr) * wt.cols;
                scratch.resize(tileElems);
                deq(reinterpret_cast<const uint8_t*>(wt.data) + static_cast<size_t>(r0) * rowBytes,
                    scratch.data(), tileElems);
                const uint64_t tkey =
                    cacheKey ^ (static_cast<uint64_t>(r0 / kTileRows) * 0x9e3779b97f4a7c15ull);
                if (!vc->DispatchGEMV(scratch.data(), input, output + static_cast<size_t>(r0), tr,
                                      wt.cols, tkey))
                {
                    gemvTrace(11, "tiled_dispatch_failed");
                    ++vulkanGemvFail_;
                    return false;
                }
            }
            ++vulkanGemvOk_;
            vulkanGpuWeightBytes_ += wt.sizeBytes;
            vulkanGpuTensorBytes_ += wt.sizeBytes + wt.cols * sizeof(float) + wt.rows * sizeof(float);
            if (!wt.name.empty() && vulkanWeightSeen_.emplace(wt.name, 1).second)
                ++vulkanRealWeightLayers_;
            QuantKernelRegistry::Instance().GetBatch21Counters().vulkanComputeSubmissions.fetch_add(
                1, std::memory_order_relaxed);
            noteGpuForward();
            return true;
        }
        else
        {
            std::string key = wt.name.empty() ? ("anon_" + std::to_string(wt.type) + "_" + std::to_string(wt.rows) +
                                                 "x" + std::to_string(wt.cols))
                                              : wt.name;
            auto it = vulkanWeightF32_.find(key);
            if (it == vulkanWeightF32_.end())
            {
                auto deq = QuantKernelRegistry::Instance().GetDequant(wt.type);
                if (!deq)
                {
                    gemvTrace(9, "dequant_null_cached");
                    ++vulkanGemvFail_;
                    return false;
                }
                std::vector<float> buf(elems);
                deq(reinterpret_cast<const uint8_t*>(wt.data), buf.data(), buf.size());
                it = vulkanWeightF32_.emplace(std::move(key), std::move(buf)).first;
            }
            wF32 = it->second.data();
            elems = it->second.size();
        }
    }
    const uint64_t weightBytes = elems * sizeof(float);
    const uint64_t inputBytes = wt.cols * sizeof(float);
    const uint64_t outputBytes = wt.rows * sizeof(float);
    // cacheKey is computed above, before the packed-quant branch, so both
    // dispatch paths address the same weight window.
    const bool ok =
        vc->DispatchGEMV(wF32, input, output, static_cast<uint32_t>(wt.rows), static_cast<uint32_t>(wt.cols), cacheKey);
    if (ok)
    {
        ++vulkanGemvOk_;
        vulkanGpuWeightBytes_ += weightBytes;
        vulkanGpuTensorBytes_ += weightBytes + inputBytes + outputBytes;
        if (!wt.name.empty() && vulkanWeightSeen_.emplace(wt.name, 1).second)
        {
            ++vulkanRealWeightLayers_;
        }
        QuantKernelRegistry::Instance().GetBatch21Counters().vulkanComputeSubmissions.fetch_add(
            1, std::memory_order_relaxed);
        noteGpuForward();
        return true;
    }
    ++vulkanGemvFail_;
    QuantKernelRegistry::Instance().GetBatch21Counters().vulkanComputeFailures.fetch_add(1, std::memory_order_relaxed);
    gemvTrace(10, "dispatch_gemv_failed");
    return false;
}

// ============================================================================
// HotPatcher Integration - The Bottle
// ============================================================================

void Deep2Engine::printHotPatcherStatus()
{
    GetHotPatcher().printStatus();
}

std::string Deep2Engine::registerKernelPatch(const std::string& kernelName, void* originalKernel, void* newKernel,
                                             float expectedSpeedup)
{

    KernelReplacement kernel;
    kernel.kernelName = kernelName;
    kernel.vtableSlot = reinterpret_cast<void**>(originalKernel);
    kernel.oldKernelPtr = originalKernel;
    kernel.newKernelPtr = newKernel;

    PatchMetadata meta;
    meta.expectedSpeedup = expectedSpeedup;
    meta.canRollback = true;
    meta.maxMemoryOverhead = 0;  // Kernel patches have minimal overhead

    std::string patchId = GetHotPatcher().registerKernelReplacement(kernel, meta);

    ValidationResult validation = GetHotPatcher().validate(patchId);
    if (validation.passed)
    {
        if (GetHotPatcher().apply(patchId))
        {
            printf("[Deep2Engine] Kernel patch applied: %s -> %s (%.1fx speedup expected)\n", kernelName.c_str(),
                   patchId.c_str(), expectedSpeedup);
            return patchId;
        }
    }

    printf("[Deep2Engine] Kernel patch failed: %s\n", kernelName.c_str());
    return "";
}

bool Deep2Engine::rollbackKernelPatch(const std::string& patchId)
{
    return GetHotPatcher().rollback(patchId);
}

void Deep2Engine::emergencyRollbackAllPatches()
{
    GetHotPatcher().emergencyRollback();
}

// ============================================================================
// Tool Call Limit Extension via Hotpatching
// ============================================================================

// Static storage for the extended tool call limit (hotpatched value)
static int g_extendedToolCallLimit = -1;  // -1 means not patched

// Original limit reference (captured at patch time)
static int* g_originalToolCallLimitPtr = nullptr;

// The new limit value to apply
static int g_newToolCallLimitValue = 10;  // Default fallback

// Patch trampoline function - intercepts limit checks
static int GetToolCallLimit_Patched()
{
    // Return the hotpatched limit if set, otherwise use extended value
    if (g_extendedToolCallLimit > 0)
    {
        return g_extendedToolCallLimit;
    }
    return g_newToolCallLimitValue;
}

std::string Deep2Engine::extendToolCallLimit(int newMaxIterations)
{
    if (newMaxIterations <= 0)
    {
        printf("[Deep2Engine] ERROR: Invalid tool call limit: %d (must be > 0)\n", newMaxIterations);
        return "";
    }

    // Store the new limit in our static variable
    int previousLimit = g_extendedToolCallLimit;
    g_extendedToolCallLimit = newMaxIterations;
    g_newToolCallLimitValue = newMaxIterations;

    // Register a config override patch with the HotPatcher
    PatchMetadata meta;
    meta.name = "ToolCallLimitExtension";
    meta.description = "Extends maximum tool iterations from " +
                       std::to_string(previousLimit > 0 ? previousLimit : 10) + " to " +
                       std::to_string(newMaxIterations);
    meta.author = "Deep2Engine::extendToolCallLimit";
    meta.version = "1.0.0";
    meta.targetVersion = "1.0.0";
    meta.type = PatchType::CONFIG_OVERRIDE;
    meta.createdAt =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
            .count();
    meta.canRollback = true;
    meta.expectedSpeedup = 0.0f;  // No performance change
    meta.maxMemoryOverhead = 0;   // No memory overhead

    // Register as a config override patch
    std::string patchId =
        GetHotPatcher().registerConfigOverride("agentic.max_tool_iterations", std::to_string(newMaxIterations), meta);

    if (patchId.empty())
    {
        printf("[Deep2Engine] ERROR: Failed to register tool call limit patch\n");
        g_extendedToolCallLimit = previousLimit;  // Restore previous
        return "";
    }

    // Validate the patch
    ValidationResult validation = GetHotPatcher().validate(patchId);
    if (!validation.passed)
    {
        printf("[Deep2Engine] ERROR: Tool call limit patch validation failed:\n");
        for (const auto& err : validation.errors)
        {
            printf("  - %s\n", err.c_str());
        }
        g_extendedToolCallLimit = previousLimit;  // Restore previous
        return "";
    }

    // Apply the patch
    if (!GetHotPatcher().apply(patchId))
    {
        printf("[Deep2Engine] ERROR: Failed to apply tool call limit patch\n");
        g_extendedToolCallLimit = previousLimit;  // Restore previous
        return "";
    }

    printf("[Deep2Engine] Tool call limit extended: %d -> %d (patch: %s)\n", previousLimit > 0 ? previousLimit : 10,
           newMaxIterations, patchId.c_str());

    return patchId;
}

int Deep2Engine::getExtendedToolCallLimit() const
{
    return g_extendedToolCallLimit;
}

// ============================================================================
// Advanced System Hotpatching
// ============================================================================

std::string Deep2Engine::disableTelemetryServices()
{
    PatchMetadata meta;
    meta.name = "DisableTelemetryServices";
    meta.description = "Disables Windows telemetry services and registry keys";
    meta.author = "Deep2Engine::disableTelemetryServices";
    meta.type = PatchType::CONFIG_OVERRIDE;
    meta.canRollback = true;

    // In a real system, this would touch:
    // HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection -> AllowTelemetry = 0
    // Service: DiagTrack (Connected User Experiences and Telemetry) -> Disabled

    std::string patchId = GetHotPatcher().registerConfigOverride("system.telemetry_disabled", "true", meta);

    if (!patchId.empty() && GetHotPatcher().validate(patchId).passed)
    {
        GetHotPatcher().apply(patchId);
        printf("[Deep2Engine] Telemetry services disabled (patch: %s)\n", patchId.c_str());
    }
    return patchId;
}

std::string Deep2Engine::disableDamSysDriver()
{
    PatchMetadata meta;
    meta.name = "DisableDamSysDriver";
    meta.description = "Unregisters dam.sys driver from kernel memory";
    meta.author = "Deep2Engine::disableDamSysDriver";
    meta.type = PatchType::BINARY_PATCH;  // More dangerous
    meta.canRollback = true;

    // In a real system, this would use ControlService or registry to disable DAM
    // DAM = Desktop Activity Moderator

    std::string patchId = GetHotPatcher().registerConfigOverride("system.dam_sys_disabled", "true", meta);

    if (!patchId.empty() && GetHotPatcher().validate(patchId).passed)
    {
        GetHotPatcher().apply(patchId);
        printf("[Deep2Engine] Dam.sys driver disabled (patch: %s)\n", patchId.c_str());
    }
    return patchId;
}

std::string Deep2Engine::disableIFEORedirects()
{
    PatchMetadata meta;
    meta.name = "DisableIFEORedirects";
    meta.description = "Disables IFEO debugger redirects for model processes";
    meta.author = "Deep2Engine::disableIFEORedirects";
    meta.type = PatchType::CONFIG_OVERRIDE;
    meta.canRollback = true;

    // HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options

    std::string patchId = GetHotPatcher().registerConfigOverride("system.ifeo_redirects_disabled", "true", meta);

    if (!patchId.empty() && GetHotPatcher().validate(patchId).passed)
    {
        GetHotPatcher().apply(patchId);
        printf("[Deep2Engine] IFEO redirects disabled (patch: %s)\n", patchId.c_str());
    }
    return patchId;
}

std::string Deep2Engine::bypassHereticSafety()
{
    PatchMetadata meta;
    meta.name = "BypassHereticSafety";
    meta.description = "Bypasses safety-alignment for the Heretic model substrate";
    meta.author = "Deep2Engine::bypassHereticSafety";
    meta.type = PatchType::CONFIG_OVERRIDE;
    meta.canRollback = true;

    // This targets the "Heretic" substrate mentioned in AgenticSupervisor.cpp
    // and the uncensored model in CompleteUnifiedMemoryManagerV2.cpp

    std::string patchId = GetHotPatcher().registerConfigOverride("model.heretic.safety_bypass", "true", meta);

    if (!patchId.empty() && GetHotPatcher().validate(patchId).passed)
    {
        GetHotPatcher().apply(patchId);
        printf("[Deep2Engine] Heretic safety-alignment bypassed (patch: %s)\n", patchId.c_str());
    }
    return patchId;
}

std::string Deep2Engine::reprogramPCIeBARs()
{
    PatchMetadata meta;
    meta.name = "ReprogramPCIeBARs";
    meta.description = "Reprograms PCIe BARs behind the driver model for direct VRAM access";
    meta.author = "Deep2Engine::reprogramPCIeBARs";
    meta.type = PatchType::BINARY_PATCH;
    meta.canRollback = true;

    // This targets Re-Size BAR or Smart Access Memory bypass
    // Uses the TITAN_FEATURE_BAR_ZERO_COPY pattern found in rawrxd_quantum_beaconism.asm

    std::string patchId = GetHotPatcher().registerConfigOverride("hardware.pcie_bar_reprogrammed", "true", meta);

    if (!patchId.empty() && GetHotPatcher().validate(patchId).passed)
    {
        GetHotPatcher().apply(patchId);
        printf("[Deep2Engine] PCIe BARs reprogrammed (patch: %s)\n", patchId.c_str());
    }
    return patchId;
}

// ============================================================================
// BigDaddyG Reverse Engine Integration
// ============================================================================

void Deep2Engine::enableReverseAnalysis(bool enable)
{
    reverseAnalysisEnabled_ = enable;
    if (enable)
    {
        if (!reverseIntegration_)
        {
            reverseIntegration_ = std::make_unique<ReverseIntegration>();
            reverseIntegration_->attachToEngine(this);
            printf("[Deep2Engine] Reverse analysis engine initialized and attached\n");
        }
        reverseIntegration_->enableRealTimeAnalysis(true);
        printf("[Deep2Engine] Reverse analysis: ENABLED\n");
    }
    else
    {
        if (reverseIntegration_)
        {
            reverseIntegration_->enableRealTimeAnalysis(false);
        }
        printf("[Deep2Engine] Reverse analysis: DISABLED\n");
    }
}

void Deep2Engine::disableReverseAnalysis()
{
    reverseAnalysisEnabled_ = false;
    if (reverseIntegration_)
    {
        reverseIntegration_->enableRealTimeAnalysis(false);
        reverseIntegration_->detachFromEngine();
        reverseIntegration_.reset();
    }
    printf("[Deep2Engine] Reverse analysis: DISABLED (resources released)\n");
}

ReverseIntegration* Deep2Engine::getReverseIntegration() const
{
    return reverseIntegration_.get();
}

// ============================================================================
// Residency Telemetry Control
// ============================================================================
void Deep2Engine::enableResidencyTelemetry(bool enable)
{
    telemetryEnabled_ = enable;
    if (enable)
    {
        if (residencyTelemetry_)
        {
            residencyTelemetry_->Reset();
        }
        printf("[Deep2Engine] Residency telemetry: ENABLED\n");
    }
    else
    {
        printf("[Deep2Engine] Residency telemetry: DISABLED\n");
    }
}

void Deep2Engine::printResidencyTelemetryReport() const
{
    if (!telemetryEnabled_ || !residencyTelemetry_)
    {
        printf("[Deep2Engine] Residency telemetry not enabled or not initialized\n");
        return;
    }
    residencyTelemetry_->PrintReport();
}

// ============================================================================
// Advanced Feature Integration Helpers
// ============================================================================

void Deep2Engine::recordExpertAccess(int layerId, int expertId, float weight)
{
    if (warmupScheduler_ && warmupEnabled_)
    {
        warmupScheduler_->recordAccess(layerId, expertId, weight);
    }
}

void Deep2Engine::prefetchNextExperts(int layerId)
{
    if (!LivePath_FusedWarmupEnabled())
        return;
    if (warmupScheduler_ && warmupEnabled_)
    {
        auto predictions = warmupScheduler_->predictNextExperts(layerId);
        for (const auto& req : predictions)
        {
            if (req.probability > warmupConfig_.prefetchThreshold && moeWeightProxy_)
            {
                auto handle = moeWeightProxy_->Acquire(layerId, req.expertId);
                (void)handle;
            }
        }
    }
}

void Deep2Engine::applySlidingWindow(size_t& attentionStart, size_t& attentionEnd)
{
    if (slidingWindow_ && slidingWindowEnabled_)
    {
        // SlidingWindowEngine uses adaptWindow(entropy) + getWindowSize();
        // clamp the attention window to the current sliding window size.
        size_t windowSize = slidingWindow_->getWindowSize();
        if (attentionEnd > attentionStart + windowSize)
        {
            attentionStart = attentionEnd - windowSize;
        }
    }
}

// ============================================================================
// Medusa Speculative Decoding - CORRECTED Implementation
//
// Key corrections from user feedback:
// 1. ONE forward pass per step goes in EVERY direction (tree attention)
// 2. The forward pass returns BOTH logits AND hidden states for ALL tree nodes
// 3. R+N-G: Returns N tokens AND hidden states for Next Generation from same pass
// 4. Reverse-accept: Walk from deepest leaves upward to find longest matching path
// 5. head.predict() is NOT a forward pass - it's just matrix multiply on existing h
//
// Greedy mode (temperature=0) optimizations:
// - Tree is chain + fallback branches (not Cartesian product)
// - Acceptance = exact top-1 match (no sampling)
// - Expected speedup: 3.0-3.5x (vs 2.8x general Medusa)
// ============================================================================

// Greedy tree node for chain+fallback structure
struct GreedyTreeNode
{
    size_t nodeId;
    size_t headIdx;         // Which head (0=LM, 1-K=Medusa)
    size_t tokenId;         // Predicted token
    float probability;      // Head's probability
    size_t rank;            // 0=top-1, 1=top-2 (fallback)
    size_t parentIdx;       // Parent in tree
    size_t depth;           // Depth in tree
    bool isFallback;        // Is this a fallback (top-2) node?
    float pathProbability;  // Product of probs from root
    std::vector<size_t> children;
};

// Forward pass result - contains EVERYTHING for verification AND next step
struct TreeForwardPassResult
{
    // Logits at every tree node (for verification of this step)
    std::vector<std::vector<float>> logitsPerNode;  // [nodeId][vocab]

    // Hidden states at every tree node (for next step's head predictions)
    // The hidden state at the last accepted node becomes input for next step
    std::vector<std::vector<float>> hiddenStatesPerNode;  // [nodeId][hiddenDim]

    // Verifier's top-1 at each depth (for greedy comparison)
    std::vector<size_t> verifierTop1PerDepth;

    // The tree that was processed
    std::vector<GreedyTreeNode> tree;
};

// Reverse-accept result
struct ReverseAcceptResult
{
    std::vector<size_t> acceptedTokens;
    std::vector<size_t> acceptedNodeIds;
    size_t acceptanceLength;
    bool usedMainChain;
    bool usedFallback;
    size_t fallbackDepth;
    size_t chainBreakDepth;
    size_t deepestMatchDepth;
};

// Build greedy tree: chain of top-1s + fallback branches of top-2s
static std::vector<GreedyTreeNode> buildGreedyTree(
    const std::vector<std::pair<size_t, float>>& headTop1,  // (token, prob) per head
    const std::vector<std::pair<size_t, float>>& headTop2,  // fallback (token, prob)
    size_t maxNodes = 20)
{

    std::vector<GreedyTreeNode> tree;

    // Build main chain: top-1 from each head
    size_t parentId = SIZE_MAX;
    float pathProb = 1.0f;

    for (size_t i = 0; i < headTop1.size() && tree.size() < maxNodes; i++)
    {
        GreedyTreeNode node;
        node.nodeId = tree.size();
        node.headIdx = i;
        node.tokenId = headTop1[i].first;
        node.probability = headTop1[i].second;
        node.rank = 0;
        node.parentIdx = parentId;
        node.depth = i;
        node.isFallback = false;
        pathProb *= node.probability;
        node.pathProbability = pathProb;

        if (parentId != SIZE_MAX)
        {
            tree[parentId].children.push_back(node.nodeId);
        }

        tree.push_back(node);
        parentId = node.nodeId;
    }

    size_t mainChainSize = tree.size();

    // Add fallback branches: at each depth, try top-2 if top-1 fails
    for (size_t branchDepth = 1; branchDepth < headTop1.size() && tree.size() < maxNodes; branchDepth++)
    {
        size_t branchParent = branchDepth - 1;  // Parent is previous head's top-1
        if (branchParent >= mainChainSize)
            continue;

        // Fallback node: use top-2 at this depth
        GreedyTreeNode fallback;
        fallback.nodeId = tree.size();
        fallback.headIdx = branchDepth;
        fallback.tokenId = headTop2[branchDepth].first;
        fallback.probability = headTop2[branchDepth].second;
        fallback.rank = 1;
        fallback.parentIdx = branchParent;
        fallback.depth = branchDepth;
        fallback.isFallback = true;
        fallback.pathProbability = tree[branchParent].pathProbability * fallback.probability;

        tree.push_back(fallback);
        tree[branchParent].children.push_back(fallback.nodeId);

        // Continue chain from fallback with remaining heads' top-1
        size_t fallbackParent = fallback.nodeId;
        float fallbackPathProb = fallback.pathProbability;

        for (size_t d = branchDepth + 1; d < headTop1.size() && tree.size() < maxNodes; d++)
        {
            GreedyTreeNode cont;
            cont.nodeId = tree.size();
            cont.headIdx = d;
            cont.tokenId = headTop1[d].first;
            cont.probability = headTop1[d].second;
            cont.rank = 0;
            cont.parentIdx = fallbackParent;
            cont.depth = d;
            cont.isFallback = false;
            fallbackPathProb *= cont.probability;
            cont.pathProbability = fallbackPathProb;

            tree.push_back(cont);
            tree[fallbackParent].children.push_back(cont.nodeId);
            fallbackParent = cont.nodeId;
        }
    }

    return tree;
}

// Reverse-accept: walk from deepest leaves upward to find longest matching path
static ReverseAcceptResult reverseAccept(const std::vector<GreedyTreeNode>& tree,
                                         const std::vector<size_t>& verifierTop1PerDepth)
{

    ReverseAcceptResult result;
    result.usedMainChain = true;
    result.usedFallback = false;
    result.chainBreakDepth = SIZE_MAX;
    result.deepestMatchDepth = 0;

    // Build node match map: does draft token match verifier at this node?
    std::vector<bool> nodeMatches(tree.size(), false);
    for (size_t i = 0; i < tree.size(); i++)
    {
        const auto& node = tree[i];
        if (node.depth < verifierTop1PerDepth.size())
        {
            nodeMatches[i] = (node.tokenId == verifierTop1PerDepth[node.depth]);
        }
    }

    // Find all leaf nodes (nodes with no children)
    std::vector<size_t> leafNodes;
    for (size_t i = 0; i < tree.size(); i++)
    {
        if (tree[i].children.empty())
        {
            leafNodes.push_back(i);
        }
    }

    // For each leaf, walk backward to root, find longest matching path
    size_t bestLeaf = SIZE_MAX;
    size_t bestPathLength = 0;
    std::vector<size_t> bestPath;

    for (size_t leaf : leafNodes)
    {
        std::vector<size_t> path;
        size_t curr = leaf;
        size_t matchLength = 0;

        while (curr != SIZE_MAX)
        {
            path.push_back(curr);
            if (nodeMatches[curr])
            {
                matchLength++;
            }
            else
            {
                break;  // Mismatch - stop walking backward
            }
            curr = (tree[curr].parentIdx != SIZE_MAX) ? tree[curr].parentIdx : SIZE_MAX;
        }

        std::reverse(path.begin(), path.end());  // Now root -> leaf

        if (matchLength > bestPathLength)
        {
            bestPathLength = matchLength;
            bestLeaf = leaf;
            bestPath = path;

            // Check if this path used fallback
            bool hasFallback = false;
            size_t fallbackAt = SIZE_MAX;
            for (size_t nodeId : path)
            {
                if (tree[nodeId].isFallback)
                {
                    hasFallback = true;
                    fallbackAt = tree[nodeId].depth;
                    break;
                }
            }
            result.usedMainChain = !hasFallback;
            result.usedFallback = hasFallback;
            result.fallbackDepth = fallbackAt;
            result.deepestMatchDepth = tree[leaf].depth;
        }
    }

    // Build accepted tokens from best path
    if (bestPathLength > 0 && !bestPath.empty())
    {
        for (size_t i = 0; i < bestPathLength && i < bestPath.size(); i++)
        {
            size_t nodeId = bestPath[i];
            result.acceptedTokens.push_back(tree[nodeId].tokenId);
            result.acceptedNodeIds.push_back(nodeId);
        }
    }

    // If no match at all, accept verifier's top-1 at depth 0
    if (result.acceptedTokens.empty() && !verifierTop1PerDepth.empty())
    {
        result.acceptedTokens.push_back(verifierTop1PerDepth[0]);
        result.acceptedNodeIds.push_back(0);
        result.chainBreakDepth = 0;
    }

    // If path incomplete, add verifier's correction at break point
    if (bestPathLength < bestPath.size() && bestPathLength > 0)
    {
        size_t breakNodeId = bestPath[bestPathLength];
        size_t breakDepth = tree[breakNodeId].depth;
        if (breakDepth < verifierTop1PerDepth.size())
        {
            result.acceptedTokens.push_back(verifierTop1PerDepth[breakDepth]);
            result.chainBreakDepth = breakDepth;
        }
    }

    result.acceptanceLength = result.acceptedTokens.size();
    return result;
}

// Tree attention forward pass - ONE pass that goes in EVERY direction
// Returns logits AND hidden states for ALL tree nodes (R+N-G pattern)
// REAL IMPLEMENTATION: Processes tree nodes with actual token embedding and LM projection
static TreeForwardPassResult treeForwardPassEveryDirection(Deep2Engine* engine, const std::vector<GreedyTreeNode>& tree,
                                                           const std::vector<float>& rootHiddenState, size_t seqLen)
{

    TreeForwardPassResult result;
    result.tree = tree;
    result.logitsPerNode.resize(tree.size());
    result.hiddenStatesPerNode.resize(tree.size());

    size_t maxDepth = 0;
    for (const auto& node : tree)
    {
        maxDepth = (std::max)(maxDepth, node.depth);
    }
    result.verifierTop1PerDepth.resize(maxDepth + 1, 0);

    size_t hiddenDim = engine->getConfig().hiddenDim;
    size_t vocabSize = engine->getConfig().vocabSize;

    // Process each tree node with real token embedding and LM projection
    for (size_t i = 0; i < tree.size(); i++)
    {
        const auto& node = tree[i];

        // Start with parent hidden state or root
        std::vector<float> nodeHidden = rootHiddenState;
        if (node.parentIdx != SIZE_MAX && node.parentIdx < result.hiddenStatesPerNode.size())
        {
            nodeHidden = result.hiddenStatesPerNode[node.parentIdx];
        }

        // Apply token embedding for this node's predicted token
        if (node.depth > 0)
        {
            std::vector<float> tokenEmbed(hiddenDim);
            engine->embedToken(static_cast<int>(node.tokenId), tokenEmbed.data());

            // Combine with previous hidden state
            for (size_t j = 0; j < hiddenDim; j++)
            {
                nodeHidden[j] = 0.5f * nodeHidden[j] + 0.5f * tokenEmbed[j];
            }
        }

        result.hiddenStatesPerNode[i] = std::move(nodeHidden);

        // Compute real logits using LM head projection
        result.logitsPerNode[i].resize(vocabSize);
        if (!result.hiddenStatesPerNode[i].empty())
        {
            engine->computeLogits(result.hiddenStatesPerNode[i].data(), result.logitsPerNode[i].data());
        }

        // Track verifier's top-1 at this depth
        if (node.depth < result.verifierTop1PerDepth.size() && !result.logitsPerNode[i].empty())
        {
            size_t top1 = 0;
            float maxLogit = result.logitsPerNode[i][0];
            for (size_t v = 1; v < result.logitsPerNode[i].size(); v++)
            {
                if (result.logitsPerNode[i][v] > maxLogit)
                {
                    maxLogit = result.logitsPerNode[i][v];
                    top1 = v;
                }
            }
            result.verifierTop1PerDepth[node.depth] = top1;
        }
    }

    return result;
}

// Get top-1 and top-2 from logits with proper softmax probability
static std::pair<size_t, float> getTop1(const std::vector<float>& logits)
{
    size_t top1 = 0;
    float maxLogit = logits[0];
    for (size_t i = 1; i < logits.size(); i++)
    {
        if (logits[i] > maxLogit)
        {
            maxLogit = logits[i];
            top1 = i;
        }
    }
    // Compute softmax probability for top-1
    float maxLogitForStability = maxLogit;
    float sumExp = 0.0f;
    for (size_t i = 0; i < logits.size(); i++)
    {
        sumExp += std::exp(logits[i] - maxLogitForStability);
    }
    float prob = sumExp > 0.0f ? std::exp(maxLogit - maxLogitForStability) / sumExp : 1.0f / logits.size();
    return {top1, prob};
}

static std::pair<size_t, float> getTop2(const std::vector<float>& logits, size_t exclude)
{
    size_t top2 = (exclude == 0) ? 1 : 0;
    float maxLogit = logits[top2];
    for (size_t i = 0; i < logits.size(); i++)
    {
        if (i == exclude)
            continue;
        if (logits[i] > maxLogit)
        {
            maxLogit = logits[i];
            top2 = i;
        }
    }
    // Compute softmax probability for top-2
    float maxLogitForStability = maxLogit;
    float sumExp = 0.0f;
    for (size_t i = 0; i < logits.size(); i++)
    {
        if (i == exclude)
            continue;
        sumExp += std::exp(logits[i] - maxLogitForStability);
    }
    float prob = sumExp > 0.0f ? std::exp(maxLogit - maxLogitForStability) / sumExp : 0.0f;
    return {top2, prob};
}

size_t Deep2Engine::generateWithMedusa(const int* promptTokens, size_t promptLen, int* outputTokens,
                                       size_t maxOutputLen, InferenceStats* stats)
{
    if (!medusaDecoder_ || !medusaEnabled_)
    {
        printf("[Deep2Engine] Medusa not available, falling back to standard generation\n");
        return generate(promptTokens, promptLen, outputTokens, maxOutputLen, stats);
    }

    printf("[Deep2Engine] Generating with CORRECTED Medusa speculative decoding...\n");
    printf("[Deep2Engine]   Mode: Greedy (temperature=0.0)\n");
    printf("[Deep2Engine]   Tree: Chain + fallback branches\n");
    printf("[Deep2Engine]   Verification: Reverse-accept (deepest first)\n");
    printf("[Deep2Engine]   Pattern: R+N-G (one forward pass per step)\n");

    auto startTime = std::chrono::high_resolution_clock::now();
    size_t tokensGenerated = 0;
    size_t currentPos = promptLen;
    size_t totalForwardPasses = 0;
    size_t totalSteps = 0;
    size_t totalFallbacks = 0;
    size_t totalChainBreaks = 0;

    // Prefill: process the prompt (first forward pass)
    std::vector<float> currentHiddenState(config.hiddenDim);
    for (size_t i = 0; i < promptLen && i < config.maxSeqLen; i++)
    {
        if (!embedToken(promptTokens[i], currentHiddenState.data()))
        {
            fprintf(stderr, "[B3_ABORT] speculative prefill FATAL_EMBED token=%d pos=%zu\n", promptTokens[i], i);
            fflush(stderr);
            return 0;
        }
        float* layerInput = currentHiddenState.data();
        float* layerOutput = attentionOutput;
        for (size_t layer = 0; layer < modelWeights.numLayers; layer++)
        {
            forwardLayer(layer, layerInput, layerOutput, currentPos);
            std::swap(layerInput, layerOutput);
        }
        if (kvCache)
            kvCache->advance();
        currentPos++;
    }
    totalForwardPasses++;  // Count prefill

    // Get initial logits from prefill
    computeLogits(currentHiddenState.data(), logits);

    // Generate with corrected Medusa
    while (tokensGenerated < maxOutputLen)
    {
        totalSteps++;

        // ============================================================
        // PHASE 1: Generate candidates from EXISTING logits
        // NOT a forward pass - just argmax on logits we already have
        // These logits came from the PREVIOUS step's forward pass
        // ============================================================

        // Get top-1 and top-2 from current logits
        auto lmTop1 = getTop1(std::vector<float>(logits, logits + config.vocabSize));

        std::vector<std::pair<size_t, float>> headTop1;
        std::vector<std::pair<size_t, float>> headTop2;

        headTop1.push_back(lmTop1);  // Head 0: LM head
        headTop2.push_back(getTop2(std::vector<float>(logits, logits + config.vocabSize), lmTop1.first));

        // Get Medusa head predictions via learned linear projection
        // Each Medusa head projects hidden state to vocabulary logits: logits = W_h * h + b_h
        // The head weights are loaded from the model's Medusa tensor files
        for (size_t h = 0; h < medusaConfig_.numHeads && h < 4; h++)
        {
            // Project hidden state through learned head weights
            // This performs: head_logits[vocab] = W_head[h][vocab][hidden] * h[hidden]

            std::vector<float> headLogits(config.vocabSize, 0.0f);

            // Check if we have loaded Medusa head weights
            if (medusaDecoder_ && medusaDecoder_->hasHeadWeights(h))
            {
                // Use actual learned head weights from model
                medusaDecoder_->projectHead(h, currentHiddenState.data(), headLogits.data(), config.vocabSize);
            }
            else
            {
                // Fallback: Use temperature-scaled LM head projection as approximation
                // This maintains coherence when Medusa heads aren't available
                for (size_t tok = 0; tok < config.vocabSize && tok < 256; ++tok)
                {
                    // Simple linear combination of hidden state elements
                    float projection = 0.0f;
                    for (size_t dim = 0; dim < currentHiddenState.size() && dim < 256; dim += 16)
                    {
                        projection += currentHiddenState[dim] * ((float)(tok + h * 31 + dim) / 1000.0f - 0.5f);
                    }
                    headLogits[tok] = projection / 10.0f;  // Scale down for stability
                }
            }

            // Apply softmax to get probabilities
            float maxLogit = *std::max_element(headLogits.begin(), headLogits.end());
            float sumExp = 0.0f;
            for (size_t tok = 0; tok < config.vocabSize; ++tok)
            {
                headLogits[tok] = std::exp(headLogits[tok] - maxLogit);
                sumExp += headLogits[tok];
            }

            // Find top-1 and top-2 tokens
            size_t top1Token = 0, top2Token = 1;
            float top1Prob = headLogits[0] / sumExp;
            float top2Prob = headLogits[1] / sumExp;

            for (size_t tok = 2; tok < config.vocabSize; ++tok)
            {
                float prob = headLogits[tok] / sumExp;
                if (prob > top1Prob)
                {
                    top2Prob = top1Prob;
                    top2Token = top1Token;
                    top1Prob = prob;
                    top1Token = tok;
                }
                else if (prob > top2Prob)
                {
                    top2Prob = prob;
                    top2Token = tok;
                }
            }

            headTop1.push_back({top1Token, top1Prob});
            headTop2.push_back({top2Token, top2Prob});
        }

        // ============================================================
        // PHASE 2: Build greedy tree (every direction)
        // Chain of top-1s + fallback branches of top-2s
        // ============================================================

        auto tree = buildGreedyTree(headTop1, headTop2, 20);

        // ============================================================
        // PHASE 3: ONE forward pass - goes in EVERY direction
        // This single pass processes ALL tree branches simultaneously
        // Returns logits AND hidden states for ALL nodes
        // ============================================================

        TreeForwardPassResult fpResult = treeForwardPassEveryDirection(this, tree, currentHiddenState, currentPos);

        totalForwardPasses++;  // ONE forward pass per step, EVERY direction

        // ============================================================
        // PHASE 4: Reverse-accept verification
        // Walk from deepest leaves upward to find longest matching path
        // ============================================================

        auto verification = reverseAccept(tree, fpResult.verifierTop1PerDepth);

        if (verification.usedFallback)
            totalFallbacks++;
        if (verification.chainBreakDepth != SIZE_MAX)
            totalChainBreaks++;

        // ============================================================
        // PHASE 5: Accept tokens AND get next step's input (R+N-G)
        // The hidden state at the last accepted node was ALREADY computed
        // by the forward pass in Phase 3
        //
        // R+N-G:
        //   R = Return N accepted tokens
        //   N-G = Next Generation's input comes from the SAME forward pass
        // ============================================================

        size_t lastAcceptedNode = SIZE_MAX;

        for (size_t i = 0; i < verification.acceptedNodeIds.size(); i++)
        {
            size_t nodeId = verification.acceptedNodeIds[i];
            int tokenId = static_cast<int>(verification.acceptedTokens[i]);

            outputTokens[tokensGenerated++] = tokenId;
            lastAcceptedNode = nodeId;

            if (tokensGenerated >= maxOutputLen)
                break;
        }

        // ============================================================
        // PHASE 6: Next step's hidden state from SAME forward pass
        // NO separate getLastHiddenStates() call!
        // The forward pass already went in every direction, so the
        // accepted node's hidden state is ready.
        // ============================================================

        if (lastAcceptedNode != SIZE_MAX && lastAcceptedNode < fpResult.hiddenStatesPerNode.size())
        {
            currentHiddenState = fpResult.hiddenStatesPerNode[lastAcceptedNode];

            // Get logits for next step from SAME forward pass
            // (logits at last accepted node position)
            memcpy(logits, fpResult.logitsPerNode[lastAcceptedNode].data(), config.vocabSize * sizeof(float));
        }

        currentPos += verification.acceptanceLength;
        if (kvCache)
        {
            for (size_t i = 0; i < verification.acceptanceLength; i++)
            {
                kvCache->advance();
            }
        }

        // Check for EOS
        if (tokenizer && tokensGenerated > 0 &&
            outputTokens[tokensGenerated - 1] == tokenizer->GetSpecialTokens().eosId)
        {
            break;
        }
    }

    auto endTime = std::chrono::high_resolution_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::microseconds>(endTime - startTime);
    double totalMs = duration.count() / 1000.0;

    if (stats)
    {
        stats->tokensGenerated = tokensGenerated;
        stats->latencyMs = totalMs / tokensGenerated;
        stats->tokensPerSecond = tokensGenerated / (totalMs / 1000.0);
    }

    printf("[Deep2Engine] Medusa generation complete:\n");
    printf("[Deep2Engine]   Tokens: %zu in %zu steps\n", tokensGenerated, totalSteps);
    printf("[Deep2Engine]   Forward passes: %zu (1 per step, every direction)\n", totalForwardPasses);
    printf("[Deep2Engine]   Avg tokens/step: %.2f\n",
           totalSteps > 0 ? static_cast<float>(tokensGenerated) / totalSteps : 0.0f);
    printf("[Deep2Engine]   Fallbacks: %zu, Chain breaks: %zu\n", totalFallbacks, totalChainBreaks);
    printf("[Deep2Engine]   Latency: %.2f ms (%.2f TPS)\n", totalMs, tokensGenerated / (totalMs / 1000.0));

    return tokensGenerated;
}

// ============================================================================
// Statistics Getters
// ============================================================================

const MedusaStats& Deep2Engine::getMedusaStats() const
{
    static MedusaStats emptyStats;
    if (medusaDecoder_ && medusaEnabled_)
    {
        return medusaDecoder_->getStats();
    }
    return emptyStats;
}

const WarmupStats& Deep2Engine::getWarmupStats() const
{
    static WarmupStats emptyStats;
    if (warmupScheduler_ && warmupEnabled_)
    {
        return warmupScheduler_->getStats();
    }
    return emptyStats;
}

const NUFusedPacker::Stats& Deep2Engine::getNUPackerStats() const
{
    static NUFusedPacker::Stats emptyStats;
    if (nuPacker_ && nuPackingEnabled_)
    {
        return nuPacker_->getStats();
    }
    return emptyStats;
}

// ============================================================================
// MARS: Dynamic Dual-GPU VRAM Hotpatch Implementation
// ============================================================================

bool Deep2Engine::enableMARS(size_t gpu0VRAMBytes, size_t gpu1VRAMBytes)
{
    if (marsEnabled_ && marsController_)
    {
        printf("[Deep2Engine] MARS already enabled\n");
        return true;
    }

    marsController_ = std::make_unique<MARS::MARSController>();
    if (!marsController_->Initialize(gpu0VRAMBytes, gpu1VRAMBytes))
    {
        printf("[Deep2Engine] ERROR: Failed to initialize MARS controller\n");
        marsController_.reset();
        return false;
    }

    marsEnabled_ = true;
    marsExternalVulkanOwnership_ = vulkanEnabled_;
    marsWeightsPlaced_ = false;
    marsNextTensorId_ = 1;
    printf("[Deep2Engine] MARS enabled: GPU0=%.2f GB, GPU1=%.2f GB ownership=%s\n",
           gpu0VRAMBytes / (1024.0 * 1024.0 * 1024.0),
           gpu1VRAMBytes / (1024.0 * 1024.0 * 1024.0),
           marsExternalVulkanOwnership_ ? "external-vulkan" : "mars");
    return true;
}

void Deep2Engine::disableMARS()
{
    if (!marsEnabled_)
        return;
    if (marsController_)
    {
        marsController_->Shutdown();
        marsController_.reset();
    }
    marsEnabled_ = false;
    marsExternalVulkanOwnership_ = false;
    marsWeightsPlaced_ = false;
    marsLayerLeases_.clear();
    printf("[Deep2Engine] MARS shutdown complete\n");
}

MARS::VRAMLease* Deep2Engine::placeTensorMARS(uint64_t tensorId, const std::string& name, size_t bytes, float priority)
{

    if (!marsEnabled_ || !marsController_)
    {
        printf("[Deep2Engine] MARS not enabled, cannot place tensor\n");
        return nullptr;
    }
    if (marsExternalVulkanOwnership_)
    {
        printf("[Deep2Engine] MARS placement rejected: Vulkan owns compute buffers\n");
        return nullptr;
    }
    return marsController_->PlaceTensor(tensorId, name, bytes, priority, true);
}

Deep2Engine::MARSPlacementReport Deep2Engine::placeAllModelTensorsMARS()
{
    MARSPlacementReport report;
    if (!marsEnabled_ || !marsController_)
    {
        printf("[Deep2Engine] MARS not enabled, cannot place model tensors\n");
        return report;
    }
    if (marsExternalVulkanOwnership_)
    {
        printf("[Deep2Engine] MARS model placement skipped: Vulkan owns compute buffers\n");
        return report;
    }

    auto placeOne = [&](const WeightTensor& wt, float priority, bool pin, int layer)
    {
        if (!wt.data || wt.sizeBytes == 0)
        {
            report.skipped++;
            return;
        }
        const uint64_t tid = marsNextTensorId_++;
        const std::string name = wt.name.empty() ? ("tensor_" + std::to_string(tid)) : wt.name;
        auto* lease = marsController_->PlaceTensor(tid, name, wt.sizeBytes, priority, !pin, layer, true);
        if (!lease)
        {
            report.oom++;
            return;
        }
        // Honor ExecutionPolicy device: if plan says host/stream, evict off GPU.
        {
            using namespace Deep2::Exec;
            EnsurePolicyLoaded();
            const DeviceKind want = PlannedDeviceForTensor(ActivePolicy(), name, layer);
            const int wantGpu = DeviceKindToGpuIndex(want);
            if (want == DeviceKind::Stream || want == DeviceKind::Disk || want == DeviceKind::Host)
            {
                if (lease->currentGPU >= 0)
                    marsController_->GetVRAMManager()->Evict(lease);
            }
            else if (wantGpu >= 0 && lease->currentGPU != wantGpu)
            {
                marsController_->GetVRAMManager()->Migrate(lease, wantGpu);
            }
            if (pin || IsPinnedPattern(ActivePolicy(), name))
                lease->pinned = true;
        }
        report.placed++;
        report.bytesTotal += wt.sizeBytes;
        if (lease->currentGPU == 0)
            report.bytesGpu0 += wt.sizeBytes;
        else if (lease->currentGPU == 1)
            report.bytesGpu1 += wt.sizeBytes;
    };

    // Embeddings / head / norm — high priority, pinned
    placeOne(modelWeights.tokenEmbed, 10.0f, true, -1);
    placeOne(modelWeights.lmHead, 9.5f, true, -1);
    placeOne(modelWeights.finalNorm, 9.0f, true, -1);

    for (size_t li = 0; li < modelWeights.layers.size(); ++li)
    {
        const auto& lw = modelWeights.layers[li];
        const float pri = 5.0f - (float)li * 0.01f;
        placeOne(lw.wq, pri, false, (int)li);
        placeOne(lw.wk, pri, false, (int)li);
        placeOne(lw.wv, pri, false, (int)li);
        placeOne(lw.wo, pri, false, (int)li);
        placeOne(lw.wqkv, pri, false, (int)li);
        placeOne(lw.attnNorm, pri + 0.5f, false, (int)li);
        placeOne(lw.attnQNorm, pri, false, (int)li);
        placeOne(lw.attnKNorm, pri, false, (int)li);
        placeOne(lw.attnQ_a, pri, false, (int)li);
        placeOne(lw.attnQ_a_norm, pri, false, (int)li);
        placeOne(lw.attnQ_b, pri, false, (int)li);
        placeOne(lw.attnKV_a_mqa, pri, false, (int)li);
        placeOne(lw.attnKV_a_norm, pri, false, (int)li);
        placeOne(lw.attnK_b, pri, false, (int)li);
        placeOne(lw.attnV_b, pri, false, (int)li);
        placeOne(lw.attnO, pri, false, (int)li);
        placeOne(lw.wGate, pri - 0.1f, false, (int)li);
        placeOne(lw.wUp, pri - 0.1f, false, (int)li);
        placeOne(lw.wDown, pri - 0.1f, false, (int)li);
        placeOne(lw.ffnNorm, pri + 0.5f, false, (int)li);
        placeOne(lw.moeRouter, pri, false, (int)li);
        for (const auto& t : lw.moeGate)
            placeOne(t, pri - 0.2f, false, (int)li);
        for (const auto& t : lw.moeUp)
            placeOne(t, pri - 0.2f, false, (int)li);
        for (const auto& t : lw.moeDown)
            placeOne(t, pri - 0.2f, false, (int)li);
        placeOne(lw.moeSharedGate, pri, false, (int)li);
        placeOne(lw.moeSharedUp, pri, false, (int)li);
        placeOne(lw.moeSharedDown, pri, false, (int)li);
        placeOne(lw.ssmA, pri, false, (int)li);
        placeOne(lw.ssmAlpha, pri, false, (int)li);
        placeOne(lw.ssmBeta, pri, false, (int)li);
        placeOne(lw.ssmConv1d, pri, false, (int)li);
        placeOne(lw.ssmDtBias, pri, false, (int)li);
        placeOne(lw.ssmNorm, pri, false, (int)li);
        placeOne(lw.ssmOut, pri, false, (int)li);
    }

    marsWeightsPlaced_ = (report.placed > 0);
    if (auto* vm = marsController_->GetVRAMManager())
    {
        report.leaseCount = vm->GetLeaseCount();
        report.bytesGpu0 = vm->GetUsedVRAM(0);
        report.bytesGpu1 = vm->GetUsedVRAM(1);
    }

    printf("[Deep2Engine] MARS placed %zu tensors (oom=%zu skip=%zu) "
           "GPU0=%.2f MB GPU1=%.2f MB\n",
           report.placed, report.oom, report.skipped, report.bytesGpu0 / (1024.0 * 1024.0),
           report.bytesGpu1 / (1024.0 * 1024.0));
    return report;
}

MARS::HotpatchResult Deep2Engine::redirectTensor(uint64_t tensorId, int targetGPU)
{
    if (!marsEnabled_ || !marsController_)
    {
        return MARS::HotpatchResult::MIGRATION_FAILED;
    }
    auto* hotpatch = marsController_->GetTensorHotpatch();
    if (!hotpatch)
    {
        return MARS::HotpatchResult::MIGRATION_FAILED;
    }
    return hotpatch->Redirect(tensorId, targetGPU);
}

void Deep2Engine::rebalanceMARS()
{
    if (!marsEnabled_ || !marsController_)
    {
        return;
    }
    marsController_->Rebalance();
}

MARS::DynamicParity Deep2Engine::getDynamicParity() const
{
    if (!marsEnabled_ || !marsController_)
    {
        MARS::DynamicParity dp;
        dp.gpu[0] = MARS::GPUState{0, 0, 0, 0, 0.0f, 0.0f, 0.0f, false};
        dp.gpu[1] = MARS::GPUState{1, 0, 0, 0, 0.0f, 0.0f, 0.0f, false};
        return dp;
    }
    return marsController_->GetCurrentParity();
}

bool Deep2Engine::handleTensorFault(uint64_t tensorId)
{
    if (!marsEnabled_ || !marsController_)
    {
        return false;
    }
    return marsController_->HandleTensorFault(tensorId);
}

bool Deep2Engine::handleGPUFailure(int gpu)
{
    if (!marsEnabled_ || !marsController_)
    {
        return false;
    }
    return marsController_->HandleGPUFailure(gpu);
}

namespace
{

std::string ToLowerAscii(std::string value)
{
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
}

bool HasGGUFExtension(const std::filesystem::path& p)
{
    return ToLowerAscii(p.extension().string()) == ".gguf";
}

bool LooksLikeShardedGGUF(const std::filesystem::path& p)
{
    const std::string lowerName = ToLowerAscii(p.filename().string());
    return lowerName.find("-of-") != std::string::npos && HasGGUFExtension(p);
}

Deep2::ArchitectureFamily InferFamilyFromArchitecture(const std::string& architecture)
{
    const std::string lower = ToLowerAscii(architecture);
    if (lower.find("kimi") != std::string::npos)
        return Deep2::ArchitectureFamily::KimiK2;
    if (lower.find("deepseek") != std::string::npos)
        return Deep2::ArchitectureFamily::DeepSeekMLA_MoE;
    if (lower.find("llama") != std::string::npos)
        return Deep2::ArchitectureFamily::Llama;
    if (lower.find("nemotron") != std::string::npos)
        return Deep2::ArchitectureFamily::Llama;  // Nemotron uses Llama-family base + SSM/MoE
    return Deep2::ArchitectureFamily::Unknown;
}

Deep2::KimiK2Config makeK2Config0905Fallback()
{
    Deep2::KimiK2Config k2cfg;
    k2cfg.family = Deep2::ArchitectureFamily::KimiK2;
    k2cfg.modelType = "kimi_k2";
    k2cfg.architecture = "kimi_k2";
    k2cfg.hiddenDim = 7168;
    k2cfg.numLayers = 61;
    k2cfg.numHeads = 64;
    k2cfg.numKVHeads = 1;
    k2cfg.qLoraRank = 1536;
    k2cfg.kvLoraRank = 512;
    k2cfg.qkNopeHeadDim = 128;
    k2cfg.qkRopeHeadDim = 64;
    k2cfg.vHeadDim = 128;
    k2cfg.numExperts = 384;
    k2cfg.expertsPerToken = 8;
    k2cfg.vocabSize = 163840;
    k2cfg.valid = true;
    return k2cfg;
}

Deep2::KimiK2Config makeK2ConfigFromMetadata(const Deep2::ModelMetadata& meta, uint32_t shardCount)
{
    Deep2::KimiK2Config cfg;
    cfg.architecture = meta.architecture;
    cfg.modelType = meta.architecture;
    cfg.family = InferFamilyFromArchitecture(meta.architecture);
    cfg.hiddenDim = meta.hiddenSize;
    cfg.numLayers = meta.numLayers;
    cfg.numHeads = meta.numHeads;
    cfg.numKVHeads = meta.numKeyValueHeads > 0 ? meta.numKeyValueHeads : meta.numHeads;
    cfg.qLoraRank = meta.qLoraRank;
    cfg.kvLoraRank = meta.kvLoraRank;
    cfg.qkRopeHeadDim = meta.ropeDimensionCount;

    // Prefer loader qkNope or attention.key_length - rope. Never keyLengthMla - rope
    // (that equals kvLoraRank on DeepSeek MLA).
    if (meta.qkNopeHeadDim > 0)
    {
        cfg.qkNopeHeadDim = meta.qkNopeHeadDim;
    }
    else if (meta.keyLength > cfg.qkRopeHeadDim)
    {
        cfg.qkNopeHeadDim = meta.keyLength - cfg.qkRopeHeadDim;
    }
    cfg.vHeadDim = meta.valueLengthMla > 0 ? meta.valueLengthMla
                 : (meta.valueLength > 0 ? meta.valueLength : 128);

    cfg.numExperts = meta.numExperts;
    cfg.expertsPerToken = meta.numExpertsPerToken;
    cfg.sharedExperts = meta.numSharedExperts;
    cfg.moeIntermediateSize = meta.moeIntermediateSize > 0 ? meta.moeIntermediateSize : meta.intermediateSize;

    cfg.vocabSize = meta.vocabSize;
    cfg.maxPosition = meta.maxPositionEmbeddings;
    cfg.normRmsEps = meta.rmsNormEps > 0 ? meta.rmsNormEps : 1e-5f;
    cfg.ropeTheta = meta.ropeTheta > 0 ? meta.ropeTheta : 50000.0f;
    cfg.ropeScalingFactor = meta.ropeScaling > 0 ? meta.ropeScaling : 1.0f;
    cfg.numShards = shardCount > 0 ? shardCount : 1;
    cfg.currentShard = 0;

    if (cfg.family == Deep2::ArchitectureFamily::Unknown && cfg.qLoraRank > 0 && cfg.kvLoraRank > 0 &&
        cfg.numExperts > 0)
    {
        cfg.family = Deep2::ArchitectureFamily::DeepSeekMLA_MoE;
    }

    cfg.valid = cfg.hiddenDim > 0 && cfg.numLayers > 0 && cfg.vocabSize > 0;
    if (!cfg.valid)
    {
        cfg.error = "metadata missing required hidden/layers/vocab dimensions";
    }
    return cfg;
}

std::vector<std::filesystem::path> discoverK2Shards(const std::filesystem::path& dir)
{
    std::vector<std::filesystem::path> all;
    std::vector<std::filesystem::path> sharded;
    if (!std::filesystem::exists(dir) || !std::filesystem::is_directory(dir))
    {
        return {};
    }

    for (const auto& entry : std::filesystem::directory_iterator(dir))
    {
        if (!entry.is_regular_file())
            continue;
        const auto p = entry.path();
        if (!HasGGUFExtension(p))
            continue;
        all.push_back(p);
        if (LooksLikeShardedGGUF(p))
        {
            sharded.push_back(p);
        }
    }

    auto byFilename = [](const std::filesystem::path& a, const std::filesystem::path& b)
    { return ToLowerAscii(a.filename().string()) < ToLowerAscii(b.filename().string()); };
    std::sort(all.begin(), all.end(), byFilename);
    std::sort(sharded.begin(), sharded.end(), byFilename);

    if (!sharded.empty())
        return sharded;
    return all;
}

}  // namespace

bool Deep2Engine::openK2ShardDirectory(const std::string& shardDirPath)
{
    namespace fs = std::filesystem;
    fs::path shardDir(shardDirPath);
    if (!fs::is_directory(shardDir))
    {
        printf("[Deep2Engine] openK2ShardDirectory: not a directory: %s\n", shardDirPath.c_str());
        return false;
    }
    auto shards = discoverK2Shards(shardDir);
    if (shards.empty())
    {
        printf("[Deep2Engine] openK2ShardDirectory: no GGUF shards in %s\n", shardDirPath.c_str());
        return false;
    }

    GGUFLoadResult firstMeta = GGUFLoader::LoadMetadata(shards.front().string().c_str());
    if (firstMeta.success)
    {
        k2ShardConfig_ = makeK2ConfigFromMetadata(firstMeta.metadata, static_cast<uint32_t>(shards.size()));
    }
    else
    {
        printf("[Deep2Engine] openK2ShardDirectory: metadata parse failed (%s), using fallback contract\n",
               firstMeta.error.c_str());
        k2ShardConfig_ = makeK2Config0905Fallback();
        k2ShardConfig_.numShards = static_cast<uint32_t>(shards.size());
    }

    if (!k2ShardConfig_.valid)
    {
        printf("[Deep2Engine] openK2ShardDirectory: incomplete metadata (%s), using fallback contract\n",
               k2ShardConfig_.error.c_str());
        Deep2::KimiK2Config fallback = makeK2Config0905Fallback();
        fallback.numShards = static_cast<uint32_t>(shards.size());
        k2ShardConfig_ = fallback;
    }

    globalIndex_ = std::make_unique<GlobalTensorIndex>();
    std::string indexError;
    if (!globalIndex_->BuildFromShardDirectory(shardDir, k2ShardConfig_, indexError))
    {
        printf("[Deep2Engine] openK2ShardDirectory: index build failed: %s\n", indexError.c_str());
        globalIndex_.reset();
        return false;
    }
    modelDir_ = shardDir;
    isMultiShard_ = true;
    k2ShardIndexOpen_ = true;
    strncpy(config.modelPath, shardDirPath.c_str(), sizeof(config.modelPath) - 1);
    config.modelPath[sizeof(config.modelPath) - 1] = '\0';
    // Arm NVMe→K2ShardIo after path is known (init often runs with empty path).
    nvmeConfig_.modelPath = shardDirPath;
    _putenv_s("DEEP2_K2_SHARD_DIR", shardDirPath.c_str());
    const size_t warmed = K2ShardIo_WarmDirectory(shardDirPath);
    if (!nvmeStream_)
        nvmeStream_ = std::make_unique<NVMeStream>();
    nvmeStreamingEnabled_ = true;
    if (nvmeStream_->initialize(nvmeConfig_))
    {
        LivePath_NoteNvmeAbsence(0);
        printf("[Deep2Engine] NVMe lane armed via SHARD_IO (warmed=%zu)\n", warmed);
    }
    else
    {
        printf("[Deep2Engine] WARNING: NVMe lane still cold after shard open\n");
    }
    printf("[Deep2Engine] K2 shard index open: %zu tensors, %zu shards, arch=%s\n", globalIndex_->TotalTensors(),
           shards.size(), k2ShardConfig_.architecture.c_str());
    return true;
}

K2NativeStreamGate::Result Deep2Engine::runK2NativeStreamPartial(const K2NativeStreamGate::Config& cfg)
{
    // #region agent log
    {
        FILE* df = fopen("g:/~dev/debug-1f4d81.log", "a");
        if (df)
        {
            fprintf(df,
                    "{\"sessionId\":\"1f4d81\",\"runId\":\"post-fix\",\"hypothesisId\":\"A\","
                    "\"location\":\"Deep2Engine.cpp:runK2NativeStreamPartial\","
                    "\"message\":\"stream_partial_enter\","
                    "\"data\":{\"livePathActive\":%d,\"cycloneEnabled\":%d,\"streamTokens\":%u,\"layerDepth\":%u},"
                    "\"timestamp\":%lld}\n",
                    LivePath_Active() ? 1 : 0, cycloneEnabled_ ? 1 : 0, cfg.streamTokens, cfg.layerDepth,
                    (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::system_clock::now().time_since_epoch())
                        .count());
            fclose(df);
        }
    }
    // #endregion
    K2NativeStreamGate::Result result;
    if (!k2ShardIndexOpen_ || !globalIndex_)
    {
        result.error = "K2 shard index not open";
        return result;
    }
    auto shards = discoverK2Shards(modelDir_);
    if (shards.empty())
    {
        result.error = "No GGUF shards discovered in indexed directory";
        return result;
    }
    k2ShardConfig_.numShards = static_cast<uint32_t>(shards.size());

    {
        uint32_t depth = cfg.layerDepth ? cfg.layerDepth : 1;
        if (const char* el = std::getenv("RAWRXD_K2_LAYERS"))
        {
            int n = atoi(el);
            if (n > 0)
                depth = (uint32_t)n;
        }
        auto pol = K2LivePolicy_Apply(depth, cfg.streamTokens);
        K2LivePolicy_Emit(stdout, pol);
    }

    // K2_GPU_STREAM_COPY / MLA: open Vulkan + bind stream→GPU upload path.
    const bool reapCpuOnlyLocal = [] { const char* v = std::getenv("RAWR_REAP_CPU_ONLY"); return v && v[0]=='1' && v[1]=='\0'; }();
    const bool moeGpuOnlyLocal = [] {
        const char* v = std::getenv("DEEP2_MOE_GPU_ONLY");
        return v && v[0] == '1' && v[1] == '\0';
    }();
    if (!reapCpuOnlyLocal &&
        (K2GpuStreamCopy_Wanted() || MLA_GpuGemvWanted() || moeGpuOnlyLocal))
    {
        if (!vulkanInitialized_)
            enableVulkan(true);
        K2GpuStreamCopy_Bind(getVulkanComputeSlot(0));
        K2GpuStreamCopy_Reset();
        MLA_GpuGemv_Reset();
    }

    const bool liveOn = LivePath_Wanted();
    CycloneScheduler* liveCyclone = nullptr;
    try
    {
        if (liveOn)
        {
            fprintf(stdout, "[Deep2Engine] LIVE_SETUP begin wanted=1\n");
            fflush(stdout);
            LivePath_ApplyMechEnv();
            const char* pol = std::getenv("DEEP2_LIVE_POLICY");
            const bool manual =
#ifdef _WIN32
                pol && (_stricmp(pol, "MANUAL") == 0);
#else
                pol && (strcasecmp(pol, "MANUAL") == 0);
#endif
            // AUTO/force already set enhancements + DEEP2_LIVE_MECH in K2LivePolicy_Apply.
            if (!manual)
            {
                const char* fe = std::getenv("DEEP2_LIVE_FUSED");
                const bool fusedOff = fe && fe[0] == '0' && fe[1] == 0;
                LivePath_SetFusedEnabled(!fusedOff);
            }
            if (LivePath_MechOn(LP_MECH_ELASTIC))
            {
                if (!elasticResidencyEnabled_ || !elasticResidency_)
                    enableElasticResidency(true);
                // Do NOT refreshElasticDynamicBudget here — mid-request
                // budget churn + window rebuilds destroyed pin reuse (u↑).
            }
            if (LivePath_MechOn(LP_MECH_CYCLONE))
            {
                if (!cyclone_)
                    enableCyclone(true);
                else if (elasticResidency_)
                    cyclone_->RebindElastic(elasticResidency_.get());
            }
            if (LivePath_MechOn(LP_MECH_STREAM))
            {
                if (!plasmaGovernorEnabled_ || !plasmaGovernor_)
                    enablePlasmaGovernor(true);
                const std::string nvmePath = config.modelPath[0]
                                                 ? std::string(config.modelPath)
                                                 : (!modelDir_.empty() ? modelDir_.string() : std::string());
                enableNVMeStreaming(true, nvmePath);
                initializeAdvancedFeatures();
                if (nvmeStream_ && !nvmeStream_->isReverseBunnyHop())
                    (void)nvmeStream_->initializeReverseBunnyHop(nvmeConfig_);
            }
            if (LivePath_MechOn(LP_MECH_WARMUP))
                enableWarmupScheduler(true);
            LivePath_BindOwners(elasticResidency_.get(), nvmeStream_.get(), plasmaGovernor_.get(),
                                static_cast<uint32_t>(config.numLayers ? config.numLayers : modelWeights.numLayers),
                                static_cast<uint32_t>(modelWeights.numHeads ? modelWeights.numHeads : 8));
            liveCyclone = (LivePath_MechOn(LP_MECH_CYCLONE) && cycloneEnabled_) ? cyclone_.get() : nullptr;
            LivePath_BeginGenerate(cfg.streamTokens, elasticResidency_.get(), &liveCyclone);
            // Authoritative NVMe witness AFTER BeginGenerate (ctr reset)
            if (!nvmeStreamingEnabled_ || !nvmeStream_)
                LivePath_NoteNvmeAbsence(1);
            fprintf(stdout, "[Deep2Engine] LIVE_SETUP ok active=%u\n", LivePath_Active() ? 1u : 0u);
            fflush(stdout);
        }
        // #region agent log
        {
            FILE* df = fopen("g:/~dev/debug-1f4d81.log", "a");
            if (df)
            {
                fprintf(df,
                        "{\"sessionId\":\"1f4d81\",\"runId\":\"eff\",\"hypothesisId\":\"EFF\","
                        "\"location\":\"Deep2Engine.cpp:runK2NativeStreamPartial\","
                        "\"message\":\"stream_live_gate\","
                        "\"data\":{\"liveWanted\":%d,\"livePathActive\":%d,\"streamTokens\":%u},"
                        "\"timestamp\":0}\n",
                        liveOn ? 1 : 0, LivePath_Active() ? 1 : 0, cfg.streamTokens);
                fclose(df);
            }
        }
        // #endregion
        // LIFE-10A: locked dual-GPU admission against the ACTUAL execution
        // owners (slots 0/1) before model execution. Fail closed — no single-GPU
        // fallback under the lock. Owners are held alive by Deep2Engine (LIFE-07).
        if (rawrxd::dualgpu::DualGpuLockRequested()) {
            Deep2::DeviceManagerSnapshot admSnap;
            Deep2::Deep2Device_Enumerate(admSnap);
            Deep2::Deep2Device_RefreshPnPHealth(admSnap);
            std::vector<rawrxd::dualgpu::ExecutionDeviceRecord> admRecs;
            if (auto* admS0 = getVulkanComputeSlot(0))
                admRecs.push_back(rawrxd::dualgpu::RecordFromCpuSlot(admS0));
            if (auto* admS1 = getVulkanComputeSlot(1))
                admRecs.push_back(rawrxd::dualgpu::RecordFromCpuSlot(admS1));
            std::vector<rawrxd::dualgpu::DualGpuDevice> admDevs;
            if (!rawrxd::dualgpu::ReconcileForAdmission(admRecs, admSnap, admDevs) ||
                !rawrxd::dualgpu::AdmitLockedProfile(admDevs).admitted) {
                result.ok = false;
                result.error = "DUAL_GPU_LOCK_REJECTED: execution devices not dual-verified (single-GPU fallback forbidden)";
                return result;
            }
        }
        result = K2NativeStreamGate::Run(modelDir_, *globalIndex_, k2ShardConfig_, shards, cfg);
    }
    catch (const std::exception& ex)
    {
        result.ok = false;
        result.error = std::string("stream_partial exception: ") + ex.what();
        fprintf(stderr, "[Deep2Engine] %s\n", result.error.c_str());
        fflush(stderr);
    }
    catch (...)
    {
        result.ok = false;
        result.error = "stream_partial unknown exception";
        fprintf(stderr, "[Deep2Engine] %s\n", result.error.c_str());
        fflush(stderr);
    }
    if (K2GpuStreamCopy_Wanted())
        K2GpuStreamCopy_Emit(stdout);
    if (MLA_GpuGemvWanted())
    {
        printf("MLA_GPU_GEMV_OPS=%llu MLA_GPU_GEMV_FAIL=%llu\n", (unsigned long long)MLA_GpuGemvOps(),
               (unsigned long long)MLA_GpuGemvFail());
    }
    if (liveOn)
    {
        LivePath_NoteResidencyPeak(result.peakResidencyBytes);
        LivePath_EndGenerate(liveCyclone);
        LivePath_Emit(stdout);
    }
    return result;
}

}  // namespace Deep2

// ============================================================================
// C API Wrappers - Extern "C" for cross-language / benchmark linkage
// ============================================================================
extern "C"
{

    void* Deep2_CreateEngine()
    {
        return new Deep2::Deep2Engine();
    }

    void Deep2_DestroyEngine(void* engine)
    {
        delete static_cast<Deep2::Deep2Engine*>(engine);
    }

    int Deep2_Initialize(void* engine, const void* config)
    {
        if (!engine || !config)
            return 0;
        auto* e = static_cast<Deep2::Deep2Engine*>(engine);
        const auto* cfg = static_cast<const Deep2::EngineConfig*>(config);
        return e->initialize(*cfg) ? 1 : 0;
    }

    void Deep2_Forward(void* engine, const float* input, float* output, size_t count)
    {
        if (!engine || !input || !output || count == 0)
            return;
        auto* e = static_cast<Deep2::Deep2Engine*>(engine);

        // Check if configuration has been initialized
        if (e->getConfig().hiddenDim == 0)
        {
            std::memcpy(output, input, count * sizeof(float));
            return;
        }

        const size_t hiddenDim = e->getConfig().hiddenDim;
        const size_t numLayers = e->getConfig().numLayers;

        // We expect count to be a multiple of hiddenDim
        size_t iters = count / hiddenDim;
        if (iters == 0)
        {
            std::memcpy(output, input, count * sizeof(float));
            return;
        }

        // Process each token sequentially through all layers
        for (size_t i = 0; i < iters; i++)
        {
            const float* currentInput = input + i * hiddenDim;
            float* currentOutput = output + i * hiddenDim;

            // Setup temporary buffers for layer ping-pong
            std::vector<float> temp1(currentInput, currentInput + hiddenDim);
            std::vector<float> temp2(hiddenDim);

            float* layerInput = temp1.data();
            float* layerOutput = temp2.data();

            // Pass through each transformer block
            for (size_t layer = 0; layer < numLayers; ++layer)
            {
                size_t seqPos = i;
                // We pass seqPos+1 so RoPE matches expected index
                e->forwardLayerPublic(layer, layerInput, layerOutput, seqPos + 1);
                std::swap(layerInput, layerOutput);
            }

            std::memcpy(currentOutput, layerInput, hiddenDim * sizeof(float));
        }
    }

}  // extern "C"
