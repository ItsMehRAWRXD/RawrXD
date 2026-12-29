// ============================================================================
// KVCache.cpp - Key-Value Cache Implementation
// ============================================================================

#include "KVCache.h"
#include "AttnCertProbe.hpp"
#include <cstring>
#include <cstdio>
#include <cmath>
#include <cstdlib>
#include <algorithm>
#include <limits>
#ifdef _WIN32
    #include <malloc.h>
#else
    #include <stdlib.h>
#endif

namespace Deep2 {

// ============================================================================
// Aligned Memory Allocation
// ============================================================================
static float* alignedAlloc(size_t count) {
#ifdef _WIN32
    return (float*)_aligned_malloc(count * sizeof(float), 32);
#else
    return (float*)aligned_alloc(32, count * sizeof(float));
#endif
}

static void alignedFree(float* ptr) {
#ifdef _WIN32
    _aligned_free(ptr);
#else
    free(ptr);
#endif
}

// ============================================================================
// KVCache Implementation
// ============================================================================

KVCache::KVCache()
    : kCache(nullptr), vCache(nullptr), currentPos(0), allocatedSeq(0),
      virtualMaxSeq(0), initialized(false) {}

KVCache::~KVCache() {
    if (kCache) alignedFree(kCache);
    if (vCache) alignedFree(vCache);
}

bool KVCache::initialize(const KVCacheConfig& cfg) {
    config = cfg;
    virtualMaxSeq = cfg.maxSeqLen ? cfg.maxSeqLen : 1;
    allocatedSeq = virtualMaxSeq < 8 ? virtualMaxSeq : 8;

    size_t cacheSize = config.numLayers * allocatedSeq *
                       config.numHeads * config.headDim;

    size_t kBytes = cacheSize * sizeof(float);
    size_t vBytes = cacheSize * sizeof(float);
    size_t totalBytes = kBytes + vBytes;
    printf("[KVCache] Lazy pages: layers=%zu page=%zu virtualMax=%zu heads=%zu dim=%zu\n",
           config.numLayers, allocatedSeq, virtualMaxSeq, config.numHeads,
           config.headDim);
    printf("[KVCache] HOT_BYTES=%zu (not layers*maxSeq*heads)\n", totalBytes);
    
    // Allocate K and V caches
    kCache = alignedAlloc(cacheSize);
    vCache = alignedAlloc(cacheSize);
    
    if (!kCache || !vCache) {
        printf("[KVCache] ERROR: Failed to allocate cache memory\n");
        return false;
    }
    
    // Zero initialize
    memset(kCache, 0, cacheSize * sizeof(float));
    memset(vCache, 0, cacheSize * sizeof(float));
    
    currentPos = 0;
    initialized = true;
    
    printf("[KVCache] Initialization complete\n");
    return true;
}

void KVCache::reset() {
    if (kCache && vCache && currentPos > 0) {
        // Only zero the positions that were actually written
        size_t usedSize = config.numLayers * currentPos *
                          config.numHeads * config.headDim;
        memset(kCache, 0, usedSize * sizeof(float));
        memset(vCache, 0, usedSize * sizeof(float));
    }
    currentPos = 0;
}

void KVCache::getKVPointers(size_t layer, size_t head, float** kPtr, float** vPtr) {
    if (!initialized || !kCache || !vCache) {
        *kPtr = nullptr;
        *vPtr = nullptr;
        return;
    }
    if (currentPos >= allocatedSeq && currentPos < virtualMaxSeq)
        grow(currentPos + 8 < virtualMaxSeq ? currentPos + 8 : virtualMaxSeq);
    
    size_t offset = getHeadOffset(layer, head, currentPos);
    *kPtr = kCache + offset;
    *vPtr = vCache + offset;
}

const float* KVCache::getK(size_t layer, size_t head, size_t pos) const {
    if (!initialized || !kCache || pos >= config.maxSeqLen) {
        if (layer == 21) {
            fprintf(stderr, "[KV_GET_DIAG] layer=%zu head=%zu pos=%zu: K RETURNING NULLPTR (init=%d kCache=%p pos>=maxSeqLen=%d)\n",
                    layer, head, pos, initialized, (void*)kCache, pos >= config.maxSeqLen);
            fflush(stderr);
        }
        return nullptr;
    }
    size_t offset = getHeadOffset(layer, head, pos);
    const float* ptr = kCache + offset;
    
    // DIAGNOSTIC: Check for NaN in retrieved K
    if (layer == 21) {
        size_t dim = config.headDim;
        bool hasNaN = false;
        for (size_t i = 0; i < dim; ++i) {
            if (!std::isfinite(ptr[i])) { hasNaN = true; break; }
        }
        if (hasNaN) {
            fprintf(stderr, "[KV_GET_DIAG] layer=%zu head=%zu pos=%zu: NaN IN K CACHE at offset=%zu ptr=%p\n",
                    layer, head, pos, offset, (void*)ptr);
            fflush(stderr);
        }
    }
    
    return ptr;
}

const float* KVCache::getV(size_t layer, size_t head, size_t pos) const {
    if (!initialized || !vCache || pos >= config.maxSeqLen) {
        if (layer == 21) {
            fprintf(stderr, "[KV_GET_DIAG] layer=%zu head=%zu pos=%zu: RETURNING NULLPTR (init=%d vCache=%p pos>=maxSeqLen=%d)\n",
                    layer, head, pos, initialized, (void*)vCache, pos >= config.maxSeqLen);
            fflush(stderr);
        }
        return nullptr;
    }
    size_t offset = getHeadOffset(layer, head, pos);
    const float* ptr = vCache + offset;
    
    // DIAGNOSTIC: Check for NaN in retrieved V
    if (layer == 21) {
        size_t dim = config.headDim;
        bool hasNaN = false;
        for (size_t i = 0; i < dim; ++i) {
            if (!std::isfinite(ptr[i])) { hasNaN = true; break; }
        }
        if (hasNaN) {
            fprintf(stderr, "[KV_GET_DIAG] layer=%zu head=%zu pos=%zu: NaN IN CACHE at offset=%zu ptr=%p\n",
                    layer, head, pos, offset, (void*)ptr);
            fflush(stderr);
        }
    }
    
    return ptr;
}

void KVCache::advance() {
    if (currentPos + 1 > allocatedSeq && currentPos + 1 <= virtualMaxSeq)
        grow(currentPos + 8 < virtualMaxSeq ? currentPos + 8 : virtualMaxSeq);
    if (currentPos < virtualMaxSeq)
        currentPos++;
}

// ---------------------------------------------------------------------------
// DEEP2_BATCHED_PREFILL_001 — writable KV at an explicit position.
//
// Layout is [layer][pos][head][dim] with allocatedSeq as the position stride,
// which is what getHeadOffset() computes. A chunked prefill writes every
// position of [base, base+n) for a layer, then commits once with advanceBy(),
// so the committed cursor and the written data can never disagree.
// ---------------------------------------------------------------------------
float* KVCache::keyPtr(size_t layer, size_t head, size_t pos) {
    if (!initialized || !kCache) return nullptr;
    if (layer >= config.numLayers || head >= config.numHeads) return nullptr;
    if (pos >= allocatedSeq && pos < virtualMaxSeq)
        grow(pos + 8 < virtualMaxSeq ? pos + 8 : virtualMaxSeq);
    if (pos >= allocatedSeq) return nullptr;
    return kCache + getHeadOffset(layer, head, pos);
}

float* KVCache::valuePtr(size_t layer, size_t head, size_t pos) {
    if (!initialized || !vCache) return nullptr;
    if (layer >= config.numLayers || head >= config.numHeads) return nullptr;
    if (pos >= allocatedSeq && pos < virtualMaxSeq)
        grow(pos + 8 < virtualMaxSeq ? pos + 8 : virtualMaxSeq);
    if (pos >= allocatedSeq) return nullptr;
    return vCache + getHeadOffset(layer, head, pos);
}

bool KVCache::advanceBy(size_t n) {
    if (n == 0) return true;
    const size_t target = currentPos + n;
    if (target <= currentPos) return false;      // overflow
    if (target > virtualMaxSeq) return false;    // does not fit: commit nothing
    while (target > allocatedSeq) {
        const size_t next = allocatedSeq + 8 < virtualMaxSeq ? allocatedSeq + 8
                                                             : virtualMaxSeq;
        if (!grow(next)) return false;
    }
    currentPos = target;
    return true;
}

bool KVCache::grow(size_t newMaxSeqLen) {
    if (!initialized || !kCache || !vCache) return false;
    if (newMaxSeqLen > virtualMaxSeq) virtualMaxSeq = newMaxSeqLen;
    if (newMaxSeqLen <= allocatedSeq) return true;
    const size_t oldMax = allocatedSeq;
    const size_t heads = config.numHeads;
    const size_t dim = config.headDim;
    const size_t layers = config.numLayers;
    const size_t newElems = layers * newMaxSeqLen * heads * dim;
    float* nk = alignedAlloc(newElems);
    float* nv = alignedAlloc(newElems);
    if (!nk || !nv) {
        if (nk) alignedFree(nk);
        if (nv) alignedFree(nv);
        return false;
    }
    memset(nk, 0, newElems * sizeof(float));
    memset(nv, 0, newElems * sizeof(float));
    // Layout: [layer][pos][head][dim] — copy each layer's used prefix
    for (size_t L = 0; L < layers; ++L) {
        for (size_t p = 0; p < currentPos && p < oldMax; ++p) {
            for (size_t h = 0; h < heads; ++h) {
                const size_t oldOff = L * oldMax * heads * dim + p * heads * dim + h * dim;
                const size_t newOff = L * newMaxSeqLen * heads * dim + p * heads * dim + h * dim;
                memcpy(nk + newOff, kCache + oldOff, dim * sizeof(float));
                memcpy(nv + newOff, vCache + oldOff, dim * sizeof(float));
            }
        }
    }
    alignedFree(kCache);
    alignedFree(vCache);
    kCache = nk;
    vCache = nv;
    allocatedSeq = newMaxSeqLen;
    config.maxSeqLen = virtualMaxSeq;
    printf("[KVCache] page grow %zu -> %zu hot (virtualMax=%zu pos=%zu)\n",
           oldMax, newMaxSeqLen, virtualMaxSeq, currentPos);
    return true;
}

size_t KVCache::memoryUsed() const {
    if (!initialized) return 0;
    return config.numLayers * allocatedSeq * config.numHeads * config.headDim *
           sizeof(float) * 2;
}

size_t KVCache::evictColdPages() {
    if (!initialized || allocatedSeq <= 8) return 0;
    const size_t keep = currentPos < 8 ? 8 : currentPos;
    if (keep >= allocatedSeq) return 0;
    const size_t before = memoryUsed();
    // Keep hot prefix; drop unused tail by shrinking allocation.
    const size_t oldMax = allocatedSeq;
    const size_t heads = config.numHeads;
    const size_t dim = config.headDim;
    const size_t layers = config.numLayers;
    const size_t newElems = layers * keep * heads * dim;
    float* nk = alignedAlloc(newElems);
    float* nv = alignedAlloc(newElems);
    if (!nk || !nv) {
        if (nk) alignedFree(nk);
        if (nv) alignedFree(nv);
        return 0;
    }
    memset(nk, 0, newElems * sizeof(float));
    memset(nv, 0, newElems * sizeof(float));
    for (size_t L = 0; L < layers; ++L) {
        for (size_t p = 0; p < currentPos && p < keep; ++p) {
            for (size_t h = 0; h < heads; ++h) {
                const size_t oldOff = L * oldMax * heads * dim + p * heads * dim + h * dim;
                const size_t newOff = L * keep * heads * dim + p * heads * dim + h * dim;
                memcpy(nk + newOff, kCache + oldOff, dim * sizeof(float));
                memcpy(nv + newOff, vCache + oldOff, dim * sizeof(float));
            }
        }
    }
    alignedFree(kCache);
    alignedFree(vCache);
    kCache = nk;
    vCache = nv;
    allocatedSeq = keep;
    return before > memoryUsed() ? before - memoryUsed() : 0;
}

bool KVCache::copyVerifiedPrefixFrom(const KVCache& source, size_t prefixLength) {
    if (!initialized || !source.initialized || prefixLength > source.currentPos ||
        config.numLayers != source.config.numLayers ||
        config.numHeads != source.config.numHeads ||
        config.headDim != source.config.headDim ||
        prefixLength > virtualMaxSeq) return false;
    reset();
    if (prefixLength > allocatedSeq && !grow(prefixLength)) return false;
    const size_t layers = config.numLayers;
    const size_t heads = config.numHeads;
    const size_t dim = config.headDim;
    for (size_t L = 0; L < layers; ++L) {
        for (size_t p = 0; p < prefixLength; ++p) {
            for (size_t h = 0; h < heads; ++h) {
                const size_t dst = L * allocatedSeq * heads * dim + p * heads * dim + h * dim;
                const size_t src = L * source.allocatedSeq * heads * dim + p * heads * dim + h * dim;
                memcpy(kCache + dst, source.kCache + src, dim * sizeof(float));
                memcpy(vCache + dst, source.vCache + src, dim * sizeof(float));
            }
        }
    }
    currentPos = prefixLength;
    return true;
}

size_t KVCache::getLayerOffset(size_t layer) const {
    return layer * allocatedSeq * config.numHeads * config.headDim;
}

size_t KVCache::getHeadOffset(size_t layer, size_t head, size_t pos) const {
    return getLayerOffset(layer) + 
           pos * config.numHeads * config.headDim +
           head * config.headDim;
}

// ============================================================================
// AVX2-optimized dot product for Q*K^T
// ============================================================================
#ifdef __AVX2__
#include <immintrin.h>

static inline float avx2_dot_product(const float* a, const float* b, size_t n) {
    __m256 acc = _mm256_setzero_ps();
    size_t i = 0;
    
    // Process 8 floats at a time
    for (; i + 8 <= n; i += 8) {
        __m256 va = _mm256_loadu_ps(a + i);
        __m256 vb = _mm256_loadu_ps(b + i);
        acc = _mm256_fmadd_ps(va, vb, acc);
    }
    
    // Horizontal sum
    __m256 hsum = _mm256_hadd_ps(acc, acc);
    hsum = _mm256_hadd_ps(hsum, hsum);
    float result = _mm_cvtss_f32(_mm256_castps256_ps128(hsum)) + 
                   _mm_cvtss_f32(_mm256_extractf128_ps(hsum, 1));
    
    // Scalar tail
    for (; i < n; ++i) {
        result += a[i] * b[i];
    }
    return result;
}

// AVX2-optimized weighted accumulation: output += weight * values
static inline void avx2_weighted_accumulate(float* output, const float* values, float weight, size_t n) {
    __m256 wvec = _mm256_set1_ps(weight);
    size_t i = 0;
    
    for (; i + 8 <= n; i += 8) {
        __m256 out = _mm256_loadu_ps(output + i);
        __m256 val = _mm256_loadu_ps(values + i);
        out = _mm256_fmadd_ps(wvec, val, out);
        _mm256_storeu_ps(output + i, out);
    }
    
    for (; i < n; ++i) {
        output[i] += weight * values[i];
    }
}
#endif

// Fast approximate expf for softmax (available regardless of AVX2)
static inline float fast_expf(float x) {
    // Clamp to avoid overflow
    if (x > 88.0f) return 1e38f;
    if (x < -88.0f) return 0.0f;
    return expf(x);
}

// Forward declaration for fast_expf used in AttentionWithCache
static inline float fast_expf(float x);

// ============================================================================
// Attention with KV Cache
// Production AVX2-optimized scaled dot-product attention with softmax
// ============================================================================
bool AttentionWithCache(const float* query,
                        const KVCache& cache,
                        size_t layer,
                        size_t head,
                        float* output,
                        size_t seqLen) {

    const size_t headDim  = cache.headDimSize();
    const float  scale    = 1.0f / sqrtf((float)headDim);
    // Use seqLen (the number of positions to attend to, including current)
    // rather than seqUsed (cache.currentLength) which may lag by one.
    const size_t attend   = seqLen;

    auto fail = [&]() {
        if (output && headDim > 0)
            std::fill(output, output + headDim,
                      std::numeric_limits<float>::quiet_NaN());
        return false;
    };

    if (headDim == 0 || attend == 0 ||
        layer >= cache.numLayers() || head >= cache.headCount() ||
        attend > cache.maxSeqLen()) {
        return fail();
    }

    // Allocate scores buffer (aligned for potential SIMD)
    float* scores = (float*)_aligned_malloc(attend * sizeof(float), 32);
    if (!scores)
        return fail();

    // --- Pass 1: Compute Q*K^T scores with AVX2 dot products ---
    float maxScore = -1e38f;
    size_t validScores = 0;
    size_t nullKCount = 0;

#ifdef __AVX2__
    for (size_t pos = 0; pos < attend; ++pos) {
        const float* k = cache.getK(layer, head, pos);
        if (!k) {
            scores[pos] = -1e38f;
            nullKCount++;
            continue;
        }
        float dot = avx2_dot_product(query, k, headDim);
        scores[pos] = dot * scale;
        if (std::isfinite(scores[pos])) {
            validScores++;
            if (scores[pos] > maxScore) maxScore = scores[pos];
        }
    }
#else
    for (size_t pos = 0; pos < attend; ++pos) {
        const float* k = cache.getK(layer, head, pos);
        if (!k) { scores[pos] = -1e38f; nullKCount++; continue; }

        float dot = 0.0f;
        for (size_t i = 0; i < headDim; ++i)
            dot += query[i] * k[i];
        scores[pos] = dot * scale;
        if (std::isfinite(scores[pos])) {
            validScores++;
            if (scores[pos] > maxScore) maxScore = scores[pos];
        }
    }
#endif

    if (nullKCount > 0 || validScores == 0 ||
        !std::isfinite(maxScore) || maxScore <= -1e37f) {
        fprintf(stderr,
                "[ATTN_DIAG] layer=%zu head=%zu: INVALID ATTENTION SCORES "
                "attend=%zu nullK=%zu validScores=%zu maxScore=%.9e\n",
                layer, head, attend, nullKCount, validScores, maxScore);
        fflush(stderr);
        _aligned_free(scores);
        return fail();
    }

    // --- Pass 2: Online softmax with numerical stability ---
    // ATTN-CERT-001: pre-softmax scores (head 0 / layer 0 only)
    if (layer == 0 && head == 0) {
        AttnCert::record(AttnCert::Stage::PreSoftmax, 0,
                         static_cast<std::uint32_t>(cache.currentLength()),
                         scores, attend, static_cast<double>(maxScore));
    }

    float sumExp = 0.0f;
    size_t nanAfterExp = 0;
    size_t infAfterExp = 0;
    for (size_t pos = 0; pos < attend; ++pos) {
        float expVal = fast_expf(scores[pos] - maxScore);
        if (!std::isfinite(expVal)) {
            if (std::isnan(expVal)) nanAfterExp++;
            else infAfterExp++;
        }
        scores[pos] = expVal;
        sumExp += expVal;
    }
    if (nanAfterExp > 0 || infAfterExp > 0 ||
        !std::isfinite(sumExp) || sumExp <= 0.0f) {
        fprintf(stderr,
                "[ATTN_DIAG] layer=%zu head=%zu: INVALID ATTENTION WEIGHTS "
                "sumExp=%.9e nanAfterExp=%zu infAfterExp=%zu\n",
                layer, head, sumExp, nanAfterExp, infAfterExp);
        fflush(stderr);
        _aligned_free(scores);
        return fail();
    }
    if (sumExp < 1e-12f) sumExp = 1e-12f;

    // Normalize to get softmax probabilities
    float invSum = 1.0f / sumExp;
    double sumCheck = 0.0;
    size_t nanAfterNorm = 0;
    for (size_t pos = 0; pos < attend; ++pos) {
        scores[pos] *= invSum;
        if (!std::isfinite(scores[pos])) nanAfterNorm++;
        sumCheck += scores[pos];
    }
    if (nanAfterNorm > 0 || !std::isfinite(sumCheck)) {
        fprintf(stderr,
                "[ATTN_DIAG] layer=%zu head=%zu: NON-FINITE ATTENTION WEIGHTS "
                "count=%zu sumCheck=%.9e\n",
                layer, head, nanAfterNorm, sumCheck);
        fflush(stderr);
        _aligned_free(scores);
        return fail();
    }

    // ATTN-CERT-001: capture head-0 softmax for layer 0 only (no math change)
    if (layer == 0 && head == 0) {
        AttnCert::record(AttnCert::Stage::Softmax, 0,
                         static_cast<std::uint32_t>(cache.currentLength()),
                         scores, attend, sumCheck);
    }

    // --- Pass 3: Weighted sum of values with AVX2 ---
    memset(output, 0, headDim * sizeof(float));

    size_t nullVCount = 0;
    size_t nanVCount = 0;
    size_t nanWeightCount = 0;

#ifdef __AVX2__
    for (size_t pos = 0; pos < attend; ++pos) {
        const float* v = cache.getV(layer, head, pos);
        if (!v) { nullVCount++; continue; }

        bool vHasNaN = false;
        for (size_t i = 0; i < headDim; ++i) {
            if (!std::isfinite(v[i])) { vHasNaN = true; break; }
        }
        if (vHasNaN) {
            nanVCount++;
            fprintf(stderr,
                    "[ATTN_DIAG] layer=%zu head=%zu: NON-FINITE VALUE VECTOR pos=%zu\n",
                    layer, head, pos);
            fflush(stderr);
            _aligned_free(scores);
            return fail();
        }

        float w = scores[pos];
        if (!std::isfinite(w)) {
            nanWeightCount++;
            fprintf(stderr,
                    "[ATTN_DIAG] layer=%zu head=%zu: NON-FINITE ATTENTION WEIGHT pos=%zu\n",
                    layer, head, pos);
            fflush(stderr);
            _aligned_free(scores);
            return fail();
        }

        avx2_weighted_accumulate(output, v, w, headDim);
    }
#else
    for (size_t pos = 0; pos < attend; ++pos) {
        const float* v = cache.getV(layer, head, pos);
        if (!v) { nullVCount++; continue; }

        bool vHasNaN = false;
        for (size_t i = 0; i < headDim; ++i) {
            if (!std::isfinite(v[i])) { vHasNaN = true; break; }
        }
        if (vHasNaN) {
            nanVCount++;
            fprintf(stderr,
                    "[ATTN_DIAG] layer=%zu head=%zu: NON-FINITE VALUE VECTOR pos=%zu\n",
                    layer, head, pos);
            fflush(stderr);
            _aligned_free(scores);
            return fail();
        }

        float w = scores[pos];
        if (!std::isfinite(w)) {
            nanWeightCount++;
            fprintf(stderr,
                    "[ATTN_DIAG] layer=%zu head=%zu: NON-FINITE ATTENTION WEIGHT pos=%zu\n",
                    layer, head, pos);
            fflush(stderr);
            _aligned_free(scores);
            return fail();
        }

        for (size_t i = 0; i < headDim; ++i)
            output[i] += w * v[i];
    }
#endif

    if (nullVCount > 0) {
        fprintf(stderr,
                "[ATTN_DIAG] layer=%zu head=%zu: NULL VALUE VECTOR COUNT=%zu\n",
                layer, head, nullVCount);
        fflush(stderr);
        _aligned_free(scores);
        return fail();
    }

    size_t outputNaN = 0, outputInf = 0;
    for (size_t i = 0; i < headDim; ++i) {
        if (std::isnan(output[i])) outputNaN++;
        else if (std::isinf(output[i])) outputInf++;
    }
    if (outputNaN > 0 || outputInf > 0) {
        fprintf(stderr,
                "[ATTN_DIAG] layer=%zu head=%zu: NON-FINITE ATTENTION OUTPUT "
                "outputNaN=%zu outputInf=%zu nullV=%zu nanV=%zu nanW=%zu validScores=%zu\n",
                layer, head, outputNaN, outputInf, nullVCount, nanVCount,
                nanWeightCount, validScores);
        fflush(stderr);
        _aligned_free(scores);
        return fail();
    }

    _aligned_free(scores);
    return true;
}

} // namespace Deep2
