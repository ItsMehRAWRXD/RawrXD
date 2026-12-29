// ReapGeneralEncoder.hpp — R05: general native quantization encoder registry.
// Reuses vendored GGML to_float (decoder) + from_float_ref (encoder) primitives
// with BOUNDED floating-point working buffers (never materializes a whole model
// in f32). Checked arithmetic; rejects unsupported conversions explicitly.
#pragma once
#include "ggml.h"
#include <cstdint>
#include <cstring>
#include <cmath>
#include <vector>
#include <string>

namespace Deep2 { namespace ReapQuant {

// Supported source types we can decode to f32.
inline bool isDecodableSrc(uint32_t t) noexcept {
    switch (t) {
        case 0 /*F32*/: case 1 /*F16*/: case 30 /*BF16*/: case 12 /*Q4_K*/:
            return true;
        default: return false;
    }
}
// Supported target types we can encode from f32.
inline bool isEncodableDst(uint32_t t) noexcept {
    switch (t) {
        case 8 /*Q8_0*/: case 14 /*Q6_K*/: case 13 /*Q5_K*/: case 12 /*Q4_K*/:
        case 11 /*Q3_K*/: case 10 /*Q2_K*/:
            return true;
        default: return false;
    }
}

struct GeneralConvResult {
    bool success = false;
    std::string error;
    uint64_t srcBytes = 0, dstBytes = 0;
    uint32_t srcType = 0, dstType = 0;
    uint64_t nElems = 0;
    double maxAbsErr = 0.0, mae = 0.0, rmse = 0.0, cosine = 0.0;
    uint64_t nonfinite = 0;
};

// Decode `nElems` of srcType from srcPtr into a caller-owned f32 buffer.
// `f32cap` must be >= nElems. Processes in bounded blocks of the source type.
inline bool decodeToF32(uint32_t srcType, const void* srcPtr, uint64_t srcBytes,
                        uint64_t nElems, float* f32, uint64_t f32cap,
                        std::string& err) {
    if (!srcPtr || !f32 || nElems > f32cap) { err = "bad args or f32 capacity"; return false; }
    if (srcType == 0 /*F32*/) {
        if (srcBytes < nElems * sizeof(float)) { err = "F32 source too small"; return false; }
        std::memcpy(f32, srcPtr, (size_t)(nElems * sizeof(float)));
        return true;
    }
    const auto* tr = ggml_get_type_traits((enum ggml_type)srcType);
    if (!tr || !tr->to_float || tr->blck_size <= 0) { err = "no decoder for src type"; return false; }
    const int64_t bs = tr->blck_size;
    if (nElems % (uint64_t)bs != 0) { err = "element count not a multiple of block size"; return false; }
    const uint64_t nBlocks = nElems / (uint64_t)bs;
    const uint64_t srcBlockBytes = (uint64_t)tr->type_size;
    if (srcBytes < nBlocks * srcBlockBytes) { err = "source too small for blocks"; return false; }
    const uint8_t* p = (const uint8_t*)srcPtr;
    for (uint64_t b = 0; b < nBlocks; ++b) {
        tr->to_float(p + b * srcBlockBytes, f32 + b * (uint64_t)bs, bs);
    }
    return true;
}

// Encode `nElems` f32 into dstType at dstPtr (capacity dstCap). Returns packed bytes.
inline bool encodeFromF32(uint32_t dstType, const float* f32, uint64_t nElems,
                          void* dstPtr, uint64_t dstCap, uint64_t& dstBytes,
                          std::string& err) {
    if (!f32 || !dstPtr) { err = "bad args"; return false; }
    if (dstType == 0 /*F32*/) {
        const uint64_t need = nElems * sizeof(float);
        if (dstCap < need) { err = "F32 dst too small"; return false; }
        std::memcpy(dstPtr, f32, (size_t)need);
        dstBytes = need; return true;
    }
    const auto* tr = ggml_get_type_traits((enum ggml_type)dstType);
    if (!tr || !tr->from_float_ref || tr->blck_size <= 0) { err = "no encoder for dst type"; return false; }
    const int64_t bs = tr->blck_size;
    if (nElems % (uint64_t)bs != 0) { err = "element count not a multiple of block size"; return false; }
    const uint64_t nBlocks = nElems / (uint64_t)bs;
    const uint64_t dstBlockBytes = (uint64_t)tr->type_size;
    const uint64_t need = nBlocks * dstBlockBytes;
    if (dstCap < need) { err = "destination capacity insufficient"; return false; }
    uint8_t* p = (uint8_t*)dstPtr;
    for (uint64_t b = 0; b < nBlocks; ++b) {
        tr->from_float_ref(f32 + b * (uint64_t)bs, p + b * dstBlockBytes, bs);
    }
    dstBytes = need;
    return true;
}

// Full convert: src -> f32 (bounded chunk) -> dst. `workElems` bounds the f32
// working buffer (a chunk of elements), NOT the whole tensor.
inline GeneralConvResult convert(uint32_t srcType, const void* srcPtr, uint64_t srcBytes,
                                 uint32_t dstType, void* dstPtr, uint64_t dstCap,
                                 uint64_t nElems, uint64_t workElems,
                                 const float* reference /*nullable for error metrics*/) {
    GeneralConvResult R;
    R.srcType = srcType; R.dstType = dstType; R.nElems = nElems; R.srcBytes = srcBytes;
    std::string err;
    if (!isDecodableSrc(srcType)) { R.error = "unsupported source type"; return R; }
    if (!isEncodableDst(dstType) && dstType != 0) { R.error = "unsupported target type"; return R; }
    if (workElems == 0) workElems = 4096;
    const auto* srct = ggml_get_type_traits((enum ggml_type)srcType);
    const auto* dstt = ggml_get_type_traits((enum ggml_type)dstType);
    const int64_t srcBs = (srcType == 0) ? 1 : (srct ? srct->blck_size : 1);
    const int64_t dstBs = (dstType == 0) ? 1 : (dstt ? dstt->blck_size : 1);
    // Round workElems up to a common multiple of both block sizes.
    uint64_t chunk = workElems;
    if (srcBs > 1) chunk = ((chunk + srcBs - 1) / srcBs) * srcBs;
    if (dstBs > 1) chunk = ((chunk + dstBs - 1) / dstBs) * dstBs;
    std::vector<float> f32(chunk);
    std::vector<float> outf(chunk); // decoded QUANTIZED output, for error metrics
    uint64_t done = 0;
    // For simplicity/correctness the dst is written block-by-block via a chunked
    // f32 buffer; dstByteCursor tracks packed output.
    uint64_t dstCursor = 0;
    double sumSqErr = 0, sumAbsErr = 0, maxAbs = 0, dot = 0, na = 0, nb = 0;
    uint64_t nf = 0, cnt = 0;
    while (done < nElems) {
        uint64_t n = (nElems - done < chunk) ? (nElems - done) : chunk;
        // decode chunk
        // (source block alignment: done must be block-aligned; chunk is a multiple of srcBs)
        const uint8_t* sp = (const uint8_t*)srcPtr + (done / (uint64_t)srcBs) * (uint64_t)(srct?srct->type_size:sizeof(float));
        // For F32 source, byte advance differs; handle via decodeToF32 on the sub-range.
        std::string derr;
        // Use decodeToF32 with an adjusted pointer for the chunk.
        const void* chunkSrc;
        uint64_t chunkSrcBytes;
        if (srcType == 0) { chunkSrc = (const float*)srcPtr + done; chunkSrcBytes = n * sizeof(float); }
        else { chunkSrc = sp; chunkSrcBytes = (n / (uint64_t)srcBs) * (uint64_t)srct->type_size; }
        if (!decodeToF32(srcType, chunkSrc, chunkSrcBytes, n, f32.data(), chunk, derr)) {
            R.error = "decode failed: " + derr; return R;
        }
        // encode chunk
        uint64_t w = 0;
        std::string eerr;
        // encode into a temp packed buffer sized for the chunk
        uint64_t cap = (n / (uint64_t)dstBs + 1) * (uint64_t)(dstt?dstt->type_size:sizeof(float)) + 4096;
        std::vector<uint8_t> tmp(cap);
        if (!encodeFromF32(dstType, f32.data(), n, tmp.data(), cap, w, eerr)) {
            R.error = "encode failed: " + eerr; return R;
        }
        if (dstCursor + w > dstCap) { R.error = "destination overflow"; return R; }
        std::memcpy((uint8_t*)dstPtr + dstCursor, tmp.data(), (size_t)w);
        dstCursor += w;
        // metrics vs reference (reference is f32 of same length, nullable).
        // IMPORTANT: compare against the DECODED QUANTIZED OUTPUT, not the
        // pre-encode f32 buffer. The pre-encode f32 is the decoded source and is
        // bit-identical to `reference`, so comparing against it always yields zero
        // error and hides real quantization distortion. Decode `tmp` (dstType)
        // back to f32 and measure reference vs that reconstruction.
        if (reference) {
            std::string oerr;
            if (!decodeToF32(dstType, tmp.data(), w, n, outf.data(), chunk, oerr)) {
                R.error = "metric output decode failed: " + oerr; return R;
            }
            for (uint64_t i = 0; i < n; ++i) {
                float a = reference[done + i];
                float b = outf[i];
                if (!std::isfinite(b)) ++nf;
                double d = (double)b - (double)a;
                sumSqErr += d * d; sumAbsErr += (d < 0 ? -d : d);
                double ad = d < 0 ? -d : d; if (ad > maxAbs) maxAbs = ad;
                dot += (double)a * (double)b; na += (double)a * (double)a; nb += (double)b * (double)b;
                ++cnt;
            }
        }
        done += n;
    }
    R.dstBytes = dstCursor;
    if (reference && cnt > 0) {
        R.maxAbsErr = maxAbs; R.mae = sumAbsErr / cnt; R.rmse = std::sqrt(sumSqErr / cnt);
        R.cosine = (na > 0 && nb > 0) ? dot / std::sqrt(na * nb) : 0.0;
        R.nonfinite = nf;
    }
    R.success = true;
    return R;
}

}} // namespace Deep2::ReapQuant