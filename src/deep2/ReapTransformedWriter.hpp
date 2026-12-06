#pragma once
#include <unordered_set>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
#include <algorithm>
#include <numeric>
#include <array>
#include <chrono>
#include <exception>
#include <functional>
#include <limits>
// ============================================================================
// ReapTransformedWriter.hpp — Bounded, two-pass TRANSFORMED GGUF writer.
//
// Produces a physically quantized GGUF by rewriting tensor types/offsets and
// re-encoding eligible tensor payloads. Header + metadata + tensor-descriptor
// table length is preserved (names/dims/counts unchanged); only the type and
// offset VALUES in the directory change and the data section is rewritten.
//
// Pass 1 (plan): parse source directory, classify roles, select target types,
//   compute packed target sizes and aligned destination offsets.
// Pass 2 (stream): copy source prefix [0,dataStart) verbatim (typed metadata,
//   tokenizer, chat template preserved exactly), emit the new descriptor table,
//   then stream each tensor: COPY_EXACT (verbatim) or Q4_K_TO_Q2_K (per-block).
//
// Bounded: never materializes the whole model; Q4_K->Q2_K is per 144B block.
// Fail-closed: unsupported conversions are never silently downgraded.
// ============================================================================
#include "deep2/ReapDensePlanner.hpp"
#include "deep2/ReapQ4KToQ2K.hpp"
#include "deep2/ReapGeneralEncoder.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <filesystem>
#include <atomic>
#include <string>
#include <vector>
#include <unordered_map>

namespace Deep2 { namespace ReapTransform {

using ReapQuant::kTypeF32; using ReapQuant::kTypeF16; using ReapQuant::kTypeQ8_0;
using ReapQuant::kTypeQ2_K; using ReapQuant::kTypeQ3_K; using ReapQuant::kTypeQ4_K;
using ReapQuant::kTypeQ5_K; using ReapQuant::kTypeQ6_K;

// GGML type geometry: block elements + block bytes (subset; mirrors loader).
inline bool typeGeometry(uint32_t t, size_t& be, size_t& bb) noexcept {
    switch (t) {
    case 0: be=1; bb=4; return true;   // F32
    case 1: be=1; bb=2; return true;   // F16
    case 2: be=32; bb=18; return true; // Q4_0
    case 3: be=32; bb=20; return true; // Q4_1
    case 6: be=32; bb=22; return true; // Q5_0
    case 7: be=32; bb=24; return true; // Q5_1
    case 8: be=32; bb=34; return true; // Q8_0
    case 9: be=32; bb=36; return true; // Q8_1
    case 10: be=256; bb=84; return true;  // Q2_K
    case 11: be=256; bb=110; return true; // Q3_K
    case 12: be=256; bb=144; return true; // Q4_K
    case 13: be=256; bb=176; return true; // Q5_K
    case 14: be=256; bb=210; return true; // Q6_K
    case 15: be=256; bb=292; return true; // Q8_K
    case 24: be=1; bb=1; return true;   // I8
    case 25: be=1; bb=2; return true;   // I16
    case 26: be=1; bb=4; return true;   // I32
    case 27: be=1; bb=8; return true;   // I64
    case 28: be=1; bb=8; return true;   // F64
    case 30: be=1; bb=2; return true;   // BF16
    default: be=0; bb=0; return false;
    }
}

inline uint64_t alignUp(uint64_t v, uint64_t a) noexcept {
    if (a == 0) return v;
    const uint64_t r = v % a;
    if (r == 0) return v;
    const uint64_t add = a - r;
    if (v > ~0ull - add) return 0;
    return v + add;
}

// Packed byte size for a tensor of given type+shape (row = shape[0]).
inline bool packedBytes(uint32_t type, const std::vector<int64_t>& shape, uint64_t& out) noexcept {
    out = 0;
    if (shape.empty()) return false;
    size_t be=0, bb=0;
    if (!typeGeometry(type, be, bb)) return false;
    for (int64_t d : shape) if (d <= 0) return false;
    if (be == 1) {
        uint64_t n = 1;
        for (int64_t d : shape) {
            if (d != 0 && n > ~0ull / (uint64_t)d) return false;
            n *= (uint64_t)d;
        }
        if (n > ~0ull / bb) return false;
        out = n * bb; return true;
    }
    const uint64_t contig = (uint64_t)shape[0];
    if (contig % be != 0) return false;            // row not block aligned
    const uint64_t blocksPerRow = contig / be;
    uint64_t rows = 1;
    for (size_t d = 1; d < shape.size(); ++d) {
        if (rows > ~0ull / (uint64_t)shape[d]) return false;
        rows *= (uint64_t)shape[d];
    }
    if (blocksPerRow > ~0ull / bb) return false;
    const uint64_t rowBytes = blocksPerRow * bb;
    if (rowBytes > ~0ull / rows) return false;
    out = rowBytes * rows; return true;
}

struct SrcTensor {
    std::string name;
    uint32_t type = 0;
    std::vector<int64_t> shape;
    uint64_t relOffset = 0;   // relative to data start
    uint64_t sizeBytes = 0;   // source packed bytes
};

struct TransformRecord {
    std::string name;
    uint32_t srcType = 0, dstType = 0;
    std::vector<int64_t> shape;
    uint64_t srcBytes = 0, dstBytes = 0;
    uint64_t srcRelOffset = 0; // source, relative to source data start
    uint64_t dstRelOffset = 0; // dest, relative to dest data start
    std::string op;            // COPY_EXACT | Q4_K_TO_Q2_K
    std::string role;
};

struct TransformResult {
    bool success = false;
    std::string error;
    std::string outputPath;
    uint64_t sourceBytes = 0, outputBytes = 0;
    uint64_t copiedTensors = 0, transformedTensors = 0, totalTensors = 0;
    uint64_t srcDataStart = 0, dstDataStart = 0, prefixBytes = 0;
    uint64_t totalPhysicalBytes = 0; // canonical complete-file size (A04-01)
    bool mixedPrecision = false;   // output contains >1 tensor precision
    uint32_t outputFileType = 0;   // general.file_type written (0 if unchanged)
    std::vector<TransformRecord> records;
    uint64_t peakPayloadScratchBytes = 0;
};

// ---- A04-01: canonical physical layout plan (shared by optimizer and writer) ----
// Complete physical size = metadata + descriptors + alignment padding (== dataStart)
// + sum of per-tensor (padding before + packed payload bytes). The writer emits
// exactly this layout, so predicted and actual sizes agree by construction.
struct LayoutTensor {
    std::string name;
    uint32_t dstType = 0;
    uint64_t dstBytes = 0;     // packed payload bytes
    uint64_t dstRelOffset = 0; // relative to data start (aligned)
    uint64_t padBefore = 0;    // alignment padding before this tensor
};
struct LayoutPlan {
    bool ok = false;
    std::string error;
    uint64_t alignment = 32;
    uint64_t prefixBytes = 0;       // metadata + descriptors + pad (== dataStart)
    uint64_t dataStart = 0;
    uint64_t payloadBytes = 0;      // sum of dstBytes
    uint64_t paddingBytes = 0;      // sum of padBefore
    uint64_t totalPhysicalBytes = 0; // complete file size
    std::vector<LayoutTensor> tensors;
};

// Compute the canonical layout for per-tensor target types. Checked arithmetic.
inline LayoutPlan planLayout(const std::vector<SrcTensor>& srcT,
                             const std::vector<uint32_t>& dstTypes,
                             uint64_t dataStart, uint64_t alignment) {
    LayoutPlan L;
    L.alignment = alignment; L.dataStart = dataStart; L.prefixBytes = dataStart;
    if (!alignment || (alignment & (alignment-1))) { L.error="invalid layout alignment"; return L; }
    if (dstTypes.size() != srcT.size()) { L.error = "dstTypes size mismatch"; return L; }
    uint64_t cursor = 0;
    for (size_t i = 0; i < srcT.size(); ++i) {
        LayoutTensor lt;
        lt.name = srcT[i].name; lt.dstType = dstTypes[i];
        uint64_t dsz = 0;
        if (!packedBytes(dstTypes[i], srcT[i].shape, dsz)) { L.error = "target size calc failed: " + srcT[i].name; return L; }
        if (dsz > ~0ull - cursor) { L.error = "layout overflow: " + srcT[i].name; return L; }
        lt.dstBytes = dsz;
        const uint64_t off = alignUp(cursor, alignment);
        if (off < cursor) { L.error = "offset overflow: " + srcT[i].name; return L; }
        lt.padBefore = off - cursor;
        lt.dstRelOffset = off;
        if (dsz > UINT64_MAX-off) { L.error="aligned layout overflow"; return L; }
        cursor = off + dsz;
        if (dsz > UINT64_MAX - L.payloadBytes) {
            L.error = "payload accounting overflow: " + srcT[i].name; return L;
        }
        if (lt.padBefore > UINT64_MAX - L.paddingBytes) {
            L.error = "padding accounting overflow: " + srcT[i].name; return L;
        }
        L.payloadBytes += dsz;
        L.paddingBytes += lt.padBefore;
        // The cursor is the sum of all payload and inter-tensor padding.
        if (L.payloadBytes > cursor || L.paddingBytes != cursor - L.payloadBytes) {
            L.error = "layout accounting invariant failed: " + srcT[i].name; return L;
        }
        L.tensors.push_back(std::move(lt));
    }
    if (cursor > ~0ull - dataStart) { L.error = "physical size overflow"; return L; }
    L.totalPhysicalBytes = dataStart + cursor; // writer emits no trailing pad
    L.ok = true;
    return L;
}

// ---- little-endian readers over a memory buffer ----
inline uint32_t rdU32(const uint8_t* p) { return uint32_t(p[0])|(uint32_t(p[1])<<8)|(uint32_t(p[2])<<16)|(uint32_t(p[3])<<24); }
inline uint64_t rdU64(const uint8_t* p) { return (uint64_t)rdU32(p) | ((uint64_t)rdU32(p+4)<<32); }
inline void wrU32(uint8_t* p, uint32_t v) { p[0]=uint8_t(v); p[1]=uint8_t(v>>8); p[2]=uint8_t(v>>16); p[3]=uint8_t(v>>24); }
inline void wrU64(uint8_t* p, uint64_t v) { wrU32(p, uint32_t(v)); wrU32(p+4, uint32_t(v>>32)); }

// Skip one metadata value of `type` starting at p (bounded by end).
inline bool skipValue(uint32_t type, const uint8_t*& p, const uint8_t* end, int depth) {
    auto need=[&](size_t n){ return (size_t)(end-p) >= n; };
    switch (type) {
    case 0: case 1: case 7: { if(!need(1))return false; p+=1; return true; }
    case 2: case 3: { if(!need(2))return false; p+=2; return true; }
    case 4: case 5: case 6: { if(!need(4))return false; p+=4; return true; }
    case 10: case 11: case 12: { if(!need(8))return false; p+=8; return true; }
    case 8: { if(!need(8))return false; uint64_t len=rdU64(p); p+=8; if(len> (uint64_t)(end-p))return false; p+=(size_t)len; return true; }
    case 9: {
        if(depth>8) return false;
        if(!need(12))return false; uint32_t et=rdU32(p); uint64_t cnt=rdU64(p+4); p+=12;
        for(uint64_t i=0;i<cnt;++i) if(!skipValue(et,p,end,depth+1)) return false;
        return true;
    }
    default: return false;
    }
}

// Parse the source GGUF prefix. Fills tensors (file order), dataStart, alignment.
inline bool parseSource(const std::string& path, std::vector<SrcTensor>& tensors,
                        uint64_t& dataStart, uint64_t& alignment, std::string& err,
                        uint64_t& prefixBytes, uint64_t metadataBudget = 64ull*1024*1024) {
    std::ifstream in(path, std::ios::binary);
    if (!in) { err = "cannot open source: " + path; return false; }
    in.seekg(0, std::ios::end);
    const auto endPos = in.tellg();
    if (endPos < 0) { err = "source size unavailable"; return false; }
    const uint64_t fileSize = (uint64_t)endPos;
    in.seekg(0, std::ios::beg);

    std::vector<uint8_t> buf;
    // Read header first.
    uint8_t hdr[24];
    in.read((char*)hdr, 24);
    if (in.gcount() != 24) { err = "truncated GGUF header"; return false; }
    if (rdU32(hdr) != 0x46554747u) { err = "bad GGUF magic"; return false; }
    const uint32_t version = rdU32(hdr+4);
    if (version != 2 && version != 3) { err = "unsupported GGUF version"; return false; }
    const uint64_t tensorCount = rdU64(hdr+8);
    const uint64_t metaCount = rdU64(hdr+16);

    // Read the rest of the prefix incrementally: we need metadata + directory.
    // Upper bound: read whole prefix up to a sane cap (metadata is small vs data).
    in.seekg(0, std::ios::beg);
    if (metadataBudget < 24 || metadataBudget > std::numeric_limits<size_t>::max() || metadataBudget > uint64_t(std::numeric_limits<std::streamsize>::max())) { err="invalid metadata budget"; return false; }
    buf.resize((size_t)std::min<uint64_t>(fileSize, metadataBudget));
    in.read((char*)buf.data(), (std::streamsize)buf.size());
    const size_t got = (size_t)in.gcount();
    if (got < 24) { err = "short prefix"; return false; }
    const uint8_t* p = buf.data();
    const uint8_t* end = buf.data() + got;
    p += 24; // header

    alignment = 32;
    bool alignmentSeen = false;
    // Skip metadata.
    for (uint64_t i = 0; i < metaCount; ++i) {
        if ((size_t)(end-p) < 8) { err="truncated metadata key"; return false; }
        uint64_t klen = rdU64(p); p += 8;
        if (klen > (uint64_t)(end-p)) { err="truncated metadata key bytes"; return false; }
        const std::string key(reinterpret_cast<const char*>(p), static_cast<size_t>(klen));
        p += (size_t)klen;
        if ((size_t)(end-p) < 4) { err="truncated metadata type"; return false; }
        uint32_t type = rdU32(p); p += 4;
        if (key == "general.alignment") {
            if (alignmentSeen || type != 4 || end-p < 4) { err="invalid alignment metadata"; return false; }
            alignmentSeen = true;
            alignment = rdU32(p);
            if (!alignment || (alignment & (alignment-1))) { err="invalid alignment"; return false; }
        }
        if (!skipValue(type, p, end, 0)) { err="truncated metadata value"; return false; }
    }
    const uint64_t tensorDirStart = (uint64_t)(p - buf.data());

    // Parse tensor descriptors.
    tensors.clear();
    if (tensorCount > uint64_t(end-p)/32) { err="tensor count exceeds prefix"; return false; }
    tensors.reserve((size_t)tensorCount);
    std::unordered_set<std::string> names;
    for (uint64_t i = 0; i < tensorCount; ++i) {
        if ((size_t)(end-p) < 8) { err="truncated tensor name"; return false; }
        uint64_t nlen = rdU64(p); p += 8;
        if (nlen > (uint64_t)(end-p)) { err="truncated tensor name bytes"; return false; }
        SrcTensor t; t.name.assign((const char*)p, (size_t)nlen); p += (size_t)nlen;
        if (t.name.empty() || !names.insert(t.name).second) { err="empty or duplicate tensor name"; return false; }
        if ((size_t)(end-p) < 4) { err="truncated tensor dims"; return false; }
        uint32_t nd = rdU32(p); p += 4;
        if (nd == 0 || nd > 8) { err="bad tensor dim count"; return false; }
        t.shape.resize(nd);
        for (uint32_t d = 0; d < nd; ++d) {
            if ((size_t)(end-p) < 8) { err="truncated tensor dim"; return false; }
            int64_t ne = (int64_t)rdU64(p); p += 8;
            if (ne <= 0) { err="bad tensor dim value"; return false; }
            t.shape[d] = ne;
        }
        if ((size_t)(end-p) < 12) { err="truncated tensor type/offset"; return false; }
        t.type = rdU32(p); p += 4;
        t.relOffset = rdU64(p); p += 8;
        uint64_t sz = 0;
        if (!packedBytes(t.type, t.shape, sz)) { err = "unsupported/malformed tensor: " + t.name; return false; }
        t.sizeBytes = sz;
        tensors.push_back(std::move(t));
    }
    const uint64_t tableEnd = (uint64_t)(p - buf.data());

    // alignment: read general.alignment from metadata is complex here; default 32
    // (loader default). Source data start must equal alignUp(tableEnd, alignment).
    if (tableEnd > UINT64_MAX-(alignment-1)) { err="alignment overflow"; return false; }
    dataStart = alignUp(tableEnd, alignment);
    // Cross-check with file size sanity.
    if (dataStart > fileSize) { err = "data start beyond file"; return false; }
    for (const auto& t : tensors) {
        if (t.relOffset % alignment || t.relOffset > fileSize-dataStart ||
            t.sizeBytes > fileSize-dataStart-t.relOffset) { err="invalid tensor payload range: "+t.name; return false; }
    }
    std::vector<std::pair<uint64_t,uint64_t>> ranges;
    ranges.reserve(tensors.size());
    for (const auto& t : tensors) ranges.emplace_back(t.relOffset,t.relOffset+t.sizeBytes);
    std::sort(ranges.begin(),ranges.end());
    for (size_t i=1;i<ranges.size();++i) {
        if (ranges[i].first < ranges[i-1].second) { err="overlapping tensor payloads"; return false; }
    }
    if (dataStart > metadataBudget) { err="prefix exceeds metadata budget"; return false; }
    prefixBytes = dataStart;
    (void)tensorDirStart;
    return true;
}

// Main entry: physically transform `src` GGUF into `dst` under `profile`.
// Writes to a unique temp file in dst's filesystem, validates, then publishes
// atomically. Never deletes an existing valid dst before publication success.
struct TransformOptions {
    bool overwrite = false;        // permit replacing an existing dst
    bool authorizeRequant = false; // explicit consent for lossy requantization
    // A05: optional per-tensor target-type overrides (tensor name -> GGML type).
    // When present, a validated override replaces the static selectTargetType()
    // choice for that tensor. Overrides are validated (COPY_EXACT, supported
    // general conversion, or authorized lossy requant); precision expansion is
    // rejected unless authorizeRequant is set. Unlisted tensors use the profile.
    std::unordered_map<std::string, uint32_t> typeOverrides;
    // Optional exact tensor-relative reader; caller binds it to the same source identity.
    std::function<bool(const std::string&, uint64_t, uint8_t*, size_t)> tensorReader;
    uint64_t metadataBudget = 64ull*1024*1024;
    uint64_t payloadScratchBudget = 1ull<<20;
    // Optional provider catalog validation; caller must retain immutable provider ownership.
    std::function<bool(const std::string&, const std::vector<SrcTensor>&)> validateProviderCatalog;
};

inline TransformResult writeTransformedTo(const std::string& src, const std::string& dst,
                                          ReapQuant::QuantProfile profile, const TransformOptions& opts) {
    TransformResult R;
    std::vector<SrcTensor> srcT;
    uint64_t align=32, srcDataStart=0, prefix=0;
    std::string err;
    if (!parseSource(src, srcT, srcDataStart, align, err, prefix, opts.metadataBudget)) { R.error = err; return R; }
    if (opts.validateProviderCatalog && (!opts.tensorReader || !opts.validateProviderCatalog(src,srcT))) {
        R.error="provider catalog identity mismatch"; return R;
    }
    R.srcDataStart = srcDataStart; R.prefixBytes = prefix;

    // Pass 1: choose per-tensor target types (policy + validated overrides).
    std::vector<uint32_t> dstTypes(srcT.size());
    for (size_t i = 0; i < srcT.size(); ++i) {
        const auto& t = srcT[i];
        ReapQuant::TensorRole role = ReapQuant::classifyTensorRole(t.name);
        uint32_t want = ReapQuant::selectTargetType(t.type, role, profile);
        // A05: apply a validated per-tensor override if present.
        auto ov = opts.typeOverrides.find(t.name);
        if (ov != opts.typeOverrides.end()) {
            uint32_t ovWant = ov->second;
            bool ok = (ovWant == t.type) || ReapQuant::canEncode(t.type, ovWant);
            if (ok && ovWant != t.type) {
                ReapQuant::ConvClass cc = ReapQuant::classifyConv(t.type, ovWant);
                if (cc == ReapQuant::ConvClass::UNSUPPORTED) ok = false;
                if (cc == ReapQuant::ConvClass::PRECISION_EXPANSION && !opts.authorizeRequant) ok = false;
                if (cc == ReapQuant::ConvClass::LOSSY_REQUANT && !opts.authorizeRequant) ok = false;
                if (ReapQuant::staticSensitivity(role) == ReapQuant::Sensitivity::PROTECTED) ok = false;
            }
            if (!ok) { R.error = "invalid/unsupported override for " + t.name; return R; }
            want = ovWant;
        }
        const auto conversion=ReapQuant::classifyConv(t.type,want);
        if (conversion==ReapQuant::ConvClass::UNSUPPORTED ||
            (!opts.authorizeRequant && (conversion==ReapQuant::ConvClass::LOSSY_REQUANT ||
             conversion==ReapQuant::ConvClass::PRECISION_EXPANSION))) {
            R.error="unauthorized or unsupported profile conversion: "+t.name; return R;
        }
        dstTypes[i] = want;
    }
    // A05: reject overrides that name a tensor not present in the source.
    for (const auto& kv : opts.typeOverrides) {
        bool found = false;
        for (const auto& t : srcT) if (t.name == kv.first) { found = true; break; }
        if (!found) { R.error = "override for unknown tensor: " + kv.first; return R; }
    }
    // A04-01: canonical shared layout (optimizer and writer use the same math).
    LayoutPlan L = planLayout(srcT, dstTypes, srcDataStart, align);
    if (!L.ok) { R.error = L.error; return R; }
    R.totalPhysicalBytes = L.totalPhysicalBytes;
    for (size_t i = 0; i < srcT.size(); ++i) {
        const auto& t = srcT[i];
        TransformRecord rec;
        rec.name = t.name; rec.srcType = t.type; rec.shape = t.shape;
        rec.srcBytes = t.sizeBytes; rec.srcRelOffset = t.relOffset;
        rec.role = ReapQuant::TensorRoleName(ReapQuant::classifyTensorRole(t.name));
        rec.dstType = dstTypes[i];
        rec.dstBytes = L.tensors[i].dstBytes;
        rec.dstRelOffset = L.tensors[i].dstRelOffset;
        rec.op = (rec.dstType == rec.srcType) ? "COPY_EXACT"
               : (rec.srcType == kTypeQ4_K && rec.dstType == kTypeQ2_K) ? "Q4_K_TO_Q2_K"
               : (ReapQuant::isGeneralSrc(rec.srcType) && ReapQuant::isGeneralDst(rec.dstType)) ? "GENERAL_CONVERT"
               : "UNSUPPORTED";
        if (rec.op == "UNSUPPORTED") { R.error = "unsupported conversion for " + t.name; return R; }
        if (rec.dstType != rec.srcType) ++R.transformedTensors; else ++R.copiedTensors;
        R.records.push_back(std::move(rec));
    }
    R.totalTensors = R.records.size();
    R.dstDataStart = srcDataStart; // prefix length unchanged (same counts/names/dims)
    // Mixed precision if we both transformed and copied tensors of differing type.
    R.mixedPrecision = (R.transformedTensors > 0 && R.copiedTensors > 0);

    // Admit the actual planned output size before opening the destination.
    std::error_code capacityError;
    const auto parent = std::filesystem::absolute(std::filesystem::path(dst)).parent_path();
    const auto capacity = std::filesystem::space(parent, capacityError);
    if (capacityError || capacity.available < R.totalPhysicalBytes) {
        R.error = "insufficient or unknown disk capacity for planned output"; return R;
    }
    // Open streams.
    std::ifstream in(src, std::ios::binary);
    if (!in) { R.error = "cannot open source for streaming"; return R; }
    std::ofstream out(dst, std::ios::binary);
    if (!out) { R.error = "cannot open destination: " + dst; return R; }

    // Copy prefix [0, srcDataStart) verbatim (header+metadata+directory+padding).
    in.seekg(0, std::ios::beg);
    std::vector<uint8_t> pfx((size_t)srcDataStart);
    in.read((char*)pfx.data(), (std::streamsize)pfx.size());
    if (in.gcount() != (std::streamsize)pfx.size()) { R.error = "short prefix read"; return R; }
    // Overwrite the tensor directory region with new type+offset values.
    // Directory starts after header+metadata; recompute its start:
    // (prefix length and layout are identical, so directory start is unchanged.)
    // We locate it by re-parsing quickly: directory start = srcDataStart - dirSize - pad.
    // Simpler: rebuild the directory bytes and splice at the known offset.
    // Compute directory start from the records' original layout:
    // Re-parse to get tensorDirStart.
    {
        const auto& b2 = pfx;
        if (b2.size() < 24) { R.error="short metadata prefix"; return R; }
        const uint8_t* q = b2.data(); const uint8_t* e2 = b2.data() + b2.size();
        q += 24; const uint64_t mc = rdU64(b2.data()+16);
        uint64_t ftValueOff = 0; uint32_t ftType = 0; bool ftFound = false;
        for (uint64_t i=0;i<mc;++i){
            if (e2-q < 8) { R.error="short metadata key length"; return R; }
            uint64_t kl=rdU64(q); q+=8;
            if (kl > uint64_t(e2-q) || uint64_t(e2-q)-kl < 4) { R.error="short metadata key/type"; return R; }
            std::string key((const char*)q,(size_t)kl); q+=(size_t)kl;
            uint32_t ty=rdU32(q); q+=4;
            if (key=="general.file_type") { ftValueOff=(uint64_t)(q-b2.data()); ftType=ty; ftFound=true; }
            if (!skipValue(ty,q,e2,0)) { R.error="invalid metadata value"; return R; }
        }
        const uint64_t dirStart = (uint64_t)(q - b2.data());
        // Build new directory.
        std::vector<uint8_t> dir;
        auto appStr=[&](const std::string& s){ uint64_t l=s.size(); uint8_t t[8]; wrU64(t,l); dir.insert(dir.end(),t,t+8); dir.insert(dir.end(),s.begin(),s.end()); };
        for (const auto& rec : R.records) {
            appStr(rec.name);
            uint8_t b4[4]; wrU32(b4,(uint32_t)rec.shape.size()); dir.insert(dir.end(),b4,b4+4);
            for (int64_t d : rec.shape){ uint8_t b8[8]; wrU64(b8,(uint64_t)d); dir.insert(dir.end(),b8,b8+8); }
            wrU32(b4, rec.dstType); dir.insert(dir.end(),b4,b4+4);
            uint8_t b8[8]; wrU64(b8, rec.dstRelOffset); dir.insert(dir.end(),b8,b8+8);
        }
        if (dirStart > pfx.size() || dir.size() > pfx.size()-dirStart) { R.error="directory splice overflow"; return R; }
        std::memcpy(pfx.data()+dirStart, dir.data(), dir.size());
        // U02-B: mixed-precision output has no single standard file_type; use the
        // documented GUESSED convention (1024) so loaders re-derive from tensors.
        if (R.mixedPrecision && ftFound && (ftType==4 || ftType==5) && ftValueOff+4<=pfx.size()) {
            wrU32(pfx.data()+ftValueOff, 1024u);
            R.outputFileType = 1024u;
        }
    }
    out.write((char*)pfx.data(), (std::streamsize)pfx.size());
    if (!out) { R.error = "prefix write failed"; return R; }

    std::vector<uint8_t>().swap(pfx);
    if (!opts.payloadScratchBudget) { R.error="zero payload scratch budget"; return R; }
    // Pass 2: stream tensor payloads (honoring aligned destination offsets).
    in.clear(); in.seekg(0, std::ios::beg);
    uint64_t outPos = R.dstDataStart;
    for (const auto& rec : R.records) {
        // Pad to the planned aligned destination offset (absolute).
        const uint64_t target = R.dstDataStart + rec.dstRelOffset;
        if (target > outPos) {
            const size_t padSize=static_cast<size_t>(std::min<uint64_t>({target-outPos,4096,opts.payloadScratchBudget}));
            std::vector<uint8_t> pad(padSize,0);
            R.peakPayloadScratchBytes=std::max<uint64_t>(R.peakPayloadScratchBytes,padSize);
            for(uint64_t left=target-outPos;left;) {
                auto n=std::min<uint64_t>(left,padSize);
                out.write(reinterpret_cast<const char*>(pad.data()),static_cast<std::streamsize>(n));
                if(!out){R.error="padding write failed";return R;} left-=n;
            }
            outPos = target;
        }
        uint64_t consumed = 0;
        auto readPayload = [&](uint8_t* dstBytes, uint64_t count) -> bool {
            if (!dstBytes || !count || consumed > rec.srcBytes ||
                count > rec.srcBytes - consumed ||
                count > std::numeric_limits<size_t>::max() ||
                count > uint64_t(std::numeric_limits<std::streamsize>::max())) return false;
            if (opts.tensorReader) {
                if (!opts.tensorReader(rec.name, consumed, dstBytes, static_cast<size_t>(count))) return false;
            } else {
                const auto maxOff = uint64_t(std::numeric_limits<std::streamoff>::max());
                if (srcDataStart > maxOff || rec.srcRelOffset > maxOff-srcDataStart ||
                    consumed > maxOff-srcDataStart-rec.srcRelOffset) return false;
                in.clear();
                in.seekg(static_cast<std::streamoff>(srcDataStart+rec.srcRelOffset+consumed));
                if (!in) return false;
                in.read(reinterpret_cast<char*>(dstBytes), static_cast<std::streamsize>(count));
                if (in.gcount() != static_cast<std::streamsize>(count)) return false;
            }
            consumed += count;
            return true;
        };
        if (rec.op == "COPY_EXACT") {
            uint64_t left = rec.srcBytes;
            std::vector<uint8_t> chunk(static_cast<size_t>(std::min<uint64_t>({left,1u<<20,opts.payloadScratchBudget})));
            R.peakPayloadScratchBytes=std::max<uint64_t>(R.peakPayloadScratchBytes,chunk.size());
            while (left) {
                size_t want = (size_t)std::min<uint64_t>(left, chunk.size());
                if (!readPayload(chunk.data(), want)) { R.error = "short tensor read: " + rec.name; return R; }
                out.write((char*)chunk.data(), (std::streamsize)want);
                left -= want;
            }
            outPos += rec.srcBytes;
        } else if (rec.op == "Q4_K_TO_Q2_K") { // per 256-elem block
            const uint64_t contig = (uint64_t)rec.shape[0];
            const uint64_t blocksPerRow = contig / 256;
            uint64_t rows = 1; for (size_t d=1; d<rec.shape.size(); ++d) rows *= (uint64_t)rec.shape[d];
            const uint64_t totalBlocks = blocksPerRow * rows;
            constexpr uint64_t blockScratch=sizeof(ReapQuant::Q4Block)+sizeof(ReapQuant::Q2Block);
            if(blockScratch>opts.payloadScratchBudget){R.error="Q4/Q2 scratch budget insufficient";return R;}
            R.peakPayloadScratchBytes=std::max(R.peakPayloadScratchBytes,blockScratch);
            ReapQuant::Q4Block srcBlk; ReapQuant::Q2Block dstBlk; ReapQuant::Error e;
            for (uint64_t b = 0; b < totalBlocks; ++b) {
                if (!readPayload(srcBlk.data(), ReapQuant::Q4Bytes)) { R.error = "short Q4_K block: " + rec.name; return R; }
                if (!ReapQuant::Convert(srcBlk, dstBlk, e)) { R.error = "encode failed: " + rec.name; return R; }
                out.write((char*)dstBlk.data(), ReapQuant::Q2Bytes);
            }
            outPos += rec.dstBytes;
        } else if (rec.op == "GENERAL_CONVERT") {
            // R05-05B: general native encoder path (F32/F16/BF16/Q4_K -> Q8_0..Q2_K).
            // Bounded streaming: read source in element-bounded chunks, convert via
            // ReapGeneralEncoder, write packed output. Never materializes the whole
            // tensor in f32 (work buffer bounded by workElems).
            size_t sBs=0,sBytes=0,dBs=0,dBytes=0;
            if(!typeGeometry(rec.srcType,sBs,sBytes)||!typeGeometry(rec.dstType,dBs,dBytes)||
               rec.srcBytes%sBytes||rec.dstBytes%dBytes||rec.srcBytes/sBytes>UINT64_MAX/sBs){
                R.error="invalid conversion geometry";return R;
            }
            const uint64_t nElems=rec.srcBytes/sBytes*sBs;
            if(nElems%dBs||nElems/dBs!=rec.dstBytes/dBytes){R.error="conversion element mismatch";return R;}
            const uint64_t unit=std::lcm(sBs,dBs);
            const uint64_t perUnit=unit/sBs*sBytes+unit*sizeof(float)+unit/dBs*dBytes;
            const uint64_t overhead=2*dBytes+4096;
            if(opts.payloadScratchBudget<overhead||!perUnit||
               (opts.payloadScratchBudget-overhead)/perUnit==0){R.error="conversion scratch budget insufficient";return R;}
            const uint64_t chunk=unit*std::min<uint64_t>({std::max<uint64_t>(1,4096/unit),
                (opts.payloadScratchBudget-overhead)/perUnit,nElems/unit});
            if(!chunk){R.error="empty conversion chunk";return R;}
            R.peakPayloadScratchBytes=std::max(R.peakPayloadScratchBytes,chunk/unit*perUnit+overhead);
            std::vector<float> f32(static_cast<size_t>(chunk));
            uint64_t done = 0, outWritten = 0;
            while (done < nElems) {
                uint64_t n = (nElems - done < chunk) ? (nElems - done) : chunk;
                // Read source chunk (packed) into a byte buffer.
                uint64_t srcChunkBytes = n/sBs*sBytes;
                std::vector<uint8_t> sbuf((size_t)srcChunkBytes);
                if (!readPayload(sbuf.data(), srcChunkBytes)) { R.error = "short general-convert source: " + rec.name; return R; }
                // Decode to f32.
                std::string derr;
                if (!ReapQuant::decodeToF32(rec.srcType, sbuf.data(), srcChunkBytes, n, f32.data(), chunk, derr)) {
                    R.error = "general decode failed (" + rec.name + "): " + derr; return R;
                }
                // Encode to dst (bounded temp).
                uint64_t cap = n/dBs*dBytes+overhead;
                std::vector<uint8_t> dbuf((size_t)cap);
                uint64_t w = 0; std::string eerr;
                if (!ReapQuant::encodeFromF32(rec.dstType, f32.data(), n, dbuf.data(), cap, w, eerr)) {
                    R.error = "general encode failed (" + rec.name + "): " + eerr; return R;
                }
                if(w>cap||w!=n/dBs*dBytes||outWritten>rec.dstBytes||w>rec.dstBytes-outWritten){R.error="encoder byte count mismatch";return R;}
                out.write((char*)dbuf.data(), (std::streamsize)w);
                outWritten += w; done += n;
            }
            if (outWritten != rec.dstBytes) { R.error = "general-convert byte mismatch: " + rec.name; return R; }
            outPos += rec.dstBytes;
        }
        if (consumed != rec.srcBytes || !out) { R.error = "payload coverage or write failure: " + rec.name; return R; }
    }
    out.flush(); out.close();
    if (!out) { R.error = "output flush/close failed"; return R; }

    // Actual byte counts.
    { std::ifstream f(src, std::ios::binary|std::ios::ate); R.sourceBytes = (uint64_t)f.tellg(); }
    { std::ifstream f(dst, std::ios::binary|std::ios::ate); R.outputBytes = (uint64_t)f.tellg(); }
    if (R.outputBytes != R.totalPhysicalBytes) { R.error = "physical output size mismatch"; return R; }
    R.success = true;
    R.outputPath = dst;
    return R;
}

// Atomic, transactional wrapper. Writes to a unique temp in dst's filesystem,
// validates structure, then publishes via rename. Never destroys an existing
// valid dst before publication succeeds.
inline TransformResult writeTransformed(const std::string& src, const std::string& dst,
                                        ReapQuant::QuantProfile profile,
                                        const TransformOptions& opts = TransformOptions{}) {
    TransformResult R;
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path sp = fs::absolute(fs::path(src)).lexically_normal();
    const fs::path dp = fs::absolute(fs::path(dst)).lexically_normal();
    R.outputPath = dp.string();
    if (!fs::exists(sp, ec)) { R.error = "source does not exist: " + sp.string(); return R; }
    if (fs::exists(dp, ec) && fs::equivalent(sp, dp, ec)) { R.error = "source and destination alias (same file/hardlink)"; return R; }
    if (fs::exists(dp, ec) && !opts.overwrite) { R.error = "destination exists (use overwrite policy)"; return R; }
    const auto sourceSize=fs::file_size(sp,ec);
    if(ec){R.error="source size unavailable";return R;}
    const auto sourceTime=fs::last_write_time(sp,ec);
    if(ec){R.error="source timestamp unavailable";return R;}
    // Claim a private staging directory using exclusive directory creation.
    static std::atomic<uint64_t> ctr{0};
    fs::path staging;
    for (unsigned attempt=0;attempt<32;++attempt) {
        const auto tick=std::chrono::steady_clock::now().time_since_epoch().count();
        auto candidate=dp.parent_path()/(".reap-stage-"+std::to_string(tick)+"-"+std::to_string(++ctr));
        ec.clear();
        if (fs::create_directory(candidate,ec)) { staging=std::move(candidate); break; }
        if (ec) { R.error="cannot create staging directory: "+ec.message(); return R; }
    }
    if (staging.empty()) { R.error="cannot claim staging directory"; return R; }
    struct StageGuard {
        fs::path path;
        ~StageGuard() { std::error_code ignored; fs::remove(path/"payload.gguf",ignored); fs::remove(path,ignored); }
    } guard{staging};
    const fs::path tmpPath=staging/"payload.gguf";
    std::error_code rmec;
    TransformResult T;
    try { T=writeTransformedTo(sp.string(),tmpPath.string(),profile,opts); }
    catch (const std::exception& e) { R.error=std::string("transform exception: ")+e.what(); return R; }
    catch (...) { R.error="unknown transform exception"; return R; }
    if (!T.success) { R.error=T.error; return R; }
    // Independent structural validation of the temp output.
    {
        std::vector<SrcTensor> vt; uint64_t vds=0, va=0, vp=0; std::string verr;
        if (!parseSource(tmpPath.string(), vt, vds, va, verr, vp, opts.metadataBudget) || vt.size()!=T.totalTensors) {
            fs::remove(tmpPath, rmec); R.error = "temp output structural validation failed: " + verr; return R;
        }
        if(vds!=T.dstDataStart){R.error="staged data start mismatch";return R;}
        for(size_t i=0;i<vt.size();++i){
            const auto& v=vt[i]; const auto& expected=T.records[i];
            if(v.name!=expected.name||v.shape!=expected.shape||v.type!=expected.dstType||
               v.sizeBytes!=expected.dstBytes||v.relOffset!=expected.dstRelOffset){
                R.error="staged descriptor mismatch: "+expected.name;return R;
            }
        }
    }
    const auto finalSize=fs::file_size(sp,ec);
    if(ec||finalSize!=sourceSize){R.error="source size changed during transform";return R;}
    const auto finalTime=fs::last_write_time(sp,ec);
    if(ec||finalTime!=sourceTime){R.error="source timestamp changed during transform";return R;}
    // Publish without moving the existing destination out of the way.
#ifdef _WIN32
    const DWORD flags = MOVEFILE_WRITE_THROUGH |
        (opts.overwrite ? MOVEFILE_REPLACE_EXISTING : 0);
    if (!::MoveFileExW(tmpPath.c_str(), dp.c_str(), flags)) {
        R.error = "publication failed: " + std::to_string(::GetLastError()); return R;
    }
#else
    if (opts.overwrite) fs::rename(tmpPath, dp, ec);
    else fs::create_hard_link(tmpPath, dp, ec);
    if (ec) { R.error = "publication failed: " + ec.message(); return R; }
#endif
    T.outputPath = dp.string();
    return T;
}

}} // namespace Deep2::ReapTransform