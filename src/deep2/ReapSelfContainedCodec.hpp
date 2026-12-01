// ============================================================================
// ReapSelfContainedCodec.hpp — Self-contained reconstructive block codec.
//
// Extends the external ROM layer (VirtualTensorDesc / ResolveQuantBlockRange)
// with INTERNAL reconstruction records so a package can rebuild trained weight
// blocks on demand WITHOUT the original GGUF after compilation.
//
// This is the first functional exact codec: RAW, ZERO, CONSTANT, REPEAT and
// DICTIONARY are implemented (all byte-exact).  DELTA/BITPACK/ENTROPY are
// reserved opcodes for later reversible codecs and are NOT silently treated as
// exact here.  Bounded buffers only: one block at a time, no full-model
// materialization.  Records are serialized explicitly (little-endian, no
// native struct padding) for portability.
// ============================================================================
#pragma once
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include <list>
#include <unordered_map>
#include <unordered_set>
#include <mutex>
#include <condition_variable>
#include <memory>
#include <queue>
#include <functional>
#include <thread>
#include <cstdlib>
#include <string>
#include <unordered_map>
#include <algorithm>

namespace Deep2 {
namespace ReapSelf {

enum class Enc : uint8_t {
    Raw = 0x00,
    Zero = 0x01,
    Constant = 0x02,
    Repeat = 0x03,
    Dictionary = 0x04,
    Delta = 0x05,     // reserved (reversible residual) — not yet selected
    Bitpack = 0x06,   // reserved
    Entropy = 0x07,   // reserved
    Rle = 0x08,       // PackBits-style literal/run stream; selected only when smaller
    Lz = 0x09,        // bounded 64 KiB-window match stream; selected only when smaller
};

struct BlockRec {
    uint64_t logicalOffset = 0;
    uint64_t payloadOffset = 0;
    uint32_t decodedBytes = 0;
    uint32_t encodedBytes = 0;
    uint32_t ref = 0;
    Enc enc = Enc::Raw;
};

inline uint64_t BlockHash(const uint8_t* p, size_t n) noexcept {
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 1099511628211ull; }
    return h;
}

// Encode a bounded byte stream using PackBits-style tokens.  Literal tokens
// carry 1..128 bytes; run tokens carry 3..130 copies of one byte.  The format
// is deliberately self-delimiting and has no model-global state, so a block
// can still be decoded independently.  Returning false means the encoded
// representation is not smaller and the caller must retain the raw block.
inline bool EncodeRle(const uint8_t* data, uint32_t n, std::vector<uint8_t>& encoded) {
    encoded.clear();
    if (!data || n < 3) return false;
    encoded.reserve(n);
    uint32_t i = 0;
    while (i < n) {
        uint32_t run = 1;
        while (i + run < n && run < 130 && data[i + run] == data[i]) ++run;
        if (run >= 3) {
            encoded.push_back(static_cast<uint8_t>(0x80u | (run - 3u)));
            encoded.push_back(data[i]);
            i += run;
            continue;
        }
        const uint32_t literalStart = i++;
        while (i < n && i - literalStart < 128) {
            run = 1;
            while (i + run < n && run < 130 && data[i + run] == data[i]) ++run;
            if (run >= 3) break;
            ++i;
        }
        const uint32_t literalBytes = i - literalStart;
        encoded.push_back(static_cast<uint8_t>(literalBytes - 1u));
        encoded.insert(encoded.end(), data + literalStart, data + i);
    }
    if (encoded.size() >= n) { encoded.clear(); return false; }
    return true;
}

inline bool DecodeRle(const uint8_t* encoded, uint32_t encodedBytes,
                     uint8_t* out, uint32_t decodedBytes) {
    if ((!encoded && encodedBytes) || (!out && decodedBytes)) return false;
    uint32_t in = 0, at = 0;
    while (at < decodedBytes) {
        if (in >= encodedBytes) return false;
        const uint8_t token = encoded[in++];
        if (token & 0x80u) {
            const uint32_t count = static_cast<uint32_t>(token & 0x7fu) + 3u;
            if (in >= encodedBytes || count > decodedBytes - at) return false;
            std::memset(out + at, encoded[in++], count);
            at += count;
        } else {
            const uint32_t count = static_cast<uint32_t>(token & 0x7fu) + 1u;
            if (count > decodedBytes - at || count > encodedBytes - in) return false;
            std::memcpy(out + at, encoded + in, count);
            in += count;
            at += count;
        }
    }
    return at == decodedBytes && in == encodedBytes;
}

// A deliberately small LZ stream for independently addressable blocks.  A
// literal token is 0..127 plus one literal byte count; a match token is 0x80
// plus (length-3), followed by a little-endian 16-bit backwards distance.
// The encoder keeps one position per four-byte hash, bounded to 256 KiB of
// state, and caps matches at 130 bytes so decode work remains predictable.
inline bool EncodeLz(const uint8_t* data, uint32_t n, std::vector<uint8_t>& encoded) {
    encoded.clear();
    if (!data || n < 8) return false;
    std::vector<int32_t> last(65536, -1);
    auto keyAt = [&](uint32_t p) -> uint32_t {
        uint32_t v = uint32_t(data[p]) | (uint32_t(data[p + 1]) << 8) |
                     (uint32_t(data[p + 2]) << 16) | (uint32_t(data[p + 3]) << 24);
        v ^= v >> 16; v *= 0x7feb352du; v ^= v >> 15;
        return v & 65535u;
    };
    auto emitLiteral = [&](uint32_t begin, uint32_t count) {
        while (count) {
            const uint32_t part = (std::min)(count, 128u);
            encoded.push_back(static_cast<uint8_t>(part - 1u));
            encoded.insert(encoded.end(), data + begin, data + begin + part);
            begin += part; count -= part;
        }
    };
    uint32_t pos = 0, literalStart = 0;
    while (pos + 3 < n) {
        const uint32_t key = keyAt(pos);
        const int32_t previous = last[key];
        last[key] = static_cast<int32_t>(pos);
        if (previous >= 0 && pos - static_cast<uint32_t>(previous) <= 65535u &&
            std::memcmp(data + previous, data + pos, 4) == 0) {
            const uint32_t distance = pos - static_cast<uint32_t>(previous);
            uint32_t length = 4;
            while (length < 130 && pos + length < n &&
                   data[previous + (length % distance)] == data[pos + length]) ++length;
            if (length >= 4) {
                emitLiteral(literalStart, pos - literalStart);
                encoded.push_back(static_cast<uint8_t>(0x80u | (length - 3u)));
                encoded.push_back(static_cast<uint8_t>(distance));
                encoded.push_back(static_cast<uint8_t>(distance >> 8));
                pos += length;
                literalStart = pos;
                continue;
            }
        }
        ++pos;
    }
    emitLiteral(literalStart, n - literalStart);
    if (encoded.size() >= n) { encoded.clear(); return false; }
    return true;
}

inline bool DecodeLz(const uint8_t* encoded, uint32_t encodedBytes,
                    uint8_t* out, uint32_t decodedBytes) {
    if ((!encoded && encodedBytes) || (!out && decodedBytes)) return false;
    uint32_t in = 0, at = 0;
    while (at < decodedBytes) {
        if (in >= encodedBytes) return false;
        const uint8_t token = encoded[in++];
        if ((token & 0x80u) == 0) {
            const uint32_t count = static_cast<uint32_t>(token) + 1u;
            if (count > decodedBytes - at || count > encodedBytes - in) return false;
            std::memcpy(out + at, encoded + in, count);
            in += count; at += count;
        } else {
            const uint32_t count = static_cast<uint32_t>(token & 0x7fu) + 3u;
            if (in + 2 > encodedBytes) return false;
            const uint32_t distance = uint32_t(encoded[in]) | (uint32_t(encoded[in + 1]) << 8);
            in += 2;
            if (distance == 0 || distance > at || count > decodedBytes - at) return false;
            for (uint32_t i = 0; i < count; ++i) out[at + i] = out[at - distance + i];
            at += count;
        }
    }
    return at == decodedBytes && in == encodedBytes;
}

// Order-0 adaptive range coder (byte-exact, self-contained per block).  The
// model is deterministic (starts at freq=1 for all 256 symbols, +32 per use,
// rescale by halving when total exceeds 1<<24), so encoder and decoder stay in
// lockstep without stored tables.  A 64-bit low with top-byte emission keeps
// carry contained; callers MUST roundtrip-verify entropy output before use (the
// encoder does), so an imperfect coder can never silently corrupt a block.
// Order-0 adaptive CARRY-AWARE range coder.  Matched contract:
//   encoder: uint64 low, uint32 range (init UINT32_MAX), delayed-byte carry via
//            cache/cacheSize, normalize while range<2^24, five ShiftLow finalize.
//   decoder: uint32 code window, five-byte init, identical subdivision/renorm.
// Deterministic adaptive model (freq=1, +32/use, halve when total>2^24).  The
// caller still roundtrip-verifies, so any residual defect falls back to RAW.
inline void EncodeEntropy(const uint8_t* data, uint32_t n, std::vector<uint8_t>& out) {
    out.clear();
    if (!data || n == 0) return;
    uint32_t freq[256]; for (int i = 0; i < 256; ++i) freq[i] = 1;
    uint32_t total = 256;
    uint64_t low = 0; uint32_t range = 0xFFFFFFFFu;
    uint8_t cache = 0; uint64_t cacheSize = 1;
    const auto shiftLow = [&]() {
        const uint32_t low32 = static_cast<uint32_t>(low);
        const uint32_t carry = static_cast<uint32_t>(low >> 32);
        if ((low32 & 0xFF000000u) != 0xFF000000u || carry != 0) {
            uint8_t pending = cache;
            do { out.push_back(static_cast<uint8_t>(pending + carry)); pending = 0xFFu; }
            while (--cacheSize != 0);
            cache = static_cast<uint8_t>(low32 >> 24);
        }
        ++cacheSize;
        low = static_cast<uint32_t>(low32 << 8);
    };
    out.reserve(n / 2 + 16);
    for (uint32_t i = 0; i < n; ++i) {
        const uint8_t sym = data[i];
        uint32_t cum = 0; for (int j = 0; j < sym; ++j) cum += freq[j];
        range /= total;
        low += static_cast<uint64_t>(cum) * range;
        range *= freq[sym];
        freq[sym] += 32; total += 32;
        if (total > (1u << 24)) { total = 0; for (int j = 0; j < 256; ++j) { freq[j] = (freq[j] + 1) >> 1; total += freq[j]; } }
        while (range < (1u << 24)) { if (range == 0) { out.clear(); return; } range <<= 8; shiftLow(); }
    }
    for (int k = 0; k < 5; ++k) shiftLow();
}

inline bool DecodeEntropy(const uint8_t* enc, uint32_t encBytes, uint8_t* out, uint32_t decodedBytes) {
    if ((!enc && encBytes) || (!out && decodedBytes)) return false;
    if (encBytes == 0 && decodedBytes > 0) return false; // empty encoding cannot reconstruct a non-empty block
    uint32_t freq[256]; for (int i = 0; i < 256; ++i) freq[i] = 1;
    uint32_t total = 256;
    uint32_t range = 0xFFFFFFFFu;
    uint32_t code = 0;
    uint32_t in = 0;
    const auto nextByte = [&]() -> uint8_t { return in < encBytes ? enc[in++] : 0; };
    // Fenwick tree over freq (1-indexed) for O(log 256) prefix search, replacing
    // the O(sym) linear scan. Arithmetic is identical (same freq/total/rescale).
    uint32_t bit[257]; for (int i = 0; i <= 256; ++i) bit[i] = 0;
    for (int i = 0; i < 256; ++i) bit[i + 1] = 1;
    for (int i = 1; i <= 256; ++i) { int j = i + (i & -i); if (j <= 256) bit[j] += bit[i]; }
    const auto bitUpdate = [&](int idx, uint32_t delta) { for (int i = idx + 1; i <= 256; i += i & -i) bit[i] += delta; };
    const auto bitFind = [&](uint32_t v, uint32_t& sumOut) -> int {
        int idx = 0; uint32_t sum = 0;
        for (int step = 256; step > 0; step >>= 1)
            if (idx + step <= 256 && sum + bit[idx + step] <= v) { idx += step; sum += bit[idx]; }
        sumOut = sum;  // prefix(idx) computed in the same pass (no second query)
        return idx;    // largest idx with prefix(idx) <= v  ==  symbol
    };
    for (int k = 0; k < 5; ++k) code = (code << 8) | nextByte();
    for (uint32_t i = 0; i < decodedBytes; ++i) {
        range /= total;
        const uint32_t v = code / range;
        uint32_t c = 0;
        int sym = bitFind(v, c);
        if (sym > 255) { sym = 255; c = 0; for (int x = sym; x > 0; x -= x & -x) c += bit[x]; }
        code -= static_cast<uint32_t>(c * range);
        range *= freq[sym];
        freq[sym] += 32; total += 32; bitUpdate(sym, 32);
        if (total > (1u << 24)) {
            total = 0;
            for (int j = 0; j <= 256; ++j) bit[j] = 0;
            for (int j = 0; j < 256; ++j) { freq[j] = (freq[j] + 1) >> 1; total += freq[j]; bit[j + 1] = freq[j]; }
            for (int j = 1; j <= 256; ++j) { int k = j + (j & -j); if (k <= 256) bit[k] += bit[j]; }
        }
        while (range < (1u << 24)) { if (range == 0 || in >= encBytes) return false; range <<= 8; code = (code << 8) | nextByte(); }
        out[i] = static_cast<uint8_t>(sym);
    }
    return true;
}
// Bounded encoder: one block at a time; payload grows only by what is needed.
struct Encoder {
    std::vector<uint8_t> payload;
    std::vector<BlockRec> records;
    std::unordered_map<uint64_t, uint32_t> dict; // block hash -> ref record id
    uint64_t logical = 0;

    void reset() { payload.clear(); records.clear(); dict.clear(); logical = 0; }

    void encodeBlock(const uint8_t* data, uint32_t n) {
        BlockRec r;
        r.logicalOffset = logical;
        r.decodedBytes = n;
        if (n == 0) { r.enc = Enc::Zero; records.push_back(r); return; }

        bool allZero = true;
        for (uint32_t i = 0; i < n; ++i) if (data[i]) { allZero = false; break; }
        if (allZero) {
            r.enc = Enc::Zero; r.encodedBytes = 0;
            records.push_back(r); logical += n; return;
        }
        bool constant = true;
        for (uint32_t i = 1; i < n; ++i) if (data[i] != data[0]) { constant = false; break; }
        if (constant) {
            r.enc = Enc::Constant; r.payloadOffset = payload.size();
            payload.push_back(data[0]); r.encodedBytes = 1;
            records.push_back(r); logical += n; return;
        }
        // REPEAT: block is an integer number of copies of a shorter period.
        bool repeated = false;
        for (uint32_t p = 1; p * 2 <= n; ++p) {
            if (n % p) continue;
            bool ok = true;
            for (uint32_t i = p; i < n; ++i) if (data[i] != data[i % p]) { ok = false; break; }
            if (ok) {
                r.enc = Enc::Repeat; r.payloadOffset = payload.size();
                payload.insert(payload.end(), data, data + p);
                r.encodedBytes = p; r.ref = p; // ref carries the period
                records.push_back(r); logical += n; repeated = true; break;
            }
        }
        if (repeated) return;
        // BITPACK / DELTA: reversible residual packing with minimal bit width.
        // The encoder picks the smallest of plain bitpack and delta+bitpack.
        {
            std::vector<uint8_t> bestPacked;
            uint32_t bestBits = 0;
            bool bestDelta = false;
            const auto tryPack = [&](bool delta) {
                uint8_t maxv = 0;
                if (delta) {
                    for (uint32_t i = 1; i < n; ++i) {
                        const uint8_t d = static_cast<uint8_t>(data[i] - data[i - 1]);
                        if (d > maxv) maxv = d;
                    }
                } else {
                    for (uint32_t i = 0; i < n; ++i) if (data[i] > maxv) maxv = data[i];
                }
                uint32_t bits = 0;
                while (bits < 8 && ((1u << bits) <= maxv)) ++bits;
                if (bits == 0 || bits >= 8) return;
                const uint64_t count = delta ? static_cast<uint64_t>(n - 1) : n;
                const uint64_t packedBytes = (count * bits + 7) / 8 + (delta ? 1 : 0);
                if (packedBytes >= n) return;
                std::vector<uint8_t> packed;
                packed.reserve(static_cast<size_t>(packedBytes));
                if (delta) packed.push_back(data[0]);
                // MSB-first accumulator packing (mirror of the decoder below).
                uint64_t acc = 0; int nacc = 0;
                const auto put = [&](uint8_t val) {
                    acc = (acc << bits) | (val & ((1u << bits) - 1u)); nacc += bits;
                    while (nacc >= 8) { nacc -= 8; packed.push_back(static_cast<uint8_t>((acc >> nacc) & 0xFFu)); }
                };
                for (uint32_t i = delta ? 1u : 0u; i < n; ++i)
                    put(delta ? static_cast<uint8_t>(data[i] - data[i - 1]) : data[i]);
                if (nacc > 0) packed.push_back(static_cast<uint8_t>((acc << (8 - nacc)) & 0xFFu));
                if (bestPacked.empty() || packed.size() < bestPacked.size()) {
                    bestPacked.swap(packed);
                    bestBits = bits;
                    bestDelta = delta;
                }
            };
            tryPack(false);
            tryPack(true);
            if (!bestPacked.empty() && bestPacked.size() < n) {
                r.enc = bestDelta ? Enc::Delta : Enc::Bitpack;
                r.ref = bestBits;
                r.payloadOffset = payload.size();
                payload.insert(payload.end(), bestPacked.begin(), bestPacked.end());
                r.encodedBytes = static_cast<uint32_t>(bestPacked.size());
                records.push_back(r);
                logical += n;
                return;
            }
        }
        std::vector<uint8_t> compressed;
        bool useLz = EncodeLz(data, n, compressed);
        std::vector<uint8_t> rle;
        if (EncodeRle(data, n, rle) && (!useLz || rle.size() < compressed.size())) {
            compressed.swap(rle); useLz = false;
        }
        if (useLz || !compressed.empty()) {
            r.enc = useLz ? Enc::Lz : Enc::Rle; r.payloadOffset = payload.size();
            payload.insert(payload.end(), compressed.begin(), compressed.end());
            r.encodedBytes = static_cast<uint32_t>(compressed.size());
            records.push_back(r); logical += n; return;
        }
        // ENTROPY: order-0 adaptive range coder.  Selected only when smaller
        // than raw AND a full roundtrip reproduces the original bytes exactly,
        // so a coder defect can never silently corrupt a block (falls back).
        {
            std::vector<uint8_t> ent;
            EncodeEntropy(data, n, ent);
            if (!ent.empty() && ent.size() < n) {
                std::vector<uint8_t> check(n);
                if (DecodeEntropy(ent.data(), static_cast<uint32_t>(ent.size()),
                                  check.data(), n) &&
                    std::memcmp(check.data(), data, n) == 0) {
                    r.enc = Enc::Entropy; r.payloadOffset = payload.size();
                    payload.insert(payload.end(), ent.begin(), ent.end());
                    r.encodedBytes = static_cast<uint32_t>(ent.size());
                    records.push_back(r); logical += n; return;
                }
            }
        }
        // DICTIONARY: exact match of a previously seen, RAW-registered block.
        const uint64_t h = BlockHash(data, n);
        auto it = dict.find(h);
        if (it != dict.end()) {
            r.enc = Enc::Dictionary; r.ref = it->second; r.encodedBytes = 0;
            records.push_back(r); logical += n; return;
        }
        // RAW fallback (incompressible) + register in dictionary.
        r.enc = Enc::Raw; r.payloadOffset = payload.size();
        payload.insert(payload.end(), data, data + n); r.encodedBytes = n;
        dict.emplace(h, static_cast<uint32_t>(records.size()));
        records.push_back(r); logical += n;
    }
};

// Test-only direct encoder invocation (RC03A).  Produces a single-block Encoder
// whose record uses EXACTLY the requested encoding, bypassing automatic
// selection.  The caller supplies input compatible with the encoding (e.g. all
// zeros for Zero, a clean period for Repeat).  Returns false if the input cannot
// be represented by the requested encoding.  Production selection is unchanged.
inline bool EncodeForced(Enc e, const uint8_t* data, uint32_t n, Encoder& out) {
    out.reset();
    if (n == 0 && e != Enc::Zero) return false;
    BlockRec r; r.logicalOffset = 0; r.decodedBytes = n; r.payloadOffset = out.payload.size();
    switch (e) {
    case Enc::Zero:
        for (uint32_t i = 0; i < n; ++i) if (data[i]) return false;
        r.enc = Enc::Zero; r.encodedBytes = 0; break;
    case Enc::Constant:
        for (uint32_t i = 1; i < n; ++i) if (data[i] != data[0]) return false;
        out.payload.push_back(data[0]); r.enc = Enc::Constant; r.encodedBytes = 1; break;
    case Enc::Repeat: {
        uint32_t p = 0;
        for (uint32_t cand = 1; cand * 2 <= n; ++cand) {
            if (n % cand) continue;
            bool ok = true;
            for (uint32_t i = cand; i < n; ++i) if (data[i] != data[i % cand]) { ok = false; break; }
            if (ok) { p = cand; break; }
        }
        if (!p) return false;
        out.payload.insert(out.payload.end(), data, data + p);
        r.enc = Enc::Repeat; r.encodedBytes = p; r.ref = p; break;
    }
    case Enc::Raw:
        out.payload.insert(out.payload.end(), data, data + n);
        r.enc = Enc::Raw; r.encodedBytes = n; break;
    case Enc::Rle:
        if (!EncodeRle(data, n, out.payload)) return false;
        r.enc = Enc::Rle; r.encodedBytes = static_cast<uint32_t>(out.payload.size()); break;
    case Enc::Lz:
        if (!EncodeLz(data, n, out.payload)) return false;
        r.enc = Enc::Lz; r.encodedBytes = static_cast<uint32_t>(out.payload.size()); break;
    case Enc::Entropy:
        EncodeEntropy(data, n, out.payload);
        if (out.payload.empty()) return false;
        r.enc = Enc::Entropy; r.encodedBytes = static_cast<uint32_t>(out.payload.size()); break;
    case Enc::Bitpack:
    case Enc::Delta: {
        const bool delta = (e == Enc::Delta);
        uint8_t maxv = 0;
        if (delta) { for (uint32_t i = 1; i < n; ++i) { uint8_t d = static_cast<uint8_t>(data[i]-data[i-1]); if (d>maxv) maxv=d; } }
        else { for (uint32_t i = 0; i < n; ++i) if (data[i]>maxv) maxv=data[i]; }
        uint32_t bits = 0; while (bits < 8 && ((1u<<bits) <= maxv)) ++bits;
        if (bits == 0 || bits >= 8) return false;
        if (delta) out.payload.push_back(data[0]);
        uint64_t acc = 0; int nacc = 0;
        const auto put = [&](uint8_t val) {
            acc = (acc << bits) | (val & ((1u<<bits)-1u)); nacc += bits;
            while (nacc >= 8) { nacc -= 8; out.payload.push_back(static_cast<uint8_t>((acc>>nacc)&0xFFu)); }
        };
        for (uint32_t i = delta?1:0; i < n; ++i) put(delta ? static_cast<uint8_t>(data[i]-data[i-1]) : data[i]);
        if (nacc > 0) out.payload.push_back(static_cast<uint8_t>((acc<<(8-nacc))&0xFFu));
        r.enc = e; r.ref = bits; r.encodedBytes = static_cast<uint32_t>(out.payload.size() - r.payloadOffset); break;
    }
    case Enc::Dictionary:
        // Requires a previously registered identical Raw block; handled by the
        // two-pass dictionary test, not single-block forced encoding.
        return false;
    default:
        return false;
    }
    out.records.push_back(r);
    return true;
}

// Bounded decoder: reconstructs one block on demand.  No full tensor/model.
struct Decoder {
    const std::vector<uint8_t>& payload;
    const std::vector<BlockRec>& records;
    Decoder(const std::vector<uint8_t>& p, const std::vector<BlockRec>& r)
        : payload(p), records(r) {}

    bool resolve(uint32_t idx, std::vector<uint8_t>& out) const {
        if (idx >= records.size()) return false;
        const BlockRec& r = records[idx];
        if (r.decodedBytes > (uint64_t)1 << 32) return false;
        out.resize(r.decodedBytes);
        switch (r.enc) {
        case Enc::Zero:
            std::memset(out.data(), 0, out.size()); return true;
        case Enc::Constant:
            if (r.payloadOffset + 1 > payload.size()) return false;
            std::memset(out.data(), payload[r.payloadOffset], out.size()); return true;
        case Enc::Repeat: {
            const uint32_t p = r.ref;
            if (p == 0 || p > r.decodedBytes || r.payloadOffset + p > payload.size()) return false;
            for (uint32_t i = 0; i < r.decodedBytes; ++i)
                out[i] = payload[r.payloadOffset + (i % p)];
            return true;
        }
        case Enc::Raw:
            if (r.payloadOffset + r.encodedBytes > payload.size()) return false;
            std::memcpy(out.data(), payload.data() + r.payloadOffset, r.encodedBytes); return true;
        case Enc::Rle:
            if (r.payloadOffset + r.encodedBytes > payload.size()) return false;
            return DecodeRle(payload.data() + r.payloadOffset, r.encodedBytes,
                             out.data(), r.decodedBytes);
        case Enc::Lz:
            if (r.payloadOffset + r.encodedBytes > payload.size()) return false;
            return DecodeLz(payload.data() + r.payloadOffset, r.encodedBytes,
                            out.data(), r.decodedBytes);
        case Enc::Dictionary: {
            std::vector<uint8_t> base;
            if (!resolve(r.ref, base) || base.size() != out.size()) return false;
            std::memcpy(out.data(), base.data(), out.size()); return true;
        }
        case Enc::Entropy:
            if (r.payloadOffset + r.encodedBytes > payload.size()) return false;
            return DecodeEntropy(payload.data() + r.payloadOffset, r.encodedBytes,
                                 out.data(), r.decodedBytes);
        case Enc::Bitpack:
        case Enc::Delta: {
            const uint32_t bits = r.ref;
            if (bits == 0 || bits > 8 || r.payloadOffset + r.encodedBytes > payload.size()) return false;
            const bool delta = (r.enc == Enc::Delta);
            const uint64_t count = delta ? static_cast<uint64_t>(r.decodedBytes - 1) : r.decodedBytes;
            const uint64_t need = (count * bits + 7) / 8 + (delta ? 1 : 0);
            if (need != r.encodedBytes) return false;
            // MSB-first accumulator decode (mirror of the encoder above).
            uint64_t acc = 0; int nacc = 0; size_t inByte = delta ? 1 : 0;
            const auto next = [&]() -> uint8_t {
                while (nacc < (int)bits) { acc = (acc << 8) | payload[r.payloadOffset + inByte++]; nacc += 8; }
                nacc -= bits;
                return static_cast<uint8_t>((acc >> nacc) & ((1u << bits) - 1u));
            };
            if (delta) {
                if (r.decodedBytes == 0) return true;
                out[0] = payload[r.payloadOffset];
                for (uint32_t i = 1; i < r.decodedBytes; ++i)
                    out[i] = static_cast<uint8_t>(out[i - 1] + next());
            } else {
                for (uint32_t i = 0; i < r.decodedBytes; ++i) out[i] = next();
            }
            return true;
        }
        default:
            return false; // Entropy not yet implemented — fail closed
        }
    }
};

// ---- Explicit little-endian container serialization (no struct padding) ----
inline void PutU32(std::vector<uint8_t>& b, uint32_t v) {
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
inline void PutU64(std::vector<uint8_t>& b, uint64_t v) {
    for (int i = 0; i < 8; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
inline bool GetU32(const std::vector<uint8_t>& b, size_t& o, uint32_t& v) {
    if (o + 4 > b.size()) return false; v = 0;
    for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(b[o + i]) << (8 * i);
    o += 4; return true;
}
inline bool GetU64(const std::vector<uint8_t>& b, size_t& o, uint64_t& v) {
    if (o + 8 > b.size()) return false; v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(b[o + i]) << (8 * i);
    o += 8; return true;
}

struct Container {
    std::vector<uint8_t> bytes;
    std::vector<BlockRec> records;
    std::vector<uint8_t> payload;

    void build(const Encoder& e) {
        records = e.records; payload = e.payload;
        bytes.clear();
        const char magic[8] = { 'R','E','A','P','S','E','L','F' };
        bytes.insert(bytes.end(), magic, magic + 8);
        PutU32(bytes, 2); // version 2: MSB-first BITPACK/DELTA + carry-aware ENTROPY (RC03B)
        PutU32(bytes, static_cast<uint32_t>(records.size()));
        PutU64(bytes, payload.size());
        for (const auto& r : records) {
            PutU64(bytes, r.logicalOffset);
            PutU64(bytes, r.payloadOffset);
            PutU32(bytes, r.decodedBytes);
            PutU32(bytes, r.encodedBytes);
            PutU32(bytes, r.ref);
            bytes.push_back(static_cast<uint8_t>(r.enc));
        }
        bytes.insert(bytes.end(), payload.begin(), payload.end());
    }
    bool parse() {
        records.clear(); payload.clear();
        const char magic[8] = { 'R','E','A','P','S','E','L','F' };
        if (bytes.size() < 8) return false;
        for (int i = 0; i < 8; ++i) if (bytes[i] != magic[i]) return false;
        size_t o = 8; uint32_t ver = 0, n = 0; uint64_t psz = 0;
        if (!GetU32(bytes, o, ver) || ver != 2) return false; // RC03B: reject legacy v1 (LSB BITPACK/DELTA) explicitly
        if (!GetU32(bytes, o, n)) return false;
        if (!GetU64(bytes, o, psz)) return false;
        records.resize(n);
        for (uint32_t i = 0; i < n; ++i) {
            BlockRec r;
            if (!GetU64(bytes, o, r.logicalOffset) || !GetU64(bytes, o, r.payloadOffset) ||
                !GetU32(bytes, o, r.decodedBytes) || !GetU32(bytes, o, r.encodedBytes) ||
                !GetU32(bytes, o, r.ref) || o >= bytes.size()) return false;
            r.enc = static_cast<Enc>(bytes[o++]);
            records[i] = r;
        }
        if (o + psz > bytes.size()) return false;
        payload.assign(bytes.begin() + o, bytes.begin() + o + psz);
        return true;
    }
};

// ============================================================================
// Disk-backed streaming codec (bounded memory, append-only, footer index).
//
// Layout (two files, no model-sized RAM, no full-payload copy at finalize):
//   <base>.idx : [magic8][version u32][records: recordCount * 32B][footer24]
//   <base>.bin : [payload bytes]
// Record (32B, explicit LE): logicalOff u64, payloadOff u64 (relative to .bin),
//   decodedBytes u32, encodedBytes u32, ref u32, enc u8, pad3.
// Footer (24B): recordCount u64, payloadBytes u64, binSize u64.
// Working memory is bounded by the streaming buffer + a capped dictionary cache;
// it does not grow with model size.
// ============================================================================
#include <cstdio>

inline bool WU32(FILE* f, uint32_t v) { for (int i=0;i<4;++i){ uint8_t b=(uint8_t)(v>>(8*i)); if(std::fwrite(&b,1,1,f)!=1) return false; } return true; }
inline bool WU64(FILE* f, uint64_t v) { for (int i=0;i<8;++i){ uint8_t b=(uint8_t)(v>>(8*i)); if(std::fwrite(&b,1,1,f)!=1) return false; } return true; }
inline bool RU32(FILE* f, uint32_t& v) { v=0; for (int i=0;i<4;++i){ uint8_t b; if(std::fread(&b,1,1,f)!=1) return false; v|=(uint32_t)b<<(8*i);} return true; }
inline bool RU64(FILE* f, uint64_t& v) { v=0; for (int i=0;i<8;++i){ uint8_t b; if(std::fread(&b,1,1,f)!=1) return false; v|=(uint64_t)b<<(8*i);} return true; }

struct StreamingEncoder {
    FILE* idx = nullptr;
    FILE* bin = nullptr;
    uint64_t logical = 0, payloadBytes = 0, recordCount = 0;
    std::unordered_map<uint64_t, uint32_t> dict;
    size_t dictCap = 8192; // bounded cache; overflow falls back to RAW (correctness unaffected)
    bool ok = true;

    bool open(const std::string& base) {
        idx = std::fopen((base + ".idx").c_str(), "wb+");
        bin = std::fopen((base + ".bin").c_str(), "wb+");
        if (!idx || !bin) { ok = false; return false; }
        const char m[8] = {'R','E','A','P','S','E','L','F'};
        if (std::fwrite(m,1,8,idx)!=8) { ok=false; return false; }
        if (!WU32(idx,2)) { ok=false; return false; } // version 2 (RC03B)
        return true;
    }
    void encodeBlock(const uint8_t* data, uint32_t n) {
        if (!ok) return;
        // Delegate to the canonical verified block codec (single source of truth).
        // A fresh Encoder per block keeps memory bounded and avoids cross-block
        // dictionary state; all ten encodings except Dictionary are produced by
        // the same arithmetic that passes the 1098/1098 in-memory self-test.
        Encoder e;
        e.encodeBlock(data, n);
        if (e.records.empty()) return;
        const BlockRec& r = e.records[0];
        const uint64_t payloadOff = payloadBytes;
        if (r.encodedBytes &&
            std::fwrite(e.payload.data() + r.payloadOffset, 1, r.encodedBytes, bin) != r.encodedBytes) { ok = false; return; }
        payloadBytes += r.encodedBytes;
        if(!WU64(idx,logical)||!WU64(idx,payloadOff)||!WU32(idx,n)||!WU32(idx,r.encodedBytes)||!WU32(idx,r.ref)) { ok=false; return; }
        uint8_t eb=(uint8_t)r.enc; if(std::fwrite(&eb,1,1,idx)!=1){ok=false;return;}
        uint8_t pad[3]={0,0,0}; if(std::fwrite(pad,1,3,idx)!=3){ok=false;return;}
        logical += n; ++recordCount;
    }
    bool finalize() {
        if(!ok) return false;
        uint64_t binSize = payloadBytes;
        if(!WU64(idx,recordCount)||!WU64(idx,payloadBytes)||!WU64(idx,binSize)) return false;
        if(std::fclose(idx)!=0) return false; idx=nullptr;
        if(std::fclose(bin)!=0) return false; bin=nullptr;
        return true;
    }
};

struct StreamingDecoder {
    FILE* idx = nullptr;
    FILE* bin = nullptr;
    uint64_t recordCount = 0, payloadBytes = 0, binSize = 0;
    bool ok = true;

    bool open(const std::string& base) {
        idx = std::fopen((base + ".idx").c_str(), "rb");
        bin = std::fopen((base + ".bin").c_str(), "rb");
        if(!idx||!bin){ok=false;return false;}
        if(std::fseek(idx,-24,SEEK_END)!=0){ok=false;return false;}
        if(!RU64(idx,recordCount)||!RU64(idx,payloadBytes)||!RU64(idx,binSize)){ok=false;return false;}
        return true;
    }
    bool readRecord(uint64_t i, uint64_t& logicalOff, uint64_t& payloadOff,
                    uint32_t& decoded, uint32_t& encBytes, uint32_t& ref, Enc& e) const {
        if(i>=recordCount) return false;
        if(std::fseek(idx,(long)(12+i*32),SEEK_SET)!=0) return false;
        if(!RU64(idx,logicalOff)||!RU64(idx,payloadOff)||!RU32(idx,decoded)||!RU32(idx,encBytes)||!RU32(idx,ref)) return false;
        uint8_t eb; if(std::fread(&eb,1,1,idx)!=1) return false; e=(Enc)eb;
        uint8_t pad[3]; if(std::fread(pad,1,3,idx)!=3) return false;
        return true;
    }
    bool resolve(uint64_t i, std::vector<uint8_t>& out, int depth=0) const {
        if(depth>64) return false;
        uint64_t lo,po; uint32_t dec,eb,ref; Enc e;
        if(!readRecord(i,lo,po,dec,eb,ref,e)) return false;
        // Delegate to the canonical verified block decoder (single source of truth).
        std::vector<uint8_t> payload(eb);
        if(eb){ if(std::fseek(bin,(long)po,SEEK_SET)!=0||std::fread(payload.data(),1,eb,bin)!=(size_t)eb) return false; }
        if(e==Enc::Dictionary){ std::vector<uint8_t> base; if(!resolve(ref,base,depth+1)||base.size()!=dec) return false; out.swap(base); return true; }
        BlockRec r; r.logicalOffset=lo; r.payloadOffset=0; r.decodedBytes=dec; r.encodedBytes=eb; r.ref=ref; r.enc=e;
        std::vector<BlockRec> recs; recs.push_back(r);
        Decoder d(payload, recs);
        return d.resolve(0, out);
    }
    void close(){ if(idx) std::fclose(idx); if(bin) std::fclose(bin); idx=nullptr; bin=nullptr; }
};

// REAPSELF v2 reader.  It addresses encoded blocks in the original GGUF
// tensor-data coordinate space, so callers can satisfy existing physical
// Read(shard, absoluteOffset, bytes) requests without an intermediate GGUF.
// Only one decoded block is materialized per request.
class PackageReader {
public:
    ~PackageReader() { close(); }

    bool open(const std::string& path, std::string& error) {
        close();
        file_ = std::fopen(path.c_str(), "rb");
        if (!file_) { error = "REAPSELF package open failed"; return false; }
        char magic[6]{};
        uint32_t version = 0, tensorCount = 0;
        uint64_t metadataBytes = 0;
        if (std::fread(magic, 1, 6, file_) != 6 || std::memcmp(magic, "REAPSC", 6) != 0 ||
            !read32(file_, version) || version != 2 || !read64(file_, metadataBytes) ||
            metadataBytes > (1ull << 30)) {
            error = "unsupported REAPSELF header"; close(); return false;
        }
        metadata_.resize(static_cast<size_t>(metadataBytes));
        if (metadataBytes && std::fread(metadata_.data(), 1, metadata_.size(), file_) != metadata_.size()) {
            error = "REAPSELF metadata truncated"; close(); return false;
        }
        if (!read32(file_, tensorCount) || tensorCount > (1u << 20)) {
            error = "REAPSELF tensor directory invalid"; close(); return false;
        }
        tensors_.clear();
        tensors_.reserve(tensorCount);
        for (uint32_t i = 0; i < tensorCount; ++i) {
            uint32_t nameBytes = 0; uint64_t blockStart = 0, blockCount = 0;
            if (!read32(file_, nameBytes) || nameBytes > (1u << 20)) { error = "REAPSELF tensor name invalid"; close(); return false; }
            Tensor t; t.name.resize(nameBytes);
            if (nameBytes && std::fread(t.name.data(), 1, nameBytes, file_) != nameBytes) { error = "REAPSELF tensor directory truncated"; close(); return false; }
            if (!read64(file_, blockStart) || !read64(file_, blockCount)) { error = "REAPSELF tensor block map truncated"; close(); return false; }
            t.blockStart = blockStart; t.blockCount = blockCount; tensors_.push_back(std::move(t));
        }
        payloadStart_ = tell();
        const uint64_t end = fileSize();
        if (end < 4) { error = "REAPSELF records missing"; close(); return false; }
        uint32_t recordCount32 = 0;
        if (!seek(end - 4) || !read32(file_, recordCount32) ||
            end < 4 + uint64_t(recordCount32) * 29ull) {
            error = "REAPSELF record directory invalid"; close(); return false;
        }
        recordCount_ = recordCount32;
        recordStart_ = end - 4 - recordCount_ * 29ull;
        if (recordStart_ < payloadStart_) { error = "REAPSELF payload bounds invalid"; close(); return false; }
        path_ = path;
        if (const char* mib = std::getenv("RAWRXD_REAPSELF_CACHE_MIB")) {
            char* end = nullptr;
            const unsigned long long value = std::strtoull(mib, &end, 10);
            if (end && *end == '\0' && value > 0)
                cacheBudgetBytes_ = value * 1024ull * 1024ull;
        }
        return true;
    }

    void close() {
        // Stop workers BEFORE taking cacheMutex_: a worker mid-acquireBlock may
        // need cacheMutex_ to publish, so joining under the lock would deadlock.
        if (pool_) { pool_->stop(); pool_.reset(); }
        if (file_) std::fclose(file_);
        file_ = nullptr; metadata_.clear(); tensors_.clear(); path_.clear();
        payloadStart_ = recordStart_ = recordCount_ = 0;
        std::lock_guard<std::mutex> lock(cacheMutex_);
        blockCache_.clear();
        cacheLru_.clear();
        inflight_.clear();
        cacheBytes_ = cacheHits_ = uniqueDecodes_ = decodedBytes_ = 0;
        blockRequests_ = repeatedBlockRequests_ = 0;
        seenBlocks_.clear();
    }

    bool isOpen() const noexcept { return file_ != nullptr; }
    const std::string& metadataJson() const noexcept { return metadata_; }
    uint64_t recordCount() const noexcept { return recordCount_; }

    void setCacheBudgetBytes(uint64_t bytes) {
        std::lock_guard<std::mutex> lock(cacheMutex_);
        cacheBudgetBytes_ = bytes;
        trimCacheLocked();
    }
    uint64_t cacheHits() const noexcept { return cacheHits_; }
    uint64_t uniqueDecodes() const noexcept { return uniqueDecodes_; }
    uint64_t decodedBytes() const noexcept { return decodedBytes_; }
    uint64_t cacheBudgetBytes() const noexcept { return cacheBudgetBytes_; }
    uint64_t blockRequests() const noexcept { return blockRequests_; }
    uint64_t repeatedBlockRequests() const noexcept { return repeatedBlockRequests_; }
    uint64_t uniqueBlockIdentities() const noexcept { return seenBlocks_.size(); }
    uint64_t prefetchRequests() const noexcept { return prefetchRequests_; }
    // D10-G: GPU entropy execution counters.
    uint64_t entropyAttempts() const noexcept { return entropyAttempts_.load(std::memory_order_relaxed); }
    uint64_t entropyCompletions() const noexcept { return entropyCompletions_.load(std::memory_order_relaxed); }
    uint64_t entropyFallbacks() const noexcept { return entropyFallbacks_.load(std::memory_order_relaxed); }
    uint64_t entropyBytes() const noexcept { return entropyBytes_.load(std::memory_order_relaxed); }

    // D10-E: optional native GPU entropy decoder (byte-exact vs CPU). When set,
    // Entropy (0x07) blocks are reconstructed on GPU first; on failure the
    // canonical CPU decoder is used. Production keeps the decoded buffer
    // device-resident; this callback may read back for validation.
    void setGpuDecoder(std::function<bool(const uint8_t*, size_t, uint8_t*, size_t)> fn) {
        gpuDecoder_ = std::move(fn);
    }

    bool readLogicalRange(uint64_t offset, uint64_t bytes, void* dst, std::string& error) {
        if (!file_ || (!dst && bytes)) { error = "REAPSELF reader not open"; return false; }
        if (bytes == 0) return true;
        uint8_t* out = static_cast<uint8_t*>(dst);
        // Collect overlapping blocks first, then reconstruct them concurrently
        // on the persistent worker pool. Dictionary dependencies recurse inside
        // a single worker (no task submission), so the pool cannot starve.
        struct Item { uint64_t idx; Record r; };
        std::vector<Item> items;
        items.reserve(16);
        for (uint64_t i = 0; i < recordCount_; ++i) {
            Record r{};
            if (!readRecord(i, r)) { error = "REAPSELF record read failed"; return false; }
            if (r.logicalOffset >= offset + bytes ||
                r.logicalOffset + r.decodedBytes <= offset)
                continue;
            const uint64_t begin = (std::max)(offset, r.logicalOffset);
            const uint64_t end = (std::min)(offset + bytes, r.logicalOffset + r.decodedBytes);
            if (begin >= end) continue;
            ++blockRequests_;
            {
                std::lock_guard<std::mutex> lock(cacheMutex_);
                if (!seenBlocks_.insert(i).second) ++repeatedBlockRequests_;
            }
            items.push_back({i, r});
        }
        if (items.empty()) return bytes == 0;
        // D10-C: acquire shared immutable blocks (no per-item payload buffers).
        std::vector<std::shared_ptr<const Block>> blocks(items.size());
        std::vector<std::string> errs(items.size());
        parallelFor(items.size(), [&](size_t k) {
            blocks[k] = acquireBlock(items[k].idx, errs[k]);
        });
        uint64_t copied = 0;
        for (size_t k = 0; k < items.size(); ++k) {
            const Record& r = items[k].r;
            if (!blocks[k] && r.decodedBytes > 0) {
                error = errs[k].empty() ? "REAPSELF block decode failed" : errs[k];
                return false;
            }
            const uint64_t begin = (std::max)(offset, r.logicalOffset);
            const uint64_t end = (std::min)(offset + bytes, r.logicalOffset + r.decodedBytes);
            const size_t srcOff = static_cast<size_t>(begin - r.logicalOffset);
            const size_t len = static_cast<size_t>(end - begin);
            // D10-D: direct nonoverlapping write from the shared block.
            std::memcpy(out + (begin - offset), blocks[k]->data() + srcOff, len);
            copied += len;
        }
        if (copied != bytes) { error = "REAPSELF logical range not fully mapped"; return false; }
        return true;
    }

    // BC03: persistent bounded worker pool. parallelFor runs fn(k) for k in
    // [0,n) concurrently (or sequentially for small n / single worker).
    void parallelFor(size_t n, const std::function<void(size_t)>& fn) {
        if (n <= 1) { for (size_t k = 0; k < n; ++k) fn(k); return; }
        Pool& p = pool();
        const int workers = p.workerCount;
        if (workers <= 1 || n <= 2) { for (size_t k = 0; k < n; ++k) fn(k); return; }
        p.run(n, fn);
    }

    // BC03: demand-driven adaptive prefetch. Decode the blocks covering
    // [offset, offset+bytes) into the shared cache ahead of demand so a later
    // readLogicalRange for the same range hits the cache instead of
    // reconstructing. Budget-aware (never exceeds cacheBudgetBytes_) and
    // single-flight (joins an in-progress reconstruction rather than
    // duplicating it). Returns the number of blocks that are now resident.
    uint64_t prefetchRange(uint64_t offset, uint64_t bytes) {
        if (!file_ || bytes == 0) return 0;
        uint64_t prefetched = 0;
        std::string error;
        for (uint64_t i = 0; i < recordCount_; ++i) {
            Record r{};
            if (!readRecord(i, r)) break;
            if (r.logicalOffset >= offset + bytes ||
                r.logicalOffset + r.decodedBytes <= offset)
                continue;
            {
                std::lock_guard<std::mutex> lock(cacheMutex_);
                if (blockCache_.find(i) != blockCache_.end()) continue;  // resident
            }
            if (acquireBlock(i, error)) ++prefetched;
        }
        prefetchRequests_ += prefetched;
        return prefetched;
    }

private:
    // BC03: persistent bounded worker pool for parallel block reconstruction.
    struct Pool {
        int workerCount = 4;
        std::vector<std::thread> workers;
        std::queue<std::function<void()>> q;
        std::mutex m;
        std::condition_variable cv;
        std::condition_variable done;
        bool stopping = false;
        int active = 0;
        void start(int n) {
            workerCount = n;
            for (int i = 0; i < n; ++i)
                workers.emplace_back([this] { loop(); });
        }
        void loop() {
            for (;;) {
                std::function<void()> fn;
                {
                    std::unique_lock<std::mutex> lk(m);
                    cv.wait(lk, [this] { return stopping || !q.empty(); });
                    if (stopping && q.empty()) return;
                    fn = std::move(q.front());
                    q.pop();
                    ++active;
                }
                fn();
                {
                    std::lock_guard<std::mutex> lk(m);
                    --active;
                }
                done.notify_one();
            }
        }
        void run(size_t n, const std::function<void(size_t)>& fn) {
            {
                std::lock_guard<std::mutex> lk(m);
                for (size_t k = 0; k < n; ++k)
                    q.emplace([fn, k] { fn(k); });
            }
            cv.notify_all();
            std::unique_lock<std::mutex> lk(m);
            done.wait(lk, [this] { return active == 0 && q.empty(); });
        }
        void stop() {
            {
                std::lock_guard<std::mutex> lk(m);
                stopping = true;
            }
            cv.notify_all();
            for (auto& t : workers)
                if (t.joinable()) t.join();
            workers.clear();
        }
        ~Pool() { stop(); }
    };
    Pool& pool() {
        if (!pool_) {
            pool_ = std::make_unique<Pool>();
            int n = 4;
            if (const char* w = std::getenv("RAWRXD_RECON_WORKERS")) {
                int v = std::atoi(w);
                if (v >= 1 && v <= 32) n = v;
            }
            pool_->start(n);
        }
        return *pool_;
    }
    std::unique_ptr<Pool> pool_;
    std::function<bool(const uint8_t*, size_t, uint8_t*, size_t)> gpuDecoder_;
    // D10-G: GPU entropy execution counters (byte-exact validation).
    mutable std::atomic<uint64_t> entropyAttempts_{0};
    mutable std::atomic<uint64_t> entropyCompletions_{0};
    mutable std::atomic<uint64_t> entropyFallbacks_{0};
    mutable std::atomic<uint64_t> entropyBytes_{0};
    mutable std::atomic<uint64_t> entropyParityFails_{0};

    using Block = std::vector<uint8_t>;
    // BC02: per-block single-flight reconstruction registry. An owner decodes
    // the block outside the cache mutex; joiners wait on its condition variable
    // and share the immutable result. The cache mutex is never held while
    // decoding or waiting, so dictionary-dependency recursion cannot deadlock.
    struct Inflight {
        std::mutex m;
        std::condition_variable cv;
        bool done = false;
        bool ok = false;
        std::string error;
        std::shared_ptr<const Block> block;
    };
    // D10: returns the decoded block `i` as a shared immutable pointer (no copy).
    std::shared_ptr<const Block> acquireBlock(uint64_t i, std::string& error) {
        std::shared_ptr<Inflight> entry;
        bool owner = false;
        {
            std::lock_guard<std::mutex> lock(cacheMutex_);
            auto cached = blockCache_.find(i);
            if (cached != blockCache_.end()) {
                cacheLru_.splice(cacheLru_.end(), cacheLru_, cached->second.lru);
                ++cacheHits_;
                return cached->second.block;  // shared immutable, zero copy
            }
            auto it = inflight_.find(i);
            if (it != inflight_.end()) {
                entry = it->second;  // join an in-progress reconstruction
            } else {
                entry = std::make_shared<Inflight>();
                inflight_.emplace(i, entry);
                owner = true;
            }
        }
        if (owner) {
            // D10-B: allocate the final block once; decode directly into it.
            Record r{};
            std::shared_ptr<Block> block;
            bool ok = false;
            if (readRecord(i, r)) {
                block = std::make_shared<Block>(r.decodedBytes);
                ok = decodeInto(i, block->data(), block->size(), 0);
            }
            {
                std::lock_guard<std::mutex> lock(cacheMutex_);
                inflight_.erase(i);
                if (ok && block && cacheBudgetBytes_ >= block->size()) {
                    CacheEntry ce;
                    ce.block = block;
                    cacheLru_.push_back(i);
                    ce.lru = std::prev(cacheLru_.end());
                    cacheBytes_ += block->size();
                    blockCache_.emplace(i, std::move(ce));
                    trimCacheLocked();
                }
            }
            {
                std::lock_guard<std::mutex> lk(entry->m);
                entry->ok = ok;
                entry->error = ok ? std::string{} :
                    ("REAPSELF block decode failed: rec=" + std::to_string(i));
                entry->block = ok ? std::static_pointer_cast<const Block>(block) : nullptr;
                entry->done = true;
            }
            entry->cv.notify_all();
            if (!ok) { error = entry->error; return nullptr; }
            ++uniqueDecodes_;
            decodedBytes_ += block->size();
            return entry->block;
        }
        // Joiner: wait for the owner's immutable result (no cache lock held).
        std::unique_lock<std::mutex> lk(entry->m);
        entry->cv.wait(lk, [&] { return entry->done; });
        if (!entry->ok) { error = entry->error; return nullptr; }
        return entry->block;
    }
    struct CacheEntry {
        std::shared_ptr<const Block> block;
        std::list<uint64_t>::iterator lru;
    };

    void trimCacheLocked() {
        while (cacheBytes_ > cacheBudgetBytes_ && !cacheLru_.empty()) {
            const uint64_t victim = cacheLru_.front();
            cacheLru_.pop_front();
            auto it = blockCache_.find(victim);
            if (it != blockCache_.end()) {
                cacheBytes_ -= it->second.block->size();
                blockCache_.erase(it);
            }
        }
    }

    struct Tensor { std::string name; uint64_t blockStart = 0, blockCount = 0; };
    struct Record { uint64_t logicalOffset = 0, payloadOffset = 0; uint32_t decodedBytes = 0, encodedBytes = 0, ref = 0; Enc enc = Enc::Raw; };

    static bool seekFile(FILE* f, uint64_t off) {
#ifdef _WIN32
        return _fseeki64(f, static_cast<__int64>(off), SEEK_SET) == 0;
#else
        return fseeko(f, static_cast<off_t>(off), SEEK_SET) == 0;
#endif
    }
    static uint64_t tellFile(FILE* f) {
#ifdef _WIN32
        return static_cast<uint64_t>(_ftelli64(f));
#else
        return static_cast<uint64_t>(ftello(f));
#endif
    }
    uint64_t tell() const { return tellFile(file_); }
    uint64_t fileSize() {
        const uint64_t cur = tell();
        std::fseek(file_, 0, SEEK_END); const uint64_t end = tell(); seekFile(file_, cur); return end;
    }
    bool seek(uint64_t off) { return seekFile(file_, off); }
    // BC02: each thread gets its own FILE* handle to the package so decode can
    // run outside the global cache mutex without racing on a shared file
    // position. The handle is (re)opened lazily when the package path changes.
    FILE* threadFile() const {
        thread_local FILE* tf = nullptr;
        thread_local std::string tfPath;
        if (!tf || tfPath != path_) {
            if (tf) std::fclose(tf);
            tf = std::fopen(path_.c_str(), "rb");
            tfPath = path_;
        }
        return tf;
    }
    static bool read32(FILE* f, uint32_t& v) { uint8_t b[4]; if (f && std::fread(b,1,4,f) == 4) { v = b[0] | (uint32_t(b[1])<<8) | (uint32_t(b[2])<<16) | (uint32_t(b[3])<<24); return true; } return false; }
    static bool read64(FILE* f, uint64_t& v) { uint8_t b[8]; if (f && std::fread(b,1,8,f) == 8) { v=0; for(int i=0;i<8;++i) v |= uint64_t(b[i]) << (8*i); return true; } return false; }
    bool readRecord(uint64_t i, Record& r) {
        FILE* f = threadFile();
        if (i >= recordCount_ || !f || !seekFile(f, recordStart_ + i * 29ull) || !read64(f, r.logicalOffset) || !read64(f, r.payloadOffset) ||
            !read32(f, r.decodedBytes) || !read32(f, r.encodedBytes) || !read32(f, r.ref)) return false;
        uint8_t e = 0; if (std::fread(&e,1,1,f) != 1) return false; r.enc = static_cast<Enc>(e); return true;
    }
    // D10-B: decode directly into a caller-provided final allocation.
    bool decodeInto(uint64_t i, uint8_t* out, size_t outBytes, uint32_t depth) {
        if (depth > 64) return false;
        Record r{}; if (!readRecord(i,r)) return false;
        if (r.decodedBytes != outBytes) return false;
        FILE* f = threadFile();
        if (!f || !seekFile(f, payloadStart_ + r.payloadOffset)) return false;
        switch (r.enc) {
        case Enc::Zero: std::memset(out,0,outBytes); return true;
        case Enc::Constant: { uint8_t v=0; if(std::fread(&v,1,1,f)!=1) return false; std::memset(out,v,outBytes); return true; }
        case Enc::Repeat: { if(!r.ref || r.ref>r.decodedBytes) return false; std::vector<uint8_t> p(r.ref); if(std::fread(p.data(),1,p.size(),f)!=p.size()) return false; for(uint32_t k=0;k<r.decodedBytes;++k) out[k]=p[k%r.ref]; return true; }
        case Enc::Raw: if(std::fread(out,1,r.encodedBytes,f) != r.encodedBytes) return false; return true;
        case Enc::Rle: { std::vector<uint8_t> encoded(r.encodedBytes); if(std::fread(encoded.data(),1,r.encodedBytes,f) != r.encodedBytes) return false; return DecodeRle(encoded.data(), r.encodedBytes, out, r.decodedBytes); }
        case Enc::Entropy: { std::vector<uint8_t> encoded(r.encodedBytes); if(std::fread(encoded.data(),1,r.encodedBytes,f) != r.encodedBytes) return false;
            // D10-E/G: try native GPU decode first (byte-exact); fall back to CPU.
            if (gpuDecoder_) {
                entropyAttempts_.fetch_add(1, std::memory_order_relaxed);
                if (gpuDecoder_(encoded.data(), r.encodedBytes, out, r.decodedBytes)) {
                    entropyCompletions_.fetch_add(1, std::memory_order_relaxed);
                    entropyBytes_.fetch_add(r.decodedBytes, std::memory_order_relaxed);
                    // D10-G: optional byte-exact validation vs CPU reference.
                    static const bool validate = std::getenv("RAWRXD_ENTROPY_VALIDATE") != nullptr;
                    if (validate) {
                        std::vector<uint8_t> ref(r.decodedBytes);
                        if (!DecodeEntropy(encoded.data(), r.encodedBytes, ref.data(), r.decodedBytes) ||
                            std::memcmp(ref.data(), out, r.decodedBytes) != 0) {
                            std::fprintf(stderr, "[ENTROPY_PARITY_FAIL] rec=%llu enc=%u dec=%u\n",
                                         (unsigned long long)i, r.encodedBytes, r.decodedBytes);
                            entropyParityFails_.fetch_add(1, std::memory_order_relaxed);
                            // GPU bytes are wrong: fall back to CPU for correctness.
                            DecodeEntropy(encoded.data(), r.encodedBytes, out, r.decodedBytes);
                            entropyFallbacks_.fetch_add(1, std::memory_order_relaxed);
                            return true;
                        }
                    }
                    return true;
                }
                entropyFallbacks_.fetch_add(1, std::memory_order_relaxed);
            }
            return DecodeEntropy(encoded.data(), r.encodedBytes, out, r.decodedBytes); }
        case Enc::Lz: { std::vector<uint8_t> encoded(r.encodedBytes); if(std::fread(encoded.data(),1,r.encodedBytes,f) != r.encodedBytes) return false; return DecodeLz(encoded.data(), r.encodedBytes, out, r.decodedBytes); }
        case Enc::Dictionary: { std::vector<uint8_t> base; if(!decode(r.ref,base,depth+1)||base.size()!=outBytes) return false; std::memcpy(out,base.data(),outBytes); return true; }
        default: return false;
        }
    }
    bool decode(uint64_t i, std::vector<uint8_t>& out, uint32_t depth) {
        if (depth > 64) return false;
        Record r{}; if (!readRecord(i,r)) return false;
        out.resize(r.decodedBytes);
        return decodeInto(i, out.data(), out.size(), depth);
    }

    FILE* file_ = nullptr; std::string path_, metadata_;
    std::vector<Tensor> tensors_;
    uint64_t payloadStart_ = 0, recordStart_ = 0, recordCount_ = 0;
    mutable std::mutex cacheMutex_;
    std::unordered_map<uint64_t, CacheEntry> blockCache_;
    std::list<uint64_t> cacheLru_;
    std::unordered_map<uint64_t, std::shared_ptr<Inflight>> inflight_;
    uint64_t cacheBudgetBytes_ = 256ull * 1024ull * 1024ull;
    uint64_t cacheBytes_ = 0;
    uint64_t cacheHits_ = 0;
    uint64_t uniqueDecodes_ = 0;
    uint64_t decodedBytes_ = 0;
    uint64_t blockRequests_ = 0;
    uint64_t repeatedBlockRequests_ = 0;
    uint64_t prefetchRequests_ = 0;
    std::unordered_set<uint64_t> seenBlocks_;
};

} // namespace ReapSelf
} // namespace Deep2
