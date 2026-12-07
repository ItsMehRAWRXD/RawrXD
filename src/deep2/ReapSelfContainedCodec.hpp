// ============================================================================
// ReapSelfContainedCodec.hpp — Self-contained reconstructive block codec.
//
// Extends the external ROM layer (VirtualTensorDesc / ResolveQuantBlockRange)
// with INTERNAL reconstruction records so a package can rebuild trained weight
// blocks on demand WITHOUT the original GGUF after compilation.
//
// This is the functional exact codec: RAW, ZERO, CONSTANT, REPEAT, DICTIONARY,
// DELTA/BITPACK and ENTROPY are implemented with round-trip verification.
// Bounded buffers only: one block at a time, no full-model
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
#include <shared_mutex>
#include <condition_variable>
#include <stop_token>
#include <memory>
#include <queue>
#include <functional>
#include <thread>
#include <cstdlib>
#include <cerrno>
#include <string>
#include <unordered_map>
#include <algorithm>
#include <numeric>
#include <atomic>
#include <filesystem>
#include "deep2/BeaconismResidency.h"
#include "deep2_sha256.hpp"
#include <atomic>
#include <chrono>

namespace Deep2 {
namespace ReapSelf {

enum class Enc : uint8_t {
    Raw = 0x00,
    Zero = 0x01,
    Constant = 0x02,
    Repeat = 0x03,
    Dictionary = 0x04,
    Delta = 0x05,     // reversible residual bit-pack
    Bitpack = 0x06,   // reversible bit-pack
    Entropy = 0x07,   // exact order-0 range coding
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

// Reject impossible wire metadata before a decoder allocates its output.
// The same contract is used for in-memory and disk-backed v2 directories.
inline bool ValidBlockEncoding(Enc enc, uint32_t decoded, uint32_t encoded,
                               uint32_t ref) noexcept {
    if (decoded == 0) return false;
    switch (enc) {
        case Enc::Raw:        return ref == 0 && encoded == decoded;
        case Enc::Zero:       return ref == 0 && encoded == 0;
        case Enc::Constant:   return ref == 0 && encoded == 1;
        case Enc::Repeat:     return ref != 0 && ref < decoded && decoded % ref == 0 && encoded == ref;
        case Enc::Dictionary: return encoded == 0;
        case Enc::Bitpack:
        case Enc::Delta: {
            if (ref == 0 || ref > 8) return false;
            const uint64_t count = uint64_t(decoded) - (enc == Enc::Delta ? 1u : 0u);
            return ((count * ref + 7u) / 8u + (enc == Enc::Delta ? 1u : 0u)) == encoded;
        }
        case Enc::Entropy:    return ref == 0 && encoded >= 5;
        case Enc::Rle:
        case Enc::Lz:         return ref == 0 && encoded >= 2;
        default:              return false;
    }
}

// All forward-streaming reconstruction operations require independent input
// and output storage. This difference-based check cannot overflow pointers.
inline bool DisjointCodecBuffers(const uint8_t* src, size_t sourceBytes,
                                const uint8_t* dst, size_t destBytes) noexcept {
    if (!src || !dst || !sourceBytes || !destBytes) return false;
    const uintptr_t a = reinterpret_cast<uintptr_t>(src);
    const uintptr_t b = reinterpret_cast<uintptr_t>(dst);
    return b >= a ? b - a >= sourceBytes : a - b >= destBytes;
}

inline bool ValidUtf8Text(const char* data, size_t bytes) noexcept {
    if (!data && bytes) return false;
    size_t i = 0;
    while (i < bytes) {
        const uint8_t c = static_cast<uint8_t>(data[i]);
        if (c == 0) return false;
        if (c <= 0x7fu) { ++i; continue; }
        uint32_t cp = 0;
        size_t width = 0;
        if (c >= 0xc2u && c <= 0xdfu) { cp = c & 0x1fu; width = 2; }
        else if (c >= 0xe0u && c <= 0xefu) { cp = c & 0x0fu; width = 3; }
        else if (c >= 0xf0u && c <= 0xf4u) { cp = c & 0x07u; width = 4; }
        else return false;
        if (width > bytes - i) return false;
        for (size_t j = 1; j < width; ++j) {
            const uint8_t next = static_cast<uint8_t>(data[i + j]);
            if ((next & 0xc0u) != 0x80u) return false;
            if (j == 1) {
                if (c == 0xe0u && next < 0xa0u) return false;
                if (c == 0xedu && next >= 0xa0u) return false;
                if (c == 0xf0u && next < 0x90u) return false;
                if (c == 0xf4u && next > 0x8fu) return false;
            }
            cp = (cp << 6) | (next & 0x3fu);
        }
        if ((width == 2 && cp < 0x80u) ||
            (width == 3 && cp < 0x800u) ||
            (width == 4 && cp < 0x10000u) ||
            cp > 0x10ffffu || (cp >= 0xd800u && cp <= 0xdfffu)) return false;
        i += width;
    }
    return true;
}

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
        while (run < 130 && run < n - i && data[i + run] == data[i]) ++run;
        if (run >= 3) {
            encoded.push_back(static_cast<uint8_t>(0x80u | (run - 3u)));
            encoded.push_back(data[i]);
            i += run;
            continue;
        }
        const uint32_t literalStart = i++;
        while (i < n && i - literalStart < 128) {
            run = 1;
            while (run < 130 && run < n - i && data[i + run] == data[i]) ++run;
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

// Validate the entire token stream BEFORE writing any decoded bytes.
// A malformed late token must not publish a partially reconstructed tensor.
inline bool ValidateRleStream(const uint8_t* encoded, uint32_t encodedBytes,
                             uint32_t decodedBytes) noexcept {
    if (!encoded || !encodedBytes || !decodedBytes) return false;
    uint32_t in = 0, at = 0;
    while (at < decodedBytes) {
        if (in >= encodedBytes) return false;
        const uint8_t token = encoded[in++];
        if (token & 0x80u) {
            const uint32_t count = static_cast<uint32_t>(token & 0x7fu) + 3u;
            if (in >= encodedBytes || count > decodedBytes - at) return false;
            ++in;
            at += count;
        } else {
            const uint32_t count = static_cast<uint32_t>(token & 0x7fu) + 1u;
            if (count > decodedBytes - at || count > encodedBytes - in) return false;
            in += count;
            at += count;
        }
    }
    return in == encodedBytes;
}

inline bool DecodeRle(const uint8_t* encoded, uint32_t encodedBytes,
                     uint8_t* out, uint32_t decodedBytes) {
    if (!DisjointCodecBuffers(encoded, encodedBytes, out, decodedBytes)) return false;
    if (!ValidateRleStream(encoded, encodedBytes, decodedBytes)) return false;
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
    // The last-position table stores signed 32-bit offsets.
    if (!data || n < 8 || n > static_cast<uint32_t>(INT32_MAX)) return false;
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
    while (n - pos >= 4) {
        const uint32_t key = keyAt(pos);
        const int32_t previous = last[key];
        last[key] = static_cast<int32_t>(pos);
        if (previous >= 0 && pos - static_cast<uint32_t>(previous) <= 65535u &&
            std::memcmp(data + previous, data + pos, 4) == 0) {
            const uint32_t distance = pos - static_cast<uint32_t>(previous);
            uint32_t length = 4;
            while (length < 130 && length < n - pos &&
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

// Full preflight checks every backward reference and decoded-length bound.
// No output is touched until the complete stream has been validated.
inline bool ValidateLzStream(const uint8_t* encoded, uint32_t encodedBytes,
                            uint32_t decodedBytes) noexcept {
    if (!encoded || !encodedBytes || !decodedBytes) return false;
    uint32_t in = 0, at = 0;
    while (at < decodedBytes) {
        if (in >= encodedBytes) return false;
        const uint8_t token = encoded[in++];
        if ((token & 0x80u) == 0) {
            const uint32_t count = static_cast<uint32_t>(token) + 1u;
            if (count > decodedBytes - at || count > encodedBytes - in) return false;
            in += count;
            at += count;
        } else {
            const uint32_t count = static_cast<uint32_t>(token & 0x7fu) + 3u;
            if (encodedBytes - in < 2u) return false;
            const uint32_t distance = uint32_t(encoded[in]) | (uint32_t(encoded[in + 1]) << 8);
            in += 2;
            if (!distance || distance > at || count > decodedBytes - at) return false;
            at += count;
        }
    }
    return in == encodedBytes;
}

inline bool DecodeLz(const uint8_t* encoded, uint32_t encodedBytes,
                    uint8_t* out, uint32_t decodedBytes) {
    if (!DisjointCodecBuffers(encoded, encodedBytes, out, decodedBytes)) return false;
    if (!ValidateLzStream(encoded, encodedBytes, decodedBytes)) return false;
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
            // Subtraction avoids uint32 wrap when the input ends on a match token.
            if (encodedBytes - in < 2u) return false;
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
    uint32_t bit[257]{};
    for (int k = 1; k <= 256; ++k) bit[k] = static_cast<uint32_t>(k & -k);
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
        uint32_t cum = 0; for (int j = sym; j > 0; j -= j & -j) cum += bit[j];
        range /= total;
        low += static_cast<uint64_t>(cum) * range;
        range *= freq[sym];
        freq[sym] += 32; total += 32;
        for (int j = static_cast<int>(sym) + 1; j <= 256; j += j & -j) bit[j] += 32;
        if (total > (1u << 24)) {
            total = 0;
            for (int j = 0; j < 256; ++j) {
                freq[j] = (freq[j] + 1) >> 1;
                total += freq[j]; bit[j + 1] = freq[j];
            }
            for (int j = 1; j <= 256; ++j) {
                const int parent = j + (j & -j);
                if (parent <= 256) bit[parent] += bit[j];
            }
        }
        while (range < (1u << 24)) { if (range == 0) { out.clear(); return; } range <<= 8; shiftLow(); }
    }
    for (int k = 0; k < 5; ++k) shiftLow();
}

template<class ReadByte>
inline bool DecodeEntropySource(ReadByte readByte, uint32_t encBytes, uint8_t* out, uint32_t decodedBytes) {
    if (!out || !decodedBytes || encBytes<5) return false;
    uint32_t freq[256]; for (int i = 0; i < 256; ++i) freq[i] = 1;
    uint32_t total = 256;
    uint32_t range = 0xFFFFFFFFu;
    uint32_t code = 0;
    uint32_t in = 0;
    const auto nextByte = [&](uint8_t& v) -> bool { if(in>=encBytes || !readByte(v)) return false; ++in; return true; };
    // Fenwick tree over freq (1-indexed) for O(log 256) prefix search, replacing
    // the O(sym) linear scan. Arithmetic is identical (same freq/total/rescale).
    // Unit frequencies imply each Fenwick node equals its low bit.
    uint32_t bit[257];
    bit[0] = 0;
    for (int i = 1; i <= 256; ++i) bit[i] = static_cast<uint32_t>(i & -i);
    const auto bitUpdate = [&](int idx, uint32_t delta) { for (int i = idx + 1; i <= 256; i += i & -i) bit[i] += delta; };
    const auto bitFind = [&](uint32_t v, uint32_t& sumOut) -> int {
        // Return a sentinel for an out-of-range cumulative value; valid symbols need only
        // eight probes, with every candidate index bounded by 255.
        if (v >= bit[256]) { sumOut = bit[256]; return 256; }
        int idx = 0; uint32_t remaining = v;
        const auto probe = [&](int step) {
            const uint32_t weight = bit[idx + step];
            if (weight <= remaining) { idx += step; remaining -= weight; }
        };
        probe(128); probe(64); probe(32); probe(16);
        probe(8); probe(4); probe(2); probe(1);
        sumOut = v - remaining;
        return idx;
    };
    for (int k = 0; k < 5; ++k) { uint8_t v=0; if(!nextByte(v) || (k==0 && v!=0)) return false; code=(code<<8)|v; }
    for (uint32_t i = 0; i < decodedBytes; ++i) {
        range /= total;
        if (!range) return false;
        const uint32_t v = code / range;
        uint32_t c = 0;
        int sym = bitFind(v, c);
        // A valid encoded point must lie in an actual symbol interval.
        // The discarded remainder of integer subdivision is not a symbol.
        if (sym < 0 || sym > 255 || v >= total) return false;
        const uint32_t lower = c * range;
        if (code < lower) return false;
        code -= lower;
        range *= freq[sym];
        if (code >= range) return false;
        freq[sym] += 32; total += 32; bitUpdate(sym, 32);
        if (total > (1u << 24)) {
            total = 0;
            bit[0] = 0; // Every other node is overwritten below.
            for (int j = 0; j < 256; ++j) { freq[j] = (freq[j] + 1) >> 1; total += freq[j]; bit[j + 1] = freq[j]; }
            for (int j = 1; j <= 256; ++j) { int k = j + (j & -j); if (k <= 256) bit[k] += bit[j]; }
        }
        while (range < (1u << 24)) { uint8_t v=0; if (range == 0 || !nextByte(v)) return false; range <<= 8; code = (code << 8) | v; }
        out[i] = static_cast<uint8_t>(sym);
    }
    return true;
}

inline bool DecodeEntropy(const uint8_t* enc, uint32_t encBytes, uint8_t* out, uint32_t decodedBytes) {
    if (!DisjointCodecBuffers(enc, encBytes, out, decodedBytes)) return false;
    uint32_t pos=0;
    return DecodeEntropySource([&](uint8_t& v) { v=enc[pos++]; return true; },encBytes,out,decodedBytes);
}
// Bounded encoder: one block at a time; payload grows only by what is needed.
struct Encoder {
    std::vector<uint8_t> payload;
    std::vector<BlockRec> records;
    std::unordered_map<uint64_t, uint32_t> dict; // block hash -> ref record id
    uint64_t logical = 0;

    void reset() { payload.clear(); records.clear(); dict.clear(); logical = 0; }

    void encodeBlock(const uint8_t* data, uint32_t n) {
        // Invalid input cannot create a zero-length directory record, dereference
        // a null buffer, or wrap the logical tensor coordinate space.
        if (n == 0 || data == nullptr || logical > UINT64_MAX - n ||
            records.size() >= UINT32_MAX) return;
        BlockRec r;
        r.logicalOffset = logical;
        r.payloadOffset = payload.size(); // also canonical for zero-payload records
        r.decodedBytes = n;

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
        for (uint32_t p = 1; p <= n / 2; ++p) {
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
            // Opt-in throughput policy: require at least 5% payload savings
            // before paying entropy reconstruction cost. Default unchanged.
            static const bool preferFastDecode =
                std::getenv("RAWRXD_REAP_PREFER_FAST_DECODE") != nullptr;
            const uint64_t minimumSavings = preferFastDecode
                ? (static_cast<uint64_t>(n) + 19) / 20 : 1;
            if (!ent.empty() && ent.size() < n &&
                static_cast<uint64_t>(n) - ent.size() >= minimumSavings) {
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
        // Hashes select candidates only; a collision must never change bytes.
        if (it != dict.end() && it->second < records.size()) {
            const auto& candidate = records[it->second];
            if (candidate.enc == Enc::Raw && candidate.decodedBytes == n &&
                candidate.encodedBytes == n &&
                candidate.payloadOffset <= payload.size() &&
                n <= payload.size() - candidate.payloadOffset &&
                std::memcmp(payload.data() + candidate.payloadOffset, data, n) == 0) {
                r.enc = Enc::Dictionary; r.ref = it->second; r.encodedBytes = 0;
                records.push_back(r); logical += n; return;
            }
        }
        // RAW fallback (incompressible) + register in dictionary.
        r.enc = Enc::Raw; r.payloadOffset = payload.size();
        payload.insert(payload.end(), data, data + n); r.encodedBytes = n;
        // A hash collision must never cause incorrect reuse, but the most recent
        // byte-verified RAW record must remain discoverable for later identical blocks.
        dict[h] = static_cast<uint32_t>(records.size());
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
    if (!data || n == 0) return false;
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
        for (uint32_t cand = 1; cand <= n / 2; ++cand) {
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
        if (out.payload.empty() || out.payload.size() > UINT32_MAX) { out.reset(); return false; }
        {
            std::vector<uint8_t> decoded(n);
            if (!DecodeEntropy(out.payload.data(), static_cast<uint32_t>(out.payload.size()), decoded.data(), n) ||
                std::memcmp(decoded.data(), data, n) != 0) { out.reset(); return false; }
        }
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
    if (!ValidBlockEncoding(r.enc, r.decodedBytes, r.encodedBytes, r.ref)) { out.reset(); return false; }
    out.records.push_back(r);
    out.logical = n;
    return true;
}

// Bounded decoder: reconstructs one block on demand.  No full tensor/model.
struct Decoder {
    const std::vector<uint8_t>& payload;
    const std::vector<BlockRec>& records;
    Decoder(const std::vector<uint8_t>& p, const std::vector<BlockRec>& r)
        : payload(p), records(r) {}

    bool resolve(uint32_t idx, std::vector<uint8_t>& out) const {
        std::vector<uint8_t> decoded;
        if (!resolveUnchecked(idx, decoded)) return false;
        out.swap(decoded);
        return true;
    }

private:
    bool resolveUnchecked(uint32_t idx, std::vector<uint8_t>& out) const {
        if (idx >= records.size()) return false;
        const uint32_t requestedBytes=records[idx].decodedBytes;
        unsigned depth=0;
        while (records[idx].enc==Enc::Dictionary) {
            if (++depth>64) return false;
            const auto& alias=records[idx];
            if (alias.ref>=idx || alias.encodedBytes!=0 ||
                alias.decodedBytes!=requestedBytes ||
                records[alias.ref].decodedBytes!=requestedBytes) return false;
            idx=alias.ref;
        }
        const BlockRec& r = records[idx];
        if (r.payloadOffset>payload.size() ||
            r.encodedBytes>payload.size()-r.payloadOffset) return false;
        if (!ValidBlockEncoding(r.enc, r.decodedBytes, r.encodedBytes, r.ref)) return false;
        out.resize(r.decodedBytes);
        switch (r.enc) {
        case Enc::Zero:
            if (!out.empty()) std::memset(out.data(), 0, out.size()); return true;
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
            if (r.encodedBytes) std::memcpy(out.data(), payload.data() + r.payloadOffset, r.encodedBytes); return true;
        case Enc::Rle:
            if (r.payloadOffset + r.encodedBytes > payload.size()) return false;
            return DecodeRle(payload.data() + r.payloadOffset, r.encodedBytes,
                             out.data(), r.decodedBytes);
        case Enc::Lz:
            if (r.payloadOffset + r.encodedBytes > payload.size()) return false;
            return DecodeLz(payload.data() + r.payloadOffset, r.encodedBytes,
                            out.data(), r.decodedBytes);
        case Enc::Dictionary: return false; // resolved before dispatch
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

    // Never publish a container if the caller's encoder has inconsistent
    // source geometry or a directory count that would truncate on wire.
    bool tryBuild(const Encoder& e) {
        bytes.clear(); records.clear(); payload.clear();
        if (e.records.empty() || e.records.size() > UINT32_MAX) return false;
        uint64_t logicalEnd = 0, payloadEnd = 0;
        for (size_t i = 0; i < e.records.size(); ++i) {
            const auto& rec = e.records[i];
            if (rec.logicalOffset != logicalEnd ||
                rec.payloadOffset != payloadEnd ||
                !ValidBlockEncoding(rec.enc,rec.decodedBytes,rec.encodedBytes,rec.ref) ||
                rec.decodedBytes > UINT64_MAX - logicalEnd ||
                rec.encodedBytes > UINT64_MAX - payloadEnd) return false;
            if (rec.enc == Enc::Dictionary &&
                (rec.ref >= i || e.records[rec.ref].decodedBytes != rec.decodedBytes))
                return false;
            logicalEnd += rec.decodedBytes;
            payloadEnd += rec.encodedBytes;
        }
        if (payloadEnd != e.payload.size() || logicalEnd != e.logical) return false;
        records = e.records; payload = e.payload;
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
        return true;
    }
    void build(const Encoder& e) { (void)tryBuild(e); }
    bool parse() {
        records.clear(); payload.clear();
        const char magic[8] = { 'R','E','A','P','S','E','L','F' };
        if (bytes.size() < 8) return false;
        for (int i = 0; i < 8; ++i) if (bytes[i] != magic[i]) return false;
        size_t o = 8; uint32_t ver = 0, n = 0; uint64_t psz = 0;
        if (!GetU32(bytes, o, ver) || ver != 2) return false; // RC03B: reject legacy v1 (LSB BITPACK/DELTA) explicitly
        if (!GetU32(bytes, o, n) || n == 0) return false;
        if (!GetU64(bytes, o, psz)) return false;
        constexpr size_t wireRecordBytes=29;
        if (o>bytes.size() || n>(bytes.size()-o)/wireRecordBytes) return false;
        const size_t directoryBytes=static_cast<size_t>(n)*wireRecordBytes;
        if (psz!=bytes.size()-o-directoryBytes) return false;
        std::vector<BlockRec> parsed;
        parsed.reserve(n);
        uint64_t logicalEnd=0, payloadEnd=0;
        for (uint32_t i = 0; i < n; ++i) {
            BlockRec r;
            if (!GetU64(bytes, o, r.logicalOffset) || !GetU64(bytes, o, r.payloadOffset) ||
                !GetU32(bytes, o, r.decodedBytes) || !GetU32(bytes, o, r.encodedBytes) ||
                !GetU32(bytes, o, r.ref) || o >= bytes.size()) return false;
            const uint8_t kind=bytes[o++];
            if (kind>static_cast<uint8_t>(Enc::Lz)) return false;
            r.enc=static_cast<Enc>(kind);
            if (r.logicalOffset!=logicalEnd || r.decodedBytes==0 ||
                r.decodedBytes>UINT64_MAX-logicalEnd ||
                r.payloadOffset!=payloadEnd || payloadEnd>psz ||
                r.encodedBytes>psz-payloadEnd) return false;
            if (!ValidBlockEncoding(r.enc,r.decodedBytes,r.encodedBytes,r.ref)) return false;
            if (r.enc==Enc::Dictionary &&
                (r.ref>=i || r.encodedBytes!=0 || parsed[r.ref].decodedBytes!=r.decodedBytes)) return false;
            logicalEnd+=r.decodedBytes;
            payloadEnd+=r.encodedBytes;
            parsed.push_back(r);
        }
        if (payloadEnd!=psz || psz!=bytes.size()-o) return false;
        std::vector<uint8_t> parsedPayload(bytes.begin()+o,bytes.end());
        records.swap(parsed);
        payload.swap(parsedPayload);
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
    StreamingEncoder() = default;
    ~StreamingEncoder() { close(); }
    StreamingEncoder(const StreamingEncoder&) = delete;
    StreamingEncoder& operator=(const StreamingEncoder&) = delete;
    StreamingEncoder(StreamingEncoder&&) = delete;
    StreamingEncoder& operator=(StreamingEncoder&&) = delete;

    FILE* idx = nullptr;
    FILE* bin = nullptr;
    uint64_t logical = 0, payloadBytes = 0, recordCount = 0;
    std::unordered_map<uint64_t, uint32_t> dict;
    size_t dictCap = 8192; // bounded candidate index; only exact raw matches are reused
    bool ok = true;

    void close() noexcept {
        if (idx) { std::fclose(idx); idx=nullptr; }
        if (bin) { std::fclose(bin); bin=nullptr; }
        ok=false;
    }
    bool open(const std::string& base) {
        if (base.empty() || idx || bin) return false; // never use implicit .idx/.bin
        logical=payloadBytes=recordCount=0;
        dict.clear();
        ok=true;
        idx = std::fopen((base + ".idx").c_str(), "wb+");
        bin = std::fopen((base + ".bin").c_str(), "wb+");
        if (!idx || !bin) { close(); return false; }
        const char m[8] = {'R','E','A','P','S','E','L','F'};
        if (std::fwrite(m,1,8,idx)!=8) { close(); return false; }
        if (!WU32(idx,2)) { close(); return false; } // version 2 (RC03B)
        return true;
    }
    void encodeBlock(const uint8_t* data, uint32_t n) {
        if (!ok) return;
        if (!idx || !bin || !data || !n || logical > UINT64_MAX-n || recordCount==UINT64_MAX) { ok=false; return; }
        // Delegate to the canonical verified block codec (single source of truth).
        // Encode locally, then reuse an earlier raw block only after exact byte comparison.
        Encoder e;
        e.encodeBlock(data, n);
        if (e.records.size()!=1) { ok=false; return; }
        BlockRec r = e.records[0];
        const uint64_t hash = BlockHash(data,n);
        const auto candidate = dict.find(hash);
        if (r.enc==Enc::Raw && candidate!=dict.end()) {
            const uint64_t pos=12+uint64_t(candidate->second)*32;
            uint64_t lo=0, po=0;
            uint32_t dec=0, eb=0, ref=0;
            uint8_t kind=0;
#ifdef _WIN32
            const bool seekIndex=_fseeki64(idx,static_cast<int64_t>(pos),SEEK_SET)==0;
#else
            const bool seekIndex=fseeko(idx,static_cast<off_t>(pos),SEEK_SET)==0;
#endif
            if (!seekIndex || !RU64(idx,lo) || !RU64(idx,po) || !RU32(idx,dec) ||
                !RU32(idx,eb) || !RU32(idx,ref) || std::fread(&kind,1,1,idx)!=1) { ok=false; return; }
            if (kind==static_cast<uint8_t>(Enc::Raw) && dec==n && eb==n &&
                po<=payloadBytes && n<=payloadBytes-po && po<=uint64_t(INT64_MAX)) {
#ifdef _WIN32
                if (_fseeki64(bin,static_cast<int64_t>(po),SEEK_SET)!=0) { ok=false; return; }
#else
                if (fseeko(bin,static_cast<off_t>(po),SEEK_SET)!=0) { ok=false; return; }
#endif
                uint8_t chunk[4096];
                bool equal=true;
                for (uint64_t off=0;off<n;) {
                    const size_t take=static_cast<size_t>((n-off)<sizeof(chunk)?(n-off):sizeof(chunk));
                    if (std::fread(chunk,1,take,bin)!=take) { ok=false; return; }
                    if (std::memcmp(chunk,data+off,take)!=0) { equal=false; break; }
                    off+=take;
                }
                if (equal) { r.enc=Enc::Dictionary; r.ref=candidate->second; r.encodedBytes=0; r.payloadOffset=0; }
            }
#ifdef _WIN32
            if (_fseeki64(idx,0,SEEK_END)!=0 || _fseeki64(bin,0,SEEK_END)!=0) { ok=false; return; }
#else
            if (fseeko(idx,0,SEEK_END)!=0 || fseeko(bin,0,SEEK_END)!=0) { ok=false; return; }
#endif
        }
        if (r.decodedBytes!=n || r.payloadOffset>e.payload.size() || r.encodedBytes>e.payload.size()-r.payloadOffset || payloadBytes>UINT64_MAX-r.encodedBytes) { ok=false; return; }
        const uint64_t payloadOff = payloadBytes;
        if (r.encodedBytes &&
            std::fwrite(e.payload.data() + r.payloadOffset, 1, r.encodedBytes, bin) != r.encodedBytes) { ok = false; return; }
        payloadBytes += r.encodedBytes;
        if(!WU64(idx,logical)||!WU64(idx,payloadOff)||!WU32(idx,n)||!WU32(idx,r.encodedBytes)||!WU32(idx,r.ref)) { ok=false; return; }
        uint8_t eb=(uint8_t)r.enc; if(std::fwrite(&eb,1,1,idx)!=1){ok=false;return;}
        uint8_t pad[3]={0,0,0}; if(std::fwrite(pad,1,3,idx)!=3){ok=false;return;}
        if (r.enc==Enc::Raw && recordCount<=UINT32_MAX && dict.size()<dictCap) dict.emplace(hash,static_cast<uint32_t>(recordCount));
        logical += n; ++recordCount;
    }
    bool finalize() {
        // Model packages must contain at least one persisted reconstruction block.
        if (!ok || !idx || !bin || recordCount == 0) { close(); return false; }
        const bool payloadFlushed = std::fflush(bin)==0;
        const bool footerWritten = payloadFlushed && WU64(idx,recordCount) &&
            WU64(idx,payloadBytes) && WU64(idx,payloadBytes);
        const bool indexFlushed = footerWritten && std::fflush(idx)==0;
        const int binResult=std::fclose(bin); bin=nullptr;
        const int idxResult=std::fclose(idx); idx=nullptr;
        ok=indexFlushed && binResult==0 && idxResult==0;
        return ok;
    }
};

struct StreamingDecoder {
    StreamingDecoder() = default;
    ~StreamingDecoder() { close(); }
    StreamingDecoder(const StreamingDecoder&) = delete;
    StreamingDecoder& operator=(const StreamingDecoder&) = delete;
    StreamingDecoder(StreamingDecoder&&) = delete;
    StreamingDecoder& operator=(StreamingDecoder&&) = delete;

    FILE* idx = nullptr;
    FILE* bin = nullptr;
    uint64_t recordCount = 0, payloadBytes = 0, binSize = 0;
    uint64_t blockBudgetBytes = 64ull << 20;   // per-record decoded/encoded bound (beaconism-closure)
    bool ok = false;

    // Bound the combined live encoded and decoded allocation per resolution.
    // Configure while closed; the default permits all uint32-sized records.
    bool setBlockWorkspaceLimit(uint64_t bytes) noexcept {
        std::lock_guard<std::recursive_mutex> lock(ioMutex_);
        if (idx || bin || !bytes) return false;
        workspaceLimit_ = bytes;
        return true;
    }

    bool setBlockBudgetBytes(uint64_t bytes) noexcept {
        if (idx || bin || !bytes || bytes > UINT32_MAX) return false;
        blockBudgetBytes = bytes;
        return true;
    }

    bool open(const std::string& base) {
        std::lock_guard<std::recursive_mutex> lock(ioMutex_);
        close();
        ok = false;
        if (base.empty()) return false;
        recordCount = payloadBytes = binSize = 0;
        idx = std::fopen((base + ".idx").c_str(), "rb");
        bin = std::fopen((base + ".bin").c_str(), "rb");
        const auto fail = [&]() { close(); recordCount = payloadBytes = binSize = 0; return false; };
        if (!idx || !bin) return fail();
        char magic[8];
        uint32_t version = 0;
        if (std::fread(magic,1,8,idx)!=8 || std::memcmp(magic,"REAPSELF",8)!=0 ||
            !RU32(idx,version) || version!=2) return fail();
#ifdef _WIN32
        if (_fseeki64(idx,0,SEEK_END)!=0 || _fseeki64(bin,0,SEEK_END)!=0) return fail();
        const auto indexSize = _ftelli64(idx);
        const auto actualBinSize = _ftelli64(bin);
#else
        if (fseeko(idx,0,SEEK_END)!=0 || fseeko(bin,0,SEEK_END)!=0) return fail();
        const auto indexSize = ftello(idx);
        const auto actualBinSize = ftello(bin);
#endif
        if (indexSize<36 || actualBinSize<0 || (indexSize-36)%32!=0) return fail();
#ifdef _WIN32
        const bool footerSeek = _fseeki64(idx,-24,SEEK_END)==0;
#else
        const bool footerSeek = fseeko(idx,static_cast<off_t>(-24),SEEK_END)==0;
#endif
        if (!footerSeek ||
            !RU64(idx,recordCount) || !RU64(idx,payloadBytes) || !RU64(idx,binSize)) return fail();
        if (recordCount == 0 ||
            recordCount!=static_cast<uint64_t>((indexSize-36)/32) ||
            payloadBytes!=binSize || binSize!=static_cast<uint64_t>(actualBinSize)) return fail();
        ok = true;
        uint64_t expectedLogical=0, expectedPayload=0;
        for (uint64_t i=0;i<recordCount;++i) {
            uint64_t lo=0, po=0;
            uint32_t dec=0, eb=0, ref=0;
            Enc enc{};
            if (!readRecord(i,lo,po,dec,eb,ref,enc) ||
                lo!=expectedLogical || po!=expectedPayload || !dec ||
                dec>UINT64_MAX-expectedLogical ||
                expectedPayload>payloadBytes || eb>payloadBytes-expectedPayload)
                return fail();
            if (!ValidBlockEncoding(enc,dec,eb,ref)) return fail();
            if (uint64_t(dec)+eb > workspaceLimit_) return fail();
            if (enc==Enc::Dictionary) {
                if (eb!=0 || ref>=i) return fail();
                uint64_t baseLo=0, basePo=0;
                uint32_t baseDec=0, baseEb=0, baseRef=0;
                Enc baseEnc{};
                // Admission must enforce the same 64-hop dictionary bound
                // as resolve(), rather than accepting packages no reader can
                // reconstruct. Every hop points to an earlier record.
                uint64_t target = ref;
                unsigned hops = 1;
                for (;;) {
                    if (!readRecord(target,baseLo,basePo,baseDec,baseEb,baseRef,baseEnc) ||
                        baseDec!=dec) return fail();
                    if (baseEnc!=Enc::Dictionary) break;
                    if (hops>=64 || baseEb!=0 || baseRef>=target) return fail();
                    target=baseRef;
                    ++hops;
                }
            }
            expectedLogical+=dec;
            expectedPayload+=eb;
        }
        if (expectedPayload!=payloadBytes) return fail();
        return true;
    }
    bool readRecord(uint64_t i, uint64_t& logicalOff, uint64_t& payloadOff,
                    uint32_t& decoded, uint32_t& encBytes, uint32_t& ref, Enc& e) const {
        std::lock_guard<std::recursive_mutex> lock(ioMutex_);
        if(!ok || !idx || !bin || i>=recordCount) return false;
        if (i > (uint64_t(INT64_MAX)-12)/32) return false;
#ifdef _WIN32
        if (_fseeki64(idx, static_cast<int64_t>(12+i*32), SEEK_SET)!=0) return false;
#else
        if (fseeko(idx, static_cast<off_t>(12+i*32), SEEK_SET)!=0) return false;
#endif
        if(!RU64(idx,logicalOff)||!RU64(idx,payloadOff)||!RU32(idx,decoded)||!RU32(idx,encBytes)||!RU32(idx,ref)) return false;
        uint8_t eb; if(std::fread(&eb,1,1,idx)!=1 || eb>static_cast<uint8_t>(Enc::Lz)) return false; e=(Enc)eb;
        uint8_t pad[3]; if(std::fread(pad,1,3,idx)!=3 || pad[0] || pad[1] || pad[2]) return false;
        return true;
    }
    bool resolve(uint64_t i, std::vector<uint8_t>& out, int depth=0) const {
        std::lock_guard<std::recursive_mutex> lock(ioMutex_);
        if(depth<0 || depth>64) return false;
        uint64_t lo=0,po=0; uint32_t dec=0,eb=0,ref=0; Enc e{};
        if(!readRecord(i,lo,po,dec,eb,ref,e) || !dec ||
           dec > blockBudgetBytes || eb > blockBudgetBytes) return false;
        const uint32_t requestedBytes=dec;
        // Follow strictly decreasing record IDs without recursive allocation.
        while(e==Enc::Dictionary) {
            if(ref>=i || eb!=0 || depth>=64) return false;
            i=ref;
            ++depth;
            if(!readRecord(i,lo,po,dec,eb,ref,e) || dec!=requestedBytes) return false;
        }
        // Delegate to the canonical verified block decoder (single source of truth).
        if (po > payloadBytes || eb > payloadBytes-po || po > uint64_t(INT64_MAX)) return false;
        if (!ValidBlockEncoding(e,dec,eb,ref) || uint64_t(dec)+eb > workspaceLimit_) return false;
        std::vector<uint8_t> payload;
        try { payload.resize(eb); } catch (...) { return false; }
        if (eb) {
#ifdef _WIN32
            if (_fseeki64(bin, static_cast<int64_t>(po), SEEK_SET)!=0) return false;
#else
            if (fseeko(bin, static_cast<off_t>(po), SEEK_SET)!=0) return false;
#endif
            if (std::fread(payload.data(),1,eb,bin)!=size_t(eb)) return false;
        }
        BlockRec r; r.logicalOffset=lo; r.payloadOffset=0; r.decodedBytes=dec; r.encodedBytes=eb; r.ref=ref; r.enc=e;
        std::vector<uint8_t> decoded;
        try {
            std::vector<BlockRec> recs{r};
            Decoder d(payload, recs);
            if (!d.resolve(0,decoded) || decoded.size()!=requestedBytes) return false;
        } catch (...) { return false; }
        out.swap(decoded);
        return true;
    }
    void close(){ std::lock_guard<std::recursive_mutex> lock(ioMutex_); if(idx) std::fclose(idx); if(bin) std::fclose(bin); idx=nullptr; bin=nullptr; ok=false; recordCount=payloadBytes=binSize=0; }
private:
    mutable std::recursive_mutex ioMutex_; // seek/read pairs are indivisible across threads
    uint64_t workspaceLimit_ = uint64_t(UINT32_MAX)*2;
};

// Claim at most one telemetry snapshot per 20 block requests. The bucket
// CAS prevents concurrent readers from emitting duplicate snapshots.
inline bool claimStatsSnapshot(std::atomic<uint64_t>& lastBucket,
                               uint64_t requestCount) noexcept {
    constexpr uint64_t kSnapshotInterval = 20;
    const uint64_t bucket = requestCount / kSnapshotInterval;
    if (bucket == 0) return false;
    uint64_t observed = lastBucket.load(std::memory_order_relaxed);
    while (bucket > observed) {
        if (lastBucket.compare_exchange_weak(observed, bucket,
                std::memory_order_relaxed, std::memory_order_relaxed))
            return true;
    }
    return false;
}

// REAPSELF v2 reader.  It addresses encoded blocks in the original GGUF
// tensor-data coordinate space, so callers can satisfy existing physical
// Read(shard, absoluteOffset, bytes) requests without an intermediate GGUF.
// Only one decoded block is materialized per request.
class PackageReader {
    friend struct PackageReaderSha256Fixture;
    friend struct PackageReaderAdmissionFixture; // CPU-only cache-admission regression
public:
    static int resolveWorkerCount(unsigned hardwareConcurrency,
                                  const char* overrideValue) noexcept {
        const unsigned detected = hardwareConcurrency ? hardwareConcurrency : 4u;
        const int fallback = static_cast<int>((std::min)(16u, (std::max)(4u, detected)));
        if (!overrideValue || !*overrideValue) return fallback;
        errno = 0;
        char* end = nullptr;
        const long parsed = std::strtol(overrideValue, &end, 10);
        if (errno == ERANGE || end == overrideValue || !end || *end != '\0' ||
            parsed < 1 || parsed > 32) return fallback;
        return static_cast<int>(parsed);
    }
    ~PackageReader() { close(); }
    bool setScratchBudgetBytes(uint64_t bytes) {
        if(isOpen()||!bytes||bytes>static_cast<uint64_t>(SIZE_MAX)||
           totalTransientBytes_->load()>bytes)return false;
        scratchBudget_=bytes;return true;
    }
    uint64_t peakScratchBytes() const noexcept {return scratchPeak_.load();}
    uint64_t activeScratchBytes() const noexcept {return scratchUsed_.load();}
    uint64_t activeDecodedBlockBytes() const noexcept {return liveBlockBytes_->load();}
    uint64_t activeTransientBytes() const noexcept {return totalTransientBytes_->load();}
    uint64_t scratchRejections() const noexcept {return scratchRejected_.load();}
    // Admission limits apply to explicit directory storage and individual blocks.
    // Configure before opening; these are not aggregate process-memory limits.
    bool setReconstructionLimits(uint64_t directoryBytes,uint64_t blockBytes) {
        if(isOpen()||!directoryBytes||!blockBytes||
           directoryBytes>static_cast<uint64_t>(SIZE_MAX)||
           blockBytes>static_cast<uint64_t>(UINT32_MAX))return false;
        directoryBudget_=directoryBytes;blockBudget_=blockBytes;return true;
    }

    bool open(const std::string& path, std::string& error) {
        std::unique_lock<std::shared_mutex> lifecycle(lifecycleMutex_);
        closeUnlocked();
        scratchPeak_.store(0);scratchRejected_.store(0);lastStatsBucket_.store(0,std::memory_order_relaxed);
        file_ = std::fopen(path.c_str(), "rb");
        if (!file_) { error = "REAPSELF package open failed"; return false; }
        char magic[6]{};
        uint32_t version = 0, tensorCount = 0;
        uint64_t metadataBytes = 0;
        if (std::fread(magic, 1, 6, file_) != 6 || std::memcmp(magic, "REAPSC", 6) != 0 ||
            !read32(file_, version) || version != 2 || !read64(file_, metadataBytes) ||
            metadataBytes > (1ull << 30)) {
            error = "unsupported REAPSELF header"; closeUnlocked(); return false;
        }
        const uint64_t packageBytes=fileSize();
        const uint64_t metadataStart=tell();
        // Prove that metadata AND the mandatory tensor-count field fit in the
        // file before allocating metadataBytes.  Comparing metadataBytes with
        // the whole file size alone allowed a truncated package to trigger a
        // large allocation and only fail at the subsequent tensor-count read.
        if(metadataStart==UINT64_MAX||metadataStart>packageBytes||
           packageBytes-metadataStart<sizeof(uint32_t)||
           metadataBytes>packageBytes-metadataStart-sizeof(uint32_t)||
           metadataBytes>directoryBudget_||metadataBytes>SIZE_MAX){
            error="REAPSELF metadata extent or budget invalid";closeUnlocked();return false;
        }
        uint64_t directoryUsed=metadataBytes;
        try { metadata_.resize(static_cast<size_t>(metadataBytes)); }
        catch (...) { error="REAPSELF metadata allocation failed";closeUnlocked();return false; }
        if (metadataBytes && std::fread(metadata_.data(), 1, metadata_.size(), file_) != metadata_.size()) {
            error = "REAPSELF metadata truncated"; closeUnlocked(); return false;
        }
        if (!ValidUtf8Text(metadata_.data(), metadata_.size())) {
            error = "REAPSELF metadata is not valid UTF-8 text"; closeUnlocked(); return false;
        }
        if (!read32(file_, tensorCount) || tensorCount > (1u << 20)) {
            error = "REAPSELF tensor directory invalid"; closeUnlocked(); return false;
        }
        tensors_.clear();
        const uint64_t tensorStorage=uint64_t(tensorCount)*sizeof(Tensor);
        // Duplicate-name detection owns a second string per tensor plus hash
        // nodes and buckets. Reserve and charge that auxiliary directory before
        // allocating it; charging only Tensor objects understated peak memory.
        constexpr uint64_t kNameHashNodeOverhead =
            sizeof(std::string) + 5ull * sizeof(void*);
        const uint64_t hashStorage=uint64_t(tensorCount)*kNameHashNodeOverhead;
        if(directoryUsed>directoryBudget_ ||
           tensorStorage>directoryBudget_-directoryUsed ||
           hashStorage>directoryBudget_-directoryUsed-tensorStorage){
            error="REAPSELF tensor directory budget exceeded";closeUnlocked();return false;
        }
        directoryUsed+=tensorStorage+hashStorage;
        std::unordered_set<std::string> tensorNames;
        try {
            tensors_.reserve(tensorCount);
            tensorNames.reserve(tensorCount);
        } catch (...) { error="REAPSELF tensor directory allocation failed";closeUnlocked();return false; }
        for (uint32_t i = 0; i < tensorCount; ++i) {
            uint32_t nameBytes = 0; uint64_t blockStart = 0, blockCount = 0;
            if (!read32(file_, nameBytes) || nameBytes > (1u << 20)) { error = "REAPSELF tensor name invalid"; closeUnlocked(); return false; }
            const uint64_t nameStorage=uint64_t(nameBytes)*2u;
            if(directoryUsed>directoryBudget_ || nameStorage>directoryBudget_-directoryUsed){error="REAPSELF name budget exceeded";closeUnlocked();return false;}
            // One copy belongs to Tensor::name and one to the duplicate-name
            // set. The hash-node and string-object overhead was reserved above.
            directoryUsed+=nameStorage;
            Tensor t;
            try { t.name.resize(nameBytes); }
            catch (...) { error="REAPSELF tensor-name allocation failed";closeUnlocked();return false; }
            if (nameBytes && std::fread(t.name.data(), 1, nameBytes, file_) != nameBytes) { error = "REAPSELF tensor directory truncated"; closeUnlocked(); return false; }
            if (!read64(file_, blockStart) || !read64(file_, blockCount)) { error = "REAPSELF tensor block map truncated"; closeUnlocked(); return false; }
            if(t.name.empty()||!ValidUtf8Text(t.name.data(),t.name.size())){error="REAPSELF tensor name is empty or invalid UTF-8";closeUnlocked();return false;}
            try {
                if(!tensorNames.insert(t.name).second){error="REAPSELF duplicate or empty tensor name";closeUnlocked();return false;}
                t.blockStart = blockStart; t.blockCount = blockCount;
                tensors_.push_back(std::move(t));
            } catch (...) { error="REAPSELF tensor directory growth failed";closeUnlocked();return false; }
        }
        payloadStart_ = tell();
        const uint64_t end = fileSize();
        if (end < 4) { error = "REAPSELF records missing"; closeUnlocked(); return false; }
        uint32_t recordCount32 = 0;
        if (!seek(end - 4) || !read32(file_, recordCount32) ||
            end < 4 + uint64_t(recordCount32) * 29ull) {
            error = "REAPSELF record directory invalid"; closeUnlocked(); return false;
        }
        recordCount_ = recordCount32;
        recordStart_ = end - 4 - recordCount_ * 29ull;
        if (recordStart_ < payloadStart_ + 4u) { error = "REAPSELF payload bounds invalid"; closeUnlocked(); return false; }
        // The writer stores a count prefix immediately before the fixed-width
        // records and repeats it in the footer. Validate both copies; exclude
        // the prefix from the encoded payload extent.
        uint32_t directoryCount = 0;
        if (!seek(recordStart_ - 4) || !read32(file_, directoryCount) ||
            directoryCount != recordCount32) {
            error = "REAPSELF record directory count mismatch"; closeUnlocked(); return false;
        }
        payloadBytes_ = recordStart_ - 4u - payloadStart_;
        // Keep the compact record directory resident.  Range reads are issued
        // once per quantized tile; seeking through the on-disk directory for
        // every candidate record turns package-only inference into metadata-I/O
        // bound execution.  The directory is bounded by the package's record
        // count and contains no decoded payload bytes.
        records_.clear();
        const uint64_t recordStorage=recordCount_*(sizeof(Record)+sizeof(uint64_t));
        if(directoryUsed>directoryBudget_ ||
           recordStorage>directoryBudget_-directoryUsed || recordStorage>SIZE_MAX){
            error="REAPSELF record directory budget exceeded";closeUnlocked();return false;
        }
        directoryUsed += recordStorage;
        try { records_.resize(static_cast<size_t>(recordCount_)); }
        catch (...) { error="REAPSELF record directory allocation failed";closeUnlocked();return false; }
        if (!seekFile(file_, recordStart_)) { error = "REAPSELF record directory seek failed"; closeUnlocked(); return false; }
        for (uint64_t i = 0; i < recordCount_; ++i) {
            Record& r = records_[static_cast<size_t>(i)];
            if (!read64(file_, r.logicalOffset) || !read64(file_, r.payloadOffset) ||
                !read32(file_, r.decodedBytes) || !read32(file_, r.encodedBytes) ||
                !read32(file_, r.ref)) {
                error = "REAPSELF record directory truncated";
                closeUnlocked();
                return false;
            }
            uint8_t e = 0;
            if (std::fread(&e, 1, 1, file_) != 1) {
                error = "REAPSELF record encoding missing";
                closeUnlocked();
                return false;
            }
            r.enc = static_cast<Enc>(e);
            const uint64_t payloadBytes=payloadBytes_;
            bool valid=r.decodedBytes!=0 && r.logicalOffset<=UINT64_MAX-r.decodedBytes &&
                r.payloadOffset<=payloadBytes && r.encodedBytes<=payloadBytes-r.payloadOffset;
            switch(r.enc){
            case Enc::Raw: valid=valid&&r.ref==0&&r.encodedBytes==r.decodedBytes;break;
            case Enc::Zero: valid=valid&&r.ref==0&&r.encodedBytes==0;break;
            case Enc::Constant: valid=valid&&r.ref==0&&r.encodedBytes==1;break;
            case Enc::Repeat: valid=valid&&r.ref>0&&r.ref<=r.decodedBytes&&r.encodedBytes==r.ref;break;
            case Enc::Dictionary: valid=valid&&r.payloadOffset==0&&r.encodedBytes==0&&r.ref<i&&
                records_[r.ref].enc==Enc::Raw&&
                records_[r.ref].encodedBytes==records_[r.ref].decodedBytes&&
                records_[r.ref].decodedBytes==r.decodedBytes;break;
            case Enc::Delta: case Enc::Bitpack: {
                const bool delta=r.enc==Enc::Delta;
                const uint64_t count=r.decodedBytes?uint64_t(r.decodedBytes)-(delta?1u:0u):0;
                valid=valid&&r.ref>=1&&r.ref<=8&&
                    r.encodedBytes==(count*r.ref+7)/8+(delta?1u:0u);
                break;
            }
            case Enc::Entropy: case Enc::Rle: case Enc::Lz: valid=valid&&r.ref==0&&r.encodedBytes>0;break;
            default: valid=false;break;
            }
            if(!valid||uint64_t(r.decodedBytes)+r.encodedBytes>blockBudget_){
                error="REAPSELF invalid record geometry or block budget at "+std::to_string(i);closeUnlocked();return false;
            }
        }
        const uint64_t tensorRangeScratchBytes =
            uint64_t(tensors_.size()) * sizeof(std::pair<uint64_t,uint64_t>);
        if (directoryUsed > directoryBudget_ ||
            tensorRangeScratchBytes > directoryBudget_ - directoryUsed) {
            error = "REAPSELF tensor-range validation budget exceeded"; closeUnlocked(); return false;
        }
        directoryUsed += tensorRangeScratchBytes;
        std::vector<std::pair<uint64_t,uint64_t>> tensorBlockRanges;
        try { tensorBlockRanges.reserve(tensors_.size()); }
        catch (...) { error="REAPSELF tensor-range allocation failed";closeUnlocked();return false; }
        for(const auto& t:tensors_){
            if(t.blockStart>recordCount_||t.blockCount>recordCount_-t.blockStart){
                error="REAPSELF tensor block range invalid";closeUnlocked();return false;
            }
            if(t.blockCount) tensorBlockRanges.emplace_back(t.blockStart,t.blockStart+t.blockCount);
        }
        std::sort(tensorBlockRanges.begin(),tensorBlockRanges.end());
        uint64_t nextOwnedBlock=0;
        for(const auto& range:tensorBlockRanges){
            if(range.first<nextOwnedBlock){
                error="REAPSELF overlapping tensor block ownership";closeUnlocked();return false;
            }
            if(range.first!=nextOwnedBlock){
                error="REAPSELF unowned record directory entry";closeUnlocked();return false;
            }
            nextOwnedBlock=range.second;
        }
        if(nextOwnedBlock!=recordCount_){
            error="REAPSELF unowned record directory entry";closeUnlocked();return false;
        }
        // recordStorage above reserves both Record objects and the uint64_t
        // logical-order index, so do not charge the index a second time.
        try { recordOrder_.resize(static_cast<size_t>(recordCount_)); }
        catch (...) { error="REAPSELF logical-order allocation failed";closeUnlocked();return false; }
        std::iota(recordOrder_.begin(), recordOrder_.end(), uint64_t{0});
        std::sort(recordOrder_.begin(), recordOrder_.end(),
                  [&](uint64_t a, uint64_t b) {
                      return records_[static_cast<size_t>(a)].logicalOffset <
                             records_[static_cast<size_t>(b)].logicalOffset;
                  });
        uint64_t previousEnd=0;
        bool first=true;
        for(auto idx:recordOrder_){
            const auto& r=records_[static_cast<size_t>(idx)];
            if(!first&&r.logicalOffset<previousEnd){error="REAPSELF overlapping logical records";closeUnlocked();return false;}
            previousEnd=r.logicalOffset+r.decodedBytes;first=false;
        }
        // The scheduler starts with zero host capacity. Bind its reservation
        // ceiling to the same configured transient workspace budget.
        if (!beaconism_.configureHostBudget(static_cast<size_t>((std::min)(scratchBudget_, static_cast<uint64_t>(SIZE_MAX))))) {
            error="REAPSELF host reservation budget unavailable";closeUnlocked();return false;
        }
        // Payload extents are independently owned. Zero-byte dictionary records
        // carry references only and are excluded from overlap accounting.
        std::sort(recordOrder_.begin(), recordOrder_.end(),
                  [&](uint64_t a, uint64_t b) {
                      return records_[static_cast<size_t>(a)].payloadOffset <
                             records_[static_cast<size_t>(b)].payloadOffset;
                  });
        uint64_t previousPayloadEnd=0;
        for(auto idx:recordOrder_){
            const auto& r=records_[static_cast<size_t>(idx)];
            if(!r.encodedBytes) continue;
            if(r.payloadOffset<previousPayloadEnd){
                error="REAPSELF overlapping encoded payload records";closeUnlocked();return false;
            }
            if(r.payloadOffset!=previousPayloadEnd){
                error="REAPSELF unowned encoded payload bytes";closeUnlocked();return false;
            }
            previousPayloadEnd=r.payloadOffset+r.encodedBytes;
        }
        const uint64_t payloadBytes=payloadBytes_;
        if(previousPayloadEnd!=payloadBytes){
            error="REAPSELF unowned encoded payload bytes";closeUnlocked();return false;
        }
        std::sort(recordOrder_.begin(), recordOrder_.end(),
                  [&](uint64_t a, uint64_t b) {
                      return records_[static_cast<size_t>(a)].logicalOffset <
                             records_[static_cast<size_t>(b)].logicalOffset;
                  });
        path_ = path;
        try { fileGeneration_=std::make_shared<const uint8_t>(0); }
        catch (...) { error="REAPSELF reader generation allocation failed"; closeUnlocked(); return false; }
        // Beaconism rejects packageId=0 as unbound. This scheduler belongs
        // exclusively to this reader, so a monotonic, reader-local package
        // session identifier separates old/unloaded generations without an
        // expensive whole-model file hash on every open().
        if (nextPackageScope_ == UINT64_MAX) {
            error="REAPSELF package session identity exhausted";
            closeUnlocked(); return false;
        }
        activePackageScope_ = ++nextPackageScope_;
        const char* ml = std::getenv("RAWRXD_REAPSELF_MEMORYLESS");
        memoryless_ = ml && ml[0] == '1' && ml[1] == '\0';
        // Keep the residency scheduler's speculative metadata policy
        // consistent with package-only memoryless reconstruction.
        beaconism_.setMemorylessAccessTracking(memoryless_);
        recordDiskCacheEnabled_ = false;
        if (const char* dc = std::getenv("RAWRXD_REAPSELF_DISK_CACHE"))
            recordDiskCacheEnabled_ = !memoryless_ && dc[0] == '1' && dc[1] == '\0';
        if (const char* mib = std::getenv("RAWRXD_REAPSELF_CACHE_MIB")) {
            char* end = nullptr;
            const unsigned long long value = std::strtoull(mib, &end, 10);
            if (end && *end == '\0' && value > 0 && value <= UINT64_MAX/(1024ull*1024ull))
                cacheBudgetBytes_.store(value * 1024ull * 1024ull,
                                        std::memory_order_relaxed);
        }
        return true;
    }

    void close() {
        std::unique_lock<std::shared_mutex> lifecycle(lifecycleMutex_);
        closeUnlocked();
    }
    void closeUnlocked() {
        // Stop workers BEFORE taking cacheMutex_: a worker mid-acquireBlock may
        // need cacheMutex_ to publish, so joining under the lock would deadlock.
        if (pool_) { pool_->stop(); pool_.reset(); }
        // This reader's scheduler uses record keys scoped to its own package.
        // Retire the prior package's speculation before another file is opened.
        if (activePackageScope_ != 0)
            beaconism_.forgetPackagePrediction(activePackageScope_);
        activePackageScope_ = 0;
        if (fileGeneration_) {
            auto& slot=threadPackageSlot();
            if (slot.generation.lock()==fileGeneration_) slot.reset();
            fileGeneration_.reset();
        }
        if (file_) std::fclose(file_);
        file_ = nullptr; metadata_.clear(); tensors_.clear(); records_.clear(); recordOrder_.clear(); path_.clear();
        recordDiskCacheEnabled_ = false;
        {
            std::lock_guard<std::mutex> lk(recordCacheMu_);
            recordCache_.clear();
            recordLru_.clear();
            recordCacheBytes_=0;
            recordCacheClock_=0;
        }
        {
            std::lock_guard<std::mutex> lk(recordDiskMu_);
            packageIdCache_.clear();
        }
        payloadStart_ = recordStart_ = recordCount_ = payloadBytes_ = 0;
        std::lock_guard<std::mutex> lock(cacheMutex_);
        blockCache_.clear();
        cacheLru_.clear();
        inflight_.clear();
        cacheBytes_ = 0;
        accessClock_ = 0;
        cacheHits_.store(0, std::memory_order_relaxed);
        uniqueDecodes_.store(0, std::memory_order_relaxed);
        decodeEvents_.store(0, std::memory_order_relaxed);
        decodedBytes_.store(0, std::memory_order_relaxed);
        blockRequests_.store(0, std::memory_order_relaxed);
        repeatedBlockRequests_.store(0, std::memory_order_relaxed);
        prefetchRequests_.store(0, std::memory_order_relaxed);
        seenBlocks_.clear();
        decodedBlocks_.clear();
    }

    bool isOpen() const noexcept { return file_ != nullptr; }
    const std::string& metadataJson() const noexcept { return metadata_; }
    uint64_t recordCount() const noexcept { return recordCount_; }
    size_t tensorCount() const {
        std::shared_lock<std::shared_mutex> lifecycle(lifecycleMutex_);
        return tensors_.size();
    }
    std::string tensorName(size_t index) const {
        std::shared_lock<std::shared_mutex> lifecycle(lifecycleMutex_);
        return index < tensors_.size() ? tensors_[index].name : std::string{};
    }

    void setCacheBudgetBytes(uint64_t bytes) {
        {
            std::lock_guard<std::mutex> lock(cacheMutex_);
            cacheBudgetBytes_.store(bytes, std::memory_order_relaxed);
            trimCacheLocked();
        }
        {
            std::lock_guard<std::mutex> lock(recordCacheMu_);
            recordCacheBudgetBytes_ = static_cast<size_t>((std::min)(bytes, uint64_t(256) << 20));
            recordCacheTrimLocked();
        }
    }
    uint64_t cacheHits() const noexcept { return cacheHits_.load(std::memory_order_relaxed); }
    // Number of successful block reconstructions, including re-decodes after
    // eviction.  uniqueDecodes() below is intentionally distinct: it counts
    // package block identities decoded at least once.
    uint64_t decodeEvents() const noexcept { return decodeEvents_.load(std::memory_order_relaxed); }
    // In memoryless mode unique identity history is intentionally not retained.
    uint64_t uniqueDecodes() const noexcept { return uniqueDecodes_.load(std::memory_order_relaxed); }
    uint64_t decodedBytes() const noexcept { return decodedBytes_.load(std::memory_order_relaxed); }
    bool isMemoryless() const noexcept { return memoryless_; }
    uint64_t cacheBudgetBytes() const noexcept { return cacheBudgetBytes_.load(std::memory_order_relaxed); }
    uint64_t blockRequests() const noexcept { return blockRequests_.load(std::memory_order_relaxed); }
    uint64_t repeatedBlockRequests() const noexcept { return repeatedBlockRequests_.load(std::memory_order_relaxed); }
    uint64_t uniqueBlockIdentities() const noexcept {
        std::lock_guard<std::mutex> lock(cacheMutex_);
        return seenBlocks_.size();
    }
    uint64_t prefetchRequests() const noexcept { return prefetchRequests_.load(std::memory_order_relaxed); }
    // D10-G: GPU entropy execution counters.
    uint64_t entropyAttempts() const noexcept { return entropyAttempts_.load(std::memory_order_relaxed); }
    uint64_t entropyCompletions() const noexcept { return entropyCompletions_.load(std::memory_order_relaxed); }
    uint64_t entropyFallbacks() const noexcept { return entropyFallbacks_.load(std::memory_order_relaxed); }
    uint64_t entropyBytes() const noexcept { return entropyBytes_.load(std::memory_order_relaxed); }
    uint64_t entropyParityFailures() const noexcept { return entropyParityFails_.load(std::memory_order_relaxed); }
    // Configure before starting reconstruction workers. Strict mode applies to
    // host-visible entropy decoding, not the separate device lease API.
    void setStrictHostEntropyGpu(bool enabled) noexcept { strictHostEntropyGpu_.store(enabled); }

    // D10-E: optional native GPU entropy decoder (byte-exact vs CPU). When set,
    // Entropy (0x07) blocks are reconstructed on GPU first; on failure the
    // canonical CPU decoder is used. Production keeps the decoded buffer
    // device-resident; this callback may read back for validation.
    void setGpuDecoder(std::function<bool(const uint8_t*, size_t, uint8_t*, size_t)> fn) {
        gpuDecoder_ = std::move(fn);
    }

    // Decode every package record without retaining a full reconstructed model.
    bool verifyAllRecords(uint64_t& verified, uint64_t& decoded, std::string& error, std::string* digest = nullptr) {
        verified = decoded = 0;
        if (digest) digest->clear();
        ::deep2::Sha256 hash;
        if (!file_ || !recordCount_) { error = "REAPSELF empty or closed package"; return false; }
        try {
            std::vector<uint8_t> scratch;
            for (uint64_t i : recordOrder_) {
                Record r{};
                if (!readRecord(i, r) || !r.decodedBytes ||
                    decoded > UINT64_MAX - r.decodedBytes) {
                    error = "REAPSELF invalid record " + std::to_string(i); return false;
                }
                scratch.resize(r.decodedBytes);
                if (!readLogicalRange(r.logicalOffset, r.decodedBytes, scratch.data(), error))
                    return false;
                if (digest) hash.update(scratch.data(), scratch.size());
                decoded += r.decodedBytes;
                ++verified;
            }
        } catch (...) { error = "REAPSELF verification allocation or decode failed"; return false; }
        if (digest) *digest = ::deep2::hex32(hash.finish());
        return true;
    }

    bool readLogicalRange(uint64_t offset, uint64_t bytes, void* dst, std::string& error) {
        return readLogicalRange(offset, bytes, dst, error, std::stop_token{});
    }

    bool readLogicalRange(uint64_t offset, uint64_t bytes, void* dst,
                          std::string& error, std::stop_token stop) {
        std::shared_lock<std::shared_mutex> lifecycle(lifecycleMutex_);
        error.clear();
        if (!file_ || (!dst && bytes)) { error = "REAPSELF reader not open"; return false; }
        if (stop.stop_requested()) { error = "REAPSELF range read cancelled"; return false; }
        if (bytes == 0) return true;
        if(bytes>SIZE_MAX||offset>UINT64_MAX-bytes){error="REAPSELF logical range overflow";return false;}
        if(bytes>scratchBudget_){scratchRejected_.fetch_add(1,std::memory_order_relaxed);error="REAPSELF logical range exceeds scratch budget";return false;}
        uint8_t* out = static_cast<uint8_t*>(dst);
        // Collect the bounded range directory first. Decode/copy/release each
        // block in order so a zero-cache request never retains multiple decoded
        // blocks after their individual scratch reservations have been released.
        // Separate readLogicalRange calls may still execute concurrently.
        struct Item { uint64_t idx; Record r; };
        constexpr uint64_t kPerItemAdmissionBytes =
            sizeof(Item)+sizeof(std::shared_ptr<const Block>)+sizeof(std::string);
        // std::vector growth may reserve up to roughly twice its live size;
        // retain that headroom so the item directory cannot consume the full
        // scratch budget before block leases and result arrays are admitted.
        // Reserve half the per-reader scratch budget for range metadata and
        // result directories; the other half remains available to concurrent
        // block decoders. The reservation is shared across concurrent reads.
        const uint64_t maxItems=scratchBudget_/(4u*kPerItemAdmissionBytes);
        ScratchLease rangeScratch(*this, 0);
        if (!rangeScratch) {
            error="REAPSELF range scratch admission failed";
            return false;
        }
        std::vector<Item> items;
        const uint64_t initialCapacity=(std::min)(uint64_t{16},maxItems);
        if (initialCapacity) {
            const uint64_t initialCharge=initialCapacity*2u*kPerItemAdmissionBytes;
            if (!rangeScratch.growTo(initialCharge)) {
                error="REAPSELF range directory exceeds shared scratch budget";
                return false;
            }
            try { items.reserve(static_cast<size_t>(initialCapacity)); }
            catch (...) { error="REAPSELF range directory allocation failed";return false; }
            if (items.capacity()>initialCapacity &&
                !rangeScratch.growTo(uint64_t(items.capacity())*2u*kPerItemAdmissionBytes)) {
                error="REAPSELF range directory capacity exceeds shared scratch budget";
                return false;
            }
        }
        const uint64_t rangeEnd = offset + bytes;
        auto firstIt = std::lower_bound(recordOrder_.begin(), recordOrder_.end(), offset,
            [&](uint64_t idx, uint64_t value) {
                return records_[static_cast<size_t>(idx)].logicalOffset < value;
            });
        if (firstIt != recordOrder_.begin()) --firstIt;
        if (memoryless_) {
            // Validate coverage before touching output, then hold only one
            // decoded block at a time. A decode failure invalidates the range.
            auto walk = [&](bool copy) {
                uint64_t covered=offset;
                for(auto it=firstIt;it!=recordOrder_.end()&&covered<rangeEnd;++it){
                    Record r{};
                    if(!readRecord(*it,r)||r.logicalOffset>UINT64_MAX-r.decodedBytes) return false;
                    const auto end=r.logicalOffset+r.decodedBytes;
                    if(end<=offset)continue;
                    if(r.logicalOffset>=rangeEnd)break;
                    const auto begin=(std::max)(offset,r.logicalOffset), stop=(std::min)(rangeEnd,end);
                    if(begin!=covered||stop<=begin)return false;
                    if(copy){
                        blockRequests_.fetch_add(1,std::memory_order_relaxed);
                        auto block=acquireBlock(*it,error);
                        if(!block||block->size()!=r.decodedBytes)return false;
                        std::memcpy(out+static_cast<size_t>(begin-offset),block->data()+static_cast<size_t>(begin-r.logicalOffset),static_cast<size_t>(stop-begin));
                    }
                    covered=stop;
                }
                return covered==rangeEnd;
            };
            if(!walk(false)||!walk(true)){
                // Never let callers mistake a partially reconstructed tensor
                // range for successfully decoded model weights.
                std::memset(out,0,static_cast<size_t>(bytes));
                if(error.empty())error="REAPSELF memoryless range failed";
                return false;
            }
            return true;
        }
        for (auto it = firstIt; it != recordOrder_.end(); ++it) {
            const uint64_t i = *it;
            Record r{};
            if (!readRecord(i, r)) { error = "REAPSELF record read failed"; return false; }
            if (r.logicalOffset > UINT64_MAX - r.decodedBytes) {
                error = "REAPSELF record logical range overflow at " + std::to_string(i);
                return false;
            }
            const uint64_t recordEnd = r.logicalOffset + r.decodedBytes;
            if (r.logicalOffset >= rangeEnd) break;
            if (recordEnd <= offset)
                continue;
            const uint64_t begin = (std::max)(offset, r.logicalOffset);
            const uint64_t end = (std::min)(rangeEnd, recordEnd);
            if (begin >= end) continue;
            blockRequests_.fetch_add(1, std::memory_order_relaxed);
            {
                std::lock_guard<std::mutex> lock(cacheMutex_);
                // Telemetry identity tracking is deliberately bounded: these
                // sets must never grow with the lifetime or size of a model.
                constexpr size_t kMaxTrackedBlockIdentities = 65536;
                if (seenBlocks_.find(i) != seenBlocks_.end()) {
                    repeatedBlockRequests_.fetch_add(1, std::memory_order_relaxed);
                } else if (seenBlocks_.size() < kMaxTrackedBlockIdentities) {
                    try { seenBlocks_.insert(i); } catch (...) { /* telemetry is non-critical */ }
                }
            }
            if(items.size()>=maxItems){
                scratchRejected_.fetch_add(1,std::memory_order_relaxed);
                error="REAPSELF range block directory exceeds scratch budget";return false;
            }
            if (items.size()==items.capacity()) {
                const uint64_t oldCapacity=items.capacity();
                const uint64_t grown=oldCapacity
                    ? (oldCapacity>maxItems/2 ? maxItems : oldCapacity*2)
                    : 1;
                const uint64_t nextCapacity=(std::min)(maxItems,grown);
                if (!nextCapacity ||
                    !rangeScratch.growTo(nextCapacity*2u*kPerItemAdmissionBytes)) {
                    error="REAPSELF range directory growth exceeds shared scratch budget";
                    return false;
                }
                try { items.reserve(static_cast<size_t>(nextCapacity)); }
                catch (...) { error="REAPSELF range directory allocation failed";return false; }
                if (items.capacity()>nextCapacity &&
                    !rangeScratch.growTo(uint64_t(items.capacity())*2u*kPerItemAdmissionBytes)) {
                    error="REAPSELF range directory capacity exceeds shared scratch budget";
                    return false;
                }
            }
            try { items.push_back({i, r}); }
            catch (...) { error="REAPSELF range directory allocation failed";return false; }
        }
        uint64_t covered=offset;
        for(const auto& item:items){
            const auto begin=(std::max)(offset,item.r.logicalOffset);
            const auto end=(std::min)(rangeEnd,item.r.logicalOffset+item.r.decodedBytes);
            if(begin!=covered){error="REAPSELF logical coverage gap";return false;}
            covered=end;
        }
        if(covered!=rangeEnd){error="REAPSELF incomplete logical coverage";return false;}
        // Keep one decoded block alive per range read.  The previous
        // parallel fan-out retained every decoded shared_ptr until the whole
        // range completed, after each per-block ScratchLease had been released.
        // That allowed a zero-cache range spanning large blocks to exceed its
        // scratch budget even though each individual decode passed admission.
        // Independent PackageReader requests remain concurrent; this request
        // copies and releases each immutable block before acquiring the next.
        // 085: bounded, env-gated fine-grained reconstruction profiling. Emits a
        // one-line counter snapshot every ~20 block requests so a bounded run
        // reveals unique vs repeated reconstruction, cache hits, decoded bytes,
        // and entropy GPU attempt/completion/fallback counts in real time.
        if (const char* st = std::getenv("RAWRXD_REAPSELF_STATS"); st && st[0] == '1' && st[1] == '\0') {
            const uint64_t reqs = blockRequests_.load(std::memory_order_relaxed);
            if (claimStatsSnapshot(lastStatsBucket_, reqs)) {
                // ZA10: one-shot codec histogram (non-Entropy codecs explain CPU decode cost).
                static std::atomic<bool> s_hist{false};
                if (!s_hist.exchange(true)) {
                    uint64_t cnt[16]{};
                    for (const auto& rr : records_) {
                        const uint8_t e = static_cast<uint8_t>(rr.enc);
                        if (e < 16) ++cnt[e];
                    }
                    std::fprintf(stderr,
                        "[REAPSELF_CODEC] Raw=%llu Zero=%llu Constant=%llu Repeat=%llu "
                        "Dictionary=%llu Delta=%llu Bitpack=%llu Entropy=%llu Rle=%llu Lz=%llu total=%zu\n",
                        (unsigned long long)cnt[0],(unsigned long long)cnt[1],(unsigned long long)cnt[2],
                        (unsigned long long)cnt[3],(unsigned long long)cnt[4],(unsigned long long)cnt[5],
                        (unsigned long long)cnt[6],(unsigned long long)cnt[7],(unsigned long long)cnt[8],
                        (unsigned long long)cnt[9], records_.size());
                }
                const uint64_t ud = uniqueDecodes_.load(std::memory_order_relaxed);
                const uint64_t de = decodeEvents_.load(std::memory_order_relaxed);
                uint64_t cachedBytes=0;
                { std::lock_guard<std::mutex> lock(cacheMutex_); cachedBytes=cacheBytes_; }
                std::fprintf(stderr,
                    "[REAPSELF_STATS] block_requests=%llu repeated=%llu cache_hits=%llu "
                    "unique_decodes=%llu decode_events=%llu redecode=%llu amp=%.2fx decoded_bytes=%llu "
                    "entropy_attempts=%llu entropy_completions=%llu entropy_fallbacks=%llu "
                    "cache_bytes=%llu budget=%llu\n",
                    (unsigned long long)reqs,
                    (unsigned long long)repeatedBlockRequests_.load(std::memory_order_relaxed),
                    (unsigned long long)cacheHits_.load(std::memory_order_relaxed),
                    (unsigned long long)ud,
                    (unsigned long long)de,
                    (unsigned long long)(de - ud),
                    ud ? (double)de / (double)ud : 0.0,
                    (unsigned long long)decodedBytes_.load(std::memory_order_relaxed),
                    (unsigned long long)entropyAttempts_.load(std::memory_order_relaxed),
                    (unsigned long long)entropyCompletions_.load(std::memory_order_relaxed),
                    (unsigned long long)entropyFallbacks_.load(std::memory_order_relaxed),
                    (unsigned long long)cachedBytes,
                    (unsigned long long)cacheBudgetBytes_.load(std::memory_order_relaxed));
                std::fflush(stderr);
            }
        }
        uint64_t copied = 0;
        for (size_t k = 0; k < items.size(); ++k) {
            if (stop.stop_requested()) { error = "REAPSELF range read cancelled"; return false; }
            const Record& r = items[k].r;
            std::string blockError;
            auto block = acquireBlock(items[k].idx, blockError);
            if (stop.stop_requested()) { error = "REAPSELF range read cancelled"; return false; }
            if (!block && r.decodedBytes > 0) {
                error = blockError.empty() ? "REAPSELF block decode failed" : blockError;
                return false;
            }
            const uint64_t begin = (std::max)(offset, r.logicalOffset);
            const uint64_t end = (std::min)(rangeEnd, r.logicalOffset + r.decodedBytes);
            const size_t srcOff = static_cast<size_t>(begin - r.logicalOffset);
            const size_t len = static_cast<size_t>(end - begin);
            if (!block || srcOff > block->size() || len > block->size() - srcOff) {
                error = "REAPSELF decoded block range invalid";
                return false;
            }
            // Copy before releasing this request's only decoded block lease.
            std::memcpy(out + (begin - offset), block->data() + srcOff, len);
            copied += len;
            block.reset();
        }
        if (copied != bytes) { error = "REAPSELF logical range not fully mapped"; return false; }
        return true;
    }

    // BC03: persistent bounded worker pool. parallelFor runs fn(k) for k in
    // [0,n) concurrently (or sequentially for small n / single worker).
    void parallelFor(size_t n, const std::function<void(size_t)>& fn) {
        std::shared_lock<std::shared_mutex> lifecycle(lifecycleMutex_);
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
        std::shared_lock<std::shared_mutex> lifecycle(lifecycleMutex_);
        if (memoryless_) return 0;
        if (!file_ || bytes == 0 || offset>UINT64_MAX-bytes) return 0;
        const bool trace = [] { const char* e = std::getenv("RAWRXD_PREFETCH_TRACE");
            return e && e[0] == '1' && e[1] == '\0'; }();
        if (trace) std::fprintf(stderr, "[REAP_PREFETCH] begin offset=%llu bytes=%llu\n",
                                (unsigned long long)offset, (unsigned long long)bytes);
        uint64_t prefetched = 0;
        std::string error;
        const uint64_t rangeEnd = offset + bytes; // checked before prefetch
        auto firstIt = std::lower_bound(recordOrder_.begin(), recordOrder_.end(), offset,
            [&](uint64_t idx, uint64_t value) {
                return records_[static_cast<size_t>(idx)].logicalOffset < value;
            });
        if (firstIt != recordOrder_.begin()) --firstIt;
        for (auto it = firstIt; it != recordOrder_.end(); ++it) {
            const uint64_t i = *it;
            Record r{};
            if (!readRecord(i, r) || !r.decodedBytes ||
                r.logicalOffset > UINT64_MAX - r.decodedBytes) break;
            const uint64_t recordEnd = r.logicalOffset + r.decodedBytes;
            if (r.logicalOffset >= rangeEnd) break;
            if (recordEnd <= offset)
                continue;
            {
                std::lock_guard<std::mutex> lock(cacheMutex_);
                if (blockCache_.find(i) != blockCache_.end()) continue;  // resident
            }
            if (trace) std::fprintf(stderr, "[REAP_PREFETCH] acquire_begin record=%llu logical=%llu encoded=%llu decoded=%llu\n",
                                    (unsigned long long)i, (unsigned long long)r.logicalOffset,
                                    (unsigned long long)r.encodedBytes, (unsigned long long)r.decodedBytes);
            const auto acquired = acquireBlock(i, error);
            if (acquired) ++prefetched;
            if (trace) std::fprintf(stderr, "[REAP_PREFETCH] acquire_end record=%llu ok=%d error=%s\n",
                                    (unsigned long long)i, acquired ? 1 : 0,
                                    error.c_str());
        }
        prefetchRequests_.fetch_add(prefetched, std::memory_order_relaxed);
        if (trace) std::fprintf(stderr, "[REAP_PREFETCH] end resident=%llu\n",
                                (unsigned long long)prefetched);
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
                // Multiple callers may wait for the shared queue to become
                // idle. Wake every waiter after each completion so none can
                // remain asleep after the final worker transition.
                done.notify_all();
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
        std::lock_guard<std::mutex> initLock(poolInitMutex_);
        if (!pool_) {
            pool_ = std::make_unique<Pool>();
            // Reconstruction is the package-only cold-start bottleneck. Keep
            // the pool bounded and parse explicit overrides strictly.
            const unsigned hw = std::thread::hardware_concurrency();
            pool_->start(resolveWorkerCount(hw, std::getenv("RAWRXD_RECON_WORKERS")));
        }
        return *pool_;
    }
    std::mutex poolInitMutex_;
    std::unique_ptr<Pool> pool_;
    std::function<bool(const uint8_t*, size_t, uint8_t*, size_t)> gpuDecoder_;
    // D10-G: GPU entropy execution counters (byte-exact validation).
    mutable std::atomic<uint64_t> entropyAttempts_{0};
    mutable std::atomic<uint64_t> entropyCompletions_{0};
    mutable std::atomic<uint64_t> entropyFallbacks_{0};
    mutable std::atomic<uint64_t> entropyBytes_{0};
    mutable std::atomic<uint64_t> entropyParityFails_{0};
    std::atomic<bool> strictHostEntropyGpu_{false};
    bool memoryless_ = false;
    mutable std::atomic<uint64_t> lastStatsBucket_{0};

    using Block = std::vector<uint8_t>;
    std::shared_ptr<std::atomic<uint64_t>> liveBlockBytes_ =
        std::make_shared<std::atomic<uint64_t>>(0);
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
            if (!memoryless_ && !strictHostEntropyGpu_ && cached != blockCache_.end()) {
                cached->second.hits = cached->second.hits == UINT64_MAX
                    ? UINT64_MAX : cached->second.hits + 1;
                cached->second.lastTouch = ++accessClock_;
                cacheLru_.splice(cacheLru_.end(), cacheLru_, cached->second.lru);
                cacheHits_.fetch_add(1, std::memory_order_relaxed);
                return cached->second.block;  // shared immutable, zero copy
            }
            auto it = inflight_.find(i);
            if (it != inflight_.end()) {
                entry = it->second;  // join an in-progress reconstruction
            } else {
                // Bound distinct in-flight identities independently of the
                // number of caller threads. Existing identities remain
                // joinable even when the admission limit has been reached.
                constexpr size_t kMaxInflightBlockDecodes = 64;
                if (inflight_.size() >= kMaxInflightBlockDecodes) {
                    error = "REAPSELF in-flight decode admission limit reached";
                    return nullptr;
                }
                try {
                    entry = std::make_shared<Inflight>();
                    inflight_.emplace(i, entry);
                } catch (...) {
                    error = "REAPSELF in-flight registry allocation failed";
                    return nullptr;
                }
                owner = true;
            }
        }
        if (owner) {
            // D10-B: allocate the final block once; decode directly into it.
            const auto decodeStart = std::chrono::steady_clock::now();
            Record r{};
            std::shared_ptr<Block> block;
            bool ok = false;
            bool decodedThisIdentity = false;
            try {
                if (readRecord(i, r) && r.decodedBytes) {
                    // Reserve output allocation for its entire shared lifetime.
                    // The counter outlives the reader if a consumer retains a block.
                    auto accounting = liveBlockBytes_;
                    const uint64_t bytes = r.decodedBytes;
                    auto total = totalTransientBytes_;
                    // Cached blocks count against the same transient ceiling.
                    // Reclaim only cache-owned blocks; active consumers retain their charge.
                    {
                        std::lock_guard<std::mutex> lock(cacheMutex_);
                        for(auto it=cacheLru_.begin();it!=cacheLru_.end();){
                            const auto usedNow=total->load();
                            if(usedNow<=scratchBudget_&&bytes<=scratchBudget_-usedNow)break;
                            auto victim=blockCache_.find(*it);
                            if(victim==blockCache_.end()){it=cacheLru_.erase(it);continue;}
                            if(victim->second.block.use_count()!=1){++it;continue;}
                            cacheBytes_-=victim->second.block->size();
                            blockCache_.erase(victim);it=cacheLru_.erase(it);
                        }
                    }
                    auto used = total->load();
                    bool admitted = false;
                    while (used <= scratchBudget_ && bytes <= scratchBudget_ - used) {
                        if (total->compare_exchange_weak(used, used + bytes)) {
                            admitted = true;
                            break;
                        }
                    }
                    if (admitted) {
                        accounting->fetch_add(bytes);
                        Block* raw = nullptr;
                        try { raw = new Block(r.decodedBytes); }
                        catch (...) { accounting->fetch_sub(bytes); total->fetch_sub(bytes); throw; }
                        block = std::shared_ptr<Block>(raw, [accounting, total, bytes](Block* p) noexcept {
                            delete p;
                            accounting->fetch_sub(bytes);
                            total->fetch_sub(bytes);
                        });
                        ok = decodeInto(i, block->data(), block->size(), 0);
                    }
                }
            } catch (...) {
                // Always reach single-flight completion and wake joiners.
                ok = false;
                block.reset();
            }
            {
                std::lock_guard<std::mutex> lock(cacheMutex_);
                inflight_.erase(i);
                if (ok && block && !memoryless_ && !strictHostEntropyGpu_ && cacheBudgetBytes_.load(std::memory_order_relaxed) >= block->size()) {
                    CacheEntry ce;
                    ce.block = block;
                    ce.hits = 1;
                    ce.lastTouch = ++accessClock_;
                    // Cache publication is optional; allocation failure must not
                    // strand single-flight waiters or corrupt LRU accounting.
                    try {
                        cacheLru_.push_back(i);
                        ce.lru = std::prev(cacheLru_.end());
                        try {
                            if (blockCache_.emplace(i, std::move(ce)).second)
                                cacheBytes_ += block->size();
                            else
                                cacheLru_.pop_back();
                        } catch (...) {
                            cacheLru_.pop_back();
                        }
                        trimCacheLocked();
                    } catch (...) { /* decoded block remains usable */ }
                }
                if (ok && !memoryless_) {
                    // Keep the diagnostic uniqueness set bounded independently
                    // of the package record count. The decode event counter
                    // remains exact; this set only backs the unique-identity
                    // diagnostic and is intentionally a bounded lower bound.
                    constexpr size_t kMaxTrackedDecodedIdentities = 65536;
                    if (decodedBlocks_.find(i) != decodedBlocks_.end()) {
                        decodedThisIdentity = false;
                    } else if (decodedBlocks_.size() < kMaxTrackedDecodedIdentities) {
                        try { decodedThisIdentity = decodedBlocks_.insert(i).second; }
                        catch (...) { decodedThisIdentity = false; }
                    }
                }
            }
            {
                std::lock_guard<std::mutex> lk(entry->m);
                entry->ok = ok;
                try {
                    entry->error = ok ? std::string{} :
                        ("REAPSELF block decode failed: rec=" + std::to_string(i));
                } catch (...) { entry->error.clear(); }
                entry->block = ok ? std::static_pointer_cast<const Block>(block) : nullptr;
                entry->done = true;
            }
            entry->cv.notify_all();
            if (!ok) { error = entry->error; return nullptr; }
            decodeEvents_.fetch_add(1, std::memory_order_relaxed);
            if (decodedThisIdentity)
                uniqueDecodes_.fetch_add(1, std::memory_order_relaxed);
            decodedBytes_.fetch_add(block->size(), std::memory_order_relaxed);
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
        uint64_t hits = 0;
        uint64_t lastTouch = 0;
    };

    void trimCacheLocked() {
        while (cacheBytes_ > cacheBudgetBytes_.load(std::memory_order_relaxed) && !cacheLru_.empty()) {
            // Beaconism policy: frequency is the primary retention signal;
            // recency breaks ties.  This keeps hot expert blocks resident even
            // when a layer sweep touches many cold blocks, while the existing
            // LRU list remains the stable tie-breaker and eviction order.
            auto victim = blockCache_.end();
            for (auto it = blockCache_.begin(); it != blockCache_.end(); ++it) {
                if (victim == blockCache_.end() ||
                    it->second.hits < victim->second.hits ||
                    (it->second.hits == victim->second.hits &&
                     it->second.lastTouch < victim->second.lastTouch))
                    victim = it;
            }
            if (victim == blockCache_.end()) break;
            cacheBytes_ -= victim->second.block->size();
            cacheLru_.erase(victim->second.lru);
            blockCache_.erase(victim);
        }
    }

    // G10: persistent reconstructed-record cache. Records are immutable and
    // package-bound, so a cache hit is integrity-safe; the key is the stable
    // record index. Frequency-aware eviction matches the Beaconism retention
    // policy and the cache is bounded by recordCacheBudgetBytes_.
    struct RecordCacheEntry {
        std::shared_ptr<const std::vector<uint8_t>> bytes;
        std::list<uint64_t>::iterator lru;
        uint64_t hits = 0, lastTouch = 0;
    };
    std::unordered_map<uint64_t, RecordCacheEntry> recordCache_;
    std::list<uint64_t> recordLru_;
    size_t recordCacheBytes_ = 0;
    std::atomic<uint64_t> ramEvictions_{0};   // G12: eviction/backpressure counter
    size_t recordCacheBudgetBytes_ = static_cast<size_t>(256) << 20;
    mutable std::mutex recordCacheMu_;
    Deep2::Beaconism::ResidencyScheduler beaconism_;   // G08/G12/G13 scheduler
    // Per-reader admission namespace (not a content-hash certification).
    // Rotates on each successfully admitted package, never zero.
    uint64_t nextPackageScope_ = 0;
    uint64_t activePackageScope_ = 0;
    // G07: async GPU decoder returning a device-resident lease id (>=0) or -1.
    std::function<int(uint64_t, const uint8_t*, size_t, size_t)> gpuDecoderAsync_;
    std::function<int(const uint8_t*, size_t)> gpuUpload_;
    std::function<std::vector<int>(const std::vector<std::vector<uint8_t>>&, const std::vector<size_t>&)> gpuDecoderBatch_;
    std::function<void(int)> gpuLeaseRelease_;
public:
    void setGpuDecoderAsync(std::function<int(uint64_t, const uint8_t*, size_t, size_t)> fn) { gpuDecoderAsync_ = std::move(fn); }
    void setGpuUpload(std::function<int(const uint8_t*, size_t)> fn) { gpuUpload_ = std::move(fn); }
    void setGpuDecoderBatch(std::function<std::vector<int>(const std::vector<std::vector<uint8_t>>&, const std::vector<size_t>&)> fn) { gpuDecoderBatch_ = std::move(fn); }
    void setGpuLeaseRelease(std::function<void(int)> fn) { gpuLeaseRelease_ = std::move(fn); }
    // Retire a device acquisition that could not be transferred to its caller.
    // Keep the release callback encapsulated in the package reader.
    void releaseDeviceLease(int lease) noexcept {
        if (lease >= 0 && gpuLeaseRelease_) {
            try { gpuLeaseRelease_(lease); } catch (...) {
                std::fprintf(stderr, "[PKG_DEVICE] lease retirement failed: %d\n", lease);
            }
        }
    }
    uint64_t recordCacheClock_ = 0;

    void recordCacheTrimLocked(size_t incoming=0) {
        const size_t limit=incoming<=recordCacheBudgetBytes_?recordCacheBudgetBytes_-incoming:0;
        while (recordCacheBytes_ > limit && !recordCache_.empty()) {
            auto victim = recordCache_.end();
            for (auto it = recordCache_.begin(); it != recordCache_.end(); ++it)
                if (victim == recordCache_.end() || it->second.hits < victim->second.hits ||
                    (it->second.hits == victim->second.hits && it->second.lastTouch < victim->second.lastTouch))
                    victim = it;
            if (victim == recordCache_.end()) break;
            recordCacheBytes_ -= victim->second.bytes->size();
            recordLru_.erase(victim->second.lru);
            recordCache_.erase(victim);
        }
    }
    bool recordCacheGet(uint64_t i, uint8_t* out, size_t outBytes) {
        if(!out || !outBytes) return false;
        std::lock_guard<std::mutex> lk(recordCacheMu_);
        if(!recordCacheBudgetBytes_) return false;
        auto it = recordCache_.find(i);
        if (it == recordCache_.end() || it->second.bytes->size() != outBytes) return false;
        std::memcpy(out, it->second.bytes->data(), outBytes);
        if(it->second.hits!=UINT64_MAX)++it->second.hits;
        if(recordCacheClock_!=UINT64_MAX)++recordCacheClock_;
        it->second.lastTouch=recordCacheClock_;
        recordLru_.splice(recordLru_.begin(),recordLru_,it->second.lru);
        it->second.lru=recordLru_.begin();
        return true;
    }
    void recordCachePut(uint64_t i, const uint8_t* data, size_t bytes) {
        std::lock_guard<std::mutex> lk(recordCacheMu_);
        if (recordCache_.find(i) != recordCache_.end()) return;
        // G12: admission control. An entry larger than the whole budget is
        // rejected (backpressure); otherwise insert then evict to fit.
        if (!data || !bytes || bytes > recordCacheBudgetBytes_) { ramEvictions_.fetch_add(1); return; }
        recordCacheTrimLocked(bytes);
        if(recordCacheBytes_>recordCacheBudgetBytes_||bytes>recordCacheBudgetBytes_-recordCacheBytes_)return;
        try {
            auto b=std::make_shared<const std::vector<uint8_t>>(data,data+bytes);
            recordLru_.push_front(i);
            try {
                if(recordCacheClock_!=UINT64_MAX)++recordCacheClock_;
                const auto inserted=recordCache_.emplace(i,RecordCacheEntry{b,recordLru_.begin(),1,recordCacheClock_});
                if(!inserted.second) { recordLru_.pop_front(); return; }
            } catch (...) { recordLru_.pop_front(); return; }
            recordCacheBytes_+=bytes;
        } catch (...) { return; }
        recordCacheTrimLocked();
        // A successful insertion has already passed the subtraction-safe budget check.
    }

    // G10: persistent, storage-backed reconstructed-record cache. Survives
    // process restart and is reused across runs/processes. Each entry is stored
    // as a file with a 32-byte SHA-256 integrity prefix; publication uses rename
    // (temp file + rename); storage is bounded by recordDiskBudgetBytes_ with
    // oldest-first eviction. Keyed by the package-bound record index.
    size_t recordDiskBudgetBytes_ = static_cast<size_t>(1) << 30;  // 1 GiB
    mutable std::mutex recordDiskMu_;
    mutable std::string packageIdCache_;
    // Compact SHA-256 (cryptographic integrity).
    template<class Read>
    static bool sha256Source(Read read, uint64_t n, uint8_t out[32]) {
        if(!out || n>UINT64_MAX/8) return false;
        static const uint32_t K[64] = {
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
        uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
        const uint64_t bits = static_cast<uint64_t>(n) * 8;
        const auto compress = [&](const uint8_t* block) {
            uint32_t w[64];
            for (int k = 0; k < 16; ++k)
                w[k] = (uint32_t(block[k*4])<<24)|(uint32_t(block[k*4+1])<<16)|(uint32_t(block[k*4+2])<<8)|uint32_t(block[k*4+3]);
            for (int k = 16; k < 64; ++k) {
                uint32_t s0 = (w[k-15]>>7|w[k-15]<<25) ^ (w[k-15]>>18|w[k-15]<<14) ^ (w[k-15]>>3);
                uint32_t s1 = (w[k-2]>>17|w[k-2]<<15) ^ (w[k-2]>>19|w[k-2]<<13) ^ (w[k-2]>>10);
                w[k] = w[k-16] + s0 + w[k-7] + s1;
            }
            uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
            for (int k = 0; k < 64; ++k) {
                uint32_t S1 = (e>>6|e<<26)^(e>>11|e<<21)^(e>>25|e<<7);
                uint32_t ch = (e&f)^((~e)&g);
                uint32_t t1 = hh + S1 + ch + K[k] + w[k];
                uint32_t S0 = (a>>2|a<<30)^(a>>13|a<<19)^(a>>22|a<<10);
                uint32_t maj = (a&b)^(a&c)^(b&c);
                uint32_t t2 = S0 + maj;
                hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
            }
            h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
        };
        uint64_t off=0;
        uint8_t chunk[65536];
        while(n-off>=64) {
            const size_t take=static_cast<size_t>((std::min)(uint64_t(sizeof(chunk)),(n-off)&~uint64_t(63)));
            if(!read(chunk,take)) return false;
            for(size_t k=0;k<take;k+=64) compress(chunk+k);
            off+=take;
        }
        uint8_t tail[128]={};
        const size_t remaining=static_cast<size_t>(n-off);
        if(remaining && !read(tail,remaining)) return false;
        tail[remaining]=0x80;
        const size_t padded=remaining<56?64:128;
        for(int k=0;k<8;++k) tail[padded-1-k]=static_cast<uint8_t>(bits>>(k*8));
        compress(tail);
        if(padded==128) compress(tail+64);
        for (int k = 0; k < 8; ++k) { out[k*4]=h[k]>>24; out[k*4+1]=h[k]>>16; out[k*4+2]=h[k]>>8; out[k*4+3]=h[k]; }
        return true;
    }
    static bool sha256(const uint8_t* data,size_t n,uint8_t out[32]) {
        if((!data && n) || !out) return false;
        size_t pos=0;
        return sha256Source([&](uint8_t* dst,size_t len){ std::memcpy(dst,data+pos,len); pos+=len; return true; },n,out);
    }
    // Full package content identity, computed once per reader generation.
    std::string packageId() {
        if(!file_ || path_.empty()) return {};
        if(!packageIdCache_.empty()) return packageIdCache_;
        FILE* f=std::fopen(path_.c_str(),"rb");
        if(!f) return {};
#ifdef _WIN32
        const bool atEnd=_fseeki64(f,0,SEEK_END)==0;
#else
        const bool atEnd=fseeko(f,0,SEEK_END)==0;
#endif
        const uint64_t sz=atEnd?tellFile(f):0;
        uint8_t digest[32];
        const bool ok=sz && sz<=uint64_t(INT64_MAX) && sz<=UINT64_MAX/8 && seekFile(f,0) &&
            sha256Source([&](uint8_t* dst,size_t n){return std::fread(dst,1,n,f)==n;},sz,digest) &&
            std::fgetc(f)==EOF && !std::ferror(f);
        const bool closed=std::fclose(f)==0;
        if(!ok || !closed) return {};
        static constexpr char hex[]="0123456789abcdef";
        std::string id(64,'0');
        for(size_t k=0;k<32;++k) {id[2*k]=hex[digest[k]>>4];id[2*k+1]=hex[digest[k]&15];}
        packageIdCache_=id;
        return packageIdCache_;
    }
    std::string recordDiskDir() { const auto id=packageId(); return id.empty()?std::string{}:path_+".reapcache-"+id; }
    bool recordDiskGet(uint64_t i, uint8_t* out, size_t outBytes) {
        std::lock_guard<std::mutex> lk(recordDiskMu_);
        if (!cacheBudgetBytes_.load(std::memory_order_relaxed) || !recordDiskCacheEnabled_ || !out || !outBytes || recordDiskBudgetBytes_<32 ||
            outBytes>recordDiskBudgetBytes_-32) return false;
        if(outBytes>uint64_t(INT64_MAX)-32) return false;
        const auto dir=recordDiskDir();
        if(dir.empty()) return false;
        const std::string fn = dir + "/" + std::to_string(i) + "_" + std::to_string(outBytes) + ".bin";
        FILE* f = std::fopen(fn.c_str(), "rb");
        if (!f) return false;
        uint8_t stored[32];
        bool ok = std::fread(stored, 32, 1, f) == 1;
        if (!ok) { std::fclose(f); return false; }
#ifdef _WIN32
        const bool atEnd=_fseeki64(f,0,SEEK_END)==0;
#else
        const bool atEnd=fseeko(f,0,SEEK_END)==0;
#endif
        if(!atEnd || tellFile(f)!=uint64_t(outBytes)+32 || !seekFile(f,32)) {
            std::fclose(f); return false;
        }
        ScratchLease scratch(*this,outBytes);
        if(!scratch) { std::fclose(f); return false; }
        std::vector<uint8_t> buf;
        try { buf.resize(outBytes); } catch (...) { std::fclose(f); return false; }
        if (ok) ok = std::fread(buf.data(), 1, outBytes, f) == outBytes;
        if (ok) ok = std::fgetc(f)==EOF && !std::ferror(f);
        std::fclose(f);
        if (!ok) return false;
        uint8_t want[32]; if(!sha256(buf.data(),outBytes,want)) return false;
        if (!ok || std::memcmp(stored, want, 32) != 0) return false;  // cryptographic integrity
        std::memcpy(out, buf.data(), outBytes);
        return true;
    }
    void recordDiskPut(uint64_t i, const uint8_t* data, size_t bytes) {
        std::lock_guard<std::mutex> lk(recordDiskMu_);
        namespace fs = std::filesystem;
        std::error_code ec;
        if (!cacheBudgetBytes_.load(std::memory_order_relaxed) || !recordDiskCacheEnabled_ || !data || !bytes || recordDiskBudgetBytes_<32 || bytes>recordDiskBudgetBytes_-32) return;
        if(bytes>uint64_t(INT64_MAX)-32) return;
        const auto dir=recordDiskDir();
        if(dir.empty()) return;
        uint8_t sum[32]; if(!sha256(data,bytes,sum)) return;
        fs::create_directories(fs::path(dir), ec);
        if(ec) return;
        const std::string fn = dir + "/" + std::to_string(i) + "_" + std::to_string(bytes) + ".bin";
        static std::atomic<uint64_t> tmpSeq{0};
        // Address and counter are naming hints; exclusive creation rejects collisions.
        const uintptr_t procTag = reinterpret_cast<uintptr_t>(&recordDiskMu_);
        const std::string tmp = fn + "." + std::to_string(procTag) + "." + std::to_string(tmpSeq.fetch_add(1)) + ".tmp";
        FILE* f = std::fopen(tmp.c_str(), "wbx");
        if (!f) return;
        bool written=std::fwrite(sum,32,1,f)==1 &&
                     std::fwrite(data,1,bytes,f)==bytes;
        if(std::fflush(f)!=0) written=false;
        if(std::fclose(f)!=0) written=false;
        if(!written) { fs::remove(fs::path(tmp),ec); return; }
        // Publish by rename without pre-deleting an existing entry.
        // If the platform rejects replacement, retain the existing entry.
        fs::rename(fs::path(tmp), fs::path(fn), ec);
        if(ec) { fs::remove(fs::path(tmp),ec); return; }
        recordDiskTrimLocked();
    }
    void recordDiskTrimLocked() {
        namespace fs = std::filesystem;
        std::error_code ec;
        struct Entry { fs::file_time_type time; fs::path path; uintmax_t bytes; };
        std::vector<Entry> files;
        uintmax_t total=0;
        if(!cacheBudgetBytes_.load(std::memory_order_relaxed) || !recordDiskCacheEnabled_) return;
        const auto dir=recordDiskDir();
        if(dir.empty()) return;
        fs::directory_iterator it(fs::path(dir),ec), end;
        if(ec) return;
        for(;it!=end;it.increment(ec)) {
            if(ec) return;
            const auto& e=*it;
            if(e.path().extension()!=".bin") continue;
            const auto status=e.symlink_status(ec);
            if(ec) return;
            if(!fs::is_regular_file(status)) continue;
            const auto sz=e.file_size(ec);
            if(ec || sz>UINTMAX_MAX-total) return;
            const auto time=e.last_write_time(ec);
            if(ec) return;
            total+=sz;
            files.push_back({time,e.path(),sz});
        }
        if(ec) return;
        std::sort(files.begin(),files.end(),[](const Entry& a,const Entry& b) {
            return a.time<b.time;
        });
        for(const auto& entry:files) {
            if(total<=recordDiskBudgetBytes_) break;
            ec.clear();
            const auto status=fs::symlink_status(entry.path,ec);
            if(ec || !fs::is_regular_file(status)) continue;
            const auto current=fs::file_size(entry.path,ec);
            if(ec || current!=entry.bytes) continue;
            if(fs::remove(entry.path,ec) && !ec) total-=entry.bytes;
        }
    }

    struct Tensor { std::string name; uint64_t blockStart = 0, blockCount = 0; };
    struct Record { uint64_t logicalOffset = 0, payloadOffset = 0; uint32_t decodedBytes = 0, encodedBytes = 0, ref = 0; Enc enc = Enc::Raw; };

    static bool seekFile(FILE* f, uint64_t off) {
        if (!f || off>uint64_t(INT64_MAX)) return false;
#ifdef _WIN32
        return _fseeki64(f, static_cast<__int64>(off), SEEK_SET) == 0;
#else
        return fseeko(f, static_cast<off_t>(off), SEEK_SET) == 0;
#endif
    }
    static uint64_t tellFile(FILE* f) {
        if (!f) return UINT64_MAX;
#ifdef _WIN32
        return static_cast<uint64_t>(_ftelli64(f));
#else
        return static_cast<uint64_t>(ftello(f));
#endif
    }
    uint64_t tell() const { return tellFile(file_); }
    uint64_t fileSize() {
        if (!file_) return 0;
        const uint64_t cur=tell();
        if (cur>uint64_t(INT64_MAX)) return 0;
#ifdef _WIN32
        const bool moved=_fseeki64(file_,0,SEEK_END)==0;
#else
        const bool moved=fseeko(file_,0,SEEK_END)==0;
#endif
        const uint64_t end=moved?tell():UINT64_MAX;
        if (!seekFile(file_,cur) || end>uint64_t(INT64_MAX)) return 0;
        return end;
    }
    bool seek(uint64_t off) { return seekFile(file_, off); }
    // BC02: each thread gets its own FILE* handle to the package so decode can
    // run outside the global cache mutex without racing on a shared file
    // position. Reopen on reader generation changes, even for the same path.
    struct ThreadPackageFile {
        FILE* handle=nullptr;
        std::weak_ptr<const uint8_t> generation;
        ~ThreadPackageFile() { reset(); }
        void reset() noexcept {
            if (handle) std::fclose(handle);
            handle=nullptr;
            generation.reset();
        }
    };
    static ThreadPackageFile& threadPackageSlot() {
        thread_local ThreadPackageFile slot;
        return slot;
    }
    FILE* threadFile() const {
        auto& slot=threadPackageSlot();
        if (!file_ || !fileGeneration_ || path_.empty()) {
            slot.reset();
            return nullptr;
        }
        if (!slot.handle || slot.generation.lock()!=fileGeneration_) {
            slot.reset();
            slot.handle=std::fopen(path_.c_str(),"rb");
            if (slot.handle) slot.generation=fileGeneration_;
        }
        return slot.handle;
    }
    static bool read32(FILE* f, uint32_t& v) { uint8_t b[4]; if (f && std::fread(b,1,4,f) == 4) { v = b[0] | (uint32_t(b[1])<<8) | (uint32_t(b[2])<<16) | (uint32_t(b[3])<<24); return true; } return false; }
    static bool read64(FILE* f, uint64_t& v) { uint8_t b[8]; if (f && std::fread(b,1,8,f) == 8) { v=0; for(int i=0;i<8;++i) v |= uint64_t(b[i]) << (8*i); return true; } return false; }
    bool readRecord(uint64_t i, Record& r) {
        if (i>=recordCount_) return false;
        if (i < records_.size()) {
            r = records_[static_cast<size_t>(i)];
            return true;
        }
        FILE* f = threadFile();
        if (i > (UINT64_MAX-recordStart_)/29ull || !f || !seekFile(f, recordStart_ + i * 29ull) || !read64(f, r.logicalOffset) || !read64(f, r.payloadOffset) ||
            !read32(f, r.decodedBytes) || !read32(f, r.encodedBytes) || !read32(f, r.ref)) return false;
        uint8_t e = 0; if (std::fread(&e,1,1,f) != 1 || e>static_cast<uint8_t>(Enc::Lz)) return false; r.enc = static_cast<Enc>(e); return true;
    }
    // D10-B: decode directly into a caller-provided final allocation.
    bool decodeInto(uint64_t i, uint8_t* out, size_t outBytes, uint32_t depth) {
        if (depth > 64 || !out || !outBytes) return false;
        Record r{}; if (!readRecord(i,r)) return false;
        if (r.decodedBytes != outBytes || activePackageScope_ == 0) return false;
        // Cached and uncached requests must obey the *same* physical host
        // admission gate. A cache hit must never bypass backpressure after
        // a configured memory budget is reduced or a package is closing.
        const Deep2::Beaconism::BlockId id{activePackageScope_,i};
        uint64_t reservation=0;
        if (beaconism_.admit(id,outBytes,-1,&reservation,true)!=-1) return false;
        if (!memoryless_) beaconism_.recordAccess(id);
        const bool allowCache = !strictHostEntropyGpu_ && !memoryless_;
        bool fromRam=false, fromDisk=false, ok=false;
        try {
            if (allowCache) fromRam=recordCacheGet(i,out,outBytes);
            if (!fromRam && allowCache && recordDiskCacheEnabled_) {
                try { fromDisk=recordDiskGet(i,out,outBytes); }
                catch (...) { fromDisk=false; }
            }
            ok = (fromRam || fromDisk) ||
                 decodeIntoUncached(i,r,out,outBytes,depth);
        } catch (...) {
            ok=false;
        }
        // Always retire the retained host reservation, including failed
        // reconstruction and optional cache-read failures.
        if (!beaconism_.releaseTemporaryHost(id,reservation)) return false;
        if (ok && allowCache) {
            if (fromDisk || !fromRam) {
                try { recordCachePut(i,out,outBytes); }
                catch (...) { /* optional RAM cache */ }
            }
            if (!fromRam && !fromDisk && recordDiskCacheEnabled_) {
                try { recordDiskPut(i,out,outBytes); }
                catch (...) { /* optional disk cache */ }
            }
        }
        return ok;
    }
    // G07: reconstruct an Entropy block directly into a device-resident lease
    // (no mandatory host readback), for direct quantized-kernel consumption.
    bool decodeIntoDevice(uint64_t i, int& leaseOut) {
        std::shared_lock<std::shared_mutex> lifecycle(lifecycleMutex_);
        leaseOut = -1;
        if(!file_ || !gpuLeaseRelease_) return false;
        const bool trace = std::getenv("RAWRXD_PKG_TRACE") != nullptr;
        if (trace) std::fprintf(stderr, "[PKG_DEVICE_DECODE] begin record=%llu\n", (unsigned long long)i);
        Record r{}; if (!readRecord(i,r)) return false;
        if (trace) std::fprintf(stderr, "[PKG_DEVICE_DECODE] record=%llu codec=%u enc=%llu dec=%llu payload=%llu\n",
                                (unsigned long long)i, static_cast<unsigned>(r.enc),
                                (unsigned long long)r.encodedBytes, (unsigned long long)r.decodedBytes,
                                (unsigned long long)r.payloadOffset);
        if(!r.decodedBytes) return false;
        // Resolve dictionary aliases before device dispatch; preserve the
        // requested record identity for the caller's logical span.
        uint64_t source=i;
        for (uint32_t depth=0; r.enc==Enc::Dictionary; ++depth) {
            if (depth>=64 || r.ref>=source || r.encodedBytes!=0) return false;
            const uint32_t expected=r.decodedBytes;
            source=r.ref;
            if (!readRecord(source,r) || r.decodedBytes!=expected) return false;
        }
        if (r.enc != Enc::Entropy) {
            if (!gpuUpload_ || r.decodedBytes == 0) return false;
            ScratchLease outputScratch(*this,r.decodedBytes);
            if(!outputScratch)return false;
            std::vector<uint8_t> decoded;
            try { decoded.resize(r.decodedBytes); } catch (...) { return false; }
            try { if (!decodeIntoUncached(source, r, decoded.data(), decoded.size(), 0)) return false; } catch (...) { return false; }
            int acquired=-1;
            try { acquired=gpuUpload_(decoded.data(),decoded.size()); } catch (...) { return false; }
            if(acquired<0) return false;
            leaseOut=acquired;
            return true;
        }
        if (!gpuDecoderAsync_ || r.encodedBytes<5 || !r.decodedBytes ||
            r.payloadOffset>payloadBytes_ ||
            r.encodedBytes>payloadBytes_-r.payloadOffset) return false;
        FILE* f = threadFile();
        if (!f || !seekFile(f, payloadStart_ + r.payloadOffset)) return false;
        ScratchLease staging(*this,r.encodedBytes);
        if(!staging)return false;
        std::vector<uint8_t> encoded;
        try { encoded.resize(r.encodedBytes); } catch (...) { return false; }
        if (std::fread(encoded.data(), 1, r.encodedBytes, f) != r.encodedBytes) return false;
        if (trace) std::fprintf(stderr, "[PKG_DEVICE_DECODE] submit_begin record=%llu\n", (unsigned long long)i);
        int lease=-1;
        try { lease = gpuDecoderAsync_(i, encoded.data(), r.encodedBytes, r.decodedBytes); } catch (...) { return false; }
        if (trace) std::fprintf(stderr, "[PKG_DEVICE_DECODE] submit_end record=%llu lease=%d\n",
                                (unsigned long long)i, lease);
        if (lease < 0) return false;
        leaseOut = lease;
        return true;
    }
    // G07: device-resident logical-range acquisition. Resolves every package
    // record covering [offset, offset+bytes) into a device lease, returning the
    // per-record logical spans so the consumer assembles the tensor range with
    // correct offsets/geometry. Entropy records may decode on-device;
    // other codecs reconstruct on the host and upload bounded spans.
    struct DeviceSpan { int lease = -1; uint64_t logicalOffset = 0; uint32_t decodedBytes = 0; };
    bool decodeRangeToDevice(uint64_t offset, uint64_t bytes, std::vector<DeviceSpan>& out) {
        // Never silently discard caller-owned device leases.
        if (!out.empty()) return false;
        // PDR02: bounded, env-gated device-range-resolution tracing.
        static const bool s_drtTrace = std::getenv("RAWRXD_PKG_TRACE") != nullptr;
        auto drtTrace = [&](const char* why) {
            if (s_drtTrace)
                std::fprintf(stderr, "[PKG_DRT] off=%llu n=%llu why=%s gpuDecAsync=%d gpuUpload=%d\n",
                             (unsigned long long)offset, (unsigned long long)bytes, why,
                             gpuDecoderAsync_ ? 1 : 0, gpuUpload_ ? 1 : 0);
        };
        if (!file_) { drtTrace("reader_not_open"); return false; }
        // Acquiring zero bytes cannot establish ownership of a device span.
        if (bytes == 0) { drtTrace("empty_device_range"); return false; }
        if (!gpuLeaseRelease_) { drtTrace("no_lease_release"); return false; }
        if ((!gpuDecoderAsync_ && !gpuUpload_ && !gpuDecoderBatch_) ||
            bytes > static_cast<uint64_t>(SIZE_MAX) ||
            bytes > static_cast<uint64_t>(UINT32_MAX))
            { drtTrace("no_decoder_or_oversize"); return false; }
        if(!file_||offset>UINT64_MAX-bytes){drtTrace("invalid_range");return false;}
        const uint64_t rangeEnd=offset+bytes;
        auto firstIt = std::lower_bound(recordOrder_.begin(), recordOrder_.end(), offset,
            [&](uint64_t idx, uint64_t value) {
                return records_[static_cast<size_t>(idx)].logicalOffset < value;
            });
        if (firstIt != recordOrder_.begin()) --firstIt;
        struct Item { uint64_t index; Record record; uint64_t begin; uint64_t end; };
        std::vector<Item> items;
        bool mixedCodec = false;
        for (auto it = firstIt; it != recordOrder_.end(); ++it) {
            const uint64_t i = *it;
            Record r{}; if (!readRecord(i, r) || !r.decodedBytes ||
                r.logicalOffset > UINT64_MAX - r.decodedBytes) return false;
            const uint64_t recordEnd = r.logicalOffset + r.decodedBytes;
            if (r.logicalOffset >= rangeEnd) break;
            if (!r.decodedBytes || recordEnd <= offset) continue;
            const uint64_t begin = (std::max)(offset, r.logicalOffset);
            const uint64_t end = (std::min)(rangeEnd, recordEnd);
            if (begin >= end) continue;
            if (r.enc != Enc::Entropy) mixedCodec = true;
            try { items.push_back({i,r,begin,end}); }
            catch (...) { return false; }
        }
        if (items.empty()) {
            if (s_drtTrace) {
                uint64_t mn = UINT64_MAX, mx = 0;
                for (uint64_t idx : recordOrder_) { mn = (std::min)(mn, records_[idx].logicalOffset); mx = (std::max)(mx, records_[idx].logicalOffset + records_[idx].decodedBytes); }
                std::fprintf(stderr, "[PKG_DRT] off=%llu n=%llu why=items_empty catMin=%llu catMax=%llu cov=%s\n",
                             (unsigned long long)offset, (unsigned long long)bytes,
                             (unsigned long long)mn, (unsigned long long)mx,
                             (offset < mn || offset >= mx) ? "OUTSIDE" : "GAP");
            }
            return false;
        }
        uint64_t covered=offset;
        for(const auto& item:items) {
            if(item.begin!=covered || item.end<=covered) return false;
            covered=item.end;
        }
        if(covered!=rangeEnd) return false;
        if (s_drtTrace) {
            std::fprintf(stderr, "[PKG_DRT] records=%zu mixed=%d\n", items.size(), mixedCodec ? 1 : 0);
            for (const auto& item : items)
                std::fprintf(stderr, "[PKG_DRT] record=%llu codec=%u logical=%llu begin=%llu end=%llu enc=%llu dec=%llu\n",
                             (unsigned long long)item.index, static_cast<unsigned>(item.record.enc),
                             (unsigned long long)item.record.logicalOffset,
                             (unsigned long long)item.begin, (unsigned long long)item.end,
                             (unsigned long long)item.record.encodedBytes,
                             (unsigned long long)item.record.decodedBytes);
        }
        try { out.reserve(items.size()); } catch (...) { return false; }
        // A device lease ID represents one allocation. A broken backend may
        // return duplicates; never free or publish the same allocation twice.
        auto releaseAcquired = [&]() {
            if (!gpuLeaseRelease_) return;
            for (size_t i = 0; i < out.size(); ++i) {
                const int lease = out[i].lease;
                if (lease < 0) continue;
                bool seen = false;
                for (size_t j = 0; j < i; ++j)
                    if (out[j].lease == lease) { seen = true; break; }
                if (!seen) { try { gpuLeaseRelease_(lease); } catch (...) {} }
            }
            out.clear();
        };
        auto releaseUnpublished = [&](int lease) {
            if (lease < 0 || !gpuLeaseRelease_) return;
            for (const auto& existing : out)
                if (existing.lease == lease) return;
            try { gpuLeaseRelease_(lease); } catch (...) {}
        };
        auto acceptOwned = [&](int lease, uint64_t logical, uint32_t count) {
            if (lease < 0 || count == 0) return false;
            for (const auto& existing : out)
                if (existing.lease == lease) return false;
            out.push_back({lease, logical, count});
            return true;
        };
        try {
        if (mixedCodec) {
            // MC02/MC04: per-record codec dispatch. Entropy records use the GPU
            // async decoder (decodeIntoDevice); non-Entropy records use CPU
            // decode + upload. No range-wide CPU fallback for GPU-eligible
            // entropy records. Returns ordered, ownership-bearing device spans.
            std::vector<bool> useEntropy;
            try { useEntropy.reserve(items.size()); } catch (...) { return false; }
            for (const Item& item : items) {
                Record terminal=item.record;
                uint64_t source=item.index;
                for(uint32_t depth=0;terminal.enc==Enc::Dictionary;++depth) {
                    if(depth>=64 || terminal.ref>=source || terminal.encodedBytes!=0) return false;
                    const uint32_t expected=terminal.decodedBytes;
                    source=terminal.ref;
                    if(!readRecord(source,terminal)||terminal.decodedBytes!=expected) return false;
                }
                const bool direct=terminal.enc==Enc::Entropy && bool(gpuDecoderAsync_);
                if(!direct && !gpuUpload_) { drtTrace("mixedcodec_no_upload"); return false; }
                useEntropy.push_back(direct);
            }
            for(size_t k=0;k<items.size();++k) {
                const Item& item=items[k];
                if (useEntropy[k]) {
                    int lease = -1;
                    if (!decodeIntoDevice(item.index, lease) ||
                        !acceptOwned(lease, item.record.logicalOffset,
                                     item.record.decodedBytes)) {
                        releaseUnpublished(lease);
                        releaseAcquired();
                        drtTrace("mixed_entropy_gpu_fail"); return false;
                    }
                } else {
                    ScratchLease outputScratch(*this,item.record.decodedBytes);
                    if(!outputScratch) { releaseAcquired(); return false; }
                    std::vector<uint8_t> decoded;
                    try { decoded.resize(item.record.decodedBytes); } catch (...) { releaseAcquired(); return false; }
                    if (!decodeIntoUncached(item.index,item.record,decoded.data(),decoded.size(),0)) {
                        releaseAcquired(); return false;
                    }
                    const size_t srcOff = static_cast<size_t>(item.begin - item.record.logicalOffset);
                    const size_t len = static_cast<size_t>(item.end - item.begin);
                    const int lease = gpuUpload_(decoded.data()+srcOff, len);
                    if (!acceptOwned(lease, item.begin, static_cast<uint32_t>(len))) {
                        releaseUnpublished(lease);
                        releaseAcquired();
                        return false;
                    }
                }
            }
            drtTrace("ok_mixed_perrecord");
            return true;
        }
        // The bounded batch scheduler is now the production default.  It
        // submits only the existing entropy-context limit of independent
        // records before waiting, preserving lease ownership and dependency
        // ordering while avoiding an unnecessary host wait per record.
        // Keep an explicit opt-out for controlled rollback experiments.
        const bool batchEntropyEnabled = [] {
            const char* v = std::getenv("RAWRXD_REAPSELF_GPU_ENTROPY_BATCH");
            return !(v && v[0] == '0' && v[1] == '\0');
        }();
        if (gpuDecoderBatch_ && (!gpuDecoderAsync_ || (batchEntropyEnabled && !memoryless_))) {
            uint64_t stagingBytes=0;
            for(const auto& item:items){
                const auto& r=item.record;
                if(r.encodedBytes<5 || !r.decodedBytes || recordStart_<payloadStart_ ||
                   r.payloadOffset>payloadBytes_ ||
                   r.encodedBytes>payloadBytes_-r.payloadOffset) { releaseAcquired(); return false; }
                if(item.record.encodedBytes>UINT64_MAX-stagingBytes){ releaseAcquired(); return false; }
                stagingBytes+=item.record.encodedBytes;
            }
            constexpr uint64_t perItem=sizeof(std::vector<uint8_t>)+sizeof(size_t)+sizeof(int);
            if(items.size()>(UINT64_MAX-stagingBytes)/perItem) return false;
            stagingBytes+=uint64_t(items.size())*perItem;
            ScratchLease staging(*this,stagingBytes);
            if(!staging){
                // A range-wide staging reservation may exceed the budget even
                // though each individual record fits. Resolve one at a time.
                if (!gpuDecoderAsync_) return false;
                for (const Item& item : items) {
                    int lease = -1;
                    if (!decodeIntoDevice(item.index, lease) ||
                        !acceptOwned(lease, item.record.logicalOffset, item.record.decodedBytes)) {
                        releaseUnpublished(lease);
                        releaseAcquired();
                        return false;
                    }
                }
                return true;
            }
            std::vector<std::vector<uint8_t>> encoded;
            std::vector<size_t> decodedBytes;
            try { encoded.reserve(items.size()); decodedBytes.reserve(items.size()); }
            catch (...) { return false; }
            FILE* f = threadFile();
            if (!f) { releaseAcquired(); return false; }
            for (const Item& item : items) {
                if (item.record.enc != Enc::Entropy ||
                    !seekFile(f, payloadStart_ + item.record.payloadOffset)) { releaseAcquired(); return false; }
                try { encoded.emplace_back(item.record.encodedBytes); }
                catch (...) { releaseAcquired(); return false; }
                if (std::fread(encoded.back().data(), 1, item.record.encodedBytes, f) != item.record.encodedBytes) {
                    releaseAcquired(); return false;
                }
                decodedBytes.push_back(item.record.decodedBytes);
            }
            const auto leases = gpuDecoderBatch_(encoded, decodedBytes);
            bool complete = leases.size() == items.size();
            // Resolve duplicate IDs without allocating after GPU allocation.
            for (size_t k = 0; k < leases.size(); ++k) {
                const int lease = leases[k];
                if (lease < 0) { complete = false; continue; }
                bool duplicate = false;
                for (size_t j = 0; j < k; ++j)
                    if (leases[j] == lease) { duplicate = true; break; }
                if (duplicate) { complete = false; continue; }
                if (k < items.size()) {
                    if (!acceptOwned(lease, items[k].record.logicalOffset,
                                     items[k].record.decodedBytes))
                        complete = false;
                } else {
                    try { gpuLeaseRelease_(lease); } catch (...) { complete = false; }
                }
            }
            if (!complete) releaseAcquired();
            return complete;
        }
        if (!gpuDecoderAsync_) { drtTrace("no_async_decoder"); return false; }
        for (const Item& item : items) {
            int lease = -1;
            if (!decodeIntoDevice(item.index, lease) ||
                !acceptOwned(lease, item.record.logicalOffset, item.record.decodedBytes)) {
                releaseUnpublished(lease);
                releaseAcquired();
                drtTrace("decode_into_device_fail"); return false;
            }
        }
        drtTrace("ok");
        return true;
        } catch (...) {
            releaseAcquired();
            return false;
        }
    }
    // G07: contiguous device assembly. Reconstructs the range into spans, then
    // allocates a contiguous device buffer of `bytes` and copies each span into
    // it at the correct offset via the allocator/copy callback (no host readback).
    // Returns a lease for the assembled buffer. Segmented consumers may instead
    // use decodeRangeToDevice() directly (span-aware kernels).
    using AssembleFn = std::function<int(uint64_t bytes, uint64_t rangeOffset,
                                         const std::vector<DeviceSpan>& spans)>;
    bool assembleRangeDevice(uint64_t offset, uint64_t bytes, AssembleFn fn,
                             int& leaseOut) {
        leaseOut = -1;
        if (!fn || !gpuLeaseRelease_) return false;
        if (!bytes || offset>UINT64_MAX-bytes) return false;
        std::vector<DeviceSpan> spans;
        static const bool s_asmTrace = std::getenv("RAWRXD_PKG_TRACE") != nullptr;
        if (!decodeRangeToDevice(offset, bytes, spans)) {
            if (s_asmTrace) std::fprintf(stderr, "[PKG_ASSEMBLE] off=%llu n=%llu why=decode_range_failed\n",
                                         (unsigned long long)offset, (unsigned long long)bytes);
            return false;
        }
        if (spans.empty()) {
            if (s_asmTrace) std::fprintf(stderr,
                "[PKG_ASSEMBLE] off=%llu n=%llu why=empty_spans\n",
                (unsigned long long)offset, (unsigned long long)bytes);
            return false;
        }
        auto releaseUnique = [&]() noexcept {
            for (size_t i = 0; i < spans.size(); ++i) {
                if (spans[i].lease < 0) continue;
                bool seen = false;
                for (size_t j = 0; j < i; ++j)
                    if (spans[j].lease == spans[i].lease) { seen = true; break; }
                if (!seen) releaseDeviceLease(spans[i].lease);
            }
        };
        // Do not hand a stale, duplicated, or discontinuous device span to
        // the assembler. Verify exact coverage before invoking its callback.
        uint64_t cursor = offset;
        bool valid = true;
        for (size_t i = 0; i < spans.size(); ++i) {
            const auto& span = spans[i];
            if (span.lease < 0 || !span.decodedBytes ||
                span.logicalOffset > UINT64_MAX - span.decodedBytes) {
                valid = false; break;
            }
            for (size_t j = 0; j < i; ++j)
                if (spans[j].lease == span.lease) valid = false;
            if (!valid) break;
            const uint64_t begin = (std::max)(offset, span.logicalOffset);
            const uint64_t end = (std::min)(offset + bytes,
                                           span.logicalOffset + span.decodedBytes);
            if (begin != cursor || end <= begin) { valid = false; break; }
            cursor = end;
        }
        if (!valid || cursor != offset + bytes) {
            releaseUnique();
            return false;
        }
        int assembled=-1;
        // On failed assembly the input leases remain reader-owned.
        // Successful callbacks retain their existing ownership-transfer contract.
        try { assembled=fn(bytes,offset,spans); } catch (...) { assembled=-1; }
        if (assembled < 0) {
            releaseUnique();
            return false;
        }
        // One fragment may be returned as-is for zero-copy. Combining
        // multiple fragments must never alias a source fragment's lease.
        if (spans.size() > 1) {
            for (const auto& span : spans) {
                if (span.lease == assembled) {
                    releaseUnique();
                    return false;
                }
            }
        }
        leaseOut=assembled;
        if (s_asmTrace) std::fprintf(stderr, "[PKG_ASSEMBLE] off=%llu n=%llu spans=%zu lease=%d\n",
                                     (unsigned long long)offset,(unsigned long long)bytes,spans.size(),leaseOut);
        return leaseOut >= 0;
    }
    class ScratchLease {
        PackageReader& p_; uint64_t bytes_=0; bool ok_=false;
        void updatePeak(uint64_t used) noexcept {
            auto peak=p_.scratchPeak_.load(std::memory_order_relaxed);
            while(peak<used&&!p_.scratchPeak_.compare_exchange_weak(
                      peak,used,std::memory_order_relaxed)) {}
        }
    public:
        // Charges the reader-shared transient ceiling (ours) and supports
        // incremental growth for bounded range reads (beaconism-closure).
        ScratchLease(PackageReader& p,uint64_t n):p_(p),ok_(true){
            if(!growTo(n)) ok_=false;
        }
        bool growTo(uint64_t target) noexcept {
            if(!ok_||target<=bytes_) return ok_;
            const uint64_t extra=target-bytes_;
            auto used=p_.totalTransientBytes_->load();
            for(;;){
                if(used>p_.scratchBudget_||extra>p_.scratchBudget_-used){
                    p_.scratchRejected_.fetch_add(1);return false;
                }
                if(p_.totalTransientBytes_->compare_exchange_weak(used,used+extra))break;
            }
            p_.scratchUsed_.fetch_add(extra);
            bytes_=target;
            updatePeak(used+extra);
            return true;
        }
        ScratchLease(const ScratchLease&)=delete;
        ScratchLease& operator=(const ScratchLease&)=delete;
        ~ScratchLease(){if(ok_&&bytes_){p_.scratchUsed_.fetch_sub(bytes_);p_.totalTransientBytes_->fetch_sub(bytes_);}}
        explicit operator bool() const noexcept{return ok_;}
    };
    // Decode token streams directly from the bounded payload into final output.
    static bool decodeFileTokens(FILE* f, const Record& r, uint8_t* out) {
        if (!f || !out || !r.encodedBytes || !r.decodedBytes ||
            (r.enc!=Enc::Rle && r.enc!=Enc::Lz)) return false;
        uint32_t remaining=r.encodedBytes, at=0;
        const auto byte=[&](uint8_t& v) {
            if (!remaining || std::fread(&v,1,1,f)!=1) return false;
            --remaining;
            return true;
        };
        while(at<r.decodedBytes) {
            uint8_t token=0;
            if(!byte(token)) return false;
            const bool match=(token&0x80u)!=0;
            const uint32_t count=uint32_t(token&0x7fu)+(match?3u:1u);
            if(count>r.decodedBytes-at) return false;
            if(!match) {
                if(count>remaining || std::fread(out+at,1,count,f)!=count) return false;
                remaining-=count;
            } else if(r.enc==Enc::Rle) {
                uint8_t value=0;
                if(!byte(value)) return false;
                std::memset(out+at,value,count);
            } else {
                uint8_t lo=0,hi=0;
                if(!byte(lo)||!byte(hi)) return false;
                const uint32_t distance=uint32_t(lo)|(uint32_t(hi)<<8);
                if(!distance || distance>at) return false;
                for(uint32_t j=0;j<count;++j) out[at+j]=out[at-distance+j];
            }
            at+=count;
        }
        return remaining==0;
    }
    static bool decodeFilePacked(FILE* f, const Record& r, uint8_t* out) {
        if(!f || !out || !r.decodedBytes || !r.ref || r.ref>8 ||
            (r.enc!=Enc::Delta && r.enc!=Enc::Bitpack)) return false;
        const bool delta=r.enc==Enc::Delta;
        const uint64_t count=uint64_t(r.decodedBytes)-(delta?1u:0u);
        if(r.encodedBytes!=(count*r.ref+7)/8+(delta?1u:0u)) return false;
        uint32_t remaining=r.encodedBytes, at=0, acc=0, bits=0;
        const auto byte=[&](uint8_t& v) {
            if(!remaining || std::fread(&v,1,1,f)!=1) return false;
            --remaining;
            return true;
        };
        if(delta) {
            if(!byte(out[0])) return false;
            at=1;
        }
        const uint32_t mask=(1u<<r.ref)-1u;
        while(at<r.decodedBytes) {
            while(bits<r.ref) {
                uint8_t v=0;
                if(!byte(v)) return false;
                acc=(acc<<8)|v;
                bits+=8;
            }
            bits-=r.ref;
            const uint8_t value=static_cast<uint8_t>((acc>>bits)&mask);
            out[at]=delta?static_cast<uint8_t>(out[at-1]+value):value;
            ++at;
            acc &= (1u<<bits)-1u;
        }
        return remaining==0 && acc==0;
    }
    bool decodeIntoUncached(uint64_t i, const Record& initial, uint8_t* out, size_t outBytes, uint32_t depth) {
        if(depth>64||!outBytes||outBytes!=initial.decodedBytes||!out)return false;
        Record r=initial;
        while(r.enc==Enc::Dictionary) {
            if(depth>=64 || r.ref>=i || r.encodedBytes!=0) return false;
            i=r.ref;
            ++depth;
            if(!readRecord(i,r) || r.decodedBytes!=outBytes) return false;
        }
        if(r.payloadOffset>payloadBytes_ ||
           r.encodedBytes>payloadBytes_-r.payloadOffset) return false;
        // Raw, zero, constant and repeat decode directly into caller storage.
        if(r.enc==Enc::Entropy && (r.encodedBytes<5 || !r.decodedBytes)) return false;
        uint64_t scratch=0;
        if(r.enc==Enc::Entropy && gpuDecoder_) scratch=uint64_t(r.encodedBytes)+r.decodedBytes;
        ScratchLease reservation(*this,scratch);
        if(!reservation)return false;
        // Opt-in actual elapsed decode time, not intervals between callers.
        // Per-codec counters avoid mixing raw copies and entropy reconstruction.
        struct DecodeTiming {
            std::chrono::steady_clock::time_point start;
            const Record& record;
            bool enabled;
            ~DecodeTiming() {
                if (!enabled) return;
                static std::atomic<uint64_t> calls[256]{}, nanos[256]{};
                const auto elapsed = static_cast<uint64_t>(
                    std::chrono::duration_cast<std::chrono::nanoseconds>(
                        std::chrono::steady_clock::now() - start).count());
                const auto codec = static_cast<uint8_t>(record.enc);
                nanos[codec].fetch_add(elapsed, std::memory_order_relaxed);
                const auto n = calls[codec].fetch_add(1, std::memory_order_relaxed) + 1;
                if (n == 1 || n % 64 == 0)
                    std::fprintf(stderr, "[REAP_DECODE_TIMING] codec=%u calls=%llu elapsed_us=%llu total_us=%llu enc=%u dec=%u\n",
                        static_cast<unsigned>(codec), (unsigned long long)n,
                        (unsigned long long)(elapsed / 1000),
                        (unsigned long long)(nanos[codec].load(std::memory_order_relaxed) / 1000),
                        record.encodedBytes, record.decodedBytes);
            }
        };
        static const bool timingEnabled = std::getenv("RAWRXD_REAP_DECODE_TIMING") != nullptr;
        DecodeTiming timing{timingEnabled ? std::chrono::steady_clock::now() :
            std::chrono::steady_clock::time_point{}, r, timingEnabled};
        FILE* f = threadFile();
        if (!f || !seekFile(f, payloadStart_ + r.payloadOffset)) return false;
        switch (r.enc) {
        case Enc::Zero: if(r.encodedBytes!=0) return false; std::memset(out,0,outBytes); return true;
        case Enc::Constant: { uint8_t v=0; if(r.encodedBytes!=1 || std::fread(&v,1,1,f)!=1) return false; std::memset(out,v,outBytes); return true; }
        case Enc::Repeat: { if(!r.ref || r.ref>r.decodedBytes || r.encodedBytes!=r.ref) return false; if(std::fread(out,1,r.ref,f)!=r.ref) return false; size_t filled=r.ref; while(filled<outBytes) { const size_t chunk=std::min(filled,outBytes-filled); std::memcpy(out+filled,out,chunk); filled+=chunk; } return true; }
        case Enc::Raw: if(r.encodedBytes!=outBytes||std::fread(out,1,r.encodedBytes,f) != r.encodedBytes) return false; return true;
        case Enc::Rle: return decodeFileTokens(f,r,out);
        case Enc::Delta: case Enc::Bitpack: return decodeFilePacked(f,r,out);
        case Enc::Entropy: {
            if(r.encodedBytes<5 || !r.decodedBytes) return false;
            if (!gpuDecoder_ && strictHostEntropyGpu_) return false;
            if (!gpuDecoder_) return DecodeEntropySource([&](uint8_t& v) { return std::fread(&v,1,1,f)==1; },r.encodedBytes,out,r.decodedBytes);
            std::vector<uint8_t> encoded;
            try { encoded.resize(r.encodedBytes); } catch (...) { return false; }
            if(std::fread(encoded.data(),1,r.encodedBytes,f) != r.encodedBytes) return false;
            // D10-E/G: try native GPU decode first (byte-exact); fall back to CPU.
            if (gpuDecoder_) {
                entropyAttempts_.fetch_add(1, std::memory_order_relaxed);
                bool gpuOk=false;
                try { gpuOk=gpuDecoder_(encoded.data(), r.encodedBytes, out, r.decodedBytes); } catch (...) { gpuOk=false; }
                if (gpuOk) {
                    // Count only byte-exact GPU output as accepted execution.
                    // Until native entropy parity is established, never trust unverified GPU bytes.
                    {
                        std::vector<uint8_t> ref;
                        try { ref.resize(r.decodedBytes); } catch (...) {
                            entropyFallbacks_.fetch_add(1,std::memory_order_relaxed);
                            if (strictHostEntropyGpu_) return false;
                            return DecodeEntropy(encoded.data(),r.encodedBytes,out,r.decodedBytes);
                        }
                        // Invalid reference streams must fail, not publish GPU bytes.
                        if (!DecodeEntropy(encoded.data(), r.encodedBytes, ref.data(), r.decodedBytes))
                            return false;
                        if (std::memcmp(ref.data(), out, r.decodedBytes) != 0) {
                            // One bounded forensic point identifies the first CPU/GPU
                            // byte divergence without exposing original model weights.
                            size_t first = 0;
                            while (first < r.decodedBytes && ref[first] == out[first]) ++first;
                            uint64_t inputFnv = 14695981039346656037ull;
                            for (uint8_t byte : encoded) {
                                inputFnv ^= byte;
                                inputFnv *= 1099511628211ull;
                            }
                            std::fprintf(stderr,
                                "[ENTROPY_PARITY_FAIL] rec=%llu input_fnv64=%016llx enc=%u dec=%u first_diff=%zu cpu=%02x gpu=%02x\n",
                                (unsigned long long)i, (unsigned long long)inputFnv,
                                r.encodedBytes, r.decodedBytes, first,
                                static_cast<unsigned>(ref[first]),
                                static_cast<unsigned>(out[first]));
                            entropyParityFails_.fetch_add(1, std::memory_order_relaxed);
                            // GPU bytes are wrong: fall back to CPU for correctness.
                            entropyFallbacks_.fetch_add(1, std::memory_order_relaxed);
                            if (strictHostEntropyGpu_) return false;
                            std::memcpy(out, ref.data(), r.decodedBytes);
                            return true;
                        }
                    }
                    entropyCompletions_.fetch_add(1, std::memory_order_relaxed);
                    entropyBytes_.fetch_add(r.decodedBytes, std::memory_order_relaxed);
                    return true;
                }
                entropyFallbacks_.fetch_add(1, std::memory_order_relaxed);
            }
            if (strictHostEntropyGpu_) return false;
            return DecodeEntropy(encoded.data(), r.encodedBytes, out, r.decodedBytes); }
        case Enc::Lz: return decodeFileTokens(f,r,out);
        case Enc::Dictionary: return false; // resolved before dispatch
        default: return false;
        }
    }
    bool decode(uint64_t i, std::vector<uint8_t>& out, uint32_t depth) {
        if (depth > 64) return false;
        Record r{}; if (!readRecord(i,r)) return false;
        if(!r.decodedBytes) return false;
        ScratchLease outputScratch(*this,r.decodedBytes);
        if(!outputScratch) return false;
        std::vector<uint8_t> decoded;
        try { decoded.resize(r.decodedBytes); } catch (...) { return false; }
        if(!decodeInto(i,decoded.data(),decoded.size(),depth)) return false;
        out.swap(decoded);
        return true;
    }

    uint64_t scratchBudget_=256ull*1024*1024;
    std::shared_ptr<std::atomic<uint64_t>> totalTransientBytes_ =
        std::make_shared<std::atomic<uint64_t>>(0);
    std::atomic<uint64_t> scratchUsed_{0},scratchPeak_{0},scratchRejected_{0};
    uint64_t directoryBudget_=256ull*1024*1024;
    uint64_t blockBudget_=64ull*1024*1024;
    mutable std::shared_mutex lifecycleMutex_;
    FILE* file_ = nullptr; std::string path_, metadata_;
    std::shared_ptr<const uint8_t> fileGeneration_;
    std::vector<Tensor> tensors_;
    // Metadata-only resident directory; payload blocks remain on disk/cache.
    std::vector<Record> records_;
    std::vector<uint64_t> recordOrder_;
    bool recordDiskCacheEnabled_ = false;
    uint64_t payloadStart_ = 0, recordStart_ = 0, recordCount_ = 0, payloadBytes_ = 0;
    mutable std::mutex cacheMutex_;
    std::unordered_map<uint64_t, CacheEntry> blockCache_;
    std::list<uint64_t> cacheLru_;
    std::unordered_map<uint64_t, std::shared_ptr<Inflight>> inflight_;
    // Keep the package cache large enough to retain the active layer/expert
    // working set by default.  The previous 256 MiB ceiling caused repeated
    // decode/readback churn on production MoE execution even though the
    // residency manager had a multi-GiB bounded budget.  Callers can still
    // lower or raise this explicitly through RAWRXD_REAPSELF_CACHE_MIB.
    std::atomic<uint64_t> cacheBudgetBytes_{4096ull * 1024ull * 1024ull};
    uint64_t cacheBytes_ = 0;
    std::atomic<uint64_t> cacheHits_{0};
    std::atomic<uint64_t> uniqueDecodes_{0};
    std::atomic<uint64_t> decodeEvents_{0};
    std::atomic<uint64_t> decodedBytes_{0};
    std::atomic<uint64_t> blockRequests_{0};
    std::atomic<uint64_t> repeatedBlockRequests_{0};
    std::atomic<uint64_t> prefetchRequests_{0};
    std::unordered_set<uint64_t> seenBlocks_;
    std::unordered_set<uint64_t> decodedBlocks_;
    uint64_t accessClock_ = 0;
};


struct PackageTensorEntry {
    std::string name;
    uint64_t blockStart = 0;
    uint64_t blockCount = 0;
};

// Canonical REAPSC v2 writer. It serializes the exact layout consumed by
// PackageReader; the separate .idx/.bin StreamingEncoder remains a work-file
// format and is not silently treated as a publishable .reapsc package.
class PackageWriter {
    static bool writeU32(FILE* f, uint32_t value) {
        uint8_t b[4];
        for (unsigned i = 0; i < 4; ++i) b[i] = static_cast<uint8_t>(value >> (8u * i));
        return f && std::fwrite(b, 1, sizeof(b), f) == sizeof(b);
    }
    static bool writeU64(FILE* f, uint64_t value) {
        uint8_t b[8];
        for (unsigned i = 0; i < 8; ++i) b[i] = static_cast<uint8_t>(value >> (8u * i));
        return f && std::fwrite(b, 1, sizeof(b), f) == sizeof(b);
    }
public:
    static bool write(const std::string& path, const std::string& metadataJson,
                      const std::vector<PackageTensorEntry>& tensors,
                      const std::vector<uint8_t>& payload,
                      const std::vector<BlockRec>& records,
                      std::string& error) {
        error.clear();
        if (path.empty() || metadataJson.empty() || metadataJson.size() > (1ull << 30) ||
            !ValidUtf8Text(metadataJson.data(), metadataJson.size()) ||
            tensors.size() > (1u << 20) || records.size() > UINT32_MAX ||
            payload.size() > static_cast<size_t>(INT64_MAX)) {
            error = "REAPSELF writer input exceeds format limits";
            return false;
        }
        std::error_code ec;
        if (std::filesystem::exists(std::filesystem::path(path), ec) || ec) {
            error = "REAPSELF output already exists or cannot be inspected";
            return false;
        }
        const std::string staging = path + ".tmp";
        ec.clear();
        if (std::filesystem::exists(std::filesystem::path(staging), ec) || ec) {
            error = "REAPSELF staging path already exists or cannot be inspected";
            return false;
        }

        std::vector<PackageTensorEntry> canonicalTensors;
        try {
            canonicalTensors = tensors;
            std::sort(canonicalTensors.begin(), canonicalTensors.end(),
                [](const PackageTensorEntry& a, const PackageTensorEntry& b) {
                    return a.name < b.name;
                });
            std::unordered_set<std::string> names;
            names.reserve(canonicalTensors.size());
            std::vector<std::pair<uint64_t,uint64_t>> owned;
            owned.reserve(canonicalTensors.size());
            for (const auto& tensor : canonicalTensors) {
                if (tensor.name.empty() || tensor.name.size() > (1u << 20) ||
                    !ValidUtf8Text(tensor.name.data(), tensor.name.size()) ||
                    !names.insert(tensor.name).second ||
                    tensor.blockStart > records.size() ||
                    tensor.blockCount > records.size() - tensor.blockStart) {
                    error = "REAPSELF tensor directory identity or range invalid";
                    return false;
                }
                if (tensor.blockCount)
                    owned.emplace_back(tensor.blockStart, tensor.blockStart + tensor.blockCount);
            }
            std::sort(owned.begin(), owned.end());
            uint64_t nextOwned = 0;
            for (const auto& range : owned) {
                if (range.first != nextOwned || range.second < range.first) {
                    error = "REAPSELF tensor directory has overlapping or unowned records";
                    return false;
                }
                nextOwned = range.second;
            }
            if (nextOwned != records.size()) {
                error = "REAPSELF tensor directory leaves records unowned";
                return false;
            }

            std::vector<size_t> logicalOrder(records.size()), payloadOrder;
            for (size_t i = 0; i < records.size(); ++i) logicalOrder[i] = i;
            std::sort(logicalOrder.begin(), logicalOrder.end(), [&](size_t a, size_t b) {
                return records[a].logicalOffset < records[b].logicalOffset;
            });
            uint64_t previousLogicalEnd = 0;
            bool firstLogical = true;
            for (size_t i : logicalOrder) {
                const auto& r = records[i];
                bool valid = r.decodedBytes != 0 &&
                    r.logicalOffset <= UINT64_MAX - r.decodedBytes &&
                    r.payloadOffset <= payload.size() &&
                    r.encodedBytes <= payload.size() - r.payloadOffset;
                switch (r.enc) {
                case Enc::Raw: valid = valid && r.ref == 0 && r.encodedBytes == r.decodedBytes; break;
                case Enc::Zero: valid = valid && r.ref == 0 && r.encodedBytes == 0; break;
                case Enc::Constant: valid = valid && r.ref == 0 && r.encodedBytes == 1; break;
                case Enc::Repeat: valid = valid && r.ref > 0 && r.ref <= r.decodedBytes && r.encodedBytes == r.ref; break;
                case Enc::Dictionary:
                    valid = valid && r.payloadOffset == 0 && r.encodedBytes == 0 && r.ref < i &&
                        records[r.ref].enc == Enc::Raw &&
                        records[r.ref].decodedBytes == r.decodedBytes &&
                        records[r.ref].encodedBytes == r.decodedBytes;
                    break;
                case Enc::Delta: case Enc::Bitpack: {
                    const bool delta = r.enc == Enc::Delta;
                    const uint64_t count = uint64_t(r.decodedBytes) - (delta ? 1u : 0u);
                    valid = valid && r.ref >= 1 && r.ref <= 8 &&
                        r.encodedBytes == (count * r.ref + 7u) / 8u + (delta ? 1u : 0u);
                    break;
                }
                case Enc::Entropy: case Enc::Rle: case Enc::Lz:
                    valid = valid && r.ref == 0 && r.encodedBytes > 0;
                    break;
                default: valid = false; break;
                }
                if (!valid) {
                    error = "REAPSELF writer record geometry or codec fields invalid";
                    return false;
                }
                if (!firstLogical && r.logicalOffset < previousLogicalEnd) {
                    error = "REAPSELF writer logical records overlap";
                    return false;
                }
                previousLogicalEnd = r.logicalOffset + r.decodedBytes;
                firstLogical = false;
                if (r.encodedBytes) payloadOrder.push_back(i);
            }
            std::sort(payloadOrder.begin(), payloadOrder.end(), [&](size_t a, size_t b) {
                return records[a].payloadOffset < records[b].payloadOffset;
            });
            uint64_t nextPayload = 0;
            for (size_t i : payloadOrder) {
                const auto& r = records[i];
                if (r.payloadOffset != nextPayload ||
                    r.encodedBytes > payload.size() - nextPayload) {
                    error = "REAPSELF writer payload has gaps or overlaps";
                    return false;
                }
                nextPayload += r.encodedBytes;
            }
            if (nextPayload != payload.size()) {
                error = "REAPSELF writer payload contains unowned bytes";
                return false;
            }
            uint64_t totalFileBytes = 18;
            const auto addFileBytes = [&](uint64_t amount) {
                if (totalFileBytes > static_cast<uint64_t>(INT64_MAX) ||
                    amount > static_cast<uint64_t>(INT64_MAX) - totalFileBytes)
                    return false;
                totalFileBytes += amount;
                return true;
            };
            if (!addFileBytes(metadataJson.size()) || !addFileBytes(sizeof(uint32_t)) ||
                !addFileBytes(payload.size()) || !addFileBytes(sizeof(uint32_t)) ||
                !addFileBytes(uint64_t(records.size()) * 29u) ||
                !addFileBytes(sizeof(uint32_t))) {
                error = "REAPSELF writer total file extent exceeds seekable format range";
                return false;
            }
            for (const auto& tensor : canonicalTensors) {
                if (!addFileBytes(sizeof(uint32_t)) ||
                    !addFileBytes(tensor.name.size()) ||
                    !addFileBytes(2u * sizeof(uint64_t))) {
                    error = "REAPSELF writer tensor directory extent overflow";
                    return false;
                }
            }
        } catch (...) {
            error = "REAPSELF writer validation allocation failed";
            return false;
        }

        FILE* out = std::fopen(staging.c_str(), "wb");
        if (!out) { error = "REAPSELF staging file open failed"; return false; }
        bool ok = std::fwrite("REAPSC", 1, 6, out) == 6 &&
                  writeU32(out, 2) &&
                  writeU64(out, static_cast<uint64_t>(metadataJson.size())) &&
                  (metadataJson.empty() ||
                   std::fwrite(metadataJson.data(), 1, metadataJson.size(), out) == metadataJson.size()) &&
                  writeU32(out, static_cast<uint32_t>(canonicalTensors.size()));
        for (const auto& tensor : canonicalTensors) {
            if (!ok) break;
            ok = writeU32(out, static_cast<uint32_t>(tensor.name.size())) &&
                 std::fwrite(tensor.name.data(), 1, tensor.name.size(), out) == tensor.name.size() &&
                 writeU64(out, tensor.blockStart) && writeU64(out, tensor.blockCount);
        }
        if (ok && !payload.empty())
            ok = std::fwrite(payload.data(), 1, payload.size(), out) == payload.size();
        ok = ok && writeU32(out, static_cast<uint32_t>(records.size()));
        for (const auto& r : records) {
            if (!ok) break;
            const uint8_t encoding = static_cast<uint8_t>(r.enc);
            ok = writeU64(out, r.logicalOffset) && writeU64(out, r.payloadOffset) &&
                 writeU32(out, r.decodedBytes) && writeU32(out, r.encodedBytes) &&
                 writeU32(out, r.ref) && std::fwrite(&encoding, 1, 1, out) == 1;
        }
        ok = ok && writeU32(out, static_cast<uint32_t>(records.size()));
        if (std::fflush(out) != 0) ok = false;
        if (std::fclose(out) != 0) ok = false;
        if (!ok) {
            std::error_code cleanup;
            std::filesystem::remove(std::filesystem::path(staging), cleanup);
            error = "REAPSELF staging write or flush failed";
            return false;
        }

        // A hard-link publication is atomic and fails if the destination
        // appeared after the initial existence check; unlike POSIX rename it
        // never replaces an existing package.
        ec.clear();
        std::filesystem::create_hard_link(std::filesystem::path(staging),
                                          std::filesystem::path(path), ec);
        if (ec) {
            std::error_code cleanup;
            std::filesystem::remove(std::filesystem::path(staging), cleanup);
            error = "REAPSELF no-replace package publication failed: " + ec.message();
            return false;
        }
        std::error_code cleanup;
        std::filesystem::remove(std::filesystem::path(staging), cleanup);
        if (cleanup) {
            std::error_code removePublished;
            std::filesystem::remove(std::filesystem::path(path), removePublished);
            error = "REAPSELF staging cleanup failed after publication";
            return false;
        }

        PackageReader verify;
        if (!verify.setReconstructionLimits(1ull << 30, UINT32_MAX) ||
            !verify.open(path, error) || verify.recordCount() != records.size()) {
            verify.close();
            std::error_code cleanup;
            std::filesystem::remove(std::filesystem::path(path), cleanup);
            if (error.empty()) error = "REAPSELF published package failed reader validation";
            return false;
        }
        verify.close();
        return true;
    }
};

} // namespace ReapSelf
} // namespace Deep2
