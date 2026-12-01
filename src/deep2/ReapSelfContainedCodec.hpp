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
#include <cstring>
#include <vector>
#include <string>
#include <unordered_map>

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
        case Enc::Dictionary: {
            std::vector<uint8_t> base;
            if (!resolve(r.ref, base) || base.size() != out.size()) return false;
            std::memcpy(out.data(), base.data(), out.size()); return true;
        }
        default:
            return false; // Delta/Bitpack/Entropy not yet implemented — fail closed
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
        PutU32(bytes, 1); // version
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
        if (!GetU32(bytes, o, ver) || ver != 1) return false;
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

} // namespace ReapSelf
} // namespace Deep2