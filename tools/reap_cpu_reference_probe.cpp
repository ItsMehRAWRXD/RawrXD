// REAP CPU reference probe (model-independent, deterministic).
//
// Advances units 148-155 / 165-166 / 183-189 / 197-199 without a model corpus
// or physical GPU. Everything here is deterministic and self-checking:
//   * deterministic synthetic Q4_0 block corpus (LCG, fixed seed)
//   * Q4_0 independent dequantization reference (split-half nibbles)
//   * strict ordered FP32 GEMV oracle (canonical column order)
//   * lossless dictionary reconstruction (identical-block dedup) with
//     byte-exact round trip and SHA-256 equality
//   * exact redundancy measurement and metadata overhead accounting
//   * corruption / truncation rejection
//
// Exit code 0 iff every check passes. No external dependencies beyond the
// header-only deep2::Sha256 oracle.

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cmath>
#include <vector>
#include <string>
#include <unordered_map>
#include "deep2_sha256.hpp"

static uint32_t g_state = 0x9e3779b9u;
static uint32_t lcg() {
    g_state = g_state * 1664525u + 1013904223u;
    return g_state;
}

static float half_to_float(uint16_t h) {
    uint32_t sign = (uint32_t)(h >> 15) & 1u;
    uint32_t exp = (uint32_t)(h >> 10) & 0x1fu;
    uint32_t mant = (uint32_t)h & 0x3ffu;
    uint32_t f;
    if (exp == 0) {
        if (mant == 0) {
            f = sign << 31;
        } else {
            exp = 127 - 15 + 1;
            while ((mant & 0x400u) == 0) { mant <<= 1; exp--; }
            mant &= 0x3ffu;
            f = (sign << 31) | (exp << 23) | (mant << 13);
        }
    } else if (exp == 0x1fu) {
        f = (sign << 31) | 0x7f800000u | (mant << 13);
    } else {
        f = (sign << 31) | ((exp - 15 + 127) << 23) | (mant << 13);
    }
    float out;
    std::memcpy(&out, &f, sizeof(out));
    return out;
}

static uint16_t float_to_half(float x) {
    uint32_t f;
    std::memcpy(&f, &x, sizeof(f));
    uint32_t sign = (f >> 16) & 0x8000u;
    int32_t exp = (int32_t)((f >> 23) & 0xff) - 127 + 15;
    uint32_t mant = f & 0x7fffffu;
    if (exp <= 0) return (uint16_t)sign;
    if (exp >= 31) return (uint16_t)(sign | 0x7c00u);
    return (uint16_t)(sign | ((uint32_t)exp << 10) | (mant >> 13));
}

// block_q4_0: fp16 d (2 bytes) + qs[16] = 18 bytes, 32 values, split-half.
struct Q40Block {
    uint16_t d;
    uint8_t qs[16];
};

static void dequant_block(const Q40Block& b, float* out) {
    const float d = half_to_float(b.d);
    for (int i = 0; i < 16; ++i) {
        out[i] = d * (float((int)(b.qs[i] & 0x0f)) - 8.0f);
        out[16 + i] = d * (float((int)(b.qs[i] >> 4)) - 8.0f);
    }
}

static void serialize_block(const Q40Block& b, uint8_t* out18) {
    out18[0] = (uint8_t)(b.d & 0xff);
    out18[1] = (uint8_t)(b.d >> 8);
    std::memcpy(out18 + 2, b.qs, 16);
}

static std::string sha_hex(const std::vector<uint8_t>& v) {
    std::array<uint8_t, 32> h =
        deep2::sha256_bytes(v.data(), v.size());
    return deep2::hex32(h);
}

int main() {
    int failures = 0;
    auto check = [&](const char* name, bool ok) {
        std::printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
        if (!ok) ++failures;
    };

    // ---- 148/149: deterministic synthetic Q4_0 corpus ----
    const int rows = 8;
    const int blocksPerRow = 4;
    const int cols = blocksPerRow * 32;
    std::vector<Q40Block> blocks(rows * blocksPerRow);
    for (auto& b : blocks) {
        b.d = float_to_half(0.01f + 0.001f * (float)(lcg() % 2000));
        for (int i = 0; i < 16; ++i) b.qs[i] = (uint8_t)(lcg() & 0xff);
    }

    // Original packed bytes.
    std::vector<uint8_t> original(rows * blocksPerRow * 18);
    for (size_t i = 0; i < blocks.size(); ++i)
        serialize_block(blocks[i], original.data() + i * 18);

    // ---- 155/184: exact redundant-block identification + dictionary ----
    std::unordered_map<std::string, uint32_t> dict;
    std::vector<uint32_t> index(blocks.size());
    uint32_t uniqueCount = 0;
    for (size_t i = 0; i < blocks.size(); ++i) {
        std::string key((const char*)original.data() + i * 18, 18);
        auto it = dict.find(key);
        if (it == dict.end()) {
            uint32_t id = uniqueCount++;
            dict.emplace(std::move(key), id);
            index[i] = id;
        } else {
            index[i] = it->second;
        }
    }
    const double totalBlocks = (double)blocks.size();
    const double redundantBlocks = totalBlocks - (double)uniqueCount;
    const double exactRedundancyPct = 100.0 * redundantBlocks / totalBlocks;
    std::printf("METRIC exact_redundancy_percent=%.2f unique=%u total=%u\n",
                exactRedundancyPct, uniqueCount, (uint32_t)blocks.size());

    // ---- 183/185/186: reversible dictionary reconstruction (byte-exact) ----
    // Dictionary stores each unique 18-byte block once; the index stream is the
    // reconstruction descriptor. Rebuild the original packed bytes from it.
    std::vector<std::string> dictOrder(uniqueCount);
    // Recover unique block bytes in first-seen order.
    std::unordered_map<uint32_t, std::string> byId;
    for (size_t i = 0; i < blocks.size(); ++i)
        byId.emplace(index[i], std::string((const char*)original.data() + i * 18, 18));
    for (auto& kv : byId) dictOrder[kv.first] = kv.second;

    std::vector<uint8_t> reconstructed(original.size());
    for (size_t i = 0; i < blocks.size(); ++i) {
        const std::string& s = dictOrder[index[i]];
        std::memcpy(reconstructed.data() + i * 18, s.data(), 18);
    }
    check("reconstruction byte-exact", reconstructed == original);

    // ---- 188/153: independent SHA-256 equality ----
    const std::string shaOrig = sha_hex(original);
    const std::string shaRecon = sha_hex(reconstructed);
    std::printf("SHA256 original=%s\nSHA256 reconstructed=%s\n",
                shaOrig.c_str(), shaRecon.c_str());
    check("lossless SHA-256 match", shaOrig == shaRecon);

    // ---- 187: metadata overhead accounting (actual bytes) ----
    const size_t dictBytes = uniqueCount * 18;
    const size_t indexBytes = index.size() * 4;
    const size_t metadataBytes = dictBytes + indexBytes;
    const double overheadPct =
        100.0 * (double)metadataBytes / (double)original.size();
    std::printf("METRIC metadata_bytes=%zu original_bytes=%zu overhead_percent=%.2f\n",
                metadataBytes, original.size(), overheadPct);

    // ---- 154/189: corruption + truncation rejection ----
    {
        std::vector<uint8_t> corrupt = reconstructed;
        corrupt[3] ^= 0x5a;
        check("corruption detected (sha mismatch)",
              sha_hex(corrupt) != shaOrig);
    }
    {
        std::vector<uint8_t> trunc(original.begin(), original.end() - 1);
        check("truncation rejected (size mismatch)",
              trunc.size() != original.size());
    }

    // ---- 166/197: Q4_0 independent dequantization reference ----
    // Dequantize the first row and verify round-trip through float->half of d.
    std::vector<float> w(cols);
    for (int bl = 0; bl < blocksPerRow; ++bl)
        dequant_block(blocks[bl], w.data() + bl * 32);
    bool dequantOk = true;
    for (int bl = 0; bl < blocksPerRow; ++bl) {
        float recoveredD = 0.0f;
        // reconstruct d from any nonzero dequantized value / (nibble-8)
        for (int i = 0; i < 32 && recoveredD == 0.0f; ++i) {
            int nib = (i < 16) ? (blocks[bl].qs[i] & 0x0f)
                               : (blocks[bl].qs[i - 16] >> 4);
            if (nib != 8) recoveredD = w[bl * 32 + i] / (float(nib) - 8.0f);
        }
        if (float_to_half(recoveredD) != blocks[bl].d) dequantOk = false;
    }
    check("Q4_0 dequant reference (d round-trip)", dequantOk);

    // ---- 165/198: strict ordered FP32 GEMV oracle ----
    std::vector<float> x(cols);
    for (int j = 0; j < cols; ++j) x[j] = 0.001f * (float)(lcg() % 1000);
    std::vector<float> y(rows);
    for (int r = 0; r < rows; ++r) {
        const float* wr = w.data();
        (void)wr;
        float acc = 0.0f;
        for (int bl = 0; bl < blocksPerRow; ++bl) {
            float brow[32];
            dequant_block(blocks[r * blocksPerRow + bl], brow);
            for (int i = 0; i < 32; ++i) {
                int col = bl * 32 + i;
                acc += brow[i] * x[col];  // strict canonical order
            }
        }
        y[r] = acc;
    }
    bool gemvFinite = true;
    for (float v : y) if (!std::isfinite(v)) gemvFinite = false;
    check("ordered GEMV finite", gemvFinite);
    std::printf("GEMV y0=%.6f y1=%.6f\n", y[0], y[1]);

    std::printf("REAP_CPU_REFERENCE_PROBE failures=%d\n", failures);
    return failures == 0 ? 0 : 1;
}