// ============================================================================
// deep2_entropy_fenwick_equiv_test.cpp
//
// D10-G model-independent native entropy decoder verification.
//
// Establishes, WITHOUT any model / GGUF / package:
//   1. The original uncompressed source bytes.
//   2. Canonical CPU LINEAR decoder (reference, O(256) scan).
//   3. CPU Fenwick decoder (authoritative DecodeEntropy in the header).
//   4. Native GPU Fenwick decoder, emulated 1:1 from deep2_entropy_decode.comp
//      including the encoded-word packing and complete-word output packing.
//
// All four must agree byte-exact for every fixture. Fixtures cover constant
// bytes, alternating bytes, all 256 symbols, seeded random, skewed
// distributions, partial output words, cumulative-frequency boundaries and
// frequency rescaling (total > 1<<24).
//
// Build (MSVC):  cl /std:c++17 /O2 /EHsc /I src deep2_entropy_fenwick_equiv_test.cpp
// Build (MinGW): g++ -std=c++17 -O2 -I src deep2_entropy_fenwick_equiv_test.cpp -o t.exe
// ============================================================================
#include "deep2/ReapSelfContainedCodec.hpp"

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <vector>
#include <string>
#include <random>

using namespace Deep2::ReapSelf;

// ---- Canonical CPU LINEAR decoder (pre-Fenwick reference) ------------------
// Byte-identical to DecodeEntropy except symbol selection is a linear scan.
static bool DecodeEntropyLinear(const uint8_t* enc, uint32_t encBytes,
                                uint8_t* out, uint32_t decodedBytes) {
    if ((!enc && encBytes) || (!out && decodedBytes)) return false;
    if (encBytes == 0 && decodedBytes > 0) return false;
    uint32_t freq[256]; for (int i = 0; i < 256; ++i) freq[i] = 1;
    uint32_t total = 256;
    uint32_t range = 0xFFFFFFFFu;
    uint32_t code = 0;
    uint32_t in = 0;
    const auto nextByte = [&]() -> uint8_t { return in < encBytes ? enc[in++] : 0; };
    for (int k = 0; k < 5; ++k) code = (code << 8) | nextByte();
    for (uint32_t i = 0; i < decodedBytes; ++i) {
        range /= total;
        const uint32_t v = code / range;
        uint32_t cum = 0;
        uint32_t sym = 0;
        for (; sym < 255u; ++sym) { if (v < cum + freq[sym]) break; cum += freq[sym]; }
        code -= cum * range;
        range *= freq[sym];
        freq[sym] += 32; total += 32;
        if (total > (1u << 24)) {
            total = 0;
            for (int j = 0; j < 256; ++j) { freq[j] = (freq[j] + 1) >> 1; total += freq[j]; }
        }
        while (range < (1u << 24)) { if (range == 0 || in >= encBytes) return false; range <<= 8; code = (code << 8) | nextByte(); }
        out[i] = static_cast<uint8_t>(sym);
    }
    return true;
}

// ---- Native GPU Fenwick decoder, emulated 1:1 from the GLSL shader --------
// Mirrors deep2_entropy_decode.comp: enc bytes packed little-endian into
// uint32 words, zero-extended reads past payload, one-based Fenwick tree with
// +32 update and full rebuild on rescale, complete-word output writes.
static bool DecodeEntropyGpuEmul(const uint8_t* enc, uint32_t encBytes,
                                 uint8_t* out, uint32_t decodedBytes) {
    if ((!enc && encBytes) || (!out && decodedBytes)) return false;
    if (encBytes == 0 && decodedBytes > 0) return false;
    const uint32_t encWords = (encBytes + 3) / 4;
    std::vector<uint32_t> encW(encWords, 0u);
    for (uint32_t i = 0; i < encBytes; ++i)
        encW[i >> 2] |= static_cast<uint32_t>(enc[i]) << ((i & 3u) * 8u);
    const auto encByte = [&](uint32_t i) -> uint32_t {
        if (i >= encBytes) return 0u;
        return (encW[i >> 2] >> ((i & 3u) * 8u)) & 255u;
    };
    uint32_t freq[256]; for (int i = 0; i < 256; ++i) freq[i] = 1u;
    uint32_t bit[257];
    const auto bitUpdate = [&](uint32_t sym, uint32_t delta) {
        uint32_t i = sym + 1u;
        while (i <= 256u) { bit[i] += delta; i += i & (0u - i); }
    };
    const auto bitFind = [&](uint32_t value, uint32_t& sumOut) -> uint32_t {
        uint32_t idx = 0u, sum = 0u;
        for (uint32_t step = 256u; step != 0u; step >>= 1u) {
            uint32_t next = idx + step;
            if (next <= 256u) {
                uint32_t cand = sum + bit[next];
                if (cand <= value) { idx = next; sum = cand; }
            }
        }
        sumOut = sum; return idx;
    };
    const auto bitRebuild = [&]() {
        bit[0] = 0u;
        for (int i = 1; i <= 256; ++i) bit[i] = freq[i - 1];
        for (int i = 1; i <= 256; ++i) {
            uint32_t parent = static_cast<uint32_t>(i) + (static_cast<uint32_t>(i) & (0u - static_cast<uint32_t>(i)));
            if (parent <= 256u) bit[parent] += bit[i];
        }
    };
    uint32_t total = 256u, range = 0xFFFFFFFFu, code = 0u, inPos = 0u;
    for (int k = 0; k < 5; ++k) code = (code << 8) | encByte(inPos++);
    bitRebuild();
    std::vector<uint32_t> decW((decodedBytes + 3) / 4, 0u);
    uint32_t i = 0, wi = 0;
    while (i < decodedBytes) {
        uint32_t packed = 0u;
        for (uint32_t lane = 0u; lane < 4u && i < decodedBytes; ++lane, ++i) {
            range /= total;
            uint32_t v = code / range;
            uint32_t cum = 0u;
            uint32_t sym = bitFind(v, cum);
            if (sym > 255u) { sym = 255u; cum = 0u; for (uint32_t x = sym; x > 0u; x -= x & (0u - x)) cum += bit[x]; }
            code -= cum * range;
            range *= freq[sym];
            freq[sym] += 32u;
            total += 32u;
            bitUpdate(sym, 32u);
            if (total > (1u << 24)) {
                total = 0u;
                for (int j = 0; j < 256; ++j) { freq[j] = (freq[j] + 1u) >> 1; total += freq[j]; }
                bitRebuild();
            }
            while (range < (1u << 24)) { range <<= 8; code = (code << 8) | encByte(inPos++); }
            packed |= (sym & 0xFFu) << (lane * 8u);
        }
        decW[wi++] = packed;
    }
    for (uint32_t k = 0; k < decodedBytes; ++k)
        out[k] = static_cast<uint8_t>((decW[k >> 2] >> ((k & 3u) * 8u)) & 0xFFu);
    return true;
}

// ---- Fixture generation ----------------------------------------------------
struct Fixture { std::string name; std::vector<uint8_t> bytes; };

static std::vector<Fixture> MakeFixtures() {
    std::vector<Fixture> f;
    auto add = [&](const std::string& n, std::vector<uint8_t> b) { f.push_back({n, std::move(b)}); };

    add("empty", {});
    add("single_zero", {0});
    add("single_ff", {0xFF});
    add("constant_0x42_1000", std::vector<uint8_t>(1000, 0x42));
    add("constant_0x00_4097", std::vector<uint8_t>(4097, 0x00));   // partial word tail
    add("constant_0xFF_5", std::vector<uint8_t>(5, 0xFF));
    { std::vector<uint8_t> b; for (int i = 0; i < 2048; ++i) b.push_back(i & 1); add("alternating_01_2048", b); }
    { std::vector<uint8_t> b; for (int i = 0; i < 256; ++i) b.push_back((uint8_t)i); add("all_256_symbols", b); }
    { std::vector<uint8_t> b; for (int r = 0; r < 8; ++r) for (int i = 0; i < 256; ++i) b.push_back((uint8_t)(i ^ (r*37))); add("all_256_x8", b); }
    // partial output words: every length 1..17
    for (uint32_t n = 1; n <= 17; ++n) {
        std::vector<uint8_t> b(n); for (uint32_t i = 0; i < n; ++i) b[i] = (uint8_t)(i * 131 + 7);
        add("partial_len_" + std::to_string(n), b);
    }
    // seeded random, several sizes
    for (uint32_t n : {64u, 257u, 1000u, 4096u, 65537u}) {
        std::mt19937 rng(0xC0FFEEu + n);
        std::vector<uint8_t> b(n); for (auto& c : b) c = (uint8_t)(rng() & 0xFF);
        add("random_" + std::to_string(n), b);
    }
    // skewed: mostly 'A', sparse others (exercises deep cumulative intervals)
    {
        std::mt19937 rng(99);
        std::vector<uint8_t> b(20000, (uint8_t)'A');
        for (int k = 0; k < 64; ++k) b[rng() % b.size()] = (uint8_t)(rng() & 0xFF);
        add("skewed_A_sparse", b);
    }
    // two-symbol exact-frequency boundary stress
    {
        std::vector<uint8_t> b;
        for (int i = 0; i < 5000; ++i) b.push_back((i % 3 == 0) ? 0x00 : 0xFF);
        add("two_symbol_boundary", b);
    }
    // rescaling: enough symbols that total exceeds 1<<24 (needs ~ (2^24-256)/32 symbols)
    {
        const uint32_t N = 700000;  // > (1<<24)/32 to force at least one rescale
        std::mt19937 rng(1234567);
        std::vector<uint8_t> b(N);
        for (auto& c : b) c = (uint8_t)(rng() & 0xFF);
        add("rescale_random_700k", b);
    }
    {
        const uint32_t N = 700000;
        std::vector<uint8_t> b(N, 0x5A);
        for (uint32_t i = 0; i < N; i += 1000) b[i] = (uint8_t)(i * 7);
        add("rescale_constant_sparse_700k", b);
    }
    return f;
}

int main() {
    const auto fixtures = MakeFixtures();
    uint64_t totalBlocks = 0, tested = 0, skipped = 0, fails = 0;
    uint64_t totalBytes = 0;

    for (const auto& fx : fixtures) {
        ++totalBlocks;
        const uint32_t n = (uint32_t)fx.bytes.size();
        std::vector<uint8_t> enc;
        EncodeEntropy(fx.bytes.data(), n, enc);
        if (n > 0 && enc.empty()) { ++skipped; std::printf("SKIP  %-28s (encoder produced empty)\n", fx.name.c_str()); continue; }

        std::vector<uint8_t> lin(n ? n : 1), fen(n ? n : 1), gpu(n ? n : 1);
        bool okLin = DecodeEntropyLinear(enc.data(), (uint32_t)enc.size(), lin.data(), n);
        bool okFen = DecodeEntropy(enc.data(), (uint32_t)enc.size(), fen.data(), n);
        bool okGpu = DecodeEntropyGpuEmul(enc.data(), (uint32_t)enc.size(), gpu.data(), n);

        bool eqLin = okLin && (n == 0 || std::memcmp(lin.data(), fx.bytes.data(), n) == 0);
        bool eqFen = okFen && (n == 0 || std::memcmp(fen.data(), fx.bytes.data(), n) == 0);
        bool eqGpu = okGpu && (n == 0 || std::memcmp(gpu.data(), fx.bytes.data(), n) == 0);
        // cross-check linear vs fenwick vs gpu directly too
        bool xLF = okLin && okFen && (n == 0 || std::memcmp(lin.data(), fen.data(), n) == 0);
        bool xLG = okLin && okGpu && (n == 0 || std::memcmp(lin.data(), gpu.data(), n) == 0);

        bool pass = eqLin && eqFen && eqGpu && xLF && xLG;
        ++tested;
        totalBytes += n;
        if (!pass) {
            ++fails;
            std::printf("FAIL  %-28s n=%u enc=%zu ok(L/F/G)=%d/%d/%d eq(L/F/G)=%d/%d/%d xLF=%d xLG=%d\n",
                        fx.name.c_str(), n, enc.size(), okLin, okFen, okGpu, eqLin, eqFen, eqGpu, xLF, xLG);
            // first mismatch offset
            auto firstDiff = [&](const std::vector<uint8_t>& a, const char* tag) {
                for (uint32_t i = 0; i < n; ++i) if (a[i] != fx.bytes[i]) { std::printf("        %s first diff @%u got=%u want=%u\n", tag, i, a[i], fx.bytes[i]); return; }
            };
            if (!eqLin) firstDiff(lin, "linear");
            if (!eqFen) firstDiff(fen, "fenwick");
            if (!eqGpu) firstDiff(gpu, "gpu-emul");
        } else {
            std::printf("PASS  %-28s n=%u enc=%zu\n", fx.name.c_str(), n, enc.size());
        }
    }

    std::printf("\n==== D10-G CPU/GPU-Emu equivalence ====\n");
    std::printf("fixtures=%llu tested=%llu skipped=%llu bytes=%llu FAILS=%llu\n",
                (unsigned long long)totalBlocks, (unsigned long long)tested,
                (unsigned long long)skipped, (unsigned long long)totalBytes,
                (unsigned long long)fails);
    std::printf("RESULT=%s\n", fails == 0 ? "PASS" : "FAIL");
    return fails == 0 ? 0 : 1;
}