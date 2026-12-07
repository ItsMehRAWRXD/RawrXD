// Tests for the self-contained reconstructive block codec.
// Verifies byte-exact reconstruction (RAW/ZERO/CONSTANT/REPEAT/DICTIONARY),
// container round-trip, and self-contained decode with no source backing.
#include "deep2/ReapSelfContainedCodec.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <random>
#include <chrono>
#include <string>

using namespace Deep2::ReapSelf;

static int g_fail = 0;
static void Chk(bool c, const char* n) { if (!c) { std::printf("FAIL: %s\n", n); ++g_fail; } else std::printf("PASS: %s\n", n); }

int main() {
    std::mt19937 rng(1234);
    std::vector<std::vector<uint8_t>> blocks;
    // zero block
    blocks.emplace_back(4096, 0);
    // constant block
    blocks.emplace_back(4096, 0xAB);
    // repeat block (period 64)
    { std::vector<uint8_t> b(4096); for (size_t i = 0; i < b.size(); ++i) b[i] = (uint8_t)(i % 64); blocks.push_back(b); }
    // random (incompressible -> RAW)
    { std::vector<uint8_t> b(4096); for (auto& x : b) x = (uint8_t)rng(); blocks.push_back(b); }
    // duplicate of the random block (-> DICTIONARY)
    blocks.push_back(blocks.back());

    Encoder enc;
    for (const auto& b : blocks) enc.encodeBlock(b.data(), (uint32_t)b.size());

    Container c; c.build(enc);
    Container c2; c2.bytes = c.bytes;
    Chk(c2.parse(), "container parse");

    Decoder dec(c2.payload, c2.records);
    bool allExact = true;
    std::vector<uint8_t> out;
    for (size_t i = 0; i < blocks.size(); ++i) {
        if (!dec.resolve((uint32_t)i, out) || out != blocks[i]) allExact = false;
    }
    Chk(allExact, "byte-exact reconstruction of all blocks");
    Chk(c2.records.size() == blocks.size(), "record count");
    // self-contained: decode works with only container bytes (no source)
    Chk(dec.resolve(0, out) && out == blocks[0], "self-contained decode (no source)");
    // compression actually happened (payload < total raw)
    size_t raw = 0; for (const auto& b : blocks) raw += b.size();
    Chk(c2.payload.size() < raw, "payload smaller than raw (compression)");
    std::printf("raw=%zu payload=%zu records=%zu failures=%d\n",
                raw, c2.payload.size(), c2.records.size(), g_fail);

    // ---- Streaming (disk-backed) round-trip: source unavailable after encode ----
    const std::string base = std::string(std::getenv("TEMP") ? std::getenv("TEMP") : ".") +
        "/reap_stream_test_" +
        std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
    std::remove((base + ".idx").c_str()); std::remove((base + ".bin").c_str());
    {
        StreamingEncoder se;
        Chk(se.open(base), "stream open");
        std::mt19937 rng2(99);
        std::vector<std::vector<uint8_t>> src;
        for (int t = 0; t < 2000; ++t) {
            std::vector<uint8_t> b(4096);
            int kind = t % 5;
            if (kind == 0) { /* zeros */ }
            else if (kind == 1) std::memset(b.data(), 0x5A, b.size());
            else if (kind == 2) for (size_t i=0;i<b.size();++i) b[i]=(uint8_t)(i%32);
            else for (auto& x : b) x = (uint8_t)rng2();
            src.push_back(b);
            se.encodeBlock(b.data(), (uint32_t)b.size());
        }
        Chk(se.finalize(), "stream finalize");
    }
    // Source vectors above are the only "original"; decoder uses only the files.
    {
        StreamingDecoder sd;
        Chk(sd.open(base), "stream decoder open");
        bool exact = true;
        std::vector<uint8_t> out;
        std::mt19937 rng2(99);
        for (size_t i = 0; i < 2000; ++i) {
            // Regenerate ALL source blocks in order. Incompressible random
            // records and dictionary aliases must be byte-for-byte identical
            // too; successfully decoding only the easy codecs is not parity.
            std::vector<uint8_t> expected(4096);
            const int kind = static_cast<int>(i % 5);
            if (kind == 1) std::memset(expected.data(), 0x5A, expected.size());
            else if (kind == 2) {
                for (size_t k = 0; k < expected.size(); ++k)
                    expected[k] = static_cast<uint8_t>(k % 32);
            } else if (kind == 3 || kind == 4) {
                for (auto& x : expected) x = static_cast<uint8_t>(rng2());
            }
            if (!sd.resolve(static_cast<uint64_t>(i), out) || out != expected) {
                exact = false;
                break;
            }
        }
        Chk(exact, "stream byte-exact (all 2000 raw/entropy/dictionary records)");
        Chk(sd.recordCount==2000, "stream record count");
        sd.close();
    }
    std::remove((base + ".idx").c_str()); std::remove((base + ".bin").c_str());
    std::printf("STREAM failures=%d\n", g_fail);
    return g_fail ? 1 : 0;
}