// Tests for the self-contained reconstructive block codec.
// Verifies byte-exact reconstruction (RAW/ZERO/CONSTANT/REPEAT/DICTIONARY),
// container round-trip, and self-contained decode with no source backing.
#include "deep2/ReapSelfContainedCodec.hpp"
#include <cstdio>
#include <vector>
#include <random>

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
    return g_fail ? 1 : 0;
}