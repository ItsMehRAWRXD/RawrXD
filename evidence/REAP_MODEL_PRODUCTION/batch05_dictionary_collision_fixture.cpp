#include "deep2/ReapSelfContainedCodec.hpp"
#include <array>
#include <cstdio>
#include <cstring>

int main() {
    using namespace Deep2::ReapSelf;
    Encoder e;
    // Seed a raw record and deliberately map a different block's hash to it.
    // This tests collision handling without searching for a natural collision.
    std::array<uint8_t, 2> original{0x91, 0xE7};
    std::array<uint8_t, 2> different{0xB3, 0xF1};
    BlockRec raw{};
    raw.enc = Enc::Raw;
    raw.decodedBytes = raw.encodedBytes = 2;
    e.records.push_back(raw);
    e.payload.assign(original.begin(), original.end());
    e.logical = 2;
    e.dict.emplace(BlockHash(different.data(), 2), 0);
    e.encodeBlock(different.data(), 2);
    if (e.records.size() != 2 || e.records.back().enc == Enc::Dictionary) {
        std::fprintf(stderr, "FAIL: unequal block accepted as dictionary reference\n");
        return 1;
    }
    // Verify the positive case independently.
    e.reset();
    e.records.push_back(raw);
    e.payload.assign(original.begin(), original.end());
    e.logical = 2;
    e.dict.emplace(BlockHash(original.data(), 2), 0);
    e.encodeBlock(original.data(), 2);
    if (e.records.size() != 2 || e.records.back().enc != Enc::Dictionary ||
        e.records.back().ref != 0 || e.payload.size() != 2) {
        std::fprintf(stderr, "FAIL: equal raw block not reused\n");
        return 2;
    }
    std::puts("BATCH05_DICTIONARY_COLLISION_PASS");
    return 0;
}
