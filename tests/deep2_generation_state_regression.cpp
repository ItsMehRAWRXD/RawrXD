#include "deep2/Deep2GenerationState.hpp"
#include <cstdint>
#include <cstdio>
#include <limits>

int main() {
    using rawrxd::deep2::DecodeState;
    using rawrxd::deep2::KVCachePosition;
    int fail = 0;
    auto check = [&](bool v, const char* name) {
        if (!v) {std::fprintf(stderr, "FAIL %s\n", name); ++fail;}
    };
    DecodeState d{};
    check(!d.initialized && d.currentPosition() == 0, "initial state inert");
    check(!d.tryAdvance(7), "reject advance before begin");
    d.advance(8);
    check(d.currentToken() == 0 && d.currentPosition() == 0, "void advance before begin inert");
    check(!d.tryBegin(4,-1)&&!d.initialized,"negative initial token rejected");
    d.begin(4, 100);
    check(d.initialized && d.currentToken() == 100 && d.currentPosition() == 4, "begin");
    check(!d.tryAdvance(-1)&&d.currentPosition()==4&&d.currentToken()==100,"negative generated token leaves state unchanged");
    check(!d.tryBegin(6,-1)&&d.currentPosition()==4&&d.currentToken()==100,"invalid restart leaves state unchanged");
    check(d.tryAdvance(101), "valid advance");
    check(d.currentToken() == 101 && d.currentPosition() == 5, "increment exactly once");
    const auto limit = (std::numeric_limits<std::size_t>::max)();
    check(!d.tryBegin(limit, 99), "invalid begin rejected");
    check(d.currentPosition() == 5 && d.currentToken() == 101,
          "invalid begin leaves active decode state intact");
    d.begin(limit - 1, 99);
    check(d.currentPosition() == limit - 1, "last decodable prompt position accepted");
    check(d.tryAdvance(100), "last decodable prompt advances once");
    d.begin(limit, 99);
    check(!d.tryAdvance(102), "reject position overflow");
    check(d.currentToken() == 100 && d.currentPosition() == limit, "overflow leaves decode state intact");

    d.reset();
    check(!d.initialized && d.currentPosition() == 0 && d.currentToken() == 0,
          "reset clears both token and request state");
    check(!d.tryAdvance(17), "reset state refuses stale decode continuation");

    KVCachePosition kv{};
    check(kv.set(0), "zero position is valid");
    check(kv.position == 0 && kv.keyCount == 1, "first key at zero");
    check(kv.set(23), "nonzero cache position accepted");
    check(kv.keyCount == 24, "cache key count");
    check(!kv.set(limit), "reject maximum position");
    check(kv.position == 23 && kv.keyCount == 24, "failed cache set retains prior state");
    check(kv.set(limit - 1), "last representable cache position");
    check(kv.keyCount == limit, "last representable key count");
    kv.reset();
    check(kv.position == 0 && kv.keyCount == 0,
          "KV cache unload clears stale key count");
    std::printf("DEEP2_GENERATION_STATE_FAIL=%d\n", fail);
    return fail ? 1 : 0;
}
