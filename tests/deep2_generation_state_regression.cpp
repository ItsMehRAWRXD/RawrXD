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
    DecodeState paired{};
    KVCachePosition pairedKV{};
    check(rawrxd::deep2::BeginDecodeWithKV(paired,pairedKV,8,123),"paired begin");
    check(paired.position==8 && pairedKV.keyCount==9,"paired key count");
    check(rawrxd::deep2::AdvanceDecodeWithKV(paired,pairedKV,124),"paired advance");
    check(paired.position==9 && pairedKV.position==9 &&
          pairedKV.keyCount==10 && paired.nextToken==124,"paired state parity");
    pairedKV.set(1);
    check(!rawrxd::deep2::AdvanceDecodeWithKV(paired,pairedKV,125),"stale KV rejected");
    check(paired.position==9 && paired.nextToken==124,"stale KV retains decode");
    pairedKV.set(9);
    check(!rawrxd::deep2::BeginDecodeWithKV(paired,pairedKV,limit,126),"overflow paired begin");
    check(!rawrxd::deep2::BeginDecodeWithKV(paired,pairedKV,10,-1),"negative begin rejected");
    check(paired.position==9 && pairedKV.position==9,"failed paired begin atomic");
    check(!rawrxd::deep2::AdvanceDecodeWithKV(paired,pairedKV,-1),"negative advance rejected");
    check(paired.position==9 && pairedKV.position==9,"failed paired advance atomic");
    check(rawrxd::deep2::BeginDecodeWithKV(paired,pairedKV,limit-1,127),"last valid paired begin");
    check(!rawrxd::deep2::AdvanceDecodeWithKV(paired,pairedKV,128),"KV overflow blocked");
    check(paired.position==limit-1 && pairedKV.keyCount==limit,"overflow preserves state");
    rawrxd::deep2::RetireDecodeWithKV(paired,pairedKV);
    check(!paired.initialized && paired.position==0 && pairedKV.keyCount==0,
          "paired session retired");
    check(!rawrxd::deep2::AdvanceDecodeWithKV(paired,pairedKV,1),
          "retired session cannot advance");

    DecodeState staleBegin{};
    KVCachePosition staleCache{};
    check(staleCache.set(5),"stale begin fixture");
    check(!rawrxd::deep2::BeginDecodeWithKV(staleBegin,staleCache,10,23),
          "uninitialized request rejects stale KV metadata");
    check(!staleBegin.initialized && staleCache.position==5 && staleCache.keyCount==6,
          "failed request begin preserves orphaned KV state");
    staleCache.reset();
    check(staleBegin.tryBegin(3,24),"standalone decode fixture");
    check(!rawrxd::deep2::BeginDecodeWithKV(staleBegin,staleCache,10,25),
          "live decode rejects missing KV pairing");
    check(staleBegin.position==3 && staleBegin.nextToken==24 && staleCache.keyCount==0,
          "failed rebinding preserves existing decode");
    rawrxd::deep2::RetireDecodeWithKV(staleBegin,staleCache);
    for (int session=0; session<100; ++session) {
        DecodeState recurring{};
        KVCachePosition cache{};
        check(rawrxd::deep2::BeginDecodeWithKV(recurring,cache,4,101),"repeated paired begin");
        for (int step=0; step<32; ++step) {
            check(rawrxd::deep2::AdvanceDecodeWithKV(recurring,cache,200+step),"repeated paired advance");
            check(cache.position==recurring.position&&cache.keyCount==recurring.position+1,
                  "repeated position and key count parity");
        }
        const auto before=recurring.position;
        cache.keyCount=0;
        check(!rawrxd::deep2::AdvanceDecodeWithKV(recurring,cache,300),"missing KV metadata denied");
        check(recurring.position==before,"missing KV does not move decode state");
        rawrxd::deep2::RetireDecodeWithKV(recurring,cache);
        check(!recurring.initialized&&cache.keyCount==0,"repeated session retirement");
    }
    std::printf("DEEP2_GENERATION_STATE_FAIL=%d\n", fail);
    return fail ? 1 : 0;
}
