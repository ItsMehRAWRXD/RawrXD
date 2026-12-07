#include "ReapSelfCompletionBatch05.hpp"

#include <array>
#include <cstddef>
#include <iostream>
#include <stop_token>
#include <vector>

using namespace Deep2::ReapSelf::Completion;

namespace {
bool check(bool condition,const char* message) {
    if(!condition) std::cerr<<"FAIL: "<<message<<'\n';
    return condition;
}
}

int main() {
    bool ok=true;
    std::array<EntropyRecord,3> records{{
        {1,8,16,true},
        {2,4,12,false},
        {3,8,16,true}
    }};
    std::array<std::byte,64> cpu{};
    std::array<std::byte,64> gpu{};

    auto reference=[](EntropyRecord r,std::span<std::byte> out) {
        for(size_t i=0;i<out.size();++i)
            out[i]=std::byte((r.id*17+i)&0xff);
        return true;
    };
    auto native=[](EntropyRecord r,std::span<std::byte> out) {
        for(size_t i=0;i<out.size();++i)
            out[i]=std::byte((r.id*17+i)&0xff);
        DecodeOutcome o;
        o.completed=true;
        o.gpuSubmitted=r.entropy;
        o.gpuCompleted=r.entropy;
        o.cpuFallback=false;
        o.bytes=out.size();
        return o;
    };

    const auto pass=verifyBatch(records,cpu,gpu,128,records.size(),std::stop_token{},
                                reference,native);
    ok &= check(pass.expected==3 && pass.attempted==3 && pass.passed==3,
                "all records attempted and passed");
    ok &= check(pass.entropyRecords==2 && pass.gpuSubmitted==2 &&
                pass.gpuCompleted==2 && pass.cpuFallbacks==0,
                "entropy records require completed GPU execution");
    ok &= check(pass.decodedBytes==44 && pass.mismatches==0,
                "exact decoded byte and mismatch receipt");
    ok &= check(entropyCertificationAccepted(pass),
                "zero-fallback entropy certification accepted");

    auto fallback=native;
    const auto fallbackReceipt=verifyBatch(
        records,cpu,gpu,128,records.size(),std::stop_token{},
        reference,
        [](EntropyRecord r,std::span<std::byte> out) {
            for(size_t i=0;i<out.size();++i)
                out[i]=std::byte((r.id*17+i)&0xff);
            DecodeOutcome o;
            o.completed=true;
            o.gpuSubmitted=r.entropy;
            o.gpuCompleted=r.entropy;
            o.cpuFallback=r.entropy && r.id==3;
            o.bytes=out.size();
            return o;
        });
    ok &= check(!entropyCertificationAccepted(fallbackReceipt) &&
                fallbackReceipt.cpuFallbacks==1,
                "CPU fallback invalidates GPU certification");

    const auto mismatch=verifyBatch(
        records,cpu,gpu,128,records.size(),std::stop_token{},
        reference,
        [](EntropyRecord r,std::span<std::byte> out) {
            for(size_t i=0;i<out.size();++i)
                out[i]=std::byte((r.id*17+i)&0xff);
            if(r.id==2 && !out.empty()) out[0]=std::byte{0xff};
            DecodeOutcome o;
            o.completed=true;
            o.gpuSubmitted=r.entropy;
            o.gpuCompleted=r.entropy;
            o.bytes=out.size();
            return o;
        });
    ok &= check(!mismatch.complete && mismatch.firstFailedRecord==2 &&
                mismatch.mismatches>=1,
                "first failing record and byte mismatch are retained");

    const auto bounded=verifyBatch(records,cpu,gpu,35,records.size(),
                                   std::stop_token{},reference,native);
    ok &= check(!bounded.complete && bounded.attempted<records.size(),
                "memory budget prevents partial batch from certifying");

    std::stop_source cancelled;
    cancelled.request_stop();
    const auto cancelledReceipt=verifyBatch(records,cpu,gpu,128,records.size(),
                                            cancelled.get_token(),reference,native);
    ok &= check(cancelledReceipt.cancelled && !cancelledReceipt.complete &&
                !cancelledReceipt.zeroFallbackCertified,
                "cancelled batch cannot certify");

    if(ok) std::cout<<"REAPSELF_ENTROPY_CERT_GATE=PASS\n";
    return ok?0:1;
}
