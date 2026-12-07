#include "ReapSelfCompletionBatch04.hpp"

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

    std::vector<TensorView> tensors{
        {"b",1,{4},64,32},
        {"a",1,{4},0,32},
        {"c",1,{4},128,16}
    };
    uint64_t tensorBytes=0;
    ok &= check(validateTensorRanges(tensors,256,&tensorBytes),"valid tensor ranges");
    ok &= check(tensorBytes==80,"exact tensor-byte receipt");

    const auto order=deterministicTensorOrder(tensors);
    ok &= check(order.size()==3 && tensors[order[0]].name=="a" &&
                tensors[order[1]].name=="b" && tensors[order[2]].name=="c",
                "deterministic tensor order");

    auto overlap=tensors;
    overlap[1].logicalOffset=80;
    ok &= check(!validateTensorRanges(overlap,256,nullptr),"tensor overlap rejected");

    std::vector<BlockView> blocks{
        {0,32,0,20},
        {32,32,20,18},
        {64,16,38,10}
    };
    uint64_t encoded=0,decoded=0;
    ok &= check(validatePayloadRanges(blocks,64,&encoded,&decoded),"valid payload ranges");
    ok &= check(encoded==48 && decoded==80,"exact block-byte receipts");

    auto overlappingBlocks=blocks;
    overlappingBlocks[1].payloadOffset=10;
    ok &= check(!validatePayloadRanges(overlappingBlocks,64,nullptr,nullptr),
                "overlapping payload ranges rejected");

    auto outOfBounds=blocks;
    outOfBounds[2].payloadOffset=60;
    outOfBounds[2].encodedBytes=8;
    ok &= check(!validatePayloadRanges(outOfBounds,64,nullptr,nullptr),
                "out-of-bounds payload range rejected");

    const auto layout=inspectPackageLayout(
        tensors,blocks,256,64,
        [](size_t,const BlockView& b){return b.encodedBytes!=0;});
    ok &= check(layout.tensorRangesValid && layout.payloadRangesValid &&
                layout.deterministicOrder && layout.integrityVerified,
                "package layout receipt accepted");
    ok &= check(layout.tensorBytes==80 && layout.encodedBlockBytes==48 &&
                layout.decodedBlockBytes==80,
                "package layout exact byte counts");

    const auto corrupt=inspectPackageLayout(
        tensors,blocks,256,64,
        [](size_t index,const BlockView&){return index!=1;});
    ok &= check(!corrupt.integrityVerified,"block integrity failure is fail-closed");

    std::stop_source stopSource;
    std::vector<std::string> reconstructed;
    const auto receipt=reconstructDeterministic(
        tensors,256,stopSource.get_token(),
        [&](const TensorView& tensor,uint64_t& produced){
            reconstructed.push_back(tensor.name);
            produced=tensor.bytes;
            return true;
        });
    ok &= check(receipt.complete && !receipt.cancelled &&
                receipt.expectedBytes==80 && receipt.reconstructedBytes==80 &&
                receipt.tensorsCompleted==3,
                "deterministic reconstruction receipt");
    ok &= check(reconstructed==std::vector<std::string>({"a","b","c"}),
                "reconstruction independent of catalog enumeration order");

    const auto wrongSize=reconstructDeterministic(
        tensors,256,std::stop_token{},
        [](const TensorView& tensor,uint64_t& produced){
            produced=tensor.bytes-1;
            return true;
        });
    ok &= check(!wrongSize.complete,"short reconstruction rejected");

    std::stop_source cancelled;
    cancelled.request_stop();
    const auto cancelledReceipt=reconstructDeterministic(
        tensors,256,cancelled.get_token(),
        [](const TensorView& tensor,uint64_t& produced){
            produced=tensor.bytes;
            return true;
        });
    ok &= check(cancelledReceipt.cancelled && !cancelledReceipt.complete &&
                cancelledReceipt.reconstructedBytes==0,
                "cancellation stops before reconstruction work");

    if(ok) std::cout<<"REAPSELF_PACKAGE_INTEGRITY_GATE=PASS\n";
    return ok?0:1;
}
