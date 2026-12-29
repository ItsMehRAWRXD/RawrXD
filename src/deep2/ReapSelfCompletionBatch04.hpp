#pragma once
// N031-N040: verification helpers for the existing REAPSELF format.
// No alternate serializer, codec or package version is introduced.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>
#include <stop_token>

namespace Deep2::ReapSelf::Completion {
// N031: checked logical and physical extents.
inline bool within(uint64_t offset,uint64_t bytes,uint64_t limit) {
    return offset<=limit && bytes<=limit-offset;
}
// N032: normalized view of canonical tensor descriptors.
struct TensorView {
    std::string name;
    uint32_t type=0;
    std::vector<uint64_t> shape;
    uint64_t logicalOffset=0, bytes=0;
};
// N033: validate identity and geometry using canonical packed-size callback.
template<class PackedSize>
bool validateCatalog(std::span<const TensorView> tensors,uint64_t logicalBytes,
                     PackedSize&& packedSize) {
    std::unordered_map<std::string,bool> seen;
    if(tensors.empty())return false;
    for(const auto& t:tensors) {
        uint64_t expected=0;
        if(t.name.empty()||!seen.emplace(t.name,true).second||
           t.shape.empty()||std::find(t.shape.begin(),t.shape.end(),uint64_t{0})!=t.shape.end()||!t.bytes||
           !within(t.logicalOffset,t.bytes,logicalBytes)||
           !packedSize(t.type,t.shape,expected)||expected!=t.bytes)return false;
    }
    return true;
}
// N034: normalized canonical block directory view.
struct BlockView {
    uint64_t logicalOffset=0,decodedBytes=0,payloadOffset=0,encodedBytes=0;
};
// N035: require exact contiguous coverage of a declared logical range.
// Caller supplies only records belonging to that range, in logical order.
inline bool validateBlocks(std::span<const BlockView> blocks,uint64_t begin,
                           uint64_t length,uint64_t payloadBytes) {
    if(!length||length>UINT64_MAX-begin)return false;
    uint64_t next=begin,end=begin+length;
    for(auto b:blocks) {
        if(!b.decodedBytes||b.logicalOffset!=next||
           !within(next,b.decodedBytes,end)||
           !within(b.payloadOffset,b.encodedBytes,payloadBytes))return false;
        next+=b.decodedBytes;
    }
    return next==end;
}
// N036: match catalogs by immutable name, not enumeration order.
inline bool sameCatalog(std::span<const TensorView> a,std::span<const TensorView> b) {
    if(a.empty()||a.size()!=b.size())return false;
    std::unordered_map<std::string,const TensorView*> index;
    for(const auto& t:a)if(!index.emplace(t.name,&t).second)return false;
    for(const auto& t:b) {
        auto i=index.find(t.name);
        if(i==index.end())return false;
        const auto& s=*i->second;
        if(s.type!=t.type||s.shape!=t.shape||s.bytes!=t.bytes)return false;
        index.erase(i);
    }
    return index.empty();
}
// N037: exact metadata comparison over canonical serialized fields.
// Caller selects required architecture/tokenizer/template fields.
inline bool sameMetadata(std::span<const std::byte> a,std::span<const std::byte> b) {
    return !a.empty()&&a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());
}
// N038: bounded independent reconstruction receipt.
struct CompareReceipt {
    uint64_t compared=0,mismatches=0,firstMismatch=UINT64_MAX;
    bool complete=false;
};
// N039: compare source and package via independent positional readers.
// Buffers must be distinct, nonoverlapping, and owned by the caller.
template<class SourceRead,class PackageRead>
CompareReceipt compareTensor(uint64_t bytes,std::span<std::byte> source,
                             std::span<std::byte> decoded,std::stop_token stop,
                             SourceRead&& readSource,PackageRead&& readPackage) {
    CompareReceipt r;
    const size_t cap=std::min(source.size(),decoded.size());
    if(!bytes||!cap)return r;
    const auto x=reinterpret_cast<uintptr_t>(source.data()), y=reinterpret_cast<uintptr_t>(decoded.data());
    if ((x<=y ? y-x : x-y)<cap) return r;
    while(r.compared<bytes) {
        if(stop.stop_requested())return r;
        size_t n=static_cast<size_t>(std::min<uint64_t>(cap,bytes-r.compared));
        auto a=source.first(n),b=decoded.first(n);
        if(!readSource(r.compared,a)||stop.stop_requested()||!readPackage(r.compared,b)||stop.stop_requested())return r;
        for(size_t i=0;i<n;++i)if(a[i]!=b[i]) {
            if(!r.mismatches)r.firstMismatch=r.compared+i;
            ++r.mismatches;
        }
        r.compared+=n;
    }
    r.complete=true;return r;
}
// N040: package acceptance; evidence must come from actual independent readers.
struct PackageEvidence {
    uint64_t expectedTensors=0,verifiedTensors=0,expectedBytes=0,verifiedBytes=0;
    uint64_t mismatches=0,originalReadsDuringInference=0,externalInferenceCalls=0;
    bool catalogExact=false,coverageExact=false,metadataExact=false;
    bool artifactIntegrity=false,packageOnlyExecution=false;
};
inline bool exactPackageAccepted(const PackageEvidence& e) {
    return e.expectedTensors&&e.expectedBytes&&
        e.expectedTensors==e.verifiedTensors&&e.expectedBytes==e.verifiedBytes&&
        !e.mismatches&&e.catalogExact&&e.coverageExact&&e.metadataExact&&e.artifactIntegrity;
}
inline bool packageOnlyAccepted(const PackageEvidence& e) {
    return exactPackageAccepted(e)&&e.packageOnlyExecution&&
        !e.originalReadsDuringInference&&!e.externalInferenceCalls;
}
}
