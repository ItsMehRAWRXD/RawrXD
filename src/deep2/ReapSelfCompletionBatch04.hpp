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
#include <numeric>
#include <limits>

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
           t.shape.empty()||!t.bytes||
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
    while(r.compared<bytes) {
        if(stop.stop_requested())return r;
        size_t n=static_cast<size_t>(std::min<uint64_t>(cap,bytes-r.compared));
        auto a=source.first(n),b=decoded.first(n);
        if(!readSource(r.compared,a)||!readPackage(r.compared,b))return r;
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

// Package-integrity closure helpers. These operate only on canonical catalog
// and block metadata; they do not introduce another package format.
struct PackageLayoutReceipt {
    uint64_t tensorBytes=0;
    uint64_t decodedBlockBytes=0;
    uint64_t encodedBlockBytes=0;
    size_t tensors=0;
    size_t blocks=0;
    bool tensorRangesValid=false;
    bool payloadRangesValid=false;
    bool deterministicOrder=false;
    bool integrityVerified=false;
};

inline std::vector<size_t> deterministicTensorOrder(std::span<const TensorView> tensors) {
    std::vector<size_t> order(tensors.size());
    std::iota(order.begin(),order.end(),size_t{0});
    std::stable_sort(order.begin(),order.end(),[&](size_t a,size_t b){
        const auto& x=tensors[a]; const auto& y=tensors[b];
        if(x.logicalOffset!=y.logicalOffset)return x.logicalOffset<y.logicalOffset;
        return x.name<y.name;
    });
    return order;
}

inline bool validateTensorRanges(std::span<const TensorView> tensors,uint64_t logicalBytes,
                                 uint64_t* totalBytes=nullptr) {
    if(tensors.empty())return false;
    const auto order=deterministicTensorOrder(tensors);
    uint64_t total=0,previousEnd=0;
    bool first=true;
    for(size_t index:order) {
        const auto& t=tensors[index];
        if(t.name.empty()||!t.bytes||!within(t.logicalOffset,t.bytes,logicalBytes))return false;
        if(!first&&t.logicalOffset<previousEnd)return false;
        if(total>(std::numeric_limits<uint64_t>::max)()-t.bytes)return false;
        total+=t.bytes;
        previousEnd=t.logicalOffset+t.bytes;
        first=false;
    }
    if(totalBytes)*totalBytes=total;
    return true;
}

inline bool validatePayloadRanges(std::span<const BlockView> blocks,uint64_t payloadBytes,
                                  uint64_t* encodedBytes=nullptr,
                                  uint64_t* decodedBytes=nullptr) {
    if(blocks.empty())return false;
    std::vector<size_t> order(blocks.size());
    std::iota(order.begin(),order.end(),size_t{0});
    std::stable_sort(order.begin(),order.end(),[&](size_t a,size_t b){
        const auto& x=blocks[a]; const auto& y=blocks[b];
        if(x.payloadOffset!=y.payloadOffset)return x.payloadOffset<y.payloadOffset;
        return x.logicalOffset<y.logicalOffset;
    });
    uint64_t encoded=0,decoded=0,previousEnd=0;
    bool first=true;
    for(size_t index:order) {
        const auto& b=blocks[index];
        if(!b.encodedBytes||!b.decodedBytes||
           !within(b.payloadOffset,b.encodedBytes,payloadBytes))return false;
        if(!first&&b.payloadOffset<previousEnd)return false;
        if(encoded>(std::numeric_limits<uint64_t>::max)()-b.encodedBytes||
           decoded>(std::numeric_limits<uint64_t>::max)()-b.decodedBytes)return false;
        encoded+=b.encodedBytes; decoded+=b.decodedBytes;
        previousEnd=b.payloadOffset+b.encodedBytes;
        first=false;
    }
    if(encodedBytes)*encodedBytes=encoded;
    if(decodedBytes)*decodedBytes=decoded;
    return true;
}

template<class VerifyIntegrity>
PackageLayoutReceipt inspectPackageLayout(std::span<const TensorView> tensors,
                                          std::span<const BlockView> blocks,
                                          uint64_t logicalBytes,
                                          uint64_t payloadBytes,
                                          VerifyIntegrity&& verifyIntegrity) {
    PackageLayoutReceipt r;
    r.tensors=tensors.size(); r.blocks=blocks.size();
    r.tensorRangesValid=validateTensorRanges(tensors,logicalBytes,&r.tensorBytes);
    r.payloadRangesValid=validatePayloadRanges(blocks,payloadBytes,
                                               &r.encodedBlockBytes,
                                               &r.decodedBlockBytes);
    const auto order=deterministicTensorOrder(tensors);
    r.deterministicOrder=order.size()==tensors.size();
    r.integrityVerified=!blocks.empty();
    if(r.integrityVerified) {
        for(size_t i=0;i<blocks.size();++i) {
            if(!verifyIntegrity(i,blocks[i])) { r.integrityVerified=false; break; }
        }
    }
    return r;
}

struct ReconstructionReceipt {
    uint64_t expectedBytes=0;
    uint64_t reconstructedBytes=0;
    uint64_t tensorsCompleted=0;
    bool cancelled=false;
    bool complete=false;
};

template<class ReconstructTensor>
ReconstructionReceipt reconstructDeterministic(std::span<const TensorView> tensors,
                                                uint64_t logicalBytes,
                                                std::stop_token stop,
                                                ReconstructTensor&& reconstruct) {
    ReconstructionReceipt r;
    if(!validateTensorRanges(tensors,logicalBytes,&r.expectedBytes))return r;
    const auto order=deterministicTensorOrder(tensors);
    for(size_t index:order) {
        if(stop.stop_requested()){r.cancelled=true;return r;}
        const auto& tensor=tensors[index];
        uint64_t produced=0;
        if(!reconstruct(tensor,produced)||produced!=tensor.bytes)return r;
        if(r.reconstructedBytes>(std::numeric_limits<uint64_t>::max)()-produced)return r;
        r.reconstructedBytes+=produced;
        ++r.tensorsCompleted;
    }
    r.complete=r.reconstructedBytes==r.expectedBytes&&
               r.tensorsCompleted==tensors.size()&&!stop.stop_requested();
    return r;
}
}
