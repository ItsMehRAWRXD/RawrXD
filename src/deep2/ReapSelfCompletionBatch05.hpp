#pragma once
// N041-N050: bounded differential verification of canonical entropy paths.
// No new codec or wire format. GPU callbacks must report actual completion.
#include <array>
#include <algorithm>
#include <cstdint>
#include <cstddef>
#include <span>
#include <optional>
#include <vector>
#include <unordered_set>
#include <stop_token>
namespace Deep2::ReapSelf::Completion {
// N041: independent frequency oracle.
using Frequencies = std::array<uint32_t,256>;
inline uint64_t frequencyTotal(const Frequencies& f) {
    uint64_t total=0; for(auto n:f)total+=n; return total;
}
// N042: independent cumulative symbol lookup.
inline std::optional<uint32_t> referenceSymbol(const Frequencies& f,uint64_t value) {
    for(uint32_t i=0;i<f.size();++i) {
        if(value<f[i])return i;
        value-=f[i];
    }
    return {};
}
// N043: verify production lookup at every symbol boundary.
template<class Lookup>
bool verifyLookup(const Frequencies& f,Lookup&& lookup) {
    uint64_t p=0;
    for(uint32_t n:f) {
        if(n && (lookup(p)!=referenceSymbol(f,p) ||
                 lookup(p+n-1)!=referenceSymbol(f,p+n-1)))return false;
        p+=n;
    }
    return p && lookup(p)==referenceSymbol(f,p);
}
// N044: compare traces captured at identical canonical decoder phases.
struct EntropyStep {
    uint64_t output=0,input=0,low=0,range=0,code=0,total=0,cumulative=0;
    uint32_t symbol=0,frequency=0;
    bool operator==(const EntropyStep&) const = default;
};
inline std::optional<size_t> firstTraceMismatch(std::span<const EntropyStep> a,
                                                std::span<const EntropyStep> b) {
    size_t n=std::min(a.size(),b.size());
    for(size_t i=0;i<n;++i)if(!(a[i]==b[i]))return i;
    if(a.size()!=b.size())return n;
    return {};
}
// N045: canonical record identity, not an alternate serialized record.
struct EntropyRecord {
    uint64_t id=0,encoded=0,decoded=0;
    bool entropy=false;
};
// N046: bounded batch selection, includes both encoded and decoded storage.
inline size_t batchPrefix(std::span<const EntropyRecord> records,uint64_t budget,
                          size_t maxRecords) {
    size_t n=0;
    for(auto r:records) {
        if(n==maxRecords||!r.decoded||r.encoded>budget||
           r.decoded>budget-r.encoded)break;
        budget-=r.encoded;budget-=r.decoded;++n;
    }
    return n;
}
// N047: explicit completion and fallback accounting.
struct DecodeOutcome {
    bool completed=false,gpuSubmitted=false,gpuCompleted=false,cpuFallback=false;
    uint64_t bytes=0;
};
// N048: byte-exact comparison, including first mismatch.
struct EntropyDifference {
    uint64_t bytes=0,mismatches=0,first=UINT64_MAX;
    bool valid=false;
};
inline EntropyDifference entropyDifference(std::span<const std::byte> a,
                                           std::span<const std::byte> b) {
    EntropyDifference d;
    if(a.empty()||a.size()!=b.size())return d;
    d.valid=true;d.bytes=a.size();
    for(size_t i=0;i<a.size();++i)if(a[i]!=b[i]){
        if(!d.mismatches)d.first=i;
        ++d.mismatches;
    }
    return d;
}
// N049: differential runner. Callbacks own canonical codec and GPU lease.
// CPU and GPU scratch must be distinct; GPU callback must wait for readback.
// Non-entropy records use the canonical mixed-codec path.
struct RecordResult {
    EntropyDifference difference;
    DecodeOutcome candidate;
    bool passed=false;
};
template<class Cpu,class Candidate>
RecordResult verifyRecord(EntropyRecord r,std::span<std::byte> cpu,
                          std::span<std::byte> gpu,std::stop_token stop,
                          Cpu&& reference,Candidate&& candidate) {
    RecordResult out;
    if(!r.decoded||r.decoded>cpu.size()||r.decoded>gpu.size()||
       stop.stop_requested())return out;
    auto a=cpu.first(static_cast<size_t>(r.decoded));
    auto b=gpu.first(static_cast<size_t>(r.decoded));
    // Reject overlap using integer addresses, avoiding unrelated pointer ordering.
    auto x=reinterpret_cast<uintptr_t>(a.data()),y=reinterpret_cast<uintptr_t>(b.data());
    if((x<=y?y-x:x-y)<r.decoded)return out;
    if(!reference(r,a)||stop.stop_requested())return out;
    out.candidate=candidate(r,b);
    auto c=out.candidate;
    if(!c.completed||c.bytes!=r.decoded||stop.stop_requested())return out;
    out.difference=entropyDifference(a,b);
    out.passed=out.difference.valid&&!out.difference.mismatches&&
        (!r.entropy||(c.gpuSubmitted&&c.gpuCompleted&&!c.cpuFallback));
    return out;
}
// N050: unique record coverage; prevents duplicate successes masking omissions.
class EntropyCoverage {
    std::unordered_set<uint64_t> pending_;
    bool valid_=true;
    size_t expected_=0,entropy_=0;
public:
    explicit EntropyCoverage(std::span<const EntropyRecord> records) {
        for(auto r:records){
            if(!pending_.insert(r.id).second||!r.decoded)valid_=false;
            if(r.entropy)++entropy_;
        }
        expected_=records.size();
    }
    bool record(uint64_t id,const RecordResult& r) {
        if(!r.passed||pending_.erase(id)!=1){valid_=false;return false;}
        return true;
    }
    bool complete() const {return valid_&&expected_&&entropy_&&pending_.empty();}
};

struct BatchDecodeReceipt {
    size_t expected=0;
    size_t attempted=0;
    size_t passed=0;
    size_t entropyRecords=0;
    size_t gpuSubmitted=0;
    size_t gpuCompleted=0;
    size_t cpuFallbacks=0;
    uint64_t decodedBytes=0;
    uint64_t mismatches=0;
    uint64_t firstFailedRecord=UINT64_MAX;
    bool cancelled=false;
    bool complete=false;
    bool zeroFallbackCertified=false;
};

template<class Cpu,class Candidate>
BatchDecodeReceipt verifyBatch(std::span<const EntropyRecord> records,
                               std::span<std::byte> cpuScratch,
                               std::span<std::byte> candidateScratch,
                               uint64_t memoryBudget,
                               size_t maxRecords,
                               std::stop_token stop,
                               Cpu&& reference,
                               Candidate&& candidate) {
    BatchDecodeReceipt receipt;
    receipt.expected=records.size();
    if(records.empty()||cpuScratch.empty()||candidateScratch.empty()||
       !memoryBudget||!maxRecords)return receipt;

    const size_t prefix=batchPrefix(records,memoryBudget,maxRecords);
    if(prefix==0)return receipt;
    EntropyCoverage coverage(records.first(prefix));

    for(size_t i=0;i<prefix;++i) {
        if(stop.stop_requested()) {
            receipt.cancelled=true;
            return receipt;
        }
        const auto record=records[i];
        if(record.entropy)++receipt.entropyRecords;
        ++receipt.attempted;
        const auto result=verifyRecord(record,cpuScratch,candidateScratch,stop,
                                       reference,candidate);
        if(result.candidate.gpuSubmitted)++receipt.gpuSubmitted;
        if(result.candidate.gpuCompleted)++receipt.gpuCompleted;
        if(result.candidate.cpuFallback)++receipt.cpuFallbacks;
        receipt.decodedBytes+=result.candidate.bytes;
        if(result.difference.valid)receipt.mismatches+=result.difference.mismatches;
        if(!result.passed) {
            if(receipt.firstFailedRecord==UINT64_MAX)receipt.firstFailedRecord=record.id;
            coverage.record(record.id,result);
            continue;
        }
        if(coverage.record(record.id,result))++receipt.passed;
    }

    receipt.complete=!receipt.cancelled&&prefix==records.size()&&coverage.complete()&&
                     receipt.passed==records.size();
    receipt.zeroFallbackCertified=receipt.complete&&receipt.entropyRecords>0&&
        receipt.cpuFallbacks==0&&receipt.gpuSubmitted==receipt.entropyRecords&&
        receipt.gpuCompleted==receipt.entropyRecords&&receipt.mismatches==0;
    return receipt;
}

inline bool entropyCertificationAccepted(const BatchDecodeReceipt& r) {
    return r.complete&&r.zeroFallbackCertified&&r.expected&&
           r.attempted==r.expected&&r.passed==r.expected&&
           r.firstFailedRecord==UINT64_MAX&&!r.cancelled;
}
}
