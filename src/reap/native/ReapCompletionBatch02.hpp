#pragma once
// Completion batch 02, N011-N020. Format-neutral writer contracts.
// Canonical codec and writer adapters must supply the callbacks.
// No new package format or runtime dependency.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <stop_token>
#include <string>
#include <unordered_set>
#include <vector>

namespace RawrXD::Reap::Completion {
using Bytes = std::span<const std::byte>;
using MutableBytes = std::span<std::byte>;

// N011: immutable tensor identity and geometry.
struct Tensor {
    std::string name;
    uint64_t bytes = 0, blockBytes = 0;
};
inline bool valid(const Tensor& t) {
    return !t.name.empty() && t.bytes && t.blockBytes &&
           t.bytes % t.blockBytes == 0;
}
// N012: reject ambiguous catalog identities.
inline bool validCatalog(std::span<const Tensor> tensors) {
    std::unordered_set<std::string> names;
    if (tensors.empty()) return false;
    for (const auto& t : tensors)
        if (!valid(t) || !names.insert(t.name).second) return false;
    return true;
}
// N013: checked accounting.
inline bool add(uint64_t& a, uint64_t b) {
    if (b > UINT64_MAX - a) return false;
    a += b; return true;
}
// N014: contiguous logical coverage.
struct Coverage {
    uint64_t next = 0, limit = 0;
    bool append(uint64_t offset, uint64_t bytes) {
        if (!bytes || offset != next || next > limit ||
            bytes > limit - next) return false;
        next += bytes; return true;
    }
    bool complete() const { return limit && next == limit; }
};
// N015: bounded quantization-aligned workspace plan.
inline size_t chunkCapacity(const Tensor& t, size_t budget) {
    if (!valid(t) || t.blockBytes > budget) return 0;
    auto n = std::min<uint64_t>(t.bytes, budget);
    return static_cast<size_t>(n - n % t.blockBytes);
}
// N016: exact independent chunk comparison.
inline bool equal(Bytes a, Bytes b) {
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
}
// N017: explicit transformation policy.
enum class Mode { Exact, AuthorizedLossy };
struct Policy {
    Mode mode = Mode::Exact;
    bool authorizeLoss = false;
    bool valid() const { return mode == Mode::Exact || authorizeLoss; }
};
// N018: writer receipt; no inferred runtime success.
struct Receipt {
    uint64_t read = 0, logical = 0, payload = 0, records = 0;
    bool complete = false;
};
// N019: streaming adapter, canonical encoder and writer own serialization.
// encode returns produced bytes in supplied workspace; verify must decode
// the encoded record independently and compare the original in exact mode.
// Callbacks must not retain spans. Caller owns staging rollback and budget
// for callback internals. This function does not publish the output.
template<class Read, class Encode, class Verify, class Write>
Receipt stream(const Tensor& t, Policy policy, MutableBytes input,
               MutableBytes encoded, std::stop_token stop,
               Read&& read, Encode&& encode, Verify&& verify, Write&& write) {
    Receipt r;
    if (!policy.valid() || encoded.empty()) return r;
    const size_t cap = chunkCapacity(t, input.size());
    if (!cap) return r;
    Coverage coverage{0,t.bytes};
    while (!coverage.complete()) {
        if (stop.stop_requested()) return r;
        auto n = static_cast<size_t>(std::min<uint64_t>(cap,t.bytes-coverage.next));
        auto src = input.first(n);
        const auto offset = coverage.next;
        if (!read(offset,src)) return r;
        if (!add(r.read,n)) return r;
        size_t produced = 0;
        if (!encode(policy,Bytes(src),encoded,produced) ||
            produced > encoded.size()) return r;
        auto record = Bytes(encoded.first(produced));
        if (!verify(policy,Bytes(src),record)) return r;
        if (stop.stop_requested()) return r;
        if (!write(t.name,offset,n,record)) return r;
        if (!coverage.append(offset,n) || !add(r.payload,produced) ||
            !add(r.records,1)) return r;
        r.logical = coverage.next;
    }
    r.complete = true;
    return r;
}
// N020: exact publication precondition. Caller must independently establish
// catalog coverage and final artifact integrity before invoking native publish.
inline bool readyToPublish(const Receipt& r, const Tensor& t,
                           bool independentArtifactVerified) {
    return valid(t) && r.complete && r.records &&
           r.read == t.bytes && r.logical == t.bytes &&
           independentArtifactVerified;
}
}
