#pragma once

#include "patch_result.hpp"

#include <cstdint>
#include <shared_mutex>
#include <string>
#include <vector>

namespace rawrxd::x1111 {

using Bytes = std::vector<uint8_t>;

// GGML tensor types handled by X1111.
constexpr uint32_t TYPE_F32 = 0;
constexpr uint32_t TYPE_Q4K = 12;
constexpr uint32_t TYPE_Q6K = 14;
constexpr uint32_t TYPE_ANY = 0xFFFFFFFFu;

// Transforms `bytes` bytes between two non-overlapping buffers. Returns 0 on success.
using Kernel = int (*)(const uint8_t* src, uint8_t* dst, uint64_t bytes);

struct KernelVariant {
    std::string name;
    Kernel split = nullptr;
    Kernel join = nullptr;
};

struct Entry {
    std::string name;
    int version = 1;
    uint32_t type = TYPE_ANY;
    std::vector<std::string> fields;
    std::vector<KernelVariant> variants;
    size_t active = 0;
};

// "tensor,op[=param][,offset:length]". Offsets and lengths are bytes;
// "all" as the length runs to the end of the tensor.
struct Request {
    std::string tensor;
    std::string op;
    double param = 0;
    uint64_t offset = 0;
    uint64_t length = 0;
    bool toEnd = true;
};

struct PatchRecord {
    uint32_t id = 0;
    std::string tensor;
    std::string entry;
    int version = 0;
    std::string op;
    double param = 0;
    uint32_t type = 0;
    uint64_t offset = 0;
    uint64_t length = 0;
    std::string hashBefore;
    std::string hashAfter;
};

struct VerifyReport {
    uint64_t bytes = 0;
    uint64_t fieldMismatches = 0;
    uint64_t transposeMismatches = 0;
};

PatchResult parseRequest(const std::string& text, Request& out);
// Resolves the request against a tensor and checks alignment and bounds.
PatchResult resolveRange(const Request& request, uint32_t type, uint64_t tensorBytes, uint64_t& length);
std::string sha256(const void* data, size_t size);
std::string describe(const PatchRecord& record);
std::string usage();
uint32_t blockBytes(uint32_t type);

class Registry {
public:
    static Registry& instance();
    Registry();

    std::vector<Entry> entries() const;
    std::string status() const;

    // Computes the patched bytes. `record` receives everything except id.
    PatchResult apply(const Request& request, uint32_t type, const Bytes& input, Bytes& output,
                      PatchRecord& record) const;
    // Restores the original bytes. `exact` reports whether the field-domain
    // inverse was sufficient.
    PatchResult reverse(const PatchRecord& record, const Bytes& current, const Bytes& saved, Bytes& output,
                        bool& exact) const;
    PatchResult verify(uint32_t type, const uint8_t* data, uint64_t size, VerifyReport& report) const;

    // A variant is accepted only when it matches the reference kernels.
    PatchResult addVariant(const std::string& entry, const KernelVariant& variant);
    // Refused while a patch is running.
    PatchResult selectVariant(const std::string& entry, const std::string& variant);
    // Activates the fastest variant and returns a summary of the timings.
    std::string autotune();

private:
    const Entry* find(const std::string& name) const;
    const Entry* forType(uint32_t type) const;

    mutable std::shared_mutex m_mutex;
    std::vector<Entry> m_entries;
};

}  // namespace rawrxd::x1111
