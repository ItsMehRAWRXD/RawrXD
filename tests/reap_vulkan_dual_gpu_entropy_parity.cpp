#include "deep2/ReapSelfContainedCodec.hpp"
#include "deep2/vulkan_compute.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <latch>
#include <string>
#include <thread>
#include <vector>

namespace {
using Deep2::ReapSelf::PackageReader;

struct Result {
    uint64_t total = 0;
    uint64_t direct = 0;
    uint64_t leased = 0;
    int64_t firstFailure = -1;
    std::string reason;
};

class LeaseGuard final {
public:
    LeaseGuard(Deep2::VulkanCompute& backend, int id) noexcept
        : backend_(backend), id_(id) {}
    ~LeaseGuard() noexcept { if (id_ >= 0) backend_.ReleaseDeviceLease(id_); }
    LeaseGuard(const LeaseGuard&) = delete;
    LeaseGuard& operator=(const LeaseGuard&) = delete;
    int id() const noexcept { return id_; }

private:
    Deep2::VulkanCompute& backend_;
    int id_;
};

Result run(Deep2::VulkanCompute& backend, PackageReader& reader,
           std::latch* start = nullptr) {
    Result result;
    if (start) start->arrive_and_wait();
    for (uint64_t i = 0; i < reader.recordCount(); ++i) {
        std::vector<uint8_t> encoded;
        uint32_t decodedBytes = 0;
        if (!reader.readEntropyRecord(i, encoded, decodedBytes)) continue;
        ++result.total;
        std::vector<uint8_t> cpu;
        if (!reader.decodeEntropyRecordCpu(i, cpu) || cpu.size() != decodedBytes) {
            result.firstFailure = static_cast<int64_t>(i);
            result.reason = "CPU entropy reference failed";
            break;
        }
        std::vector<uint8_t> direct(decodedBytes, 0xDE);
        if (!backend.DispatchEntropyDecode(encoded.data(), encoded.size(),
                                           direct.data(), direct.size()) ||
            std::memcmp(cpu.data(), direct.data(), cpu.size()) != 0) {
            result.firstFailure = static_cast<int64_t>(i);
            result.reason = "direct Vulkan entropy mismatch";
            break;
        }
        ++result.direct;

        const int ticket = backend.SubmitEntropyAsync(
            encoded.data(), encoded.size(), decodedBytes);
        if (ticket < 0) {
            result.firstFailure = static_cast<int64_t>(i);
            result.reason = "entropy ticket submission failed";
            break;
        }
        LeaseGuard lease(backend, backend.CompleteEntropyTicketToLease(
            ticket, 10'000'000'000ULL));
        if (lease.id() < 0) {
            result.firstFailure = static_cast<int64_t>(i);
            result.reason = "entropy lease completion failed";
            break;
        }
        std::vector<uint8_t> readback(decodedBytes, 0xAD);
        if (!backend.ReadbackDeviceLease(lease.id(), readback.data(), readback.size()) ||
            std::memcmp(cpu.data(), readback.data(), cpu.size()) != 0) {
            result.firstFailure = static_cast<int64_t>(i);
            result.reason = "leased Vulkan entropy mismatch";
            break;
        }
        ++result.leased;
    }
    return result;
}

void print(const char* label, const Result& r) {
    std::printf("[%s] total=%llu direct=%llu leased=%llu first_failure=%lld%s%s\n",
                label, static_cast<unsigned long long>(r.total),
                static_cast<unsigned long long>(r.direct),
                static_cast<unsigned long long>(r.leased),
                static_cast<long long>(r.firstFailure),
                r.reason.empty() ? "" : " reason=", r.reason.c_str());
}
}

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: %s <reapself-package>\n", argv[0]);
        return 2;
    }
    PackageReader reader;
    std::string error;
    if (!reader.open(argv[1], error) || reader.recordCount() == 0) {
        std::fprintf(stderr, "package open failed: %s\n", error.c_str());
        return 1;
    }
    Deep2::VulkanCompute gpu0(0), gpu1(1);
    if (!gpu0.initialize() || !gpu1.initialize() ||
        gpu0.physicalInfo().deviceId == gpu1.physicalInfo().deviceId) {
        std::fprintf(stderr, "two distinct Vulkan devices unavailable\n");
        return 1;
    }
    const Result seq0 = run(gpu0, reader);
    const Result seq1 = run(gpu1, reader);
    std::latch start(2);
    Result conc0, conc1;
    std::jthread t0([&] { conc0 = run(gpu0, reader, &start); });
    std::jthread t1([&] { conc1 = run(gpu1, reader, &start); });
    t0.join();
    t1.join();
    print("gpu0-sequential", seq0);
    print("gpu1-sequential", seq1);
    print("gpu0-concurrent", conc0);
    print("gpu1-concurrent", conc1);
    const auto pass = [](const Result& r) {
        return r.total != 0 && r.firstFailure < 0 &&
               r.direct == r.total && r.leased == r.total;
    };
    return pass(seq0) && pass(seq1) && pass(conc0) && pass(conc1) ? 0 : 1;
}
