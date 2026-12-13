#include "reap/ReapMemoryBudget.hpp"
#include <cassert>
#include <cstdio>
#include <atomic>
#include <thread>
#include <vector>

int main() {
    using namespace RawrXD::Reap;
    auto check = [](bool condition, const char* name) {
        if (!condition) { std::fprintf(stderr, "FAIL: %s\n", name); return false; }
        return true;
    };
    ReapMemoryBudget budget(1000);
    ReapAllocationTicket host{}, gpu{};
    if (!check(budget.reserve(600, ReapMemoryDomain::Host, ReapAllocationClass::Shared, host), "host reserve")) return 1;
    if (!check(budget.reserve(400, ReapMemoryDomain::GPU, ReapAllocationClass::Expert, gpu), "gpu reserve")) return 1;
    ReapAllocationTicket denied{};
    if (!check(!budget.reserve(1, ReapMemoryDomain::Host, ReapAllocationClass::KV, denied), "admission rejection")) return 1;
    if (!check(budget.commit(host), "host commit")) return 1;
    if (!check(!budget.commit(host), "double commit rejection")) return 1;
    ReapAllocationTicket forged = host;
    forged.charged_bytes = 1;
    if (!check(!budget.retire(forged), "live forged ticket rejection")) return 1;
    if (!check(budget.cancel(gpu), "gpu cancel")) return 1;
    if (!check(!budget.cancel(gpu), "double cancel rejection")) return 1;
    if (!check(budget.retire(host), "host retire")) return 1;
    if (!check(!budget.retire(host), "double retire rejection")) return 1;
    if (!check(budget.validate(), "ledger validation")) return 1;
    const auto s = budget.snapshot();
    if (!check(s.hard_limit_bytes == 1000 && s.peak_admitted_bytes == 1000, "peak accounting")) return 1;
    if (!check(s.host_resident_bytes == 0 && s.gpu_resident_bytes == 0, "resident accounting")) return 1;
    if (!check(s.pending_reservation_bytes == 0 && s.rejected_allocations == 1, "rejection accounting")) return 1;

    ReapMemoryBudget concurrent(1024 * 1024);
    std::atomic<uint64_t> failures{0};
    std::vector<std::thread> workers;
    for (int i = 0; i < 8; ++i) workers.emplace_back([&] {
        for (int n = 0; n < 500; ++n) {
            ReapAllocationTicket t{};
            if (!concurrent.reserve(1024, ReapMemoryDomain::Host, ReapAllocationClass::Scratch, t)) { ++failures; continue; }
            if (!concurrent.commit(t) || !concurrent.retire(t)) ++failures;
        }
    });
    for (auto& worker : workers) worker.join();
    if (!check(failures.load() == 0 && concurrent.validate(), "concurrent admission")) return 1;
    const auto cs = concurrent.snapshot();
    if (!check(cs.host_resident_bytes == 0 && cs.pending_reservation_bytes == 0, "concurrent teardown")) return 1;
    return 0;
}
