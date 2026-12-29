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
    // Forged ticket with allocation_id == 0 and issuer == nullptr must be rejected
    ReapAllocationTicket forged_zero{};
    forged_zero.charged_bytes = host.charged_bytes;
    forged_zero.memory_domain = host.memory_domain;
    forged_zero.allocation_class = host.allocation_class;
    if (!check(!budget.retire(forged_zero), "zero-id forged ticket rejection")) return 1;
    // Forged ticket with same allocation_id but altered bytes must be rejected
    ReapAllocationTicket forged_bytes{};
    forged_bytes.allocation_id = host.allocation_id;
    forged_bytes.charged_bytes = host.charged_bytes - 1;
    forged_bytes.memory_domain = host.memory_domain;
    forged_bytes.allocation_class = host.allocation_class;
    if (!check(!budget.retire(forged_bytes), "altered-bytes forged ticket rejection")) return 1;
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

    ReapMemoryBudget injected(1024);
    injected.setAllocationFailureInjectionForTesting(1);
    ReapAllocationTicket failed{};
    if (!check(!injected.reserve(512, ReapMemoryDomain::Host, ReapAllocationClass::Shared, failed), "injected allocation failure")) return 1;
    if (!check(injected.snapshot().pending_reservation_bytes == 0, "failed reserve rollback")) return 1;
    if (!check(injected.reserve(512, ReapMemoryDomain::Host, ReapAllocationClass::Shared, failed), "post-failure reserve")) return 1;
    if (!check(injected.commit(failed) && injected.retire(failed), "post-failure lifecycle")) return 1;

    ReapMemoryBudget other(1024);
    ReapAllocationTicket foreign{};
    if (!check(other.reserve(512, ReapMemoryDomain::Host, ReapAllocationClass::Shared, foreign), "foreign reserve")) return 1;
    if (!check(!injected.commit(foreign) && !injected.cancel(foreign), "cross-ledger rejection")) return 1;
    if (!check(other.cancel(foreign), "foreign cleanup")) return 1;

    ReapMemoryBudget saturated(4096);
    std::atomic<uint64_t> admitted{0}, rejected{0};
    std::vector<ReapAllocationTicket> held(8);
    workers.clear();
    for (size_t i = 0; i < held.size(); ++i) workers.emplace_back([&, i] {
        if (saturated.reserve(1024, ReapMemoryDomain::Host, ReapAllocationClass::Expert, held[i])) ++admitted;
        else ++rejected;
    });
    for (auto& worker : workers) worker.join();
    if (!check(admitted == 4 && rejected == 4, "concurrent budget saturation")) return 1;
    for (const auto& ticket : held) {
        if (ticket.allocation_id != 0) {
            if (!check(saturated.commit(ticket) && saturated.retire(ticket), "saturated ticket lifecycle")) return 1;
        }
    }
    if (!check(saturated.snapshot().pending_reservation_bytes == 0 && saturated.validate(), "saturation teardown")) return 1;

    // Mixed-domain contention must share one aggregate ceiling.  The domain
    // label is retained for accounting, but host and GPU reservations cannot
    // each consume the full limit independently.
    ReapMemoryBudget mixed(4096);
    std::atomic<uint64_t> mixed_admitted{0}, mixed_rejected{0};
    std::vector<ReapAllocationTicket> mixed_tickets(8);
    workers.clear();
    for (size_t i = 0; i < mixed_tickets.size(); ++i) workers.emplace_back([&, i] {
        const auto domain = (i & 1) ? ReapMemoryDomain::GPU : ReapMemoryDomain::Host;
        if (mixed.reserve(1024, domain, ReapAllocationClass::Expert, mixed_tickets[i])) {
            ++mixed_admitted;
        } else {
            ++mixed_rejected;
        }
    });
    for (auto& worker : workers) worker.join();
    if (!check(mixed_admitted == 4 && mixed_rejected == 4,
               "mixed host GPU aggregate saturation")) return 1;
    uint64_t mixed_host_committed = 0;
    uint64_t mixed_gpu_committed = 0;
    for (const auto& ticket : mixed_tickets) {
        if (ticket.allocation_id != 0) {
            if (!check(mixed.commit(ticket), "mixed-domain commit")) return 1;
            if (ticket.memory_domain == ReapMemoryDomain::Host) mixed_host_committed += ticket.charged_bytes;
            else mixed_gpu_committed += ticket.charged_bytes;
        }
    }
    const auto committed = mixed.snapshot();
    if (!check(mixed_host_committed != 0 && mixed_gpu_committed != 0 &&
                   committed.host_resident_bytes == mixed_host_committed &&
                   committed.gpu_resident_bytes == mixed_gpu_committed &&
                   committed.host_resident_bytes + committed.gpu_resident_bytes == 4096,
               "simultaneous mixed-domain committed residency")) return 1;
    for (const auto& ticket : mixed_tickets) {
        if (ticket.allocation_id != 0) {
            if (!check(!mixed.commit(ticket), "duplicate physical commit rejected")) return 1;
            if (!check(mixed.retire(ticket), "mixed-domain ticket lifecycle")) return 1;
        }
    }
    const auto ms = mixed.snapshot();
    if (!check(ms.host_resident_bytes == 0 && ms.gpu_resident_bytes == 0 &&
                   ms.pending_reservation_bytes == 0 && mixed.validate(),
               "mixed-domain teardown")) return 1;
    return 0;
}
