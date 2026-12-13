#include "reap/ReapMemoryBudget.hpp"
#include <cassert>

int main() {
    using namespace RawrXD::Reap;
    ReapMemoryBudget budget(1000);
    ReapAllocationTicket host{}, gpu{};
    assert(budget.reserve(600, ReapMemoryDomain::Host, ReapAllocationClass::Shared, host));
    assert(budget.reserve(400, ReapMemoryDomain::GPU, ReapAllocationClass::Expert, gpu));
    ReapAllocationTicket denied{};
    assert(!budget.reserve(1, ReapMemoryDomain::Host, ReapAllocationClass::KV, denied));
    assert(budget.commit(host));
    assert(!budget.commit(host));
    assert(budget.cancel(gpu));
    assert(!budget.cancel(gpu));
    assert(budget.retire(host));
    assert(!budget.retire(host));
    ReapAllocationTicket forged = host;
    forged.charged_bytes = 1;
    assert(!budget.retire(forged));
    assert(budget.validate());
    const auto s = budget.snapshot();
    assert(s.hard_limit_bytes == 1000 && s.peak_admitted_bytes == 1000);
    assert(s.host_resident_bytes == 0 && s.gpu_resident_bytes == 0);
    assert(s.pending_reservation_bytes == 0 && s.rejected_allocations == 1);
    return 0;
}
