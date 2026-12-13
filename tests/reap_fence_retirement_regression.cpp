#include "reap/ReapMemoryBudget.hpp"
#include <cassert>

int main() {
    using namespace RawrXD::Reap;
    ReapMemoryBudget budget(1024);
    ReapAllocationTicket ticket{};
    assert(budget.reserve(512, ReapMemoryDomain::GPU,
                          ReapAllocationClass::Scratch, ticket));
    assert(budget.commit(ticket));
    assert(!budget.retireAfterFence(ticket, ReapFenceOutcome::Timeout, true));
    assert(!budget.retireAfterFence(ticket, ReapFenceOutcome::DeviceLost, true));
    assert(!budget.retireAfterFence(ticket, ReapFenceOutcome::Complete, false));
    assert(budget.snapshot().gpu_resident_bytes == 512);
    assert(budget.retireAfterFence(ticket, ReapFenceOutcome::Complete, true));
    assert(!budget.retireAfterFence(ticket, ReapFenceOutcome::Complete, true));
    assert(budget.snapshot().gpu_resident_bytes == 0);
    return 0;
}
