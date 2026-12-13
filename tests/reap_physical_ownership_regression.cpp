#include "reap/ReapPhysicalOwnership.hpp"

#include <cassert>

int main() {
    using namespace RawrXD::Reap;
    ReapPhysicalOwnership owner(1000);
    ReapAllocationTicket host{}, gpu{};
    int physicalAcquires = 0;
    int physicalReleases = 0;

    assert(owner.acquire(600, ReapMemoryDomain::Host, ReapAllocationClass::Shared,
                         [&](const ReapAllocationTicket&) { ++physicalAcquires; return true; }, host));
    assert(owner.acquire(400, ReapMemoryDomain::GPU, ReapAllocationClass::Expert,
                         [&](const ReapAllocationTicket&) { ++physicalAcquires; return true; }, gpu));
    ReapAllocationTicket denied{};
    assert(!owner.acquire(1, ReapMemoryDomain::Host, ReapAllocationClass::KV,
                          [&](const ReapAllocationTicket&) { return true; }, denied));

    assert(!owner.release(host, [&](const ReapAllocationTicket&) { return false; }));
    auto held = owner.snapshot();
    assert(held.host_resident_bytes == 600 && held.gpu_resident_bytes == 400);
    assert(owner.release(host, [&](const ReapAllocationTicket&) { ++physicalReleases; return true; }));
    assert(owner.release(gpu, [&](const ReapAllocationTicket&) { ++physicalReleases; return true; }));
    assert(!owner.release(gpu, [&](const ReapAllocationTicket&) { return true; }));
    auto done = owner.snapshot();
    assert(physicalAcquires == 2 && physicalReleases == 2);
    assert(done.host_resident_bytes == 0 && done.gpu_resident_bytes == 0);
    assert(done.rejected_allocations == 1 && owner.validate());
    return 0;
}
