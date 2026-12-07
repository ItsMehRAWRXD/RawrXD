#include "src/deep2/BeaconismResidency.h"
#include <cassert>
#include <cstdint>

int main() {
    using namespace Deep2::Beaconism;
    ResidencyScheduler scheduler;
    scheduler.configureHostBudget(4096);
    scheduler.addDevice("test-gpu", 4096, 0);
    const BlockId host{1, 1};
    const BlockId gpu{1, 2};
    const BlockId absent{1, 3};

    assert(!scheduler.locate(absent).found);
    uint64_t hostGeneration = 0;
    assert(scheduler.admit(host, 128, -1, &hostGeneration, true) == -1);
    const auto h = scheduler.locate(host);
    assert(h.found && !h.quarantined && h.device == -1);
    assert(h.generation == hostGeneration && hostGeneration != 0);

    uint64_t gpuGeneration = 0;
    assert(scheduler.admitExactDevice(gpu, 256, 0, &gpuGeneration) == 0);
    const auto g = scheduler.locate(gpu);
    assert(g.found && !g.quarantined && g.device == 0);
    assert(g.generation == gpuGeneration && gpuGeneration != 0);
    scheduler.quarantine(0);
    const auto q = scheduler.locate(gpu);
    assert(q.found && q.quarantined && q.generation == gpuGeneration);
    // No stale or double generation release may be accepted.
    assert(!scheduler.releaseGeneration(gpu, gpuGeneration + 1));
    assert(scheduler.releaseGeneration(gpu, gpuGeneration));
    return 0;
}
