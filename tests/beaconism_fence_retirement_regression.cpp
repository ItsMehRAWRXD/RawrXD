#include "../src/deep2/BeaconismFenceRetirement.hpp"
#include <cassert>

int main() {
    using namespace Deep2::Beaconism;
    assert(FenceStateFromVkResult(0) == FenceState::Signaled);
    assert(FenceStateFromVkResult(1) == FenceState::Unsignaled);
    assert(FenceStateFromVkResult(2) == FenceState::Timeout);
    assert(FenceStateFromVkResult(-4) == FenceState::DeviceLost);
    assert(FenceStateFromVkResult(-1) == FenceState::Unsignaled);
    const BlockId id{77, 9};
    FenceState state = FenceState::Unsignaled;
    int releases = 0;
    FenceRetirementQueue q(
        [&](uint64_t, uint64_t timeout) {
            assert(timeout == 5000);
            return state;
        },
        [&](const BlockId& block, uint64_t generation) {
            if (!(block == id) || generation != 4) return false;
            ++releases;
            return true;
        });

    assert(q.submit(id, 4, 100));
    assert(!q.submit(id, 4, 100));
    assert(!q.poll(5000) && q.pending() == 1);
    state = FenceState::Timeout;
    assert(!q.poll(5000) && q.pending() == 1);
    state = FenceState::DeviceLost;
    assert(!q.poll(5000) && q.pending() == 1);
    state = FenceState::Signaled;
    assert(q.poll(5000) && q.pending() == 0 && releases == 1);

    // A stale generation must never authorize a release.
    assert(q.submit(id, 5, 101));
    assert(!q.poll(5000)); // signaled, but callback rejects stale generation.
    assert(q.pending() == 1 && releases == 1);
    return 0;
}
