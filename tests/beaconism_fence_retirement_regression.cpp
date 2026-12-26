#include <cstdio>
static int g_check_fails = 0;
static void check_release(bool ok, const char* expr, int line) {
    if (!ok) {
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, line, expr);
        ++g_check_fails;
    }
}
#define CHECK(expr) check_release(static_cast<bool>(expr), #expr, __LINE__)
#include "../src/deep2/BeaconismFenceRetirement.hpp"
#include <cstdio>

int main() {
    using namespace Deep2::Beaconism;
    CHECK(FenceStateFromVkResult(0) == FenceState::Signaled);
    CHECK(FenceStateFromVkResult(1) == FenceState::Unsignaled);
    CHECK(FenceStateFromVkResult(2) == FenceState::Timeout);
    CHECK(FenceStateFromVkResult(-4) == FenceState::DeviceLost);
    CHECK(FenceStateFromVkResult(-1) == FenceState::Unsignaled);
    const BlockId id{77, 9};
    FenceState state = FenceState::Unsignaled;
    int releases = 0;
    FenceRetirementQueue q(
        [&](uint64_t, uint64_t timeout) {
            CHECK(timeout == 5000);
            return state;
        },
        [&](const BlockId& block, uint64_t generation) {
            if (!(block == id) || generation != 4) return false;
            ++releases;
            return true;
        });

    CHECK(q.submit(id, 4, 100));
    CHECK(!q.submit(id, 4, 100));
    CHECK(!q.poll(5000) && q.pending() == 1);
    state = FenceState::Timeout;
    CHECK(!q.poll(5000) && q.pending() == 1);
    state = FenceState::DeviceLost;
    CHECK(!q.poll(5000) && q.pending() == 1);
    state = FenceState::Signaled;
    CHECK(q.poll(5000) && q.pending() == 0 && releases == 1);

    // A stale generation must never authorize a release.
    CHECK(q.submit(id, 5, 101));
    CHECK(!q.poll(5000)); // signaled, but callback rejects stale generation.
    CHECK(q.pending() == 1 && releases == 1);
    return g_check_fails ? 1 : 0;
}
