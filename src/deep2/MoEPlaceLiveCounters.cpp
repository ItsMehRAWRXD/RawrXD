/* MoEPlaceLiveCounters.cpp — singleton accessor + reset (lightweight).
 *
 * The heavy MoEPlaceLiveEmit() lives in MoEPlaceLiveCounters_Emit.cpp so that
 * translation units which only need the MoEPlaceLive() counter singleton (e.g.
 * vulkan_compute.cpp) do not drag in the DualStick / GreedyDet / residency
 * dependency chain. */
#include "MoEPlaceLiveCounters.hpp"
#include "lavapath/GreedyDetTrace.hpp"
#include <cstring>

namespace Deep2 {

MoEPlaceLiveCounters& MoEPlaceLive() {
    static MoEPlaceLiveCounters g{};
    return g;
}

void MoEPlaceLiveReset() {
    std::memset(&MoEPlaceLive(), 0, sizeof(MoEPlaceLiveCounters));
    greedy_det::Reset();
}

} // namespace Deep2