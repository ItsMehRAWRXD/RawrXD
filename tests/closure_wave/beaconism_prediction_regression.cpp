#include "deep2/BeaconismResidency.h"
#include <cstdint>
#include <cstdio>
#include <limits>
using Deep2::Beaconism::BlockId;
using Deep2::Beaconism::ResidencyScheduler;
int main() {
    ResidencyScheduler scheduler;
    int fails = 0;
    auto check = [&](bool yes, const char* label) {
        if (!yes) { std::fprintf(stderr,"FAIL %s\n",label); ++fails; }
    };
    check(scheduler.recordAccess({7,0})==0,"first access cannot predict");
    check(scheduler.recordAccess({7,1})==2,"sequential stride predicts next block");
    check(scheduler.recordAccess({7,2})==3,"sequential prediction follows trace");
    check(scheduler.recordAccess({8,10})==0,"different package trace isolated");
    check(scheduler.recordAccess({8,12})==14,"independent stride per package");
    check(scheduler.recordAccess({7,2})==0,"repeated access suppresses prefetch");
    check(scheduler.recordAccess({7,1})==0,"backtracking suppresses prefetch");
    check(scheduler.recordAccess({7,25})==0,"unbounded speculative stride rejected");
    const auto max=(std::numeric_limits<uint64_t>::max)();
    check(scheduler.recordAccess({9,max-1})==0,"high first index has no predictor");
    check(scheduler.recordAccess({9,max})==0,"index overflow cannot predict");
    scheduler.forgetPackagePrediction(7);
    check(scheduler.recordAccess({7,100})==0,"unloaded package no stale trace");
    check(scheduler.recordAccess({7,101})==102,"new model trace independent");
    check(scheduler.speculativeHistoryEntries()>0, "normal prediction retains bounded history");
    scheduler.setMemorylessAccessTracking(true);
    check(scheduler.memorylessAccessTracking(), "memoryless tracking enabled");
    check(scheduler.speculativeHistoryEntries()==0, "memoryless switch clears prior access history");
    for (uint64_t i=0;i<1000;++i) {
        check(scheduler.recordAccess({7,i})==0, "memoryless request cannot predict");
    }
    check(scheduler.speculativeHistoryEntries()==0, "memoryless never persists token trace");
    scheduler.setMemorylessAccessTracking(false);
    check(scheduler.recordAccess({7,5})==0, "tracking reenable starts without stale trace");
    check(scheduler.recordAccess({7,6})==7, "tracking reenable learns fresh sequence");
    check(scheduler.hostResidentBytes()==0,"speculation never reserves RAM");
    check(scheduler.heartbeat({7,101})==ResidencyScheduler::HeartbeatState::Vegetative,
          "prediction never creates a resident allocation");
    // Model-unload and memoryless operation must never retain prediction state.
    check(scheduler.speculativeHistoryEntries()>0,"predictor fixture holds history");
    scheduler.setMemorylessAccessTracking(true);
    check(scheduler.memorylessAccessTracking(),"memoryless mode activated");
    check(scheduler.speculativeHistoryEntries()==0,"memoryless transition drops all speculative history");
    check(scheduler.recordAccess({7,102})==0&&scheduler.recordAccess({7,103})==0,
          "memoryless accesses do not predict");
    check(scheduler.speculativeHistoryEntries()==0&&scheduler.hostResidentBytes()==0,
          "memoryless accesses do not reserve RAM or create history");
    scheduler.setMemorylessAccessTracking(false);
    check(!scheduler.memorylessAccessTracking(),"memoryless mode exit");
    check(scheduler.recordAccess({7,104})==0&&scheduler.recordAccess({7,105})==106,
          "predictor resumes with a fresh epoch");
    check(scheduler.recordAccess({0,5})==0,"unbound package must never predict");
    std::printf("BEACONISM_PREDICTOR_FAILURES=%d\n",fails);
    return fails ? 1 : 0;
}
