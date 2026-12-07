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
    check(scheduler.hostResidentBytes()==0,"speculation never reserves RAM");
    check(scheduler.heartbeat({7,101})==ResidencyScheduler::HeartbeatState::Vegetative,
          "prediction never creates a resident allocation");
    std::printf("BEACONISM_PREDICTOR_FAILURES=%d\n",fails);
    return fails ? 1 : 0;
}
