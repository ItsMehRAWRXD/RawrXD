#include "deep2/BeaconismResidency.h"
#include <cstdio>
int main() {
    using namespace Deep2::Beaconism;
    ResidencyScheduler scheduler;
    scheduler.addDevice("fixture",4096,0);
    BlockId a{1,0}, b{1,1};
    int failures=0;
    auto check=[&](bool ok,const char* n){if(!ok){std::fprintf(stderr,"FAIL %s\n",n);++failures;}};
    check(scheduler.admit(a,4096,0)==0,"initial admission");
    auto old=scheduler.locate(a);
    check(old.found && old.generation!=0,"generation observed");
    check(!scheduler.setPendingGeneration(a,0),"zero generation rejected");
    check(!scheduler.setPendingGeneration(a,old.generation+1),"wrong generation rejected");
    check(scheduler.setPendingGeneration(a,old.generation),"pending accepted");
    check(!scheduler.setPendingGeneration(a,old.generation),"duplicate pending rejected");
    check(scheduler.releaseGeneration(a,old.generation),"consumer release");
    check(scheduler.admit(b,4096,0)==-2,"pending blocks eviction");
    check(!scheduler.completeGeneration(a,old.generation+1),"wrong completion rejected");
    check(scheduler.completeGeneration(a,old.generation),"matching completion");
    check(!scheduler.completeGeneration(a,old.generation),"duplicate completion rejected");
    check(scheduler.retireGeneration(a,old.generation),"completed generation retired");
    check(scheduler.admit(a,4096,0)==0,"readmitted block");
    auto fresh=scheduler.locate(a);
    check(fresh.found && fresh.generation>old.generation,"new generation");
    check(!scheduler.completeGeneration(a,old.generation) && !scheduler.releaseGeneration(a,old.generation),"stale acknowledgements rejected");
    scheduler.releaseGeneration(a,fresh.generation);
    return failures?1:0;
}
