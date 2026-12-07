#include "deep2/ModelFit.hpp"
#include <cstdio>
#include <limits>

int main() {
    using rawrxd::FitDevicePlan;
    constexpr auto max = (std::numeric_limits<uint64_t>::max)();
    int failures=0;
    auto check=[&](bool ok,const char* n){if(!ok){std::fprintf(stderr,"FAIL %s\n",n);++failures;}};
    FitDevicePlan d;
    uint64_t bytes=99;
    check(d.checkedUsedBytes(bytes) && bytes==0,"zero bytes");
    d.weightBytes=60; d.kvBytes=20; d.arenaBytes=20; d.budgetBytes=100;
    check(d.checkedUsedBytes(bytes) && bytes==100,"exact sum");
    check(!d.overBudget(),"exact budget");
    check(d.usedBytes()==100,"legacy accessor agrees");
    d.arenaBytes=21;
    check(d.overBudget(),"one byte over budget");
    d.budgetBytes=0;
    check(!d.overBudget(),"unknown budget retained for diagnostics");
    d.weightBytes=max; d.kvBytes=1; d.arenaBytes=0;
    check(!d.checkedUsedBytes(bytes) && bytes==0,"weight plus KV overflow");
    check(d.usedBytes()==max,"overflow saturates legacy accessor");
    check(d.overBudget(),"overflow fails unknown budget");
    d.weightBytes=max-1; d.kvBytes=1; d.arenaBytes=1; d.budgetBytes=max;
    check(!d.checkedUsedBytes(bytes),"arena overflow");
    check(d.overBudget(),"overflow fails maximum budget");
    d.arenaBytes=0;
    check(d.checkedUsedBytes(bytes) && bytes==max,"maximum exact sum");
    check(!d.overBudget(),"maximum exact budget");
    d.weightBytes=0; d.kvBytes=max; d.arenaBytes=1;
    check(!d.checkedUsedBytes(bytes),"KV plus arena overflow");
    d.weightBytes=1; d.kvBytes=2; d.arenaBytes=3;
    check(d.checkedUsedBytes(bytes) && bytes==6,"valid recovery after failure");
    rawrxd::GpuDeviceInfo g;
    g.deviceLocalBytes=100;
    check(g.budgetBytes()==80,"default fraction");
    check(g.budgetBytes(0)==0,"zero fraction");
    check(g.budgetBytes(-1)==0,"negative fraction");
    check(g.budgetBytes(1.01)==0,"above unity fraction");
    check(g.budgetBytes(std::numeric_limits<double>::quiet_NaN())==0,"NaN fraction");
    check(g.budgetBytes(std::numeric_limits<double>::infinity())==0,"infinite fraction");
    g.deviceLocalBytes=max;
    check(g.budgetBytes(1)==max,"exact uint64 capacity");
    check(g.budgetBytes(0.5)<=max/2+1,"large fractional capacity");
    g.availableVramKnown=true; g.availableVramBytes=0;
    check(g.budgetBytes()==0,"known exhausted VRAM");
    g.availableVramBytes=20;
    check(g.budgetBytes()==16,"measured free VRAM");
    rawrxd::HostHardwareSnapshot hw;
    g.availableVramKnown=false;
    hw.gpus={g,g};
    check(hw.combinedVramBytes()==max,"aggregate physical saturates");
    check(hw.combinedBudgetBytes(1)==max,"aggregate budget saturates");
    hw.totalSystemRamBytes=100; hw.availableSystemRamBytes=40;
    check(hw.hostBudgetBytes(10,5,5)==20,"host free budget");
    check(hw.hostBudgetBytes(41,0,0)==0,"host exhaustion");
    hw.availableSystemRamBytes=0;
    check(hw.hostBudgetBytes(0,0,0)==0,"unknown host free not fabricated");
    return failures?1:0;
}
