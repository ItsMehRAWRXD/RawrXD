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
    return failures?1:0;
}
