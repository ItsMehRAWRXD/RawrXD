#include "deep2/Beaconism.hpp"
#include <cstdio>
#include <cstring>

int main() {
    int failures=0;
    const auto check=[&](bool ok,const char* label) {
        if(!ok){std::fprintf(stderr,"FAIL %s\n",label);++failures;}
    };
    rawrxd::BeaconLedger ledger;
    ledger.set("MOUNT_SOLID","PASS");
    check(ledger.isTrue("MOUNT_SOLID"),"ledger true semantics");
    ledger.set("MOUNT_SOLID","FAIL");
    check(ledger.isFalse("MOUNT_SOLID"),"ledger replaces by key");
    check(ledger.count==1,"ledger duplicate does not append");
    rawrxd::BeaconReport report;
    check(report.clean(),"empty report clean");
    for(int i=0;i<256;++i)
        report.add(rawrxd::BeaconKind::Info,"INFO","KEY","EXPECTED","info");
    check(report.count==256,"bounded report");
    check(report.clean(),"informational report remains clean");
    check(!report.overflow,"not overflow before threshold");
    report.add(rawrxd::BeaconKind::Missing,"OVERFLOW","KEY","PRESENT","new item");
    check(report.overflow,"overflow observed");
    check(!report.clean(),"truncated findings fail closed");
    check(report.count==256,"overflow does not write beyond buffer");
    rawrxd::BeaconReport negative;
    negative.blockedAt("BLOCK","phase","blocked");
    check(!negative.clean(),"blocked report fails");
    check(negative.blocked==1,"blocked diagnostic count");
    std::printf("BEACONISM_CAPACITY_FAIL=%d\n",failures);
    return failures?1:0;
}
