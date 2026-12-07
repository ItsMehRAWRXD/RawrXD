#include "deep2/BeaconismResidency.h"
#include <cstdint>
#include <cstdio>
using Deep2::Beaconism::BlockId;
using Deep2::Beaconism::ResidencyScheduler;
namespace {
int failures = 0;
void check(const char* name, bool ok) {
    if (!ok) { std::fprintf(stderr, "FAIL %s\n", name); ++failures; }
}
}
int main() {
    ResidencyScheduler s;
    s.addDevice("gpu0", 100, 128);
    s.addDevice("gpu1", 100, 128);
    const BlockId a{1,1}, b{1,2}, c{1,3};
    check("zero-byte-admission-rejected", s.admit(a,0,0)==-2);
    check("exact-device-capacity-admitted", s.admit(a,100,0)==0);
    check("same-identity-size-mismatch-rejected", s.admit(a,99,0)==-2);
    check("retained-block-refcount-increments", s.retain(a));
    s.release(a);
    check("shared-block-still-resident", s.contains(a));
    check("pending-one-start", s.beginPending(a));
    check("pending-two-start", s.beginPending(a));
    s.release(a);
    check("pending-block-protected-from-eviction", s.admit(b,1,0)==-2);
    s.complete(a);
    check("one-completion-does-not-clear-other", s.admit(b,1,0)==-2);
    s.complete(a);
    check("all-completions-release-pending-protection", s.admit(b,1,0)==0);
    s.release(b);
    s.release(a);
    check("target-device-local-eviction-setup", s.admit(c,100,1)==1);
    check("gpu1-block-retained", s.contains(c));
    check("gpu0-reclaim-does-not-touch-gpu1", s.admit(a,100,0)==0);
    check("gpu1-remains-resident-after-gpu0-pressure", s.contains(c));
    s.quarantine(1);
    check("quarantine-blocks-existing-reservation", s.admit(c,100,1)==-2);
    check("quarantine-blocks-retain", !s.retain(c));
    check("quarantine-preserves-record-for-recovery", s.contains(c));
    s.release(a);
    s.release(c);
    s.recordAccess(BlockId{77,10});
    check("predictor-needs-two-observations", s.recordAccess(BlockId{77,12})==14);
    check("predictor-updates-stride", s.recordAccess(BlockId{77,15})==18);
    check("non-increasing-access-has-no-prediction", s.recordAccess(BlockId{77,15})==0);
    for (uint64_t i=0;i<5000;++i) s.recordAccess(BlockId{1000+i,i});
    check("package-history-is-bounded", s.historyPackageCount()<=4096);
    check("resident-byte-accounting-is-bounded", s.residentBytes()<=200);
    if (failures) {
        std::fprintf(stderr,"BEACONISM_RESIDENCY_TEST_FAIL failures=%d\n",failures);
        return 1;
    }
    std::puts("BEACONISM_RESIDENCY_TEST_PASS");
    return 0;
}
