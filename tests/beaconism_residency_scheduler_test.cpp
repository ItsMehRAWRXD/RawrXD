#include "deep2/BeaconismResidency.h"
#include <cstdint>
#include <cstdio>
#include <limits>
using Deep2::Beaconism::BlockId;
using Deep2::Beaconism::ResidencyScheduler;
namespace {
int failures = 0;
void check(const char* name, bool ok) {
    if (!ok) { std::fprintf(stderr, "FAIL %s\n", name); ++failures; }
}
}
int main() {
    // Completion accounting: two queues must independently retire their leases.
    ResidencyScheduler pending;
    pending.addDevice("gpu", 100, 0);
    const BlockId pa{10,1}, pb{10,2};
    // Consolidation (B287): canonical BeaconismResidency.h fails closed on
    // generation-free setPending()/complete(); completion tickets are bound to
    // a generation-carrying admission token instead.
    auto lease = pending.admitLease(pa,100,0);
    check("pending-source-admitted", lease.valid() && lease.device==0 && lease.generation!=0);
    check("pending-one-start", pending.beginPending(lease));
    check("pending-two-start", pending.beginPending(lease));
    check("legacy-generation-free-pending-rejected", !pending.setPending(pa,true));
    check("lease-with-open-tickets-not-released", !pending.releaseLease(lease) && lease.valid());
    check("pending-block-protected-from-eviction", pending.admit(pb,1,0)==-2);
    pending.complete(pa); // legacy generation-free completion must not retire a ticket
    check("legacy-completion-ignored", pending.admit(pb,1,0)==-2);
    check("one-completion", pending.completePending(lease));
    check("one-completion-does-not-clear-other", pending.admit(pb,1,0)==-2);
    check("second-completion", pending.completePending(lease));
    check("no-extra-completion", !pending.completePending(lease));
    check("lease-released-after-completions", pending.releaseLease(lease));
    check("all-completions-release-pending-protection", pending.admit(pb,1,0)==0);

    // Per-device eviction, quarantine, and package-local lookahead.
    ResidencyScheduler s;
    s.addDevice("gpu0",100,0);
    s.addDevice("gpu1",100,0);
    const BlockId a{1,1}, c{1,3}, d{1,4};
    check("zero-byte-admission-rejected",s.admit(a,0,0)==-2);
    {
        // Separate instance: canonical placement spills to a free device before
        // evicting on the preferred one, so a resident 16-byte block on gpu0
        // would move the exact-capacity admission below to gpu1.
        ResidencyScheduler ls;
        ls.addDevice("gpu0",100,0);
        const BlockId leased{8,1};
        auto first=ls.admitLease(leased,16,0);
        auto second=ls.admitLease(leased,16,0);
        check("tokenized-admission-valid",first.valid() && second.valid());
        check("tokenized-admissions-unique",first.leaseId!=second.leaseId);
        check("active-lease-count-two",ls.activeLeaseCount()==2);
        check("first-token-releases",ls.releaseLease(first));
        check("first-token-idempotent",!ls.releaseLease(first));
        check("second-token-still-owns-reference",ls.contains(leased) && ls.activeLeaseCount()==1);
        check("second-token-releases",ls.releaseLease(second));
        check("all-tokenized-leases-released",ls.activeLeaseCount()==0);
    }
    check("exact-device-capacity-admitted",s.admit(a,100,0)==0);
    check("same-identity-size-mismatch-rejected",s.admit(a,99,0)==-2);
    check("retain-shared-block",s.retain(a));
    s.release(a);
    check("retained-reference-keeps-block",s.contains(a));
    s.release(a);
    check("second-device-admitted",s.admit(c,100,1)==1);
    s.release(c);
    check("gpu0-pressure-admitted",s.admit(d,100,0)==0);
    check("gpu1-not-evicted-by-gpu0-pressure",s.contains(c));
    s.quarantine(1);
    check("quarantine-blocks-existing-reservation",s.admit(c,100,1)==-2);
    check("quarantine-blocks-retain",!s.retain(c));
    check("quarantine-preserves-record-for-recovery",s.contains(c));

    ResidencyScheduler lru;
    lru.addDevice("gpu",100,0);
    const BlockId x{2,1}, y{2,2}, z{2,3};
    check("lru-first-admit",lru.admit(x,50,0)==0);
    check("lru-second-admit",lru.admit(y,50,0)==0);
    lru.release(x); lru.release(y);
    check("lru-touch-existing",lru.admit(x,50,0)==0);
    lru.release(x);
    check("lru-eviction-admit",lru.admit(z,50,0)==0);
    check("lru-most-recent-survives",lru.contains(x));
    check("lru-least-recent-evicted",!lru.contains(y));

    s.recordAccess(BlockId{77,10});
    check("predictor-needs-two-observations",s.recordAccess(BlockId{77,12})==14);
    check("predictor-updates-stride",s.recordAccess(BlockId{77,15})==18);
    check("non-increasing-access-has-no-prediction",s.recordAccess(BlockId{77,15})==0);
    for(uint64_t i=0;i<5000;++i)s.recordAccess(BlockId{1000+i,i});
    check("package-history-is-bounded",s.historyPackageCount()<=4096);
    check("resident-byte-accounting",s.residentBytes()==200);

    ResidencyScheduler overflow;
    overflow.addDevice("max",std::numeric_limits<size_t>::max(),0);
    check("maximum-capacity-reservation",overflow.admit(BlockId{9,1},
          std::numeric_limits<size_t>::max(),0)==0);
    check("capacity-addition-overflow-rejected",overflow.admit(BlockId{9,2},1,0)==-2);
    check("resident-total-saturates",overflow.residentBytes()==std::numeric_limits<size_t>::max());

    if(failures){std::fprintf(stderr,"BEACONISM_RESIDENCY_TEST_FAIL failures=%d\n",failures);return 1;}
    std::puts("BEACONISM_RESIDENCY_TEST_PASS");
    return 0;
}
