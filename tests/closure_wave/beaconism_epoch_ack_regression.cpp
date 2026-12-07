// Regression: stale generation-free GPU completion must never retire new work.
#include "deep2/BeaconismResidency.h"
#include <cstdio>
#include <cstdint>
int main() {
    using namespace Deep2::Beaconism;
    int failures=0;
    const auto ck=[&](bool ok,const char* label) {
        if(!ok){std::fprintf(stderr,"FAIL %s\n",label);++failures;}
    };
    ResidencyScheduler scheduler;
    scheduler.addDevice("gpu-fixture",64,0);
    const BlockId id{77,42};
    uint64_t first=0,second=0;
    ck(scheduler.admit(id,64,0,&first)==0 && first!=0,
       "first reservation minted generation");
    ck(!scheduler.setPending(id,true),
       "legacy begin lacks immutable generation receipt");
    ck(!scheduler.setPending(id,false),
       "legacy clear cannot fabricate GPU completion");
    auto before=scheduler.accountingSnapshot();
    ck(before.pendingBlocks==0 && before.reconciled,
       "legacy acknowledgements leave accounting untouched");
    ck(scheduler.setPendingGeneration(id,first),
       "correct epoch begins GPU dispatch");
    ck(scheduler.releaseGeneration(id,first),
       "owner may release CPU pin while GPU remains pending");
    scheduler.complete(id);
    auto still=scheduler.accountingSnapshot();
    ck(still.pendingBlocks==1 && still.deviceBytes.size()==1 &&
       still.deviceBytes[0]==64 && still.reconciled,
       "generation-free completion cannot clear pending GPU");
    ck(!scheduler.retireGeneration(id,first),
       "unacknowledged GPU work prevents physical retirement");
    ck(scheduler.completeGeneration(id,first),
       "matching generation finishes pending GPU work");
    ck(scheduler.retireGeneration(id,first),
       "completed and released generation retires");
    ck(scheduler.admit(id,64,0,&second)==0 && second>first,
       "same block recreated with a strictly newer generation");
    ck(scheduler.setPendingGeneration(id,second),
       "new-generation GPU dispatch accepted");
    ck(scheduler.releaseGeneration(id,second),
       "new-generation consumer pin released");
    scheduler.complete(id);
    ck(!scheduler.completeGeneration(id,first),
       "old epoch cannot complete new GPU dispatch");
    still=scheduler.accountingSnapshot();
    ck(still.pendingBlocks==1 && still.deviceBytes[0]==64 &&
       still.reconciled,
       "new incarnation remains pinned after stale callback");
    ck(scheduler.completeGeneration(id,second),
       "new epoch completes using exact generation");
    ck(!scheduler.completeGeneration(id,second),
       "duplicate completion cannot clear a second time");
    ck(scheduler.retireGeneration(id,second),
       "new epoch retires once");
    auto after=scheduler.accountingSnapshot();
    ck(after.reconciled && after.blocks==0 && after.pendingBlocks==0 &&
       after.deviceBytes[0]==0,
       "post-completion accounting and device reservation are zero");
    std::printf("BEACONISM_EPOCH_ACK_FAILURES=%d\n",failures);
    return failures?1:0;
}
