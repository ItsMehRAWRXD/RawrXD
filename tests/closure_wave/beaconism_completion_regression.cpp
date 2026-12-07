#include "deep2/BeaconismResidency.h"
#include <cstdio>
#include <thread>
#include <vector>
#include <atomic>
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
    ResidencyScheduler host;
    check(host.configureHostBudget(4096),"host budget");
    check(host.admit(a,4096,-1)==-1,"host temporary admission");
    const auto generation=host.locate(a).generation;
    check(!host.releaseTemporaryHost(a,0),"zero temporary generation rejected");
    check(!host.releaseTemporaryHost(a,generation+1),"wrong temporary generation rejected");
    check(host.retain(a),"second host reference");
    check(host.releaseTemporaryHost(a,generation)&&host.hostResidentBytes()==4096,"shared charge retained");
    check(host.releaseTemporaryHost(a,generation)&&host.hostResidentBytes()==0,"last host reference retires");
    check(host.admit(a,4096,-1)==-1,"host readmission");
    const auto freshHost=host.locate(a).generation;
    check(!host.releaseTemporaryHost(a,generation),"stale host release rejected");
    check(host.releaseTemporaryHost(a,freshHost),"fresh host release");
    ResidencyScheduler mixed;
    mixed.addDevice("fixture GPU",8192,0);
    check(mixed.configureHostBudget(4096),"mixed host budget");
    uint64_t receipt=0;
    check(mixed.admit(a,4096,-1,&receipt,true)==-1&&receipt!=0,"host-only admission returns generation");
    check(receipt==mixed.locate(a).generation,"receipt matches retained generation");
    uint64_t rejected=123;
    check(mixed.admit(b,1,-1,&rejected,true)==-2&&rejected==0,"host exhaustion never spills to GPU");
    size_t gpuBytes=99;
    check(mixed.deviceResidentBytes(0,gpuBytes)&&gpuBytes==0,"GPU remains uncharged");
    check(mixed.releaseTemporaryHost(a,receipt),"host-only retirement");
    check(mixed.admit(b,4096,0)==0,"normal GPU admission remains available");
    check(mixed.admit(b,4096,-1,&rejected,true)==-2&&rejected==0,"host-only cannot retain GPU identity");
    mixed.releaseGeneration(b,mixed.locate(b).generation);
    ResidencyScheduler concurrent;
    check(concurrent.configureHostBudget(256),"concurrent reservation budget");
    std::atomic<int> mismatches{0};
    std::vector<std::thread> workers;
    for(int worker=0;worker<4;++worker){
        workers.emplace_back([&,worker]{
            for(int iteration=0;iteration<512;++iteration){
                const BlockId id{static_cast<uint64_t>(100+worker),0};
                uint64_t epoch=0;
                if(concurrent.admit(id,64,-1,&epoch,true)!=-1||epoch==0||
                   !concurrent.releaseTemporaryHost(id,epoch))++mismatches;
            }
        });
    }
    for(auto& thread:workers)thread.join();
    check(mismatches.load()==0,"2048 generation-qualified concurrent reservations");
    check(concurrent.hostResidentBytes()==0&&concurrent.residentBytes()==0,
          "no reservations after concurrent retirement");
    // Kicker B05: 15 coherent host/GPU accounting snapshot assertions.
    ResidencyScheduler observed;
    observed.addDevice("snapshot gpu",4096,0);
    check(observed.configureHostBudget(4096),"snapshot configure host");
    auto before=observed.accountingSnapshot();
    check(before.reconciled && before.blocks==0,"snapshot initial consistency");
    check(before.hostBytes==0 && before.deviceBytes.size()==1,"snapshot initial tiers");
    uint64_t hgen=0,ggen=0;
    check(observed.admit(a,1024,-1,&hgen,true)==-1 && hgen!=0,"snapshot host admission");
    auto residentHost=observed.accountingSnapshot();
    check(residentHost.reconciled && residentHost.hostBytes==1024,"snapshot host bytes");
    check(residentHost.blocks==1 && residentHost.retainedConsumers==1,"snapshot retained host");
    check(observed.admit(b,2048,0,&ggen)==0 && ggen!=0,"snapshot GPU admission");
    auto both=observed.accountingSnapshot();
    check(both.reconciled && both.deviceBytes[0]==2048,"snapshot GPU bytes");
    check(both.blocks==2 && both.retainedConsumers==2,"snapshot both retained");
    check(observed.setPendingGeneration(b,ggen),"snapshot pending GPU transfer");
    auto pending=observed.accountingSnapshot();
    check(pending.pendingBlocks==1 && pending.reconciled,"snapshot pending reservation");
    check(observed.releaseGeneration(b,ggen),"snapshot release GPU consumer");
    check(observed.accountingSnapshot().retainedConsumers==1,"snapshot pending retains allocation");
    check(observed.completeGeneration(b,ggen),"snapshot completion acknowledged");
    check(observed.retireGeneration(b,ggen),"snapshot completed GPU retired");
    check(observed.releaseTemporaryHost(a,hgen),"snapshot host retired");
    auto empty=observed.accountingSnapshot();
    check(empty.reconciled && empty.blocks==0 && empty.hostBytes==0 &&
          empty.deviceBytes[0]==0 && empty.pendingBlocks==0 && empty.retainedConsumers==0,
          "snapshot all charges reconciled");
    ResidencyScheduler decayed;
    check(decayed.configureHostBudget(128),"decay configure host");
    uint64_t first=0,second=0;
    const BlockId reused{55,9};
    check(decayed.admit(reused,64,-1,&first,true)==-1&&first!=0,"decay first generation");
    check(decayed.releaseGeneration(reused,first),"decay first release");
    check(!decayed.retireDecayedGeneration(reused,first,UINT64_MAX,false),"decay requires physical retirement");
    check(decayed.retireDecayedGeneration(reused,first,UINT64_MAX,true),"decay first generation retirement");
    check(decayed.admit(reused,64,-1,&second,true)==-1&&second>first,"decay re-admit generation");
    check(decayed.releaseGeneration(reused,second),"decay second release");
    check(!decayed.retireDecayedGeneration(reused,first,UINT64_MAX,true)&&
          decayed.hostResidentBytes()==64,"stale decay receipt cannot retire new generation");
    check(decayed.retireDecayedGeneration(reused,second,UINT64_MAX,true)&&
          decayed.hostResidentBytes()==0,"current decay receipt retires exactly one reservation");
    ResidencyScheduler batch;
    check(batch.configureHostBudget(256),"batch host budget");
    uint64_t gA=0,gB=0;
    check(batch.admit(a,64,-1,&gA,true)==-1,"batch first admission");
    check(batch.admit(b,64,-1,&gB,true)==-1,"batch second admission");
    check(batch.releaseGeneration(a,gA)&&batch.releaseGeneration(b,gB),
          "batch retired references but retained residency");
    const std::vector<ResidencyScheduler::RetiredFragment> duplicate{
        {a,gA},{a,gA}
    };
    check(!batch.collapseRetired({}),"empty batch cannot claim a retirement");
    check(!batch.collapseRetired(duplicate),"duplicate batch identifiers rejected");
    check(batch.hostResidentBytes()==128,"duplicate rejection changes no accounting");
    check(!batch.collapseRetired({{a,gA},{b,gB+1}}),
          "wrong-generation batch rejected transactionally");
    check(batch.hostResidentBytes()==128,"wrong generation leaves both reservations intact");
    check(batch.collapseRetired({{a,gA},{b,gB}}),"two valid retirements committed");
    check(batch.hostResidentBytes()==0&&batch.residentBytes()==0,
          "batch retirement clears complete accounting");
    // Cross-tier batch retirement must be all-or-nothing for host and GPU.
    ResidencyScheduler cross;
    cross.addDevice("cross-tier fixture",256,0);
    check(cross.configureHostBudget(256),"cross-tier host budget");
    BlockId cpu1{61,1},cpu2{61,2},gpu1{61,3};
    uint64_t c1=0,c2=0,g1=0;
    check(cross.admit(cpu1,64,-1,&c1,true)==-1 && c1!=0,
          "cross-tier host record one");
    check(cross.admit(cpu2,96,-1,&c2,true)==-1 && c2!=0,
          "cross-tier host record two");
    check(cross.admit(gpu1,128,0,&g1)==0 && g1!=0,
          "cross-tier device record");
    check(cross.releaseGeneration(cpu1,c1) && cross.releaseGeneration(cpu2,c2) &&
          cross.releaseGeneration(gpu1,g1),"cross-tier references released");
    check(!cross.collapseRetired({{cpu1,c1},{cpu2,c2},{gpu1,g1+1}}),
          "mismatched GPU generation rolls back host retirement");
    auto prior=cross.accountingSnapshot();
    check(prior.reconciled && prior.hostBytes==160 && prior.deviceBytes[0]==128 &&
          prior.blocks==3,"failed cross-tier retirement leaves all budgets intact");
    check(cross.collapseRetired({{cpu1,c1},{cpu2,c2},{gpu1,g1}}),
          "cross-tier batch retirement commits atomically");
    auto complete=cross.accountingSnapshot();
    check(complete.reconciled && complete.blocks==0 && complete.hostBytes==0 &&
          complete.deviceBytes[0]==0,"cross-tier aggregate accounting reconciles");
    return failures?1:0;
}
