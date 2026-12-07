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
    // BEA-01 / BEA-02: unbound source/package identities may not alias
    // another model's resident data or predictor history.
    ResidencyScheduler unbound;
    check(unbound.configureHostBudget(4096),"unbound budget");
    const BlockId invalid{0,77};
    uint64_t rejectedGeneration=1234;
    check(unbound.admit(invalid,128,-1,&rejectedGeneration,true)==-2 &&
          rejectedGeneration==0,"unbound package identity rejected");
    check(unbound.hostResidentBytes()==0 && unbound.residentBytes()==0,
          "unbound identity leaves no residency accounting");
    check(!unbound.locate(invalid).found,"unbound identity never becomes observable");
    check(unbound.recordAccess(invalid)==0,"unbound predictor cannot retain transition");
    check(unbound.admit(a,128,-1,&rejectedGeneration,true)==-1 &&
          rejectedGeneration!=0,"bound package identity admitted");
    check(unbound.releaseTemporaryHost(a,rejectedGeneration),
          "bound package identity fully released");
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
    ResidencyScheduler transactional;
    transactional.addDevice("budget",64,0);
    uint64_t firstEpoch=0,secondEpoch=0;
    BlockId firstBlock{901,1},blockedBlock{901,2};
    check(transactional.admit(firstBlock,64,0,&firstEpoch)==0 && firstEpoch>0,
          "transactional first reservation");
    check(transactional.admit(blockedBlock,64,0,&secondEpoch)==-2 && secondEpoch==0,
          "denied admission never publishes a generation");
    check(transactional.accountingSnapshot().reconciled,
          "denied admission leaves residency accounting reconciled");
    check(!transactional.vegetate(firstBlock),
          "pinned reservation cannot be retired by idle heartbeat");
    check(transactional.releaseGeneration(firstBlock,firstEpoch),
          "release active generation");
    check(transactional.retireGeneration(firstBlock,firstEpoch),
          "retire exact generation");
    check(transactional.admit(blockedBlock,64,0,&secondEpoch)==0 &&
          secondEpoch==firstEpoch+1,
          "recovered admission uses next epoch without a gap");
    check(transactional.releaseGeneration(blockedBlock,secondEpoch),
          "release recovered generation");
    check(transactional.vegetate(blockedBlock),
          "unreferenced idle reservation can retire");
    check(transactional.accountingSnapshot().reconciled &&
          transactional.residentBytes()==0,
          "idle retirement is fully reconciled");
    ResidencyScheduler legacyDecay;
    check(legacyDecay.configureHostBudget(128),"legacy decay budget");
    const BlockId idLegacy{1001,5};
    uint64_t prior=0,successor=0;
    check(legacyDecay.admit(idLegacy,64,-1,&prior,true)==-1&&prior!=0,
          "legacy decay previous generation allocated");
    check(legacyDecay.releaseGeneration(idLegacy,prior) &&
          legacyDecay.retireDecayedGeneration(idLegacy,prior,UINT64_MAX,true),
          "legacy decay first generation explicitly retired");
    check(legacyDecay.admit(idLegacy,64,-1,&successor,true)==-1 && successor>prior,
          "legacy decay identity recreated");
    check(legacyDecay.releaseGeneration(idLegacy,successor),"legacy decay successor unpinned");
    check(!legacyDecay.retireDecayed(idLegacy,UINT64_MAX,true) &&
          legacyDecay.hostResidentBytes()==64,
          "generation-free delayed callback cannot retire successor");
    check(legacyDecay.retireDecayedGeneration(idLegacy,successor,UINT64_MAX,true)&&
          legacyDecay.hostResidentBytes()==0,
          "generation-specific callback retires its own allocation");
    // Cross-tier batch retirement remains atomic if any device receipt is stale.
    ResidencyScheduler crossTier;
    crossTier.addDevice("cross-tier fixture GPU",256,0);
    check(crossTier.configureHostBudget(256),"cross-tier configure host");
    const BlockId hostOne{61,1},hostTwo{61,2},gpuOne{61,3};
    uint64_t h1=0,h2=0,d1=0;
    check(crossTier.admit(hostOne,64,-1,&h1,true)==-1&&h1!=0,"cross-tier host 1");
    check(crossTier.admit(hostTwo,96,-1,&h2,true)==-1&&h2!=0,"cross-tier host 2");
    check(crossTier.admit(gpuOne,128,0,&d1)==0&&d1!=0,"cross-tier GPU");
    check(crossTier.releaseGeneration(hostOne,h1)&&
          crossTier.releaseGeneration(hostTwo,h2)&&
          crossTier.releaseGeneration(gpuOne,d1),"cross-tier releases");
    check(!crossTier.collapseRetired({{hostOne,h1},{hostTwo,h2},{gpuOne,d1+1}}),
          "stale device generation fails entire batch");
    const auto unchanged=crossTier.accountingSnapshot();
    check(unchanged.reconciled&&unchanged.blocks==3&&unchanged.hostBytes==160&&
          unchanged.deviceBytes.size()==1&&unchanged.deviceBytes[0]==128,
          "failed cross-tier retirement preserves all charges");
    check(crossTier.collapseRetired({{hostOne,h1},{hostTwo,h2},{gpuOne,d1}}),
          "valid cross-tier retirement");
    const auto settled=crossTier.accountingSnapshot();
    check(settled.reconciled&&settled.blocks==0&&settled.hostBytes==0&&
          settled.deviceBytes[0]==0,"cross-tier final accounting reconciles");
    // B25 aggregate retirement: reclaim idle host storage only when every
    // released owner has retired; pinned allocations keep their charge.
    ResidencyScheduler pressure;
    check(pressure.configureHostBudget(128),"pressure host budget configured");
    const BlockId idleA{66,1}, idleB{66,2}, mandatory{66,3};
    uint64_t ia=0,ib=0,mg=0;
    check(pressure.admit(idleA,64,-1,&ia,true)==-1&&ia!=0,
          "pressure first idle host admission");
    check(pressure.admit(idleB,64,-1,&ib,true)==-1&&ib!=0,
          "pressure second idle host admission");
    check(pressure.releaseGeneration(idleA,ia)&&pressure.releaseGeneration(idleB,ib),
          "pressure idle leases released");
    check(pressure.admit(mandatory,128,-1,&mg,true)==-1&&mg!=0,
          "mandatory demand reclaims only unpinned idle storage");
    auto pr=pressure.accountingSnapshot();
    check(pr.reconciled&&pr.blocks==1&&pr.hostBytes==128,
          "pressure reclaim reconciles exact host accounting");
    check(!pressure.locate(idleA).found&&!pressure.locate(idleB).found,
          "reclaimed idle generations not observable");
    const BlockId pinnedRejected{66,4};
    uint64_t pinnedRejectedGeneration=999;
    check(pressure.admit(pinnedRejected,1,-1,&pinnedRejectedGeneration,true)==-2 &&
          pinnedRejectedGeneration==0 && pressure.hostResidentBytes()==128,
          "pinned demand cannot overcommit host RAM");
    check(pressure.releaseTemporaryHost(mandatory,mg),
          "retire mandatory reservation after demand");
    auto drained=pressure.accountingSnapshot();
    check(drained.reconciled&&drained.blocks==0&&drained.hostBytes==0,
          "post-pressure accounting fully drained");
    // A three-tier owner retirement is all-or-nothing across host, GPU 0,
    // and GPU 1. A stale receipt for either device cannot charge the others.
    ResidencyScheduler dual;
    dual.addDevice("gpu0",256,0);
    dual.addDevice("gpu1",256,0);
    check(dual.configureHostBudget(256),"DUAL retirement budgets");
    const BlockId dHost{808,1}, dZero{808,2}, dOne{808,3};
    uint64_t hGen=0,zGen=0,oGen=0;
    check(dual.admit(dHost,64,-1,&hGen,true)==-1 && hGen,"DUAL host admission");
    check(dual.admit(dZero,96,0,&zGen)==0 && zGen,"DUAL GPU0 admission");
    check(dual.admit(dOne,128,1,&oGen)==1 && oGen,"DUAL GPU1 admission");
    check(dual.releaseGeneration(dHost,hGen) &&
          dual.releaseGeneration(dZero,zGen) &&
          dual.releaseGeneration(dOne,oGen),"DUAL all owners released");
    check(!dual.collapseRetired({{dHost,hGen},{dZero,zGen},{dOne,oGen+1}}),
          "DUAL stale GPU1 retirement aborts all tiers");
    const auto beforeDual = dual.accountingSnapshot();
    check(beforeDual.reconciled && beforeDual.hostBytes==64 &&
          beforeDual.deviceBytes.size()==2 &&
          beforeDual.deviceBytes[0]==96 && beforeDual.deviceBytes[1]==128,
          "DUAL rejected batch keeps exact host and both GPU charges");
    check(dual.collapseRetired({{dHost,hGen},{dZero,zGen},{dOne,oGen}}),
          "DUAL verified retirement commits once");
    const auto afterDual = dual.accountingSnapshot();
    check(afterDual.reconciled && afterDual.blocks==0 &&
          afterDual.hostBytes==0 && afterDual.deviceBytes[0]==0 &&
          afterDual.deviceBytes[1]==0,"DUAL retirement releases all three tiers");
    check(!dual.collapseRetired({{dHost,hGen}}),
          "DUAL repeated retirement cannot double charge");
    // Exact multi-GPU quarantine: failed device cannot be recovered while
    // allocations still belong to it; mandatory work can use healthy GPU.
    ResidencyScheduler quarantinePlan;
    quarantinePlan.addDevice("r9700-fixture",128,0);
    quarantinePlan.addDevice("rx7800-fixture",128,0);
    const BlockId oldGpu{2007,1}, redirected{2007,2};
    uint64_t oldEpoch=0,newEpoch=0;
    check(quarantinePlan.admit(oldGpu,64,0,&oldEpoch)==0 && oldEpoch,
          "QUARANTINE first device admitted");
    quarantinePlan.quarantine(0);
    check(!quarantinePlan.recoverDrainedDevice(0),
          "QUARANTINE cannot resurrect device with live reservation");
    check(quarantinePlan.admit(redirected,64,0,&newEpoch)==1 && newEpoch,
          "QUARANTINE diverts new demand to healthy adapter");
    check(quarantinePlan.releaseGeneration(oldGpu,oldEpoch) &&
          quarantinePlan.retireGeneration(oldGpu,oldEpoch) &&
          quarantinePlan.recoverDrainedDevice(0),
          "QUARANTINE recover only after old GPU owner retirement");
    check(quarantinePlan.releaseGeneration(redirected,newEpoch) &&
          quarantinePlan.retireGeneration(redirected,newEpoch),
          "QUARANTINE healthy alternate owner retirement");
    const auto afterRecovery=quarantinePlan.accountingSnapshot();
    check(afterRecovery.reconciled && afterRecovery.blocks==0 &&
          afterRecovery.deviceBytes.size()==2 &&
          afterRecovery.deviceBytes[0]==0 && afterRecovery.deviceBytes[1]==0,
          "QUARANTINE both device budgets fully reconciled");
    // A preferred GPU is a hint. An exact GPU is a hard placement contract:
    // do not return a resident allocation owned by a different adapter.
    ResidencyScheduler strictPlacement;
    strictPlacement.addDevice("physical0",128,0);
    strictPlacement.addDevice("physical1",128,0);
    const BlockId placed{9001,1}, different{9001,2}, overflow{9001,3};
    uint64_t firstGen=0, secondGen=0, rejectedGen=999;
    check(strictPlacement.admitExactDevice(placed,64,0,&firstGen)==0 && firstGen,
          "EXACT_GPU admission reserves chosen physical GPU");
    check(strictPlacement.admitExactDevice(placed,64,1,&rejectedGen)==-2 &&
          rejectedGen==0, "EXACT_GPU refuses wrong-GPU duplicate ownership");
    check(strictPlacement.admitExactDevice(different,64,1,&secondGen)==1 && secondGen,
          "EXACT_GPU independent second GPU admission");
    strictPlacement.quarantine(1);
    check(strictPlacement.admitExactDevice(overflow,32,1,&rejectedGen)==-2 &&
          rejectedGen==0, "EXACT_GPU no silent fallback when quarantined");
    check(strictPlacement.admit(overflow,32,1,&rejectedGen)==0 && rejectedGen,
          "EXACT_GPU legacy preferred fallback still supported");
    check(strictPlacement.releaseGeneration(placed,firstGen) &&
          strictPlacement.releaseGeneration(different,secondGen) &&
          strictPlacement.releaseGeneration(overflow,rejectedGen),
          "EXACT_GPU all retained owners released");
    check(strictPlacement.retireGeneration(placed,firstGen) &&
          strictPlacement.retireGeneration(different,secondGen) &&
          strictPlacement.retireGeneration(overflow,rejectedGen) &&
          strictPlacement.accountingSnapshot().reconciled,
          "EXACT_GPU all physical charges reconcile");
    {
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
    }
    return failures?1:0;
}
