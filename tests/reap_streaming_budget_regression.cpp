#include <chrono>
#include "reap/ReapStreamingPipeline.hpp"
#include <array>
#include <atomic>
#include <iostream>
#include <thread>
#include <vector>
int main(){
 using namespace RawrXD::Reap;
 std::array<uint8_t,12> data{1,1,1,1,2,2,2,2,3,3,3,3};
 SliceTensorDesc desc{"experts",{4,3},12};
 StreamingPipeline p(8,4);p.Register(0,desc,data.data());
 const uint8_t* out=nullptr;
 if(!p.Acquire(0,0,&out)||out[0]!=1)return 1;
 if(!p.Acquire(0,1,&out)||out[0]!=2)return 2;
 if(!p.Acquire(0,0,&out)||p.Hits()!=1)return 3;
 if(!p.Acquire(0,2,&out)||out[0]!=3||p.ResidencyUsed()!=8)return 4;
 if(!p.Acquire(0,1,&out)||out[0]!=2||p.Misses()!=4)return 5;
 p.SetSelection(1);
 if(p.ResidencyUsed()!=0||!p.Acquire(0,0,&out)||p.Misses()!=5)return 6;
 if(p.Acquire(0,99,&out)||out!=nullptr)return 7;
 if(p.Acquire(0,0,nullptr))return 8;
 ExpertSliceLayout layout;std::string error;
 if(ComputeExpertSliceLayout(desc.dims,12,{0,0},layout,error))return 9;
 if(ComputeExpertSliceLayout(desc.dims,0,{0},layout,error))return 10;
 if(!ComputeExpertSliceLayout(desc.dims,12,{0,2},layout,error)||layout.totalBytes!=8)return 11;
 size_t reads=0;
 if(!p.RegisterReader(0,desc,[&](uint64_t offset,uint8_t* dst,size_t bytes){
     if(bytes!=4||offset>data.size()||bytes>data.size()-offset)return false;
     std::memcpy(dst,data.data()+offset,bytes);++reads;return true;
 }))return 12;
 if(!p.Acquire(0,2,&out)||out[0]!=3||reads!=1)return 13;
 if(!p.Acquire(0,2,&out)||reads!=1)return 14;
 ExpertProvider provider;
 if(!provider.RegisterReader(0,desc,[&](uint64_t offset,uint8_t* dst,size_t bytes){
     if(bytes!=4||offset>data.size()||bytes>data.size()-offset)return false;
     std::memcpy(dst,data.data()+offset,bytes);return true;
 }))return 15;
 size_t seen=0;bool correct=true;
 if(!provider.ForEachRetained(0,{0,2},4,[&](uint32_t expert,const uint8_t* bytes,uint64_t n){
     correct=correct&&n==4&&bytes[0]==expert+1;++seen;
 })||!correct||seen!=2)return 16;
 if(provider.ForEachRetained(0,{0},3,[](auto,auto,auto){}))return 17;
 StreamingPipeline checked(8,4);
 if(!checked.RegisterChecked(0,desc,data.data()))return 18;
 const uint8_t* before=nullptr;
 if(!checked.Acquire(0,0,&before)||before[0]!=1)return 19;
 if(checked.RegisterChecked(0,desc,nullptr))return 20;
 if(!checked.Acquire(0,0,&before)||before[0]!=1)return 21;
 if(checked.RegisterChecked(0,SliceTensorDesc{"bad",{4,3},8},data.data()))return 22;
 if(!checked.Acquire(0,0,&before)||before[0]!=1)return 23;
 // A failed reader on a cache miss must not evict a healthy resident expert.
 StreamingPipeline failReader(4,4);
 size_t failingReads=0;
 if(!failReader.RegisterReader(0,desc,[&](uint64_t offset,uint8_t* dst,size_t bytes){
     ++failingReads;
     if(offset==4)return false;
     if(offset>data.size()||bytes>data.size()-offset)return false;
     std::memcpy(dst,data.data()+offset,bytes);return true;
 }))return 24;
 if(!failReader.Acquire(0,0,&out)||out[0]!=1||failReader.ResidencyUsed()!=4)return 25;
 if(failReader.Acquire(0,1,&out)||out!=nullptr||failReader.ResidencyUsed()!=4)return 26;
 const size_t readsBeforeHit=failingReads;
 if(!failReader.Acquire(0,0,&out)||out[0]!=1||
    failingReads!=readsBeforeHit||failReader.Hits()!=1)return 27;
 // Total cap includes one transactional expert window.
 StreamingPipeline strict(StreamingPipeline::TotalPayloadBudget{8},4);
 if(strict.PayloadBudget()!=8||!strict.RegisterChecked(0,desc,data.data()))return 28;
 if(!strict.Acquire(0,0,&out)||out[0]!=1||strict.ResidencyUsed()!=4)return 29;
 if(!strict.Acquire(0,1,&out)||out[0]!=2||strict.ResidencyUsed()!=4)return 30;
 if(!strict.Acquire(0,0,&out)||out[0]!=1||strict.Misses()!=3)return 31;
 for(uint64_t cap: {uint64_t(0),uint64_t(3),uint64_t(4),uint64_t(7)}){
     StreamingPipeline insufficient(StreamingPipeline::TotalPayloadBudget{cap},4);
     insufficient.Register(0,desc,data.data());
     if(insufficient.PayloadBudget()!=0||insufficient.Acquire(0,0,&out)||
        out!=nullptr||insufficient.ResidencyUsed()!=0)return 32;
 }
 StreamingPipeline overflow(std::numeric_limits<uint64_t>::max(),4);
 overflow.Register(0,desc,data.data());
 if(overflow.PayloadBudget()!=0||overflow.Acquire(0,0,&out)||out!=nullptr)return 33;
 if(p.PayloadBudget()!=12)return 34;
 // Replacement must invalidate only the affected layer.
 StreamingPipeline layers(8,4);
 std::array<uint8_t,12> replacement{9,9,9,9,8,8,8,8,7,7,7,7};
 if(!layers.RegisterChecked(0,desc,data.data())||
    !layers.RegisterChecked(1,desc,data.data()))return 35;
 if(!layers.Acquire(0,0,&out)||!layers.Acquire(1,0,&out)||
    layers.ResidencyUsed()!=8)return 36;
 if(!layers.RegisterChecked(0,desc,replacement.data())||
    layers.ResidencyUsed()!=4)return 37;
 if(!layers.Acquire(1,0,&out)||out[0]!=1||layers.Hits()!=1)return 38;
 if(!layers.Acquire(0,0,&out)||out[0]!=9||layers.ResidencyUsed()!=8)return 39;
 ExpertResidency pins(8);
 if(!pins.Admit(0,0,4)||!pins.Admit(1,0,4))return 40;
 pins.SetPinned(0,0,true);
 if(pins.InvalidateLayer(0)||pins.Used()!=8||!pins.Contains(0,0))return 41;
 if(pins.Admit(2,0,8)||pins.Used()!=8||!pins.Contains(1,0))return 42;
 pins.SetPinned(0,0,false);
 if(!pins.InvalidateLayer(0)||pins.Contains(0,0)||
    !pins.Contains(1,0)||pins.Used()!=4)return 43;
 StreamingPipeline generations(8,4);
 if(generations.LayerGeneration(0)!=0||
    generations.AcquireGeneration(0,0,0,&out)||out!=nullptr)return 44;
 if(!generations.RegisterChecked(0,desc,data.data()))return 45;
 const auto g=generations.LayerGeneration(0);
 if(!g||!generations.AcquireGeneration(0,0,g,&out)||out[0]!=1)return 46;
 if(generations.RegisterChecked(0,desc,nullptr)||
    generations.LayerGeneration(0)!=g)return 47;
 if(!generations.RegisterChecked(0,desc,replacement.data())||
    generations.LayerGeneration(0)!=g+1)return 48;
 if(generations.AcquireGeneration(0,0,g,&out)||out!=nullptr)return 49;
 if(!generations.AcquireGeneration(0,0,g+1,&out)||out[0]!=9)return 50;
 // Caller-owned generation-qualified copies validate ownership and bounds.
 StreamingPipeline owned(8,4);
 if(!owned.RegisterChecked(0,desc,data.data()))return 51;
 const uint64_t generation1=owned.LayerGeneration(0);
 std::array<uint8_t,4> copied{};
 if(!generation1||!owned.AcquireGenerationCopy(0,1,generation1,copied.data(),copied.size())||
    copied[0]!=2)return 52;
 if(owned.AcquireGenerationCopy(0,1,generation1,nullptr,copied.size()))return 53;
 if(owned.AcquireGenerationCopy(0,1,generation1,copied.data(),copied.size()-1))return 54;
 if(!owned.RegisterChecked(0,desc,replacement.data()))return 55;
 const uint64_t generation2=owned.LayerGeneration(0);
 if(!generation2||generation2==generation1||
    owned.AcquireGenerationCopy(0,1,generation1,copied.data(),copied.size())||
    !owned.AcquireGenerationCopy(0,2,generation2,copied.data(),copied.size())||
    copied[0]!=7)return 56;
 // A provider callback cannot recursively reenter the pipeline.
 StreamingPipeline reentrant(8,4);
 bool callbackRejected=false;
 if(!reentrant.RegisterReader(0,desc,[&](uint64_t offset,uint8_t* dst,size_t bytes){
     const uint8_t* nested=nullptr;
     callbackRejected = !reentrant.Acquire(0,0,&nested) && nested==nullptr;
     if(offset>data.size()||bytes>data.size()-offset)return false;
     std::memcpy(dst,data.data()+offset,bytes); return true;
 }))return 57;
 if(!reentrant.Acquire(0,0,&out)||!out||out[0]!=1||!callbackRejected||
    reentrant.ResidencyUsed()!=4)return 58;
 // In-flight completion must be generation- and nonce-qualified.
 StreamingPipeline flight(8,4);
 if(!flight.RegisterChecked(0,desc,data.data()))return 59;
 const uint64_t fg=flight.LayerGeneration(0);
 StreamingPipeline::InFlightToken token{};
 if(!flight.AcquireInFlight(0,0,fg,&token,&out)||!out||out[0]!=1||
    token.generation!=fg||token.nonce==0||flight.ResidencyUsed()!=4)return 60;
 auto forged=token; forged.nonce++;
 if(flight.CompleteInFlight(forged)||!flight.CompleteInFlight(token))return 61;
 if(flight.ResidencyUsed()!=4||!flight.SetSelection(1))return 62;
 StreamingPipeline::InFlightToken stale{}; const uint8_t* staleOut=nullptr;
 if(!flight.AcquireInFlight(0,0,flight.LayerGeneration(0),&stale,&staleOut))return 63;
 if(flight.SetSelection(2)||!flight.CompleteInFlight(stale)||!flight.SetSelection(2))return 64;
 // Shared leases must survive partial completion and failed admission.
 StreamingPipeline shared(StreamingPipeline::TotalPayloadBudget{8},4);
 if(!shared.RegisterChecked(0,desc,data.data()))return 65;
 const auto sg=shared.LayerGeneration(0);
 StreamingPipeline::InFlightToken first{},second{},denied{};
 const uint8_t *firstPayload=nullptr,*secondPayload=nullptr;
 if(!shared.AcquireInFlight(0,0,sg,&first,&firstPayload)||
    !shared.AcquireInFlight(0,0,sg,&second,&secondPayload)||
    first.nonce==second.nonce||firstPayload!=secondPayload||
    shared.ResidencyUsed()!=4)return 66;
 if(!shared.CompleteInFlight(first)||shared.CompleteInFlight(first))return 67;
 if(shared.AcquireInFlight(0,1,sg,&denied,&out)||out!=nullptr||
    denied.nonce!=0||shared.ResidencyUsed()!=4)return 68;
 if(shared.RegisterChecked(0,desc,replacement.data())||
    shared.SetSelection(3))return 69;
 if(!shared.Acquire(0,0,&out)||out!=secondPayload||out[0]!=1)return 70;
 if(!shared.CompleteInFlight(second))return 71;
 if(!shared.Acquire(0,1,&out)||out[0]!=2||shared.ResidencyUsed()!=4)return 72;
 if(!shared.RegisterChecked(0,desc,replacement.data())||
    !shared.SetSelection(3))return 73;
 // Token capacity is independent of resident payload capacity.
 StreamingPipeline bounded(8,4);
 if(bounded.InFlightLimit()!=4096||bounded.InFlightCount()!=0||
    bounded.SetInFlightLimit(0)||!bounded.SetInFlightLimit(2))return 74;
 if(!bounded.RegisterChecked(0,desc,data.data()))return 75;
 const auto bg=bounded.LayerGeneration(0);
 StreamingPipeline::InFlightToken b1{},b2{},b3{};
 if(!bounded.AcquireInFlight(0,0,bg,&b1,&out)||
    !bounded.AcquireInFlight(0,0,bg,&b2,&out)||
    bounded.InFlightCount()!=2||bounded.ResidencyUsed()!=4)return 76;
 const auto beforeHits=bounded.Hits(),beforeMisses=bounded.Misses();
 if(bounded.AcquireInFlight(0,1,bg,&b3,&out)||out!=nullptr||
    b3.nonce||bounded.Hits()!=beforeHits||bounded.Misses()!=beforeMisses||
    bounded.ResidencyUsed()!=4||bounded.InFlightCount()!=2)return 77;
 if(bounded.SetInFlightLimit(1)||bounded.InFlightLimit()!=2)return 78;
 if(!bounded.CompleteInFlight(b1)||bounded.InFlightCount()!=1||
    !bounded.SetInFlightLimit(1))return 79;
 if(bounded.AcquireInFlight(0,1,bg,&b3,&out)||out!=nullptr)return 80;
 if(!bounded.SetInFlightLimit(2)||
    !bounded.AcquireInFlight(0,1,bg,&b3,&out)||!out||out[0]!=2||
    bounded.InFlightCount()!=2||bounded.ResidencyUsed()!=8)return 81;
 if(!bounded.CompleteInFlight(b2)||!bounded.CompleteInFlight(b3)||
    bounded.InFlightCount()!=0||!bounded.SetSelection(7))return 82;
 // Tokens from separate pipelines cannot retire one another's ownership.
 StreamingPipeline ownerA(8,4), ownerB(8,4);
 if(!ownerA.RegisterChecked(0,desc,data.data())||
    !ownerB.RegisterChecked(0,desc,data.data()))return 83;
 StreamingPipeline::InFlightToken ta{},tb{}; const uint8_t *oa=nullptr,*ob=nullptr;
 if(!ownerA.AcquireInFlight(0,0,ownerA.LayerGeneration(0),&ta,&oa)||
    !ownerB.AcquireInFlight(0,0,ownerB.LayerGeneration(0),&tb,&ob)||
    ta.pipeline==tb.pipeline)return 84;
 if(ownerA.CompleteInFlight(tb)||ownerA.InFlightCount()!=1||
    !ownerB.CompleteInFlight(tb)||!ownerA.CompleteInFlight(ta))return 85;
 // The synchronized pipeline supports concurrent ownership operations.
 StreamingPipeline concurrent(32,4);
 if(!concurrent.RegisterChecked(0,desc,data.data()))return 86;
 std::atomic<unsigned> failures{0};
 std::vector<std::thread> workers;
 for(unsigned i=0;i<8;++i) workers.emplace_back([&] {
     StreamingPipeline::InFlightToken token{}; const uint8_t* payload=nullptr;
     const auto generation=concurrent.LayerGeneration(0);
     if(!concurrent.AcquireInFlight(0,0,generation,&token,&payload)||!payload||
        payload[0]!=1||!concurrent.CompleteInFlight(token)) ++failures;
 });
 for(auto& worker:workers) worker.join();
 if(failures.load()!=0||concurrent.InFlightCount()!=0||concurrent.ResidencyUsed()!=4)return 87;
 // Reader-backed copies may overlap while respecting a fixed read budget.
 StreamingPipeline parallel(8,4);
 std::atomic<unsigned> activeReads{0}, maxActive{0}, nestedRejected{0};
 if(!parallel.RegisterReader(0,desc,[&](uint64_t off,uint8_t* dst,size_t len) {
     auto now=++activeReads;
     unsigned seen=maxActive.load();
     while(now>seen&&!maxActive.compare_exchange_weak(seen,now)) {}
     std::array<uint8_t,4> recursive{};
     if(!parallel.ReadParallelCopy(0,0,1,
                                   recursive.data(),recursive.size()))++nestedRejected;
     std::this_thread::yield();
     if(off>data.size()||len>data.size()-off) { --activeReads;return false; }
     std::memcpy(dst,data.data()+off,len);
     --activeReads;return true;
 }))return 88;
 if(!parallel.SetParallelReadLimit(2)||!parallel.SetParallelByteBudget(8)||
    parallel.SetParallelByteBudget(3))return 89;
 std::atomic<unsigned> parallelFailures{0};
 std::vector<std::thread> parallelWorkers;
 for(unsigned i=0;i<8;++i) parallelWorkers.emplace_back([&,i] {
     std::array<uint8_t,4> bytes{};
     const auto gen=parallel.LayerGeneration(0);
     // Admission is nonblocking; retry after another worker releases a slot.
     bool ok=false;
     for(unsigned attempt=0;attempt<10000&&!ok;++attempt) {
         ok=parallel.ReadParallelCopy(0,i%3,gen,bytes.data(),bytes.size());
         if(!ok) std::this_thread::yield();
     }
     if(!ok||bytes[0]!=uint8_t(1+i%3))++parallelFailures;
 });
 for(auto& worker:parallelWorkers)worker.join();
 if(parallelFailures||parallel.ParallelReads()!=0||
    parallel.ParallelReservedBytes()!=0||maxActive>2||
    nestedRejected!=8)return 90;
 if(!parallel.SetSelection(4))return 91;
 // Source replacement and selection changes are rejected during live reads.
 std::atomic<bool> inside{false},release{false};
 StreamingPipeline held(8,4);
 if(!held.RegisterReader(0,desc,[&](uint64_t off,uint8_t* dst,size_t len) {
     inside=true;
     while(!release.load())std::this_thread::yield();
     if(off>data.size()||len>data.size()-off)return false;
     std::memcpy(dst,data.data()+off,len);return true;
 }))return 92;
 std::array<uint8_t,4> heldBytes{};
 bool heldOk=false;
 std::thread heldThread([&]{
     heldOk=held.ReadParallelCopy(0,0,held.LayerGeneration(0),
                                  heldBytes.data(),heldBytes.size());
 });
 const auto heldDeadline=std::chrono::steady_clock::now()+std::chrono::seconds(3);
 while(!inside.load()&&std::chrono::steady_clock::now()<heldDeadline)std::this_thread::yield();
 const bool heldValid=inside.load()&&!held.SetSelection(2)&&!held.RegisterChecked(0,desc,data.data())&&
    !held.SetParallelByteBudget(3)&&held.ParallelReservedBytes()==4;
 release=true;heldThread.join();
 if(!heldValid)return 93;
 if(!heldOk||heldBytes[0]!=1||held.ParallelReservedBytes()!=0||
    !held.SetSelection(2))return 94;
 // Hold the source until both leader and follower reserve ownership.
 StreamingPipeline coalesced(4,4);
 std::atomic<bool> entered{false}, unblock{false};
 std::atomic<unsigned> coalescedReads{0};
 if(!coalesced.SetInFlightLimit(2)||
    !coalesced.RegisterReader(0,desc,[&](uint64_t off,uint8_t* dst,size_t len) {
        ++coalescedReads; entered=true;
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(5);
        while(!unblock && std::chrono::steady_clock::now()<deadline)std::this_thread::yield();
        if(!unblock || off>data.size() || len>data.size()-off)return false;
        std::memcpy(dst,data.data()+off,len);return true;
    }))return 95;
 const auto cg=coalesced.LayerGeneration(0);
 StreamingPipeline::InFlightToken leader{},follower{},extra{};
 const uint8_t *lp=nullptr,*fp=nullptr,*ep=nullptr;
 bool leaderOk=false,followerOk=false;
 auto waitUntil=[&](auto predicate) {
     const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(3);
     while(!predicate() && std::chrono::steady_clock::now()<deadline)std::this_thread::yield();
     return predicate();
 };
 std::thread lead([&]{leaderOk=coalesced.AcquireParallelInFlight(0,0,cg,&leader,&lp);});
 const bool started=waitUntil([&]{return entered.load();});
 std::thread follow([&]{followerOk=coalesced.AcquireParallelInFlight(0,0,cg,&follower,&fp);});
 const bool joined=waitUntil([&]{return coalesced.ReservedOwnershipCount()==2;});
 const bool boundedOk=joined && !coalesced.SetInFlightLimit(1) &&
     !coalesced.AcquireParallelInFlight(0,1,cg,&extra,&ep);
 unblock=true;lead.join();follow.join();
 if(!started||!joined||!boundedOk)return 96;
 if(!leaderOk||!followerOk||coalescedReads!=1||!lp||lp!=fp||lp[0]!=1||
    leader.nonce==follower.nonce||coalesced.InFlightCount()!=2)return 97;
 if(coalesced.ReservedOwnershipCount()||coalesced.ParallelReservedBytes()||
    coalesced.LoadingExpertCount()||coalesced.ResidencyUsed()!=4)return 98;
 if(!coalesced.CompleteInFlight(leader)||
    coalesced.AcquireParallelInFlight(0,1,cg,&extra,&ep)||
    !coalesced.CompleteInFlight(follower))return 99;
 if(!coalesced.AcquireParallelInFlight(0,1,cg,&extra,&ep)||!ep||ep[0]!=2||
    !coalesced.CompleteInFlight(extra)||coalesced.InFlightCount()||
    coalesced.ReservedOwnershipCount()||coalesced.ParallelReservedBytes())return 100;
 // Failed leader reads release every reservation and can be retried.
 StreamingPipeline recovery(8,4);
 std::atomic<unsigned> attempts{0};
 if(!recovery.RegisterReader(0,desc,[&](uint64_t off,uint8_t* dst,size_t len){
     if(++attempts==1) throw 1;
     if(off>data.size()||len>data.size()-off)return false;
     std::memcpy(dst,data.data()+off,len); return true;
 }))return 101;
 const auto rg=recovery.LayerGeneration(0);
 StreamingPipeline::InFlightToken failed{},retry{}; const uint8_t *failedOut=nullptr,*retryOut=nullptr;
 if(recovery.AcquireParallelInFlight(0,0,rg,&failed,&failedOut)||failedOut||
    recovery.LoadingExpertCount()!=0||recovery.ReservedOwnershipCount()!=0||
    recovery.ParallelReservedBytes()!=0)return 102;
 if(!recovery.AcquireParallelInFlight(0,0,rg,&retry,&retryOut)||!retryOut||retryOut[0]!=1||
    !recovery.CompleteInFlight(retry)||recovery.LoadingExpertCount()!=0||
    recovery.ReservedOwnershipCount()!=0||recovery.ParallelReservedBytes()!=0)return 103;
 // Combined staging budget rejects a second load without leaking the first.
 StreamingPipeline budgeted(StreamingPipeline::TotalPayloadBudget{8},4);
 if(!budgeted.SetParallelReadLimit(2)||!budgeted.SetParallelByteBudget(4)||
    !budgeted.RegisterReader(0,desc,[&](uint64_t off,uint8_t* dst,size_t len){
        if(off>data.size()||len>data.size()-off)return false;
        std::memcpy(dst,data.data()+off,len); return true;
    }))return 104;
 const auto bg2=budgeted.LayerGeneration(0);
 StreamingPipeline::InFlightToken ba{},bb{}; const uint8_t *bpa=nullptr,*bpb=nullptr;
 if(!budgeted.AcquireParallelInFlight(0,0,bg2,&ba,&bpa)||!bpa||
    budgeted.AcquireParallelInFlight(0,1,bg2,&bb,&bpb)||bpb||
    budgeted.ParallelReservedBytes()!=0||budgeted.LoadingExpertCount()!=0)return 105;
 if(!budgeted.CompleteInFlight(ba)||budgeted.InFlightCount()!=0)return 106;
 std::cout<<"REAP_STREAMING_REGRESSION=PASS\n";return 0;
}
