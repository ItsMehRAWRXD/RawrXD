#include "agentic/ToolCallExactlyOnceGuard.hpp"
#include <atomic>
#include <cstdio>
#include <string>
#include <thread>
#include <vector>
using RawrXD::Agent::ToolCallExactlyOnceGuard;
using RawrXD::Agent::ExactlyOnceAdmit;
int main() {
    int fail=0;
    auto check=[&](bool v,const char* label) {
        if (!v) { std::fprintf(stderr,"FAIL %s\n",label); ++fail; }
    };
    ToolCallExactlyOnceGuard guard;
    check(guard.Admit("") == ExactlyOnceAdmit::RejectEmptyId,"reject empty id");
    check(guard.Admit(std::string(ToolCallExactlyOnceGuard::MaxIdBytes+1,'x')) ==
          ExactlyOnceAdmit::RejectOversizeId,"reject oversized model id");
    check(guard.SeenCount()==0,"rejected ids do not consume budget");
    check(guard.Admit(std::string(ToolCallExactlyOnceGuard::MaxIdBytes,'z')) ==
          ExactlyOnceAdmit::First,"maximum valid id size admitted");
    check(guard.Admit("first")==ExactlyOnceAdmit::First,"ordinary admission");
    check(guard.Admit("first")==ExactlyOnceAdmit::Duplicate,"duplicate never re-executes");
    guard.Clear();
    for (std::size_t i=0;i<ToolCallExactlyOnceGuard::MaxIdsPerTurn;i++) {
        const auto result=guard.Admit("id_"+std::to_string(i));
        if (result != ExactlyOnceAdmit::First) { check(false,"every first 4096 IDs admitted"); break; }
    }
    check(guard.SeenCount()==ToolCallExactlyOnceGuard::MaxIdsPerTurn,"bounded storage cap");
    check(guard.Admit("overflow")==ExactlyOnceAdmit::RejectCapacity,"new ID rejected at cap");
    check(guard.Admit("id_0")==ExactlyOnceAdmit::Duplicate,"old IDs never evicted at cap");
    check(guard.Admit("")==ExactlyOnceAdmit::RejectEmptyId,"empty rejection precedes cap");
    check(guard.CapacityRejectCount()==1,"count capacity rejects independently");
    check(guard.DupCount()==1,"duplicate counted after capacity");
    check(guard.FirstCount()==static_cast<int>(ToolCallExactlyOnceGuard::MaxIdsPerTurn),
          "first count exact");
    guard.Clear();
    check(guard.SeenCount()==0 && guard.DupCount()==0 &&
          guard.CapacityRejectCount()==0 && guard.OversizeRejectCount()==0 &&
          guard.EmptyRejectCount()==0,"new turn resets IDs and counters");
    check(guard.Admit("id_0")==ExactlyOnceAdmit::First,"new turn may reuse old ID");
    guard.Clear();
    std::atomic<int> accepted{0};
    std::atomic<int> limited{0};
    std::atomic<int> unexpected{0};
    std::vector<std::thread> workers;
    for(int t=0;t<8;t++) workers.emplace_back([&guard,&accepted,&limited,&unexpected,t]{
        for(int i=0;i<700;i++) {
            const auto got=guard.Admit("thread_"+std::to_string(t)+"_id_"+std::to_string(i));
            if(got==ExactlyOnceAdmit::First) ++accepted;
            else if(got==ExactlyOnceAdmit::RejectCapacity) ++limited;
            else ++unexpected;
        }
    });
    for(auto& worker:workers)worker.join();
    check(accepted==4096 && limited==5600-4096 && unexpected==0,
          "concurrent requests never exceed bounded admission");
    check(guard.SeenCount()==4096,"concurrent storage retains exact cap");
    check(guard.Admit("thread_0_id_0")==ExactlyOnceAdmit::Duplicate,
          "concurrent duplicate remains exactly-once after saturation");
    check(std::string(RawrXD::Agent::ExactlyOnceAdmitName(ExactlyOnceAdmit::RejectCapacity))
          =="REJECT_CAPACITY","explain capacity denial");
    check(std::string(RawrXD::Agent::ExactlyOnceAdmitName(ExactlyOnceAdmit::RejectOversizeId))
          =="REJECT_OVERSIZE_ID","explain oversized denial");
    std::printf("EXACTLY_ONCE_BOUNDED_FAILURES=%d ADMITTED=%d CAPACITY_REJECTED=%d\n",
                fail,accepted.load(),limited.load());
    return fail?1:0;
}
