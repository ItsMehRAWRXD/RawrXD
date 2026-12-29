#include "deep2/EntropyTicketIdentity.hpp"
#include <algorithm>
#include <thread>
#include <vector>
#include <iostream>
int main() {
    using RawrXD::EntropyIdentity::Reserve;
    std::atomic<uint32_t> next{1};
    std::vector<int> ids(1000000);
    std::vector<std::thread> workers;
    for (size_t t=0;t<4;++t) workers.emplace_back([&,t] {
        for(size_t i=t;i<ids.size();i+=4) ids[i]=Reserve(next);
    });
    for(auto& w:workers) w.join();
    std::sort(ids.begin(),ids.end());
    for(size_t i=0;i<ids.size();++i) if(ids[i]!=static_cast<int>(i+1)) return 1;
    std::atomic<uint32_t> edge{0x7FFFFFFEu};
    if(Reserve(edge)!=2147483646 || Reserve(edge)!=2147483647 ||
       Reserve(edge)!=-1 || Reserve(edge)!=-1) return 2;
    std::atomic<uint32_t> invalid{0};
    if(Reserve(invalid)!=-1) return 3;
    std::cout<<"ENTROPY_TICKET_ALLOCATOR_PASS 1000000\n";
}
