#include "deep2/ResidencyManager.hpp"
#include <array>
#include <cstdio>
#include <cstring>
#include <future>

int main() {
    using namespace Deep2;
    int failures=0;
    auto check=[&](bool ok,const char* msg){if(!ok){std::fprintf(stderr,"FAIL %s\n",msg);++failures;}};
    std::array<unsigned char,64> bytes{};
    bytes[7]=99;
    ResidencyManager m;
    check(!m.AcquireAsync("x").get().valid(),"uninitialized acquisition rejected");
    ResidencyConfig cfg;
    cfg.maxResidentBytes=8192;
    check(m.Initialize(cfg),"initialize");
    check(!m.AcquireAsync("missing").get().valid(),"unknown tensor rejected");
    check(m.RegisterTensor("x",0,bytes.size(),bytes.data()),"register");
    auto a=m.AcquireAsync("x");
    auto b=m.AcquireAsync("x");
    auto la=a.get();
    auto lb=b.get();
    check(la.valid()&&lb.valid(),"both asynchronous acquisitions succeed");
    check(la.data()==lb.data()&&la.generation()==lb.generation(),"shared resident mapping");
    check(la.bytes()==bytes.size()&&la.data()&&std::memcmp(la.data(),bytes.data(),bytes.size())==0,"exact bytes");
    check(m.GetActiveLeaseCount()==2,"two pins");
    la.release();
    lb.release();
    check(m.GetActiveLeaseCount()==0,"both leases released");
    // Blocked Reset/Shutdown must not destroy a live caller-owned lease.
    auto pinned = m.AcquireLease("x");
    check(pinned.valid(), "new pin acquired");
    m.Reset();
    check(m.GetRegisteredTensorCount()==1 && m.GetActiveLeaseCount()==1,
          "reset with pin preserves live resident and source descriptor");
    check(pinned.valid() && pinned.data() && static_cast<unsigned char*>(pinned.data())[7]==99,
          "reset cannot invalidate pinned bytes");
    m.Shutdown();
    check(m.GetRegisteredTensorCount()==1 && m.GetActiveLeaseCount()==1,
          "blocked shutdown preserves registrations and pinned lease");
    auto afterBlockedShutdown=m.AcquireAsync("x").get();
    check(afterBlockedShutdown.valid(), "blocked shutdown reopens async admission");
    afterBlockedShutdown.release();
    pinned.release();
    m.Reset();
    check(m.GetRegisteredTensorCount()==1 && m.GetActiveLeaseCount()==0 &&
          m.GetCurrentResidentBytes()==0, "completed reset retains source and frees windows");
    check(m.CancelQueuedAsync(), "cancel epoch remains available after reset");
    auto afterCancel=m.AcquireAsync("x").get();
    check(afterCancel.valid(), "new async request after epoch cancellation succeeds");
    afterCancel.release();
    check(m.PrefetchAsync("x"),"schedule prefetch before shutdown");
    m.Shutdown();
    check(m.GetPendingAsyncCount()==0,"shutdown drains manager-owned workers");
    check(m.GetRegisteredTensorCount()==0,"shutdown clears descriptors");
    check(m.Initialize(cfg),"reinitialize after drained shutdown");
    check(m.RegisterTensor("x",0,bytes.size(),bytes.data()),"register after reinitialization");
    auto resumed=m.AcquireAsync("x").get();
    check(resumed.valid(),"async acquisition reopens after reinitialization");
    resumed.release();
    m.Shutdown();
    check(m.GetPendingAsyncCount()==0,"second shutdown drains all workers");
    std::future<ResidencyLease> escaped;
    {
        ResidencyManager owner;
        check(owner.Initialize(cfg),"second initialize");
        check(owner.RegisterTensor("x",0,bytes.size(),bytes.data()),"second register");
        escaped=owner.AcquireAsync("x");
    }
    check(!escaped.get().valid(),"manager destruction drains and invalidates escaped lease");
    return failures?1:0;
}
