#include "deep2/AdapterIdentity.hpp"
#include <cstdio>
#include <vector>
int main() {
    using namespace Deep2;
    int failures = 0;
    auto check=[&](bool ok, const char* name) {
        if(!ok){std::fprintf(stderr,"FAIL %s\n",name);++failures;}
    };
    const AdapterRef primary{0x12345678ULL,true,0x1002,0x747e,true,true,16ULL<<30};
    auto exact=matchAdapter(primary.luid,primary.vendorId,primary.deviceId,{primary});
    check(exact.exact&&!exact.ambiguous,"unique matching LUID exact");
    check(exact.compute&&exact.discrete,"exact flags");
    check(exact.deviceLocalBytes==(16ULL<<30),"exact device memory");
    auto unknownVendor=matchAdapter(primary.luid,0,primary.deviceId,{primary});
    check(!unknownVendor.exact&&unknownVendor.ambiguous&&!unknownVendor.compute,
          "zero vendor cannot authorize GPU");
    auto unknownDevice=matchAdapter(primary.luid,primary.vendorId,0,{primary});
    check(!unknownDevice.exact&&unknownDevice.ambiguous&&!unknownDevice.deviceLocalBytes,
          "zero device cannot authorize residency");
    AdapterRef noncompute = primary;
    noncompute.compute = false;
    check(!matchAdapter(primary.luid,primary.vendorId,primary.deviceId,{noncompute}).exact,
          "exact LUID without compute never authorizes GPU");
    AdapterRef unbudgeted = primary;
    unbudgeted.deviceLocalBytes = 0;
    auto rejectedBudget = matchAdapter(primary.luid,primary.vendorId,primary.deviceId,{unbudgeted});
    check(!rejectedBudget.exact && rejectedBudget.ambiguous &&
          rejectedBudget.deviceLocalBytes == 0,
          "exact LUID with zero VRAM cannot authorize strict admission");
    auto mismatch=matchAdapter(primary.luid,0x10de,primary.deviceId,{primary});
    check(!mismatch.exact&&mismatch.ambiguous,"mismatched vendor rejected");
    auto wrongDevice=matchAdapter(primary.luid,primary.vendorId,0xffff,{primary});
    check(!wrongDevice.exact&&wrongDevice.ambiguous,"mismatched device rejected");
    auto duplicate=matchAdapter(primary.luid,primary.vendorId,primary.deviceId,{primary,primary});
    check(!duplicate.exact&&duplicate.ambiguous,"duplicate LUID rejected");
    check(duplicate.deviceLocalBytes==0,"no memory capacity granted on duplicate");
    auto invalid=primary;invalid.luidValid=false;
    check(!matchAdapter(primary.luid,primary.vendorId,primary.deviceId,{invalid}).exact,
          "invalid LUID does not authorize exact");
    auto fallback=matchAdapter(0,primary.vendorId,primary.deviceId,{primary});
    check(!fallback.exact&&fallback.ambiguous,"vendor device fallback non-strict");
    auto empty=matchAdapter(primary.luid,primary.vendorId,primary.deviceId,{});
    check(!empty.exact&&empty.ambiguous,"missing adapter fails strict");
    std::printf("DEEP2_ADAPTER_IDENTITY_FAIL=%d\n",failures);
    return failures?1:0;
}
