#include "deep2/Deep2LogitsAudit.hpp"
#include <cmath>
#include <cstdio>
#include <limits>
int main() {
    int failures=0;
    auto check=[&](bool ok,const char* label) {
        if (!ok) {std::fprintf(stderr,"FAIL %s\n",label);++failures;}
    };
    using Deep2::AuditLogits;
    const float finite[]={-1.f,0.f,1.f};
    auto a=AuditLogits(finite,3);
    check(a.finite==1,"finite logits");
    check(a.hasVariance==1,"variance observed");
    check(a.maxAbs==1.f,"maximum magnitude");
    const float constant[]={7.f,7.f,7.f};
    check(AuditLogits(constant,3).hasVariance==0,"constant distribution");
    const float extremes[]={-std::numeric_limits<float>::max(),std::numeric_limits<float>::max()};
    a=AuditLogits(extremes,2);
    check(a.finite==1,"finite extremes accepted");
    check(a.hasVariance==1,"finite extremes variance");
    check(a.maxAbs==std::numeric_limits<float>::max(),"finite extremes magnitude");
    const float badNan[]={1.f,std::numeric_limits<float>::quiet_NaN()};
    a=AuditLogits(badNan,2);
    check(a.finite==0&&!a.hasVariance&&a.maxAbs==0.f,"nan fails closed");
    const float badInfinity[]={1.f,std::numeric_limits<float>::infinity()};
    a=AuditLogits(badInfinity,2);
    check(a.finite==0&&!a.hasVariance&&a.maxAbs==0.f,"infinity fails closed");
    check(AuditLogits(nullptr,2).finite==0,"null logits rejected");
    check(AuditLogits(finite,0).finite==0,"empty logits rejected");
    std::printf("DEEP2_LOGITS_AUDIT_FAIL=%d\n",failures);
    return failures?1:0;
}
