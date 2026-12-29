#include "batch07_differential.hpp"
#include <array>
#include <cstdio>
int main() {
    using namespace rawrxd::reap::batch07;
    std::array<float,3> a{1,2,3}, b=a;
    if(!differential(a,a,a,a,0,0).pass()) return 1;
    b[1]=2.5f;
    auto r=differential(a,a,b,b,0,0);
    if(r.pass() || r.cpu_package.verdict!=Verdict::Match ||
       r.gpu_package.verdict!=Verdict::Match ||
       r.original_backend.first!=1 || r.original_backend.max_abs!=0.5) return 2;
    r=differential(a,b,a,b,0,0);
    if(r.pass() || r.cpu_package.first!=1 || r.package_backend.verdict!=Verdict::Match) return 3;
    b[2]=std::numeric_limits<float>::infinity();
    if(compare(a,b,0,0).verdict!=Verdict::Nonfinite) return 4;
    if(compare(a,std::span<const float>(b).first(2),0,0).verdict!=Verdict::ShapeMismatch) return 5;
    if(compare(a,a,-1,0).verdict!=Verdict::ShapeMismatch) return 6;
    std::puts("BATCH07_DIFFERENTIAL_PASS");
    return 0;
}
