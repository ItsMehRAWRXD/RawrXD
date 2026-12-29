#include "batch08_operation_trace.hpp"
#include <array>
#include <cstdio>
int main() {
    using namespace rawrxd::reap::batch08;
    Trace t;
    std::array<float,2> a{1,2}, b{1,3};
    if(t.pass()) return 1;
    if(!t.observe({0,0,"embedding"},a,a,a,a,0,0)) return 2;
    if(t.observe({0,1,"gemv"},a,a,b,b,0,0)) return 3;
    if(!t.observe({0,2,"residual"},a,a,a,a,0,0)) return 4;
    if(t.observe({1,0,"attention"},a,b,a,b,0,0)) return 5;
    if(t.pass() || !t.failed() || t.count()!=4) return 6;
    const auto& w=t.first();
    if(w.token!=0 || w.layer!=1 || w.ordinal!=1 ||
       w.comparison.original_backend.first!=1) return 7;
    std::puts("BATCH08_OPERATION_TRACE_PASS");
    return 0;
}
