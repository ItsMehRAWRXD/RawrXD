#pragma once
#include <algorithm>
#include <cmath>
#include <cstddef>
#include <span>
namespace RawrXD::Reap {
struct SemanticMetrics { double cosine{}, rmse{}, maxError{}; bool argmaxMatch{}, valid{}; };
inline SemanticMetrics compareLogits(std::span<const float> a,std::span<const float> b){
    SemanticMetrics r{};
    if(a.empty() || a.size()!=b.size()) return r;
    double aa=0,bb=0,ab=0,err=0;
    std::size_t ai=0,bi=0;
    for(std::size_t i=0;i<a.size();++i){
        double x=a[i],y=b[i];
        if(!std::isfinite(x)||!std::isfinite(y)) return {};
        aa+=x*x;bb+=y*y;ab+=x*y;
        double d=x-y;err+=d*d;r.maxError=std::max(r.maxError,std::abs(d));
        if(x>a[ai])ai=i;
        if(y>b[bi])bi=i;
    }
    if(aa==0||bb==0)return {};
    r.cosine=std::clamp(ab/std::sqrt(aa*bb),-1.0,1.0);
    r.rmse=std::sqrt(err/double(a.size()));r.argmaxMatch=ai==bi;r.valid=true;
    return r;
}
}
