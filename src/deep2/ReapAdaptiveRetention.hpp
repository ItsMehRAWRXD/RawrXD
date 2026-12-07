#pragma once
#include <algorithm>
#include <cmath>
#include <cstddef>
#include <numeric>
#include <span>
#include <stdexcept>
#include <vector>
namespace RawrXD::Reap {
struct RetentionPlan { std::vector<std::size_t> experts; double retainedMass{}; bool targetMet{}; };
inline RetentionPlan selectExperts(std::span<const double> importance, std::size_t minimum, std::size_t maximum, double target) {
    if(minimum>maximum || maximum>importance.size() || !std::isfinite(target) || target<0 || target>1)
        throw std::invalid_argument("invalid retention bounds");
    double total=0;
    for(double x:importance){if(!std::isfinite(x)||x<0)throw std::invalid_argument("invalid expert importance");total+=x;}
    if(!std::isfinite(total)||total<=0)throw std::invalid_argument("invalid total importance");
    std::vector<std::size_t> order(importance.size());
    std::iota(order.begin(),order.end(),0);
    std::stable_sort(order.begin(),order.end(),[&](auto a,auto b){return importance[a]>importance[b];});
    RetentionPlan r; double sum=0;
    for(auto i:order){
        if(r.experts.size()==maximum)break;
        if(r.experts.size()>=minimum && sum/total>=target)break;
        r.experts.push_back(i);sum+=importance[i];
    }
    r.retainedMass=std::min(1.0,sum/total);r.targetMet=r.retainedMass>=target;
    std::sort(r.experts.begin(),r.experts.end());return r;
}
}
