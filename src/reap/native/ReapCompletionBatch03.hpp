#pragma once
// N021-N030: format-neutral quality and retention policy helpers.
// Canonical writer owns type geometry, encoding and publication.
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <span>
#include <vector>
namespace RawrXD::Reap::Completion {
// N021: explicit precision floor; caller supplies canonical bits/element.
inline bool precisionAllowed(double source, double target, double floor,
                             bool protectedTensor, bool authorized) {
    if (!std::isfinite(source) || !std::isfinite(target) ||
        !std::isfinite(floor) || source <= 0 || target <= 0 || floor < 0)
        return false;
    return target >= floor && (!protectedTensor || target >= source) &&
           (target == source || authorized);
}
// N022: compare complete physical costs, including record overhead.
inline bool profitable(uint64_t raw, uint64_t payload, uint64_t overhead) {
    return payload < raw && overhead < raw - payload;
}
// N023: calibrated expert group; all dependent tensors must share the group.
struct ExpertGroup {
    uint32_t id;
    uint64_t bytes;
    double mass;
    bool required;
};
// N024: deterministic budgeted retention, not an optimal knapsack solver.
struct Retention {
    std::vector<uint32_t> ids;
    uint64_t bytes = 0;
    double retainedMass = 0;
    bool valid = false;
};
inline Retention retain(std::span<const ExpertGroup> groups,
                        uint64_t budget, double minimumMassFraction) {
    Retention r;
    if (groups.empty() || !std::isfinite(minimumMassFraction) ||
        minimumMassFraction < 0 || minimumMassFraction > 1) return r;
    std::vector<ExpertGroup> sorted(groups.begin(),groups.end());
    std::sort(sorted.begin(),sorted.end(),[](auto a,auto b){return a.id<b.id;});
    double total=0;
    for(size_t i=0;i<sorted.size();++i) {
        auto g=sorted[i];
        if(!g.bytes || !std::isfinite(g.mass) || g.mass<0 ||
           (i && sorted[i-1].id==g.id)) return r;
        total+=g.mass;
    }
    if(!std::isfinite(total) || total<=0) return r;
    std::sort(sorted.begin(),sorted.end(),[](auto a,auto b){
        if(a.required!=b.required) return a.required>b.required;
        auto x=a.mass/double(a.bytes), y=b.mass/double(b.bytes);
        return x==y ? a.id<b.id : x>y;
    });
    for(auto g:sorted) {
        if(g.bytes>budget-r.bytes) {if(g.required)return {};continue;}
        r.bytes+=g.bytes; r.retainedMass+=g.mass; r.ids.push_back(g.id);
    }
    r.valid=!r.ids.empty() && r.retainedMass/total>=minimumMassFraction;
    return r;
}
// N025: stable log-sum-exp for independent logits.
inline double logSumExp(std::span<const float> logits) {
    if(logits.empty()) return std::numeric_limits<double>::quiet_NaN();
    for(float x:logits) if(!std::isfinite(x))
        return std::numeric_limits<double>::quiet_NaN();
    double m=*std::max_element(logits.begin(),logits.end()), sum=0;
    for(float x:logits) sum+=std::exp(double(x)-m);
    return m+std::log(sum);
}
// N026: per-position KL and target NLL, same tokenizer and vocabulary required.
struct QualityPosition {double kl=0, referenceNll=0, candidateNll=0; bool valid=false;};
inline QualityPosition compareQuality(std::span<const float> a,
                                      std::span<const float> b,size_t target) {
    QualityPosition r;
    if(a.size()!=b.size() || target>=a.size()) return r;
    double za=logSumExp(a),zb=logSumExp(b);
    if(!std::isfinite(za)||!std::isfinite(zb))return r;
    for(size_t i=0;i<a.size();++i) {
        double p=double(a[i])-za,q=double(b[i])-zb;
        r.kl+=std::exp(p)*(p-q);
    }
    r.kl=std::max(0.0,r.kl);
    r.referenceNll=za-a[target];r.candidateNll=zb-b[target];
    r.valid=std::isfinite(r.kl)&&std::isfinite(r.referenceNll)&&std::isfinite(r.candidateNll);
    return r;
}
// N027: aggregate paired positions; invalid observations poison the run.
struct QualityRun {
    uint64_t count=0; double kl=0,deltaNll=0; bool invalid=false;
    void add(QualityPosition p) {
        if(!p.valid || count==UINT64_MAX){invalid=true;return;}
        ++count;kl+=p.kl;deltaNll+=p.candidateNll-p.referenceNll;
        if(!std::isfinite(kl)||!std::isfinite(deltaNll))invalid=true;
    }
};
// N028: repeated suffix detection; diagnostic, not semantic proof.
inline bool repeatedSuffix(std::span<const uint32_t> tokens,size_t period,size_t repeats) {
    if(!period||repeats<2||repeats>tokens.size()/period)return false;
    size_t start=tokens.size()-period*repeats;
    for(size_t i=start+period;i<tokens.size();++i)
        if(tokens[i]!=tokens[i-period])return false;
    return true;
}
// N029: caller-defined quality limits, no universal threshold implied.
struct QualityLimits {uint64_t positions;double meanKL,maxPerplexityRatio;};
inline bool qualityPass(const QualityRun& r,QualityLimits l) {
    return !r.invalid && r.count && l.positions && r.count>=l.positions &&
        std::isfinite(l.meanKL)&&l.meanKL>=0 &&
        std::isfinite(l.maxPerplexityRatio)&&l.maxPerplexityRatio>0 &&
        r.kl/double(r.count)<=l.meanKL &&
        r.deltaNll/double(r.count)<=std::log(l.maxPerplexityRatio);
}
// N030: publication policy separates exact reconstruction from lossy quality.
inline bool transformationAccepted(bool exactMode,bool independentByteParity,
                                   bool authorizedLoss,bool qualityVerified,
                                   bool degenerationDetected,bool artifactVerified) {
    return artifactVerified && (exactMode ? independentByteParity :
        authorizedLoss && qualityVerified && !degenerationDetected);
}
}
