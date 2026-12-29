#pragma once
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstddef>
#include <span>
#include <vector>
#include <optional>
#include <limits>
namespace Deep2::InferenceCompletion {
// N091: topological order; dependencies are node indices.
struct Node {std::vector<size_t> deps;uint64_t device=0;bool boundary=false;};
inline std::optional<std::vector<size_t>> order(std::span<const Node> nodes){
 std::vector<size_t> degree(nodes.size()),out;
 std::vector<std::vector<size_t>> edges(nodes.size());
 for(size_t i=0;i<nodes.size();++i)for(auto d:nodes[i].deps){
 if(d>=nodes.size()||d==i)return {};edges[d].push_back(i);++degree[i];}
 for(size_t i=0;i<nodes.size();++i)if(!degree[i])out.push_back(i);
 for(size_t i=0;i<out.size();++i)for(auto d:edges[out[i]])if(!--degree[d])out.push_back(d);
 if(out.size()!=nodes.size())return {};return out;
}
// N092: overlapping allocation ranges with at least one writer.
struct Access {uint64_t allocation,offset,bytes;bool write;};
inline bool valid(Access a){return a.allocation&&a.bytes&&a.bytes<=UINT64_MAX-a.offset;}
inline bool hazard(Access a,Access b){
 return valid(a)&&valid(b)&&a.allocation==b.allocation&&(a.write||b.write)&&
 a.offset<b.offset+b.bytes&&b.offset<a.offset+a.bytes;
}
// N093: contiguous same-device submission groups; barriers remain backend-owned.
struct Group {size_t begin,end;uint64_t device;};
inline std::optional<std::vector<Group>> groups(std::span<const Node> nodes,std::span<const size_t> sorted){
 if(sorted.size()!=nodes.size())return {};
 std::vector<bool> seen(nodes.size());std::vector<Group> out;
 for(size_t i=0;i<sorted.size();++i){
 auto id=sorted[i];if(id>=nodes.size()||seen[id])return {};
 for(auto d:nodes[id].deps)if(d>=nodes.size()||!seen[d])return {};
 seen[id]=true;auto& n=nodes[id];
 if(out.empty()||n.boundary||nodes[sorted[i-1]].boundary||out.back().device!=n.device)
 out.push_back({i,i+1,n.device});else out.back().end=i+1;
 }return out;
}
// N094: aligned activation arena placement; no aliasing or lifetime reuse.
inline std::optional<uint64_t> place(uint64_t& cursor,uint64_t bytes,uint64_t alignment,uint64_t budget){
 if(!bytes||!alignment||cursor>budget)return {};
 auto rem=cursor%alignment,pad=rem?alignment-rem:0;
 if(pad>budget-cursor||bytes>budget-cursor-pad)return {};
 auto start=cursor+pad;cursor=start+bytes;return start;
}
// N095: fused head evidence, actual backend counters required.
struct HeadEvidence {uint64_t rows=0,deviceRows=0,hostLogitBytes=0;bool completed=false,parity=false;};
inline bool fused(const HeadEvidence& e){return e.rows&&e.rows==e.deviceRows&&!e.hostLogitBytes&&e.completed&&e.parity;}
// N096: deterministic finite argmax, lowest index on ties.
inline std::optional<size_t> argmax(std::span<const float> x){
 if(x.empty())return {};size_t best=0;
 for(size_t i=0;i<x.size();++i){if(!std::isfinite(x[i]))return {};if(x[i]>x[best])best=i;}return best;
}
// N097: categorical sampling with caller-supplied uniform draw in [0,1).
inline std::optional<size_t> sample(std::span<const float> x,double temperature,double u){
 auto best=argmax(x);if(!best||!std::isfinite(temperature)||temperature<0||!std::isfinite(u)||u<0||u>=1)return {};
 if(temperature==0)return best;
 double m=x[*best],sum=0;for(float v:x)sum+=std::exp((double(v)-m)/temperature);
 double target=u*sum,acc=0;size_t last=*best;
 for(size_t i=0;i<x.size();++i){double w=std::exp((double(x[i])-m)/temperature);
 if(w>0)last=i;acc+=w;if(target<acc)return i;}return last;
}
// N098: token transaction guard; rollback callback must be noexcept.
template<class Rollback> class TokenTransaction {
 Rollback rollback_;bool committed_=false;
public:
 explicit TokenTransaction(Rollback r):rollback_(r){}
 TokenTransaction(const TokenTransaction&)=delete;
 TokenTransaction& operator=(const TokenTransaction&)=delete;
 void commit() noexcept{committed_=true;}
 ~TokenTransaction() noexcept{if(!committed_)rollback_();}
};
// N099: separate prefill and decode throughput, wall-clock seconds.
struct Perf {uint64_t prompt=0,generated=0;double prefillSeconds=0,decodeSeconds=0;};
inline std::optional<double> rate(uint64_t tokens,double seconds){
 if(!tokens||!std::isfinite(seconds)||seconds<=0)return {};
 double r=double(tokens)/seconds;if(!std::isfinite(r))return {};return r;
}
// N100: production evidence, not a substitute for independent test execution.
struct Evidence {Perf perf;uint64_t gpuOps=0,cpuFallback=0,expectedTokens=0;
 bool independentParity=false,finite=true,completed=false,ownershipClean=false;};
inline bool accepted(const Evidence& e){
 return e.completed&&e.finite&&e.independentParity&&e.ownershipClean&&e.gpuOps&&
 !e.cpuFallback&&e.expectedTokens&&e.perf.generated==e.expectedTokens&&
 rate(e.perf.prompt,e.perf.prefillSeconds).has_value()&&rate(e.perf.generated,e.perf.decodeSeconds).has_value();
}
}
