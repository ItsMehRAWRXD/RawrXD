#pragma once
// Independent CPU reference kernels. Canonical architecture adapters supply layout.
#include <algorithm>
#include <cmath>
#include <cstddef>
#include <span>
#include <vector>
#include <numeric>
#include <limits>
namespace Deep2::HybridCompletion {
// N081: depthwise causal convolution, oldest-to-newest kernel order.
inline bool causalConv(std::span<const float> history,std::span<const float> weights,
 std::span<const float> bias,std::span<float> output,size_t channels,size_t taps){
 if(!channels||!taps||history.size()/channels!=taps||history.size()%channels||
 weights.size()!=history.size()||output.size()!=channels||
 (!bias.empty()&&bias.size()!=channels))return false;
 for(size_t c=0;c<channels;++c){
 double s=bias.empty()?0:bias[c];
 for(size_t t=0;t<taps;++t)s+=double(history[t*channels+c])*weights[c*taps+t];
 output[c]=float(s);if(!std::isfinite(output[c]))return false;
 }return true;
}
// N082: caller-owned persistent history, zero-initialized by caller.
// Input must not alias history.
inline bool advanceHistory(std::span<float> history,std::span<const float> input){
 if(input.empty()||history.size()<input.size()||history.size()%input.size())return false;
 for(float v:input)if(!std::isfinite(v))return false;
 std::move(history.begin()+input.size(),history.end(),history.begin());
 std::copy(input.begin(),input.end(),history.end()-input.size());return true;
}
// N083: stable softplus timestep.
inline double softplus(double x){return std::max(x,0.0)+std::log1p(std::exp(-std::abs(x)));}
// N084: one selective scan channel, diagonal A and Euler input term.
// State and next must be distinct; B,C are already architecture-selected.
inline bool scan(std::span<const float> state,std::span<const float> a,
 std::span<const float> b,std::span<const float> c,double dt,double x,double skip,
 std::span<float> next,float& output){
 if(state.empty()||a.size()!=state.size()||b.size()!=state.size()||
 c.size()!=state.size()||next.size()!=state.size()||
 !std::isfinite(dt)||dt<0||!std::isfinite(x)||!std::isfinite(skip))return false;
 double y=skip*x;
 for(size_t i=0;i<state.size();++i){
 if(!std::isfinite(a[i])||!std::isfinite(b[i])||!std::isfinite(c[i])||!std::isfinite(state[i]))return false;
 next[i]=float(std::exp(dt*a[i])*state[i]+dt*b[i]*x);
 if(!std::isfinite(next[i]))return false;
 y+=double(c[i])*next[i];
 }
 output=float(y);return std::isfinite(output);
}
// N085: request-owned double-buffer state, commit only after complete token.
class State {
 std::vector<float> current_,next_;bool pending_=false;
public:
 explicit State(size_t n):current_(n),next_(n){}
 std::span<const float> current()const{return current_;}
 std::span<float> begin(){if(pending_||current_.empty())return {};pending_=true;
 std::fill(next_.begin(),next_.end(),std::numeric_limits<float>::quiet_NaN());return next_;}
 bool commit(){if(!pending_)return false;for(float v:next_)if(!std::isfinite(v))return false;
 current_.swap(next_);pending_=false;return true;}
 void abort(){pending_=false;}
};
// N086-N087: deterministic top-k, lowest index wins ties.
// Caller provides index scratch for all experts.
inline bool topK(std::span<const float> logits,size_t k,std::span<size_t> indices){
 if(!k||k>logits.size()||indices.size()!=logits.size())return false;
 for(float v:logits)if(!std::isfinite(v))return false;
 std::iota(indices.begin(),indices.end(),size_t(0));
 std::partial_sort(indices.begin(),indices.begin()+k,indices.end(),[&](size_t a,size_t b){
 return logits[a]==logits[b]?a<b:logits[a]>logits[b];});return true;
}
// N088: selected-expert softmax (not full-router softmax).
inline bool normalize(std::span<const float> logits,std::span<const size_t> selected,
 std::span<double> weights){
 if(selected.empty()||selected.size()!=weights.size())return false;
 double m=-std::numeric_limits<double>::infinity();
 for(size_t i=0;i<selected.size();++i){
 auto id=selected[i];if(id>=logits.size()||!std::isfinite(logits[id]))return false;
 for(size_t j=0;j<i;++j)if(selected[j]==id)return false;
 m=std::max(m,double(logits[id]));
 }
 double sum=0;for(size_t i=0;i<selected.size();++i){weights[i]=std::exp(double(logits[selected[i]])-m);sum+=weights[i];}
 if(!std::isfinite(sum)||sum<=0)return false;
 for(auto& w:weights)w/=sum;return true;
}
// N089: streaming weighted expert accumulation, one output at a time.
inline bool accumulate(std::span<double> total,std::span<const float> expert,double weight){
 if(total.empty()||total.size()!=expert.size()||!std::isfinite(weight)||weight<0)return false;
 for(size_t i=0;i<total.size();++i)if(!std::isfinite(total[i]+weight*expert[i]))return false;
 for(size_t i=0;i<total.size();++i)total[i]+=weight*expert[i];return true;
}
// N090: paired hybrid-state/output differential.
inline bool parity(std::span<const float> reference,std::span<const float> candidate,double absTol,double relTol){
 if(reference.empty()||reference.size()!=candidate.size()||!std::isfinite(absTol)||
 !std::isfinite(relTol)||absTol<0||relTol<0)return false;
 for(size_t i=0;i<reference.size();++i){
 double a=reference[i],b=candidate[i];
 if(!std::isfinite(a)||!std::isfinite(b)||std::abs(a-b)>absTol+relTol*std::abs(a))return false;
 }return true;
}
}
