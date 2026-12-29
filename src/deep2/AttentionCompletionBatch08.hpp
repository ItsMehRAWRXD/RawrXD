#pragma once
// Independent CPU reference, not a replacement for canonical Vulkan attention.
#include <algorithm>
#include <cmath>
#include <cstddef>
#include <limits>
#include <span>
#include <vector>
#include <utility>
namespace Deep2::AttentionCompletion {
// N071 stable softmax; rejects nonfinite scores.
inline bool softmax(std::span<double> x){
 if(x.empty())return false;
 for(auto v:x)if(!std::isfinite(v))return false;
 double m=*std::max_element(x.begin(),x.end()),s=0;
 for(auto& v:x){v=std::exp(v-m);s+=v;}
 if(!(s>0)||!std::isfinite(s))return false;
 for(auto& v:x)v/=s;
 return true;
}
// N072 scaled dot product.
inline bool score(std::span<const float> q,std::span<const float> k,double& out){
 if(q.empty()||q.size()!=k.size())return false;
 out=0;for(size_t i=0;i<q.size();++i)out+=double(q[i])*k[i];
 out/=std::sqrt(double(q.size()));return std::isfinite(out);
}
// N073 grouped-query head mapping.
inline bool kvHead(size_t h,size_t qHeads,size_t kvHeads,size_t& out){
 if(!kvHeads||!qHeads||qHeads%kvHeads||h>=qHeads)return false;
 out=h/(qHeads/kvHeads);return true;
}
// N074 adjacent-pair RoPE; architecture-specific angles supplied by caller.
inline bool rotate(std::span<float> x,std::span<const double> angles){
 if(x.size()%2||angles.size()!=x.size()/2)return false;
 for(size_t i=0;i<angles.size();++i){
 if(!std::isfinite(angles[i])||!std::isfinite(x[2*i])||!std::isfinite(x[2*i+1]))return false;
 }
 for(size_t i=0;i<angles.size();++i){
 double a=x[2*i],b=x[2*i+1],c=std::cos(angles[i]),s=std::sin(angles[i]);
 x[2*i]=float(a*c-b*s);x[2*i+1]=float(a*s+b*c);
 if(!std::isfinite(x[2*i])||!std::isfinite(x[2*i+1]))return false;
 }return true;
}
// N075-N076 fixed-capacity KV storage with explicit byte admission.
// Token-major layout, one contiguous row per token.
class Cache {
 size_t width_=0,capacity_=0,count_=0;
 std::vector<float> keys_,values_;
public:
 bool init(size_t width,size_t capacity,size_t budget){
 if(!width||!capacity||capacity>budget/sizeof(float)/2/width)return false;
 try{
 std::vector<float> k(width*capacity),v(width*capacity);
 keys_.swap(k);values_.swap(v);
 }catch(...){return false;}
 width_=width;capacity_=capacity;count_=0;return true;
 }
 bool append(std::span<const float> k,std::span<const float> v){
 if(count_>=capacity_||k.size()!=width_||v.size()!=width_)return false;
 for(float x:k)if(!std::isfinite(x))return false;
 for(float x:v)if(!std::isfinite(x))return false;
 std::copy(k.begin(),k.end(),keys_.begin()+count_*width_);
 std::copy(v.begin(),v.end(),values_.begin()+count_*width_);
 ++count_;return true;
 }
 size_t size()const{return count_;}
 size_t width()const{return width_;}
 std::span<const float> key(size_t i)const{
 if(i>=count_)return {};return std::span<const float>(keys_).subspan(i*width_,width_);
 }
 std::span<const float> value(size_t i)const{
 if(i>=count_)return {};return std::span<const float>(values_).subspan(i*width_,width_);
 }
 bool truncate(size_t n){if(n>count_)return false;count_=n;return true;}
};
// N077-N078 causal and sliding-window attention over one KV head.
// Scratch and output must not overlap query or cache storage.
inline bool attend(const Cache& cache,std::span<const float> query,size_t position,
 size_t window,std::span<double> scratch,std::span<float> output){
 if(position>=cache.size()||query.size()!=cache.width()||output.size()!=query.size())return false;
 size_t end=position+1,begin=window&&window<end?end-window:0,n=end-begin;
 if(scratch.size()<n)return false;
 auto weights=scratch.first(n);
 for(size_t i=0;i<n;++i)if(!score(query,cache.key(begin+i),weights[i]))return false;
 if(!softmax(weights))return false;
 for(size_t j=0;j<output.size();++j){
 double sum=0;for(size_t i=0;i<n;++i)sum+=weights[i]*cache.value(begin+i)[j];
 output[j]=float(sum);if(!std::isfinite(output[j]))return false;
 }return true;
}
// N079 rollback guard for append-only CPU KV transactions.
// Exclusive access required; does not roll back GPU or recurrent SSM state.
class AppendTransaction {
 Cache& cache_;size_t before_;bool committed_=false;
public:
 explicit AppendTransaction(Cache& c):cache_(c),before_(c.size()){}
 AppendTransaction(const AppendTransaction&)=delete;
 AppendTransaction& operator=(const AppendTransaction&)=delete;
 void commit(){committed_=true;}
 ~AppendTransaction(){if(!committed_)cache_.truncate(before_);}
};
// N080 numerical differential with explicit finite tolerances.
struct Difference {double maxAbs=0,rmse=0;bool valid=false;};
inline Difference compare(std::span<const float> a,std::span<const float> b){
 Difference d;if(a.empty()||a.size()!=b.size())return d;
 double sum=0;
 for(size_t i=0;i<a.size();++i){
 if(!std::isfinite(a[i])||!std::isfinite(b[i]))return d;
 double e=double(a[i])-b[i];d.maxAbs=std::max(d.maxAbs,std::abs(e));sum+=e*e;
 }
 d.rmse=std::sqrt(sum/double(a.size()));d.valid=std::isfinite(d.rmse);return d;
}
inline bool accepted(Difference d,double maxAbs,double rmse){
 return d.valid&&std::isfinite(maxAbs)&&std::isfinite(rmse)&&maxAbs>=0&&rmse>=0&&d.maxAbs<=maxAbs&&d.rmse<=rmse;
}
}
