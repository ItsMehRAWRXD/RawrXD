#pragma once
#include <algorithm>
#include <cstdint>
#include <cstddef>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <stop_token>
#include <vector>
namespace Deep2::ConcurrentCompletion {
// N101: backend-provided capability snapshot.
struct Device {uint64_t id=0,generation=0,budget=0;bool healthy=false;};
struct Layer {uint64_t bytes=0;};
struct Placement {size_t layer=0;uint64_t device=0,generation=0;};
// N102-N103: deterministic contiguous layer placement with checked budgets.
// Budgets must already exclude KV, staging and other reservations.
inline std::optional<std::vector<Placement>> place(std::span<const Device> devices,
 std::span<const Layer> layers){
 if(devices.empty()||layers.empty())return {};
 for(size_t i=0;i<devices.size();++i)for(size_t j=0;j<i;++j)
 if(devices[i].id==devices[j].id)return {};
 std::vector<Placement> out;size_t d=0;uint64_t used=0;
 for(size_t i=0;i<layers.size();++i){
 auto n=layers[i].bytes;if(!n)return {};
 while(d<devices.size()&&(!devices[d].healthy||n>devices[d].budget-used)){++d;used=0;}
 if(d==devices.size())return {};
 out.push_back({i,devices[d].id,devices[d].generation});used+=n;
 }return out;
}
// N104: immutable weight identity, scoped to device incarnation.
struct WeightKey {
 uint64_t model=0,tensor=0,device=0,generation=0;
 auto operator<=>(const WeightKey&)const=default;
};
class SharedWeights {
 struct Entry{uint64_t bytes,refs;};
 std::mutex m_;std::map<WeightKey,Entry> entries_;uint64_t budget_,used_=0;
public:
 explicit SharedWeights(uint64_t budget):budget_(budget){}
 bool acquire(WeightKey k,uint64_t bytes){
 std::lock_guard lock(m_);if(!bytes)return false;
 auto i=entries_.find(k);
 if(i!=entries_.end()){if(i->second.bytes!=bytes||i->second.refs==UINT64_MAX)return false;
 ++i->second.refs;return true;}
 if(bytes>budget_-used_)return false;
 entries_.emplace(k,Entry{bytes,1});used_+=bytes;return true;
 }
 // Call only after the actual consumer's GPU completion.
 bool release(WeightKey k){
 std::lock_guard lock(m_);auto i=entries_.find(k);if(i==entries_.end())return false;
 if(!--i->second.refs){used_-=i->second.bytes;entries_.erase(i);}return true;
 }
};
// N105: unique request-owned KV identity.
struct Request {uint64_t id=0,kv=0,bytes=0,device=0,generation=0;};
struct Work {Request request;std::stop_token stop;};
// N106-N109: bounded FIFO admission, cooperative cancellation and quarantine.
// Running requests retain reservations until backend-confirmed finish.
class Scheduler {
 struct Entry {Request r;std::stop_source stop;bool running=false;};
 std::mutex m_;std::map<uint64_t,Entry> live_;std::deque<uint64_t> queue_;
 std::map<uint64_t,Device> devices_;std::map<uint64_t,uint64_t> used_;
 size_t limit_;
public:
 explicit Scheduler(size_t limit):limit_(limit){}
 bool addDevice(Device d){
 std::lock_guard lock(m_);return devices_.emplace(d.id,d).second;
 }
 bool admit(Request r){
 std::lock_guard lock(m_);auto d=devices_.find(r.device);
 if(!r.id||!r.kv||!r.bytes||live_.size()>=limit_||live_.count(r.id)||
 d==devices_.end()||!d->second.healthy||d->second.generation!=r.generation||
 r.bytes>d->second.budget-used_[r.device])return false;
 for(auto& p:live_)if(p.second.r.kv==r.kv)return false;
 live_.emplace(r.id,Entry{r,{},false});
 try{queue_.push_back(r.id);}catch(...){live_.erase(r.id);throw;}
 used_[r.device]+=r.bytes;return true;
 }
 std::optional<Work> next(){
 std::lock_guard lock(m_);
 while(!queue_.empty()){
 auto id=queue_.front();queue_.pop_front();auto i=live_.find(id);
 if(i==live_.end()||i->second.running)continue;
 i->second.running=true;return Work{i->second.r,i->second.stop.get_token()};
 }return {};
 }
 bool finish(uint64_t id){
 std::lock_guard lock(m_);auto i=live_.find(id);
 if(i==live_.end()||!i->second.running)return false;
 used_[i->second.r.device]-=i->second.r.bytes;live_.erase(i);return true;
 }
 bool cancel(uint64_t id){
 std::optional<std::stop_source> signal;
 {std::lock_guard lock(m_);auto i=live_.find(id);if(i==live_.end())return false;
 if(i->second.running)signal=i->second.stop;
 else{used_[i->second.r.device]-=i->second.r.bytes;live_.erase(i);
 queue_.erase(std::remove(queue_.begin(),queue_.end(),id),queue_.end());}}
 if(signal)signal->request_stop();return true;
 }
 bool quarantine(uint64_t device){
 std::vector<std::stop_source> signals;
 {std::lock_guard lock(m_);auto d=devices_.find(device);if(d==devices_.end())return false;
 signals.reserve(live_.size());d->second.healthy=false;
 for(auto i=live_.begin();i!=live_.end();){
 if(i->second.r.device!=device){++i;continue;}
 if(i->second.running){signals.push_back(i->second.stop);++i;}
 else{auto id=i->first;used_[device]-=i->second.r.bytes;i=live_.erase(i);
 queue_.erase(std::remove(queue_.begin(),queue_.end(),id),queue_.end());}
 }}
 for(auto& s:signals)s.request_stop();return true;
 }
};
// N110: measured concurrent acceptance.
struct Evidence{size_t expected=0,completed=0,peakConcurrent=0;
 bool independentKV=false,sharedWeights=false,parity=false,cleanRetirement=false;
 uint64_t unexpectedFallback=0,deviceLoss=0;};
inline bool accepted(const Evidence& e){
 return e.expected&&e.completed==e.expected&&e.peakConcurrent==e.expected&&
 e.independentKV&&e.sharedWeights&&e.parity&&e.cleanRetirement&&
 !e.unexpectedFallback&&!e.deviceLoss;
}
}
