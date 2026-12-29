#pragma once
// N051-N060: device ownership audit and zero-copy contracts.
// Existing Vulkan backend owns allocations, synchronization and dispatch.
#include <cstdint>
#include <map>
#include <tuple>
#include <mutex>
#include <span>
#include <vector>
#include <algorithm>
namespace Deep2::ReapSelf::Completion {
// N051: identity includes device generation and allocation incarnation.
struct LeaseKey {
 uint64_t device=0,generation=0,allocation=0,incarnation=0;
 auto tie() const {return std::tie(device,generation,allocation,incarnation);}
 bool operator<(const LeaseKey& b) const {return tie()<b.tie();}
 bool operator==(const LeaseKey& b) const {return tie()==b.tie();}
};
// N052: timeline values are comparable only within a single domain.
struct Timeline {
 uint64_t device=0,generation=0,domain=0,value=0;
 bool valid() const {return domain&&value;}
};
inline bool reached(Timeline completed,Timeline required) {
 return completed.valid()&&required.valid()&&completed.device==required.device&&
 completed.generation==required.generation&&completed.domain==required.domain&&
 completed.value>=required.value;
}
// N053: checked device slice.
struct Slice {LeaseKey key;uint64_t capacity=0,offset=0,bytes=0;};
inline bool validSlice(const Slice& s) {
 return s.key.allocation&&s.key.incarnation&&s.bytes&&s.offset<=s.capacity&&
 s.bytes<=s.capacity-s.offset;
}
// N054-N056: observer of producer, individual consumers and reclamation.
// Calls must reflect actual backend events, not predicted completions.
class LeaseLedger {
 struct Entry {Timeline producer;bool producerDone=false,released=false;
 std::map<uint64_t,Timeline> consumers;uint64_t lastConsumer=0;};
 std::mutex mutex_;
 std::map<LeaseKey,Entry> entries_;
public:
 bool acquire(LeaseKey k,Timeline p) {
  std::lock_guard lock(mutex_);
  if(!k.allocation||!k.incarnation||!p.valid()||p.device!=k.device||p.generation!=k.generation)return false;
  return entries_.emplace(k,Entry{p,false,false,{},0}).second;
 }
 bool producerComplete(LeaseKey k,Timeline done) {
  std::lock_guard lock(mutex_);auto i=entries_.find(k);
  if(i==entries_.end()||!reached(done,i->second.producer))return false;
  i->second.producerDone=true;return true;
 }
 bool consumerSubmit(LeaseKey k,uint64_t id,Timeline signal,Timeline waited) {
  std::lock_guard lock(mutex_);auto i=entries_.find(k);
  if(i==entries_.end()||i->second.released||!id||id<=i->second.lastConsumer||
     !signal.valid()||signal.device!=k.device||signal.generation!=k.generation||
     (!i->second.producerDone&&!reached(waited,i->second.producer)))return false;
  if(signal.domain==i->second.producer.domain&&signal.value<=i->second.producer.value)return false;
  if(!i->second.consumers.emplace(id,signal).second)return false;
  i->second.lastConsumer=id;return true;
 }
 bool consumerComplete(LeaseKey k,uint64_t id,Timeline done) {
  std::lock_guard lock(mutex_);auto i=entries_.find(k);
  if(i==entries_.end())return false;
  auto c=i->second.consumers.find(id);
  if(c==i->second.consumers.end()||!reached(done,c->second))return false;
  i->second.consumers.erase(c);return true;
 }
 bool release(LeaseKey k) {
  std::lock_guard lock(mutex_);auto i=entries_.find(k);
  if(i==entries_.end()||i->second.released)return false;
  i->second.released=true;return true;
 }
 bool reclaim(LeaseKey k) {
  std::lock_guard lock(mutex_);auto i=entries_.find(k);
  if(i==entries_.end()||!i->second.released||!i->second.producerDone||
     !i->second.consumers.empty())return false;
  entries_.erase(i);return true;
 }
 size_t outstanding() {std::lock_guard lock(mutex_);return entries_.size();}
};
// N057: validate actual descriptor binding, not intended binding.
inline bool sameBinding(const Slice& source,const Slice& bound) {
 return validSlice(source)&&validSlice(bound)&&source.key==bound.key&&
 source.capacity==bound.capacity&&source.offset==bound.offset&&source.bytes==bound.bytes;
}
// N058: budget accounting observer; canonical allocator enforces reservations.
class DeviceBudget {
 std::mutex mutex_;uint64_t limit_,used_=0,peak_=0;
 std::map<LeaseKey,uint64_t> reservations_;
public:
 explicit DeviceBudget(uint64_t limit):limit_(limit){}
 bool reserve(LeaseKey k,uint64_t bytes) {
  std::lock_guard lock(mutex_);
  if(!bytes||!k.allocation||!k.incarnation||bytes>limit_-used_||
     !reservations_.emplace(k,bytes).second)return false;
  used_+=bytes;peak_=std::max(peak_,used_);return true;
 }
 bool release(LeaseKey k) {
  std::lock_guard lock(mutex_);auto i=reservations_.find(k);
  if(i==reservations_.end())return false;
  used_-=i->second;reservations_.erase(i);return true;
 }
 uint64_t peak(){std::lock_guard lock(mutex_);return peak_;}
};
// N059: contiguous mixed-codec assembly on one device generation.
struct Extent {uint64_t logical=0;Slice slice;};
inline bool assembled(std::span<const Extent> extents,uint64_t begin,uint64_t bytes,
                      uint64_t device,uint64_t generation) {
 if(!bytes||bytes>UINT64_MAX-begin)return false;
 uint64_t next=begin,end=begin+bytes;
 for(const auto& e:extents){
  if(!validSlice(e.slice)||e.logical!=next||e.slice.bytes>end-next||
     e.slice.key.device!=device||e.slice.key.generation!=generation)return false;
  next+=e.slice.bytes;
 }
 return next==end;
}
// N060: evidence for direct quantized consumption.
struct ZeroCopyEvidence {
 Slice source,bound;
 uint64_t weightReadback=0,weightReupload=0,weightCopy=0;
 bool submitted=false,completed=false,dependencyVerified=false,numericalParity=false,cpuFallback=false;
};
inline bool zeroCopyAccepted(const ZeroCopyEvidence& e) {
 return sameBinding(e.source,e.bound)&&e.submitted&&e.completed&&e.dependencyVerified&&
 e.numericalParity&&!e.cpuFallback&&!e.weightReadback&&!e.weightReupload&&!e.weightCopy;
}
}
