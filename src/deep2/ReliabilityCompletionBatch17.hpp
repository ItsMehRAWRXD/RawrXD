#pragma once
#include <cstdint>
#include <mutex>
#include <optional>
#include <stop_token>
#include <map>
#include <string>
#include <chrono>
namespace RawrXD::ReliabilityCompletion {
// N161-N163: lifecycle with cooperative startup cancellation and idempotent stop.
enum class Phase {Idle,Starting,Ready,Stopping,Stopped,Failed};
class Lifecycle {
 std::mutex mutex_;Phase phase_=Phase::Idle;uint64_t generation_=0;
 std::stop_source stop_;
public:
 struct Ticket {uint64_t generation;std::stop_token stop;};
 std::optional<Ticket> start(){
 std::lock_guard lock(mutex_);
 if(phase_!=Phase::Idle&&phase_!=Phase::Stopped&&phase_!=Phase::Failed)return {};
 if(generation_==UINT64_MAX)return {};
 stop_=std::stop_source{};++generation_;phase_=Phase::Starting;
 return Ticket{generation_,stop_.get_token()};
 }
 bool ready(uint64_t g){
 std::lock_guard lock(mutex_);
 if(g!=generation_||phase_!=Phase::Starting)return false;
 phase_=Phase::Ready;return true;
 }
 bool stop(uint64_t g){
 std::optional<std::stop_source> signal;
 {std::lock_guard lock(mutex_);if(g!=generation_||!g)return false;
 if(phase_==Phase::Stopped||phase_==Phase::Failed)return true;
 if(phase_==Phase::Stopping)return true;
 if(phase_!=Phase::Starting&&phase_!=Phase::Ready)return false;
 phase_=Phase::Stopping;signal=stop_;}
 signal->request_stop();return true;
 }
 // Backend must confirm all workers and resources have retired.
 bool retired(uint64_t g,bool success){
 std::lock_guard lock(mutex_);
 if(g!=generation_||phase_!=Phase::Stopping)return false;
 phase_=success?Phase::Stopped:Phase::Failed;return true;
 }
 Phase phase(){std::lock_guard lock(mutex_);return phase_;}
};
// N164: resource accounting by unique lease identity.
class Ledger {
 std::mutex m_;std::map<uint64_t,uint64_t> live_;uint64_t budget_,used_=0,peak_=0;
public:
 explicit Ledger(uint64_t budget):budget_(budget){}
 bool acquire(uint64_t id,uint64_t bytes){
 std::lock_guard lock(m_);
 if(!id||!bytes||live_.count(id)||bytes>budget_-used_)return false;
 live_.emplace(id,bytes);used_+=bytes;if(used_>peak_)peak_=used_;return true;
 }
 bool retire(uint64_t id){
 std::lock_guard lock(m_);auto i=live_.find(id);if(i==live_.end())return false;
 used_-=i->second;live_.erase(i);return true;
 }
 struct Snapshot {uint64_t bytes,peak,leases;};
 Snapshot snapshot(){std::lock_guard lock(m_);return {used_,peak_,uint64_t(live_.size())};}
};
// N165: device recovery admission; actual recreation remains backend-owned.
struct DeviceState {uint64_t generation=0;bool healthy=false,retired=false;};
inline bool recover(DeviceState& d){
 if(d.healthy||!d.retired||d.generation==UINT64_MAX)return false;
 ++d.generation;d.retired=false;return true;
}
// N166: conservative artifact recovery decision, no destructive filesystem action.
enum class Recovery {Inspect,KeepPublished,ResumeRegistration,RemoveOwnedStaging};
struct Artifact {bool published=false,verified=false,registered=false,ownedStaging=false,writerRetired=false;};
inline Recovery decide(Artifact a){
 if(a.published)return !a.verified?Recovery::Inspect:
 a.registered?Recovery::KeepPublished:Recovery::ResumeRegistration;
 if(a.ownedStaging&&a.writerRetired)return Recovery::RemoveOwnedStaging;
 return Recovery::Inspect;
}
// N167: bounded exponential retry for explicitly transient failures.
class Retry {
 uint32_t remaining_;uint64_t delay_,cap_;
public:
 Retry(uint32_t attempts,uint64_t initialMs,uint64_t capMs):
 remaining_(attempts),delay_(initialMs<capMs?initialMs:capMs),cap_(capMs){}
 std::optional<uint64_t> next(bool transient,std::stop_token stop){
 if(!transient||stop.stop_requested()||!remaining_)return {};
 --remaining_;auto result=delay_;
 delay_=delay_>cap_/2?cap_:delay_*2;return result;
 }
};
// N168: structured receipt, caller supplies observed status and monotonic duration.
struct Receipt {uint64_t generation=0,elapsedMs=0;std::string stage,error;
 bool completed=false,cancelled=false;};
inline bool valid(const Receipt& r){
 return r.generation&&!r.stage.empty()&&!(r.completed&&r.cancelled)&&
 (r.completed?r.error.empty():r.cancelled||!r.error.empty());
}
// N169: endurance accounting; samples must be taken after quiescence.
struct Endurance {
 uint64_t cycles=0,failures=0,baselineBytes=0,maxRetainedBytes=0,liveLeases=0;
 bool observe(bool success,uint64_t retained,uint64_t leases){
 if(cycles==UINT64_MAX)return false;
 ++cycles;if(!success)++failures;
 if(retained>maxRetainedBytes)maxRetainedBytes=retained;
 liveLeases=leases;return true;
 }
};
// N170: reliability acceptance from measured runs.
inline bool accepted(const Endurance& e,uint64_t required,uint64_t allowance,
 bool earlyClose,bool deviceRecovery,bool artifactRecovery){
 return required&&e.cycles>=required&&!e.failures&&!e.liveLeases&&
 (e.maxRetainedBytes<=e.baselineBytes||e.maxRetainedBytes-e.baselineBytes<=allowance)&&
 earlyClose&&deviceRecovery&&artifactRecovery;
}
}
