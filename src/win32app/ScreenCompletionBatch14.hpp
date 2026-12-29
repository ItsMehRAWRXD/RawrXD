#pragma once
#include <cstdint>
#include <cstddef>
#include <span>
#include <vector>
#include <optional>
#include <mutex>
#include <stop_token>
#include <utility>
#include <cmath>
namespace RawrXD::IDE::ScreenCompletion {
// N131: explicit session lifecycle.
enum class Phase {Idle,Running,Stopping,Stopped,Failed};
struct Frame {
 uint64_t session=0,sequence=0;
 size_t width=0,height=0,stride=0;
 std::vector<uint8_t> bgra;
};
// N132-N133: owned BGRA frame and checked geometry.
inline bool valid(const Frame& f,size_t budget){
 return f.session&&f.sequence&&f.width&&f.height&&f.width<=SIZE_MAX/4&&
 f.stride>=f.width*4&&f.height<=budget/f.stride&&
 f.bgra.size()==f.height*f.stride;
}
// N134: bounded nearest-neighbor RGB conversion into caller storage.
inline bool resizeRGB(const Frame& f,size_t budget,size_t w,size_t h,std::span<uint8_t> out){
 if(!valid(f,budget)||!w||!h||w>SIZE_MAX/3||h>out.size()/(w*3)||
 out.size()!=w*h*3||out.size()>budget)return false;
 if(w>f.width||h>f.height)return false;
 for(size_t y=0;y<h;++y)for(size_t x=0;x<w;++x){
 size_t sy=size_t((long double)y*f.height/h),sx=size_t((long double)x*f.width/w);
 if(sy>=f.height||sx>=f.width)return false;
 auto i=sy*f.stride+sx*4,j=(y*w+x)*3;
 out[j]=f.bgra[i+2];out[j+1]=f.bgra[i+1];out[j+2]=f.bgra[i];
 }return true;
}
// N135: vision result tied to captured frame; inference supplied by canonical owner.
struct VisionResult {uint64_t session=0,sequence=0;bool completed=false;};
inline bool matches(const Frame& f,const VisionResult& v){
 return v.completed&&v.session==f.session&&v.sequence==f.sequence;
}
// N136: normalized display coordinates, including negative desktop origins.
struct Display {int32_t left=0,top=0;uint32_t width=0,height=0;};
struct Point {int32_t x=0,y=0;};
inline std::optional<Point> map(Display d,double x,double y){
 if(!d.width||!d.height||!std::isfinite(x)||!std::isfinite(y)||x<0||x>=1||y<0||y>=1)return {};
 int64_t px=int64_t(d.left)+int64_t(x*d.width),py=int64_t(d.top)+int64_t(y*d.height);
 if(px<INT32_MIN||px>INT32_MAX||py<INT32_MIN||py>INT32_MAX)return {};
 return Point{int32_t(px),int32_t(py)};
}
// N137: one-shot approval bound to exact frame and point.
// Actual input dispatch and foreground-window checks remain canonical.
struct Approval {uint64_t session=0,sequence=0;Point point;bool approved=false;};
inline bool consume(Approval& a,const Frame& f,Point p){
 if(!a.approved||a.session!=f.session||a.sequence!=f.sequence||
 a.point.x!=p.x||a.point.y!=p.y)return false;
 a.approved=false;return true;
}
// N138-N139: bounded latest-frame mailbox and cooperative session cancellation.
// One consumer; taken frames remain consumer-owned until retired.
class Session {
 std::mutex m_;Phase phase_=Phase::Idle;uint64_t generation_=0,last_=0;
 size_t budget_;std::optional<Frame> pending_;std::stop_source stop_;
public:
 explicit Session(size_t budget):budget_(budget){}
 bool start(){
 std::lock_guard lock(m_);
 if(phase_==Phase::Running||phase_==Phase::Stopping||generation_==UINT64_MAX)return false;
 ++generation_;last_=0;pending_.reset();stop_=std::stop_source{};phase_=Phase::Running;return true;
 }
 uint64_t generation(){std::lock_guard lock(m_);return generation_;}
 std::stop_token token(){std::lock_guard lock(m_);return stop_.get_token();}
 bool submit(Frame f){
 std::lock_guard lock(m_);
 if(phase_!=Phase::Running||f.session!=generation_||f.sequence<=last_||!valid(f,budget_))return false;
 last_=f.sequence;pending_=std::move(f);return true;
 }
 std::optional<Frame> take(){
 std::lock_guard lock(m_);if(phase_!=Phase::Running)return {};
 auto f=std::move(pending_);pending_.reset();return f;
 }
 bool stop(){
 std::optional<std::stop_source> signal;
 {std::lock_guard lock(m_);if(phase_!=Phase::Running)return false;
 phase_=Phase::Stopping;pending_.reset();signal=stop_;}
 signal->request_stop();return true;
 }
 // Called only after backend workers and frame leases retire.
 bool retired(uint64_t generation,bool success){
 std::lock_guard lock(m_);if(generation!=generation_||phase_!=Phase::Stopping)return false;
 phase_=success?Phase::Stopped:Phase::Failed;return true;
 }
};
// N140: independently measured session acceptance.
struct Evidence {bool capture=false,vision=false,coordinates=false,approvedAction=false,
 deniedActionBlocked=false,cancelled=false,retired=false;uint64_t staleActions=0;};
inline bool accepted(const Evidence& e){
 return e.capture&&e.vision&&e.coordinates&&e.approvedAction&&e.deniedActionBlocked&&
 e.cancelled&&e.retired&&!e.staleActions;
}
}
