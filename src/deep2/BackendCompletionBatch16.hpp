#pragma once
#include <cstdint>
#include <cstddef>
#include <cmath>
#include <span>
#include <optional>
#include <limits>
#if defined(_MSC_VER) && (defined(_M_X64)||defined(_M_IX86))
#include <intrin.h>
#endif
namespace Deep2::BackendCompletion {
// N151: OS-enabled x86 vector capabilities, conservative elsewhere.
struct Cpu {bool sse2=false,avx=false,avx2=false,fma=false;};
inline Cpu detect(){
 Cpu c;
#if defined(_MSC_VER) && (defined(_M_X64)||defined(_M_IX86))
 int r[4]{};__cpuid(r,0);int max=r[0];
 if(max>=1){__cpuid(r,1);auto ecx=uint32_t(r[2]);
 c.sse2=(uint32_t(r[3])&(1u<<26))!=0;
 if((ecx&(1u<<27))&&(ecx&(1u<<28)))c.avx=(_xgetbv(0)&6)==6;
 c.fma=c.avx&&(ecx&(1u<<12));}
 if(max>=7&&c.avx){__cpuidex(r,7,0);c.avx2=(uint32_t(r[1])&(1u<<5))!=0;}
#endif
 return c;
}
// N152: choose only an installed and OS-supported kernel.
enum class Isa {Scalar,SSE2,AVX2};
inline Isa select(Cpu c,bool sseInstalled,bool avxInstalled){
 if(c.avx&&c.avx2&&avxInstalled)return Isa::AVX2;
 if(c.sse2&&sseInstalled)return Isa::SSE2;return Isa::Scalar;
}
// N153: Windows x64 ABI-compatible function pointer contract.
// No assembly symbol is declared or required until a real kernel is bound.
using DotKernel=void(*)(const float*,const float*,size_t,double*);
// N154: scalar reference vector dot.
inline bool dot(std::span<const float> a,std::span<const float> b,double& out){
 if(a.empty()||a.size()!=b.size())return false;
 double sum=0;for(size_t i=0;i<a.size();++i){
 if(!std::isfinite(a[i])||!std::isfinite(b[i]))return false;
 sum+=double(a[i])*b[i];}
 if(!std::isfinite(sum))return false;out=sum;return true;
}
// N155: alignment and nonoverlap checks for native dispatch.
inline bool aligned(const void* p,size_t alignment){
 return p&&alignment&&!(alignment&(alignment-1))&&reinterpret_cast<uintptr_t>(p)%alignment==0;
}
inline bool disjoint(const void* a,size_t an,const void* b,size_t bn){
 if(!a||!b||!an||!bn)return false;
 auto x=reinterpret_cast<uintptr_t>(a),y=reinterpret_cast<uintptr_t>(b);
 if(an>UINTPTR_MAX-x||bn>UINTPTR_MAX-y)return false;
 return x+an<=y||y+bn<=x;
}
// N156: signed int8 dot with checked accumulator range and explicit scales.
inline bool quantDot(std::span<const int8_t> a,std::span<const int8_t> b,double sa,double sb,double& out){
 if(a.empty()||a.size()!=b.size()||a.size()>uint64_t(INT64_MAX)/16384||
 !std::isfinite(sa)||!std::isfinite(sb))return false;
 int64_t sum=0;for(size_t i=0;i<a.size();++i)sum+=int64_t(a[i])*b[i];
 double v=double(sum)*sa*sb;if(!std::isfinite(v))return false;out=v;return true;
}
// N157-N158: backend capabilities supplied by real device enumeration.
enum class Kind {CPU,Vulkan,NativeGPU};
struct Device {Kind kind;uint32_t vendor;uint64_t id,availableBytes;bool healthy,quantKernel;};
inline std::optional<Device> choose(std::span<const Device> devices,uint64_t bytes,bool gpuRequired){
 if(!bytes)return {};
 std::optional<Device> best;
 for(auto d:devices){
 if(!d.healthy||!d.quantKernel||d.availableBytes<bytes||(gpuRequired&&d.kind==Kind::CPU))continue;
 if(!best||(best->kind==Kind::CPU&&d.kind!=Kind::CPU)||
 ((best->kind==Kind::CPU)==(d.kind==Kind::CPU)&&d.availableBytes>best->availableBytes))best=d;
 }return best;
}
inline bool amd(Device d){return d.vendor==0x1002;}
inline bool nvidia(Device d){return d.vendor==0x10de;}
// N159: independent native kernel differential.
inline bool verify(DotKernel kernel,std::span<const float> a,std::span<const float> b,double absTol,double relTol){
 double expected=0,actual=std::numeric_limits<double>::quiet_NaN();
 if(!kernel||!dot(a,b,expected)||!std::isfinite(absTol)||!std::isfinite(relTol)||absTol<0||relTol<0)return false;
 kernel(a.data(),b.data(),a.size(),&actual);
 return std::isfinite(actual)&&std::abs(actual-expected)<=absTol+relTol*std::abs(expected);
}
// N160: evidence from actual backend execution.
struct Evidence {uint64_t expected=0,completed=0,fallback=0;bool capabilityVerified=false,abiVerified=false,parity=false,retired=false;};
inline bool accepted(const Evidence& e){return e.expected&&e.expected==e.completed&&!e.fallback&&e.capabilityVerified&&e.abiVerified&&e.parity&&e.retired;}
}
