#pragma once
#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <span>
namespace RawrXD::ReleaseCompletion {
// N171: explicit component ABI compatibility.
struct Version {uint32_t abi=0,format=0;};
inline bool compatible(Version producer,Version consumer){
 return producer.abi&&producer.format&&producer.abi==consumer.abi&&producer.format==consumer.format;
}
// N172: manifest binds evidence to one immutable source and build identity.
struct Identity {std::string commit,build,configuration;};
inline bool hex(std::string_view s,size_t n){
 if(s.size()!=n)return false;
 for(char c:s)if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F')))return false;
 return true;
}
inline bool nonzeroHex(std::string_view s,size_t n){return hex(s,n)&&s.find_first_not_of('0')!=std::string_view::npos;}
inline bool valid(const Identity& i){return nonzeroHex(i.commit,40)&&nonzeroHex(i.build,64)&&i.configuration.find_first_not_of(" \t\r\n")!=std::string::npos;}
enum class Status {NotRun,Failed,Passed};
struct Receipt {Identity identity;Status status=Status::NotRun;std::string evidenceDigest;};
inline bool bound(const Receipt& r,const Identity& i){
 return valid(i)&&r.identity.commit==i.commit&&r.identity.build==i.build&&
 r.identity.configuration==i.configuration&&r.status==Status::Passed&&nonzeroHex(r.evidenceDigest,64);
}
// N173: actual clean build and link observations.
struct Build {Receipt receipt;uint64_t expected=0,built=0;bool clean=false,linked=false;};
inline bool buildPass(const Build& b,const Identity& i){
 return bound(b.receipt,i)&&b.expected&&b.expected==b.built&&b.clean&&b.linked;
}
// N174: exact transformation acceptance; lossy quality is a separate contract.
struct Reap {Receipt receipt;uint64_t expected=0,exact=0,mappedBytes=0,peakScratch=0,budget=0;
 bool independent=false,published=false;};
inline bool reapPass(const Reap& r,const Identity& i){
 return bound(r.receipt,i)&&r.expected&&r.expected==r.exact&&!r.mappedBytes&&
 r.budget&&r.peakScratch<=r.budget&&r.independent&&r.published;
}
// N175: independent package reconstruction and original-free execution.
struct Package {Receipt receipt;uint64_t expected=0,exact=0,originalReads=0;
 bool independent=false,cpuExecuted=false,gpuExecuted=false;};
inline bool packagePass(const Package& p,const Identity& i){
 return bound(p.receipt,i)&&p.expected&&p.expected==p.exact&&!p.originalReads&&
 p.independent&&p.cpuExecuted&&p.gpuExecuted;
}
// N176: runtime parity against independent reference.
struct Runtime {Receipt receipt;uint64_t expectedTokens=0,generated=0,gpuOps=0,fallback=0;
 bool independent=false,parity=false,finite=false;};
inline bool runtimePass(const Runtime& r,const Identity& i){
 return bound(r.receipt,i)&&r.expectedTokens&&r.expectedTokens==r.generated&&r.gpuOps&&
 !r.fallback&&r.independent&&r.parity&&r.finite;
}
// N177: actual IDE workflow observations.
struct IDE {Receipt receipt;bool import=false,transform=false,registerModel=false,activate=false,
 stream=false,edit=false,debug=false,terminal=false,shutdown=false;};
inline bool idePass(const IDE& e,const Identity& i){
 return bound(e.receipt,i)&&e.import&&e.transform&&e.registerModel&&e.activate&&e.stream&&
 e.edit&&e.debug&&e.terminal&&e.shutdown;
}
// N178: hardware and endurance observations.
struct Hardware {Receipt receipt;uint64_t cycles=0,failures=0,liveLeases=0,peakAgents=0;
 bool singleGPU=false,multiGPU=false,earlyClose=false,deviceRecovery=false;};
inline bool hardwarePass(const Hardware& h,const Identity& i,uint64_t cycles,uint64_t agents){
 return bound(h.receipt,i)&&cycles&&agents&&h.cycles>=cycles&&h.peakAgents>=agents&&
 !h.failures&&!h.liveLeases&&h.singleGPU&&h.multiGPU&&h.earlyClose&&h.deviceRecovery;
}
// N179: compare independently computed artifact digest; no hashing implementation here.
struct Artifact {Receipt receipt;std::string expectedSHA256,observedSHA256;uint64_t bytes=0;
 bool cleanInstall=false,licenseReviewed=false;};
inline bool artifactPass(const Artifact& a,const Identity& i){
 return bound(a.receipt,i)&&a.bytes&&nonzeroHex(a.expectedSHA256,64)&&a.expectedSHA256==a.observedSHA256&&
 a.cleanInstall&&a.licenseReviewed;
}
// N180: fail-closed release ledger. Additional platform coverage is explicit.
struct Release {
 Identity identity;Build build;Reap reap;Package package;Runtime runtime;IDE ide;
 Hardware hardware;Artifact artifact;Receipt sunshine,rom,nativeBackend,lossyQuality;
};
inline std::array<bool,11> evaluate(const Release& r,uint64_t cycles,uint64_t agents){
 const auto& i=r.identity;
 return {buildPass(r.build,i),reapPass(r.reap,i),packagePass(r.package,i),
 runtimePass(r.runtime,i),idePass(r.ide,i),hardwarePass(r.hardware,i,cycles,agents),
 artifactPass(r.artifact,i),bound(r.sunshine,i),bound(r.rom,i),
 bound(r.nativeBackend,i),bound(r.lossyQuality,i)};
}
inline bool accepted(const Release& r,uint64_t cycles,uint64_t agents){
 for(bool pass:evaluate(r,cycles,agents))if(!pass)return false;
 return true;
}
}
