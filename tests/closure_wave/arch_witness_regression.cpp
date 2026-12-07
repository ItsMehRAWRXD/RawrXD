#include "deep2/ArchCertAuthority.hpp"
#include <cstdio>
#include <limits>
int main() {
    using namespace Deep2::ArchCert;
    int failures=0;
    const auto check=[&](bool ok,const char* n){if(!ok){std::fprintf(stderr,"FAIL %s\n",n);++failures;}};
    const float good[]={1.f,2.f}, bad[]={1.f,std::numeric_limits<float>::infinity()};
    Reset();
    check(!ProductSealPass(ArchClass::MHA),"no witness");
    check(Classify("DeepSeek2")==ArchClass::MLA,"MLA classification");
    check(Classify("mamba")==ArchClass::HYBRID,"hybrid classification");
    check(Classify("unknown")==ArchClass::UNSUPPORTED,"unknown classification");
    NoteAttentionComplete(good,2);
    check(ProductSealPass(ArchClass::MHA),"valid attention witness");
    check(!ProductSealPass(ArchClass::HYBRID),"attention-only cannot certify hybrid");
    check(!NoteRecurrentStateComplete(nullptr,2) && !ProductSealPass(ArchClass::HYBRID),
          "null recurrent output cannot certify hybrid");
    check(!NoteRecurrentStateComplete(bad,2) && !ProductSealPass(ArchClass::HYBRID),
          "nonfinite recurrent output cannot certify hybrid");
    check(NoteRecurrentStateComplete(good,2) && ProductSealPass(ArchClass::HYBRID),
          "hybrid requires independent recurrent and attention witnesses");
    check(!ProductSealPass(static_cast<ArchClass>(255)),
          "unknown architecture enum cannot inherit a valid attention witness");
    check(W().productionDecodePath.load()==1,"valid path recorded");
    check(!ProductSealPass(ArchClass::UNSUPPORTED),"unsupported never sealed");
    NoteAttentionComplete(nullptr,2);
    check(W().outputShapeValid.load()==0,"null output shape invalid");
    check(W().productionDecodePath.load()==0,"null output invalidates prior path");
    check(!ProductSealPass(ArchClass::MHA),"null output fails");
    NoteAttentionComplete(good,2);
    NoteAttentionComplete(bad,2);
    check(!W().outputFinite.load() && !W().productionDecodePath.load(),"nonfinite invalidates path");
    check(!ProductSealPass(ArchClass::MHA),"nonfinite fails");
    Reset();
    check(W().recurrentStateComplete.load()==0 && !ProductSealPass(ArchClass::HYBRID),
          "reset revokes prior hybrid recurrent witness");
    NoteFallback(); NoteAttentionComplete(good,2);
    check(NoteRecurrentStateComplete(good,2) && !ProductSealPass(ArchClass::HYBRID),
          "CPU fallback invalidates hybrid seal despite finite recurrent data");
    check(!ProductSealPass(ArchClass::MHA),"fallback rejected");
    Reset();
    NoteUnsafe(); NoteAttentionComplete(good,2);
    check(!ProductSealPass(ArchClass::MHA),"unsafe rejected");
    Reset();
    NoteAttentionComplete(good,0);
    check(!W().outputShapeValid.load() && !ProductSealPass(ArchClass::MHA),"empty output rejected");
    namespace M=Deep2::MlaCertAuthority;
    M::Reset();
    M::NoteRequired();
    Deep2::MlaCompleteStats stats{};
    stats.ropeApplied=stats.softmaxFinite=stats.kvCacheWrite=stats.kvCacheRead=true;
    check(!M::ProductSealPass(),"MLA required alone");
    M::NoteCompleteSuccess(stats,good,2);
    check(M::ProductSealPass(),"MLA complete witness");
    stats.kvCacheRead=false;
    M::NoteCompleteSuccess(stats,good,2);
    check(!M::ProductSealPass(),"MLA missing KV read revokes seal");
    check(!M::W().mlaCertified.load(),"MLA stale certification cleared");
    check(!M::W().productionDecodePath.load(),"MLA stale path cleared");
    stats.kvCacheRead=true;
    M::NoteCompleteSuccess(stats,good,2);
    check(M::ProductSealPass(),"MLA valid recovery");
    M::NoteCompleteSuccess(stats,nullptr,2);
    check(!M::W().outputShapeValid.load(),"MLA null shape");
    check(!M::ProductSealPass(),"MLA null output");
    M::NoteCompleteSuccess(stats,bad,2);
    check(!M::ProductSealPass(),"MLA nonfinite");
    M::SetArch(M::Arch::GenericFull);
    M::ResetExec();
    check(!M::ExecutionSealPass(),"generic no witness");
    M::NoteExecCompleteSuccess(true,true,true,true,true,true);
    check(M::ExecutionSealPass(),"generic complete");
    M::NoteExecCompleteSuccess(true,true,true,false,true,true);
    check(!M::EW().productionDecodePath.load(),"generic stale path cleared");
    check(!M::ExecutionSealPass(),"generic missing KV read");
    M::NoteExecCompleteSuccess(true,true,true,true,false,true);
    check(!M::ExecutionSealPass(),"generic missing route");
    M::NoteExecCompleteSuccess(true,true,true,true,true,true);
    M::NoteExecFallback();
    check(!M::ExecutionSealPass(),"generic fallback");
    // Kicker B06: 15 architecture-key classification acceptance checks.
    check(Classify("nemotron_h")==ArchClass::HYBRID,"Nemotron H hybrid");
    check(Classify("nemotron-h")==ArchClass::HYBRID,"Nemotron hyphen hybrid");
    check(Classify("NEMOTRON_H")==ArchClass::HYBRID,"Nemotron case-insensitive");
    check(Classify("qwen35")==ArchClass::HYBRID,"Qwen35 recurrent hybrid");
    check(Classify("qwen3_5")==ArchClass::HYBRID,"Qwen3_5 recurrent hybrid");
    check(Classify("QWEN35")==ArchClass::HYBRID,"Qwen35 case-insensitive");
    check(Classify("gdn")==ArchClass::HYBRID,"GDN hybrid");
    check(Classify("mamba")==ArchClass::HYBRID,"Mamba hybrid");
    check(Classify("gpt_oss")==ArchClass::SLIDING_WINDOW,"GPT-OSS underscore");
    check(Classify("gpt-oss")==ArchClass::SLIDING_WINDOW,"GPT-OSS hyphen");
    check(Classify("gptoss")==ArchClass::SLIDING_WINDOW,"GPT-OSS compact");
    check(Classify("GPTOSS")==ArchClass::SLIDING_WINDOW,"GPT-OSS case-insensitive");
    check(Classify("llama")==ArchClass::MHA,"Llama attention family");
    check(Classify("deepseek2")==ArchClass::MLA,"DeepSeek MLA");
    check(Classify("unsupported_xyz")==ArchClass::UNSUPPORTED,"unknown architecture rejected");
    return failures?1:0;
}
