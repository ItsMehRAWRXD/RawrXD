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
    NoteFallback(); NoteAttentionComplete(good,2);
    check(!ProductSealPass(ArchClass::MHA),"fallback rejected");
    Reset();
    NoteUnsafe(); NoteAttentionComplete(good,2);
    check(!ProductSealPass(ArchClass::MHA),"unsafe rejected");
    Reset();
    NoteAttentionComplete(good,0);
    check(!W().outputShapeValid.load() && !ProductSealPass(ArchClass::MHA),"empty output rejected");
    return failures?1:0;
}
