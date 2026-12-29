#include "deep2/SsmCertProbe.hpp"
#include <cmath>
#include <cstdio>
#include <limits>

int main() {
    using namespace Deep2::SsmCert;
    int failures=0;
    auto check=[&](bool ok,const char* label) {
        if(!ok){std::fprintf(stderr,"FAIL %s\n",label);++failures;}
    };
    const float good[]={1.f,2.f};
    const float invalid[]={std::numeric_limits<float>::quiet_NaN()};
    enable(false);clear();resetSeq();
    check(!enabled(),"trace disabled");
    record(Stage::Conv,0,0,good,2);
    check(snapshot().empty(),"disabled trace does not publish");
    enable(true);record(Stage::Conv,2,3,good,2);
    const auto first=snapshot();
    check(first.size()==1,"first frame recorded");
    check(first[0].count==2 && first[0].stage==Stage::Conv,"stage and geometry");
    check(first[0].nonfinite==0,"finite frame");
    check(first[0].fnv!=0,"frame digest");
    record(Stage::Out,2,4,invalid,1);
    check(snapshot().back().nonfinite==1,"nonfinite frame recorded");
    record(Stage::SeqStep,2,5,nullptr,0);
    check(snapshot().back().count==0,"null frame empty geometry");
    check(seqStep()==0,"sequence initial");
    check(bumpSeq()==1,"sequence increment");
    check(seqStep()==1,"sequence observable");
    for(int i=0;i<8189;++i) record(Stage::Conv,0,0,good,2);
    check(snapshot().size()==8192 && !overflowed(),"exact trace capacity accepted");
    record(Stage::Out,0,0,good,2);
    check(overflowed(),"trace overflow exposed");
    clear();
    check(snapshot().empty() && !overflowed(),"trace reset clears overflow");
    enable(false);
    return failures?1:0;
}
