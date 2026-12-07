#include "deep2/Deep2MoeRoutePlan.hpp"
#include <cmath>
#include <cstdio>
#include <limits>
#include <vector>
#ifdef _WIN32
#include "deep2/Deep2MoeRouter.hpp"
#endif

int main() {
    using Deep2::Moe::SelectExpertsFromScores;
    int fails=0;
    const auto check=[&](bool good,const char* name) {
        if (!good) { std::fprintf(stderr,"FAIL %s\n",name); ++fails; }
    };

    const float scores[5]={0.0f,4.0f,1.0f,4.0f,-2.0f};
    auto top=SelectExpertsFromScores(scores,5,2);
    check(top.size()==2 && top[0].id==1 && top[1].id==3,
          "real topK gate order and stable ID tie-break");
    if(top.size()==2) check(std::fabs((top[0].weight+top[1].weight)-1.0)<1e-12 &&
                           std::fabs(top[0].weight-0.5)<1e-12,
                           "equal highest logits normalize exactly");
    const float different[5]={0.0f,1.0f,9.0f,4.0f,-2.0f};
    top=SelectExpertsFromScores(different,5,2);
    check(top.size()==2 && top[0].id==2 && top[1].id==3,
          "router must change expert selection with supplied gate logits");
    const float extreme[3]={-3.0e38f,3.0e38f,-1.0e38f};
    top=SelectExpertsFromScores(extreme,3,2);
    check(top.size()==2 && top[0].id==1 &&
          std::isfinite(top[0].weight) && std::isfinite(top[1].weight) &&
          top[0].weight > 0.999999, "overflow-safe softmax on finite extremes");
    check(SelectExpertsFromScores(nullptr,5,2).empty(),"reject missing gate logits");
    check(SelectExpertsFromScores(scores,5,0).empty(),"reject zero topK");
    check(SelectExpertsFromScores(scores,5,6).empty(),"reject impossible topK");
    check(SelectExpertsFromScores(scores,0,0).empty(),"reject zero experts");
    check(SelectExpertsFromScores(scores,4097,2).empty(),"reject overbudget expert count");
    const float bad[3]={0.0f,std::numeric_limits<float>::quiet_NaN(),1.0f};
    const float inf[3]={0.0f,std::numeric_limits<float>::infinity(),1.0f};
    check(SelectExpertsFromScores(bad,3,1).empty(),"reject NaN gate logits");
    check(SelectExpertsFromScores(inf,3,1).empty(),"reject infinite gate logits");
    const float one[1]={13.0f};
    top=SelectExpertsFromScores(one,1,1);
    check(top.size()==1 && top[0].id==0 && top[0].weight==1.0,
          "single-expert gate contract");
#ifdef _WIN32
    bool blocked=false;
    Deep2MoeRouter::ExpertConfig cfg{};
    try {
        Deep2MoeRouter::RouteTokenMoE(nullptr,nullptr,nullptr,cfg);
    } catch (const std::logic_error&) {
        blocked=true;
    }
    check(blocked,"legacy fixed expert stub must fail visibly");
#endif
    std::printf("DEEP2_MOE_ROUTE_CONTRACT_FAILURES=%d\n",fails);
    return fails ? 1 : 0;
}
