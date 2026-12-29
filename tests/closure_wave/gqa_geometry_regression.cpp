#include "deep2/Deep2GQAAttentionRepair.hpp"
#include <cstddef>
#include <cstdio>
#include <limits>
#include <stdexcept>

int main() {
    int fail = 0;
    auto check = [&](bool yes,const char* why){
        if(!yes){std::fprintf(stderr,"FAIL %s\n",why);++fail;}
    };
    auto accepts = [&](const Deep2::GQAConfig& cfg){
        try {cfg.validate();return true;}catch(const std::exception&){return false;}
    };
    Deep2::GQAConfig c{8,4,2,2,5};
    check(accepts(c),"valid grouped attention");
    check(c.kvDim()==4 && c.queryGroupSize()==2,"valid head mapping");
    c.hiddenDim=9;
    check(!accepts(c),"hidden dimension mismatch rejected");
    c.hiddenDim=8;
    c.numKVHeads=3;
    check(c.queryGroupSize() == 0, "nondivisible head mapping yields no unsafe group");
    check(!accepts(c),"nondivisible heads rejected");
    c.numKVHeads=2;
    c.headDim=0;
    check(!accepts(c),"zero head width rejected");
    const auto limit=(std::numeric_limits<std::size_t>::max)();
    c={2,limit/2+1,limit/2+1,2,1};
    check(c.kvDim() == 0, "overflowing KV width never wraps to a plausible size");
    c={2,limit/2+1,1,2,1};
    check(!accepts(c),"overflowing query geometry rejected");
    c={4,2,1,2,limit};
    check(!accepts(c),"overflowing KV time capacity rejected");
    c={4,2,1,2,limit/2};
    check(accepts(c),"last representable KV time capacity");
    c={4,2,1,2,limit/2+1};
    check(!accepts(c),"KV time capacity boundary");
    // Finite float inputs can produce scores outside the float range.
    {
        Deep2::GQAConfig one{1,1,1,1,2};
        const float hi=(std::numeric_limits<float>::max)();
        float q[1]{hi}, k[1]{hi}, v[1]{2.0f}, keys[2]{}, vals[2]{}, out[1]{};
        try {
            Deep2::GQAAttentionRepair::decode(one,0,q,1,k,1,v,1,{keys,vals,2,2},out,1);
            check(out[0]==2.0f,"extreme finite score at position zero");
            k[0]=-hi; v[0]=4.0f;
            Deep2::GQAAttentionRepair::decode(one,1,q,1,k,1,v,1,{keys,vals,2,2},out,1);
            check(out[0]==2.0f,"extreme finite scores maintain causal softmax");
        } catch(const std::exception&) { check(false,"finite score must not overflow"); }
    }
    // GQA output aliases must fail before the decoder mutates Q or its cache.
    {
        Deep2::GQAConfig one{1,1,1,1,2};
        float q[1]{1.0f}, k[1]{2.0f}, v[1]{3.0f};
        float keys[2]{11.0f,12.0f}, vals[2]{13.0f,14.0f}, out[1]{15.0f};
        auto rejects = [&](float* destination, Deep2::GQAKVCacheView cache) {
            try {
                Deep2::GQAAttentionRepair::decode(one,0,q,1,k,1,v,1,cache,destination,1);
                return false;
            } catch (const std::runtime_error&) { return true; }
        };
        check(rejects(q,{keys,vals,2,2}),"output/Q alias rejected");
        check(q[0]==1.0f&&keys[0]==11.0f&&vals[0]==13.0f,
              "output/Q alias leaves input/cache unchanged");
        check(rejects(keys,{keys,vals,2,2}),"output/key cache alias rejected");
        check(keys[0]==11.0f&&vals[0]==13.0f,"output/cache alias has no mutation");
        check(rejects(out,{keys,keys,2,2}),"overlapping key/value caches rejected");
        check(out[0]==15.0f&&keys[1]==12.0f,
              "overlapping caches fail before output mutation");
        try {
            Deep2::GQAAttentionRepair::decode(one,0,q,1,k,1,v,1,
                {keys,vals,2,2},out,1);
            check(out[0]==3.0f,"disjoint arrays retain causal GQA output");
        } catch(const std::exception&) {
            check(false,"disjoint GQA buffers should decode");
        }
    }
    std::printf("GQA_GEOMETRY_FAIL=%d\n",fail);
    return fail?1:0;
}
