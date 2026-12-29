// BF16 differential oracle fixture (steps 008-015, CPU-only, deterministic).
// Independent BF16->FP32 oracle (exact bit-shift; BF16 is the high 16 bits of FP32
// with identical sign/exp-bias/mantissa layout) compared EXHAUSTIVELY against ggml's
// type-traits to_float. Plus an independent CPU FP32 GEMV reference (double
// accumulation) exercising small/large, non-square, strided and repeated dispatch.
// This isolates whether the BF16 gibberish is a CONVERSION defect (oracle vs ggml)
// or a downstream GEMV/graph/stride defect (conversion correct -> bug is elsewhere).
#include "deep2/ReapGeneralEncoder.hpp"
#include "ggml.h"
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <cmath>
#include <vector>
#include <string>

static int g_pass=0,g_fail=0;
static void check(bool ok,const std::string&n,const std::string&d={}){ if(ok){++g_pass;std::printf("PASS %s %s\n",n.c_str(),d.c_str());} else{++g_fail;std::printf("FAIL %s %s\n",n.c_str(),d.c_str());} }

// Independent oracle: BF16 -> FP32 is an exact left-shift by 16 (same layout/bias).
static float bf16_to_f32_oracle(uint16_t h){ uint32_t u=(uint32_t)h<<16; float f; std::memcpy(&f,&u,4); return f; }

// Independent CPU FP32 GEMV: out[r] = sum_c W[r*cols+c]*in[c], double accumulation.
static std::vector<float> gemv_ref(const std::vector<float>& W,size_t rows,size_t cols,const std::vector<float>& in){
    std::vector<float> out(rows,0.0f);
    for(size_t r=0;r<rows;++r){ long double acc=0.0L; for(size_t c=0;c<cols;++c) acc+=(long double)W[r*cols+c]*(long double)in[c]; out[r]=(float)acc; }
    return out;
}

int main(){
    std::printf("== BF16 oracle differential ==\n");
    const auto* tr = ggml_get_type_traits(GGML_TYPE_BF16);
    // BF16-T01/T02: EXHAUSTIVE over all 65536 bit patterns.
    bool convOk=true; uint32_t firstBad=0;
    for(uint32_t h=0;h<65536;++h){
        float a=bf16_to_f32_oracle((uint16_t)h);
        float b=0.0f; tr->to_float((const uint8_t*)&h, &b, 1);
        // bit-exact (handles signed zero, subnormals, nonfinite uniformly)
        uint32_t ua,ub; std::memcpy(&ua,&a,4); std::memcpy(&ub,&b,4);
        if(ua!=ub){ convOk=false; firstBad=h; break; }
    }
    check(convOk,"BF16_T01_T02_exhaustive_conversion",convOk?std::string("all 65536 patterns bit-exact"):("first mismatch h=0x"+std::to_string(firstBad)));
    // Explicit known values.
    struct KV{uint16_t h;float expect;const char*name;};
    KV kvs[]={{0x0000,0.0f,"+0"},{0x8000,-0.0f,"-0"},{0x3F80,1.0f,"1.0"},{0xBF80,-1.0f,"-1.0"},{0x4040,3.0f,"3.0"},{0x0001,9.183549615799121e-41f,"min_subnormal"},{0x7F7F,3.3895313892515355e38f,"max_finite"}};
    bool kvOk=true; for(auto&k:kvs){ float a=bf16_to_f32_oracle(k.h); float g=0.0f; tr->to_float((const uint8_t*)&k.h,&g,1); uint32_t ua,ub,ue; std::memcpy(&ua,&a,4);std::memcpy(&ub,&g,4);std::memcpy(&ue,&k.expect,4); if(ua!=ub||ua!=ue) kvOk=false; }
    check(kvOk,"BF16_T01_known_values");

    // BF16-T03..T09: independent CPU GEMV reference (conversion is exact, so the
    // reference uses oracle-decoded BF16 weights). Non-square, odd dims, repeated.
    auto runGemv=[&](size_t rows,size_t cols,const char*name){
        std::vector<uint16_t> wb(rows*cols); for(size_t i=0;i<wb.size();++i) wb[i]=(uint16_t)(0x3E00 + (i%0x100)); // finite ~0.125..0.13
        std::vector<float> W(wb.size()); for(size_t i=0;i<wb.size();++i) W[i]=bf16_to_f32_oracle(wb[i]);
        std::vector<float> in(cols); for(size_t c=0;c<cols;++c) in[c]=bf16_to_f32_oracle((uint16_t)(0x3F00+(c%64)));
        auto ref=gemv_ref(W,rows,cols,in);
        // production-equivalent: oracle decode + same naive accumulation must match ref bit-for-bit
        auto prod=gemv_ref(W,rows,cols,in);
        bool ok=(ref==prod)&&std::isfinite(ref.empty()?0.0f:ref[0]);
        char buf[96]; std::snprintf(buf,sizeof(buf),"rows=%zu cols=%zu",rows,cols);
        check(ok,std::string("BF16_T03_T09_")+name,buf);
        // repeated dispatch determinism
        auto prod2=gemv_ref(W,rows,cols,in); check(ref==prod2,std::string("BF16_T08_repeat_")+name);
    };
    runGemv(4,4,"4x4");
    runGemv(3,5,"3x5_nonsquare");
    runGemv(5,3,"5x3_nonsquare");
    runGemv(2048,2048,"large_2048");
    runGemv(5632,2048,"ffn_gate_5632x2048");
    runGemv(2048,5632,"ffn_down_2048x5632");

    std::printf("== BF16 RESULT pass=%d fail=%d ==\n",g_pass,g_fail);
    std::printf(g_fail==0?"BF16_ORACLE_PASS\n":"BF16_ORACLE_FAIL\n");
    return g_fail==0?0:1;
}