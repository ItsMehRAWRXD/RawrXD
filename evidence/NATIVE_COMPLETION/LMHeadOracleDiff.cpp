// 05B/05C: independent LM-head verification. Recomputes the first-token logits
// from the captured final hidden (layer-25 output) through the final RMSNorm and
// output projection using the independent scalar oracle; compares argmax to the
// captured computeLogits argmax (148) and the native argmax (7103).
#include "deep2/GGUFLoader.hpp"
#include "deep2/Deep2DiagnosticCapture.hpp"
#include "NativeScalarOracle.hpp"

#include <iostream>
#include <fstream>
#include <vector>
#include <span>
#include <cmath>
#include <cstring>
#include <cstdint>
#include <limits>
#include <string>
#include <bit>

using namespace deep2::diagnostic;
using namespace rawrxd::oracle;

static uint32_t rd32(const uint8_t* p){ return uint32_t(p[0])|(uint32_t(p[1])<<8)|(uint32_t(p[2])<<16)|(uint32_t(p[3])<<24); }

static std::vector<float> decodeRow(Deep2::GGMLType type, const uint8_t* row,
                                    size_t n, std::vector<float>& y) {
    y.assign(n, 0.0f);
    switch (type) {
    case Deep2::GGMLType::GGML_TYPE_F32:
        for (size_t i=0;i<n;++i) y[i]=std::bit_cast<float>(rd32(row+i*4)); break;
    case Deep2::GGMLType::GGML_TYPE_F16:
        for (size_t i=0;i<n;++i) y[i]=fromHalf(halfAt(row,i*2)); break;
    case Deep2::GGMLType::GGML_TYPE_BF16:
        for (size_t i=0;i<n;++i) y[i]=fromBf16(halfAt(row,i*2)); break;
    case Deep2::GGMLType::GGML_TYPE_Q8_0:
        for (size_t i=0;i<n;++i){ const uint8_t* b=row+(i/32)*34;
            y[i]=fromHalf(halfAt(b,0))*sbyte(b[2+i%32]); } break;
    case Deep2::GGMLType::GGML_TYPE_Q4_K:
        for (size_t i=0;i<n;i+=256){ std::array<float,256> t;
            if(q4k(row+(i/256)*144,t)) std::copy(t.begin(),t.end(),y.begin()+i); else y.clear(); return y; } break;
    case Deep2::GGMLType::GGML_TYPE_Q2_K:
        for (size_t i=0;i<n;i+=256){ std::array<float,256> t;
            if(q2k(row+(i/256)*84,t)) std::copy(t.begin(),t.end(),y.begin()+i); else y.clear(); return y; } break;
    case Deep2::GGMLType::GGML_TYPE_Q6_K:
        for (size_t i=0;i<n;i+=256){ std::array<float,256> t;
            if(q6k(row+(i/256)*210,t)) std::copy(t.begin(),t.end(),y.begin()+i); else y.clear(); return y; } break;
    default: y.clear(); break;
    }
    return y;
}

int main(int argc, char** argv) {
    if (argc < 3) { std::cerr << "usage: lmhead <model.gguf> <capture.dcap>\n"; return 2; }
    std::ifstream f(argv[2], std::ios::binary);
    char magic[4]; f.read(magic,4);
    if (std::string(magic,4)!="DCAP") { std::cerr<<"BAD_DCAP\n"; return 1; }
    uint64_t rc=0,pb=0; f.read(reinterpret_cast<char*>(&rc),8); f.read(reinterpret_cast<char*>(&pb),8);
    std::vector<CaptureRecord> recs(rc);
    f.read(reinterpret_cast<char*>(recs.data()), rc*sizeof(CaptureRecord));
    std::vector<std::byte> payload(pb);
    if(pb) f.read(reinterpret_cast<char*>(payload.data()), pb);

    std::vector<float> logitsCap, finalHidden;
    for (const auto& r: recs) {
        if (r.operation==3u && logitsCap.empty() && r.payloadOffset+r.payloadBytes<=payload.size()){
            const float* p=reinterpret_cast<const float*>(payload.data()+r.payloadOffset);
            logitsCap.assign(p,p+r.elementCount);
        }
        if (r.operation==6u && r.layer==25u && finalHidden.empty() && r.payloadOffset+r.payloadBytes<=payload.size()){
            const float* p=reinterpret_cast<const float*>(payload.data()+r.payloadOffset);
            finalHidden.assign(p,p+r.elementCount);
        }
    }
    if (logitsCap.empty() || finalHidden.empty()) { std::cerr<<"MISSING_CAPTURE logits="<<logitsCap.size()<<" hidden="<<finalHidden.size()<<"\n"; return 1; }
    const size_t H = finalHidden.size();
    const size_t V = logitsCap.size();

    Deep2::GGUFLoader loader;
    if (!loader.load(argv[1], false)) { std::cerr<<"LOAD_FAIL\n"; return 1; }
    const Deep2::GGUFTensor* norm=nullptr; const char* normNames[]={"output_norm.weight","final_norm.weight","output.weight"};
    for (auto nm: normNames){ if(!norm) norm=loader.getTensor(nm); }
    const Deep2::GGUFTensor* out=nullptr; const char* outNames[]={"output.weight","lm_head.weight"};
    for (auto nm: outNames){ if(!out) out=loader.getTensor(nm); }
    bool tied=false;
    if (!out){ out=loader.getTensor("token_embd.weight"); tied=true; }
    if (!norm || !out){ std::cerr<<"MISSING_TENSORS norm="<<(norm?"y":"n")<<" out="<<(out?"y":"n")<<"\n"; return 1; }
    std::cout << "NORM_TYPE="<<(int)norm->type<<" OUT_TYPE="<<(int)out->type<<" TIED="<<tied<<" H="<<H<<" V="<<V<<'\n';

    const size_t normStride = norm->sizeBytes / (norm->shape.size()>1?(size_t)norm->shape[1]:1);
    const size_t outStride = out->sizeBytes / V;
    std::vector<float> nb, ob;
    auto nwv = decodeRow(norm->type, norm->data, H, nb);
    if (nwv.size()!=H){ std::cerr<<"NORM_DECODE_FAIL\n"; return 1; }
    // RMSNorm (Gemma3 rms_eps=1e-6).
    double ss=0; for(size_t i=0;i<H;++i) ss+=(double)finalHidden[i]*finalHidden[i];
    const double inv = 1.0/std::sqrt(ss/(double)H + 1e-6);
    std::vector<float> normed(H);
    for(size_t i=0;i<H;++i) normed[i]=(float)((double)finalHidden[i]*inv*(double)nwv[i]);

    // Independent FP64 LM-head GEMV + argmax.
    double best=-std::numeric_limits<double>::infinity(); size_t argmax=0; bool finite=true;
    for (size_t r=0; r<V; ++r) {
        auto rowv = decodeRow(out->type, out->data + r*outStride, H, ob);
        if (rowv.size()!=H){ finite=false; break; }
        double acc=0; for(size_t j=0;j<H;++j) acc+=(double)rowv[j]*(double)normed[j];
        if(!std::isfinite(acc)){ finite=false; break; }
        if(acc>best){best=acc; argmax=r;}
    }
    // Captured argmax.
    size_t capArgmax=0; double capBest=-std::numeric_limits<double>::infinity();
    for(size_t i=0;i<V;++i) if(logitsCap[i]>capBest){capBest=logitsCap[i]; capArgmax=i;}
    std::cout << "ORACLE_ARGMAX="<<argmax<<" CAPTURED_ARGMAX="<<capArgmax
              << " NATIVE_ARGMAX=7103 FINITE="<<finite<<'\n';
    std::cout << "LMHEAD_ORACLE_MATCHES_CAPTURED=" << (argmax==capArgmax) << '\n';
    std::cout << "LMHEAD_DIFF=" << (finite && argmax==capArgmax ? "PARITY" : "DIVERGENT") << '\n';
    return 0;
}