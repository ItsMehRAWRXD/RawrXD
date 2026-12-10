// PC113 (Increment 05A): independent embedding differential.
// Uses the production DCAP capture + GGUFLoader token_embd.weight decoded by
// the independent scalar oracle. No production kernel reuse.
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

using namespace deep2::diagnostic;
using namespace rawrxd::oracle;

static std::vector<float> decodeRow(Deep2::GGMLType type, const uint8_t* row,
                                    size_t hiddenDim) {
    std::vector<float> y(hiddenDim);
    switch (type) {
    case Deep2::GGMLType::GGML_TYPE_F16:
        for (size_t i=0;i<hiddenDim;++i) y[i]=fromHalf(halfAt(row,i*2));
        break;
    case Deep2::GGMLType::GGML_TYPE_BF16:
        for (size_t i=0;i<hiddenDim;++i) y[i]=fromBf16(halfAt(row,i*2));
        break;
    case Deep2::GGMLType::GGML_TYPE_Q8_0:
        for (size_t i=0;i<hiddenDim;++i){ const uint8_t* b=row+(i/32)*34;
            float d=fromHalf(halfAt(b,0)); y[i]=d*sbyte(b[2+i%32]); }
        break;
    case Deep2::GGMLType::GGML_TYPE_Q4_K:
        for (size_t i=0;i<hiddenDim;i+=256){ std::array<float,256> t;
            if(q4k(row+(i/256)*144,t)) std::copy(t.begin(),t.end(),y.begin()+i); else return {}; }
        break;
    case Deep2::GGMLType::GGML_TYPE_Q2_K:
        for (size_t i=0;i<hiddenDim;i+=256){ std::array<float,256> t;
            if(q2k(row+(i/256)*84,t)) std::copy(t.begin(),t.end(),y.begin()+i); else return {}; }
        break;
    case Deep2::GGMLType::GGML_TYPE_Q6_K:
        for (size_t i=0;i<hiddenDim;i+=256){ std::array<float,256> t;
            if(q6k(row+(i/256)*210,t)) std::copy(t.begin(),t.end(),y.begin()+i); else return {}; }
        break;
    default: return {};
    }
    return y;
}

int main(int argc, char** argv) {
    if (argc < 3) { std::cerr << "usage: diff <model.gguf> <capture.dcap>\n"; return 2; }
    // Parse DCAP.
    std::ifstream f(argv[2], std::ios::binary);
    char magic[4]; f.read(magic,4);
    if (std::string(magic,4)!="DCAP") { std::cerr<<"BAD_DCAP\n"; return 1; }
    uint64_t rc=0,pb=0; f.read(reinterpret_cast<char*>(&rc),8); f.read(reinterpret_cast<char*>(&pb),8);
    std::vector<CaptureRecord> recs(rc);
    f.read(reinterpret_cast<char*>(recs.data()), rc*sizeof(CaptureRecord));
    std::vector<std::byte> payload(pb);
    if(pb) f.read(reinterpret_cast<char*>(payload.data()), pb);
    std::vector<uint32_t> toks; std::vector<std::vector<float>> embs;
    for (const auto& r: recs) {
        if (r.operation==1u && r.payloadBytes==4 && r.payloadOffset+4<=payload.size()){
            uint32_t v; std::memcpy(&v,payload.data()+r.payloadOffset,4); toks.push_back(v);
        }
        if (r.operation==2u && r.payloadOffset+r.payloadBytes<=payload.size()){
            const float* p=reinterpret_cast<const float*>(payload.data()+r.payloadOffset);
            embs.emplace_back(p,p+r.elementCount);
        }
    }
    // Load model tensor.
    Deep2::GGUFLoader loader;
    if (!loader.load(argv[1], false)) { std::cerr<<"LOAD_FAIL\n"; return 1; }
    const Deep2::GGUFTensor* t = loader.getTensor("token_embd.weight");
    if (!t) { std::cerr<<"NO_TENSOR\n"; return 1; }
    const size_t hiddenDim = embs.empty()?0:embs[0].size();
    const size_t vocab = t->shape.size()>1 ? (size_t)t->shape[1] : 0;
    const size_t rowStride = vocab ? t->sizeBytes / vocab : 0;
    std::cout << "TENSOR_TYPE=" << static_cast<int>(t->type) << " HIDDEN=" << hiddenDim
              << " VOCAB=" << vocab << " ROW_STRIDE=" << rowStride << " TOKENS=" << toks.size() << '\n';

    const double scale = std::sqrt(static_cast<double>(hiddenDim));
    double maxAbs=0, rmse=0, dot=0, na=0, nb=0; uint64_t nonfinite=0, compared=0;
    bool ok = true;
    for (size_t e=0; e<toks.size() && e<embs.size(); ++e) {
        const uint32_t tok = toks[e];
        if (tok>=vocab || rowStride==0) { ok=false; break; }
        auto row = decodeRow(t->type, t->data + (size_t)tok*rowStride, hiddenDim);
        if (row.size()!=hiddenDim) { ok=false; break; }
        for (size_t i=0;i<hiddenDim;++i) {
            const double unscaled = row[i];
            const double recon = unscaled * scale;      // Gemma3 sqrt(hiddenDim) scale
            const double cap = embs[e][i];
            if (!std::isfinite(recon) || !std::isfinite(cap)) { nonfinite++; continue; }
            const double d = std::abs(recon-cap);
            maxAbs = std::max(maxAbs, d); rmse += d*d;
            dot += recon*cap; na += recon*recon; nb += cap*cap; compared++;
        }
    }
    const double cosine = (na>0&&nb>0)? dot/(std::sqrt(na)*std::sqrt(nb)) : (na==nb?1:0);
    rmse = compared? std::sqrt(rmse/compared) : 0;
    std::cout << "COMPARED=" << compared << " NONFINITE=" << nonfinite
              << " MAX_ABS=" << maxAbs << " RMSE=" << rmse << " COSINE=" << cosine << '\n';
    std::cout << "EMBEDDING_DIFF=" << (ok && compared>0 && maxAbs<1e-3 ? "PARITY" : "DIVERGENT") << '\n';
    return 0;
}