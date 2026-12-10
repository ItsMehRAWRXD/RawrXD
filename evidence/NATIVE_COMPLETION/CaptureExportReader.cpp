// PC109-PC112 export reader/validator: parses the DCAP capture file and
// verifies input tokens, embeddings, first-token logits and per-layer states.
#include "deep2/Deep2DiagnosticCapture.hpp"
#include <iostream>
#include <fstream>
#include <vector>
#include <span>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>

using namespace deep2::diagnostic;

int main(int argc, char** argv) {
    if (argc < 6) { std::cerr << "usage: reader <file> <token0> <hiddenDim> <vocabSize> <expectedLayers>\n"; return 2; }
    const std::uint32_t expectTok0 = static_cast<std::uint32_t>(std::stoul(argv[2]));
    const std::uint64_t hiddenDim = std::stoull(argv[3]);
    const std::uint64_t vocabSize = std::stoull(argv[4]);
    const std::uint64_t expectedLayers = std::stoull(argv[5]);

    std::ifstream f(argv[1], std::ios::binary);
    if (!f) { std::cerr << "OPEN_FAIL\n"; return 1; }
    char magic[4]; f.read(magic, 4);
    if (std::string(magic,4) != "DCAP") { std::cerr << "BAD_MAGIC\n"; return 1; }
    std::uint64_t rc = 0, pb = 0;
    f.read(reinterpret_cast<char*>(&rc), 8);
    f.read(reinterpret_cast<char*>(&pb), 8);
    std::vector<CaptureRecord> recs(rc);
    f.read(reinterpret_cast<char*>(recs.data()), static_cast<std::streamsize>(rc * sizeof(CaptureRecord)));
    std::vector<std::byte> payload(pb);
    if (pb) f.read(reinterpret_cast<char*>(payload.data()), static_cast<std::streamsize>(pb));

    unsigned passed = 0, failed = 0;
    auto check = [&](bool c, const char* n){ if(c){++passed;std::cout<<"PASS "<<n<<'\n';} else {++failed;std::cout<<"FAIL "<<n<<'\n';} };
    auto bytes = [&](const CaptureRecord& r){ return r.payloadOffset + r.payloadBytes <= payload.size(); };

    // T02/T03 input tokens
    std::uint32_t tok0 = 0; bool haveTok0 = false; size_t tokCount = 0;
    for (const auto& r : recs) if (r.operation == 1u) {
        if (!haveTok0 && r.payloadBytes == 4 && bytes(r)) { std::memcpy(&tok0, payload.data()+r.payloadOffset, 4); haveTok0 = true; }
        ++tokCount;
    }
    check(haveTok0 && tokCount > 0, "T02_INPUT_TOKENS_CAPTURED");
    check(haveTok0 && tok0 == expectTok0, "T03_INPUT_TOKEN0_MATCH");

    // T04/T05 embeddings
    size_t embCount = 0; bool embDims = true, embFinite = true;
    for (const auto& r : recs) if (r.operation == 2u) {
        if (r.elementCount != hiddenDim) embDims = false;
        if (bytes(r)) { const float* p = reinterpret_cast<const float*>(payload.data()+r.payloadOffset);
            for (std::uint64_t i=0;i<r.elementCount;++i) if(!std::isfinite(p[i])) embFinite=false; }
        else embFinite = false;
        ++embCount;
    }
    check(embCount>0 && embDims, "T04_EMBEDDING_DIMS");
    check(embCount>0 && embFinite, "T05_EMBEDDING_FINITE");

    // T11-T15 first-token logits (op3) + selected token (op7)
    std::uint64_t logitFinite=0, logitNonfinite=0, logitArgmax=0; bool haveLogits=false, logitDims=true;
    std::int32_t selected=-1; bool haveSel=false;
    for (const auto& r : recs) {
        if (r.operation == 3u) {
            haveLogits = true;
            if (r.elementCount != vocabSize) logitDims = false;
            if (bytes(r)) { const float* p = reinterpret_cast<const float*>(payload.data()+r.payloadOffset);
                double best=-std::numeric_limits<double>::infinity();
                for (std::uint64_t i=0;i<r.elementCount;++i){ if(!std::isfinite(p[i])) logitNonfinite++; else { logitFinite++; if(p[i]>best){best=p[i]; logitArgmax=i;} } } }
        }
        if (r.operation == 7u && r.payloadBytes==4 && bytes(r)) { std::memcpy(&selected, payload.data()+r.payloadOffset, 4); haveSel=true; }
    }
    check(haveLogits, "T11_LOGITS_CAPTURED");
    check(haveLogits && logitDims, "T12_VOCAB_DIMS");
    std::cout << "LOGIT_FINITE=" << logitFinite << " LOGIT_NONFINITE=" << logitNonfinite << " LOGIT_ARGMAX=" << logitArgmax << " SELECTED=" << selected << '\n';
    check(haveLogits && logitNonfinite==0, "T13_LOGITS_FINITE");
    check(haveSel && selected>=0 && static_cast<std::uint64_t>(selected)==logitArgmax, "T15_ARGMAX_MATCHES_SELECTION");

    // T18-T22 layer capture (op5 in / op6 out)
    size_t layerIn=0; bool layerDims=true, layerFinite=true; std::vector<std::uint32_t> layerOrder;
    std::vector<bool> seen(expectedLayers?expectedLayers:1, false); size_t distinct=0;
    for (const auto& r : recs) if (r.operation == 5u) {
        layerOrder.push_back(r.layer);
        if (r.layer < seen.size() && !seen[r.layer]) { seen[r.layer]=true; ++distinct; }
        if (r.elementCount != hiddenDim) layerDims = false;
        if (bytes(r)) { const float* p = reinterpret_cast<const float*>(payload.data()+r.payloadOffset);
            for (std::uint64_t i=0;i<r.elementCount;++i) if(!std::isfinite(p[i])) layerFinite=false; }
        else layerFinite = false;
        ++layerIn;
    }
    bool layerOrderOk = true;
    for (size_t i=1;i<layerOrder.size();++i)
        if (layerOrder[i] != layerOrder[i-1]+1 && layerOrder[i] != layerOrder[i-1] && layerOrder[i] != 0)
            layerOrderOk = false;
    check(distinct==expectedLayers || layerIn==expectedLayers, "T18_LAYER_COUNT");
    check(layerIn>0 && layerDims, "T19_LAYER_DIMS");
    check(layerIn>0 && layerFinite, "T20_LAYER_FINITE");
    check(layerOrderOk, "T21_LAYER_ORDER");
    bool boundsOk = true;
    for (const auto& r : recs) if (!bytes(r)) boundsOk = false;
    check(boundsOk, "T22_PAYLOAD_BOUNDS");

    std::cout << "RECORDS=" << rc << " PAYLOAD_BYTES=" << pb << " INPUT_TOKENS=" << tokCount
              << " EMBEDDINGS=" << embCount << " LAYERS=" << layerIn << " VOCAB=" << vocabSize << '\n';
    std::cout << "TESTS_PASSED=" << passed << '\n' << "TESTS_FAILED=" << failed << '\n'
              << "EXPORT_READER=" << (failed ? "FAIL" : "PASS") << '\n';
    return failed ? 1 : 0;
}