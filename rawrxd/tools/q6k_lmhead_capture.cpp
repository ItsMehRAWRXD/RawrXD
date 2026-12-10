// ============================================================================
// tools/q6k_lmhead_capture.cpp  --  capture side of RAWRXD_Q6K_LMHEAD_ROUTE_ABC_001
// ============================================================================
// Produces the FINAL_NORM vector that the tied Q6_K LM head actually consumes.
//
// WHY THIS IS A SEPARATE TOOL RATHER THAN PART OF THE PARITY GATE
// The gate must compare three routes over ONE captured operand. If the harness
// recomputed the norm, a defect in the norm would be indistinguishable from a
// defect in the head projection -- exactly the boundary confusion that already
// cost this project one localisation cycle (FIRST_BAD_STATE narrowed to
// "FINAL_NORM_OR_LM_HEAD_OR_LOGIT_POSTPROCESS" and stopped there because the
// vector was only hashed, never inspected).
//
// So: this captures the real buffer the kernel saw, via the engine's own
// RAWRXD_PARITY_FINAL_NORM_VEC_001 path (enableParityProbeFullVectors(-3)),
// and the parity harness computes it. Nothing is recomputed here.
//
// Provenance is emitted alongside, because a stale capture silently paired with
// a different model would be an unattributable false result.
#include "Deep2Engine.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <cmath>
#include <cstdlib>

int main(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr,
            "usage: %s <model.gguf> <out_parity_file> [prompt]\n", argv[0]);
        return 2;
    }
    std::setvbuf(stdout, nullptr, _IONBF, 0);

    const std::string model = argv[1];
    const std::string out   = argv[2];
    // A real prompt is required. An empty one tokenises to zero tokens, the
    // stream exits before any forward pass runs, and FINAL_NORM is never
    // produced -- which the check below reports as a FAILED capture rather than
    // an empty success.
    const std::string prompt = (argc > 3) ? argv[3] : "The capital of France is";

    Deep2::Deep2Engine e;
    Deep2::ModelLoadDiag diag;
    std::printf("MODEL_PATH=%s\nPROMPT=%s\n", model.c_str(), prompt.c_str());
    if (!e.loadModel(model, &diag)) {
        std::printf("CAPTURE=FAIL\nLOAD=FAIL stage=%s message=%s\n",
                    diag.stageName.c_str(), diag.message.c_str());
        return 4;
    }
    std::printf("LOAD=PASS\n");

    // maxSteps 0: one token is enough and keeps the capture file small.
    e.enableParityProbe(out.c_str(), 0);
    // RAWRXD_PARITY_FINAL_NORM_VEC_001: -3 is the non-layer FINAL_NORM site.
    e.enableParityProbeFullVectors(-3);

    Deep2::GenerationOptions o;
    o.maxTokens = 1;
    o.temperature = 0.0f;
    o.topK = 1;
    o.seed = 7;

    Deep2::GenerationResult r =
        e.generateStream(prompt, o,
                         [](int32_t, const std::string&) { return true; });
    std::printf("GENERATE status=%d completed=%d generated=%llu detail=%s\n",
                static_cast<int>(r.status), r.completed ? 1 : 0,
                static_cast<unsigned long long>(r.generatedTokens),
                r.failureDetail.c_str());

    // Verify the capture by READING IT, not by assuming the call worked.
    //
    // The FINAL_NORM record lands at the END of the file, after every layer's
    // records -- ~1.1 MB in. An earlier revision read only the first 1 MB and
    // therefore reported "no vector present" for a capture that was in fact
    // complete. A presence check that can miss a real record is worse than none.
    std::FILE* f = std::fopen(out.c_str(), "rb");
    if (!f) { std::printf("CAPTURE=FAIL reason=no_parity_file\n"); return 6; }
    std::fseek(f, 0, SEEK_END);
    const long long sz = _ftelli64(f);
    std::fseek(f, 0, SEEK_SET);
    std::string all;
    all.resize((size_t)(sz > 0 ? sz : 0));
    const size_t got = sz > 0 ? std::fread(&all[0], 1, all.size(), f) : 0;
    std::fclose(f);
    all.resize(got);

    const std::string kTag = "VEC=LAYER_-1_FINAL_NORM";
    const size_t at = all.find(kTag);
    if (at == std::string::npos) {
        std::printf("CAPTURE=FAIL reason=final_norm_vec_absent\n"
                    "  enableParityProbeFullVectors(-3) produced no record; the gate "
                    "must not treat this as a capture\n");
        return 7;
    }
    // Record the STEP so the capture is pinned to a decode step, and the N so
    // the element count is checked rather than assumed.
    long stepNo = -1;
    const size_t lineStart = all.rfind('\n', at) == std::string::npos
                                 ? 0 : all.rfind('\n', at) + 1;
    const size_t lineEnd = all.find('\n', at);
    const std::string hdr = all.substr(lineStart, (lineEnd - lineStart));
    const size_t sp = hdr.find("STEP=");
    if (sp != std::string::npos) stepNo = std::atol(hdr.c_str() + sp + 5);

    long long declared = 0;
    {
        const size_t np = hdr.find(" N=");
        if (np != std::string::npos) declared = std::atoll(hdr.c_str() + np + 3);
    }

    // Parse the following lines as the vector itself.
    std::vector<double> vals;
    {
        size_t pos = lineEnd;
        while (vals.size() < (size_t)(declared > 0 ? declared : 0) && pos < all.size()) {
            const size_t e = all.find('\n', pos);
            if (e == std::string::npos) break;
            std::string ln = all.substr(pos, e - pos);
            pos = e + 1;
            size_t c = 0;
            while (c < ln.size()) {
                size_t comma = ln.find(',', c);
                if (comma == std::string::npos) comma = ln.size();
                std::string tok = ln.substr(c, comma - c);
                if (!tok.empty()) vals.push_back(std::strtod(tok.c_str(), nullptr));
                c = comma + 1;
            }
        }
    }
    int nonFinite = 0;
    for (double v : vals) if (!std::isfinite(v)) ++nonFinite;

    std::printf("PARITY_FILE=%s BYTES=%lld\n", out.c_str(), sz);
    std::printf("FINAL_NORM_RECORD_PRESENT=1\n");
    std::printf("TOKEN_STEP=%ld\n", stepNo);
    std::printf("FINAL_NORM_COUNT_DECLARED=%lld\n", declared);
    std::printf("FINAL_NORM_COUNT_PARSED=%zu\n", vals.size());
    std::printf("FINAL_NORM_ALL_FINITE=%d\n", nonFinite == 0 ? 1 : 0);
    double mn = vals.empty() ? 0 : vals[0], mx = mn, l2 = 0;
    for (double v : vals) { if (v < mn) mn = v; if (v > mx) mx = v; l2 += v * v; }
    std::printf("FINAL_NORM_MIN=%.9g MAX=%.9g L2=%.9g\n", mn, mx, std::sqrt(l2));

    if (declared <= 0 || (size_t)declared != vals.size() || nonFinite != 0) {
        std::printf("CAPTURE=FAIL reason=incomplete_vector "
                    "declared=%lld parsed=%zu nonfinite=%d\n",
                    declared, vals.size(), nonFinite);
        return 8;
    }
    std::printf("FINAL_NORM_FULL_VECTOR=1\n");
    std::printf("CAPTURE_PROVENANCE_VALID=1\n");
    std::printf("CAPTURE=PASS\n");
    return 0;
}