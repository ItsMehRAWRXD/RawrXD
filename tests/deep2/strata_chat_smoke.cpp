#include "deep2/strata_chat.hpp"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    if (argc < 2) { std::printf("SKIP: usage strata_chat_smoke <model.gguf>\n"); return 77; }
    rawrxd::deep2::StrataChatOptions opts;
    opts.gpu = std::getenv("RAWRXD_STRATA_CPU_ONLY") == nullptr;
    rawrxd::deep2::StrataChatSession session;
    if (!session.Open(argv[1], opts)) {
        std::string receipt = "STRATA_OPEN=FAIL\nMODEL=" + std::string(argv[1]) + "\nERROR=" + session.Stats().error + "\n";
        if (const char* rp = std::getenv("RAWRXD_STRATA_RECEIPT")) {
            if (*rp) { std::ofstream r(rp, std::ios::trunc); if (r) r << receipt; }
        }
        std::printf("STRATA_SMOKE_FAIL open: %s\n", session.Stats().error.c_str());
        return 1;
    }
    std::vector<uint32_t> prompt;
    const std::string text = "Reply with exactly: PONG_STRATA";
    for (unsigned char c : text) prompt.push_back(c);
    if (!session.Prefill(prompt)) {
        std::printf("STRATA_SMOKE_FAIL prefill\n");
        return 1;
    }
    std::vector<uint32_t> ids; int steps = 0; const auto& lg = session.Logits(); std::fprintf(stderr, "STRATA_LOGITS size=%zu first=%.6g %.6g %.6g\n", lg.size(), lg.empty()?0.0:lg[0], lg.size()>1?lg[1]:0.0, lg.size()>2?lg[2]:0.0);
    int maxSteps = argc > 2 ? std::atoi(argv[2]) : 32; for (; steps < maxSteps; ++steps) {
        uint32_t tok = 0;
        std::string piece;
        if (!session.Step(tok, &piece)) break;
        ids.push_back(tok); if (steps % 16 == 0) std::fprintf(stderr, "STRATA_PROGRESS step=%d\n", steps);
    }
    session.Finalise(); const auto st = session.Stats(); const auto& tk = RawrXD::Deep2::Universal::GetTokenizer(); std::string out; for (uint32_t id : ids) { if (id < tk.tokens.size()) { std::string p = tk.tokens[id]; std::string norm; for (size_t k=0;k<p.size();++k){ if ((unsigned char)p[k]==0xE2 && k+2<p.size() && (unsigned char)p[k+1]==0x96 && (unsigned char)p[k+2]==0x81){ norm += " "; k+=2; } else norm += p[k]; } out += norm; } }
    std::printf("STRATA_SMOKE prompt=%zu generated=%d gpuCalls=%llu nonFinite=%zu text=%s\n",
                prompt.size(), steps, (unsigned long long)st.gpuCalls, st.nonFiniteLogits, out.c_str());
    const bool passed = maxSteps > 0 && steps == maxSteps && st.nonFiniteLogits == 0;
    std::printf("STRATA_SMOKE_%s\n", passed ? "PASS" : "FAIL");
    return passed ? 0 : 1;
}