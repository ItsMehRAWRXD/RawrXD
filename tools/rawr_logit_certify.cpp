#include "../src/deep2/NativeLogitCapture.hpp"
#include "../src/deep2/NativeLogitParity.hpp"

#include <algorithm>
#include <cstdio>
#include <exception>
#include <limits>

using namespace RawrXD::Deep2::Parity;

int main(int argc, char** argv) {
    if (argc != 3) {
        std::fprintf(stderr, "Usage: rawr_logit_certify reference.rxl candidate.rxl\n");
        return 2;
    }
    try {
        CaptureReader reference(argv[1]);
        CaptureReader candidate(argv[2]);
        if (!reference.Ready() || !candidate.Ready()) {
            std::fprintf(stderr, "CAPTURE_INVALID\n");
            return 1;
        }
        if (reference.Vocabulary() != candidate.Vocabulary() ||
            reference.Positions() != candidate.Positions()) {
            std::fprintf(stderr, "CAPTURE_GEOMETRY_MISMATCH\n");
            return 1;
        }

        Thresholds limits{};
        limits.topK = std::min<std::size_t>(10, reference.Vocabulary());
        limits.minTopKMatches = limits.topK;
        std::uint32_t failures = 0;
        std::uint32_t firstFailure = std::numeric_limits<std::uint32_t>::max();
        double worstAbs = 0.0;
        double worstRms = 0.0;
        double lowestCosine = 1.0;

        for (std::uint32_t pos = 0; pos < reference.Positions(); ++pos) {
            LogitFrame a;
            LogitFrame b;
            if (!reference.Next(a) || !candidate.Next(b)) {
                std::fprintf(stderr, "CAPTURE_READ_FAILED pos=%u\n", pos);
                return 1;
            }
            if (a.position != b.position || a.inputToken != b.inputToken) {
                std::fprintf(stderr,
                             "TOKEN_SEQUENCE_MISMATCH pos=%u reference=%u candidate=%u\n",
                             pos, a.inputToken, b.inputToken);
                return 1;
            }
            const auto result = Compare(a.values, b.values, limits);
            if (!result.valid) {
                std::fprintf(stderr, "PARITY_INVALID pos=%u\n", pos);
                return 1;
            }
            std::printf("LOGIT_PARITY pos=%u token=%u vocab=%zu maxAbs=%.12g rms=%.12g "
                        "cosine=%.12g kl=%.12g top1_ref=%zu top1_test=%zu "
                        "topk_matches=%zu worst_token=%zu pass=%d\n",
                        pos, a.inputToken, result.count, result.maxAbs, result.rms,
                        result.cosine, result.kl, result.referenceTop1,
                        result.candidateTop1, result.topKMatches, result.worstToken,
                        result.passed ? 1 : 0);
            worstAbs = std::max(worstAbs, result.maxAbs);
            worstRms = std::max(worstRms, result.rms);
            lowestCosine = std::min(lowestCosine, result.cosine);
            if (!result.passed) {
                if (failures == 0) {
                    firstFailure = pos;
                    std::printf("FIRST_DIVERGENCE pos=%u vocab_id=%zu reference=%.9g "
                                "candidate=%.9g\n",
                                pos, result.worstToken, result.referenceLogit,
                                result.candidateLogit);
                }
                ++failures;
            }
        }
        if (failures) std::printf("FIRST_FAILED_POSITION=%u\n", firstFailure);
        std::printf("POSITIONS=%u\nFAILED_POSITIONS=%u\nGLOBAL_MAXABS=%.12g\n"
                    "GLOBAL_MAXRMS=%.12g\nMIN_COSINE=%.12g\nREFERENCE_PARITY=%s\n",
                    reference.Positions(), failures, worstAbs, worstRms,
                    lowestCosine, failures ? "FAIL" : "PASS");
        return failures ? 1 : 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "CERTIFIER_EXCEPTION=%s\n", e.what());
        return 1;
    }
}
