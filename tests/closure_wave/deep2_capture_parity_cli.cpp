// Standalone Deep2 CPU-vs-native capture comparison.
// A numerical probe is not a model-quality or production-certification receipt.
#include "deep2/NativeLogitCapture.hpp"
#include "deep2/NativeLogitParity.hpp"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

using namespace RawrXD::Deep2::Parity;

static int CompareFiles(const std::filesystem::path& a,
                        const std::filesystem::path& b,
                        SequenceResult* diagnostics = nullptr) {
    CaptureReader reference(a), candidate(b);
    if (!reference.Ready() || !candidate.Ready()) {
        std::cerr << "DEEP2_CAPTURE_PARITY=INVALID_CAPTURE\n";
        return 2;
    }
    Thresholds threshold;
    threshold.topK = (std::min)(std::size_t{10},
                                static_cast<std::size_t>(reference.Vocabulary()));
    threshold.minTopKMatches = threshold.topK;
    const SequenceResult result = CompareCaptures(reference, candidate, threshold);
    if (diagnostics) *diagnostics = result;
    std::cout << std::setprecision(17)
              << "DEEP2_CAPTURE_PARITY=" << (result.valid && result.passed ? "PASS" : "FAIL")
              << " positions=" << result.positions
              << " worst_abs=" << result.worstAbs
              << " first_failure=";
    if (result.firstFailure == (std::numeric_limits<std::size_t>::max)())
        std::cout << "none";
    else
        std::cout << result.firstFailure;
    // Attribute a numerical failure to an actual vocabulary index. A
    // malformed capture header/frame has no meaningful failed logit.
    const auto emitIndex = [](const char* key, std::size_t index) {
        std::cout << ' ' << key << '=';
        if (index == (std::numeric_limits<std::size_t>::max)())
            std::cout << "none";
        else
            std::cout << index;
    };
    emitIndex("first_failure_token", result.firstFailureToken);
    emitIndex("worst_position", result.worstPosition);
    emitIndex("worst_token", result.worstToken);
    std::cout << " valid=" << (result.valid ? 1 : 0) << '\n';
    return result.valid && result.passed ? 0 : 1;
}

static int SelfTest() {
    namespace fs = std::filesystem;
    const auto root = fs::temp_directory_path() /
        ("rawrxd-parity-cli-" + std::to_string(
             std::chrono::steady_clock::now().time_since_epoch().count()));
    std::error_code ec;
    fs::create_directories(root, ec);
    if (ec) return 2;
    const auto a = root / "cpu.rxl";
    const auto b = root / "gpu.rxl";
    const auto c = root / "drift.rxl";
    int status = 2;
    {
        const std::vector<float> logits{0.5f, -0.25f, 1.0f, 2.0f};
        auto drift = logits;
        drift[0] += 0.5f;
        CaptureWriter left(a, 4, 2), right(b, 4, 2), wrong(c, 4, 2);
        const bool created =
            left.Append(0, 1, logits) && left.Append(1, 2, logits) && left.Finish() &&
            right.Append(0, 1, logits) && right.Append(1, 2, logits) && right.Finish() &&
            wrong.Append(0, 1, logits) && wrong.Append(1, 2, drift) && wrong.Finish();
        SequenceResult equal{}, divergent{};
        const bool equalPass = created && CompareFiles(a, b, &equal) == 0;
        const bool driftFails = created && CompareFiles(a, c, &divergent) == 1;
        if (equalPass && driftFails && equal.valid && equal.passed &&
            equal.positions == 2 && divergent.valid && !divergent.passed &&
            divergent.positions == 2 && divergent.firstFailure == 1 &&
            divergent.firstFailureToken == 0 && divergent.worstPosition == 1 &&
            divergent.worstToken == 0 && divergent.worstAbs == 0.5)
            status = 0;
    }
    fs::remove_all(root, ec);
    std::cout << "DEEP2_CAPTURE_CLI_SELFTEST=" << (status == 0 ? "PASS" : "FAIL") << '\n';
    return status;
}

int main(int argc, char** argv) {
    if (argc == 2 && std::string(argv[1]) == "--selftest")
        return SelfTest();
    if (argc != 3) {
        std::cerr << "usage: deep2_capture_parity_cli CPU_CAPTURE.rxl NATIVE_CAPTURE.rxl\n";
        return 2;
    }
    return CompareFiles(argv[1], argv[2]);
}
