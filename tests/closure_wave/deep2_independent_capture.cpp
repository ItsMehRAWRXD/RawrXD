// Native source-level parity evidence: same file is never an independent GPU witness.
#include "deep2/NativeLogitParity.hpp"
#include <chrono>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;
namespace parity = RawrXD::Deep2::Parity;
static int errors = 0;
static void assert_true(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL " << label << "\n"; ++errors; }
}
static bool write_capture(const fs::path& path, const std::vector<float>& logits) {
    parity::CaptureWriter writer(path, 3, 1);
    return writer.Append(0, 1, logits) && writer.Finish();
}
int main() {
    std::error_code ec;
    const auto nonce = std::chrono::steady_clock::now().time_since_epoch().count();
    const fs::path home = fs::temp_directory_path() /
        ("rawrxd-parity-independence-" + std::to_string(nonce));
    fs::create_directories(home, ec);
    if (ec) return 2;
    const fs::path cpu = home / "cpu.rxlg";
    const fs::path gpu = home / "gpu.rxlg";
    const fs::path alias = home / "cpu-hardlink.rxlg";
    const fs::path different = home / "bad.rxlg";
    assert_true(write_capture(cpu, {1.f, 2.f, 3.f}), "write CPU fixture");
    assert_true(write_capture(gpu, {1.f, 2.f, 3.f}), "write GPU fixture");
    assert_true(write_capture(different, {3.f, 2.f, 1.f}), "write diverged fixture");
    parity::Thresholds t;
    t.topK = 1; t.minTopKMatches = 1;

    parity::CaptureReader self(cpu);
    const auto selfResult = parity::CompareCaptures(self, self, t);
    assert_true(!selfResult.valid && !selfResult.passed,
                "same reader object cannot certify parity");

    parity::CaptureReader sameOne(cpu), sameTwo(cpu);
    const auto samePath = parity::CompareCaptures(sameOne, sameTwo, t);
    assert_true(!samePath.valid && !samePath.passed,
                "two readers of the same path cannot certify parity");

    ec.clear();
    fs::create_hard_link(cpu, alias, ec);
    if (!ec) {
        parity::CaptureReader source(cpu), linked(alias);
        const auto linkedResult = parity::CompareCaptures(source, linked, t);
        assert_true(!linkedResult.valid && !linkedResult.passed,
                    "hard-link alias cannot certify parity");
    } else {
        std::cout << "Hard links unsupported in fixture filesystem; skipped\n";
    }

    parity::CaptureReader goodCpu(cpu), goodGpu(gpu);
    const auto distinct = parity::CompareCaptures(goodCpu, goodGpu, t);
    assert_true(distinct.valid && distinct.passed && distinct.positions == 1,
                "distinct identical fixtures are eligible");

    parity::CaptureReader badCpu(cpu), badGpu(different);
    const auto diverged = parity::CompareCaptures(badCpu, badGpu, t);
    assert_true(diverged.valid && !diverged.passed && diverged.firstFailure == 0,
                "distinct divergent logits fail parity");

    fs::remove_all(home, ec);
    if (errors) return 1;
    std::cout << "PASS independent-capture identity and divergence contracts\n";
    return 0;
}
