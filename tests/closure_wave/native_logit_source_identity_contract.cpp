// Real NativeLogitCapture/NativeLogitParity header contract, no synthetic pass fixture.
// Compile: c++ -std=c++17 -O2 -Wall -Wextra -I. tests/closure_wave/native_logit_source_identity_contract.cpp -o native_logit_source_identity_contract
#include "src/deep2/NativeLogitParity.hpp"
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>
using namespace RawrXD::Deep2::Parity;
namespace fs = std::filesystem;

static void check(bool ok, const char* label) {
    if (!ok) {
        std::cerr << "NATIVE_LOGIT_IDENTITY_FAIL: " << label << '\n';
        std::exit(1);
    }
}
static void capture(const fs::path& path) {
    CaptureWriter writer(path, 4, 2);
    check(writer.Append(0, 1, {0.5f, 1.0f, -1.0f, 0.0f}), "append pos0");
    check(writer.Append(1, 2, {0.2f, 0.0f, 1.5f, -0.5f}), "append pos1");
    check(writer.Finish(), "finish capture with all expected frames");
}

int main() {
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const fs::path dir = fs::temp_directory_path() /
        ("rawrxd-capture-source-" + std::to_string(stamp));
    fs::create_directories(dir);
    const fs::path cpu = dir / "cpu.rxl";
    const fs::path gpu = dir / "gpu.rxl";
    const fs::path link = dir / "gpu-hardlink-to-cpu.rxl";
    capture(cpu);
    capture(gpu);
    std::error_code ec;
    fs::create_hard_link(cpu, link, ec);
    check(!ec, "hard-link fixture");
    Thresholds t;
    t.topK = 4;
    t.minTopKMatches = 4;
    {
        CaptureReader a(cpu), b(gpu);
        check(a.Ready() && b.Ready(), "reader inputs");
        check(!a.SharesSourceWith(b), "separate physical captures");
        const auto result = CompareCaptures(a, b, t);
        check(result.valid && result.passed && result.positions == 2,
              "independent numerically identical frames");
    }
    {
        CaptureReader a(cpu), b(cpu);
        check(a.SharesSourceWith(b), "separate readers same path");
        const auto result = CompareCaptures(a, b, t);
        check(!result.valid && !result.passed && result.positions == 0,
              "reject same filename masquerading as two sources");
    }
    {
        CaptureReader a(cpu), b(link);
        check(a.SharesSourceWith(b), "hard-link aliases same inode/file ID");
        const auto result = CompareCaptures(a, b, t);
        check(!result.valid && !result.passed && result.positions == 0,
              "reject hard-link alias masquerading as independent runtime");
    }
    {
        CaptureReader a(cpu);
        const auto result = CompareCaptures(a, a, t);
        check(!result.valid && !result.passed, "reject self-reader comparison");
    }
    {
        CaptureReader a(cpu), b(gpu);
        // A stale or consumed stream must not be reused.
        LogitFrame f;
        check(a.Next(f), "consume reference frame");
        const auto result = CompareCaptures(a, b, t);
        check(!result.valid && !result.passed, "reject partial capture");
    }
    {
        CaptureReader a(cpu), b(dir / "missing.rxl");
        check(!b.Ready(), "missing capture cannot be read");
        check(a.SharesSourceWith(b), "identity lookup failure rejects unverifiable source");
    }
    fs::remove_all(dir, ec);
    check(!ec, "clean up physical test files");
    std::cout << "NATIVE_LOGIT_SOURCE_IDENTITY_PASS\n";
    return 0;
}
