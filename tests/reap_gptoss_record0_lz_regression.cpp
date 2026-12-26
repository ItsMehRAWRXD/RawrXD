#include <cstdio>
static int g_check_fails = 0;
static void check_release(bool ok, const char* expr, int line) {
    if (!ok) {
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, line, expr);
        ++g_check_fails;
    }
}
#define CHECK(expr) check_release(static_cast<bool>(expr), #expr, __LINE__)
#include "../src/deep2/ReapSelfContainedCodec.hpp"
#include <cstdlib>
#include <vector>

int main() {
    const char* package = std::getenv("RAWRXD_GPTOSS_REAPSC");
    CHECK(package && *package);
    if (!package || !*package) {
        std::fprintf(stderr, "FAIL: RAWRXD_GPTOSS_REAPSC is not set\n");
        return 1;
    }
    Deep2::ReapSelf::PackageReader reader;
    std::string error;
    const bool opened = reader.open(package, error);
    CHECK(opened);
    if (!opened) {
        std::fprintf(stderr, "FAIL: cannot open package %s: %s\n", package, error.c_str());
        return 1;
    }
    std::vector<uint8_t> bytes(64);
    CHECK(reader.readLogicalRange(0, bytes.size(), bytes.data(), error));
    std::printf("record0 records=%llu\n", static_cast<unsigned long long>(reader.recordCount()));
    CHECK(reader.recordCount() == 1985);
    if (g_check_fails == 0) std::printf("record0 records=%llu\n", static_cast<unsigned long long>(reader.recordCount()));
    return g_check_fails ? 1 : 0;
}