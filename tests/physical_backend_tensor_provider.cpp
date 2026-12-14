#include "deep2/vwa/PackagePhysicalBackend.hpp"
#include "deep2/modelgenie/Deep2TensorProvider.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {
bool check(bool value, const char* label) {
    if (!value) std::fprintf(stderr, "FAIL: %s\n", label);
    return value;
}
}

int main(int argc, char** argv) {
    const char* env = std::getenv("RAWRXD_REAPSELF_PACKAGE");
    const std::string package = argc > 1 ? argv[1] : (env ? env : "");
    if (!check(!package.empty(), "genuine REAPSELF package path supplied")) return 1;

    Deep2::vwa::PackagePhysicalBackend unopened;
    std::vector<uint8_t> bytes(64);
    if (!check(!unopened.Read(0, 0, bytes.size(), bytes.data()),
               "unopened package rejects reads")) return 1;

    Deep2::vwa::PackagePhysicalBackend backend;
    std::string error;
    if (!check(backend.Open(package, error), "REAPSELF package opened")) {
        std::fprintf(stderr, "open error: %s\n", error.c_str());
        return 1;
    }
    auto& reader = backend.reader();
    if (!check(reader.recordCount() != 0,
               "package exposes logical record space")) return 1;

    std::vector<uint8_t> expected(bytes.size()), actual(bytes.size());
    if (!check(reader.readLogicalRange(0, expected.size(), expected.data(), error),
               "canonical logical decode succeeds")) return 1;
    if (!check(backend.Read(0, 0, actual.size(), actual.data()),
               "physical backend read succeeds")) return 1;
    if (!check(actual == expected, "physical read matches canonical decode")) return 1;

    RawrXD::Deep2::PhysicalBackendTensorProvider provider(backend);
    RawrXD::Deep2::TensorLocation location{0, 0, 64};
    std::vector<uint8_t> provided(64);
    if (!check(provider.read(location, 0, provided.data(), provided.size()),
               "production tensor provider delegates to physical backend")) return 1;
    if (!check(provided == expected, "provider bytes match canonical decode")) return 1;
    if (!check(!provider.read(location, 63, provided.data(), 2),
               "provider rejects tensor-relative overflow")) return 1;

    // A single-package backend has one logical shard. Foreign shard IDs must
    // fail closed rather than aliasing shard zero.
    if (!check(!backend.Read(1, 0, actual.size(), actual.data()),
               "foreign shard rejected")) return 1;
    if (!check(!backend.Read(0, UINT64_MAX, 1, actual.data()),
               "overflowing address rejected")) return 1;
    if (!check(!reader.readLogicalRange(UINT64_MAX, 1, actual.data(), error),
               "canonical out-of-bounds range rejected")) return 1;

    // Exercise a range crossing decoded record boundaries when available.
    const uint64_t cross = 64;
    {
        std::vector<uint8_t> crossExpected(128), crossActual(128);
        if (!check(reader.readLogicalRange(cross, crossExpected.size(),
                                           crossExpected.data(), error),
                   "cross-record canonical decode succeeds")) return 1;
        if (!check(backend.Read(0, cross, crossActual.size(), crossActual.data()),
                   "cross-record physical read succeeds")) return 1;
        if (!check(crossActual == crossExpected,
                   "cross-record physical bytes match")) return 1;
    }

    if (!check(reader.activeTransientBytes() <= reader.scratchBudgetBytes(),
               "scratch accounting stays within configured budget")) return 1;
    reader.close();
    if (!check(reader.activeTransientBytes() == 0,
               "scratch accounting releases on package close")) return 1;
    int lease = -1;
    if (!check(!backend.ReadDevice(0, 0, 1, lease) && lease == -1,
               "device acquisition fails closed without assembler")) return 1;

    std::puts("PHYSICAL_BACKEND_TENSOR_PROVIDER=PASS");
    return 0;
}
