#include "../src/deep2/ReapSelfContainedCodec.hpp"
#include <cassert>
#include <cstdlib>
#include <vector>

int main() {
    const char* package = std::getenv("RAWRXD_GPTOSS_REAPSC");
    assert(package && *package);
    Deep2::ReapSelf::PackageReader reader;
    std::string error;
    assert(reader.open(package, error));
    std::vector<uint8_t> bytes(64);
    assert(reader.readLogicalRange(0, bytes.size(), bytes.data(), error));
    assert(reader.recordCount() == 1985);
    return 0;
}
