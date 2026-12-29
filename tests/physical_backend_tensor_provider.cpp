#include "deep2/modelgenie/universal_gguf.hpp"
#include "deep2/vwa/VwaPhysical.hpp"
#include "deep2/vwa/RomPhysicalBackend.hpp"

#include <cstdint>
#include <iostream>
#include <memory>
#include <fstream>
#include <nlohmann/json.hpp>
#include <vector>

using RawrXD::Deep2::Universal::PhysicalBackendTensorProvider;
using RawrXD::Deep2::Universal::TensorLocation;

int main() {
    std::vector<uint8_t> source(4096);
    for (size_t i = 0; i < source.size(); ++i)
        source[i] = static_cast<uint8_t>((i * 37u + 11u) & 0xffu);

    auto backend = std::make_shared<::Deep2::vwa::MemoryBackend>();
    backend->MapShard(7, source.data(), source.size());
    PhysicalBackendTensorProvider provider(backend);
    const TensorLocation location{7, 512, 1024};

    std::vector<uint8_t> got(257);
    if (!provider.read(location, 131, got.data(), got.size())) {
        std::cerr << "PHYSICAL_PROVIDER_READ=FAIL\n";
        return 1;
    }
    for (size_t i = 0; i < got.size(); ++i) {
        if (got[i] != source[512 + 131 + i]) {
            std::cerr << "PHYSICAL_PROVIDER_PARITY=FAIL\n";
            return 2;
        }
    }
    if (provider.read(location, 1024, got.data(), 1) ||
        provider.read(location, 1023, got.data(), 2) ||
        provider.read(TensorLocation{7, UINT64_MAX - 4, 8}, 0, got.data(), 1) ||
        provider.read(TensorLocation{8, 0, 8}, 0, got.data(), 1)) {
        std::cerr << "PHYSICAL_PROVIDER_REJECTION=FAIL\n";
        return 3;
    }
    std::cout << "PHYSICAL_PROVIDER_RUNTIME=PASS\n"
              << "RANGE_PARITY=EXACT\n"
              << "OVERFLOW_OOB_REJECTION=PASS\n";

    const char* manifestPath = std::getenv("RAWRXD_PHYSICAL_BACKEND_MANIFEST");
    if (!manifestPath || !*manifestPath) {
        std::cout << "ROM_BACKEND_RUNTIME=SKIP (set RAWRXD_PHYSICAL_BACKEND_MANIFEST)\n";
        return 0;
    }
    std::ifstream manifestFile(manifestPath, std::ios::binary);
    nlohmann::json manifest;
    if (!manifestFile || !(manifestFile >> manifest) ||
        !manifest.contains("tensors") || manifest["tensors"].empty()) {
        std::cerr << "ROM_BACKEND_MANIFEST=FAIL\n";
        return 4;
    }
    const auto& first = manifest["tensors"].front();
    const uint32_t shard = first.value("shard", 0u);
    const uint64_t offset = first.value("offset", 0ull);
    const uint64_t bytes = first.value("bytes", 0ull);
    if (bytes == 0 || bytes > (16u << 20)) {
        std::cerr << "ROM_BACKEND_MANIFEST=FAIL invalid first tensor\n";
        return 5;
    }
    auto rom = std::make_shared<::Deep2::vwa::RomPhysicalBackend>();
    std::string error;
    if (!rom->Open(manifestPath, error)) {
        std::cerr << "ROM_BACKEND_OPEN=FAIL " << error << "\n";
        return 6;
    }
    std::vector<uint8_t> romBytes(static_cast<size_t>(bytes));
    if (!rom->Read(shard, offset, bytes, romBytes.data())) {
        std::cerr << "ROM_BACKEND_READ=FAIL\n";
        return 7;
    }
    std::cout << "ROM_BACKEND_RUNTIME=PASS\n"
              << "ROM_TENSOR_RANGE_BYTES=" << bytes << "\n";
    return 0;
}
