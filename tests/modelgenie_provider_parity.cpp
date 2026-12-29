#include "deep2/modelgenie/universal_gguf.hpp"
#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <unordered_map>
#include <vector>

using namespace RawrXD::Deep2::Universal;

namespace {
struct Snapshot { std::string name; uint32_t type = 0; std::vector<uint64_t> dims; uint64_t bytes = 0; uint64_t hash = 1469598103934665603ull; };

bool hashMapped(const TensorRec& t, Snapshot& s) {
    std::vector<uint8_t> buf(1u << 20);
    for (uint64_t off = 0; off < t.bytes;) {
        const size_t n = static_cast<size_t>(std::min<uint64_t>(buf.size(), t.bytes - off));
        if (!t.data) return false;
        for (size_t i = 0; i < n; ++i) { s.hash ^= t.data[off + i]; s.hash *= 1099511628211ull; }
        off += n;
    }
    return true;
}

bool hashProvider(const TensorRec& t, uint64_t& hash) {
    std::vector<uint8_t> buf(1u << 20);
    for (uint64_t off = 0; off < t.bytes;) {
        const size_t n = static_cast<size_t>(std::min<uint64_t>(buf.size(), t.bytes - off));
        if (!t.readRange(off, buf.data(), n)) return false;
        for (size_t i = 0; i < n; ++i) { hash ^= buf[i]; hash *= 1099511628211ull; }
        off += n;
    }
    return true;
}
}

int main(int argc, char** argv) {
    const char* envModel = std::getenv("RAWRXD_MODELGENIE_PARITY_MODEL");
    const char* model = argc == 2 ? argv[1] : envModel;
    if (!model || !*model) {
        std::cerr << "MODELGENIE_PROVIDER_PARITY=SKIP (set RAWRXD_MODELGENIE_PARITY_MODEL or pass a first shard)\n";
        return 77;
    }
    std::cerr << "PARITY_001 mapped-ingest\n" << std::flush;
    _putenv_s("RAWRXD_REAP_ROM_MANIFEST", "");
    const auto& mapped = Ingest(model, false);
    std::cerr << "PARITY_002 mapped-result ok=" << mapped.ok << " tensors=" << mapped.tensors.size() << "\n" << std::flush;
    if (!mapped.ok || mapped.tensors.empty()) { std::cerr << "INGEST_MAPPED=FAIL " << mapped.error << "\n"; return 3; }
    std::vector<Snapshot> snap; snap.reserve(mapped.tensors.size());
    for (size_t ti = 0; ti < mapped.tensors.size(); ++ti) {
        const auto& t = mapped.tensors[ti];
        Snapshot s; s.name = t.name; s.type = t.gguf_type; s.dims = t.dims; s.bytes = t.bytes;
        if (!hashMapped(t, s)) { std::cerr << "PARITY_FAIL mapped-hash index=" << ti << " name=" << t.name << "\n" << std::flush; return 4; }
        snap.push_back(std::move(s));
        if ((ti % 64) == 0) std::cerr << "PARITY_MAPPED index=" << ti << "\n" << std::flush;
    }
    std::cerr << "PARITY_003 provider-ingest\n" << std::flush;
    _putenv_s("RAWRXD_REAP_ROM_MANIFEST", "provider-parity");
    const auto& provider = Ingest(model, false);
    std::cerr << "PARITY_004 provider-result ok=" << provider.ok << " tensors=" << provider.tensors.size() << " error=" << provider.error << "\n" << std::flush;
    if (!provider.ok || provider.tensors.size() != snap.size()) { std::cerr << "INGEST_PROVIDER=FAIL\n"; return 5; }
    std::unordered_map<std::string, const Snapshot*> byName;
    byName.reserve(snap.size());
    for (const auto& s : snap) byName.emplace(s.name, &s);
    for (size_t i = 0; i < provider.tensors.size(); ++i) {
        const auto& b = provider.tensors[i];
        const auto it = byName.find(b.name);
        if (it == byName.end()) {
            std::cerr << "PARITY_FAIL missing mapped tensor provider=" << b.name << "\n" << std::flush;
            return 6;
        }
        const auto& a = *it->second;
        if (b.storage != TensorStorageMode::ProviderBacked || b.data || !b.provider ||
            a.name != b.name || a.type != b.gguf_type || a.dims != b.dims || a.bytes != b.bytes) {
            std::cerr << "PARITY_FAIL descriptor index=" << i
                      << " mapped=" << a.name << " provider=" << b.name
                      << " mapped_type=" << a.type << " provider_type=" << b.gguf_type
                      << " mapped_bytes=" << a.bytes << " provider_bytes=" << b.bytes
                      << " mapped_dims=" << a.dims.size() << " provider_dims=" << b.dims.size()
                      << "\n" << std::flush;
            return 6;
        }
        uint64_t h = 1469598103934665603ull;
        if (!hashProvider(b, h) || h != a.hash) { std::cerr << "PARITY_FAIL bytes index=" << i << " name=" << b.name << "\n" << std::flush; return 7; }
        if ((i % 64) == 0) std::cerr << "PARITY_PROVIDER index=" << i << "\n" << std::flush;
        if (b.bytes) {
            const uint64_t probes[] = {0, 1, b.bytes > 1 ? b.bytes - 2 : 0, b.bytes - 1};
            for (uint64_t off : probes) { uint8_t x = 0; if (!b.readRange(off, &x, 1)) return 8; }
        }
    }
    std::cout << "MODELGENIE_PROVIDER_RUNTIME_PARITY=PASS\n"
              << "TENSOR_COUNT=" << snap.size() << "\n"
              << "FULL_TENSOR_PARITY=EXACT\n";
    return 0;
}
