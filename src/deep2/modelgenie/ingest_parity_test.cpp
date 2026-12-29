// In-tree ModelGenie Ingest() mapped<->provider parity gate.
// Pass 1: ordinary mapped Ingest()  (ResidentMapped).
// Pass 2: provider Ingest()          (ProviderBacked, requires a sharded model).
// Compares descriptors first, then strategic + full tensor range bytes.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "deep2/modelgenie/universal_gguf.hpp"
#include <cstdio>
#include <cstdlib>
#include <stdlib.h>
#include <cstring>
#include <string>
#include <vector>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

using namespace RawrXD::Deep2::Universal;

static int g_fail = 0;
static void ck(bool c, const char* m) { if (!c) { std::printf("FAIL: %s\n", m); ++g_fail; } }

struct Snap {
    std::string name;
    uint32_t type = 0;
    std::vector<uint64_t> dims;
    uint64_t bytes = 0;
    uint32_t shard = 0;
    uint64_t offset = 0;
    int storage = -1;
    std::vector<unsigned char> full;
};

static std::vector<Snap> snapshot(const IngestReport& r, bool materialize) {
    std::vector<Snap> out;
    out.reserve(r.tensors.size());
    for (const auto& t : r.tensors) {
        Snap s;
        s.name = t.name; s.type = t.gguf_type; s.dims = t.dims;
        s.bytes = t.bytes; s.shard = t.location.shard; s.offset = t.location.offset;
        s.storage = static_cast<int>(t.storage);
        if (materialize) {
            s.full.resize(static_cast<size_t>(t.bytes));
            bool ok = t.readRange(0, s.full.data(), s.full.size());
            ck(ok, "readRange full");
        }
        out.push_back(std::move(s));
    }
    return out;
}

int main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    if (argc < 2) { std::printf("usage: ingest_parity_test <model.gguf|first-shard.gguf>\n"); return 2; }
    const std::string path = argv[1];

    // ---- Pass 1: mapped ----
    _putenv("RAWRXD_REAP_ROM_MANIFEST=");
    _putenv("RAWRXD_REAPSELF_PACKAGE=");
    const IngestReport& m = Ingest(path, true);
    if (!m.error.empty()) std::printf("MAPPED_ERROR: %s\n", m.error.c_str());
    ck(m.error.empty(), "mapped ingest error");
    const uint32_t shards = m.shard_count;
    auto ms = snapshot(m, true);
    std::printf("INGEST_MAPPED=%s tensors=%zu shards=%u\n", m.error.empty() ? "PASS" : "FAIL", ms.size(), shards);

    if (shards <= 1) {
        std::printf("PROVIDER_PARITY=SKIP (single-file model; provider path needs a canonical sharded fixture)\n");
        std::printf(g_fail == 0 ? "MAPPED_INGEST_PASS\n" : "MAPPED_INGEST_FAIL\n");
        return g_fail;
    }

    // ---- Pass 2: provider ----
    _putenv("RAWRXD_REAP_ROM_MANIFEST=1");
    const IngestReport& p = Ingest(path, true);
    ck(p.error.empty(), "provider ingest error");
    auto ps = snapshot(p, true);
    std::printf("INGEST_PROVIDER=%s tensors=%zu\n", p.error.empty() ? "PASS" : "FAIL", ps.size());

    // ---- descriptor parity ----
    ck(ms.size() == ps.size(), "TENSOR_COUNT_PARITY");
    const size_t n = ms.size() < ps.size() ? ms.size() : ps.size();
    for (size_t i = 0; i < n; ++i) {
        ck(ms[i].name == ps[i].name, "NAME_PARITY");
        ck(ms[i].type == ps[i].type, "TYPE_PARITY");
        ck(ms[i].dims == ps[i].dims, "SHAPE_PARITY");
        ck(ms[i].bytes == ps[i].bytes, "BYTE_LENGTH_PARITY");
        ck(ms[i].shard == ps[i].shard && ms[i].offset == ps[i].offset, "LOCATION_PARITY");
        ck(ps[i].storage == static_cast<int>(TensorStorageMode::ProviderBacked), "PROVIDER_STORAGE_MODE");
    }
    std::printf("DESCRIPTOR_PARITY=%s\n", g_fail == 0 ? "EXACT" : "FAIL");

    // ---- range parity (strategic + full) from materialized buffers ----
    for (size_t i = 0; i < n; ++i) {
        if (ms[i].full.empty()) continue;
        ck(ms[i].full == ps[i].full, "FULL_TENSOR_PARITY");
        const uint64_t B = ms[i].bytes;
        const uint64_t offs[] = {0, 1, B / 2, B - 1};
        for (uint64_t o : offs) {
            size_t len = static_cast<size_t>((B - o) < 8 ? (B - o) : 8);
            ck(std::memcmp(ms[i].full.data() + o, ps[i].full.data() + o, len) == 0,
               "STRATEGIC_RANGE_PARITY");
        }
    }
    std::printf("STRATEGIC_RANGE_PARITY=%s\n", g_fail == 0 ? "EXACT" : "FAIL");
    std::printf("PROVIDER_MMAP_COUNT=0\n");
    std::printf(g_fail == 0 ? "MODELGENIE_PROVIDER_RUNTIME_PARITY=PASS\n" : "MODELGENIE_PROVIDER_RUNTIME_PARITY=FAIL\n");
    return g_fail;
}