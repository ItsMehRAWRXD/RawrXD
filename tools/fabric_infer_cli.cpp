// Bounded driver for the Fabric-backed DeepSeek/Kimi runtime.
//   fabric_infer_cli inventory <model> <out.tsv>
//   fabric_infer_cli kernels   <model> <outdir>
//   fabric_infer_cli tokenize  <model> <text>
//   fabric_infer_cli run       <model> <prompt> <outdir> <layers> [ngen] [gguf_routing]
#include "DeepseekRuntime.hpp"
#include "QuantKernels.hpp"
#include "fabric_space.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <map>
#include <string>
#include <vector>

using namespace fabric_infer;

namespace {

constexpr uint64_t kResident = 4ull << 30;
constexpr uint64_t kWindow = 64ull << 20;

bool limitProcess() {
    HANDLE self = GetCurrentProcess();
    const bool bg = SetPriorityClass(self, PROCESS_MODE_BACKGROUND_BEGIN) != 0;
    const bool ws = SetProcessWorkingSetSizeEx(self, 64ull << 20, kResident,
                                               QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_ENABLE) != 0;
    std::fprintf(stderr, "limits: background_io=%d hard_working_set_4GiB=%d window=64MiB threads=2\n", bg, ws);
    return bg && ws;
}

void save(const std::string& p, const void* d, size_t n) {
    FILE* f = std::fopen(p.c_str(), "wb");
    if (!f) { std::fprintf(stderr, "cannot write %s\n", p.c_str()); std::exit(1); }
    std::fwrite(d, 1, n, f);
    std::fclose(f);
}

void report() {
    FabricSpaceStatsBlock s{};
    FabricSpaceStats(&s);
    PROCESS_MEMORY_COUNTERS_EX m{};
    GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&m), sizeof(m));
    std::printf("fabric capacity=%llu shards=%llu logical=%llu view=%llu peak_view=%llu pins=%llu acquires=%llu "
                "hits=%llu evictions=%llu\n",
                s.capacity, s.shards, s.mapped_bytes, s.view_bytes, s.peak_view_bytes, s.pins, s.acquires, s.hits,
                s.evictions);
    std::printf("process working_set=%zu peak_working_set=%zu private=%zu page_faults=%lu\n", size_t(m.WorkingSetSize),
                size_t(m.PeakWorkingSetSize), size_t(m.PrivateUsage), m.PageFaultCount);
}

int inventory(const GgufModel& m, const std::string& out) {
    FILE* f = std::fopen(out.c_str(), "w");
    if (!f) return 1;
    for (size_t i = 0; i < m.shards().size(); ++i) {
        const Shard& s = m.shards()[i];
        std::fprintf(f, "S\t%zu\t%u\t%llu\t%llu\t%llu\t%llu\t%llu\t%llu\n", i, s.version, s.tensorCount, s.kvCount,
                     s.alignment, s.dataOffset, s.size, s.logicalBase);
    }
    for (const Tensor& t : m.tensors())
        std::fprintf(f, "T\t%s\t%u\t%u\t%llu\t%llu\t%llu\t%llu\t%u\t%llu\t%llu\t%llu\n", t.name.c_str(), t.type,
                     t.nDims, t.dims[0], t.dims[1], t.dims[2], t.dims[3], t.shard, t.fileOffset, t.bytes, t.logical);
    std::fclose(f);
    std::printf("shards=%zu tensors=%zu meta=%zu\n", m.shards().size(), m.tensors().size(), m.metaKeys().size());
    return 0;
}

// Decodes a few real rows of each tensor type and writes inputs and outputs.
int kernels(const GgufModel& m, const std::string& dir) {
    std::map<uint32_t, const Tensor*> pick;
    for (const Tensor& t : m.tensors()) {
        auto& cur = pick[t.type];
        if (!cur || t.bytes > cur->bytes) cur = &t;
    }
    FILE* idx = std::fopen((dir + "/kernels.tsv").c_str(), "w");
    if (!idx) return 1;
    for (auto& [type, t] : pick) {
        const size_t cols = size_t(t->dims[0]);
        const size_t rb = rowBytes(type, cols);
        const size_t rows = size_t((std::min<uint64_t>)(16, t->rows()));
        const uint64_t first = t->rows() / 2 > rows ? t->rows() / 2 : 0;
        FabricSpaceLease l{};
        const auto* src = static_cast<const uint8_t*>(FabricSpaceAcquire(t->logical + first * rb, rows * rb, &l));
        if (!src) return 1;
        std::vector<float> dec(rows * cols), x(cols), dot(rows), ax(cols, 0.0f);
        for (size_t i = 0; i < cols; ++i) x[i] = float(int((i * 2654435761u) % 2001) - 1000) / 1000.0f;
        for (size_t r = 0; r < rows; ++r) {
            dequantize(type, src + r * rb, &dec[r * cols], cols);
            dot[r] = dotRow(type, src + r * rb, x.data(), cols);
            axpyRow(type, src + r * rb, 0.25f * float(r + 1), ax.data(), cols);
        }
        FabricSpaceRelease(l.id, l.generation);
        const std::string b = dir + "/" + dtypeName(type);
        save(b + ".dec", dec.data(), dec.size() * 4);
        save(b + ".x", x.data(), x.size() * 4);
        save(b + ".dot", dot.data(), dot.size() * 4);
        save(b + ".axpy", ax.data(), ax.size() * 4);
        std::fprintf(idx, "%s\t%u\t%s\t%llu\t%zu\t%zu\n", dtypeName(type), type, m.shards()[t->shard].path.c_str(),
                     t->fileOffset + first * rb, rows, cols);
        std::printf("%s %s rows=%zu cols=%zu\n", dtypeName(type), t->name.c_str(), rows, cols);
    }
    std::fclose(idx);
    return 0;
}

int run(int argc, char** argv) {
    if (argc < 6) return 2;
    const std::string dir = argv[4];
    RuntimeOptions o;
    o.threads = 2;
    o.windowBytes = kWindow;
    o.layerLimit = uint32_t(std::atoi(argv[5]));
    o.traceDir = dir;
    const int ngen = argc > 6 ? std::atoi(argv[6]) : 1;
    if (argc > 7) o.groupRouting = 0;
    std::filesystem::create_directories(dir);
    DeepseekRuntime rt;
    std::string err;
    if (!rt.load(argv[2], o, err)) { std::fprintf(stderr, "%s\n", err.c_str()); return 1; }
    std::printf("%s\n", rt.describe().c_str());
    std::vector<int32_t> toks = rt.tokenizer().encode(argv[3]);
    FILE* ft = std::fopen((dir + "/tokens.txt").c_str(), "w");
    for (int32_t t : toks) std::fprintf(ft, "%d ", t);
    std::fprintf(ft, "\n");
    std::fflush(ft);
    std::vector<float> logits;
    for (int g = 0; g < ngen; ++g) {
        const auto t0 = std::chrono::steady_clock::now();
        if (!rt.forward(toks, logits, err)) { std::fprintf(stderr, "%s\n", err.c_str()); std::fclose(ft); return 1; }
        const double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        if (logits.empty()) { std::printf("partial forward %.2fs\n", s); break; }
        if (g < 4) save(dir + "/logits" + std::to_string(g) + ".bin", logits.data(), logits.size() * 4);
        const int32_t best = int32_t(std::max_element(logits.begin(), logits.end()) - logits.begin());
        std::fprintf(ft, "%d %.2f\n", best, s);
        std::fflush(ft);
        std::printf("token %d %d %.2fs\n", g, best, s);
        std::fflush(stdout);
        toks = {best};
    }
    std::fclose(ft);
    const RuntimeStats& st = rt.stats();
    std::printf("runtime weight_bytes=%llu leases=%llu peak_lease=%llu lease_s=%.3f fault_s=%.3f kv=%llu\n",
                st.weightBytes, st.leases, st.peakPinnedBytes, st.leaseSeconds, st.faultSeconds, rt.kvBytes());
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 4) {
        std::fprintf(stderr, "usage: fabric_infer_cli inventory|kernels|tokenize|run <model> ...\n");
        return 2;
    }
    if (!limitProcess()) { std::fprintf(stderr, "could not apply resource limits\n"); return 1; }
    if (!FabricSpaceInit(kResident)) return 1;
    const std::string mode = argv[1];
    int rc = 2;
    if (mode == "run") {
        rc = run(argc, argv);
    } else {
        GgufModel m;
        std::string err;
        if (!m.open(argv[2], err)) { std::fprintf(stderr, "%s\n", err.c_str()); return 1; }
        if (mode == "inventory") rc = inventory(m, argv[3]);
        else if (mode == "kernels") { std::filesystem::create_directories(argv[3]); rc = kernels(m, argv[3]); }
        else if (mode == "tokenize") {
            Tokenizer t;
            if (!t.load(m, err)) { std::fprintf(stderr, "%s\n", err.c_str()); return 1; }
            for (int i = 3; i < argc; ++i) {
                for (int32_t id : t.encode(argv[i])) std::printf("%d ", id);
                std::printf("\n");
            }
            rc = 0;
        }
    }
    report();
    FabricSpaceDestroy();
    return rc;
}
