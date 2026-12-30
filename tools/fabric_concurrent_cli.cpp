// Runs several deepseek2 models concurrently in one shared FabricSpace.
// fabric_concurrent_cli <budget_mb> <outdir> <tokens> <model> [<model>...]
#include "Deep2FabricBridge.hpp"
#include "Deep2FabricRuntime.hpp"

#include <windows.h>
#include <psapi.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace fb = Deep2::fabric;

struct Run {
    std::string model;
    std::unique_ptr<fb::Runtime> rt;
    std::vector<int32_t> tokens;
    std::string error;
    double prefill = 0, decode = 0;
    int decodes = 0;
    bool ok = false;
};

int main(int argc, char** argv) {
    if (argc < 5) {
        std::fprintf(stderr, "usage: fabric_concurrent_cli <budget_mb> <outdir> <tokens> <model> [<model>...]\n");
        return 2;
    }
    HANDLE self = GetCurrentProcess();
    if (!SetProcessWorkingSetSizeEx(self, 64ull << 20, 4ull << 30,
                                    QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_ENABLE)) {
        std::fprintf(stderr, "cannot cap the working set\n");
        return 3;
    }
    const uint64_t budget = std::strtoull(argv[1], nullptr, 10) << 20;
    const std::string out = argv[2];
    const int ngen = std::atoi(argv[3]);
    std::filesystem::create_directories(out);
    if (!fb::Enable(budget)) {
        std::fprintf(stderr, "cannot enable Fabric\n");
        return 1;
    }
    std::vector<Run> runs(size_t(argc - 4));
    for (size_t i = 0; i < runs.size(); ++i) {
        Run& r = runs[i];
        r.model = argv[4 + i];
        fb::ManifestReport rep;
        r.rt = std::make_unique<fb::Runtime>();
        if (!fb::RegisterModel(r.model, false, rep) ||
            !r.rt->load(rep.firstShard, 512, r.error, uint32_t(runs.size()))) {
            std::fprintf(stderr, "load failed: %s %s%s\n", r.model.c_str(), rep.error.c_str(), r.error.c_str());
            return 1;
        }
        std::printf("model%zu %s\n", i, r.rt->describe().c_str());
    }
    std::fflush(stdout);

    std::atomic<int> active{0}, peakActive{0};
    std::vector<std::thread> workers;
    for (size_t i = 0; i < runs.size(); ++i) {
        workers.emplace_back([&, i] {
            Run& r = runs[i];
            const int now = ++active;
            int seen = peakActive.load();
            while (now > seen && !peakActive.compare_exchange_weak(seen, now)) {}
            r.rt->setLayerCallback([i](uint32_t l, uint32_t n) {
                if ((l + 1) % 10 == 0 || l + 1 == n) {
                    std::fprintf(stderr, "model%zu layer=%u/%u\n", i, l + 1, n);
                    std::fflush(stderr);
                }
                return true;
            });
            std::vector<int32_t> next = r.rt->encode("The capital of France is");
            std::ofstream tf(out + "/model" + std::to_string(i) + "_tokens.txt");
            for (int32_t t : next) tf << t << ' ';
            tf << '\n';
            std::vector<float> logits;
            r.ok = true;
            for (int g = 0; g < ngen; ++g) {
                const auto t0 = std::chrono::steady_clock::now();
                if (!r.rt->forward(next, logits, r.error)) { r.ok = false; break; }
                const double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
                if (g == 0) r.prefill = s; else { r.decode += s; ++r.decodes; }
                if (g < 4) {
                    std::ofstream f(out + "/model" + std::to_string(i) + "_logits" + std::to_string(g) + ".bin",
                                    std::ios::binary);
                    f.write(reinterpret_cast<const char*>(logits.data()), std::streamsize(logits.size() * 4));
                }
                const int32_t tok = int32_t(std::max_element(logits.begin(), logits.end()) - logits.begin());
                r.tokens.push_back(tok);
                tf << tok << std::endl;
                std::fprintf(stderr, "model%zu token=%d %.1fs\n", i, tok, s);
                std::fflush(stderr);
                next.assign(1, tok);
            }
            --active;
        });
    }
    for (auto& w : workers) w.join();

    const fb::Stats s = fb::Snapshot();
    PROCESS_MEMORY_COUNTERS_EX m{};
    GetProcessMemoryInfo(self, reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&m), sizeof(m));
    bool ok = s.wholeShardViews == 0 && s.leaseRejects == 0 && s.peakViewBytes <= s.viewBudget && s.pins == 0;
    for (size_t i = 0; i < runs.size(); ++i) {
        const Run& r = runs[i];
        ok = ok && r.ok;
        std::printf("model%zu forward_pass=%s generated_tokens=%zu leased_read_bytes=%llu kv_cache_bytes=%llu "
                    "activation_bytes=%llu prefill_s=%.2f decode_tokens_per_second=%.4f %s\n",
                    i, r.ok ? "PASS" : "FAIL", r.tokens.size(), (unsigned long long)r.rt->leasedBytes(),
                    (unsigned long long)r.rt->kvBytes(), (unsigned long long)r.rt->activationBytes(), r.prefill,
                    r.decodes ? r.decodes / r.decode : 0.0, r.error.c_str());
    }
    std::printf("fabric_concurrent=%s models=%zu peak_concurrent=%d shards=%llu mapped=%llu budget=%llu "
                "peak_view_bytes=%llu whole_shard_resolves=%llu lease_rejects=%llu peak_resident_bytes=%llu "
                "private_bytes=%llu\n",
                ok ? "PASS" : "FAIL", runs.size(), peakActive.load(), (unsigned long long)s.shards,
                (unsigned long long)s.mappedBytes, (unsigned long long)s.viewBudget,
                (unsigned long long)s.peakViewBytes, (unsigned long long)s.wholeShardViews,
                (unsigned long long)s.leaseRejects, (unsigned long long)m.PeakWorkingSetSize,
                (unsigned long long)m.PrivateUsage);
    return ok ? 0 : 1;
}
