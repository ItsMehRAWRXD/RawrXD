// ============================================================================
// engine_main.cpp — Deep2 engine CLI entry point
//
// Minimal, real entry point so rawrxd_deep2_engine links as an executable.
// Usage:
//   rawrxd_deep2_engine                 -> prints usage and exits 0
//   rawrxd_deep2_engine <model.gguf>    -> loads the model, reports status
//   rawrxd_deep2_engine <model.gguf> "<prompt>" [maxTokens]
//                                      -> loads the model and generates text
//
// The engine object is constructed unconditionally so the deliverable is a
// real, runnable executable; model loading / generation are guarded by args
// so the binary never dereferences an unloaded model.
// ============================================================================

#include "Deep2Engine.h"
#include "Deep2FabricBridge.hpp"

#include <windows.h>
#include <psapi.h>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    // Ensure the Windows console emits UTF-8 (not CP1252) so detokenized
    // model output (which is UTF-8 from the BPE tokenizer) renders correctly
    // instead of mojibake like Ã¡lÑ‘Ð½.
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);

    std::printf("[deep2-engine] rawrxd_deep2_engine starting\n");

    try {
        Deep2::Deep2Engine engine;

        if (argc < 2) {
            std::printf("usage: %s <model.gguf> [\"prompt\"] [maxTokens]\n",
                        argc > 0 ? argv[0] : "rawrxd_deep2_engine");
            return 0;
        }

        const std::string modelPath = argv[1];
        std::printf("[deep2-engine] loading model: %s\n", modelPath.c_str());
        if (const char* device = std::getenv("RAWRXD_VULKAN_DEVICE"); device && device[0]) {
            engine.setVulkanDeviceNeedle(device);
            std::printf("[deep2-engine] Vulkan device selector: %s\n", device);
        }
        if (!engine.loadModel(modelPath)) {
            std::fprintf(stderr, "[deep2-engine] loadModel failed: %s\n",
                         modelPath.c_str());
            return 2;
        }
        std::printf("[deep2-engine] model loaded\n");

        // Keep the production executable diagnosable without changing the
        // model or silently changing the default.  A positive bounded value
        // lets a parity run reproduce a single-worker or fixed-width host
        // schedule; when unset, the engine keeps its normal auto-detected
        // pool.  This is intentionally applied after loadModel because the
        // load-only path creates the pool while admitting the real model
        // geometry.
        if (const char* threadEnv = std::getenv("RAWRXD_DEEP2_THREADS")) {
            char* end = nullptr;
            const unsigned long requested = std::strtoul(threadEnv, &end, 10);
            if (end != threadEnv && *end == '\0' && requested >= 1 && requested <= 256) {
                engine.setNumThreads(static_cast<size_t>(requested));
                std::printf("[deep2-engine] ThreadPool: %lu threads (environment override)\n",
                            requested);
            } else {
                std::fprintf(stderr,
                             "[deep2-engine] ignoring invalid RAWRXD_DEEP2_THREADS=%s\n",
                             threadEnv);
            }
        }

        if (argc >= 3) {
            const std::string prompt = argv[2];
            const size_t maxTokens = (argc >= 4)
                ? static_cast<size_t>(std::strtoul(argv[3], nullptr, 10))
                : 256u;
            Deep2::GenerationOptions greedyOptions{};
            greedyOptions.temperature = 0.0f;
            greedyOptions.topK = 1;
            engine.configureGeneration(greedyOptions);
            std::vector<std::string> requestPrompts;
            if (const char* promptList = std::getenv("RAWRXD_REQUEST_PROMPTS"); promptList && promptList[0]) {
                std::string list(promptList); size_t begin = 0;
                while (begin <= list.size()) {
                    const size_t end = list.find(';', begin);
                    requestPrompts.push_back(list.substr(begin, end == std::string::npos ? end : end - begin));
                    if (end == std::string::npos) break; begin = end + 1;
                }
            }
            if (requestPrompts.empty()) requestPrompts.push_back(prompt);
            unsigned long repeat = 1;
            if (const char* r = std::getenv("RAWRXD_REPEAT_REQUESTS"); r && r[0])
                repeat = std::strtoul(r, nullptr, 10);
            if (repeat == 0 || repeat > 100) repeat = 1;
            if (requestPrompts.size() > repeat) repeat = static_cast<unsigned long>(requestPrompts.size());
            for (unsigned long request = 0; request < repeat; ++request) {
                const std::string& requestPrompt = requestPrompts[request % requestPrompts.size()];
                std::printf("[deep2-engine] request=%lu prompt: %s\n", request + 1, requestPrompt.c_str());
                const std::string out = engine.generateText(requestPrompt, maxTokens);
                std::printf("[deep2-engine] request=%lu output: %s\n", request + 1, out.c_str());
            }
        }
        if (Deep2::fabric::Enabled()) {
            const Deep2::fabric::Stats fs = Deep2::fabric::Snapshot();
            std::printf("[deep2-engine] fabric shards=%llu mapped=%llu budget=%llu peak_view=%llu read=%llu pins=%llu "
                        "acquires=%llu evictions=%llu lease_rejects=%llu whole_shard_views=%llu\n",
                        (unsigned long long)fs.shards, (unsigned long long)fs.mappedBytes,
                        (unsigned long long)fs.viewBudget, (unsigned long long)fs.peakViewBytes,
                        (unsigned long long)fs.readBytes, (unsigned long long)fs.pins,
                        (unsigned long long)fs.acquires, (unsigned long long)fs.evictions,
                        (unsigned long long)fs.leaseRejects, (unsigned long long)fs.wholeShardViews);
            PROCESS_MEMORY_COUNTERS_EX mem{};
            GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&mem), sizeof(mem));
            std::printf("[deep2-engine] memory peak_resident=%llu private=%llu\n",
                        (unsigned long long)mem.PeakWorkingSetSize, (unsigned long long)mem.PrivateUsage);
        }
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "[deep2-engine] fatal: %s\n", e.what());
        return 3;
    } catch (...) {
        std::fprintf(stderr, "[deep2-engine] fatal: unknown exception\n");
        return 4;
    }
}
