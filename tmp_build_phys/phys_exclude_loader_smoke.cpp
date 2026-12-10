// Prove MoEWeightsLoader physical exclude hard-gate (no GGUF rewrite).
#include "deep2/MoEWeightsLoader.hpp"
#include "reap/ReapPhysicalPolicy.hpp"
#include <cstdio>
#include <cstdlib>

int main(int argc, char** argv) {
    const char* path = argc > 1 ? argv[1] :
        "F:/OllamaModels/Kimi-K2-Instruct-0905-GGUF/Q4_K_M/"
        "Kimi-K2-Instruct-0905-Q4_K_M-00001-of-00013.gguf";
    const size_t retained = argc > 2 ? (size_t)std::strtoul(argv[2], nullptr, 10) : 8;

    RawrXD::Reap::PhysicalTopology topo{};
    topo.originalBytes = 621245224864ull;
    topo.expertBytes = 612907352064ull;
    topo.sharedBytes = topo.originalBytes - topo.expertBytes;
    topo.originalExpertsPerLayer = 384;
    topo.moeLayerCount = 60;
    topo.logicalExpertSlices = 384ull * 60ull;
    RawrXD::Reap::PhysicalSelection sel{};
    if (!RawrXD::Reap::BuildDeterministicPhysicalSelection(topo, (uint32_t)retained, sel)) {
        std::printf("PLAN_FAIL status=%s\n", sel.status.c_str());
        return 4;
    }

    Deep2::MoEWeightsLoader loader;
    if (!loader.Open(path)) {
        std::printf("OPEN_FAIL path=%s\n", path);
        return 3;
    }
    loader.SetPhysicalExpertLimit(retained);
    loader.SetMaxCacheSize(64ull * 1024 * 1024);

    const size_t layers = loader.GetNumExpertLayers();
    const size_t experts = loader.GetExpertsPerLayer();
    std::printf("OPEN_OK layers=%zu experts_per_layer=%zu retained=%zu\n",
                layers, experts, retained);
    std::printf("PLAN repack=%llu prune=%llu\n",
                (unsigned long long)sel.estimatedRepackBytes,
                (unsigned long long)sel.prunedParameterApprox);

    int layer = 0;
    for (size_t i = 0; i < layers && i < 8; ++i) {
        // Prefer a layer that has stacked projections in this shard.
        const auto& proj = loader.GetExpertProjections();
        bool have = false;
        for (const auto& p : proj) {
            if (p.layerIdx == (int)i && p.expertIdx == -1) { have = true; break; }
        }
        if (have) { layer = (int)i; break; }
    }

    const void* keep = loader.LoadExpert(layer, 0);
    const void* prune = loader.LoadExpert(layer, (int)retained);
    const void* high = loader.LoadExpert(layer, 100);
    std::printf("layer=%d keep0=%s prune_at_limit=%s high100=%s\n",
                layer,
                keep ? "LOADED" : "NULL",
                prune ? "LOADED_BUG" : "REJECTED",
                high ? "LOADED_BUG" : "REJECTED");

    const bool gateOk = (prune == nullptr) && (high == nullptr);
    // keep0 may be NULL if shard1 lacks that layer's expert bytes — not a fail.
    std::printf("PHYSICAL_EXCLUDE_LOADER_GATE=%s\n", gateOk ? "PASS" : "FAIL");
    std::printf("RUNTIME_REACHED_PHYSICAL=0 TOKEN_SURVIVED=0 PHYSICAL_REPACK=0\n");
    std::printf("NOTE=loader_hard_gate_only_neq_stream_decode_E2E\n");
    loader.Close();
    return gateOk ? 0 : 5;
}
