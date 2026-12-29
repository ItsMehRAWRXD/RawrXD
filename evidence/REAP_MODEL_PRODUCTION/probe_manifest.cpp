// Diagnostic probe (batch 069): reproduce the reference's manifest parsing in
// isolation and print any exception instead of fast-failing. Confirms the exact
// operation that raises before the reference dies with 0xC0000409.
#include <nlohmann/json.hpp>
#include <cstdio>
#include <string>
#include <fstream>
using json = nlohmann::json;
int main(int argc, char** argv) {
    if (argc < 2) { std::printf("usage: probe_manifest <manifest.json>\n"); return 2; }
    std::ifstream mi(argv[1]);
    try {
        json m; mi >> m;
        auto md = m["metadata"];
        std::printf("metadata keys=%zu\n", md.size());
        // Exact reference reads (int assignment from json):
        std::printf("reading llama.block_count as int ...\n"); std::fflush(stdout);
        int nL = md["llama.block_count"];
        std::printf("  nL=%d\n", nL); std::fflush(stdout);
        int nH = md["llama.attention.head_count"];
        int nKV = md["llama.attention.head_count_kv"];
        int nE = md["llama.embedding_length"];
        int nFF = md["llama.feed_forward_length"];
        int ropeDim = md["llama.rope.dimension_count"];
        std::printf("  nH=%d nKV=%d nE=%d nFF=%d ropeDim=%d\n", nH, nKV, nE, nFF, ropeDim);
        double freqBase = std::stod(std::string(md["llama.rope.freq_base"]));
        double eps = std::stod(std::string(md["llama.layer_norm_rms_epsilon"]));
        std::printf("  freqBase=%g eps=%g\n", freqBase, eps);
        std::printf("PROBE_OK\n");
    } catch (const std::exception& e) {
        std::printf("PROBE_EXCEPTION: %s\n", e.what());
        return 3;
    }
    return 0;
}