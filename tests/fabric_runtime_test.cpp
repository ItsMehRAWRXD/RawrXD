// Compares MASM runtime configuration, binding, YaRN setup and the layer loop with C++.
// Usage: fabric_runtime_test [model.gguf [prompt layers]]
#include "DeepseekRuntime.hpp"
#include "fabric_runtime.h"
#include "fabric_space.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <vector>

using namespace fabric_infer;

namespace {

int failures = 0;
void check(bool ok, const std::string& what) {
    if (!ok) { ++failures; std::fprintf(stderr, "FAIL: %s\n", what.c_str()); }
}

std::map<std::string, int64_t> gIds;
int64_t shared(const std::string& p) {
    auto it = gIds.find(p);
    if (it != gIds.end()) return it->second;
    return gIds[p] = FabricSpaceMapShard(std::filesystem::path(p).wstring().c_str());
}

template <typename T> void put(std::string& s, T v) { s.append(reinterpret_cast<const char*>(&v), sizeof v); }
void gstr(std::string& s, const std::string& v) { put<uint64_t>(s, v.size()); s += v; }

struct Spec {
    std::map<std::string, uint32_t> ints = {
        {"block_count", 3}, {"embedding_length", 32}, {"attention.head_count", 4}, {"attention.head_count_kv", 1},
        {"feed_forward_length", 48}, {"expert_feed_forward_length", 16}, {"expert_count", 8},
        {"expert_used_count", 2}, {"leading_dense_block_count", 1}, {"expert_shared_count", 1},
        {"attention.q_lora_rank", 12}, {"attention.kv_lora_rank", 8}, {"rope.dimension_count", 4},
        {"attention.key_length", 8}, {"attention.value_length", 6}, {"expert_gating_func", 2},
        {"expert_weights_norm", 1}};
    std::map<std::string, float> floats = {{"attention.layer_norm_rms_epsilon", 1e-6f},
                                           {"expert_weights_scale", 2.5f}, {"rope.freq_base", 10000.0f}};
    std::string arch = "deepseek2", scaling;
    bool split = true, tied = false;
    std::string drop, reshape;
};

std::string build(const Spec& s) {
    std::string kv;
    uint64_t nkv = 0;
    auto key = [&](const std::string& k, uint32_t t) { gstr(kv, k); put(kv, t); ++nkv; };
    key("general.architecture", 8); gstr(kv, s.arch);
    for (auto& [k, v] : s.ints) { key("deepseek2." + k, 4); put(kv, v); }
    for (auto& [k, v] : s.floats) { key("deepseek2." + k, 6); put(kv, v); }
    if (!s.scaling.empty()) { key("deepseek2.rope.scaling.type", 8); gstr(kv, s.scaling); }
    const uint32_t vocab = 16;
    key("tokenizer.ggml.model", 8); gstr(kv, "gpt2");
    key("tokenizer.ggml.pre", 8); gstr(kv, "deepseek-v3");
    key("tokenizer.ggml.tokens", 9); put<uint32_t>(kv, 8); put<uint64_t>(kv, vocab);
    for (uint32_t i = 0; i < vocab; ++i) gstr(kv, std::string(1, char('a' + i)));
    key("tokenizer.ggml.merges", 9); put<uint32_t>(kv, 8); put<uint64_t>(kv, 0);
    key("tokenizer.ggml.token_type", 9); put<uint32_t>(kv, 5); put<uint64_t>(kv, vocab);
    for (uint32_t i = 0; i < vocab; ++i) put<int32_t>(kv, 1);

    std::string table, payload;
    uint32_t seed = 7;
    uint64_t nt = 0;
    auto T = [&](const std::string& n, std::vector<uint64_t> d) {
        if (n == s.drop) return;
        if (n == s.reshape) d[0] += 1;
        gstr(table, n); put<uint32_t>(table, uint32_t(d.size()));
        uint64_t e = 1;
        for (auto x : d) { put(table, x); e *= x; }
        put<uint32_t>(table, 0); put<uint64_t>(table, payload.size());
        for (uint64_t i = 0; i < e; ++i) {
            seed = seed * 1664525u + 1013904223u;
            float v = float(int(seed >> 16) % 2001 - 1000) / 4000.0f;
            if (n.find("norm") != std::string::npos) v = 1.0f + v;
            put(payload, v);
        }
        payload.append((32 - payload.size() % 32) % 32, '\0');
        ++nt;
    };
    // Shapes always follow the default fixture so mutated metadata is rejected.
    const uint64_t E = 32, H = 4, F = 48, FE = 16, X = 8, Q = 12, KV = 8, R = 4, K = 8, V = 6, N = K - R;
    T("token_embd.weight", {E, vocab});
    T("output_norm.weight", {E});
    if (!s.tied) T("output.weight", {E, vocab});
    for (int i = 0; i < 3; ++i) {
        std::string p = "blk." + std::to_string(i) + ".";
        auto W = [&](const char* n, std::vector<uint64_t> d) { T(p + n + ".weight", d); };
        W("attn_norm", {E}); W("attn_q_a", {E, Q}); W("attn_q_a_norm", {Q}); W("attn_q_b", {Q, H * K});
        W("attn_kv_a_mqa", {E, KV + R}); W("attn_kv_a_norm", {KV});
        if (s.split) { W("attn_k_b", {N, KV, H}); W("attn_v_b", {KV, V, H}); }
        else W("attn_kv_b", {KV, H * (N + V)});
        W("attn_output", {H * V, E}); W("ffn_norm", {E});
        if (i == 0) { W("ffn_gate", {E, F}); W("ffn_up", {E, F}); W("ffn_down", {F, E}); continue; }
        W("ffn_gate_inp", {E, X}); T(p + "exp_probs_b.bias", {X});
        W("ffn_gate_exps", {E, FE, X}); W("ffn_up_exps", {E, FE, X}); W("ffn_down_exps", {FE, E, X});
        W("ffn_gate_shexp", {E, FE}); W("ffn_up_shexp", {E, FE}); W("ffn_down_shexp", {FE, E});
    }
    std::string h;
    put<uint32_t>(h, 0x46554747); put<uint32_t>(h, 3); put(h, nt); put(h, nkv);
    h += kv + table;
    h.append((32 - h.size() % 32) % 32, '\0');
    return h + payload;
}

int32_t ulps(float a, float b) {
    int32_t x, y;
    std::memcpy(&x, &a, 4); std::memcpy(&y, &b, 4);
    return x > y ? x - y : y - x;
}

const char* kInts[20] = {"layer_count", "hidden_size", "head_count", "ff", "ff_exp", "expert_count", "top_k",
                         "dense", "shared", "q_lora_rank", "kv_lora_rank", "rope_dims", "key_length", "v_dim",
                         "vocab", "nope", "groups", "groups_used", "route_norm", "kv_head_count"};
const char* kFloats[11] = {"eps", "route_scale", "kq_scale", "rope_mul", "rope_base", "yarn_factor", "yarn_orig",
                           "yarn_log_mul", "yarn_lo", "yarn_hi", "mscale"};

void compare(const std::string& path, bool verbose, int group = -1) {
    DeepseekRuntime cpp;
    RuntimeOptions o;
    o.shardMapper = shared;
    o.cppLoop = true;
    o.groupRouting = group;
    std::string err;
    if (!cpp.load(path, o, err)) { check(false, path + ": " + err); return; }
    const auto* m = static_cast<const FabricModel*>(cpp.model().native());
    FabricRuntimeOptions fo{o.threads, o.maxContext, o.windowBytes, o.layerLimit, group};
    uint32_t code = 0;
    FabricRuntime* rt = FabricRuntimeLoad(m, uint32_t(cpp.tokenizer().vocabSize()), &fo, &code);
    if (!rt) { check(false, path + ": MASM load " + std::to_string(code)); return; }
    auto s = cpp.snapshot();
    std::string arch(rt->architecture.ptr, size_t(rt->architecture.len));
    check(arch == cpp.model().str("general.architecture"), "architecture");
    if (verbose) std::printf("architecture=%s\n", arch.c_str());
    uint32_t ints[20];
    std::memcpy(ints, rt, sizeof ints);
    for (int i = 0; i < 20; ++i) {
        check(ints[i] == s.ints[i], kInts[i]);
        if (verbose) std::printf("%s=%u\n", kInts[i], ints[i]);
    }
    const float fl[11] = {rt->eps, rt->route_scale, rt->kq_scale, rt->rope_mul, rt->rope_base, rt->rope_factor,
                          rt->rope_orig, rt->rope_log_mul, rt->rope_lo, rt->rope_hi, rt->mscale};
    int32_t worst = 0;
    for (int i = 0; i < 11; ++i) {
        int32_t d = ulps(fl[i], s.floats[i]);
        worst = (std::max)(worst, d);
        check(d == 0, kFloats[i]);
        if (verbose) std::printf("%s=%.9g cpp=%.9g\n", kFloats[i], fl[i], s.floats[i]);
    }
    check((rt->yarn != 0) == s.yarn, "yarn");
    check(rt->window_bytes == s.windowBytes && rt->chunk_bytes == s.chunkBytes, "window");
    check(s.ropeFreq->size() == rt->rot / 2, "freq count");
    for (size_t i = 0; i < s.ropeFreq->size(); ++i) {
        int32_t d = ulps(rt->rope_freq[i], (*s.ropeFreq)[i]);
        worst = (std::max)(worst, d);
        check(d == 0, "freq " + std::to_string(i));
    }
    std::vector<const FabricTensor*> bound{rt->embd, rt->out_norm, rt->output};
    for (uint32_t l = 0; l < rt->n_layer; ++l)
        for (int k = 0; k < FABRIC_L_COUNT; ++k) bound.push_back(rt->layers[l].t[k]);
    check(bound.size() == s.tensors.size(), "binding count");
    size_t n = 0;
    for (size_t i = 0; i < bound.size() && i < s.tensors.size(); ++i) {
        const FabricTensor* a = bound[i];
        const Tensor* b = s.tensors[i];
        if (!a || !b) { check(!a && !b, "binding presence " + std::to_string(i)); continue; }
        ++n;
        check(std::string(a->name.ptr, size_t(a->name.len)) == b->name && a->logical == b->logical &&
                  a->bytes == b->bytes && a->type == b->type && a->file_offset == b->fileOffset &&
                  !std::memcmp(a->dims, b->dims, 32),
              "binding " + b->name);
    }
    std::printf("%s bindings=%zu freqs=%zu max_ulp=%d\n", path.c_str(), n, s.ropeFreq->size(), worst);
    FabricRuntimeFree(rt);

    DeepseekRuntime prod;
    o.cppLoop = false;
    if (!prod.load(path, o, err)) { check(false, path + ": " + err); return; }
    check(std::string(prod.backend()) == "MASM" && std::string(cpp.backend()) == "CPP", "default backend");
    auto p = prod.snapshot();
    check(!std::memcmp(p.ints, s.ints, sizeof s.ints) && !std::memcmp(p.floats, s.floats, sizeof s.floats) &&
              p.yarn == s.yarn && p.windowBytes == s.windowBytes && p.chunkBytes == s.chunkBytes &&
              *p.ropeFreq == *s.ropeFreq && p.tensors.size() == s.tensors.size(),
          "product snapshot");
    for (size_t i = 0; i < p.tensors.size() && i < s.tensors.size(); ++i)
        check((!p.tensors[i]) == (!s.tensors[i]) && (!p.tensors[i] || p.tensors[i]->name == s.tensors[i]->name),
              "product binding");
    check(prod.describe() == cpp.describe(), "product description");
}

using Traces = std::map<std::string, std::vector<char>>;

void onTrace(void* ctx, uint32_t kind, uint32_t layer, const void* data, uint64_t bytes) {
    static const char* names[] = {"ffn_inp-", "l_out-", "ffn_moe_topk-", "ffn_moe_weights_scaled-", "result_norm"};
    std::string n = names[kind];
    if (kind != FABRIC_TRACE_RESULT_NORM) n += std::to_string(layer);
    auto* p = static_cast<const char*>(data);
    (*static_cast<Traces*>(ctx))[n].assign(p, p + bytes);
}

std::vector<char> readFile(const std::filesystem::path& p) {
    std::ifstream f(p, std::ios::binary);
    return std::vector<char>((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

void forwardParity(const std::string& path, const std::string& prompt, uint32_t layers, unsigned threads = 2) {
    auto dir = std::filesystem::temp_directory_path() / ("fabric_forward_trace_" + std::to_string(GetCurrentProcessId()));
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    DeepseekRuntime cpp;
    RuntimeOptions o;
    o.shardMapper = shared;
    o.cppLoop = true;
    o.layerLimit = layers;
    o.threads = threads;
    o.traceDir = dir.string();
    std::string err;
    if (!cpp.load(path, o, err)) { check(false, path + ": " + err); return; }
    FabricRuntimeOptions fo{threads, o.maxContext, o.windowBytes, layers, -1};
    uint32_t code = 0;
    FabricRuntime* rt = FabricRuntimeLoad(static_cast<const FabricModel*>(cpp.model().native()),
                                          uint32_t(cpp.tokenizer().vocabSize()), &fo, &code);
    if (!rt) { check(false, "MASM load " + std::to_string(code)); return; }
    Traces tr;
    FabricRuntimeSetHooks(rt, &tr, nullptr, onTrace);
    std::vector<int32_t> toks = cpp.tokenizer().encode(prompt);
    if (rt->vocab <= 64) {
        // The product facade must reproduce the C++ loop's traces and logits.
        auto pdir = std::filesystem::path(dir.string() + "_prod");
        std::filesystem::remove_all(pdir);
        std::filesystem::create_directories(pdir);
        DeepseekRuntime prod, ref;
        RuntimeOptions po = o, ro = o;
        po.cppLoop = false;
        po.traceDir = pdir.string();
        auto rdir = std::filesystem::path(dir.string() + "_ref");
        std::filesystem::remove_all(rdir);
        std::filesystem::create_directories(rdir);
        ro.traceDir = rdir.string();
        uint32_t calls = 0;
        po.onLayer = [&](uint32_t, uint32_t) { ++calls; return true; };
        std::vector<float> a, b;
        bool ok = prod.load(path, po, err) && ref.load(path, ro, err) && prod.forward(toks, a, err) &&
                  ref.forward(toks, b, err);
        check(ok && a.size() == b.size() && (a.empty() || !std::memcmp(a.data(), b.data(), a.size() * 4)),
              "product logits");
        size_t files = 0;
        for (auto& e : std::filesystem::directory_iterator(rdir)) {
            ++files;
            check(readFile(e.path()) == readFile(pdir / e.path().filename()), "product trace");
        }
        check(files > 0 && calls == prod.stats().masmLayers && calls > 0, "product layers");
        check(prod.stats().leases == ref.stats().leases && prod.kvBytes() == ref.kvBytes() &&
                  prod.position() == ref.position(),
              "product stats");
        prod.setLayerCallback([](uint32_t, uint32_t) { return false; });
        check(!prod.forward({1}, a, err) && err == "forward pass cancelled", "product cancel");
        prod.reset();
        check(prod.position() == 0 && prod.kvBytes() == 0, "product reset");
        std::filesystem::remove_all(pdir);
        std::filesystem::remove_all(rdir);
    }
    std::vector<float> want, got(rt->vocab);
    using Clock = std::chrono::steady_clock;
    auto t0 = Clock::now();
    if (!cpp.forward(toks, want, err)) { check(false, err); FabricRuntimeFree(rt); return; }
    auto t1 = Clock::now();
    int rc = FabricRuntimeForward(rt, toks.data(), toks.size(), got.data());
    auto t2 = Clock::now();
    check(rc == 0, "MASM forward " + std::to_string(rc));
    size_t files = 0;
    for (auto& e : std::filesystem::directory_iterator(dir)) {
        ++files;
        auto it = tr.find(e.path().stem().string());
        check(it != tr.end() && it->second == readFile(e.path()), "trace " + e.path().stem().string());
    }
    check(files == tr.size() && files > 0, "trace count");
    const FabricRuntimeState* st = FabricRuntimeGetState(rt);
    const uint32_t ran = layers ? (std::min)(layers, rt->n_layer) : rt->n_layer;
    check(st->layers_run == ran && st->forwards == 1, "layers run");
    check(st->active_leases == 0 && st->leases == st->releases, "lease balance");
    check(st->leases == cpp.stats().leases && st->weight_bytes == cpp.stats().weightBytes &&
              st->peak_pinned_bytes == cpp.stats().peakPinnedBytes,
          "lease accounting");
    check(st->pos == cpp.position() && st->kv_bytes == cpp.kvBytes(), "kv state");
    if (threads > 1) check(st->parallel_runs > 0, "worker pool");
    int next = -1;
    if (!want.empty()) {
        check(!std::memcmp(want.data(), got.data(), want.size() * 4), "logits");
        FabricRuntimeSetHooks(rt, nullptr, nullptr, nullptr);
        next = int32_t(std::max_element(want.begin(), want.end()) - want.begin());
        int32_t id = next;
        check(cpp.forward({id}, want, err) && FabricRuntimeForward(rt, &id, 1, got.data()) == 0, "decode step");
        check(!std::memcmp(want.data(), got.data(), want.size() * 4), "decode logits");
        check(st->leases == cpp.stats().leases && st->weight_bytes == cpp.stats().weightBytes &&
                  st->leases == st->releases && st->pos == cpp.position(),
              "decode lease accounting");
    }
    FabricSpaceStatsBlock sb{};
    FabricSpaceStats(&sb);
    check(sb.pins == 0, "no pinned leases");
    std::printf("%s forward layers=%u tokens=%zu traces=%zu leases=%llu worker_chunks=%llu cpp_s=%.2f masm_s=%.2f",
                path.c_str(), ran, toks.size(), files, (unsigned long long)st->leases,
                (unsigned long long)st->worker_chunks, std::chrono::duration<double>(t1 - t0).count(),
                std::chrono::duration<double>(t2 - t1).count());
    if (next >= 0)
        std::printf(" next=%d then=%d", next, int(std::max_element(got.begin(), got.end()) - got.begin()));
    std::printf("\n");
    std::fflush(stdout);

    FabricRuntimeReset(rt);
    check(st->pos == 0 && st->kv_bytes == 0, "reset");
    int32_t bad = int32_t(rt->vocab);
    check(FabricRuntimeForward(rt, &bad, 1, got.data()) == FABRIC_RT_TOKEN, "bad token");
    check(FabricRuntimeForward(rt, &bad, 0, got.data()) == FABRIC_RT_CONTEXT, "empty input");
    FabricRuntimeSetHooks(rt, nullptr, [](void*, uint32_t, uint32_t) { return 0; }, nullptr);
    check(FabricRuntimeForward(rt, toks.data(), 1, got.data()) == FABRIC_RT_CANCELLED, "cancel");
    check(st->active_leases == 0 && st->pos == 0, "cancel cleanup");
    check(FabricRuntimeForward(rt, toks.data(), uint64_t(rt->max_context) + 1, got.data()) == FABRIC_RT_CONTEXT,
          "context overflow");
    FabricRuntimeSetHooks(rt, rt, [](void* c, uint32_t, uint32_t) {
        FabricRuntimeCancel(static_cast<FabricRuntime*>(c));
        return 1;
    }, nullptr);
    check(FabricRuntimeForward(rt, toks.data(), 1, got.data()) == FABRIC_RT_CANCELLED && st->active_leases == 0 &&
              st->leases == st->releases && st->pos == 0,
          "pool cancel");
    FabricRuntimeSetHooks(rt, nullptr, nullptr, nullptr);
    FabricRuntimeCancel(rt);
    check(FabricRuntimeForward(rt, toks.data(), 1, got.data()) == FABRIC_RT_CANCELLED && st->active_leases == 0 &&
              st->leases == st->releases,
          "pending cancel");
    check(FabricRuntimeSetThreads(rt, 3) == 0, "set threads");
    if (!want.empty() && rt->vocab <= 64) {
        check(FabricRuntimeForward(rt, toks.data(), toks.size(), got.data()) == 0, "forward after rethread");
        cpp.reset();
        check(cpp.forward(toks, want, err) && !std::memcmp(want.data(), got.data(), want.size() * 4),
              "rethreaded logits");
    }
    FabricRuntimeFree(rt);
    std::filesystem::remove_all(dir);
}

// Exhausts the view budget from another mapping so the loop's own lease fails.
void leaseFailure(const std::string& path, const std::string& other) {
    GgufModel m;
    std::string err;
    if (!m.open(path, err, shared)) { check(false, err); return; }
    FabricRuntimeOptions fo{2, 64, 64ull << 20, 0, -1};
    uint32_t code = 0;
    FabricRuntime* rt = FabricRuntimeLoad(static_cast<const FabricModel*>(m.native()), 16, &fo, &code);
    if (!rt) { check(false, "lease failure load"); return; }
    uint64_t base = 0, size = 0;
    FabricSpaceShardInfo(uint64_t(shared(other)), &base, &size);
    FabricSpaceTrim();
    FabricSpaceLease hold{};
    check(FabricSpaceAcquire(base, size, &hold) != nullptr, "hold budget");
    int32_t tok = 1;
    std::vector<float> logits(rt->vocab);
    const FabricRuntimeState* st = FabricRuntimeGetState(rt);
    check(FabricRuntimeForward(rt, &tok, 1, logits.data()) == FABRIC_RT_LEASE && st->error_tensor == rt->embd,
          "lease failure");
    check(st->active_leases == 0 && st->pos == 0, "lease failure cleanup");
    FabricSpaceRelease(hold.id, hold.generation);
    check(FabricRuntimeForward(rt, &tok, 1, logits.data()) == 0 && st->leases == st->releases, "lease recovery");
    struct Hold { uint64_t base, size; FabricSpaceLease lease; } h{base, size, {}};
    FabricRuntimeSetHooks(rt, &h, [](void* c, uint32_t, uint32_t) {
        auto* p = static_cast<Hold*>(c);
        FabricSpaceTrim();
        return FabricSpaceAcquire(p->base, p->size, &p->lease) ? 1 : 0;
    }, nullptr);
    check(FabricRuntimeForward(rt, &tok, 1, logits.data()) == FABRIC_RT_LEASE && st->error_layer == 1 &&
              st->error_tensor == rt->layers[1].t[FABRIC_L_ATTN_NORM],
          "mid-loop lease failure");
    check(st->active_leases == 0 && st->leases == st->releases && st->pos == 1, "mid-loop cleanup");
    FabricSpaceRelease(h.lease.id, h.lease.generation);
    FabricRuntimeFree(rt);
}

void reject(const std::string& path, uint32_t want, uint64_t window = 64ull << 20) {
    DeepseekRuntime cpp;
    RuntimeOptions o;
    o.shardMapper = shared;
    o.windowBytes = window;
    std::string err;
    check(!cpp.load(path, o, err), path + " product accepted");
    o.cppLoop = true;
    DeepseekRuntime ref;
    check(!ref.load(path, o, err), path + " C++ accepted");
    GgufModel m;
    if (!m.open(path, err, shared)) { check(false, err); return; }
    FabricRuntimeOptions fo{2, 512, window, 0, -1};
    uint32_t code = 0;
    FabricRuntime* rt = FabricRuntimeLoad(static_cast<const FabricModel*>(m.native()), 16, &fo, &code);
    check(!rt && code == want, path + " MASM code " + std::to_string(code));
    FabricRuntimeFree(rt);
    auto committed = [] {
        PROCESS_MEMORY_COUNTERS_EX c{};
        GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&c), sizeof c);
        return uint64_t(c.PrivateUsage);
    };
    const uint64_t before = committed();
    for (int i = 0; i < 8; ++i) FabricRuntimeFree(FabricRuntimeLoad(static_cast<const FabricModel*>(m.native()), 16, &fo, &code));
    check(committed() < before + (4ull << 20), path + " leaked after failed load");
}

}  // namespace

int main(int argc, char** argv) {
    if (!FabricSpaceInit(64ull << 20) || !FabricSpaceForbidResolve()) return 1;
    if (argc > 1) {
        if (argc > 3) {
            HANDLE self = GetCurrentProcess();
            if (!SetPriorityClass(self, PROCESS_MODE_BACKGROUND_BEGIN) ||
                !SetProcessWorkingSetSizeEx(self, 64ull << 20, 4ull << 30,
                                            QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_ENABLE))
                return 1;
        }
        compare(argv[1], true);
        compare(argv[1], false, 0);
        if (argc > 3) forwardParity(argv[1], argv[2], uint32_t(std::atoi(argv[3])));
    } else {
        auto dir = std::filesystem::temp_directory_path() / "fabric_runtime_test";
        std::filesystem::create_directories(dir);
        int id = 0;
        auto make = [&](const Spec& s) {
            auto p = dir / ("m" + std::to_string(id++) + ".gguf");
            std::string d = build(s);
            std::ofstream(p, std::ios::binary).write(d.data(), std::streamsize(d.size()));
            return p.string();
        };
        Spec base;
        std::string good = make(base);
        compare(good, false);
        forwardParity(good, "abcdefgh", 0);
        forwardParity(good, "abcdefgh", 2, 1);
        auto hog = dir / "hog.bin";
        {
            std::string z(1 << 20, '\1');
            std::ofstream f(hog, std::ios::binary);
            for (int i = 0; i < 64; ++i) f.write(z.data(), std::streamsize(z.size()));
        }
        leaseFailure(good, hog.string());
        Spec y = base;
        y.split = false; y.tied = true; y.scaling = "yarn";
        y.floats["rope.scaling.factor"] = 40.0f;
        y.floats["rope.scaling.yarn_log_multiplier"] = 0.1f;
        y.ints["expert_group_count"] = 2; y.ints["expert_group_used_count"] = 1;
        y.ints["attention.key_length_mla"] = 8; y.ints["attention.value_length_mla"] = 6;
        y.ints["attention.key_length"] = 99;
        std::string fused = make(y);
        compare(fused, false);
        forwardParity(fused, "ponmlkji", 0);
        y.floats.erase("rope.scaling.yarn_log_multiplier");
        compare(make(y), false);
        Spec d = base;
        d.floats.clear(); d.ints.erase("attention.head_count_kv");
        compare(make(d), false);

        Spec b = base; b.arch = "llama"; reject(make(b), FABRIC_RT_ARCH);
        for (const char* k : {"block_count", "embedding_length", "attention.head_count", "attention.q_lora_rank",
                              "attention.kv_lora_rank", "rope.dimension_count", "attention.value_length",
                              "expert_count", "expert_used_count", "expert_gating_func"}) {
            b = base; b.ints[k] = 0; reject(make(b), FABRIC_RT_CONFIG);
        }
        b = base; b.ints["vocab_size"] = 17; reject(make(b), FABRIC_RT_CONFIG);
        b = base; b.ints["expert_used_count"] = 9; reject(make(b), FABRIC_RT_CONFIG);
        b = base; b.ints["expert_group_count"] = 3; reject(make(b), FABRIC_RT_CONFIG);
        b = base; b.drop = "blk.2.ffn_down_exps.weight"; reject(make(b), FABRIC_RT_MISSING);
        b = base; b.reshape = "blk.1.attn_q_b.weight"; reject(make(b), FABRIC_RT_SHAPE);
        reject(good, FABRIC_RT_WINDOW, 128 * 1024);
        FabricSpaceDestroy();
        std::filesystem::remove_all(dir);
        std::printf("FABRIC_RUNTIME_SETUP=%s\n", failures ? "FAIL" : "PASS");
        return failures ? 1 : 0;
    }
    FabricSpaceDestroy();
    std::printf("FABRIC_RUNTIME_SETUP=%s\n", failures ? "FAIL" : "PASS");
    return failures ? 1 : 0;
}
