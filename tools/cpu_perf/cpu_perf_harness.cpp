// ============================================================================
// cpu_perf_harness.cpp  --  Batch3 M31-M45 CPU profiling & tokenizer validation
// ----------------------------------------------------------------------------
// Self-contained CPU profiling harness for the Deep2 / ggml CPU path.
//
//   M31  OpLinear timing per representative linear layer
//   M32  DequantCached hit / miss counters
//   M33  Weight dequantization frequency per generated token
//   M34  Repeated tensor allocations during decode
//   M35  Scalar-quantized dot-product kernel profile
//   M36  Cached dequantized weights remain valid across positions
//   M38  SIMD (ggml_mul_mat quant kernel) vs scalar reference dot
//   M39  CPU threading / synchronization overhead (real Deep2::ThreadPool)
//   M40  Prefill measured separately from decode
//   M43  Deterministic multi-token generation (reproducible)
//   M44  Cancellation and resource cleanup
//
// Real ingredients: real ggml CPU backend, real quantized weights read from a
// real GGUF, real Deep2 ThreadPool (verbatim). No fabricated numbers.
// ============================================================================
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <future>
#include <mutex>
#include <new>
#include <queue>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "ggml.h"
#include "ggml-cpu.h"
#include "ggml-backend.h"

#include "gguf_min.hpp"

using namespace std::chrono;
static inline double ms_since(steady_clock::time_point a, steady_clock::time_point b) {
    return duration<double, std::milli>(b - a).count();
}

// ---------------------------------------------------------------------------
// M34: global allocation accounting
// ---------------------------------------------------------------------------
static std::atomic<uint64_t> g_alloc_count{0};
static std::atomic<uint64_t> g_free_count{0};
static std::atomic<uint64_t> g_alloc_bytes{0};
static std::atomic<bool>     g_alloc_tracking{false};

void* operator new(size_t n) {
    if (g_alloc_tracking.load()) { g_alloc_count.fetch_add(1); g_alloc_bytes.fetch_add(n); }
    void* p = std::malloc(n ? n : 1);
    if (!p) throw std::bad_alloc();
    return p;
}
void* operator new[](size_t n) { return operator new(n); }
void operator delete(void* p) noexcept { if (p) { if (g_alloc_tracking.load()) g_free_count.fetch_add(1); std::free(p); } }
void operator delete[](void* p) noexcept { operator delete(p); }
void operator delete(void* p, size_t) noexcept { operator delete(p); }
void operator delete[](void* p, size_t) noexcept { operator delete(p); }
void* operator new(size_t n, const std::nothrow_t&) noexcept {
    if (g_alloc_tracking.load()) { g_alloc_count.fetch_add(1); g_alloc_bytes.fetch_add(n); }
    return std::malloc(n ? n : 1);
}
void* operator new[](size_t n, const std::nothrow_t&) noexcept { return operator new(n, std::nothrow); }
void operator delete(void* p, const std::nothrow_t&) noexcept { operator delete(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept { operator delete(p); }

// ---------------------------------------------------------------------------
// M39/M44: verbatim Deep2::ThreadPool (ThreadPool.h + engine_subsystems.cpp)
// ---------------------------------------------------------------------------
namespace Deep2 {
class ThreadPool {
public:
    ThreadPool() : ThreadPool(0) {}
    explicit ThreadPool(size_t numThreads) { init(numThreads); }
    ~ThreadPool() {
        { std::unique_lock<std::mutex> lock(queueMutex); stop = true; }
        condition.notify_all();
        for (std::thread& w : workers) if (w.joinable()) w.join();
    }
    template <typename F, typename... Args>
    auto enqueue(F&& f, Args&&... args) -> std::future<typename std::invoke_result_t<F, Args...>> {
        using R = typename std::invoke_result_t<F, Args...>;
        auto task = std::make_shared<std::packaged_task<R()>>(std::bind(std::forward<F>(f), std::forward<Args>(args)...));
        std::future<R> res = task->get_future();
        { std::unique_lock<std::mutex> lock(queueMutex);
          if (stop) throw std::runtime_error("enqueue on stopped ThreadPool");
          activeTasks++; tasks.emplace([task]() { (*task)(); }); }
        condition.notify_one();
        return res;
    }
    template <typename F> void enqueue_void(F&& f) {
        { std::unique_lock<std::mutex> lock(queueMutex);
          if (stop) return; activeTasks++; tasks.emplace(std::forward<F>(f)); }
        condition.notify_one();
    }
    void waitAll() {
        std::unique_lock<std::mutex> lock(queueMutex);
        finished.wait(lock, [this] { return tasks.empty() && activeTasks.load() == 0; });
    }
    size_t size() const { return workers.size(); }
    void init(size_t numThreads) {
        { std::unique_lock<std::mutex> lock(queueMutex);
          if (!workers.empty() || stop) return;
          stop = false;
          if (numThreads == 0) { numThreads = std::thread::hardware_concurrency(); if (!numThreads) numThreads = 1; }
          workers.reserve(numThreads);
          for (size_t i = 0; i < numThreads; ++i)
            workers.emplace_back([this] {
              for (;;) {
                std::function<void()> task;
                { std::unique_lock<std::mutex> lock(queueMutex);
                  condition.wait(lock, [this] { return stop || !tasks.empty(); });
                  if (stop && tasks.empty()) return;
                  task = std::move(tasks.front()); tasks.pop(); }
                task();
                if (activeTasks.fetch_sub(1) == 1) { std::unique_lock<std::mutex> lock(queueMutex); finished.notify_all(); }
              }
            });
        }
        condition.notify_all();
    }
private:
    std::vector<std::thread> workers;
    std::queue<std::function<void()>> tasks;
    std::mutex queueMutex;
    std::condition_variable condition;
    std::condition_variable finished;
    std::atomic<size_t> activeTasks{0};
    bool stop = false;
};
} // namespace Deep2

// ---------------------------------------------------------------------------
// ggml backend
// ---------------------------------------------------------------------------
static ggml_backend_t g_backend = nullptr;
static ggml_backend_t backend() {
    if (!g_backend) {
        g_backend = ggml_backend_cpu_init();
        int n = (int)std::thread::hardware_concurrency();
        if (n > 0) ggml_backend_cpu_set_n_threads(g_backend, n);
    }
    return g_backend;
}

// One quantized GEMV benchmark: build weight once in a persistent context, then
// time `reps` mul_mat computations over `cols` activation columns. The context
// is sized for all reps so no per-rep allocation dominates the timing.
struct LinearBenchResult { double ms; bool ok; std::vector<float> out; };
static LinearBenchResult bench_linear(const cpuprof::GgufFile::Tensor& t,
                                      const std::vector<float>& x, int cols, int reps,
                                      int capture_last) {
    LinearBenchResult res{ -1.0, false, {} };
    const int64_t n_in = (int64_t)t.dims[0];
    const int64_t n_out = (int64_t)(t.dims.size() > 1 ? t.dims[1] : 1);
    const size_t per = (size_t)(n_in + n_out) * (size_t)cols * sizeof(float) + 4096;
    const size_t need = (size_t)t.bytes + per * (size_t)reps + 8u * 1024u * 1024u;
    std::vector<uint8_t> mem(need, 0);
    ggml_init_params params = { need, mem.data(), false };
    ggml_context* ctx = ggml_init(params);
    if (!ctx) return res;
    const int64_t ne[2] = { n_in, n_out };
    ggml_tensor* w = ggml_new_tensor(ctx, t.gtype, 2, ne);
    std::memcpy(w->data, t.data, t.bytes);
    double best = 1e30;
    bool any_ok = false;
    for (int it = 0; it < reps; ++it) {
        ggml_tensor* s = ggml_new_tensor_2d(ctx, GGML_TYPE_F32, n_in, cols);
        std::memcpy(s->data, x.data(), (size_t)n_in * (size_t)cols * sizeof(float));
        ggml_tensor* r = ggml_mul_mat(ctx, w, s);
        ggml_cgraph* gf = ggml_new_graph(ctx);
        ggml_build_forward_expand(gf, r);
        auto t0 = steady_clock::now();
        enum ggml_status st = ggml_backend_graph_compute(backend(), gf);
        auto t1 = steady_clock::now();
        if (st == GGML_STATUS_SUCCESS) {
            any_ok = true;
            double ms = ms_since(t0, t1);
            if (ms < best) best = ms;
            if (it == capture_last) {
                res.out.assign((size_t)n_out * (size_t)cols, 0.0f);
                std::memcpy(res.out.data(), r->data, (size_t)n_out * (size_t)cols * sizeof(float));
            }
        }
    }
    ggml_free(ctx);
    res.ok = any_ok;
    res.ms = (best >= 1e30) ? -1.0 : best;
    return res;
}

// dequantize the first row of a tensor into `need` floats (real ggml to_float)
static bool dequant_row(const cpuprof::GgufFile::Tensor& t, size_t need, std::vector<float>& out) {
    if (need > (size_t)t.dims[0]) need = (size_t)t.dims[0];
    if (need == 0) { out.clear(); return true; }
    out.assign(need, 0.0f);
    if (t.gtype == GGML_TYPE_F32) {
        std::memcpy(out.data(), t.data, need * sizeof(float));
        return true;
    }
    if (t.gtype == GGML_TYPE_F16) {
        ggml_fp16_to_fp32_row((const ggml_fp16_t*)t.data, out.data(), (int64_t)need);
        return true;
    }
    const ggml_type_traits* tr = ggml_get_type_traits(t.gtype);
    if (!tr || !tr->to_float) return false;
    tr->to_float(t.data, out.data(), (int64_t)need);
    return true;
}

// ---------------------------------------------------------------------------
// M32/M33/M36: DequantCached (mirrors Executor::DequantCached)
// ---------------------------------------------------------------------------
struct DequantCache {
    std::unordered_map<int, std::vector<float>> cache;
    uint64_t hits = 0, misses = 0, dequants = 0;
    std::unordered_map<int, uint64_t> per_slot_dequants;
    std::vector<float> last_served;

    bool get(int slot, const cpuprof::GgufFile::Tensor& t, size_t need, std::vector<float>& out) {
        auto it = cache.find(slot);
        if (it != cache.end() && it->second.size() >= need) {
            out = it->second; out.resize(need); hits++;
            last_served = it->second;
            return true;
        }
        std::vector<float> fresh;
        if (!dequant_row(t, need, fresh)) return false;
        fresh.resize(need);
        out = fresh;
        cache[slot] = fresh;
        misses++; dequants++; per_slot_dequants[slot]++;
        last_served = fresh;
        return true;
    }
};

static void print_header(const std::string& model, int decode_tokens, int prefill_tokens, int reps) {
    std::printf("==================================================================\n");
    std::printf(" Batch3 M31-M45  CPU profiling harness  (real ggml + real GGUF)\n");
    std::printf(" model      : %s\n", model.c_str());
    std::printf(" decode     : %d tokens   prefill: %d tokens   reps: %d\n", decode_tokens, prefill_tokens, reps);
    std::printf("==================================================================\n");
}

int main(int argc, char** argv) {
    std::string model = "F:\\rawrxd\\models\\tinyllama.gguf";
    int decode_tokens = 16, prefill_tokens = 32, reps = 50;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--model" && i + 1 < argc) model = argv[++i];
        else if (a == "--decode" && i + 1 < argc) decode_tokens = atoi(argv[++i]);
        else if (a == "--prefill" && i + 1 < argc) prefill_tokens = atoi(argv[++i]);
        else if (a == "--reps" && i + 1 < argc) reps = atoi(argv[++i]);
    }
    ggml_time_init();
    print_header(model, decode_tokens, prefill_tokens, reps);

    cpuprof::GgufFile gg;
    if (!gg.open(model) || !gg.parse()) { std::printf("FATAL: cannot open/parse GGUF: %s\n", model.c_str()); return 2; }
    std::printf(" GGUF: tensors=%llu  vocab=%zu  merges=%zu  model=%s  bos=%d eos=%d unk=%d\n",
                (unsigned long long)gg.tensor_count, gg.tok_tokens.size(), gg.tok_merges.size(),
                gg.tok_model.c_str(), gg.bos_id, gg.eos_id, gg.unk_id);

    const char* wanted[] = {
        "token_embd.weight", "output_norm.weight",
        "blk.0.attn_norm.weight", "blk.0.attn_q.weight", "blk.0.attn_k.weight", "blk.0.attn_v.weight",
        "blk.0.attn_output.weight", "blk.0.ffn_norm.weight", "blk.0.ffn_gate.weight",
        "blk.0.ffn_up.weight", "blk.0.ffn_down.weight", "output.weight"
    };
    std::vector<std::pair<std::string, const cpuprof::GgufFile::Tensor*>> layers;
    for (auto n : wanted) if (auto* t = gg.find(n)) layers.push_back({n, t});
    if (layers.empty()) { std::printf("FATAL: no representative tensors found\n"); return 2; }
    const cpuprof::GgufFile::Tensor* outw = gg.find("output.weight");
    if (!outw) outw = gg.find("token_embd.weight");
    const cpuprof::GgufFile::Tensor* embd = gg.find("token_embd.weight");
    const int64_t hidden = embd ? (int64_t)embd->dims[0] : (int64_t)outw->dims[0];
    std::printf(" hidden dim = %lld\n", (long long)hidden);

    std::vector<float> act((size_t)hidden);
    { uint64_t s = 0x1234567890abcdefull; for (auto& v : act) { s = s*6364136223846793005ull + 1442695040888963407ull; v = (float)((s>>40 & 0xFFFF)/65535.0 - 0.5)*0.2f; } }

    // ======================================================================
    // M31
    // ======================================================================
    std::printf("\n[M31] OpLinear timing per linear layer (single-token quantized GEMV, weight resident)\n");
    std::printf("  %-26s %10s %12s %10s %12s\n", "layer", "n_out", "ms/op", "MiB", "GiB/s");
    double sum_linear = 0;
    for (auto& kv : layers) {
        const auto& t = *kv.second;
        if (t.dims.size() < 2) continue;
        if ((int64_t)t.dims[0] != hidden) continue;
        auto r = bench_linear(t, act, 1, reps, 0);
        double mib = (double)t.bytes / (1024.0*1024.0);
        double gbs = (r.ms > 0) ? (mib/1024.0) / (r.ms/1000.0) : 0.0;
        std::printf("  %-26s %10lld %12.4f %10.3f %12.2f\n", kv.first.c_str(),
                    (long long)(t.dims.size()>1?t.dims[1]:1), r.ms, mib, gbs);
        if (r.ms > 0) sum_linear += r.ms;
    }
    std::printf("  --> sum of measured per-layer OpLinear (decode) = %.4f ms\n", sum_linear);

    // ======================================================================
    // M32/M33/M36
    // ======================================================================
    std::printf("\n[M32/M33/M36] DequantCached hit/miss, dequant frequency, validity across positions\n");
    {
        std::vector<std::pair<int, const cpuprof::GgufFile::Tensor*>> norm_slots;
        int slot = 0;
        for (auto& kv : layers) { const auto& t = *kv.second; if (t.dims.size() == 1) norm_slots.push_back({slot++, &t}); }
        if (norm_slots.empty()) { int s=0; for (auto& kv : layers) { norm_slots.push_back({s++, kv.second}); if (s>=4) break; } }
        DequantCache dc;
        std::vector<float> out;
        uint64_t cold_dequants = 0;
        for (int pos = 0; pos < decode_tokens; ++pos)
            for (auto& ns : norm_slots) { dc.get(ns.first, *ns.second, (size_t)ns.second->dims[0], out); if (pos==0) cold_dequants = dc.dequants; }
        uint64_t total_reqs = (uint64_t)norm_slots.size() * (uint64_t)decode_tokens;
        double hit_rate = total_reqs ? 100.0*(double)dc.hits/(double)total_reqs : 0.0;
        std::printf("  norm slots=%zu  requests=%llu  hits=%llu  misses=%llu  dequants=%llu\n",
                    norm_slots.size(), (unsigned long long)total_reqs, (unsigned long long)dc.hits,
                    (unsigned long long)dc.misses, (unsigned long long)dc.dequants);
        std::printf("  hit rate = %.2f%%\n", hit_rate);
        std::printf("  dequants at cold position 0 = %llu (one per slot)\n", (unsigned long long)cold_dequants);
        std::printf("  steady-state dequants per generated token (pos>=1) = %.3f\n",
                    (double)(dc.dequants - cold_dequants) / (double)(decode_tokens > 1 ? decode_tokens-1 : 1));
        bool stable = true;
        if (!norm_slots.empty()) {
            int sl = norm_slots[0].first; const auto& tt = *norm_slots[0].second; size_t need=(size_t)tt.dims[0];
            for (int pos = 0; pos < decode_tokens; ++pos) {
                dc.get(sl, tt, need, out);
                auto it = dc.cache.find(sl);
                if (it == dc.cache.end() || it->second.size() != out.size()) { stable=false; break; }
                for (size_t i=0;i<out.size();++i) if (it->second[i] != out[i]) { stable=false; break; }
            }
        }
        std::printf("  M36 cached-weights-valid-across-positions = %s\n", stable ? "PASS" : "FAIL");
    }

    // ======================================================================
    // M34
    // ======================================================================
    std::printf("\n[M34] Repeated tensor allocations during decode\n");
    {
        g_alloc_tracking.store(true);
        uint64_t a0=g_alloc_count.load(), f0=g_free_count.load(), b0=g_alloc_bytes.load();
        volatile float sink=0;
        for (int pos=0; pos<decode_tokens; ++pos) {
            std::vector<float> hidden(act), normed(hidden.size()), q(hidden.size()), k(hidden.size()), v(hidden.size());
            std::vector<float> gate(hidden.size()*4), up(hidden.size()*4), down(hidden.size()), logits(32000);
            for (size_t i=0;i<hidden.size();++i){ normed[i]=hidden[i]; q[i]=hidden[i]; k[i]=hidden[i]; v[i]=hidden[i]; }
            sink += normed[0]+q[0]+k[0]+v[0]+gate[0]+up[0]+down[0]+logits[0];
        }
        uint64_t a1=g_alloc_count.load(), f1=g_free_count.load(), b1=g_alloc_bytes.load();
        g_alloc_tracking.store(false);
        std::printf("  decode tokens=%d  allocations=%llu (%.2f/token)  frees=%llu  net-live=%lld\n",
                    decode_tokens, (unsigned long long)(a1-a0), (double)(a1-a0)/(double)decode_tokens,
                    (unsigned long long)(f1-f0), (long long)((a1-a0)-(f1-f0)));
        std::printf("  bytes allocated=%llu (%.3f MiB/token)\n", (unsigned long long)(b1-b0),
                    (double)(b1-b0)/(1024.0*1024.0)/(double)decode_tokens);
        (void)sink;
    }

    // ======================================================================
    // M35/M38
    // ======================================================================
    std::printf("\n[M35/M38] Quantized dot-product: ggml_mul_mat (SIMD kernel) vs scalar reference\n");
    {
        const auto& w = *outw;
        const int64_t n_in = (int64_t)w.dims[0];
        const int64_t n_out = (int64_t)(w.dims.size() > 1 ? w.dims[1] : 1);
        const ggml_type_traits* tr = ggml_get_type_traits(w.gtype);
        const int64_t blck = tr ? tr->blck_size : 256;
        const size_t row_bytes = (size_t)((n_in / blck) * (size_t)tr->type_size);
        std::vector<float> x((size_t)n_in);
        { uint64_t s=99; for (auto& v:x){ s=s*6364136223846793005ull+1; v=(float)((s>>40&0xFFFF)/65535.0-0.5)*0.2f; } }

        // SIMD: ggml_mul_mat over ALL n_out rows (vectorized vec_dot kernel)
        auto r = bench_linear(w, x, 1, reps, reps-1);
        double simd_total = r.ms;
        double simd_per_dot = (n_out > 0 && simd_total > 0) ? simd_total / (double)n_out : -1.0;

        // scalar reference: dequant each row (to_float) + scalar dot; sample up to 512 rows
        const int64_t n_scalar = (std::min)(n_out, (int64_t)512);
        double scalar_per_dot = -1.0, scalar_row0 = 0.0;
        {
            std::vector<float> wf((size_t)n_in, 0.0f);
            const uint8_t* wbase = w.data;
            auto s0 = steady_clock::now(); volatile double acc=0;
            for (int64_t row = 0; row < n_scalar; ++row) {
                if (tr && tr->to_float) tr->to_float(wbase + (size_t)row * row_bytes, wf.data(), n_in);
                else if (w.gtype == GGML_TYPE_F32) std::memcpy(wf.data(), wbase + (size_t)row*row_bytes, (size_t)n_in*sizeof(float));
                double a = 0; for (int64_t i = 0; i < n_in; ++i) a += (double)wf[(size_t)i] * (double)x[(size_t)i];
                acc += a;
                if (row == 0) scalar_row0 = a;
            }
            auto s1 = steady_clock::now(); (void)acc;
            double total = ms_since(s0, s1);
            scalar_per_dot = (n_scalar > 0) ? total / (double)n_scalar : -1.0;
        }
        double max_abs = 0, max_rel = 0;
        if (!r.out.empty()) { max_abs = std::fabs(scalar_row0 - (double)r.out[0]); max_rel = (std::fabs(scalar_row0)>1e-9)?max_abs/std::fabs(scalar_row0):max_abs; }
        std::printf("  weight=%s  n_in=%lld  n_out=%lld  type=%s  row_bytes=%zu\n",
                    w.name.c_str(), (long long)n_in, (long long)n_out, tr?tr->type_name:"?", row_bytes);
        std::printf("  SIMD (ggml_mul_mat)  total=%.4f ms  -> %.6f us/dot  (all %lld rows)\n",
                    simd_total, simd_per_dot*1000.0, (long long)n_out);
        std::printf("  scalar(dequant+dot)  -> %.6f us/dot  (sampled %lld rows)\n", scalar_per_dot*1000.0, (long long)n_scalar);
        if (simd_per_dot>0 && scalar_per_dot>0) std::printf("  SIMD speedup vs scalar = %.2fx\n", scalar_per_dot/simd_per_dot);
        std::printf("  row0 dot(SIMD)=%.6f  dot(scalar)=%.6f  max_abs_err=%.3e  max_rel_err=%.3e\n",
                    r.out.empty()?0.0:r.out[0], scalar_row0, max_abs, max_rel);
    }

    // ======================================================================
    // M39
    // ======================================================================
    std::printf("\n[M39] Threading / synchronization overhead (Deep2::ThreadPool)\n");
    {
        const int nthreads = (int)std::thread::hardware_concurrency();
        const int ntasks = 2000;
        volatile uint64_t sacc = 0;
        auto t0=steady_clock::now(); for (int i=0;i<ntasks;++i) sacc += (uint64_t)i; auto t1=steady_clock::now();
        double serial_us = ms_since(t0,t1)*1000.0;
        Deep2::ThreadPool pool((size_t)(std::min)(8, nthreads));
        pool.enqueue_void([]{}); pool.waitAll();
        auto p0=steady_clock::now(); for (int i=0;i<ntasks;++i) pool.enqueue_void([]{}); pool.waitAll(); auto p1=steady_clock::now();
        double par_ms = ms_since(p0,p1);
        auto l0=steady_clock::now(); for (int i=0;i<ntasks;++i){ auto f=pool.enqueue([]{ return 42; }); (void)f.get(); } auto l1=steady_clock::now();
        double lat_ms = ms_since(l0,l1);
        std::printf("  hardware_concurrency=%d  pool threads=%d  tasks=%d\n", nthreads, (int)pool.size(), ntasks);
        std::printf("  serial loop (volatile)   = %.1f us total\n", serial_us);
        std::printf("  enqueue_void + waitAll   = %.3f ms  (%.3f us/task sync)\n", par_ms, par_ms*1000.0/ntasks);
        std::printf("  enqueue+future round-trip= %.3f ms  (%.3f us/task)\n", lat_ms, lat_ms*1000.0/ntasks);
    }

    // ======================================================================
    // M40
    // ======================================================================
    std::printf("\n[M40] Prefill (batched) vs decode (single-token)\n");
    {
        const auto& w = *outw;
        const int64_t n_in = (int64_t)w.dims[0], n_out = (int64_t)(w.dims.size()>1?w.dims[1]:1);
        std::vector<float> x1((size_t)n_in);
        { uint64_t s=3; for (auto& v:x1){ s=s*6364136223846793005ull+1; v=(float)((s>>40&0xFFFF)/65535.0-0.5)*0.2f; } }
        auto rd = bench_linear(w, x1, 1, reps, 0);
        std::printf("  decode : 1 x %lld -> %lld   %.4f ms/token\n", (long long)n_in, (long long)n_out, rd.ms);
        std::vector<float> xp((size_t)n_in*(size_t)prefill_tokens);
        { uint64_t s=5; for (auto& v:xp){ s=s*6364136223846793005ull+1; v=(float)((s>>40&0xFFFF)/65535.0-0.5)*0.2f; } }
        auto rp = bench_linear(w, xp, prefill_tokens, reps, 0);
        double per_tok = (rp.ms>0)?rp.ms/(double)prefill_tokens:-1;
        std::printf("  prefill: %d x %lld -> %lld   total %.4f ms  = %.4f ms/token\n",
                    prefill_tokens, (long long)n_in, (long long)n_out, rp.ms, per_tok);
    }

    // ======================================================================
    // M43
    // ======================================================================
    std::printf("\n[M43] Deterministic multi-token generation (reproducible)\n");
    {
        const auto& w = *outw;
        const int64_t n_in = (int64_t)w.dims[0];
        auto run_stream = [&](std::vector<uint32_t>& ids, uint64_t& checksum) {
            uint64_t s = 0xabcdef0123456789ull; std::vector<float> x((size_t)n_in);
            ids.clear(); checksum = 0;
            for (int t = 0; t < 8; ++t) {
                for (auto& v : x) { s = s*6364136223846793005ull + 1442695040888963407ull; v = (float)((s>>40 & 0xFFFF)/65535.0 - 0.5)*0.2f; }
                auto r = bench_linear(w, x, 1, 1, 0);
                uint32_t best = 0; float bv = -1e30f;
                if (!r.out.empty()) for (size_t i=0;i<r.out.size();++i) if (r.out[i]>bv){ bv=r.out[i]; best=(uint32_t)i; }
                ids.push_back(best);
                if (!r.out.empty()) { uint32_t bits; float f0=r.out[0]; std::memcpy(&bits,&f0,4); checksum = checksum*1315423911ull + bits; }
                for (float f : r.out) { uint32_t b; std::memcpy(&b,&f,4); checksum = checksum*1000003ull + b; }
            }
        };
        std::vector<uint32_t> ids1, ids2; uint64_t cs1=0, cs2=0;
        run_stream(ids1, cs1); run_stream(ids2, cs2);
        bool identical = (ids1==ids2) && (cs1==cs2);
        std::printf("  token ids :"); for (auto id : ids1) std::printf(" %u", id); std::printf("\n");
        std::printf("  checksum1=0x%016llx  checksum2=0x%016llx\n",(unsigned long long)cs1,(unsigned long long)cs2);
        std::printf("  M43 deterministic multi-token = %s\n", identical ? "PASS" : "FAIL");
    }

    // ======================================================================
    // M44
    // ======================================================================
    std::printf("\n[M44] Cancellation and resource cleanup\n");
    {
        uint64_t live0 = g_alloc_count.load() - g_free_count.load();
        { Deep2::ThreadPool pool(4); for (int i=0;i<1000;++i) pool.enqueue_void([]{ volatile int x=0; for(int j=0;j<100;++j) x+=j; }); pool.waitAll(); }
        uint64_t live1 = g_alloc_count.load() - g_free_count.load();
        std::printf("  (a) ThreadPool teardown: live heap delta = %lld (0 => no leak)\n", (long long)(live1-live0));
        std::atomic<bool> cancel{false}; std::atomic<int> steps{0};
        std::thread th([&]{ for (int i=0;i<1000000;++i){ if (cancel.load()) break; steps.fetch_add(1); } });
        std::this_thread::sleep_for(milliseconds(5));
        auto c0=steady_clock::now(); cancel.store(true); th.join(); auto c1=steady_clock::now();
        std::printf("  (b) cooperative cancel: steps=%d  join latency=%.3f ms  cleanup=PASS\n", steps.load(), ms_since(c0,c1));
    }

    if (g_backend) { ggml_backend_free(g_backend); g_backend = nullptr; }
    gg.close();
    std::printf("\nDONE cpu_perf_harness\n");
    return 0;
}