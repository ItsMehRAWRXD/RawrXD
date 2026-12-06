// Focused regression + micro-benchmark for the NCRO logging-gate optimization:
//   gpuForwardTraceEnabled()  BEFORE: std::getenv() on every call (per token).
//                             AFTER : function-local static cache (one getenv total).
//
// This models the exact transformation with a counting getenv shim so we can
// prove: (a) identical truthiness, (b) getenv call-count 1 vs N, (c) per-call cost.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <chrono>

static int g_getenvCalls = 0;
static const char* counted_getenv(const char* name) {
    ++g_getenvCalls;
    return std::getenv(name);
}

// BEFORE: per-call getenv (the original code).
static bool gate_before() {
    const char* value = counted_getenv("DEEP2_GPU_FORWARD_TRACE");
    return value && value[0] == '1';
}

// AFTER: cached function-local static (the patched code), same body as the engine.
static bool gate_after() {
    static const bool enabled = [] {
        const char* value = counted_getenv("DEEP2_GPU_FORWARD_TRACE");
        return value && value[0] == '1';
    }();
    return enabled;
}

int main(int argc, char** argv) {
    const int N = (argc > 1) ? std::atoi(argv[1]) : 1000;

    const bool before = gate_before();
    const int beforeCalls = g_getenvCalls;

    g_getenvCalls = 0;
    const bool after = gate_after();
    const int afterFirstCalls = g_getenvCalls;

    g_getenvCalls = 0;
    for (int i = 0; i < N; ++i) (void)gate_after();
    const int afterRepeatCalls = g_getenvCalls;

    const char* env = std::getenv("DEEP2_GPU_FORWARD_TRACE");
    const bool expect = env && env[0] == '1';

    std::printf("env=<%s> N=%d\n", env ? env : "(unset)", N);
    std::printf("before: value=%d getenv_calls(for 1 call)=%d\n",
                before ? 1 : 0, beforeCalls);
    std::printf("after : value=%d getenv_calls(first)=%d getenv_calls(next %d)=%d\n",
                after ? 1 : 0, afterFirstCalls, N, afterRepeatCalls);

    bool ok = true;
    if (before != expect) { std::printf("FAIL: before != expected\n"); ok = false; }
    if (after != expect)  { std::printf("FAIL: after != expected\n");  ok = false; }
    if (afterFirstCalls != 1) { std::printf("FAIL: after first call did %d getenv (want 1)\n", afterFirstCalls); ok = false; }
    if (afterRepeatCalls != 0) { std::printf("FAIL: after repeat did %d getenv (want 0)\n", afterRepeatCalls); ok = false; }

    // Micro-benchmark: per-call cost, before vs after.
    const int B = 5000000;
    auto t0 = std::chrono::steady_clock::now();
    long long sink = 0;
    for (int i = 0; i < B; ++i) sink += gate_before() ? 1 : 0;
    auto t1 = std::chrono::steady_clock::now();
    for (int i = 0; i < B; ++i) sink += gate_after() ? 1 : 0;
    auto t2 = std::chrono::steady_clock::now();

    const double nsBefore = std::chrono::duration<double, std::nano>(t1 - t0).count() / B;
    const double nsAfter  = std::chrono::duration<double, std::nano>(t2 - t1).count() / B;
    std::printf("bench: before=%.2f ns/call  after=%.2f ns/call  speedup=%.1fx (sink=%lld)\n",
                nsBefore, nsAfter, nsBefore / (nsAfter > 0 ? nsAfter : 1e-9), sink);

    std::printf(ok ? "RESULT: PASS\n" : "RESULT: FAIL\n");
    return ok ? 0 : 1;
}