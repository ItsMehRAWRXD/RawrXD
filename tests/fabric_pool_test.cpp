// Isolated coordination tests for the MASM worker pool.
#include "fabric_pool.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <string>
#include <thread>
#include <vector>

namespace {

int failures = 0;
void check(bool ok, const std::string& what) {
    if (!ok) { ++failures; std::fprintf(stderr, "FAIL: %s\n", what.c_str()); }
}

FabricPool* make(uint32_t threads) {
    int err = -1;
    FabricPool* p = FabricPoolCreate(threads, &err);
    check(p && err == 0, "create " + std::to_string(threads));
    return p;
}

FabricPoolStats stats(FabricPool* p) {
    FabricPoolStats s{};
    FabricPoolGetStats(p, &s);
    return s;
}

struct Job {
    FabricPool* pool = nullptr;
    uint32_t threads = 1;
    std::vector<std::atomic<int>> hits;
    std::vector<std::atomic<int>> busy;
    std::atomic<int> active{0}, peak{0}, bad{0};
    std::atomic<uint64_t> done{0};
    uint64_t failAt = ~0ull, cancelAt = ~0ull;
    int failCode = 42;
    int spin = 0;
    Job(FabricPool* p, uint32_t t, size_t n) : pool(p), threads(t), hits(n), busy(t) {}
};

int run(void* c, uint64_t b, uint64_t e, uint32_t w) {
    auto& j = *static_cast<Job*>(c);
    if (b >= e || e > j.hits.size() || w >= j.threads) { ++j.bad; return 0; }
    if (j.busy[w].fetch_add(1) != 0) ++j.bad;
    int a = ++j.active;
    int pk = j.peak.load();
    while (a > pk && !j.peak.compare_exchange_weak(pk, a)) {}
    int rc = 0;
    for (uint64_t i = b; i < e; ++i) {
        ++j.hits[i];
        ++j.done;
        if (i == j.failAt) rc = j.failCode;
        if (i == j.cancelAt) FabricPoolCancel(j.pool);
    }
    for (int i = 0; i < j.spin; ++i) YieldProcessor();
    --j.active;
    --j.busy[w];
    return rc;
}

void scheduling() {
    for (uint32_t t : {1u, 2u, 4u, 8u}) {
        FabricPool* p = make(t);
        if (!p) return;
        auto s0 = stats(p);
        check(s0.threads == t && s0.workers == t - 1, "thread counts");
        for (uint64_t n : {0ull, 1ull, 2ull, 3ull, 7ull, 64ull, 1000ull, 100003ull}) {
            Job j(p, t, size_t(n));
            check(FabricPoolRun(p, n, run, &j) == 0, "run");
            check(j.active == 0 && j.bad == 0, "completion");
            bool once = true;
            for (auto& h : j.hits) once &= h == 1;
            check(once && j.done == n, "each item once n=" + std::to_string(n));
            if (n) {
                uint64_t want = n / (uint64_t(t) * 4);
                check(stats(p).last_chunk == (want ? want : 1), "chunk size");
            }
        }
        FabricPoolDestroy(p);
    }
    int err = 0;
    check(!FabricPoolCreate(100000, &err) && err == FABRIC_POOL_INVALID, "too many threads");
    FabricPool* p = make(0);
    if (p) { check(stats(p).threads >= 1, "auto threads"); FabricPoolDestroy(p); }
    check(FabricPoolDestroy(nullptr) == 0, "destroy null");
    check(FabricPoolRun(nullptr, 4, run, nullptr) == FABRIC_POOL_INVALID, "null pool");
}

// Every thread must be inside the job at the same time.
struct Barrier {
    std::atomic<uint32_t> arrived{0};
    std::atomic<int> timedOut{0};
    uint32_t n;
    std::vector<DWORD> ids;
};

int barrier(void* c, uint64_t, uint64_t, uint32_t w) {
    auto& b = *static_cast<Barrier*>(c);
    b.ids[w] = GetCurrentThreadId();
    ++b.arrived;
    auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (b.arrived < b.n) {
        if (std::chrono::steady_clock::now() > end) { b.timedOut = 1; return 1; }
        std::this_thread::yield();
    }
    return 0;
}

void concurrency() {
    FabricPool* p = make(4);
    if (!p) return;
    Barrier b;
    b.n = 4;
    b.ids.assign(4, 0);
    check(FabricPoolRun(p, 4, barrier, &b) == 0 && !b.timedOut, "all threads concurrent");
    check(b.ids[0] == GetCurrentThreadId(), "caller is worker 0");
    for (int i = 0; i < 4; ++i)
        for (int k = i + 1; k < 4; ++k) check(b.ids[i] && b.ids[i] != b.ids[k], "distinct threads");
    check(stats(p).worker_chunks == 3, "worker chunks");
    FabricPoolDestroy(p);
}

void failure() {
    for (uint32_t t : {1u, 4u}) {
        FabricPool* p = make(t);
        if (!p) return;
        Job j(p, t, 100000);
        j.failAt = 0;
        j.spin = 200;
        check(FabricPoolRun(p, 100000, run, &j) == 42, "failure propagated");
        check(j.active == 0 && j.bad == 0, "failure drained");
        check(j.done < 100000, "failure stops scheduling");
        check(stats(p).failures == 1, "failure count");
        Job ok(p, t, 1000);
        check(FabricPoolRun(p, 1000, run, &ok) == 0 && ok.done == 1000, "recovers after failure");
        Job both(p, t, 1);
        both.failAt = 0;
        both.cancelAt = 0;
        check(FabricPoolRun(p, 1, run, &both) == 42, "failure precedes cancellation");
        FabricPoolDestroy(p);
    }
    FabricPool* p = make(4);
    if (!p) return;
    int rc = FabricPoolRun(p, 64, [](void*, uint64_t b, uint64_t, uint32_t) { return int(b) + 100; }, nullptr);
    check(rc >= 100 && rc < 164, "first of several failures");
    FabricPoolDestroy(p);
}

void cancellation() {
    for (uint32_t t : {1u, 4u}) {
        FabricPool* p = make(t);
        if (!p) return;
        Job j(p, t, 100000);
        j.cancelAt = 0;
        j.spin = 200;
        check(FabricPoolRun(p, 100000, run, &j) == FABRIC_POOL_CANCELLED, "cancel from job");
        check(j.active == 0 && j.done < 100000, "cancel stops scheduling");
        check(FabricPoolCancelled(p) == 1, "cancel is sticky");
        Job skipped(p, t, 100);
        check(FabricPoolRun(p, 100, run, &skipped) == FABRIC_POOL_CANCELLED && skipped.done == 0, "cancelled run skipped");
        FabricPoolClearCancel(p);
        check(FabricPoolRun(p, 100, run, &skipped) == 0 && skipped.done == 100, "cancel cleared");

        struct Wait { FabricPool* p; std::atomic<int> started{0}; std::atomic<int> active{0}; } w{p};
        std::thread other([&] {
            while (!w.started) std::this_thread::yield();
            FabricPoolCancel(w.p);
        });
        int rc = FabricPoolRun(p, 1000000, [](void* c, uint64_t, uint64_t, uint32_t) {
            auto& x = *static_cast<Wait*>(c);
            ++x.active;
            x.started = 1;
            while (!FabricPoolCancelled(x.p)) std::this_thread::yield();
            --x.active;
            return 0;
        }, &w);
        other.join();
        check(rc == FABRIC_POOL_CANCELLED && w.active == 0, "cancel from another thread");
        check(stats(p).cancellations == 3, "cancellation count");
        FabricPoolDestroy(p);
    }
}

void synchronization() {
    FabricPool* p = make(4);
    if (!p) return;
    struct Re { FabricPool* p; std::atomic<int> runRc{0}, destroyRc{0}; } r{p};
    check(FabricPoolRun(p, 8, [](void* c, uint64_t, uint64_t, uint32_t) {
        auto& x = *static_cast<Re*>(c);
        x.runRc = FabricPoolRun(x.p, 1, [](void*, uint64_t, uint64_t, uint32_t) { return 0; }, nullptr);
        x.destroyRc = FabricPoolDestroy(x.p);
        return 0;
    }, &r) == 0, "outer run");
    check(r.runRc == FABRIC_POOL_BUSY && r.destroyRc == FABRIC_POOL_BUSY, "reentrancy rejected");

    struct Hold { std::atomic<int> in{0}, go{0}; } h;
    int held = -1;
    std::thread t([&] {
        held = FabricPoolRun(p, 2, [](void* c, uint64_t, uint64_t, uint32_t) {
            auto& x = *static_cast<Hold*>(c);
            x.in = 1;
            while (!x.go) std::this_thread::yield();
            return 0;
        }, &h);
    });
    while (!h.in) std::this_thread::yield();
    Job j(p, 4, 4);
    check(FabricPoolRun(p, 4, run, &j) == FABRIC_POOL_BUSY && j.done == 0, "concurrent run rejected");
    check(FabricPoolDestroy(p) == FABRIC_POOL_BUSY, "destroy while running rejected");
    h.go = 1;
    t.join();
    check(held == 0, "held run completes");
    check(FabricPoolRun(p, 4, nullptr, nullptr) == FABRIC_POOL_INVALID, "null job");

    // Plain writes made by workers must be visible once the run returns.
    std::vector<uint64_t> out(4096);
    for (uint64_t round = 1; round <= 200; ++round) {
        struct W { uint64_t* o; uint64_t r; } w{out.data(), round};
        FabricPoolRun(p, out.size(), [](void* c, uint64_t b, uint64_t e, uint32_t) {
            auto& x = *static_cast<W*>(c);
            for (uint64_t i = b; i < e; ++i) x.o[i] = x.r * 1000003 + i;
            return 0;
        }, &w);
        bool ok = true;
        for (size_t i = 0; i < out.size(); ++i) ok &= out[i] == round * 1000003 + i;
        if (!ok) { check(false, "visibility"); break; }
    }
    check(FabricPoolDestroy(p) == 0, "destroy");
}

void repeated() {
    FabricPool* p = make(8);
    if (!p) return;
    Job j(p, 8, 257);
    const int rounds = 5000;
    for (int i = 0; i < rounds; ++i)
        if (FabricPoolRun(p, 257, run, &j) != 0) { check(false, "repeated run"); break; }
    bool all = true;
    for (auto& h : j.hits) all &= h == rounds;
    auto s = stats(p);
    check(all && j.bad == 0 && j.active == 0, "repeated coverage");
    check(s.runs == rounds && s.parallel_runs == rounds && s.worker_chunks > 0, "repeated stats");
    check(j.peak <= 8, "bounded concurrency");
    std::printf("repeated runs=%llu chunks=%llu worker_chunks=%llu peak=%d\n", (unsigned long long)s.runs,
                (unsigned long long)s.chunks, (unsigned long long)s.worker_chunks, j.peak.load());
    FabricPoolDestroy(p);

    DWORD before = 0, after = 0;
    GetProcessHandleCount(GetCurrentProcess(), &before);
    for (int i = 0; i < 50; ++i) {
        FabricPool* q = make(4);
        if (!q) return;
        Job k(q, 4, 64);
        FabricPoolRun(q, 64, run, &k);
        if (i % 2) FabricPoolCancel(q);
        check(FabricPoolDestroy(q) == 0, "cycle destroy");
    }
    GetProcessHandleCount(GetCurrentProcess(), &after);
    check(after <= before + 4, "no leaked handles");
}

}  // namespace

int main() {
    scheduling();
    concurrency();
    failure();
    cancellation();
    synchronization();
    repeated();
    std::printf("FABRIC_POOL=%s\n", failures ? "FAIL" : "PASS");
    return failures ? 1 : 0;
}
