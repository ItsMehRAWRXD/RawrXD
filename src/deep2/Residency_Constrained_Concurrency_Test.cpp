// ============================================================================
// Residency_Constrained_Concurrency_Test.cpp
// Concurrent ResidencyManager behavior under a constrained RAM budget.
//
// Exercises, with real execution and asserted outcomes:
//   C1  budget invariant under 6-thread contention over 8 tensors / 3-slot budget
//   C2  byte-exact content of every mapping (numerical identity with source)
//   C3  ValidateLease while held; stale generation rejected after evict+remap
//   C4  fence: leased tensors are never evicted; acquisition fails closed
//   C5  AcquireAsync / PrefetchAsync under budget pressure; futures never throw
//   C6  CancelQueuedAsync fences queued prefetches; Shutdown joins workers
//   C7  teardown: Shutdown blocked by live lease, succeeds after release;
//       destructor invalidates escaped leases
//   C8  counter callbacks reconcile with manager counters (map == remaps, etc.)
//   C9  file-backed tensors under contention (byte-exact reads)
// Exit code 0 only if every check passes.
// ============================================================================
#include "ResidencyManager.hpp"
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <memory>
#include <random>
#include <string>
#include <thread>
#include <vector>

using namespace Deep2;

static int g_fail = 0, g_pass = 0;
static void check(bool ok, const char* what) {
    if (ok) { ++g_pass; std::fprintf(stderr, "PASS %s\n", what); }
    else    { ++g_fail; std::fprintf(stderr, "FAIL %s\n", what); }
}

static constexpr size_t kTensor = 4096;
static constexpr int    kCount  = 8;
static std::string tname(int i) { return "t" + std::to_string(i); }
static unsigned char pat(int t, size_t k) { return (unsigned char)((t * 31 + k * 7 + (k >> 8)) & 0xFF); }

static bool content_ok(const void* p, int t) {
    const unsigned char* b = static_cast<const unsigned char*>(p);
    for (size_t k = 0; k < kTensor; ++k) if (b[k] != pat(t, k)) return false;
    return true;
}

struct Sources {
    std::vector<std::vector<unsigned char>> bufs;
    Sources() : bufs(kCount, std::vector<unsigned char>(kTensor)) {
        for (int t = 0; t < kCount; ++t) for (size_t k = 0; k < kTensor; ++k) bufs[t][k] = pat(t, k);
    }
};

static ResidencyConfig budget_cfg(size_t slots) {
    ResidencyConfig c; c.maxResidentBytes = slots * kTensor; c.pageAlignment = 4096;
    c.oversizePolicy = ResidencyConfig::OversizePolicy::Fail; return c;
}

// C1 + C2 + C3(validate-while-held) + C8
static void contention() {
    Sources s; ResidencyManager m;
    std::atomic<uint64_t> cbAcq{0}, cbRel{0}, cbMap{0}, cbUnmap{0}, cbEvict{0}, cbStale{0}, cbErr{0};
    check(m.Initialize(budget_cfg(3)), "C1 initialize 3-slot budget");
    m.SetCounterCallbacks([&](size_t){++cbAcq;}, [&](size_t){++cbRel;}, [&](size_t){++cbMap;},
                          [&](size_t){++cbUnmap;}, [&](size_t){++cbEvict;}, [&]{++cbStale;}, [&]{++cbErr;});
    bool reg = true;
    for (int t = 0; t < kCount; ++t) reg &= m.RegisterTensor(tname(t), t * kTensor, kTensor, s.bufs[t].data());
    check(reg && m.GetRegisteredTensorCount() == kCount && m.GetRegisteredBytes() == kCount * kTensor, "C1 register 8 tensors");

    std::atomic<bool> stop{false};
    std::atomic<uint64_t> overBudget{0}, badContent{0}, badValidate{0}, ok{0}, rejected{0}, maxSeen{0};
    std::thread monitor([&] {
        while (!stop.load()) {
            size_t cur = m.GetCurrentResidentBytes();
            uint64_t prev = maxSeen.load();
            while (cur > prev && !maxSeen.compare_exchange_weak(prev, cur)) {}
            if (cur > m.GetMaxResidentBytes()) ++overBudget;
            std::this_thread::yield();
        }
    });
    std::vector<std::thread> workers;
    for (int w = 0; w < 6; ++w) workers.emplace_back([&, w] {
        std::mt19937 rng(1234u + w);
        for (int i = 0; i < 1500; ++i) {
            const int t = (int)(rng() % kCount);
            ResidencyLease lease = m.AcquireLease(tname(t));
            if (!lease.valid()) { ++rejected; continue; }
            if (lease.bytes() != kTensor || !content_ok(lease.data(), t)) ++badContent;
            if (!m.ValidateLease(tname(t), lease.generation())) ++badValidate;
            if ((rng() & 7) == 0) std::this_thread::yield();
            ++ok;
            lease.release();
            if ((rng() % 11) == 0) m.EvictTensor(tname((int)(rng() % kCount)));
        }
    });
    for (auto& th : workers) th.join();
    stop = true; monitor.join();

    char msg[256];
    std::snprintf(msg, sizeof msg, "C1 resident bytes never exceeded budget (peak sampled=%llu, peak tracked=%zu, budget=%zu)",
                  (unsigned long long)maxSeen.load(), m.GetPeakResidentBytes(), m.GetMaxResidentBytes());
    check(overBudget == 0 && m.GetPeakResidentBytes() <= m.GetMaxResidentBytes(), msg);
    std::snprintf(msg, sizeof msg, "C2 byte-exact content on %llu successful leases", (unsigned long long)ok.load());
    check(badContent == 0 && ok > 0, msg);
    check(badValidate == 0, "C3 ValidateLease accepts every live lease");
    check(m.GetActiveLeaseCount() == 0, "C1 all leases balanced after contention");
    check(m.GetTotalAcquires() == m.GetTotalReleases(), "C1 acquires == releases");
    std::snprintf(msg, sizeof msg, "C1 eviction+remap churn observed (evictions=%llu remaps=%llu rejected=%llu)",
                  (unsigned long long)m.GetTotalEvictions(), (unsigned long long)m.GetTotalRemaps(),
                  (unsigned long long)rejected.load());
    check(m.GetTotalEvictions() > 0 && m.GetTotalRemaps() > (uint64_t)kCount, msg);
    // Every successful map is a remap event; acquires/releases mirror counters.
    check(cbMap.load() == m.GetTotalRemaps(), "C8 onMap callbacks == total remaps");
    check(cbAcq.load() == m.GetTotalAcquires() && cbRel.load() == m.GetTotalReleases(), "C8 acquire/release callbacks reconcile");
    check(cbEvict.load() == m.GetTotalEvictions(), "C8 onEvict callbacks == total evictions");
    check(cbMap.load() - cbUnmap.load() == m.GetCurrentResidentBytes() / kTensor, "C8 map-unmap == resident mappings");
    check(cbStale.load() == 0, "C8 no stale leases during balanced contention");
    m.PrintStats(); m.DumpResidentTensors();
    m.Shutdown();
    check(m.GetCurrentResidentBytes() == 0 && m.GetRegisteredBytes() == 0, "C7 shutdown reconciles accounting");
}

// C3 stale generation, C4 fence
static void stale_and_fence() {
    Sources s; ResidencyManager m;
    m.Initialize(budget_cfg(2));
    for (int t = 0; t < 3; ++t) m.RegisterTensor(tname(t), 0, kTensor, s.bufs[t].data());
    void* d = nullptr; size_t b = 0; uint64_t g1 = 0, g2 = 0;
    check(m.AcquireTensor("t0", d, b, g1) && content_ok(d, 0), "C3 acquire t0");
    check(m.ReleaseTensor("t0", g1), "C3 checked release t0");
    check(m.GetTensorState("t0") == TensorResidencyState::EvictPending, "C3 released tensor is EvictPending");
    check(m.EvictTensor("t0") && m.GetTensorState("t0") == TensorResidencyState::Cold, "C3 explicit evict -> Cold");
    check(!m.ValidateLease("t0", g1), "C3 evicted generation is invalid");
    check(m.AcquireTensor("t0", d, b, g2) && g2 != g1 && content_ok(d, 0), "C3 remap yields fresh generation, exact bytes");
    check(!m.ReleaseTensor("t0", g1), "C3 stale-generation release refused");
    check(m.GetActiveLeaseCount() == 1 && m.ValidateLease("t0", g2), "C3 stale release did not corrupt live pin");

    auto l1 = m.AcquireLease("t1");
    check(l1.valid(), "C4 second slot leased");
    check(!m.EvictTensor("t0") && !m.EvictTensor("t1"), "C4 leased tensors cannot be evicted");
    auto l2 = m.AcquireLease("t2");
    check(!l2.valid(), "C4 acquisition fails closed when budget fully pinned");
    check(content_ok(d, 0) && content_ok(l1.data(), 1), "C4 pinned mappings intact after failed admission");
    check(!m.EvictToMakeRoom(kTensor), "C4 EvictToMakeRoom refuses pinned victims");
    check(m.ReleaseTensor("t0", g2), "C4 release t0");
    check(m.EvictToMakeRoom(kTensor) && m.GetCurrentResidentBytes() == kTensor, "C4 EvictToMakeRoom frees the unpinned LRU");
    auto l3 = m.AcquireLease("t2");
    check(l3.valid() && content_ok(l3.data(), 2), "C4 admission succeeds after room is made");
    l1.release(); l3.release();
    m.Shutdown();
}

// C5 async + prefetch under pressure, C6 cancellation + teardown
static void async_paths() {
    Sources s; ResidencyManager m;
    m.Initialize(budget_cfg(3));
    for (int t = 0; t < kCount; ++t) m.RegisterTensor(tname(t), 0, kTensor, s.bufs[t].data());
    std::vector<std::future<ResidencyLease>> futs;
    for (int t = 0; t < kCount; ++t) futs.push_back(m.AcquireAsync(tname(t)));
    int valid = 0, invalid = 0, threw = 0, bad = 0;
    std::vector<ResidencyLease> held;
    for (int t = 0; t < kCount; ++t) {
        try {
            if (!futs[t].valid()) { ++threw; continue; }
            ResidencyLease l = futs[t].get();
            if (l.valid()) { ++valid; if (!content_ok(l.data(), t)) ++bad; held.push_back(std::move(l)); }
            else ++invalid;
        } catch (...) { ++threw; }
    }
    char msg[200];
    std::snprintf(msg, sizeof msg, "C5 AcquireAsync under 3-slot budget: valid=%d invalid=%d threw=%d", valid, invalid, threw);
    check(threw == 0 && valid >= 1 && valid <= 3 && valid + invalid == kCount && bad == 0, msg);
    check(m.GetCurrentResidentBytes() <= m.GetMaxResidentBytes(), "C5 async admissions respect budget");
    held.clear();
    check(m.GetActiveLeaseCount() == 0, "C5 async leases released");

    int accepted = 0;
    for (int r = 0; r < 4; ++r) for (int t = 0; t < kCount; ++t) accepted += m.PrefetchAsync(tname(t)) ? 1 : 0;
    check(accepted > 0, "C5 prefetches accepted");
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (m.GetPendingAsyncCount() != 0 && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    check(m.GetPendingAsyncCount() == 0, "C5 prefetch workers drain");
    check(m.GetActiveLeaseCount() == 0 && m.GetCurrentResidentBytes() <= m.GetMaxResidentBytes() &&
          m.GetCurrentResidentBytes() > 0, "C5 prefetch leaves resident, unpinned mappings within budget");

    // C6: cancel fences queued work; a stale-epoch worker cannot acquire.
    m.Reset();
    const uint64_t remapsBefore = m.GetTotalRemaps();
    for (int t = 0; t < kCount; ++t) m.PrefetchAsync(tname(t));
    check(m.CancelQueuedAsync(), "C6 CancelQueuedAsync accepted");
    auto f = m.AcquireAsync("t0");
    ResidencyLease fl;
    try { fl = f.get(); } catch (...) {}
    check(fl.valid() && content_ok(fl.data(), 0), "C6 post-cancel admission works in new epoch");
    fl.release();
    deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (m.GetPendingAsyncCount() != 0 && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    check(m.GetActiveLeaseCount() == 0 && m.GetTotalRemaps() >= remapsBefore, "C6 cancelled workers leave no pins");

    // C7: shutdown blocked by a live lease, then succeeds.
    auto live = m.AcquireLease("t1");
    m.Shutdown();
    check(live.valid() && content_ok(live.data(), 1) && m.GetRegisteredTensorCount() == kCount,
          "C7 Shutdown blocked by live lease leaves manager usable");
    live.release();
    for (int t = 0; t < kCount; ++t) m.PrefetchAsync(tname(t));
    m.Shutdown();
    check(m.GetCurrentResidentBytes() == 0 && m.GetRegisteredTensorCount() == 0 && m.GetPendingAsyncCount() == 0,
          "C7 Shutdown joins prefetch workers and unmaps everything");
    check(!m.PrefetchAsync("t0") && !m.AcquireLease("t0").valid(), "C7 admission closed after shutdown");
}

static void destructor_invalidates() {
    Sources s;
    ResidencyLease escaped;
    {
        auto m = std::make_unique<ResidencyManager>();
        m->Initialize(budget_cfg(1));
        m->RegisterTensor("t0", 0, kTensor, s.bufs[0].data());
        escaped = m->AcquireLease("t0");
        check(escaped.valid(), "C7 escaped lease valid while manager alive");
    }
    check(!escaped.valid() && escaped.data() == nullptr, "C7 destructor invalidates escaped lease");
    escaped.release(); // must not touch destroyed manager
    check(true, "C7 release of escaped lease after destruction is safe");
}

// C9 file-backed under contention
static void file_backed() {
    Sources s;
    auto path = std::filesystem::temp_directory_path() / "rawrxd_residency_cc_test.bin";
    { std::ofstream o(path, std::ios::binary); for (int t = 0; t < kCount; ++t) o.write((const char*)s.bufs[t].data(), kTensor); }
    ResidencyManager m; m.Initialize(budget_cfg(2));
    bool reg = true;
    for (int t = 0; t < kCount; ++t) reg &= m.RegisterFileTensor(tname(t), path.string(), t * kTensor, kTensor);
    check(reg && m.GetOpenBackingFileCount() == 1, "C9 8 file tensors share one backing stream");
    check(!m.RegisterFileTensor("past_end", path.string(), kCount * kTensor, kTensor), "C9 out-of-range file tensor rejected");
    std::atomic<int> bad{0}, okc{0};
    std::vector<std::thread> w;
    for (int i = 0; i < 4; ++i) w.emplace_back([&, i] {
        std::mt19937 rng(99u + i);
        for (int k = 0; k < 400; ++k) {
            int t = (int)(rng() % kCount);
            auto l = m.AcquireLease(tname(t));
            if (!l.valid()) continue;
            if (!content_ok(l.data(), t)) ++bad; else ++okc;
        }
    });
    for (auto& th : w) th.join();
    char msg[128]; std::snprintf(msg, sizeof msg, "C9 byte-exact file-backed reads under contention (ok=%d)", okc.load());
    check(bad == 0 && okc > 0 && m.GetPeakResidentBytes() <= m.GetMaxResidentBytes(), msg);
    m.Shutdown();
    std::error_code ec; std::filesystem::remove(path, ec);
}

int main() {
    contention();
    stale_and_fence();
    async_paths();
    destructor_invalidates();
    file_backed();
    std::fprintf(stderr, "\nRESULT pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
