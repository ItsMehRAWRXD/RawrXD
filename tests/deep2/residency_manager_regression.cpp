#include "deep2/ResidencyManager.hpp"
#include "deep2/ResidencyCounters.hpp"
#include "deep2/ResidencyCounters.hpp"
#include <thread>
#include <vector>
#include <array>
#include <cstdio>
#include <cstring>
#include <limits>
#include <filesystem>
#include <fstream>
#include <chrono>

using namespace Deep2;
static int failures = 0;
static void check(bool ok, const char* name) {
    if (!ok) { ++failures; std::fprintf(stderr, "FAIL %s\n", name); }
}
static void budget() {
    std::array<unsigned char, 8192> src{};
    src.fill(42);
    ResidencyManager m;
    ResidencyConfig cfg;
    cfg.maxResidentBytes = 4096;
    check(m.Initialize(cfg), "K1 initialize");
    check(m.RegisterTensor("a", 0, 4096, src.data()), "K1 register a");
    check(m.RegisterTensor("b", 4096, 4096, src.data()), "K1 register b");
    check(m.RegisterTensor("large", 8192, 8192, src.data()), "K1 register large");
    auto a = m.AcquireLease("a");
    check(a.valid(), "K1 acquire a");
    check(m.GetCurrentResidentBytes() == 4096, "K1 budget full");
    check(!m.AcquireLease("b").valid(), "K1 ordinary overbudget refused");
    check(!m.AcquireLease("large").valid(), "K1 oversized blocked by pin");
    check(m.GetTotalEvictions() == 0, "K1 failed admission no eviction");
    a.release();
    auto big = m.AcquireLease("large");
    check(big.valid(), "K1 dedicated window");
    check(m.GetCurrentResidentBytes() == 8192, "K1 dedicated bytes");
    check(!m.AcquireLease("b").valid(), "K1 dedicated exclusive");
    big.release();
    auto b = m.AcquireLease("b");
    check(b.valid(), "K1 ordinary after dedicated");
    check(m.GetCurrentResidentBytes() == 4096, "K1 budget restored");
    check(b.valid() && std::memcmp(b.data(), src.data(), 4096) == 0, "K1 source bytes");
}
static void generations() {
    std::array<unsigned char, 4096> src{};
    ResidencyManager m;
    ResidencyConfig cfg;
    cfg.maxResidentBytes = src.size();
    check(m.Initialize(cfg), "K2 initialize");
    check(m.RegisterTensor("a", 0, src.size(), src.data()), "K2 register");
    auto a = m.AcquireLease("a");
    check(a.valid(), "K2 lease");
    const auto g = a.generation();
    check(m.ValidateLease("a", g), "K2 validate live");
    check(!m.EvictTensor("a"), "K2 pinned eviction refused");
    m.Reset();
    check(m.ValidateLease("a", g), "K2 pinned reset refused");
    a.release();
    check(!m.ValidateLease("a", g), "K2 released lease invalid");
    m.Reset();
    check(m.GetRegisteredTensorCount() == 1, "K2 reset keeps registration");
    check(m.GetCurrentResidentBytes() == 0, "K2 reset clears resident");
    auto b = m.AcquireLease("a");
    check(b.valid() && b.generation() > g, "K2 reset generation advances");
    check(!m.ValidateLease("a", g), "K2 old generation invalid");
    const auto g2 = b.generation();
    b.release();
    m.Shutdown();
    check(m.Initialize(cfg), "K2 reinitialize");
    check(m.RegisterTensor("a", 0, src.size(), src.data()), "K2 reregister");
    auto c = m.AcquireLease("a");
    check(c.valid() && c.generation() > g2, "K2 shutdown generation advances");
    check(!m.ValidateLease("a", g2), "K2 shutdown stale generation rejected");
}

static void eviction() {
    std::array<unsigned char, 4096> src{};
    ResidencyManager m;
    ResidencyConfig cfg;
    cfg.maxResidentBytes = 8192;
    cfg.oversizePolicy = ResidencyConfig::OversizePolicy::Fail;
    check(m.Initialize(cfg), "K3 initialize");
    check(m.RegisterTensor("a", 0, src.size(), src.data()), "K3 register a");
    check(m.RegisterTensor("b", 4096, src.size(), src.data()), "K3 register b");
    auto a = m.AcquireLease("a");
    auto b = m.AcquireLease("b");
    check(a.valid() && b.valid(), "K3 both acquired");
    check(m.GetActiveLeaseCount() == 2, "K3 lease count");
    check(m.GetTotalAcquires() == 2, "K3 acquisitions");
    check(m.GetPeakResidentBytes() == 8192, "K3 peak");
    b.release();
    check(!m.EvictToMakeRoom(8192), "K3 preflight pinned failure");
    check(m.GetTotalEvictions() == 0, "K3 no partial eviction");
    check(m.GetCurrentResidentBytes() == 8192, "K3 failed request preserves accounting");
    check(m.EvictToMakeRoom(4096), "K3 public eviction");
    check(m.GetTotalEvictions() == 1, "K3 eviction count");
    check(m.GetTensorState("b") == TensorResidencyState::Cold, "K3 unpinned victim");
    check(m.ValidateLease("a", a.generation()), "K3 pinned survivor");
    a.release();
    check(m.GetTotalReleases() == 2 && m.GetActiveLeaseCount() == 0, "K3 reconciled releases");
}

static void observers() {
    std::array<unsigned char, 4096> src{};
    ResidencyManager m;
    ResidencyConfig cfg;
    cfg.maxResidentBytes = 4096;
    check(m.Initialize(cfg), "K4 initialize");
    check(m.RegisterTensor("a", 0, src.size(), src.data()), "K4 register a");
    check(m.RegisterTensor("b", 4096, src.size(), src.data()), "K4 register b");
    unsigned acq=0, rel=0, maps=0, unmaps=0, evicts=0, errors=0;
    size_t evictionSnapshot=0;
    m.SetCounterCallbacks(
        [&](size_t n){ if(n==4096 && m.GetActiveLeaseCount()==1) ++acq; },
        [&](size_t n){ if(n==4096 && m.GetActiveLeaseCount()==0) ++rel; },
        [&](size_t n){ if(n==4096 && m.GetCurrentResidentBytes()==4096) ++maps; },
        [&](size_t n){ if(n==4096) { (void)m.GetCurrentResidentBytes(); ++unmaps; } },
        [&](size_t n){ if(n==4096) { evictionSnapshot=m.GetTotalEvictions(); ++evicts; } },
        {}, [&]{ (void)m.GetRegisteredTensorCount(); ++errors; });
    auto a=m.AcquireLease("a");
    check(a.valid(), "K4 acquire a");
    check(acq==1, "K4 acquire callback reentry");
    check(maps==1, "K4 map callback reentry");
    a.release();
    check(rel==1, "K4 release callback reentry");
    auto b=m.AcquireLease("b");
    check(b.valid(), "K4 acquire b");
    check(evicts==1, "K4 implicit eviction callback");
    check(unmaps==1, "K4 implicit unmap callback");
    check(evictionSnapshot==1, "K4 eviction snapshot");
    check(!m.AcquireLease("unknown").valid(), "K4 unknown tensor");
    check(errors==1, "K4 error observer reentry");
    b.release();
    check(m.EvictToMakeRoom(4096), "K4 public eviction");
    check(evicts==2 && unmaps==2 && evictionSnapshot==2, "K4 observer totals");
}

static void checked_release() {
    std::array<unsigned char, 4096> src{};
    ResidencyManager m;
    ResidencyConfig cfg;
    cfg.maxResidentBytes = 4096;
    check(m.Initialize(cfg), "K5 initialize");
    check(m.RegisterTensor("a", 0, src.size(), src.data()), "K5 register");
    void* ptr=nullptr;
    size_t bytes=0;
    uint64_t old=0;
    check(m.AcquireTensor("a", ptr, bytes, old), "K5 raw acquire");
    check(ptr && bytes==4096, "K5 raw data");
    check(m.ReleaseTensor("a", old), "K5 checked release");
    check(m.EvictTensor("a"), "K5 evict");
    auto lease=m.AcquireLease("a");
    check(lease.valid(), "K5 new lease");
    check(lease.generation()>old, "K5 new generation");
    check(!m.ReleaseTensor("a", old), "K5 reject stale release");
    check(m.GetActiveLeaseCount()==1, "K5 preserve current pin");
    check(m.ValidateLease("a", lease.generation()), "K5 current generation valid");
    check(m.GetTotalReleases()==1, "K5 no false release");
    lease.release();
    check(m.GetActiveLeaseCount()==0, "K5 RAII release");
    check(m.GetTotalReleases()==2, "K5 release total");
    check(!m.ReleaseTensor("a", old), "K5 repeated stale rejection");
}


static void descriptor_accounting() {
    std::array<unsigned char, 4096> src{};
    ResidencyManager m;
    ResidencyConfig cfg;
    cfg.maxResidentBytes = 8192;
    check(m.GetRegisteredBytes() == 0, "K4 initial registered bytes");
    check(!m.RegisterTensor("premature", 0, 1, src.data()), "K4 uninitialized registration");
    check(m.Initialize(cfg), "K4 initialize");
    check(!m.RegisterTensor("", 0, 1, src.data()), "K4 empty name");
    check(!m.RegisterTensor("zero", 0, 0, src.data()), "K4 empty bytes");
    check(!m.RegisterTensor("null", 0, 1, nullptr), "K4 null source");
    check(!m.RegisterTensor("range-overflow", (std::numeric_limits<size_t>::max)() - 31,
                            64, src.data()), "K4 reject wrapped source range");
    check(m.GetRegisteredTensorCount() == 0, "K4 rejected range not registered");
    check(m.GetRegisteredBytes() == 0, "K4 rejected range not charged");
    check(m.RegisterTensor("last-byte", (std::numeric_limits<size_t>::max)() - 1,
                           1, src.data()), "K4 last representable source range");
    check(m.GetRegisteredBytes() == 1, "K4 exact boundary charge");
    // Restore fresh registry before the cumulative-accounting assertions.
    m.Shutdown();
    check(m.Initialize(cfg), "K4 reinitialize after boundary probe");
    check(m.GetRegisteredBytes() == 0, "K4 rejected registrations leave zero");
    check(m.RegisterTensor("small", 0, 4096, src.data()), "K4 valid registration");
    check(m.GetRegisteredBytes() == 4096, "K4 exact cumulative charge");
    check(!m.RegisterTensor("small", 0, 4096, src.data()), "K4 duplicate rejected");
    check(m.GetRegisteredBytes() == 4096, "K4 duplicate preserves accounting");
    m.Reset();
    check(m.GetRegisteredBytes() == 4096, "K4 reset retains registration bytes");
    m.Shutdown();
    check(m.GetRegisteredBytes() == 0, "K4 shutdown clears registered bytes");
    check(m.Initialize(cfg), "K4 reinitialize");
    // Descriptor-only registration must never allocate this absurdly large tensor.
    const size_t huge = (std::numeric_limits<size_t>::max)() - 4095;
    check(m.RegisterTensor("huge", 0, huge, src.data()), "K4 huge metadata accepted");
    check(!m.RegisterTensor("overflow", 0, 4096, src.data()), "K4 cumulative overflow rejected");
    check(m.GetRegisteredBytes() == huge, "K4 overflow preserves accounting");
}

static void prefetch_lifetime() {
    std::array<unsigned char, 4096> src{};
    ResidencyConfig cfg;
    cfg.maxResidentBytes = 4096;
    unsigned acquired=0, released=0, mapped=0;
    size_t acquiredBytes=0, releasedBytes=0;
    {
        ResidencyManager m;
        check(!m.PrefetchAsync("a"), "K6 rejects before initialize");
        check(m.Initialize(cfg), "K6 initialize");
        check(!m.PrefetchAsync("a"), "K6 rejects missing source");
        check(m.RegisterTensor("a", 0, src.size(), src.data()), "K6 register");
        check(!m.PrefetchAsync("unknown"), "K6 rejects unknown");
        m.SetCounterCallbacks(
            [&](size_t n){ ++acquired; acquiredBytes+=n; },
            [&](size_t n){ ++released; releasedBytes+=n; },
            [&](size_t){ ++mapped; }, {}, {}, {}, {});
        check(m.PrefetchAsync("a"), "K6 accepts registered source");
        // Destruction must join the worker before returning.
    }
    check(acquired==1, "K6 joined acquisition");
    check(released==1, "K6 joined release");
    check(mapped==1, "K6 mapped once");
    check(acquiredBytes==4096, "K6 acquisition bytes");
    check(releasedBytes==4096, "K6 release bytes");
    {
        ResidencyManager m;
        check(m.Initialize(cfg), "K6 second manager initialize");
        check(m.RegisterTensor("a", 0, src.size(), src.data()), "K6 second manager register");
        m.Shutdown();
        check(!m.PrefetchAsync("a"), "K6 rejects after shutdown");
        check(m.GetActiveLeaseCount()==0, "K6 second manager no leaked pins");
    }
}

static void concurrent_telemetry() {
    using C = ResidencyCounters;
    C::Reset();
    constexpr unsigned workers = 4, iterations = 1000;
    constexpr uint64_t n = workers * iterations;
    std::vector<std::thread> threads;
    for (unsigned w = 0; w < workers; ++w) {
        threads.emplace_back([] {
            for (unsigned i = 0; i < iterations; ++i) {
                C::OnAcquire(64);
                C::OnMap(64);
                C::OnRemap(64);
                C::OnEvict(64);
                C::OnUnmap(64);
                C::OnRelease(64);
                C::OnWeightLookup();
                C::OnMatMul();
                C::OnBatchedMatMul();
                C::OnStaleLease();
                C::RecordLayerTime(0, 0.25);
            }
        });
    }
    for (auto& t : threads) t.join();
    check(C::acquireCount.load() == n, "TELEM acquire");
    check(C::acquiredBytes.load() == n * 64, "TELEM cumulative acquire bytes");
    check(C::mappedBytesTotal.load() == n * 64, "TELEM cumulative map bytes");
    check(C::releasedBytes.load() == n * 64, "TELEM cumulative release bytes");
    check(C::mapCount.load() == n, "TELEM map");
    check(C::remapCount.load() == n, "TELEM remap count");
    check(C::remapBytes.load() == n * 64, "TELEM cumulative remap bytes");
    check(C::evictedBytes.load() == n * 64, "TELEM eviction traffic");
    check(C::unmappedBytes.load() == n * 64, "TELEM unmap traffic");
    check(C::releaseCount.load() == n, "TELEM release");
    check(C::weightLookupCount.load() == n, "TELEM lookup");
    check(C::matMulCount.load() == n, "TELEM matmul");
    check(C::batchedMatMulCount.load() == n, "TELEM batched matmul");
    check(C::staleLeaseCount.load() == n, "TELEM stale");
    check(C::layerCount.load() == n, "TELEM layer count");
    check(C::totalLayerMs.load() == n * 0.25, "TELEM exact duration");
    C::Reset();
    check(C::remapBytes.load() == 0 && C::evictedBytes.load() == 0 &&
          C::unmappedBytes.load() == 0, "TELEM reset traffic");
    check(C::acquiredBytes.load() == 0 && C::mappedBytesTotal.load() == 0 &&
          C::releasedBytes.load() == 0, "TELEM reset lease traffic");
    check(C::layerCount.load() == 0 && C::totalLayerMs.load() == 0.0,
          "TELEM reset timing");
}

static void telemetry_counters() {
    std::array<unsigned char, 4096> src{};
    ResidencyCounters::Reset();
    ResidencyManager m;
    ResidencyConfig cfg;
    cfg.maxResidentBytes = 4096;
    check(m.Initialize(cfg), "K7 initialize");
    check(m.RegisterTensor("a", 0, src.size(), src.data()), "K7 register a");
    check(m.RegisterTensor("b", 4096, src.size(), src.data()), "K7 register b");
    check(ResidencyCounters::remapCount.load() == 0, "K7 initially no remaps");
    auto a = m.AcquireLease("a");
    check(a.valid(), "K7 acquire a");
    check(ResidencyCounters::remapCount.load() == 1, "K7 first remap");
    check(ResidencyCounters::remapBytes.load() == 4096, "K7 first remap bytes");
    check(ResidencyCounters::mapCount.load() == 1, "K7 first map");
    auto same = m.AcquireLease("a");
    check(same.valid(), "K7 reuse");
    check(ResidencyCounters::remapCount.load() == 1, "K7 reuse does not remap");
    check(ResidencyCounters::acquireCount.load() == 2, "K7 reuse does acquire");
    check(ResidencyCounters::acquiredBytes.load() == 8192, "K7 shared acquisition traffic");
    check(ResidencyCounters::mappedBytesTotal.load() == 4096, "K7 reuse does not map bytes");
    same.release();
    a.release();
    check(ResidencyCounters::releaseCount.load() == 2, "K7 releases");
    auto b = m.AcquireLease("b");
    check(b.valid(), "K7 acquire b");
    check(ResidencyCounters::remapCount.load() == 2, "K7 second remap");
    check(ResidencyCounters::remapBytes.load() == 8192, "K7 cumulative remap bytes");
    check(ResidencyCounters::evictedBytes.load() == 4096, "K7 evicted bytes");
    check(ResidencyCounters::unmappedBytes.load() == 4096, "K7 unmap bytes separate");
    check(ResidencyCounters::mapCount.load() == 2, "K7 second mapping");
    b.release();
    check(ResidencyCounters::acquiredBytes.load() == 12288, "K7 total acquisition traffic");
    check(ResidencyCounters::releasedBytes.load() == 12288, "K7 balanced release traffic");
    check(ResidencyCounters::mappedBytesTotal.load() == 8192, "K7 total map traffic");
    m.Shutdown();
    check(ResidencyCounters::unmappedBytes.load() == ResidencyCounters::mappedBytesTotal.load(),
          "K7 shutdown balances physical mapping traffic");
    ResidencyCounters::Reset();
}

static void lifecycle_unmap_telemetry() {
    using C = ResidencyCounters;
    std::array<unsigned char, 4096> source{};
    C::Reset();
    size_t notifiedBytes = 0;
    unsigned notifications = 0;
    ResidencyManager m;
    ResidencyConfig cfg;
    cfg.maxResidentBytes = 4096;
    check(m.Initialize(cfg), "LIFE initialize");
    check(m.RegisterTensor("a", 0, source.size(), source.data()), "LIFE register");
    m.SetCounterCallbacks({}, {}, {}, [&](size_t bytes) {
        notifiedBytes += bytes;
        ++notifications;
        // Observer must run after the manager mutex is released.
        (void)m.GetCurrentResidentBytes();
    }, {}, {}, {});
    auto first = m.AcquireLease("a");
    check(first.valid(), "LIFE acquire");
    m.Reset();
    check(m.GetCurrentResidentBytes() == 4096, "LIFE pinned reset preserves mapping");
    check(C::unmappedBytes.load() == 0 && notifications == 0, "LIFE pinned reset emits nothing");
    first.release();
    m.Reset();
    check(m.GetCurrentResidentBytes() == 0, "LIFE reset clears mapping");
    check(m.GetRegisteredTensorCount() == 1, "LIFE reset retains source");
    check(C::unmappedBytes.load() == 4096, "LIFE reset records unmap");
    check(notifications == 1 && notifiedBytes == 4096, "LIFE reset notifies once");
    auto second = m.AcquireLease("a");
    check(second.valid(), "LIFE reacquire");
    m.Shutdown();
    check(m.GetCurrentResidentBytes() == 4096 && notifications == 1,
          "LIFE pinned shutdown preserves mapping");
    second.release();
    m.Shutdown();
    check(m.GetCurrentResidentBytes() == 0 && m.GetRegisteredTensorCount() == 0,
          "LIFE shutdown clears registry");
    check(C::unmappedBytes.load() == 8192 && C::remapBytes.load() == 8192,
          "LIFE shutdown records cumulative traffic");
    check(notifications == 2 && notifiedBytes == 8192, "LIFE shutdown notifies once");
    m.Shutdown();
    check(C::evictedBytes.load() == 0 && notifications == 2 &&
          C::unmappedBytes.load() == 8192, "LIFE repeated shutdown is not eviction");
    C::Reset();
}

static void async_session_contract() {
    std::array<unsigned char, 4096> src{};
    src.fill(17);
    ResidencyManager m;
    ResidencyConfig cfg;
    cfg.maxResidentBytes=4096;
    check(!m.AcquireAsync("a").get().valid(), "ASYNC uninitialized");
    check(m.Initialize(cfg), "ASYNC initialize");
    check(!m.AcquireAsync("missing").get().valid(), "ASYNC unknown");
    check(m.RegisterTensor("a", 0, src.size(), src.data()), "ASYNC register");
    auto first=m.AcquireAsync("a").get();
    check(first.valid(), "ASYNC acquire");
    check(first.valid() && first.bytes()==src.size(), "ASYNC bytes");
    check(first.valid() && std::memcmp(first.data(), src.data(), src.size())==0, "ASYNC content");
    const auto gen=first.generation();
    m.Reset();
    check(m.ValidateLease("a", gen), "ASYNC pinned reset refused");
    first.release();
    m.Reset();
    check(m.GetCurrentResidentBytes()==0, "ASYNC reset");
    auto second=m.AcquireAsync("a").get();
    check(second.valid() && second.generation()>gen, "ASYNC new generation");
    check(!m.ReleaseTensor("a", gen), "ASYNC stale release refused");
    second.release();
    check(m.GetActiveLeaseCount()==0, "ASYNC pins reconciled");
    m.Shutdown();
    check(!m.AcquireAsync("a").get().valid(), "ASYNC shutdown");
    check(m.Initialize(cfg), "ASYNC reinitialize");
    check(!m.AcquireAsync("a").get().valid(), "ASYNC no old source");
}

static void reentrant_lease_release() {
    std::array<unsigned char, 4096> src{};
    ResidencyManager m;
    ResidencyConfig cfg;
    cfg.maxResidentBytes=4096;
    check(m.Initialize(cfg), "LEASE initialize");
    check(m.RegisterTensor("a", 0, src.size(), src.data()), "LEASE register");
    auto a=m.AcquireLease("a");
    auto b=m.AcquireLease("a");
    check(a.valid(), "LEASE first");
    check(b.valid(), "LEASE second");
    check(a.data()==b.data(), "LEASE shared mapping");
    check(m.GetActiveLeaseCount()==2, "LEASE two pins");
    unsigned callbacks=0;
    bool observedInvalid=false;
    m.SetCounterCallbacks({}, [&](size_t) {
        ++callbacks;
        if(callbacks==1) {
            observedInvalid=!a.valid();
            a.release();
        }
    }, {}, {}, {}, {}, {});
    a.release();
    check(observedInvalid, "LEASE invalid before callback");
    check(callbacks==1, "LEASE no recursive release");
    check(!a.valid() && a.data()==nullptr, "LEASE cleared data");
    check(a.bytes()==0 && a.generation()==0, "LEASE cleared metadata");
    check(m.GetActiveLeaseCount()==1, "LEASE other pin preserved");
    check(b.valid() && m.ValidateLease("a", b.generation()), "LEASE other valid");
    check(!m.EvictTensor("a"), "LEASE pinned eviction blocked");
    b.release();
    check(callbacks==2, "LEASE exact callback count");
    check(m.GetActiveLeaseCount()==0 && m.GetTotalReleases()==2, "LEASE balanced");
}

static void session_accounting() {
    std::array<unsigned char, 4096> src{};
    ResidencyManager m;
    ResidencyConfig cfg;
    cfg.maxResidentBytes=4096;
    check(m.Initialize(cfg), "SESSION initialize");
    check(m.RegisterTensor("a", 0, src.size(), src.data()), "SESSION register");
    auto a=m.AcquireLease("a");
    check(a.valid(), "SESSION acquire");
    check(m.GetPeakResidentBytes()==4096, "SESSION first peak");
    m.Reset();
    check(m.GetPeakResidentBytes()==4096 && m.GetTotalAcquires()==1, "SESSION pinned reset preserves stats");
    a.release();
    m.Reset();
    check(m.GetCurrentResidentBytes()==0, "SESSION current reset");
    check(m.GetPeakResidentBytes()==0, "SESSION peak reset");
    check(m.GetTotalAcquires()==0 && m.GetTotalReleases()==0, "SESSION acquisition reset");
    check(m.GetTotalRemaps()==0 && m.GetTotalEvictions()==0, "SESSION mapping reset");
    check(m.GetRegisteredBytes()==4096, "SESSION registration retained");
    auto b=m.AcquireLease("a");
    check(b.valid() && m.GetPeakResidentBytes()==4096, "SESSION second peak");
    b.release();
    m.Shutdown();
    check(m.GetRegisteredBytes()==0, "SESSION shutdown unregister");
    check(m.Initialize(cfg), "SESSION reopen");
    check(m.GetPeakResidentBytes()==0 && m.GetCurrentResidentBytes()==0, "SESSION fresh resident stats");
    check(m.GetTotalAcquires()==0 && m.GetTotalReleases()==0 && m.GetTotalRemaps()==0 &&
          m.GetTotalEvictions()==0, "SESSION fresh counters");
}

static void file_backed_residency() {
    namespace fs = std::filesystem;
    std::error_code ec;
    const auto root = fs::temp_directory_path(ec);
    if (ec) { check(false, "FILE temp root"); return; }
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto dir = root / ("rawrxd-residency-" + std::to_string(stamp));
    if (!fs::create_directory(dir, ec)) { check(false, "FILE temp directory"); return; }
    struct Cleanup {
        fs::path dir;
        ~Cleanup() { std::error_code error; fs::remove_all(dir, error); }
    } cleanup{dir};
    const auto path = dir / "weights.bin";
    std::array<unsigned char, 8192> bytes{};
    for (size_t i = 0; i < bytes.size(); ++i)
        bytes[i] = static_cast<unsigned char>((i * 13 + i / 251) & 255);
    {
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        if (!out) { check(false, "FILE fixture write"); return; }
    }
    ResidencyManager m;
    ResidencyConfig cfg;
    cfg.maxResidentBytes = 4096;
    cfg.oversizePolicy = ResidencyConfig::OversizePolicy::Fail;
    check(!m.RegisterFileTensor("early", path.string(), 0, 1), "FILE reject before initialize");
    check(m.Initialize(cfg), "FILE initialize");
    check(!m.RegisterFileTensor("missing", (dir / "missing.bin").string(), 0, 1), "FILE missing source");
    check(!m.RegisterFileTensor("empty", path.string(), 0, 0), "FILE empty tensor");
    check(!m.RegisterFileTensor("eof", path.string(), 8192, 1), "FILE beyond EOF");
    check(!m.RegisterFileTensor("overflow", path.string(), (std::numeric_limits<size_t>::max)(), 2),
          "FILE overflow");
    check(m.RegisterFileTensor("a", path.string(), 17, 2048), "FILE unaligned range");
    check(!m.RegisterFileTensor("a", path.string(), 0, 1), "FILE duplicate");
    check(m.RegisterFileTensor("b", path.string(), 4096, 4096), "FILE second range");
    auto a = m.AcquireLease("a");
    check(a.valid() && a.bytes() == 2048 && std::memcmp(a.data(), bytes.data() + 17, 2048) == 0,
          "FILE first range bytes");
    check(m.GetCurrentResidentBytes() == 4096 && !m.AcquireLease("b").valid(), "FILE aligned budget and pin");
    a.release();
    auto b = m.AcquireLease("b");
    check(b.valid() && std::memcmp(b.data(), bytes.data() + 4096, 4096) == 0, "FILE second range bytes");
    b.release();
    m.Reset();
    auto again = m.AcquireLease("a");
    check(again.valid() && std::memcmp(again.data(), bytes.data() + 17, 2048) == 0, "FILE remap after reset");
    again.release();
    check(m.GetRegisteredBytes() == 6144, "FILE descriptor charge");
    m.Shutdown();
    check(m.GetRegisteredBytes() == 0 && m.GetCurrentResidentBytes() == 0, "FILE shutdown cleanup");
}

static void escaped_leases() {
    std::array<unsigned char, 4096> src{};
    ResidencyLease a, b;
    ResidencyConfig cfg;
    cfg.maxResidentBytes=4096;
    {
        ResidencyManager m;
        check(m.Initialize(cfg), "ESC initialize");
        check(m.RegisterTensor("a", 0, src.size(), src.data()), "ESC register");
        a=m.AcquireLease("a");
        b=m.AcquireAsync("a").get();
        check(a.valid(), "ESC direct lease");
        check(b.valid(), "ESC async lease");
        check(a.data()==b.data(), "ESC same view");
        check(m.GetActiveLeaseCount()==2, "ESC two pins");
        m.Shutdown();
        check(a.valid() && b.valid(), "ESC explicit shutdown blocked");
    }
    check(!a.valid(), "ESC direct invalidated");
    check(!b.valid(), "ESC async invalidated");
    check(a.data()==nullptr && b.data()==nullptr, "ESC pointers hidden");
    ResidencyLease moved(std::move(a));
    check(!moved.valid() && !a.valid(), "ESC move invalidated lease");
    moved.release();
    check(moved.bytes()==0 && moved.generation()==0, "ESC release clears metadata");
    b.release();
    check(!b.valid() && b.data()==nullptr, "ESC escaped release safe");
    b.release();
    check(b.bytes()==0, "ESC repeated release");
    check(!a.valid() && a.data()==nullptr, "ESC moved from invalid");
}

static void owned_source_lifetime() {
    ResidencyConfig cfg;
    cfg.maxResidentBytes = 4096;
    ResidencyManager m;
    check(m.Initialize(cfg), "OWN initialize");
    auto owner = std::make_shared<std::array<unsigned char, 4096>>();
    owner->fill(91);
    std::weak_ptr<std::array<unsigned char, 4096>> weak = owner;
    check(!m.RegisterOwnedTensor("null", 0, 4096, {}), "OWN reject null");
    check(m.RegisterOwnedTensor("a", 0, owner->size(), owner), "OWN register");
    owner.reset();
    check(!weak.expired(), "OWN registry retains source");
    auto lease = m.AcquireLease("a");
    check(lease.valid() && lease.bytes() == 4096, "OWN acquire");
    if (lease.valid()) {
        const auto* bytes = static_cast<const unsigned char*>(lease.data());
        check(std::all_of(bytes, bytes + lease.bytes(), [](unsigned char b){ return b == 91; }),
              "OWN retained source contents");
    }
    lease.release();
    m.Reset();
    check(!weak.expired(), "OWN reset retains source");
    auto again = m.AcquireLease("a");
    check(again.valid(), "OWN remap");
    again.release();
    m.Shutdown();
    check(weak.expired(), "OWN shutdown releases source");
}

static void escaped_lease_lifetime() {
    std::array<unsigned char, 4096> source{};
    ResidencyLease escaped;
    {
        ResidencyManager m;
        ResidencyConfig cfg;
        cfg.maxResidentBytes = 4096;
        check(m.Initialize(cfg), "ESC initialize");
        check(m.RegisterTensor("a", 0, source.size(), source.data()), "ESC register");
        escaped = m.AcquireLease("a");
        check(escaped.valid(), "ESC live lease");
    }
    check(!escaped.valid(), "ESC invalid after manager destruction");
    check(escaped.data() == nullptr, "ESC no stale pointer");
    escaped.release();
    check(escaped.bytes() == 0 && escaped.generation() == 0, "ESC cleared metadata");
    escaped.release();
}

static void cancellation_contract() {
    std::array<unsigned char,4096> src{};
    ResidencyManager m;
    ResidencyConfig cfg;
    cfg.maxResidentBytes=4096;
    check(!m.CancelQueuedAsync(), "CANCEL uninitialized");
    check(m.GetPendingAsyncCount()==0, "CANCEL no workers");
    check(m.Initialize(cfg), "CANCEL initialize");
    check(m.RegisterTensor("a",0,src.size(),src.data()), "CANCEL register");
    auto held=m.AcquireLease("a");
    check(held.valid(), "CANCEL acquire");
    check(m.CancelQueuedAsync(), "CANCEL advance epoch");
    check(m.ValidateLease("a",held.generation()), "CANCEL preserves pin");
    check(m.GetRegisteredBytes()==4096, "CANCEL preserves registry");
    check(m.GetCurrentResidentBytes()==4096, "CANCEL preserves resident");
    auto next=m.AcquireAsync("a").get();
    check(next.valid(), "CANCEL new epoch accepted");
    check(m.GetActiveLeaseCount()==2, "CANCEL both pins");
    check(m.GetPendingAsyncCount()<=64, "CANCEL bounded tasks");
    next.release();
    held.release();
    check(m.GetActiveLeaseCount()==0, "CANCEL balanced pins");
    m.Shutdown();
    check(!m.CancelQueuedAsync(), "CANCEL shutdown");
    check(!m.AcquireAsync("a").get().valid(), "CANCEL shutdown submission");
}

static void owned_source_contract() {
    ResidencyManager m;
    ResidencyConfig cfg;
    cfg.maxResidentBytes=4096;
    check(m.Initialize(cfg), "OWN initialize");
    auto source=std::make_shared<std::array<unsigned char,4096>>();
    source->fill(73);
    std::weak_ptr<std::array<unsigned char,4096>> weak=source;
    std::shared_ptr<const void> view(source,source->data());
    check(!m.RegisterOwnedTensor("null",0,4096,{}), "OWN null rejected");
    check(m.RegisterOwnedTensor("a",0,4096,view), "OWN register");
    check(!m.RegisterOwnedTensor("a",0,4096,view), "OWN duplicate rejected");
    check(m.GetRegisteredBytes()==4096, "OWN accounting");
    view.reset();
    source.reset();
    check(!weak.expired(), "OWN registry retains source");
    auto first=m.AcquireAsync("a").get();
    check(first.valid(), "OWN async acquire");
    check(first.valid() && static_cast<const unsigned char*>(first.data())[4095]==73, "OWN source content");
    first.release();
    m.Reset();
    check(!weak.expired(), "OWN reset retains source");
    auto second=m.AcquireLease("a");
    check(second.valid(), "OWN remap");
    check(second.valid() && static_cast<const unsigned char*>(second.data())[0]==73, "OWN remap content");
    m.Shutdown();
    check(!weak.expired() && second.valid(), "OWN pinned shutdown retains source");
    second.release();
    m.Shutdown();
    check(weak.expired(), "OWN source freed");
    check(m.GetRegisteredBytes()==0, "OWN registry cleared");
    check(m.GetCurrentResidentBytes()==0, "OWN residency cleared");
}

static void backing_path_identity() {
    namespace fs = std::filesystem;
    std::error_code ec;
    const auto root = fs::temp_directory_path(ec);
    if (ec) { check(false, "SHARD temp root"); return; }
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto dir = root / ("rawrxd-shard-identity-" + std::to_string(stamp));
    if (!fs::create_directory(dir, ec)) { check(false, "SHARD temp dir"); return; }
    struct Cleanup {
        fs::path dir;
        ~Cleanup() { std::error_code error; fs::remove_all(dir, error); }
    } cleanup{dir};
    const auto path = dir / "weights.bin";
    const auto alias = dir / "." / "weights.bin";
    const auto second = dir / "second.bin";
    std::array<unsigned char, 8192> bytes{};
    bytes.fill(19);
    for (const auto& p : {path, second}) {
        std::ofstream out(p, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        if (!out) { check(false, "SHARD fixture write"); return; }
    }
    ResidencyManager m;
    ResidencyConfig cfg;
    cfg.maxResidentBytes = 8192;
    check(m.Initialize(cfg), "SHARD initialize");
    check(m.GetOpenBackingFileCount() == 0, "SHARD no initial streams");
    check(!m.RegisterFileTensor("dir", dir.string(), 0, 1), "SHARD reject directory");
    check(!m.RegisterFileTensor("bad", path.string(), 8192, 1), "SHARD reject invalid range");
    check(m.GetOpenBackingFileCount() == 0, "SHARD rejection no stream retained");
    check(m.RegisterFileTensor("a", path.string(), 0, 4096), "SHARD first file");
    check(m.RegisterFileTensor("b", alias.string(), 4096, 4096), "SHARD_ALIAS_PATH");
    check(m.GetOpenBackingFileCount() == 1, "SHARD alias shares stream");
    check(m.RegisterFileTensor("c", second.string(), 0, 4096), "SHARD second file");
    check(m.GetOpenBackingFileCount() == 2, "SHARD distinct stream");
    auto a = m.AcquireLease("a");
    auto b = m.AcquireLease("b");
    check(a.valid() && b.valid() &&
          std::memcmp(a.data(), bytes.data(), 4096) == 0 &&
          std::memcmp(b.data(), bytes.data() + 4096, 4096) == 0, "SHARD byte identity");
    a.release(); b.release();
    m.Reset();
    check(m.GetOpenBackingFileCount() == 2, "SHARD reset retains streams");
    check(m.GetRegisteredBytes() == 12288, "SHARD descriptor accounting");
    auto c = m.AcquireLease("c");
    check(c.valid() && std::memcmp(c.data(), bytes.data(), 4096) == 0, "SHARD second file content");
    c.release();
    m.Shutdown();
    check(m.GetOpenBackingFileCount() == 0 && m.GetRegisteredBytes() == 0, "SHARD shutdown releases streams");
}

static void shared_file_streams() {
    namespace fs=std::filesystem;
    const auto dir=fs::temp_directory_path()/("rawrxd-shared-stream-"+std::to_string(
        std::chrono::steady_clock::now().time_since_epoch().count()));
    if(!fs::create_directory(dir)) { check(false,"SHARE fixture directory"); return; }
    struct Cleanup { fs::path p; ~Cleanup(){std::error_code ec;fs::remove_all(p,ec);} } cleanup{dir};
    const auto p=(dir/"weights.bin").string(), q=(dir/"second.bin").string();
    std::array<unsigned char,8192> data{};
    data.fill(51); data[4096]=92;
    for(const auto& name:{p,q}) {
        std::ofstream out(name,std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()),data.size());
        if(!out) { check(false,"SHARE fixture write"); return; }
    }
    ResidencyManager m;
    ResidencyConfig cfg; cfg.maxResidentBytes=8192;
    check(m.Initialize(cfg),"SHARE initialize");
    check(m.GetOpenBackingFileCount()==0,"SHARE initially zero");
    check(m.RegisterFileTensor("a",p,0,4096),"SHARE first");
    check(m.GetOpenBackingFileCount()==1,"SHARE one stream");
    check(m.RegisterFileTensor("b",p,4096,4096),"SHARE second");
    check(m.GetOpenBackingFileCount()==1,"SHARE reused stream");
    check(!m.RegisterFileTensor("bad",p,8192,1),"SHARE EOF rejected");
    check(m.GetOpenBackingFileCount()==1,"SHARE rejection no stream");
    check(m.RegisterFileTensor("c",q,0,4096),"SHARE other path");
    check(m.GetOpenBackingFileCount()==2,"SHARE two streams");
    auto a=m.AcquireLease("a"), b=m.AcquireLease("b");
    check(a.valid() && static_cast<unsigned char*>(a.data())[0]==51,"SHARE first bytes");
    check(b.valid() && static_cast<unsigned char*>(b.data())[0]==92,"SHARE second bytes");
    a.release(); b.release();
    m.Reset();
    check(m.GetOpenBackingFileCount()==2,"SHARE reset retains streams");
    auto again=m.AcquireLease("b");
    check(again.valid() && static_cast<unsigned char*>(again.data())[0]==92,"SHARE seek after reset");
    again.release(); m.Shutdown();
    check(m.GetOpenBackingFileCount()==0,"SHARE shutdown closes streams");
}

static void unregister_contract() {
    std::array<unsigned char,4096> src{};
    ResidencyManager m;
    ResidencyConfig cfg; cfg.maxResidentBytes=4096;
    check(!m.UnregisterTensor("a"),"UNREG uninitialized");
    check(m.Initialize(cfg),"UNREG initialize");
    check(!m.UnregisterTensor("a"),"UNREG missing");
    check(m.RegisterTensor("a",0,4096,src.data()),"UNREG register");
    auto lease=m.AcquireLease("a");
    check(lease.valid(),"UNREG acquire");
    const auto old=lease.generation();
    check(!m.UnregisterTensor("a"),"UNREG pinned refused");
    check(m.GetRegisteredBytes()==4096 && m.GetCurrentResidentBytes()==4096,"UNREG refusal unchanged");
    lease.release();
    check(m.UnregisterTensor("a"),"UNREG released source");
    check(m.GetRegisteredBytes()==0 && m.GetCurrentResidentBytes()==0,"UNREG exact accounting");
    check(!m.AcquireLease("a").valid(),"UNREG removed source unavailable");
    check(!m.UnregisterTensor("a"),"UNREG repeated refused");
    check(m.RegisterTensor("a",0,4096,src.data()),"UNREG reregister");
    auto next=m.AcquireLease("a");
    check(next.valid() && next.generation()>old,"UNREG fresh generation");
    next.release();
    check(m.UnregisterTensor("a"),"UNREG second cleanup");
    check(m.GetRegisteredTensorCount()==0 && m.GetActiveLeaseCount()==0,"UNREG no remaining descriptors or pins");
}

static void snapshot_contract() {
    std::array<unsigned char,4096> borrowed{};
    auto owner=std::make_shared<std::array<unsigned char,4096>>();
    ResidencyManager m;
    ResidencyConfig cfg; cfg.maxResidentBytes=8192;
    check(!m.GetSnapshot().initialized,"SNAP inactive");
    check(m.Initialize(cfg),"SNAP initialize");
    check(m.RegisterTensor("a",0,4096,borrowed.data()),"SNAP borrowed");
    check(m.RegisterOwnedTensor("b",4096,4096,std::shared_ptr<const void>(owner,owner->data())),"SNAP owned");
    auto s=m.GetSnapshot();
    check(s.initialized && s.budgetBytes==8192,"SNAP budget");
    check(s.registeredBytes==8192 && s.registeredTensors==2,"SNAP registration");
    check(s.borrowedSources==1 && s.ownedSources==1 && s.fileSources==0,"SNAP source classes");
    check(s.openBackingFiles==0,"SNAP no streams");
    auto a=m.AcquireLease("a"), b=m.AcquireLease("b");
    s=m.GetSnapshot();
    check(a.valid() && b.valid(),"SNAP acquisitions");
    check(s.residentBytes==8192 && s.peakBytes==8192,"SNAP memory");
    check(s.residentTensors==2 && s.activeLeases==2,"SNAP residency");
    check(s.acquires==2 && s.remaps==2 && s.releases==0,"SNAP counters");
    a.release(); b.release();
    check(m.EvictTensor("a"),"SNAP eviction");
    s=m.GetSnapshot();
    check(s.residentBytes==4096 && s.activeLeases==0 && s.evictions==1 && s.releases==2,"SNAP reconciled");
    m.Reset(); s=m.GetSnapshot();
    check(s.initialized && s.registeredBytes==8192 && s.registeredTensors==2,"SNAP reset retains registry");
    check(s.residentBytes==0 && s.peakBytes==0 && s.activeLeases==0,"SNAP reset resident accounting");
    check(s.acquires==0 && s.remaps==0 && s.releases==0 && s.evictions==0,"SNAP reset event accounting");
    m.Shutdown(); s=m.GetSnapshot();
    check(!s.initialized && s.registeredTensors==0 && s.residentBytes==0,"SNAP shutdown");
}

static void shutdown_owner_reentry() {
    ResidencyManager m;
    ResidencyConfig cfg;
    cfg.maxResidentBytes=4096;
    check(m.Initialize(cfg), "DELETER initialize");
    bool released=false;
    size_t registered=4096, resident=4096;
    auto owner=std::shared_ptr<const void>(new unsigned char[4096]{}, [&](const void* p) {
        registered=m.GetRegisteredBytes();
        resident=m.GetCurrentResidentBytes();
        released=true;
        delete[] static_cast<const unsigned char*>(p);
    });
    check(m.RegisterOwnedTensor("a",0,4096,owner), "DELETER register");
    owner.reset();
    auto lease=m.AcquireLease("a");
    check(lease.valid(), "DELETER acquire");
    lease.release();
    m.Shutdown();
    check(released, "DELETER invoked");
    check(registered==0, "DELETER observes empty registry");
    check(resident==0, "DELETER observes empty residency");
}

static void prefetch_coalescing_contract() {
    std::array<unsigned char,4096> src{};
    std::promise<void> entered, unblock;
    auto enteredFuture=entered.get_future();
    auto wait=unblock.get_future().share();
    std::atomic<unsigned> acquisitions{0};
    ResidencyManager m;
    ResidencyConfig cfg; cfg.maxResidentBytes=4096;
    check(m.Initialize(cfg), "COALESCE initialize");
    check(m.RegisterTensor("a",0,src.size(),src.data()), "COALESCE register");
    m.SetCounterCallbacks([&](size_t) {
        if (acquisitions.fetch_add(1)==0) { entered.set_value(); wait.wait(); }
    },{},{},{},{},{},{});
    const bool accepted=m.PrefetchAsync("a");
    const bool started=accepted && enteredFuture.wait_for(std::chrono::seconds(2))==std::future_status::ready;
    check(started,"COALESCE first worker entered");
    if (started) {
        bool all=true;
        for(int i=0;i<100;++i) all=m.PrefetchAsync("a") && all;
        check(all && m.GetPendingAsyncCount()==1,"COALESCE duplicates occupy one slot");
        check(m.CancelQueuedAsync() && m.PrefetchAsync("a"),"COALESCE new epoch accepted");
    }
    unblock.set_value();
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
    while(m.GetPendingAsyncCount() && std::chrono::steady_clock::now()<deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    check(m.GetPendingAsyncCount()==0 && m.GetActiveLeaseCount()==0 &&
          acquisitions.load()==2,"COALESCE two epochs drained without duplicate leases");
}

static void sustained_residency_contract() {
    std::array<unsigned char,4096> src{};
    ResidencyManager m;
    ResidencyConfig cfg; cfg.maxResidentBytes=4096;
    check(m.Initialize(cfg)&&m.RegisterTensor("stress",0,src.size(),src.data()),"SOAK initialize");
    std::atomic<unsigned> bad{0};
    std::vector<std::thread> workers;
    for(int w=0;w<4;++w) workers.emplace_back([&] {
        for(int i=0;i<1000;++i) {
            auto lease=m.AcquireLease("stress");
            if(!lease.valid()||lease.bytes()!=src.size()) ++bad;
        }
    });
    for(auto& worker:workers) worker.join();
    check(bad.load()==0&&m.GetActiveLeaseCount()==0,"SOAK 4000 balanced leases");
    check(m.GetCurrentResidentBytes()==4096&&m.GetTotalRemaps()==1,"SOAK single shared mapping");
    check(m.EvictTensor("stress")&&m.GetCurrentResidentBytes()==0,"SOAK unpinned eviction");
    auto next=m.AcquireLease("stress");
    check(next.valid()&&m.GetTotalRemaps()==2,"SOAK fresh remap");
    next.release();
    m.Shutdown();
    check(m.GetCurrentResidentBytes()==0&&m.GetRegisteredBytes()==0,"SOAK shutdown reconciliation");
}

static void pinned_budget_recovery_contract() {
    std::array<unsigned char,4096> a{}, b{};
    ResidencyManager manager;
    ResidencyConfig cfg; cfg.maxResidentBytes=4096;
    check(manager.Initialize(cfg),"PIN_BUDGET initialize");
    check(manager.RegisterTensor("pinA",0,a.size(),a.data()),"PIN_BUDGET register A");
    check(manager.RegisterTensor("pinB",0,b.size(),b.data()),"PIN_BUDGET register B");
    auto held=manager.AcquireLease("pinA");
    check(held.valid(),"PIN_BUDGET pinned first tensor");
    auto denied=manager.AcquireLease("pinB");
    check(!denied.valid(),"PIN_BUDGET rejects second tensor while pinned");
    check(manager.GetCurrentResidentBytes()==4096&&manager.GetActiveLeaseCount()==1,
          "PIN_BUDGET failed admission leaves memory and pin unchanged");
    held.release();
    auto accepted=manager.AcquireLease("pinB");
    check(accepted.valid(),"PIN_BUDGET succeeds after release");
    accepted.release();
    manager.Shutdown();
    check(manager.GetActiveLeaseCount()==0&&manager.GetCurrentResidentBytes()==0,
          "PIN_BUDGET shutdown has no outstanding leases");
}

// Shutdown closes both synchronous and asynchronous admission while a
// manager-owned prefetch is blocked inside an external observer.
static void shutdown_admission_barrier() {
    std::array<unsigned char,4096> source{};
    ResidencyManager manager;
    ResidencyConfig config;
    config.maxResidentBytes = source.size();
    check(manager.Initialize(config),"DRAIN initialize");
    check(manager.RegisterTensor("drain",0,source.size(),source.data()),
          "DRAIN register source");

    std::promise<void> entered, unblock;
    auto enteredFuture=entered.get_future();
    auto unblockFuture=unblock.get_future().share();
    std::atomic<bool> first{true};
    manager.SetCounterCallbacks([&](size_t) {
        if(first.exchange(false)) {
            entered.set_value();
            unblockFuture.wait();
        }
    },{},{},{},{},{},{});

    check(manager.PrefetchAsync("drain"),"DRAIN async prefetch started");
    const bool reached=enteredFuture.wait_for(std::chrono::seconds(3))==
                       std::future_status::ready;
    check(reached,"DRAIN observer entered");
    if(!reached) {
        unblock.set_value();
        manager.Shutdown();
        return;
    }

    std::thread shutdownThread([&] { manager.Shutdown(); });
    bool denied=false;
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(3);
    while(std::chrono::steady_clock::now()<deadline) {
        auto lease=manager.AcquireLease("drain");
        if(!lease.valid()) { denied=true; break; }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    check(denied,"DRAIN rejects acquisitions while worker is draining");
    if(denied) {
        check(!manager.PrefetchAsync("drain"),"DRAIN rejects fresh async work");
        check(!manager.RegisterTensor("new",0,source.size(),source.data()),
              "DRAIN rejects tensor registration");
    }
    unblock.set_value();
    shutdownThread.join();

    check(manager.GetActiveLeaseCount()==0 &&
          manager.GetCurrentResidentBytes()==0 &&
          manager.GetRegisteredTensorCount()==0,
          "DRAIN shutdown leaves no active leases or source records");
    check(manager.Initialize(config),"DRAIN reinitialize after teardown");
    check(manager.RegisterTensor("drain",0,source.size(),source.data()),
          "DRAIN new session register");
    auto lease=manager.AcquireLease("drain");
    check(lease.valid(),"DRAIN fresh session accepts lease");
}

int main() {
    shutdown_admission_barrier();
    pinned_budget_recovery_contract();
    sustained_residency_contract();
    prefetch_coalescing_contract();
    shutdown_owner_reentry();
    snapshot_contract();
    unregister_contract();
    shared_file_streams();
    owned_source_contract();
    cancellation_contract();
    owned_source_lifetime();
    escaped_lease_lifetime();
    escaped_leases();
    session_accounting();
    reentrant_lease_release();
    async_session_contract();
    budget();
    generations();
    eviction();
    descriptor_accounting();
    observers();
    checked_release();
    prefetch_lifetime();
    telemetry_counters();
    concurrent_telemetry();
    lifecycle_unmap_telemetry();
    file_backed_residency();
    backing_path_identity();
    return failures ? 1 : 0;
}
