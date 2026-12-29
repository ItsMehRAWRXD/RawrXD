// ============================================================================
// RawrxdPerfV1.hpp — rawrxd.perf.v1 native telemetry producer (OMNI Phase IV)
//
// Buffered, monotonic, RAII-scope producer for the reverse-engineering
// pipeline (tools/New-RawrXDPipelineReverseManifest.ps1). Emits JSON Lines
// whose schema is "rawrxd.perf.v1"; each line carries a boundary id (P01..P60)
// and a measured duration so the manifest ranks fault classes by REAL runtime
// cost instead of static source counts.
//
// ROBUSTNESS (Phase IV T01–T11):
//   * Write-through append: every recorded event is written to a stdio-buffered
//     append-mode FILE*. Data therefore survives even if atexit never runs, if
//     the recorder is duplicated across a static-lib/DLL boundary (T04), or if
//     teardown ordering is hostile (T09/T10/T11). stdio flushes on normal exit.
//   * Explicit flush() is still provided and is called from the benchmark main.
//   * Env: RAWRXD_PERF_V1 = path  OR  "1" (with RAWRXD_PERF_V1_PATH=<path>).
//     RAWRXD_PERF_V1_DEBUG=1 prints T01–T11 diagnostics to stderr.
//   * Disabled by default: record() is one relaxed atomic load — the producer
//     never mutates a live inference process unless explicitly enabled.
//   * Monotonic timestamps via std::chrono::steady_clock (same source as
//     VulkanCompute::nowNs()).
//   * Distinguishes CPU blocking (blocking=true, clock_domain="cpu_monotonic")
//     from GPU execution (execution_kind="native", gpu_ns). An inclusive CPU
//     scope is never labelled GPU execution.
//
// Legacy fields (PowerShell parser): id, duration_us, phase, bytes, row, col,
// type, wall_ns, gpu_ms, wait_ns. Phase III fields: request_id, token, layer,
// device, operation, clock_domain, start_us, span_id, parent_span,
// submission_id, blocking, cache_hit, execution_kind.
// ============================================================================
#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>

namespace rawrxd {
namespace perf {

enum : uint32_t {
    kFlagCpuBlocking = 1u << 0,
    kFlagGpuExec     = 1u << 1,
    kFlagHostCopy    = 1u << 2,
};

struct Event {
    uint64_t start_ns    = 0;
    uint64_t duration_ns = 0;
    uint64_t gpu_ns      = 0;
    uint64_t wait_ns     = 0;
    uint64_t request     = 0;
    uint64_t token       = 0;
    uint64_t bytes       = 0;
    uint64_t dependency  = 0;
    uint32_t id          = 0;
    uint32_t flags       = 0;
    uint32_t device      = 0;
    uint32_t layer       = 0;
    uint32_t operation   = 0;
    uint32_t row         = 0;
    uint32_t col         = 0;
    uint32_t type        = 0;
    uint32_t span_id     = 0;
    uint32_t parent_span = 0;
    uint32_t submission_id = 0;
    uint32_t cache_hit   = 0;
    const char* phase    = "ModelCompute";
    const char* opname   = "";
    const char* clock_domain = "cpu_monotonic";
    const char* execution_kind = "native";
};

class Recorder {
public:
    static Recorder& instance() {
        static Recorder r;   // thread-safe; ensureInit() in ctor
        return r;
    }

    bool enabled() const { return enabled_.load(std::memory_order_relaxed); }

    uint64_t now() const {
        return static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count());
    }

    // Record one event. Write-through append (stdio buffered).
    void record(const Event& e) {
        if (!enabled_.load(std::memory_order_relaxed)) return;
        std::lock_guard<std::mutex> lk(mu_);
        FILE* f = file_;
        if (!f) { dropped_.fetch_add(1, std::memory_order_relaxed); return; }
        char idbuf[8];
        std::snprintf(idbuf, sizeof(idbuf), "P%02u", e.id);
        const double dur_us  = static_cast<double>(e.duration_ns) / 1000.0;
        const double start_us = static_cast<double>(e.start_ns) / 1000.0;
        const double gpu_ms  = static_cast<double>(e.gpu_ns) / 1000000.0;
        const double wall_ns = static_cast<double>(e.start_ns);
        const double wait_ns = static_cast<double>(e.wait_ns);
        const bool blocking = (e.flags & kFlagCpuBlocking) != 0;
        const uint64_t seq = seq_++;
        std::fprintf(f,
            "{\"schema\":\"rawrxd.perf.v1\",\"seq\":%llu,\"id\":\"%s\","
            "\"duration_us\":%.3f,\"phase\":\"%s\",\"bytes\":%llu,"
            "\"row\":%u,\"col\":%u,\"type\":%u,\"wall_ns\":%.0f,"
            "\"gpu_ms\":%.6f,\"wait_ns\":%.0f,"
            "\"request_id\":%llu,\"token\":%llu,\"layer\":%u,"
            "\"device\":%u,\"operation\":\"%s\",\"clock_domain\":\"%s\","
            "\"start_us\":%.0f,\"span_id\":%u,\"parent_span\":%u,"
            "\"submission_id\":%u,\"blocking\":%s,\"cache_hit\":%s,"
            "\"execution_kind\":\"%s\",\"dependency\":\"%llu\"}\n",
            static_cast<unsigned long long>(seq), idbuf, dur_us, e.phase,
            static_cast<unsigned long long>(e.bytes), e.row, e.col, e.type,
            wall_ns, gpu_ms, wait_ns,
            static_cast<unsigned long long>(e.request),
            static_cast<unsigned long long>(e.token), e.layer, e.device,
            e.opname ? e.opname : "", e.clock_domain, start_us,
            e.span_id, e.parent_span, e.submission_id,
            blocking ? "true" : "false", e.cache_hit ? "true" : "false",
            e.execution_kind,
            static_cast<unsigned long long>(e.dependency));
        // Periodic drain so data is durable without relying on teardown.
        if ((seq_ & 0x3FFu) == 0) std::fflush(f);
    }

    uint64_t dropped() const { return dropped_.load(std::memory_order_relaxed); }

    void flush() {
        std::lock_guard<std::mutex> lk(mu_);
        if (file_) std::fflush(file_);
    }

    // Close the file (called at normal exit). Idempotent.
    void close() {
        std::lock_guard<std::mutex> lk(mu_);
        if (file_) { std::fclose(file_); file_ = nullptr; }
    }

    const char* path() const { return path_.c_str(); }
    void* addr() { return this; }

private:
    Recorder() { ensureInit(); }

    void ensureInit() {
        const char* v = std::getenv("RAWRXD_PERF_V1");
        const char* p = std::getenv("RAWRXD_PERF_V1_PATH");
        const bool dbg = std::getenv("RAWRXD_PERF_V1_DEBUG") != nullptr;
        std::string path;
        if (v && v[0]) {
            if (std::strcmp(v, "1") == 0 || std::strcmp(v, "0") == 0) {
                if (p && p[0]) path = p;          // flag form + explicit path
            } else {
                path = v;                          // path form
            }
        } else if (p && p[0]) {
            path = p;
        }
        if (dbg) {
            std::fprintf(stderr,
                "[rawrxd.perf.v1][T01] getenv(RAWRXD_PERF_V1)=%s "
                "getenv(RAWRXD_PERF_V1_PATH)=%s\n",
                v ? v : "(null)", p ? p : "(null)");
            std::fprintf(stderr, "[rawrxd.perf.v1][T04] recorder_addr=%p\n",
                         addr());
        }
        if (path.empty()) {
            if (dbg) std::fprintf(stderr,
                "[rawrxd.perf.v1][T02] disabled (no path)\n");
            return;
        }
        path_ = path;
        file_ = std::fopen(path_.c_str(), "a");   // append: multi-instance safe
        if (!file_) {
            std::fprintf(stderr,
                "[rawrxd.perf.v1][T07] fopen FAILED path=%s errno=%d\n",
                path_.c_str(), errno);
            return;
        }
        enabled_.store(true, std::memory_order_relaxed);
        std::fprintf(stderr,
            "[rawrxd.perf.v1] enabled path=%s recorder_addr=%p\n",
            path_.c_str(), addr());
        // Do NOT rely on atexit; the benchmark main flushes explicitly.
    }

    std::mutex            mu_;
    FILE*                 file_ = nullptr;
    std::atomic<uint64_t> seq_{0};
    std::atomic<uint64_t> dropped_{0};
    std::atomic<bool>     enabled_{false};
    std::string           path_;
};

inline void flush() { Recorder::instance().flush(); }
inline void close() { Recorder::instance().close(); }

// RAII CPU-wall scope. Inclusive CPU wall time; never labelled GPU execution.
struct Scope {
    Event e;
    bool  active;
    Scope(uint32_t id, uint32_t operation = 0, uint32_t layer = 0,
          uint64_t bytes = 0, uint64_t dependency = 0, uint32_t flags = 0,
          const char* phase = "ModelCompute", const char* opname = "")
        : active(Recorder::instance().enabled()) {
        e.id = id; e.operation = operation; e.layer = layer; e.bytes = bytes;
        e.dependency = dependency; e.flags = flags; e.phase = phase;
        e.opname = opname;
        e.start_ns = Recorder::instance().now();
    }
    ~Scope() {
        if (!active) return;
        e.duration_ns = Recorder::instance().now() - e.start_ns;
        Recorder::instance().record(e);
    }
    Scope(const Scope&) = delete;
    Scope& operator=(const Scope&) = delete;
};

}  // namespace perf
}  // namespace rawrxd