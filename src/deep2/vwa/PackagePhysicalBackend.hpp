// vwa/PackagePhysicalBackend.hpp — REAPSELF package-backed IPhysicalBackend.
//
// RS01 production execution substrate: exposes a compiled .reapsc package as the
// physical weight supplier for the existing Deep2 residency/execution path
// (ElasticResidencyManager Cold->Warm).  Reads are resolved on demand through
// PackageReader::readLogicalRange in the original tensor-data coordinate space,
// so no GGUF is materialized and no external model backing is required.  Bounded
// memory: one decoded block per request plus the reader's bounded cache.
#pragma once

#include "deep2/vwa/VwaPhysical.hpp"
#include "deep2/ReapSelfContainedCodec.hpp"

#include <cstdlib>
#include <cstdio>
#include <atomic>
#if defined(_MSC_VER)
#include <intrin.h>
#endif
#include <string>

namespace Deep2 {
namespace vwa {

class PackagePhysicalBackend final : public IPhysicalBackend {
public:
    bool Open(const std::string& packagePath, std::string& error) {
        open_ = false;
        packagePath_.clear();
        if (!reader_.open(packagePath, error)) return false;
        packagePath_ = packagePath;
        open_ = true;
        return true;
    }

    // Env-gated factory: RAWRXD_REAPSELF_PACKAGE.  Returns nullptr when unset so
    // the caller keeps its existing backing (no silent fallback once configured).
    static PackagePhysicalBackend* OpenFromEnv(std::string& error) {
        const char* env = std::getenv("RAWRXD_REAPSELF_PACKAGE");
        if (!env || !*env) return nullptr;
        auto* b = new PackagePhysicalBackend();
        if (!b->Open(env, error)) { delete b; return nullptr; }
        return b;
    }

    // Single logical package space: `shard` is ignored; `off` is the absolute
    // tensor-data offset.  Resolved via the bounded streaming reader.
    bool Read(uint32_t shard, uint64_t off, uint64_t n, void* dst) override {
        // A REAPSC package exposes one logical tensor-data address space.
        // Reject foreign shards instead of silently reading unrelated bytes.
        if (!open_ || shard != 0) return false;
        // BOT12-R R05/R06: one-shot runtime caller capture at the physical
        // acquisition boundary. The return address is symbolized offline
        // against the executable PDB (addr2line / llvm-symbolizer) to identify
        // the ACTUAL compiled weight resolver (no speculative source tracing).
        if (const char* st = std::getenv("RAWRXD_BOT12_STACK"); st && st[0] == '1' && st[1] == '\0') {
            static std::atomic<bool> s_once{false};
            if (!s_once.exchange(true)) {
#if defined(_MSC_VER)
                const auto caller = reinterpret_cast<std::uintptr_t>(_ReturnAddress());
#else
                const auto caller = reinterpret_cast<std::uintptr_t>(__builtin_return_address(0));
#endif
                HMODULE module = nullptr;
                if (GetModuleHandleExW(
                        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                        reinterpret_cast<LPCWSTR>(caller), &module)) {
                    const auto base = reinterpret_cast<std::uintptr_t>(module);
                    const auto rva = caller - base;
                    wchar_t path[32768]{};
                    GetModuleFileNameW(module, path, 32768);
                    std::fprintf(stderr, "[BOT12_CALLER] ret=%p base=%p rva=0x%llX off=%llu n=%llu\n",
                                 reinterpret_cast<void*>(caller), reinterpret_cast<void*>(base),
                                 (unsigned long long)rva, (unsigned long long)off, (unsigned long long)n);
                    std::fwprintf(stderr, L"[BOT12_MODULE] %ls\n", path);
                    std::fflush(stderr);
                }
            }
        }
        std::string error;
        const bool ok = reader_.readLogicalRange(off, n, dst, error);
        if (!ok && std::getenv("RAWRXD_PKG_TRACE")) {
            std::fprintf(stderr,
                         "[PKG_READ_REJECT] shard=%u off=%llu bytes=%llu error=%s "
                         "active_scratch=%llu active_transient=%llu peak_scratch=%llu "
                         "scratch_budget=%llu scratch_rejections=%llu cache_budget=%llu\n",
                         shard, (unsigned long long)off, (unsigned long long)n,
                         error.empty() ? "unspecified" : error.c_str(),
                         (unsigned long long)reader_.activeScratchBytes(),
                         (unsigned long long)reader_.activeTransientBytes(),
                         (unsigned long long)reader_.peakScratchBytes(),
                         (unsigned long long)reader_.scratchBudgetBytes(),
                         (unsigned long long)reader_.scratchRejections(),
                         (unsigned long long)reader_.cacheBudgetBytes());
            std::fflush(stderr);
        }
        return ok;
    }

    // BC03: demand-driven prefetch. Decode the blocks covering [off, off+n)
    // into the shared bounded cache ahead of demand. Single-flight and
    // budget-aware; returns the number of blocks now resident.
    uint64_t Prefetch(uint64_t off, uint64_t n) {
        if (!open_) return 0;
        return reader_.prefetchRange(off, n);
    }

    Deep2::ReapSelf::PackageReader& reader() { return reader_; }
    const Deep2::ReapSelf::PackageReader& reader() const { return reader_; }
    const std::string& packagePath() const { return packagePath_; }

    // G07: device-resident logical-range acquisition.
    // Contiguous assembly: reconstruct [off,off+n) into a single device lease.
    using AssembleFn = Deep2::ReapSelf::PackageReader::AssembleFn;
    using DeviceSpan = Deep2::ReapSelf::PackageReader::DeviceSpan;
    void setDeviceAssembler(AssembleFn fn) { deviceAssembler_ = std::move(fn); }
    bool ReadDevice(uint64_t off, uint64_t n, int& leaseOut) {
        // PDR03-B2: capture the exact silent-failure reason (no device assembler).
        static const bool trace = std::getenv("RAWRXD_PKG_TRACE") != nullptr;
        if (!open_ || !deviceAssembler_) {
            if (trace)
                std::fprintf(stderr, "[PKG_READDEV] off=%llu n=%llu lease=-1 ok=0 why=closed_or_no_device_assembler\n",
                             (unsigned long long)off, (unsigned long long)n);
            return false;
        }
        // PDR01: bounded, env-gated device-path instrumentation (one line/call).
        const bool ok = reader_.assembleRangeDevice(off, n, deviceAssembler_, leaseOut);
        if (trace)
            std::fprintf(stderr, "[PKG_READDEV] off=%llu n=%llu lease=%d ok=%d\n",
                         (unsigned long long)off, (unsigned long long)n, leaseOut, ok ? 1 : 0);
        return ok;
    }
    // Segmented: return the device spans covering [off,off+n) for span-aware
    // quantized kernels (no assembly / no duplicate VRAM allocation).
    bool ReadDeviceSpans(uint64_t off, uint64_t n, std::vector<DeviceSpan>& spans) {
        if (!open_ || !spans.empty()) return false;
        return reader_.decodeRangeToDevice(off, n, spans);
    }
    // Assemble already-decoded spans without reconstructing the logical range
    // a second time.  Callers use ReadDeviceSpans first to select the
    // segmented fast path; when a contiguous GEMV lease is required, reuse
    // those ownership-bearing spans and preserve the existing assembler's
    // fence-qualified source retention.
    bool AssembleDeviceSpans(uint64_t off, uint64_t n,
                             const std::vector<DeviceSpan>& spans,
                             int& leaseOut) {
        leaseOut = -1;
        if (!open_ || !deviceAssembler_ || spans.empty() || n == 0) return false;
        try { leaseOut = deviceAssembler_(n, off, spans); }
        catch (...) { return false; }
        return leaseOut >= 0;
    }
    // BOT12: expose native device acquisition through the universal base
    // interface (shard ignored; single logical package space).
    bool HasNativeDeviceAcquisition() const override { return open_; }
    // BOT12 DL01: assemble [off,off+n) into one contiguous device lease.
    bool ReadDevice(uint32_t shard, uint64_t off, uint64_t n, int& leaseOut) override {
        if (shard != 0) return false;
        return ReadDevice(off, n, leaseOut);
    }
    bool ReadDeviceSpans(uint32_t shard, uint64_t off, uint64_t n,
                         std::vector<IPhysicalBackend::DeviceSpan>& spans) override {
        if (shard != 0) return false;
        // Preserve caller-owned leases.  The reader's range API is
        // intentionally fail-closed for a non-empty output vector; mirror
        // that contract here instead of clearing spans and silently
        // discarding ownership from a prior acquisition.
        if (!open_ || !spans.empty()) return false;
        std::vector<DeviceSpan> internal;
        if (!reader_.decodeRangeToDevice(off, n, internal)) return false;
        // The reader returned owned leases.  Allocation/conversion failures
        // must retire them instead of leaking residency and GPU resources.
        try {
            spans.reserve(internal.size());
            for (const auto& s : internal) {
                IPhysicalBackend::DeviceSpan o;
                o.lease = s.lease;
                o.logicalOffset = s.logicalOffset;
                o.decodedBytes = s.decodedBytes;
                spans.push_back(o);
            }
        } catch (...) {
            spans.clear();  // no ownership escapes on a failed acquisition
            for (const auto& s : internal) reader_.releaseDeviceLease(s.lease);
            return false;
        }
        return true;
    }

private:
    Deep2::ReapSelf::PackageReader reader_;
    AssembleFn deviceAssembler_;
    std::string packagePath_;
    bool open_ = false;
};

} // namespace vwa
} // namespace Deep2
