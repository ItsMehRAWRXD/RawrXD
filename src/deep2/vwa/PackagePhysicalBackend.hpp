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
#include <string>

namespace Deep2 {
namespace vwa {

class PackagePhysicalBackend final : public IPhysicalBackend {
public:
    bool Open(const std::string& packagePath, std::string& error) {
        packagePath_ = packagePath;
        if (!reader_.open(packagePath, error)) return false;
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
        (void)shard;
        if (!open_) return false;
        std::string error;
        return reader_.readLogicalRange(off, n, dst, error);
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

private:
    Deep2::ReapSelf::PackageReader reader_;
    std::string packagePath_;
    bool open_ = false;
};

} // namespace vwa
} // namespace Deep2