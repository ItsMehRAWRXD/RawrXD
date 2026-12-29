// vwa/RomPhysicalBackend.hpp — ROM-backed IPhysicalBackend supplier.
//
// Production integration seam: ElasticResidencyManager's Cold→WarmCompressed
// transfer (ExecuteNvmeToRam) reads through IPhysicalBackend::Read.  This
// adapter serves those reads from the immutable REAP-ROM backing (original GGUF
// shards on E:\rom) via ReapRomResolver's bounded 16 MiB buffer, so the existing
// residency scheduler (Beaconism: pin/prefetch/evict) becomes the sole authority
// over a demand-paged, bounded-residency weight supply.  No eager full-model
// load, no duplicate scheduler, no weights copied.
#pragma once

#include "deep2/vwa/VwaPhysical.hpp"
#include "reap/reap_rom_resolver.hpp"
#include "deep2/ReapSelfContainedCodec.hpp"

#include <cstdlib>
#include <cstdio>
#include <string>

namespace Deep2 {
namespace vwa {

class RomPhysicalBackend final : public IPhysicalBackend {
public:
    ~RomPhysicalBackend() override {
        if (selfContained_)
            std::fprintf(stderr,
                         "[REAPSELF_CACHE] path=%s requests=%llu unique_blocks=%llu repeated=%llu hits=%llu unique_decodes=%llu decoded_bytes=%llu budget_bytes=%llu\n",
                         manifestPath_.c_str(),
                         static_cast<unsigned long long>(package_.blockRequests()),
                         static_cast<unsigned long long>(package_.uniqueBlockIdentities()),
                         static_cast<unsigned long long>(package_.repeatedBlockRequests()),
                         static_cast<unsigned long long>(package_.cacheHits()),
                         static_cast<unsigned long long>(package_.uniqueDecodes()),
                         static_cast<unsigned long long>(package_.decodedBytes()),
                         static_cast<unsigned long long>(package_.cacheBudgetBytes()));
    }
    // Open the REAP-ROM manifest named by RAWRXD_REAP_ROM_MANIFEST (or `path`).
    bool Open(const std::string& path, std::string& error) {
        manifestPath_ = path;
        if (!resolver_.open(path, error)) return false;
        open_ = true;
        return true;
    }

    // Env-gated factory: returns nullptr when ROM mode is not configured, so the
    // caller keeps its existing backing (no silent fallback once configured).
    static RomPhysicalBackend* OpenFromEnv(std::string& error) {
        const char* package = std::getenv("RAWRXD_REAPSELF_PACKAGE");
        if (package && *package) {
            auto* b = new RomPhysicalBackend();
            if (!b->package_.open(package, error)) { delete b; return nullptr; }
            b->selfContained_ = true;
            b->manifestPath_ = package;
            b->open_ = true;
            return b;
        }
        const char* env = std::getenv("RAWRXD_REAP_ROM_MANIFEST");
        if (!env || !*env) return nullptr;
        auto* b = new RomPhysicalBackend();
        if (!b->Open(env, error)) { delete b; return nullptr; }
        return b;
    }

    bool Read(uint32_t shard, uint64_t off, uint64_t n, void* dst) override {
        if (!open_) return false;
        std::string error;
        if (selfContained_)
            return package_.readLogicalRange(off, n, dst, error);
        return resolver_.readShard(shard, off, n, dst, error);
    }

    const reap::ReapRomResolver& resolver() const { return resolver_; }
    reap::ReapRomResolver& resolver() { return resolver_; }
    Deep2::ReapSelf::PackageReader& package() { return package_; }
    const Deep2::ReapSelf::PackageReader& package() const { return package_; }
    bool isSelfContained() const noexcept { return selfContained_; }
    const std::string& manifestPath() const { return manifestPath_; }

private:
    reap::ReapRomResolver resolver_;
    Deep2::ReapSelf::PackageReader package_;
    std::string manifestPath_;
    bool open_ = false;
    bool selfContained_ = false;
};

} // namespace vwa
} // namespace Deep2
