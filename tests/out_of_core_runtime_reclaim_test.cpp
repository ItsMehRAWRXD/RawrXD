#include "deep2/OutOfCoreRuntime.hpp"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <memory>
#include <vector>

namespace {
class MemoryStorage final : public rawrxd::Storage {
public:
    explicit MemoryStorage(size_t size) : bytes_(size) {}
    bool valid() const override { return true; }
    bool read(uint64_t offset, void* dst, size_t size) override {
        if ((!dst && size) || offset > bytes_.size() || size > bytes_.size() - static_cast<size_t>(offset)) return false;
        if (size) std::copy_n(bytes_.data() + static_cast<size_t>(offset), size, static_cast<uint8_t*>(dst));
        return true;
    }
    bool write(uint64_t offset, const void* src, size_t size) override {
        if ((!src && size) || offset > bytes_.size() || size > bytes_.size() - static_cast<size_t>(offset)) return false;
        if (size) std::copy_n(static_cast<const uint8_t*>(src), size, bytes_.data() + static_cast<size_t>(offset));
        return true;
    }
    bool flush() override { return true; }
    uint64_t size() const override { return bytes_.size(); }
private:
    std::vector<uint8_t> bytes_;
};
int fail(const char* label) { std::cerr << "OUT_OF_CORE_RECLAIM_FAIL=" << label << '\n'; return 1; }
}

int main() {
    using namespace rawrxd;
    auto storage = std::make_shared<MemoryStorage>(4096);
    std::vector<uint8_t> initial(256);
    for (size_t i = 0; i < initial.size(); ++i) initial[i] = static_cast<uint8_t>((i * 17u) & 0xffu);
    if (!storage->write(512, initial.data(), initial.size()) || !storage->flush()) return fail("seed-storage");

    OutOfCoreRuntime runtime(storage, 1024, 1024);
    TensorDescriptor desc;
    desc.id = 41;
    desc.name = "reclaim-regression";
    desc.size = initial.size();
    desc.storageOffset = 512;
    desc.hasStorageBacking = true;
    desc.residency = Residency::RAM;
    runtime.registerTensor(desc);
    if (!runtime.hasTensor(41)) return fail("register");
    if (runtime.residency(41) != Residency::RAM) return fail("initial-ram");
    if (runtime.ramUsed() != initial.size()) return fail("initial-accounting");
    if (!runtime.validateStorageRange(41)) return fail("storage-range");
    if (!runtime.validateAccounting()) return fail("initial-invariant");

    const auto cleanFreed = runtime.reclaimRAM(initial.size());
    if (cleanFreed != initial.size()) return fail("clean-reclaim-byte-count");
    if (!runtime.hasTensor(41)) return fail("clean-reclaim-dropped-registration");
    if (runtime.residency(41) != Residency::NVMe) return fail("clean-reclaim-not-nvme");
    if (runtime.ramUsed() != 0) return fail("clean-reclaim-accounting");
    if (!runtime.validateAccounting()) return fail("clean-reclaim-invariant");
    if (!runtime.restoreFromNVMe(41)) return fail("clean-restore");
    if (runtime.residency(41) != Residency::RAM) return fail("clean-restore-tier");
    std::vector<uint8_t> observed;
    if (!runtime.inspect(41, observed) || observed != initial) return fail("clean-restore-bytes");

    std::vector<uint8_t> changed(256);
    for (size_t i = 0; i < changed.size(); ++i) changed[i] = static_cast<uint8_t>((255u - i) & 0xffu);
    if (!runtime.overwrite(41, 0, changed.data(), changed.size())) return fail("dirty-overwrite");
    if (!runtime.isDirty(41)) return fail("dirty-flag");
    const auto dirtyFreed = runtime.reclaimRAM(changed.size());
    if (dirtyFreed != changed.size()) return fail("dirty-reclaim-byte-count");
    if (!runtime.hasTensor(41)) return fail("dirty-reclaim-dropped-registration");
    if (runtime.residency(41) != Residency::NVMe) return fail("dirty-reclaim-not-nvme");
    if (runtime.isDirty(41)) return fail("dirty-reclaim-not-flushed");
    if (!runtime.validateAccounting()) return fail("dirty-reclaim-invariant");
    if (!runtime.restoreFromNVMe(41)) return fail("dirty-restore");
    observed.clear();
    if (!runtime.inspect(41, observed) || observed != changed) return fail("dirty-restore-bytes");

    // Retire the clean, storage-backed tensor 41 to NVMe first, so the only
    // RAM-resident tensor is the unbacked one: reclaim must then free nothing.
    if (!runtime.markNVMe(41)) return fail("isolate-unbacked-reclaim");
    TensorDescriptor unbacked;
    unbacked.id = 42;
    unbacked.name = "must-not-be-destroyed";
    unbacked.size = 128;
    unbacked.hasStorageBacking = false;
    runtime.registerTensor(unbacked);
    if (!runtime.hasTensor(42)) return fail("register-unbacked");
    const auto candidates = runtime.reclaimCandidates(Residency::RAM, true);
    if (std::find(candidates.begin(), candidates.end(), 42) != candidates.end()) return fail("unbacked-admitted-to-reclaim");
    if (runtime.reclaimRAM(128) != 0) return fail("unbacked-reclaimed");
    if (!runtime.hasTensor(42) || runtime.residency(42) != Residency::RAM) return fail("unbacked-state-mutated");
    if (!runtime.validateAccounting() || !runtime.validateBudgets()) return fail("final-invariants");

    std::cout << "OUT_OF_CORE_RECLAIM_REGRESSION_PASS checks=25\n";
    return 0;
}
