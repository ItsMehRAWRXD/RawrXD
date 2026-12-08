#include "deep2/OutOfCoreRuntime.hpp"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <memory>
#include <vector>

namespace {
class MemoryStorage final : public rawrxd::Storage {
public:
    explicit MemoryStorage(size_t n) : bytes(n) {}
    bool valid() const override { return true; }
    bool read(uint64_t o, void* p, size_t n) override {
        if ((!p && n) || o > bytes.size() || n > bytes.size() - static_cast<size_t>(o)) return false;
        if (n) std::copy_n(bytes.data() + static_cast<size_t>(o), n, static_cast<uint8_t*>(p));
        return true;
    }
    bool write(uint64_t o, const void* p, size_t n) override {
        if ((!p && n) || o > bytes.size() || n > bytes.size() - static_cast<size_t>(o)) return false;
        if (n) std::copy_n(static_cast<const uint8_t*>(p), n, bytes.data() + static_cast<size_t>(o));
        return true;
    }
    bool flush() override { return true; }
    uint64_t size() const override { return bytes.size(); }
    std::vector<uint8_t> bytes;
};
int fail(const char* s) { std::cerr << "OUT_OF_CORE_FAIL_CLOSED_FAIL=" << s << '\n'; return 1; }
}

int main() {
    using namespace rawrxd;
    auto storage = std::make_shared<MemoryStorage>(1024);
    std::vector<uint8_t> bytes(64, 0x3c);
    if (!storage->write(64, bytes.data(), bytes.size())) return fail("seed");
    OutOfCoreRuntime runtime(storage, 128, 128);

    TensorDescriptor d;
    d.id = 1; d.name = "pinned"; d.size = 64; d.storageOffset = 64;
    d.hasStorageBacking = true; d.residency = Residency::RAM;
    runtime.registerTensor(d);
    if (!runtime.hasTensor(1)) return fail("register");
    if (!runtime.setStorageBacking(1, 64)) return fail("valid-backing");
    if (runtime.setStorageBacking(1, 1000)) return fail("out-of-range-backing-accepted");
    if (!runtime.validateStorageRange(1)) return fail("range-invalidated");

    if (!runtime.pin(1)) return fail("pin");
    if (!runtime.isPinned(1)) return fail("pin-state");
    if (runtime.reclaimRAM(64) != 0) return fail("pinned-tensor-reclaimed");
    if (!runtime.hasTensor(1) || runtime.residency(1) != Residency::RAM) return fail("pinned-state-mutated");
    if (!runtime.unpin(1)) return fail("unpin");
    if (runtime.isPinned(1)) return fail("unpin-state");

    if (runtime.reclaimRAM(64) != 64) return fail("post-unpin-reclaim");
    if (!runtime.hasTensor(1) || runtime.residency(1) != Residency::NVMe) return fail("post-unpin-tier");
    if (!runtime.restoreFromNVMe(1)) return fail("restore");

    TensorDescriptor bad;
    bad.id = 2; bad.name = "bad-backing"; bad.size = 64;
    bad.storageOffset = 1000; bad.hasStorageBacking = true;
    runtime.registerTensor(bad);
    if (runtime.hasTensor(2)) return fail("invalid-backed-registration");
    if (!runtime.validateAccounting()) return fail("accounting");
    if (!runtime.validateBudgets()) return fail("budgets");

    if (!runtime.pin(1)) return fail("pin-before-unbacked-case");
    TensorDescriptor noBacking;
    noBacking.id = 3; noBacking.name = "unbacked"; noBacking.size = 64;
    runtime.registerTensor(noBacking);
    if (!runtime.hasTensor(3)) return fail("unbacked-register");
    if (runtime.canPersist(3)) return fail("unbacked-can-persist");
    if (runtime.canRetire(3, Residency::NVMe)) return fail("unbacked-can-retire");
    if (runtime.reclaimRAM(64) != 0) return fail("unbacked-reclaim");
    if (!runtime.hasTensor(3) || runtime.residency(3) != Residency::RAM) return fail("unbacked-state");
    if (!runtime.validateAccounting() || !runtime.validateBudgets()) return fail("final-invariants");

    std::cout << "OUT_OF_CORE_FAIL_CLOSED_PASS checks=20\n";
    return 0;
}
