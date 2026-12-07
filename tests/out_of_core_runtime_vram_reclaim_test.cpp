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
class FakeGPU final : public rawrxd::ExecutionBackend {
public:
    rawrxd::Backend type() const override { return rawrxd::Backend::GPU; }
};
int fail(const char* s) { std::cerr << "OUT_OF_CORE_VRAM_RECLAIM_FAIL=" << s << '\n'; return 1; }
}

int main() {
    using namespace rawrxd;
    auto storage = std::make_shared<MemoryStorage>(2048);
    std::vector<uint8_t> data(128);
    for (size_t i = 0; i < data.size(); ++i) data[i] = static_cast<uint8_t>(i ^ 0x5a);
    if (!storage->write(256, data.data(), data.size())) return fail("seed");

    OutOfCoreRuntime runtime(storage, 1024, 1024);
    runtime.setBackend(std::make_shared<FakeGPU>());
    TensorDescriptor d;
    d.id = 7; d.name = "gpu-demotion"; d.size = data.size();
    d.storageOffset = 256; d.hasStorageBacking = true; d.residency = Residency::RAM;
    runtime.registerTensor(d);
    if (!runtime.hasTensor(7)) return fail("register");
    if (runtime.ramUsed() != 128 || runtime.vramUsed() != 0) return fail("initial-accounting");
    if (!runtime.acquire(7, Backend::GPU).valid()) return fail("gpu-acquire");
    if (runtime.residency(7) != Residency::VRAM) return fail("gpu-tier");
    if (runtime.ramUsed() != 0 || runtime.vramUsed() != 128) return fail("gpu-accounting");
    if (!runtime.validateAccounting()) return fail("gpu-invariant");
    if (!runtime.invariantDeviceResidency()) return fail("gpu-buffer-invariant");
    if (runtime.reclaimVRAM(128) != 128) return fail("ram-demotion-bytes");
    if (!runtime.hasTensor(7) || runtime.residency(7) != Residency::RAM) return fail("ram-demotion-tier");
    if (runtime.ramUsed() != 128 || runtime.vramUsed() != 0) return fail("ram-demotion-accounting");
    if (!runtime.validateAccounting()) return fail("ram-demotion-invariant");
    std::vector<uint8_t> observed;
    if (!runtime.inspect(7, observed) || observed != data) return fail("ram-demotion-data");

    auto tightStorage = std::make_shared<MemoryStorage>(1024);
    if (!tightStorage->write(128, data.data(), data.size())) return fail("tight-seed");
    // Tensor 10 is backed at offset 512; seed it too so the spill/restore
    // round trip below compares against the bytes it was registered with.
    if (!tightStorage->write(512, data.data(), data.size())) return fail("tight-seed-second");
    OutOfCoreRuntime tight(tightStorage, 128, 256);
    tight.setBackend(std::make_shared<FakeGPU>());
    d.id = 8; d.storageOffset = 128;
    tight.registerTensor(d);
    if (!tight.acquire(8, Backend::GPU).valid()) return fail("tight-gpu-acquire-first");
    d.id = 10; d.storageOffset = 512;
    tight.registerTensor(d);
    if (!tight.acquire(10, Backend::GPU).valid()) return fail("tight-gpu-acquire-second");
    if (tight.ramUsed() != 0 || tight.vramUsed() != 256) return fail("tight-gpu-accounting");
    if (tight.reclaimVRAM(256) != 256) return fail("nvme-spill-bytes");
    if (!tight.hasTensor(8) || tight.residency(8) != Residency::RAM) return fail("first-demotion-tier");
    if (!tight.hasTensor(10) || tight.residency(10) != Residency::NVMe) return fail("second-spill-tier");
    if (tight.vramUsed() != 0 || tight.ramUsed() != 128) return fail("nvme-spill-accounting");
    if (!tight.validateAccounting() || !tight.validateBudgets()) return fail("nvme-spill-invariants");
    if (!tight.markNVMe(8)) return fail("release-demoted-ram-for-restore");
    if (!tight.restoreFromNVMe(10)) return fail("nvme-restore");
    observed.clear();
    if (!tight.inspect(10, observed) || observed != data) return fail("nvme-restore-data");

    std::cout << "OUT_OF_CORE_VRAM_RECLAIM_PASS checks=20\n";
    return 0;
}
