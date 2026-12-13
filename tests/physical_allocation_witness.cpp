#include "vulkan_compute.h"

#include <cstdint>
#include <iostream>
#include <memory>
#include <vector>

namespace {
constexpr uint64_t kBudget = 2931315179ull;
constexpr size_t kProbeBytes = 1u << 20;
}

int main() {
    const auto devices = Deep2::VulkanCompute::EnumeratePhysicalDevices();
    std::cout << "PH07_DEVICE_COUNT=" << devices.size() << '\n';
    if (devices.size() < 2) {
        std::cout << "PH07_STATUS=SKIP_INSUFFICIENT_PHYSICAL_DEVICES\n";
        return 77;
    }

    std::vector<uint32_t> ordinals;
    for (uint32_t ordinal = 0; ordinal < devices.size(); ++ordinal)
        if (devices[ordinal].discrete) ordinals.push_back(ordinal);
    if (ordinals.size() < 2) {
        std::cout << "PH07_STATUS=SKIP_INSUFFICIENT_DISCRETE_DEVICES\n";
        return 77;
    }
    std::vector<std::unique_ptr<Deep2::VulkanCompute>> owners;
    std::vector<Deep2::VulkanCompute::DeviceBuf> buffers;
    uint64_t peak = 0;
    for (size_t slot = 0; slot < 2; ++slot) {
        const uint32_t ordinal = ordinals[slot];
        owners.emplace_back(std::make_unique<Deep2::VulkanCompute>(ordinal));
        auto& owner = *owners.back();
        if (!owner.Initialize()) {
            std::cerr << "PH07_INIT_FAILED ordinal=" << ordinal << '\n';
            return 1;
        }
        const auto& info = owner.physicalInfo();
        std::cout << "PH07_DEVICE ordinal=" << ordinal
                  << " name=" << info.name
                  << " device_local_bytes=" << info.deviceLocalBytes << '\n';
        auto buf = owner.AllocDeviceBuffer(kProbeBytes);
        if (!buf || buf.allocationSize == 0 || buf.id == 0) {
            std::cerr << "PH07_ALLOC_FAILED ordinal=" << ordinal << '\n';
            return 1;
        }
        peak += static_cast<uint64_t>(buf.allocationSize);
        std::cout << "PH07_ALLOCATION ordinal=" << ordinal
                  << " id=" << buf.id
                  << " requested=" << kProbeBytes
                  << " requirements=" << buf.allocationSize << '\n';
        buffers.push_back(buf);
    }

    std::cout << "PH12_PEAK_MANAGED_BYTES=" << peak << '\n';
    std::cout << "PH13_OVER_BUDGET_REJECTED=" << (peak < kBudget ? 1 : 0) << '\n';
    if (peak >= kBudget) return 1;

    for (size_t i = 0; i < buffers.size(); ++i) {
        owners[i]->FreeDeviceBuffer(buffers[i]);
        if (buffers[i]) {
            std::cerr << "PH15_FREE_FAILED ordinal=" << i << '\n';
            return 1;
        }
    }
    for (auto& owner : owners) owner->cleanup();
    std::cout << "PH15_FINAL_DEVICE_BUFFERS=0\nPH15_STATUS=PASS\n";
    return 0;
}
