// Deep2DeviceManager.hpp — topology-agnostic adapter inventory + policy
#pragma once
#include <cstdio>
#include <cstdint>

namespace Deep2 {

enum class GpuPolicy : uint32_t {
    Auto = 0,
    CpuOnly = 1,
    Single = 2,
    Multi = 3,
    UserList = 4,
    Hybrid = 5,
    DualLane = 6,
};

enum class ExecMode : uint32_t {
    CpuNative = 0,
    SingleGpu = 1,
    MultiGpuShard = 2,
    Speculative = 3,
    Hybrid = 4,
    DualSovereign = 5,
};

enum class DeviceDuty : uint32_t {
    Unused = 0,
    ComputePrimary = 1,
    ComputeSecondary = 2,
    Draft = 3,
    Display = 4,
    Excluded = 5,
};

struct DeviceIdentity {
    char name[128]{};
    char stableId[64]{};
    char instanceId[256]{};
    uint64_t dedicatedVram = 0;
    uint64_t sharedVram = 0;
    uint64_t availableVram = 0;   // free device-local VRAM now (Budget-CurrentUsage)
    bool availableVramKnown = false; // true once QueryVideoMemoryInfo succeeded
    uint64_t luid = 0;
    uint32_t vendorId = 0;
    uint32_t deviceId = 0;
    uint32_t problemCode = 0;
    int index = -1;
    unsigned score = 0;
    bool integrated = false;
    bool healthy = true;
    bool resetAttempted = false;
    bool resetOk = false;
    bool resetSkipped = false;
    bool resetRequiresElevation = false;
    bool accessDenied = false;
    DeviceDuty duty = DeviceDuty::Unused;
};

struct DevicePlan {
    unsigned detected = 0;
    unsigned opened = 0;
    int primaryIndex = -1;
    char primaryName[128]{};
    char primaryStableId[64]{};
    int openIndexes[8]{};
    unsigned openCount = 0;
    GpuPolicy policy = GpuPolicy::Auto;
    ExecMode mode = ExecMode::CpuNative;
    const char* backend = "CPU_NATIVE";
    const char* reason = "unset";
};

struct DeviceManagerSnapshot {
    DeviceIdentity devices[8]{};
    unsigned deviceCount = 0;
    DevicePlan plan{};
};

using Deep2DevicePlan = DeviceManagerSnapshot;
using Deep2AdapterInfo = DeviceIdentity;

extern "C" unsigned Deep2Device_ScoreAdapter(unsigned long long dedicated,
                                             unsigned long long shared,
                                             unsigned flags);
extern "C" int Deep2Device_PickBestIndex(const unsigned* scores,
                                         const unsigned long long* vram,
                                         unsigned count,
                                         unsigned minScore);

bool Deep2Device_Enumerate(DeviceManagerSnapshot& snap) noexcept;
void Deep2Device_RefreshPnPHealth(DeviceManagerSnapshot& snap) noexcept;
bool Deep2Device_ApplyPolicy(DeviceManagerSnapshot& snap) noexcept;
const char* Deep2Device_VulkanNeedle(const DeviceManagerSnapshot& snap) noexcept;
void Deep2Device_EmitWitnesses(FILE* f, const DeviceManagerSnapshot& snap) noexcept;

inline bool DeviceManager_Enumerate(DeviceManagerSnapshot& s) noexcept {
    return Deep2Device_Enumerate(s);
}
inline DevicePlan DeviceManager_Plan(DeviceManagerSnapshot& s) noexcept {
    Deep2Device_ApplyPolicy(s);
    return s.plan;
}
inline void DeviceManager_EmitWitnesses(FILE* f, const DeviceManagerSnapshot& s) noexcept {
    Deep2Device_EmitWitnesses(f, s);
}

} // namespace Deep2
