#include "EntropyTicketIdentity.hpp"
// ============================================================================
// vulkan_compute.cpp — Batch 9 real Vulkan device/runtime implementation
// ============================================================================
#include "vulkan_compute.h"
#include "QuantKernelRegistry.hpp"
#include "generic_vulkan_matmul.hpp"
#include "quant_dot_dispatch.hpp"
#include "ReapSubmissionCompletion.hpp"
#include "ReapTransferPreflight.hpp"
#include "ReapRingOwnership.hpp"
#include "ReapMlaGeometry.hpp"
#include "deep2_sha256.hpp"
#include "core/log_toggle.hpp"
#include "../telemetry/RawrxdPerfV1.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cfloat>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <mutex>
#include <thread>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace Deep2 {
namespace {

std::recursive_mutex g_gpuSubmitGate;
std::atomic<uint64_t> g_gpuSubmitSequence{0};
std::atomic<uint32_t> g_gpuInFlight{0};

RawrXD::Reap::ReapMemoryBudget& PhysicalAllocationBudget() {
    static RawrXD::Reap::ReapMemoryBudget budget([] {
        const char* value = std::getenv("RAWRXD_PHYSICAL_BUDGET_BYTES");
        if (!value || !*value) return uint64_t{0};
        char* end = nullptr;
        const unsigned long long parsed = std::strtoull(value, &end, 10);
        return (end && *end == '\0') ? static_cast<uint64_t>(parsed) : uint64_t{0};
    }());
    return budget;
}

// P0-A: RAII allocation reservation. Reserves `n` bytes against the strict
// physical budget on construction and releases them on scope exit (rollback on
// failure, or after the bytes are committed to a committed category on success).
// Never counts the same allocation twice: the reservation is released as the
// commit (weightCacheBytes_ += n) takes effect before the guard destructs.
struct AllocReservation {
    std::atomic<size_t>& counter;
    size_t n;
    AllocReservation(std::atomic<size_t>& c, size_t bytes) noexcept
        : counter(c), n(bytes) {
        counter.fetch_add(n, std::memory_order_relaxed);
    }
    ~AllocReservation() { counter.fetch_sub(n, std::memory_order_relaxed); }
    // Release the reservation without a rollback (used at the commit point so the
    // bytes are counted once, under the authoritative apiMu_ lock, with no
    // transient A+W double count observable to admission).
    void release() noexcept {
        counter.fetch_sub(n, std::memory_order_relaxed);
        n = 0;
    }
    AllocReservation(const AllocReservation&) = delete;
    AllocReservation& operator=(const AllocReservation&) = delete;
};

bool GlobalGpuSerialEnabled() {
    const char* v = std::getenv("GLOBAL_GPU_SERIAL");
    return v && v[0] == '1' && v[1] == '\0';
}

constexpr uint32_t OP_PROBE    = 0;
constexpr uint32_t OP_GEMV_F32 = 1;
constexpr uint32_t OP_RMSNORM  = 2;
constexpr uint32_t OP_RESIDUAL = 3;
constexpr uint32_t OP_SWIGLU   = 4;
constexpr uint32_t OP_ROPE     = 5;
constexpr uint32_t OP_ATTN     = 6;
constexpr uint32_t OP_MLA_ATTN = 7;
constexpr uint32_t OP_GPTOSS_GLU = 8;
constexpr uint32_t OP_RELU2 = 9;
constexpr uint32_t OP_SILU = 10;
constexpr uint32_t OP_SCALED_ADD = 11;

bool mulOverflow(size_t a, size_t b, size_t& out) {
    if (a != 0 && b > std::numeric_limits<size_t>::max() / a) return true;
    out = a * b;
    return false;
}

uint64_t quantWeightKey(const void* p, size_t bytes, int type) {
    uint64_t x = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(p));
    x ^= static_cast<uint64_t>(bytes) * 0x9E3779B185EBCA87ull;
    x ^= static_cast<uint64_t>(static_cast<uint32_t>(type)) << 32;
    x ^= x >> 33; x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33; x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return x;
}

bool finiteVector(const std::vector<float>& v) {
    for (float x : v) if (!std::isfinite(x)) return false;
    return true;
}

uint64_t hostDomainToNs(VkTimeDomainEXT domain, uint64_t raw) {
#ifdef _WIN32
    if (domain == VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_EXT) {
        LARGE_INTEGER f{};
        if (!QueryPerformanceFrequency(&f) || f.QuadPart <= 0) return 0;
        long double ns = static_cast<long double>(raw) * 1000000000.0L /
                         static_cast<long double>(f.QuadPart);
        return static_cast<uint64_t>(ns);
    }
#endif
    // CLOCK_MONOTONIC(_RAW)_EXT timestamps are nanoseconds.
    return raw;
}

} // namespace

VulkanCompute::VulkanCompute(uint32_t physicalOrdinal)
    : requestedOrdinal_(physicalOrdinal) {}

VulkanCompute::~VulkanCompute() {
    cleanup();
}

uint64_t VulkanCompute::nowNs() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
}

bool VulkanCompute::ResolvePhysicalOrdinalByLuid(uint64_t luid, uint32_t& ordinalOut) {
    const std::vector<VulkanPhysicalInfo> devs = EnumeratePhysicalDevices();
    for (const auto& d : devs)
        if (d.luidValid && d.luid == luid) { ordinalOut = d.ordinal; return true; }
    return false;
}

std::vector<VulkanPhysicalInfo> VulkanCompute::EnumeratePhysicalDevices() {
    std::vector<VulkanPhysicalInfo> out;

    VkApplicationInfo app{};
    app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app.pApplicationName = "RawrXD Deep2 Batch9";
    app.apiVersion = VK_API_VERSION_1_2;

    VkInstanceCreateInfo ci{};
    ci.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ci.pApplicationInfo = &app;

    VkInstance inst = VK_NULL_HANDLE;
    if (vkCreateInstance(&ci, nullptr, &inst) != VK_SUCCESS) return out;

    uint32_t n = 0;
    if (vkEnumeratePhysicalDevices(inst, &n, nullptr) != VK_SUCCESS || n == 0) {
        vkDestroyInstance(inst, nullptr);
        return out;
    }

    std::vector<VkPhysicalDevice> devs(n);
    if (vkEnumeratePhysicalDevices(inst, &n, devs.data()) != VK_SUCCESS) {
        vkDestroyInstance(inst, nullptr);
        return out;
    }

    for (uint32_t i = 0; i < n; ++i) {
        VkPhysicalDeviceProperties p{};
        VkPhysicalDeviceMemoryProperties mp{};
        vkGetPhysicalDeviceProperties(devs[i], &p);
        vkGetPhysicalDeviceMemoryProperties(devs[i], &mp);

        VkPhysicalDeviceIDProperties idp{
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ID_PROPERTIES
        };
        VkPhysicalDeviceProperties2 p2{
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2
        };
        p2.pNext = &idp;
        vkGetPhysicalDeviceProperties2(devs[i], &p2);

        // Deduplicate by deviceUUID — skip D3D12 aliases of same physical GPU
        bool dup = false;
        for (const auto& existing : out) {
            if (std::memcmp(existing.deviceUUID, idp.deviceUUID,
                            VK_UUID_SIZE) == 0) {
                dup = true;
                break;
            }
        }
        if (dup) continue;

        // Fallback dedup by (vendorId, deviceId) for D3D12 wrappers with different UUIDs
        bool dupFallback = false;
        for (const auto& existing : out) {
            if (existing.vendorId == p.vendorID && existing.deviceId == p.deviceID) {
                dupFallback = true;
                break;
            }
        }
        if (dupFallback) {
            std::fprintf(stderr,
                "VK_PHYS_DEDUP ordinal=%u name=%s vendor=0x%04X device=0x%04X reason=FALLBACK_DEDUP\n",
                i, p.deviceName, p.vendorID, p.deviceID);
            continue;
        }

        uint32_t qn = 0;
        vkGetPhysicalDeviceQueueFamilyProperties(devs[i], &qn, nullptr);
        std::vector<VkQueueFamilyProperties> q(qn);
        vkGetPhysicalDeviceQueueFamilyProperties(devs[i], &qn, q.data());

        bool compute = false;
        for (const auto& f : q)
            if (f.queueCount && (f.queueFlags & VK_QUEUE_COMPUTE_BIT)) {
                compute = true;
                break;
            }

        uint64_t local = 0;
        for (uint32_t h = 0; h < mp.memoryHeapCount; ++h)
            if (mp.memoryHeaps[h].flags & VK_MEMORY_HEAP_DEVICE_LOCAL_BIT)
                local += mp.memoryHeaps[h].size;

        VulkanPhysicalInfo d{};
        d.ordinal = static_cast<uint32_t>(out.size());
        d.vendorId = p.vendorID;
        d.deviceId = p.deviceID;
        d.apiVersion = p.apiVersion;
        d.deviceLocalBytes = local;
        d.discrete = p.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU;
        d.compute = compute;
        d.name = p.deviceName;
        std::memcpy(d.deviceUUID, idp.deviceUUID, VK_UUID_SIZE);
        // Preserve the full 8-byte LUID for exact DXGI<->Vulkan identity.
        std::memcpy(&d.luid, idp.deviceLUID, sizeof(d.luid));
        d.luidValid = idp.deviceLUIDValid != 0;
        std::fprintf(stderr,
            "VK_PHYS ordinal=%u name=%s vendor=0x%04X device=0x%04X type=%u "
            "discrete=%d compute=%d localGB=%.2f luid=%016llX luid_valid=%d\n",
            d.ordinal, d.name.c_str(), d.vendorId, d.deviceId,
            (unsigned)p.deviceType,
            d.discrete ? 1 : 0, d.compute ? 1 : 0,
            (double)local / (1024.0 * 1024.0 * 1024.0),
            (unsigned long long)d.luid, d.luidValid ? 1 : 0);
        out.push_back(std::move(d));
    }

    vkDestroyInstance(inst, nullptr);
    return out;
}

size_t VulkanCompute::ForwardArenaReserveBytes(
    uint32_t hidden, uint32_t intermediate,
    uint32_t, uint32_t kvHeads, uint32_t headDim,
    uint32_t maxSeq, uint32_t layers, uint32_t kvLayers)
{
    const uint64_t H = hidden;
    const uint64_t I = intermediate;
    const uint64_t kv = static_cast<uint64_t>(kvHeads) * headDim;
    const uint64_t seqCap = std::min<uint64_t>(maxSeq ? maxSeq : 1, 4096);
    const uint64_t kvCount = kvLayers ? kvLayers : layers;
    uint64_t floats =
        H * 8ull + I * 3ull + kv * 2ull +
        kvCount * seqCap * kv * 2ull;
    if (floats > std::numeric_limits<size_t>::max() / sizeof(float))
        return std::numeric_limits<size_t>::max();
    return static_cast<size_t>(floats * sizeof(float));
}

size_t VulkanCompute::ForwardArenaReserveBytes(int) {
    return 0;
}

bool VulkanCompute::createInstance() {
    VkApplicationInfo app{};
    app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app.pApplicationName = "RawrXD Deep2";
    app.applicationVersion = VK_MAKE_VERSION(9,0,0);
    app.pEngineName = "Deep2 Sovereign";
    app.engineVersion = VK_MAKE_VERSION(9,0,0);
    app.apiVersion = VK_API_VERSION_1_2;

    VkInstanceCreateInfo ci{};
    ci.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ci.pApplicationInfo = &app;
    return vkCreateInstance(&ci, nullptr, &instance_) == VK_SUCCESS;
}

bool VulkanCompute::selectPhysical() {
    uint32_t n = 0;
    if (vkEnumeratePhysicalDevices(instance_, &n, nullptr) != VK_SUCCESS ||
        n == 0) return false;

    std::vector<VkPhysicalDevice> rawDevs(n);
    if (vkEnumeratePhysicalDevices(instance_, &n, rawDevs.data()) != VK_SUCCESS)
        return false;

    // Deduplicate by deviceUUID — match EnumeratePhysicalDevices() ordering
    std::vector<VkPhysicalDevice> devs;
    devs.reserve(n);
    for (uint32_t i = 0; i < n; ++i) {
        VkPhysicalDeviceProperties p{};
        vkGetPhysicalDeviceProperties(rawDevs[i], &p);
        VkPhysicalDeviceIDProperties idp{
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ID_PROPERTIES
        };
        VkPhysicalDeviceProperties2 p2{
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2
        };
        p2.pNext = &idp;
        vkGetPhysicalDeviceProperties2(rawDevs[i], &p2);
        bool dup = false;
        for (auto existingVk : devs) {
            VkPhysicalDeviceIDProperties existingId{
                VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ID_PROPERTIES
            };
            VkPhysicalDeviceProperties2 existingP2{
                VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2
            };
            existingP2.pNext = &existingId;
            vkGetPhysicalDeviceProperties2(existingVk, &existingP2);
            if (std::memcmp(existingId.deviceUUID, idp.deviceUUID,
                            VK_UUID_SIZE) == 0) {
                dup = true;
                break;
            }
        }
        if (dup) continue;
        // Fallback dedup by (vendorId, deviceId) to align with EnumeratePhysicalDevices()
        for (auto existingVk : devs) {
            VkPhysicalDeviceProperties existingP{};
            vkGetPhysicalDeviceProperties(existingVk, &existingP);
            if (existingP.vendorID == p.vendorID && existingP.deviceID == p.deviceID) {
                dup = true;
                break;
            }
        }
        if (!dup) devs.push_back(rawDevs[i]);
    }
    if (requestedOrdinal_ >= devs.size()) return false;
    physical_ = devs[requestedOrdinal_];

    VkPhysicalDeviceProperties p{};
    VkPhysicalDeviceMemoryProperties mp{};
    vkGetPhysicalDeviceProperties(physical_, &p);
    vkGetPhysicalDeviceMemoryProperties(physical_, &mp);

    info_.ordinal = requestedOrdinal_;
    info_.vendorId = p.vendorID;
    info_.deviceId = p.deviceID;
    info_.apiVersion = p.apiVersion;
    info_.name = p.deviceName;
    info_.discrete = p.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU;
    timestampPeriodNs_ = p.limits.timestampPeriod;

    for (uint32_t h = 0; h < mp.memoryHeapCount; ++h)
        if (mp.memoryHeaps[h].flags & VK_MEMORY_HEAP_DEVICE_LOCAL_BIT)
            info_.deviceLocalBytes += mp.memoryHeaps[h].size;

    uint32_t qn = 0;
    vkGetPhysicalDeviceQueueFamilyProperties(physical_, &qn, nullptr);
    std::vector<VkQueueFamilyProperties> q(qn);
    vkGetPhysicalDeviceQueueFamilyProperties(physical_, &qn, q.data());

    int best = -1;
    for (uint32_t i = 0; i < qn; ++i) {
        if (!q[i].queueCount || !(q[i].queueFlags & VK_QUEUE_COMPUTE_BIT)) continue;
        if ((q[i].queueFlags & VK_QUEUE_GRAPHICS_BIT) == 0) {
            best = static_cast<int>(i);
            break;
        }
        if (best < 0) best = static_cast<int>(i);
    }
    if (best < 0) return false;

    queueFamily_ = static_cast<uint32_t>(best);
    timestampValidBits_ = q[queueFamily_].timestampValidBits;
    info_.compute = true;
    return true;
}

bool VulkanCompute::createDevice() {
    uint32_t extCount = 0;
    vkEnumerateDeviceExtensionProperties(physical_, nullptr, &extCount, nullptr);
    std::vector<VkExtensionProperties> ext(extCount);
    if (extCount)
        vkEnumerateDeviceExtensionProperties(physical_, nullptr, &extCount, ext.data());

    bool haveCalibrated = false;
    bool haveMemoryBudget = false;
    bool haveExternalMemoryHost = false;
    for (const auto& e : ext) {
        if (std::strcmp(e.extensionName,
                        VK_EXT_CALIBRATED_TIMESTAMPS_EXTENSION_NAME) == 0)
            haveCalibrated = true;
        if (std::strcmp(e.extensionName,
                        VK_EXT_MEMORY_BUDGET_EXTENSION_NAME) == 0)
            haveMemoryBudget = true;
        if (std::strcmp(e.extensionName,
                        VK_EXT_EXTERNAL_MEMORY_HOST_EXTENSION_NAME) == 0)
            haveExternalMemoryHost = true;
    }

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qi{};
    qi.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
    qi.queueFamilyIndex = queueFamily_;
    qi.queueCount = 1;
    qi.pQueuePriorities = &prio;

    std::vector<const char*> enabled;
    if (haveCalibrated)
        enabled.push_back(VK_EXT_CALIBRATED_TIMESTAMPS_EXTENSION_NAME);
    if (haveMemoryBudget)
        enabled.push_back(VK_EXT_MEMORY_BUDGET_EXTENSION_NAME);
    if (haveExternalMemoryHost)
        enabled.push_back(VK_EXT_EXTERNAL_MEMORY_HOST_EXTENSION_NAME);

    VkDeviceCreateInfo di{};
    di.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
    di.queueCreateInfoCount = 1;
    di.pQueueCreateInfos = &qi;
    di.enabledExtensionCount = static_cast<uint32_t>(enabled.size());
    di.ppEnabledExtensionNames = enabled.empty() ? nullptr : enabled.data();

    VkResult vr = vkCreateDevice(physical_, &di, nullptr, &device_);
    if (vr != VK_SUCCESS) {
        std::fprintf(stderr,
            "BATCH9_VK_CREATE_DEVICE_FAIL ordinal=%u vk_result=%d name=%s\n",
            requestedOrdinal_, static_cast<int>(vr), info_.name.c_str());
        return false;
    }

    vkGetDeviceQueue(device_, queueFamily_, 0, &queue_);
    memoryBudgetAvailable_ = haveMemoryBudget;

    if (haveCalibrated) {
        fpGetCalibrated_ = reinterpret_cast<PFN_vkGetCalibratedTimestampsEXT>(
            vkGetDeviceProcAddr(device_, "vkGetCalibratedTimestampsEXT"));

        auto fpDomains =
            reinterpret_cast<PFN_vkGetPhysicalDeviceCalibrateableTimeDomainsEXT>(
                vkGetInstanceProcAddr(
                    instance_, "vkGetPhysicalDeviceCalibrateableTimeDomainsEXT"));

        if (fpGetCalibrated_ && fpDomains) {
            uint32_t count = 0;
            if (fpDomains(physical_, &count, nullptr) == VK_SUCCESS && count) {
                std::vector<VkTimeDomainEXT> domains(count);
                if (fpDomains(physical_, &count, domains.data()) == VK_SUCCESS) {
#ifdef _WIN32
                    auto want = VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_EXT;
#else
                    auto want = VK_TIME_DOMAIN_CLOCK_MONOTONIC_EXT;
#endif
                    if (std::find(domains.begin(), domains.end(), want) != domains.end()) {
                        hostTimeDomain_ = want;
                        calibratedAvailable_ = timestampValidBits_ != 0;
                    }
                }
            }
        }
    }

    return true;
}

VulkanCompute::SharedHostImportResult
VulkanCompute::TestSharedHostImport(size_t testBytes) const {
    SharedHostImportResult r{};
    if (!device_) return r;

    const size_t allocSize = testBytes > 0 ? testBytes : 4096;
    const size_t alignedSize = (allocSize + 4095ULL) & ~4095ULL;

    // Use VirtualAlloc for guaranteed page-aligned allocation (≥64 KiB alignment).
    void* hostPtr = VirtualAlloc(nullptr, alignedSize,
                                 MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!hostPtr) return r;

    auto fpGetMemProps = reinterpret_cast<PFN_vkGetMemoryHostPointerPropertiesEXT>(
        vkGetDeviceProcAddr(device_, "vkGetMemoryHostPointerPropertiesEXT"));
    if (!fpGetMemProps) {
        VirtualFree(hostPtr, 0, MEM_RELEASE);
        return r;
    }

    VkMemoryHostPointerPropertiesEXT props{};
    props.sType = VK_STRUCTURE_TYPE_MEMORY_HOST_POINTER_PROPERTIES_EXT;
    VkResult qr = fpGetMemProps(device_, VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT,
                                  hostPtr, &props);
    r.hostPointerQueryResult = static_cast<int32_t>(qr);
    if (qr != VK_SUCCESS) {
        VirtualFree(hostPtr, 0, MEM_RELEASE);
        return r;
    }
    r.memoryTypeBits = props.memoryTypeBits;

    VkPhysicalDeviceMemoryProperties mp{};
    vkGetPhysicalDeviceMemoryProperties(physical_, &mp);

    uint32_t memType = UINT32_MAX;
    for (uint32_t i = 0; i < mp.memoryTypeCount; ++i) {
        if ((props.memoryTypeBits & (1u << i)) &&
            (mp.memoryTypes[i].propertyFlags & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT)) {
            memType = i;
            break;
        }
    }
    if (memType == UINT32_MAX) {
        for (uint32_t i = 0; i < mp.memoryTypeCount; ++i) {
            if (props.memoryTypeBits & (1u << i)) {
                memType = i;
                break;
            }
        }
    }
    if (memType == UINT32_MAX) {
        VirtualFree(hostPtr, 0, MEM_RELEASE);
        r.importMemoryResult = static_cast<int32_t>(VK_ERROR_INCOMPATIBLE_DRIVER);
        return r;
    }

    VkImportMemoryHostPointerInfoEXT importInfo{};
    importInfo.sType = VK_STRUCTURE_TYPE_IMPORT_MEMORY_HOST_POINTER_INFO_EXT;
    importInfo.handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT;
    importInfo.pHostPointer = hostPtr;

    VkMemoryAllocateInfo ai{};
    ai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    ai.allocationSize = alignedSize;
    ai.memoryTypeIndex = memType;
    ai.pNext = &importInfo;

    VkDeviceMemory importedMemory = VK_NULL_HANDLE;
    VkResult ar = vkAllocateMemory(device_, &ai, nullptr, &importedMemory);
    r.importMemoryResult = static_cast<int32_t>(ar);
    if (ar != VK_SUCCESS) {
        VirtualFree(hostPtr, 0, MEM_RELEASE);
        return r;
    }

    VkBufferCreateInfo bi{};
    bi.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
    bi.size = alignedSize;
    bi.usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT;
    bi.sharingMode = VK_SHARING_MODE_EXCLUSIVE;

    VkBuffer buffer = VK_NULL_HANDLE;
    VkResult br = vkCreateBuffer(device_, &bi, nullptr, &buffer);
    if (br != VK_SUCCESS) {
        vkFreeMemory(device_, importedMemory, nullptr);
        VirtualFree(hostPtr, 0, MEM_RELEASE);
        r.bindResult = static_cast<int32_t>(br);
        return r;
    }

    VkResult bindR = vkBindBufferMemory(device_, buffer, importedMemory, 0);
    r.bindResult = static_cast<int32_t>(bindR);

    vkDestroyBuffer(device_, buffer, nullptr);
    vkFreeMemory(device_, importedMemory, nullptr);
    VirtualFree(hostPtr, 0, MEM_RELEASE);
    return r;
}

bool VulkanCompute::createCommandPool() {
    VkCommandPoolCreateInfo ci{};
    ci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
    ci.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT |
               VK_COMMAND_POOL_CREATE_TRANSIENT_BIT;
    ci.queueFamilyIndex = queueFamily_;
    return vkCreateCommandPool(device_, &ci, nullptr, &commandPool_) == VK_SUCCESS;
}

bool VulkanCompute::createDescriptorSystems() {
    VkDescriptorPoolSize ps{};
    ps.type = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
    ps.descriptorCount = 524288;

    VkDescriptorPoolCreateInfo pi{};
    pi.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO;
    pi.flags = VK_DESCRIPTOR_POOL_CREATE_FREE_DESCRIPTOR_SET_BIT;
    pi.maxSets = 131072;
    pi.poolSizeCount = 1;
    pi.pPoolSizes = &ps;
    if (vkCreateDescriptorPool(device_, &pi, nullptr, &descriptorPool_) != VK_SUCCESS)
        return false;

    VkDescriptorSetLayoutBinding ops[4]{};
    for (uint32_t i = 0; i < 4; ++i) {
        ops[i].binding = i;
        ops[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        ops[i].descriptorCount = 1;
        ops[i].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    }
    VkDescriptorSetLayoutCreateInfo oi{};
    oi.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    oi.bindingCount = 4;
    oi.pBindings = ops;
    if (vkCreateDescriptorSetLayout(device_, &oi, nullptr, &opsSetLayout_) != VK_SUCCESS)
        return false;

    VkDescriptorSetLayoutBinding qb[3]{};
    for (uint32_t i = 0; i < 3; ++i) {
        qb[i].binding = i;
        qb[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        qb[i].descriptorCount = 1;
        qb[i].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    }
    VkDescriptorSetLayoutCreateInfo qi{};
    qi.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    qi.bindingCount = 3;
    qi.pBindings = qb;
    if (vkCreateDescriptorSetLayout(device_, &qi, nullptr, &qSetLayout_) != VK_SUCCESS)
        return false;

    // D03-F F05-B: dedicated 6-binding numerical-summary argmax layout. Private
    // to the summary pipeline; never modifies qSetLayout_ or the ops contract.
    VkDescriptorSetLayoutBinding asb[6]{};
    for (uint32_t i = 0; i < 6; ++i) {
        asb[i].binding = i;
        asb[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        asb[i].descriptorCount = 1;
        asb[i].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    }
    VkDescriptorSetLayoutCreateInfo asi{};
    asi.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    asi.bindingCount = 6;
    asi.pBindings = asb;
    if (vkCreateDescriptorSetLayout(device_, &asi, nullptr, &argmaxSummarySetLayout_) != VK_SUCCESS)
        return false;
    VkDescriptorPoolSize aps{};
    aps.type = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
    aps.descriptorCount = 6 * 64; // up to 64 outstanding summary dispatches
    VkDescriptorPoolCreateInfo api{};
    api.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO;
    api.flags = VK_DESCRIPTOR_POOL_CREATE_FREE_DESCRIPTOR_SET_BIT;
    api.maxSets = 64;
    api.poolSizeCount = 1;
    api.pPoolSizes = &aps;
    if (vkCreateDescriptorPool(device_, &api, nullptr, &argmaxSummaryDescriptorPool_) != VK_SUCCESS)
        return false;

    // Qwen GDN uses seven read-only operands, one persistent read/write state
    // buffer, and one output buffer. Keep this layout distinct from the
    // four-buffer scalar-op layout so shader binding mistakes fail at pipeline
    // creation rather than silently corrupting another operator.
    VkDescriptorSetLayoutBinding gd[9]{};
    for (uint32_t i = 0; i < 9; ++i) {
        gd[i].binding = i;
        gd[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        gd[i].descriptorCount = 1;
        gd[i].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    }
    VkDescriptorSetLayoutCreateInfo gi{};
    gi.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    gi.bindingCount = 9;
    gi.pBindings = gd;
    return vkCreateDescriptorSetLayout(device_, &gi, nullptr, &gdnSetLayout_) == VK_SUCCESS;
}

bool VulkanCompute::createCspdReduceSetLayout() {
    VkDescriptorSetLayoutBinding rb[2] = {};
    for (uint32_t i = 0; i < 2; ++i) {
        rb[i].binding = i;
        rb[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        rb[i].descriptorCount = 1;
        rb[i].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    }
    VkDescriptorSetLayoutCreateInfo ri{};
    ri.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    ri.bindingCount = 2;
    ri.pBindings = rb;
    return vkCreateDescriptorSetLayout(device_, &ri, nullptr, &cspdReduceSetLayout_) == VK_SUCCESS;
}

std::string VulkanCompute::shaderPath(const char* file) const {
    std::vector<std::filesystem::path> dirs;
    if (const char* env = std::getenv("RAWRXD_DEEP2_SHADER_DIR"))
        dirs.emplace_back(env);
#ifdef DEEP2_SHADER_DIR
    dirs.emplace_back(DEEP2_SHADER_DIR);
#endif
    dirs.emplace_back(std::filesystem::path(__FILE__).parent_path() / "shaders");
    dirs.emplace_back("src/deep2/shaders");
    dirs.emplace_back("~dev/rawrxd/src/deep2/shaders");
    dirs.emplace_back("shaders");
    dirs.emplace_back("shaders/deep2");

    for (const auto& d : dirs) {
        auto p = d / file;
        std::error_code ec;
        if (std::filesystem::exists(p, ec))
            return p.string();
    }
    return {};
}

bool VulkanCompute::createPipelineFromFile(
    const std::string& file, VkDescriptorSetLayout layout,
    uint32_t pushBytes, VkPipelineLayout& pipelineLayout,
    VkPipeline& pipeline, std::string* sha256Out)
{
    std::ifstream f(file, std::ios::binary | std::ios::ate);
    if (!f) return false;
    std::streamsize sz = f.tellg();
    std::fprintf(stderr, "[SHADER_ID] path=%s bytes=%lld\n", file.c_str(), (long long)sz);
    if (sz <= 0 || (sz % 4) != 0) return false;
    f.seekg(0, std::ios::beg);

    std::vector<uint32_t> code(static_cast<size_t>(sz) / 4);
    if (!f.read(reinterpret_cast<char*>(code.data()), sz)) return false;

    // PC125-B: record the SHA-256 of the EXACT byte buffer supplied to
    // vkCreateShaderModule (not a re-read of the file), so the receipt is
    // attributable to the loaded binary.
    if (sha256Out) {
        *sha256Out = deep2::hex32(
            deep2::sha256_bytes(code.data(), static_cast<size_t>(sz)));
    }

    VkShaderModuleCreateInfo sm{};
    sm.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
    sm.codeSize = static_cast<size_t>(sz);
    sm.pCode = code.data();
    VkShaderModule module = VK_NULL_HANDLE;
    const VkResult rSM = vkCreateShaderModule(device_, &sm, nullptr, &module);
    if (rSM != VK_SUCCESS) {
        std::fprintf(stderr, "[PIPELINE] %s vkCreateShaderModule=%d\n",
                     file.c_str(), (int)rSM);
        return false;
    }

    VkPushConstantRange pcr{};
    pcr.stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    pcr.offset = 0;
    pcr.size = pushBytes;

    VkPipelineLayoutCreateInfo li{};
    li.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
    li.setLayoutCount = 1;
    li.pSetLayouts = &layout;
    li.pushConstantRangeCount = pushBytes ? 1u : 0u;
    li.pPushConstantRanges = pushBytes ? &pcr : nullptr;

    const VkResult rPL = vkCreatePipelineLayout(device_, &li, nullptr, &pipelineLayout);
    bool ok = (rPL == VK_SUCCESS);
    if (!ok)
        std::fprintf(stderr,
            "[PIPELINE] %s vkCreatePipelineLayout=%d setLayout=%p\n",
            file.c_str(), (int)rPL, (void*)layout);
    if (ok) {
        VkPipelineShaderStageCreateInfo stage{};
        stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        stage.stage = VK_SHADER_STAGE_COMPUTE_BIT;
        stage.module = module;
        stage.pName = "main";

        VkComputePipelineCreateInfo ci{};
        ci.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
        ci.stage = stage;
        ci.layout = pipelineLayout;
        const VkResult rCP = vkCreateComputePipelines(
                 device_, VK_NULL_HANDLE, 1, &ci, nullptr, &pipeline);
        ok = (rCP == VK_SUCCESS);
        if (!ok)
            std::fprintf(stderr, "[PIPELINE] %s vkCreateComputePipelines=%d\n",
                         file.c_str(), (int)rCP);
    }
    vkDestroyShaderModule(device_, module, nullptr);
    return ok;
}

bool VulkanCompute::createPipelines() {
    const std::string ops = shaderPath("deep2_ops.spv");
    const std::string q = shaderPath("deep2_qgemv.spv");
    const std::string qb = shaderPath("deep2_qgemv_batch.spv");
    const std::string q4r = shaderPath("deep2_qgemv_batch4row.spv");
    const std::string qt4 = shaderPath("deep2_qgemv_tiled4x.spv");
    const std::string q8r = shaderPath("deep2_qgemv_batch8row.spv");
    const std::string qn = shaderPath("deep2_qgemv_nvfp4.spv");
    const std::string am = shaderPath("deep2_argmax.spv");
    const std::string so = shaderPath("deep2_spec_ops.spv");
    const std::string sa = shaderPath("deep2_spec_attn.spv");
    const std::string ac = shaderPath("deep2_spec_accept.spv");
    const std::string gd = shaderPath("deep2_qwen4exp_gdn.spv");
    const std::string pp = shaderPath("deep2_b33_splitkv_partial.spv");
    const std::string rr = shaderPath("deep2_b34_splitkv_reduce.spv");

    std::fprintf(stderr,
        "[SHADER_PATH] ops=%s q=%s qb=%s q4r=%s qt4=%s q8r=%s qn=%s am=%s so=%s sa=%s ac=%s gd=%s\n",
        ops.empty()?"NOTFOUND":ops.c_str(),
        q.empty()?"NOTFOUND":q.c_str(),
        qb.empty()?"NOTFOUND":qb.c_str(),
        q4r.empty()?"NOTFOUND":q4r.c_str(),
        qt4.empty()?"NOTFOUND":qt4.c_str(),
        q8r.empty()?"NOTFOUND":q8r.c_str(),
        qn.empty()?"NOTFOUND":qn.c_str(),
        am.empty()?"NOTFOUND":am.c_str(),
        so.empty()?"NOTFOUND":so.c_str(),
        sa.empty()?"NOTFOUND":sa.c_str(),
        ac.empty()?"NOTFOUND":ac.c_str(),
        gd.empty()?"NOTFOUND":gd.c_str());
    std::fflush(stderr);

    bool okOps=false, okQ=false, okQb=false, okQ4r=false, okQ8r=false, okQn=false;
    if (!ops.empty())
        okOps=createPipelineFromFile(
            ops, opsSetLayout_, sizeof(OpsPush), opsPipelineLayout_, opsPipeline_);
    if (!q.empty())
        okQ=createPipelineFromFile(
            q, qSetLayout_, sizeof(QPush), qPipelineLayout_, qPipeline_);
    const std::string qa = shaderPath("deep2_qgemv_accum.spv");
    if (!qa.empty())
        (void)createPipelineFromFile(
            qa, qSetLayout_, sizeof(QAccumPush),
            qgemvAccumPipelineLayout_, qgemvAccumPipeline_);
    // PC125: native ordered GEMV diagnostic pipeline. Same qSetLayout_ and
    // 20-byte QPush contract as qPipeline_; the loaded-binary SHA-256 is
    // captured from the exact SPIR-V buffer. Default-off (see the diagnostic
    // dispatch); production dispatch is untouched when this fails to load.
    const std::string qo = shaderPath("deep2_qgemv_ordered.spv");
    if (!qo.empty()) {
        const bool okOrdered = createPipelineFromFile(
            qo, qSetLayout_, sizeof(QPush),
            qgemvOrderedPipelineLayout_, qgemvOrderedPipeline_,
            &qgemvOrderedSha256_);
        std::fprintf(stderr,
            "[PC125] ordered_gemv load=%d sha256=%s pipeline=%p\n",
            okOrdered ? 1 : 0, qgemvOrderedSha256_.c_str(),
            (void*)qgemvOrderedPipeline_);
        std::fflush(stderr);
    }
    if(!qb.empty())
        okQb=createPipelineFromFile(
            qb,qSetLayout_,sizeof(QBatchPush),
            qBatchPipelineLayout_,qBatchPipeline_);
    if(!q4r.empty())
        okQ4r=createPipelineFromFile(
            q4r,qSetLayout_,sizeof(QBatchPush),
            qBatch4RowPipelineLayout_,qBatch4RowPipeline_);
    if(!qt4.empty())
        (void)createPipelineFromFile(
            qt4,qSetLayout_,sizeof(QPush),
            qTiled4xPipelineLayout_,qTiled4xPipeline_);
    const std::string qk8 = shaderPath("gemv_q4k.spv");
    if(!qk8.empty())
        (void)createPipelineFromFile(
            qk8,qSetLayout_,sizeof(QBatchPush),
            q4kQ8PipelineLayout_,q4kQ8Pipeline_);
    if(!q8r.empty())
        okQ8r=createPipelineFromFile(
            q8r,qSetLayout_,sizeof(QBatchPush),
            qBatch8RowPipelineLayout_,qBatch8RowPipeline_);
    if(!qn.empty())
        okQn=createPipelineFromFile(
            qn,qSetLayout_,sizeof(QPush),
            qNvfp4PipelineLayout_,qNvfp4Pipeline_);
    if(!am.empty())
        (void)createPipelineFromFile(
            am,qSetLayout_,sizeof(ArgmaxPush),
            argmaxPipelineLayout_,argmaxPipeline_);
    // D03-F F05-C: dedicated numerical-summary argmax pipeline (private layout).
    {
        const std::string asm_ = shaderPath("deep2_argmax_summary.spv");
        if(!asm_.empty())
            (void)createPipelineFromFile(
                asm_,argmaxSummarySetLayout_,sizeof(ArgmaxPush),
                argmaxSummaryPipelineLayout_,argmaxSummaryPipeline_);
    }
    if(!so.empty())
        (void)createPipelineFromFile(
            so,opsSetLayout_,sizeof(SpecOpsPush),
            specOpsPipelineLayout_,specOpsPipeline_);
    if(!sa.empty())
        (void)createPipelineFromFile(
            sa,opsSetLayout_,sizeof(SpecAttnPush),
            specAttnPipelineLayout_,specAttnPipeline_);
    if (!gd.empty()) {
        const bool okGdn = createPipelineFromFile(
            gd, gdnSetLayout_, sizeof(GdnPush), gdnPipelineLayout_, gdnPipeline_);
        // GDN-9..12: authoritative per-stage handles (not collapsed to
        // pipeline_missing). setLayout null => descriptor layout failed;
        // pipeline null with setLayout ok => compute-pipeline creation failed.
        std::fprintf(stderr,
            "[GDN] createPipeline ok=%d setLayout=%p pipelineLayout=%p pipeline=%p\n",
            okGdn ? 1 : 0, (void*)gdnSetLayout_, (void*)gdnPipelineLayout_,
            (void*)gdnPipeline_);
    }
    if (!pp.empty())
        (void)createPipelineFromFile(
            pp, opsSetLayout_, sizeof(CspdPartialPush),
            cspdPartialPipelineLayout_, cspdPartialPipeline_);
    if (!rr.empty()) {
        if (!createCspdReduceSetLayout())
            std::fprintf(stderr, "[CSPD] failed to create reduce descriptor set layout\n");
        (void)createPipelineFromFile(
            rr, cspdReduceSetLayout_, sizeof(CspdReducePush),
            cspdReducePipelineLayout_, cspdReducePipeline_);
    }

    std::fprintf(stderr,
        "[PIPELINE_CREATE] ops=%u q=%u qb=%u q4r=%u q8r=%u qn=%u gdn=%u pp=%u rr=%u\n",
        okOps?1u:0u, okQ?1u:0u, okQb?1u:0u, okQ4r?1u:0u,
        okQ8r?1u:0u, okQn?1u:0u,
        gdnPipeline_ != VK_NULL_HANDLE ? 1u : 0u,
        cspdPartialPipeline_ != VK_NULL_HANDLE ? 1u : 0u,
        cspdReducePipeline_ != VK_NULL_HANDLE ? 1u : 0u);

    return opsPipeline_ != VK_NULL_HANDLE;
}

bool VulkanCompute::DispatchGemvQuantOrderedDiagnostic(
    int type, const void* weights, size_t weightBytes, DeviceBuf& input,
    uint32_t rows, uint32_t cols, std::vector<float>* outHost)
{
    // PC125: default-off ordered-GEMV diagnostic. Runs only as an isolated
    // submission (never inside a fused layer) so the independent output and the
    // transient weight buffer can be freed on the same fence that retires them.
    if (!qgemvOrderedPipeline_ || !weights || !weightBytes ||
        !input || !rows || !cols || !device_ || !descriptorPool_ || fused_)
        return false;

    const VkDeviceSize outBytes =
        static_cast<VkDeviceSize>(rows) * static_cast<VkDeviceSize>(sizeof(float));

    // PC125-F: independent diagnostic output storage. Never aliases the
    // production output or any shared arena.
    if (!qgemvOrderedOutBuf_ || qgemvOrderedOutBuf_.size < outBytes) {
        if (qgemvOrderedOutBuf_) destroyBuffer(qgemvOrderedOutBuf_);
        qgemvOrderedOutBuf_ = DeviceBuf{};
        if (!createBuffer(outBytes,
                          VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
                          VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
                          VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,
                          qgemvOrderedOutBuf_))
            return false;
    }

    // PC125-E: bind the exact production weight bytes (materialized device-local).
    DeviceBuf wbuf{};
    if (!createBuffer(static_cast<VkDeviceSize>(weightBytes),
                      VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
                      VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, wbuf) ||
        !uploadToBuffer(wbuf, weights, weightBytes)) {
        if (wbuf) destroyBuffer(wbuf);
        return false;
    }

    // Non-cached descriptor over (weights, input, independent output) using the
    // canonical qSetLayout_ (bindings 0/1/2).
    VkDescriptorSet set = VK_NULL_HANDLE;
    VkDescriptorSetAllocateInfo ai{};
    ai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    ai.descriptorPool = descriptorPool_;
    ai.descriptorSetCount = 1;
    ai.pSetLayouts = &qSetLayout_;
    if (vkAllocateDescriptorSets(device_, &ai, &set) != VK_SUCCESS) {
        destroyBuffer(wbuf);
        return false;
    }
    DeviceBuf* bufs[3] = { &wbuf, &input, &qgemvOrderedOutBuf_ };
    VkDescriptorBufferInfo bi[3]{};
    VkWriteDescriptorSet wr[3]{};
    for (uint32_t i = 0; i < 3; ++i) {
        bi[i].buffer = bufs[i]->buffer;
        bi[i].offset = 0;
        bi[i].range = bufs[i]->size;
        wr[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
        wr[i].dstSet = set;
        wr[i].dstBinding = i;
        wr[i].descriptorCount = 1;
        wr[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        wr[i].pBufferInfo = &bi[i];
    }
    vkUpdateDescriptorSets(device_, 3, wr, 0, nullptr);

    VkCommandBuffer cmd = fusedCmd_;
    VkQueryPool query = fusedQuery_;
    if (!beginCommand(cmd, query, false)) {
        vkFreeDescriptorSets(device_, descriptorPool_, 1, &set);
        destroyBuffer(wbuf);
        return false;
    }

    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, qgemvOrderedPipeline_);
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE,
                            qgemvOrderedPipelineLayout_, 0, 1, &set, 0, nullptr);
    QPush push{};
    push.type = static_cast<uint32_t>(type);
    push.rows = rows;
    push.cols = cols;
    push.weightBytes = static_cast<uint32_t>(weightBytes);
    push.strictOrder = 1u;  // ordered reference arithmetic
    vkCmdPushConstants(cmd, qgemvOrderedPipelineLayout_,
                       VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(push), &push);
    // Identical 2D dispatch geometry to the subgroup path.
    const uint32_t gx = (rows < 65535u) ? rows : 65535u;
    const uint32_t gy = (rows + gx - 1u) / gx;
    vkCmdDispatch(cmd, gx, gy, 1);
    recordComputeBarrier(cmd);

    const bool ok = endSubmitWait(cmd, query, GpuWorkKind::ModelCompute,
                                  weightBytes, workEpoch_, nullptr);

    bool readback = ok;
    if (ok && outHost) {
        outHost->assign(rows, 0.0f);
        readback = DownloadBufIsolated(qgemvOrderedOutBuf_, outHost->data(),
                                       static_cast<size_t>(outBytes));
    }

    vkFreeDescriptorSets(device_, descriptorPool_, 1, &set);
    destroyBuffer(wbuf);
    return ok && readback;
}

bool VulkanCompute::DispatchGemvQ4KBatch8Row(
    const void* weights,size_t weightBytes,
    DeviceBuf& inputBatch,DeviceBuf& outputBatch,
    uint32_t rows,uint32_t cols,uint32_t batch)
{
    if(!qBatch8RowPipeline_||!weights||!weightBytes||
       !rows||!cols||!batch||batch>4) return false;
    DeviceBuf* wb=nullptr;
    if(!ensureWeightQuant(12,weights,weightBytes,wb)) return false;
    VkCommandBuffer cmd=fusedCmd_;
    VkQueryPool query=fusedQuery_;
    const bool own=!fused_;
    if(own&&!beginCommand(cmd,query,true)) return false;
    VkDescriptorSet set=getQuantDescriptor(*wb,inputBatch,outputBatch);
    if(set==VK_NULL_HANDLE) return false;
    vkCmdBindPipeline(cmd,VK_PIPELINE_BIND_POINT_COMPUTE,qBatch8RowPipeline_);
    vkCmdBindDescriptorSets(
        cmd,VK_PIPELINE_BIND_POINT_COMPUTE,qBatch8RowPipelineLayout_,
        0,1,&set,0,nullptr);
    QBatchPush p{};
    p.type=12;p.rows=rows;p.cols=cols;
    p.weightBytes=(uint32_t)weightBytes;p.batch=batch;
    vkCmdPushConstants(
        cmd,qBatch8RowPipelineLayout_,VK_SHADER_STAGE_COMPUTE_BIT,
        0,sizeof(p),&p);
    vkCmdDispatch(cmd,(rows+7u)/8u,1,1);
    recordComputeBarrier(cmd);
    ++q4kBatch8RowOps_;
    q4kBatchWeightBytes_+=weightBytes;
    increment_dispatch_count();
    if(!own) return true;
    GpuWorkInterval wi{};
    const bool ok=endSubmitWait(
        cmd,query,GpuWorkKind::ModelCompute,
        weightBytes,workEpoch_,&wi);
    if(ok) q4kBatchGpuNs_+=wi.calibratedDurationNs();
    return ok;
}

VulkanCompute::Q4KBatchTile VulkanCompute::SelectQ4KBatchTile(
    const void* weights,size_t weightBytes,
    DeviceBuf& inputBatch,DeviceBuf& scratchOutput,
    uint32_t rows,uint32_t cols,uint32_t batch)
{
    const char* force=std::getenv("DEEP2_Q4K_FORCE_TILE");
    if(force&&force[0]=='8') return Q4KBatchTile::Eight;
    if(force&&force[0]=='4') return Q4KBatchTile::Four;
    const char* at=std::getenv("DEEP2_Q4K_AUTOTUNE");
    if(at&&at[0]=='0') return Q4KBatchTile::Four;

    Q4KTileKey key{rows,cols,batch};
    auto it=q4kTileChoices_.find(key);
    if(it!=q4kTileChoices_.end()) return it->second.tile;

    // Autotune is warmup-only and only when not inside an existing fused cmd.
    // If called during fused execution, defer the choice to 4-row until a
    // standalone warmup call seals this geometry.
    if(fused_||!qBatch8RowPipeline_) return Q4KBatchTile::Four;

    auto timeOne=[&](Q4KBatchTile t)->uint64_t {
        uint64_t before=q4kBatchGpuNs_;
        bool ok=t==Q4KBatchTile::Eight
            ? DispatchGemvQ4KBatch8Row(
                weights,weightBytes,inputBatch,scratchOutput,
                rows,cols,batch)
            : DispatchGemvQ4KBatch4Row(
                weights,weightBytes,inputBatch,scratchOutput,
                rows,cols,batch);
        if(!ok) return UINT64_MAX;
        return q4kBatchGpuNs_-before;
    };
    const uint64_t n4=timeOne(Q4KBatchTile::Four);
    const uint64_t n8=timeOne(Q4KBatchTile::Eight);
    Q4KTileChoice c{};
    c.fourNs=n4;c.eightNs=n8;
    c.tile=(n8<n4)?Q4KBatchTile::Eight:Q4KBatchTile::Four;
    q4kTileChoices_[key]=c;
    ++q4kAutotuneRuns_;
    return c.tile;
}

bool VulkanCompute::DispatchGemvQ4KBatch4Row(
    const void* weights,size_t weightBytes,
    DeviceBuf& inputBatch,DeviceBuf& outputBatch,
    uint32_t rows,uint32_t cols,uint32_t batch)
{
    static const bool useQ8K = std::getenv("DEEP2_Q4K_Q8K") != nullptr;
    if(useQ8K && q4kQ8Pipeline_ && weights && weightBytes && rows && cols) {
        DeviceBuf* wb=nullptr;
        if(!ensureWeightQuant(12,weights,weightBytes,wb)) return false;
        VkCommandBuffer cmd=fusedCmd_;
        VkQueryPool query=fusedQuery_;
        const bool own=!fused_;
        if(own&&!beginCommand(cmd,query,true)) return false;
        VkDescriptorSet set=getQuantDescriptor(*wb,inputBatch,outputBatch);
        if(set==VK_NULL_HANDLE) return false;
        vkCmdBindPipeline(cmd,VK_PIPELINE_BIND_POINT_COMPUTE,q4kQ8Pipeline_);
        vkCmdBindDescriptorSets(cmd,VK_PIPELINE_BIND_POINT_COMPUTE,q4kQ8PipelineLayout_,0,1,&set,0,nullptr);
        QBatchPush p{}; p.type=12;p.rows=rows;p.cols=cols;
        p.weightBytes=(uint32_t)weightBytes;p.batch=1;
        vkCmdPushConstants(cmd,q4kQ8PipelineLayout_,VK_SHADER_STAGE_COMPUTE_BIT,0,sizeof(p),&p);
        vkCmdDispatch(cmd,rows,1,1);
        recordComputeBarrier(cmd);
        if (!own) return true;            // Q8K fast path borrows fusedCmd_/fusedQuery_;
                                          // EndFusedLayer owns submission + releaseOneShot teardown.
        if(!endSubmitWait(cmd,query,GpuWorkKind::ModelCompute,0,0,nullptr)) return false;
        return true;
    }
    if(!qBatch4RowPipeline_||!weights||!weightBytes||
       !rows||!cols||!batch||batch>4)
        return false;
    DeviceBuf* wb=nullptr;
    if(!ensureWeightQuant(12,weights,weightBytes,wb)) return false;

    VkCommandBuffer cmd=fusedCmd_;
    VkQueryPool query=fusedQuery_;
    const bool own=!fused_;
    if(own&&!beginCommand(cmd,query,true)) return false;
    VkDescriptorSet set=getQuantDescriptor(*wb,inputBatch,outputBatch);
    if(set==VK_NULL_HANDLE) return false;
    vkCmdBindPipeline(
        cmd,VK_PIPELINE_BIND_POINT_COMPUTE,qBatch4RowPipeline_);
    vkCmdBindDescriptorSets(
        cmd,VK_PIPELINE_BIND_POINT_COMPUTE,qBatch4RowPipelineLayout_,
        0,1,&set,0,nullptr);
    QBatchPush p{};
    p.type=12;p.rows=rows;p.cols=cols;
    p.weightBytes=(uint32_t)weightBytes;p.batch=batch;
    vkCmdPushConstants(
        cmd,qBatch4RowPipelineLayout_,VK_SHADER_STAGE_COMPUTE_BIT,
        0,sizeof(p),&p);
    vkCmdDispatch(cmd,(rows+3u)/4u,1,1);
    recordComputeBarrier(cmd);
    ++q4kBatch4RowOps_;
    q4kBatchWeightBytes_+=weightBytes;
    increment_dispatch_count();
    if(!own) return true;

    GpuWorkInterval wi{};
    const bool ok=endSubmitWait(
        cmd,query,GpuWorkKind::ModelCompute,
        weightBytes,workEpoch_,&wi);
    if(ok) q4kBatchGpuNs_+=wi.calibratedDurationNs();
    return ok;
}

bool VulkanCompute::RunSpecAttentionHostBatch(
    const float* q,const float* k,const float* v,float* output,
    uint32_t heads,uint32_t kvHeads,uint32_t headDim,
    uint32_t seqLen,uint32_t basePos,uint32_t batch,uint64_t epoch)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(!q||!k||!v||!output||!heads||!kvHeads||!headDim||
       !seqLen||!batch||batch>4||heads%kvHeads!=0)
        return false;
    SetWorkEpoch(epoch);
    const size_t qn=(size_t)batch*heads*headDim;
    const size_t kvn=(size_t)kvHeads*seqLen*headDim;
    if(!EnsureScratch(100,qn)||!EnsureScratch(101,kvn)||
       !EnsureScratch(102,kvn)||!EnsureScratch(103,qn))
        return false;
    auto& qb=Scratch(100);auto& kb=Scratch(101);
    auto& vb=Scratch(102);auto& ob=Scratch(103);
    if(!UploadVector(qb,q,qn)||!UploadVector(kb,k,kvn)||
       !UploadVector(vb,v,kvn))
        return false;

    VkCommandBuffer cmd{};
    VkQueryPool query{};
    if(!beginCommand(cmd,query,true)) return false;
    VkDescriptorSet set=getOpsDescriptor(qb,kb,vb,ob);
    if(set==VK_NULL_HANDLE) return false;
    vkCmdBindPipeline(cmd,VK_PIPELINE_BIND_POINT_COMPUTE,specAttnPipeline_);
    vkCmdBindDescriptorSets(
        cmd,VK_PIPELINE_BIND_POINT_COMPUTE,specAttnPipelineLayout_,
        0,1,&set,0,nullptr);
    SpecAttnPush p{};
    p.headDim=headDim;p.heads=heads;p.kvHeads=kvHeads;
    p.seqLen=seqLen;p.basePos=basePos;p.batch=batch;
    p.scale=1.0f/std::sqrt((float)headDim);
    vkCmdPushConstants(
        cmd,specAttnPipelineLayout_,VK_SHADER_STAGE_COMPUTE_BIT,
        0,sizeof(p),&p);
    const uint32_t total=batch*heads*headDim;
    vkCmdDispatch(cmd,(total+63u)/64u,1,1);
    recordComputeBarrier(cmd);
    if(!endSubmitWait(
            cmd,query,GpuWorkKind::ModelCompute,0,epoch,nullptr))
        return false;
    return DownloadVector(ob,output,qn);
}

bool VulkanCompute::dispatchSpecOps(
    DeviceBuf& a,DeviceBuf& b,DeviceBuf& c,DeviceBuf& d,
    const SpecOpsPush& p)
{
    if(!specOpsPipeline_||!p.width||!p.batch||p.batch>4) return false;
    VkCommandBuffer cmd=fusedCmd_;
    VkQueryPool query=fusedQuery_;
    const bool own=!fused_;
    if(own&&!beginCommand(cmd,query,true)) return false;
    VkDescriptorSet set=getOpsDescriptor(a,b,c,d);
    if(set==VK_NULL_HANDLE) return false;
    vkCmdBindPipeline(cmd,VK_PIPELINE_BIND_POINT_COMPUTE,specOpsPipeline_);
    vkCmdBindDescriptorSets(
        cmd,VK_PIPELINE_BIND_POINT_COMPUTE,specOpsPipelineLayout_,
        0,1,&set,0,nullptr);
    vkCmdPushConstants(
        cmd,specOpsPipelineLayout_,VK_SHADER_STAGE_COMPUTE_BIT,
        0,sizeof(p),&p);
    vkCmdDispatch(cmd,p.batch,1,1);
    recordComputeBarrier(cmd);
    if(!own) return true;
    return endSubmitWait(
        cmd,query,GpuWorkKind::ModelCompute,0,workEpoch_,nullptr);
}

bool VulkanCompute::RunSpecRmsNormHostBatch(
    const float* input,const float* weight,float* output,
    uint32_t width,uint32_t batch,float eps,uint64_t epoch)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(!input||!weight||!output||!width||!batch||batch>4) return false;
    SetWorkEpoch(epoch);
    const size_t n=(size_t)width*batch;
    if(!EnsureScratch(90,n)||!EnsureScratch(91,width)||
       !EnsureScratch(92,n)||!EnsureScratch(93,1))
        return false;
    auto& in=Scratch(90);auto& w=Scratch(91);
    auto& out=Scratch(92);auto& dummy=Scratch(93);
    if(!UploadVector(in,input,n)||!UploadVector(w,weight,width))
        return false;
    SpecOpsPush p{};p.op=0;p.width=width;p.batch=batch;p.eps=eps;
    if(!dispatchSpecOps(in,w,out,dummy,p)) return false;
    return DownloadVector(out,output,n);
}

bool VulkanCompute::RunSpecSwiGLUHostBatch(
    const float* gate,const float* up,float* output,
    uint32_t width,uint32_t batch,uint64_t epoch)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(!gate||!up||!output||!width||!batch||batch>4) return false;
    SetWorkEpoch(epoch);
    const size_t n=(size_t)width*batch;
    const size_t nbytes=n*sizeof(float);
    std::fprintf(stderr,"[SwiGLU] width=%u batch=%u n=%zu nbytes=%zu\n",width,batch,n,nbytes); std::fflush(stderr);

    if(!EnsureScratch(94,n)||!EnsureScratch(95,n)||
       !EnsureScratch(96,n)||!EnsureScratch(97,1))
        return false;
    auto& g=Scratch(94);auto& u=Scratch(95);
    auto& o=Scratch(96);auto& d=Scratch(97);
    std::fprintf(stderr,"[SwiGLU] buf g(id=%llu size=%zu) u(id=%llu size=%zu) o(id=%llu size=%zu) d(id=%llu size=%zu)\n",
        (unsigned long long)g.id,(size_t)g.size,(unsigned long long)u.id,(size_t)u.size,(unsigned long long)o.id,(size_t)o.size,(unsigned long long)d.id,(size_t)d.size); std::fflush(stderr);
    if(g.size<nbytes||u.size<nbytes||o.size<nbytes||d.size<sizeof(float)){
        std::fprintf(stderr,"[SwiGLU] FATAL: scratch undersized\n"); std::fflush(stderr);
        return false;
    }

    if(!UploadVector(g,gate,n)||!UploadVector(u,up,n)) return false;
    SpecOpsPush p{};p.op=1;p.width=width;p.batch=batch;
    std::fprintf(stderr,"[SwiGLU] dispatch op=%u width=%u batch=%u\n",p.op,p.width,p.batch); std::fflush(stderr);
    if(!dispatchSpecOps(g,u,o,d,p)) return false;
    std::fprintf(stderr,"[SwiGLU] download n=%zu\n",n); std::fflush(stderr);
    return DownloadVector(o,output,n);
}

bool VulkanCompute::RecordArgmax(
    VkCommandBuffer cmd,
    DeviceBuf& input,DeviceBuf& outputValue,DeviceBuf& outputIndex,
    uint32_t rows,uint32_t batch)
{
    if(!argmaxPipeline_||!cmd||!rows||!batch) return false;
    // Overflow-safe size and buffer-range validation. Fail closed: never
    // truncate a partial vector or dispatch past a buffer's extent.
    const uint64_t n=(uint64_t)rows*(uint64_t)batch;
    const uint64_t inBytes=n*(uint64_t)sizeof(float);
    const uint64_t valBytes=(uint64_t)batch*(uint64_t)sizeof(float);
    const uint64_t idxBytes=(uint64_t)batch*(uint64_t)sizeof(uint32_t);
    if(!input||inBytes>input.size) return false;
    if(!outputValue||valBytes>outputValue.size) return false;
    if(!outputIndex||idxBytes>outputIndex.size) return false;
    // binding 0 = input, binding 1 = max value, binding 2 = selected index.
    VkDescriptorSet set=getQuantDescriptor(input,outputValue,outputIndex);
    if(set==VK_NULL_HANDLE) return false;
    vkCmdBindPipeline(cmd,VK_PIPELINE_BIND_POINT_COMPUTE,argmaxPipeline_);
    vkCmdBindDescriptorSets(
        cmd,VK_PIPELINE_BIND_POINT_COMPUTE,argmaxPipelineLayout_,
        0,1,&set,0,nullptr);
    ArgmaxPush p{rows,batch};
    vkCmdPushConstants(
        cmd,argmaxPipelineLayout_,VK_SHADER_STAGE_COMPUTE_BIT,
        0,sizeof(p),&p);
    vkCmdDispatch(cmd,batch,1,1); // one workgroup per independent vector
    recordComputeBarrier(cmd);
    return true;
}

bool VulkanCompute::DispatchArgmax(
    DeviceBuf& input,uint32_t rows,
    DeviceBuf& outputIndex,DeviceBuf& outputValue,uint32_t batch)
{
    VkCommandBuffer cmd=fusedCmd_;
    VkQueryPool query=fusedQuery_;
    const bool own=!fused_;
    if(own&&!beginCommand(cmd,query,true)) return false;
    if(!RecordArgmax(cmd,input,outputValue,outputIndex,rows,batch)){
        // Drain the (possibly partial) command so cmd/query/fence are recycled
        // and no resource is stranded on the failure path.
        if(own) (void)endSubmitWait(
            cmd,query,GpuWorkKind::ModelCompute,0,workEpoch_,nullptr);
        return false;
    }
    if(!own) return true; // caller flushes the fused layer
    return endSubmitWait(
        cmd,query,GpuWorkKind::ModelCompute,0,workEpoch_,nullptr);
}

bool VulkanCompute::ArgmaxDevice(
    const float* input,uint32_t rows,
    uint32_t* outputIndex,float* outputValue,uint32_t batch,uint64_t epoch)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(!input||!outputIndex||!outputValue||!rows||!batch) return false;
    SetWorkEpoch(epoch);
    const size_t n=(size_t)rows*(size_t)batch;
    if(!EnsureScratch(106,n)||!EnsureScratch(107,batch)||
       !EnsureScratch(108,batch))
        return false;
    auto& in=Scratch(106);auto& val=Scratch(107);auto& idx=Scratch(108);
    if(!UploadVector(in,input,n)) return false;
    if(!DispatchArgmax(in,rows,idx,val,batch)) return false;
    if(!DownloadVector(val,outputValue,batch)) return false;
    // DownloadVector is float-typed; the index buffer holds uint32 indices.
    // Copy the raw 4-byte values back bit-exactly via a float staging vector.
    std::vector<float> idxStaging((size_t)batch);
    if(!DownloadVector(idx,idxStaging.data(),batch)) return false;
    std::memcpy(outputIndex, idxStaging.data(), (size_t)batch*sizeof(uint32_t));
    return true;
}

bool VulkanCompute::DispatchArgmaxBatch(
    DeviceBuf& logits,DeviceBuf& values,DeviceBuf& indices,
    uint32_t rows,uint32_t batch)
{
    // Legacy entry point: delegate to the unified dispatch form.
    return DispatchArgmax(logits,rows,indices,values,batch);
}

bool VulkanCompute::RunWeightBatchQ4KTop1(
    const GpuWeightView& weight,const float* inputBatch,uint32_t batch,
    uint32_t rowBase,uint32_t* outIndex,float* outValue,uint64_t epoch)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(!weight.valid()||weight.type!=12||!inputBatch||!outIndex||!outValue||
       !batch||batch>4) return false;
    SetWorkEpoch(epoch);
    const size_t inCount=(size_t)batch*weight.cols;
    const size_t logitCount=(size_t)batch*weight.rows;
    if(!EnsureScratch(80,inCount)||!EnsureScratch(81,logitCount)||
       !EnsureScratch(82,batch)||!EnsureScratch(83,batch))
        return false;
    auto& in=Scratch(80);auto& lg=Scratch(81);
    auto& mv=Scratch(82);auto& mi=Scratch(83);
    const size_t inBytes=inCount*sizeof(float);
    const size_t retBytes=batch*(sizeof(float)+sizeof(uint32_t));
    DeviceBuf* us=nullptr;DeviceBuf* ds=nullptr;
    void* um=nullptr;void* dm=nullptr;
    if(!ensureMappedStaging(true,inBytes,us,um)||
       !ensureMappedStaging(false,retBytes,ds,dm))
        return false;
    std::memcpy(um,inputBatch,inBytes);
    if(!BeginFusedLayer()) return false;
    if(!recordCopy(fusedCmd_,*us,in,inBytes)||
       !DispatchGemvQ4KBatch(
           weight.data,weight.bytes,in,lg,weight.rows,weight.cols,batch)||
       !DispatchArgmaxBatch(lg,mv,mi,weight.rows,batch)||
       !recordCopy(fusedCmd_,mv,*ds,batch*sizeof(float),0,0)||
       !recordCopy(fusedCmd_,mi,*ds,batch*sizeof(uint32_t),0,
                   batch*sizeof(float))) {
        if(FusedRecording()) (void)EndFusedLayer();
        return false;
    }
    if(!EndFusedLayer()) return false;
    const float* vals=(const float*)dm;
    const uint32_t* idx=(const uint32_t*)(
        (const uint8_t*)dm+batch*sizeof(float));
    for(uint32_t b=0;b<batch;++b) {
        outValue[b]=vals[b];
        outIndex[b]=rowBase+idx[b];
    }
    return true;
}

bool VulkanCompute::initialize() {
    cleanup();
    if (!CleanupComplete()) return false;
    // H47-G/H47-H: reopen admission for the fresh device. If cleanup took a
    // quarantine early-return (idle failure), admission was left closed; a
    // successful initialize() on a new device must reopen it, but only here,
    // after CleanupComplete() confirms the old device is fully torn down.
    cleanupBlocked_.store(false, std::memory_order_release);
    oneShot_.SetBlocked(false);
    if (!createInstance() || !selectPhysical() || !createDevice() ||
        !createCommandPool() || !createDescriptorSystems()) {
        cleanup();
        return false;
    }

    (void)createPipelines(); // Device runtime is valid even before shader build.
    // CSPD experimental path: enabled via DEEP2_CSPD=1 env var
    {
        const char* cspdEnv = std::getenv("DEEP2_CSPD");
        if (cspdEnv && (cspdEnv[0] == '1' || cspdEnv[0] == 't' || cspdEnv[0] == 'T')) {
            cspdEnabled_ = true;
            std::fprintf(stderr, "[CSPD] Split-KV attention enabled (experimental)\n");
        } else {
            cspdEnabled_ = false;
        }
    }
    initialized_ = true;
    (void)ReserveDecodeScratch();
    ++deviceGeneration_; // any pre-init promotion is now stale
    residentDispatchDepth_ = 0;

    std::fprintf(stderr,
        "BATCH9_VK_DEVICE ordinal=%u name=%s vendor=0x%04x vram=%llu "
        "compute_pipeline=%u qgemv_pipeline=%u batch4row=%u batch8row=%u calibrated=%u\n",
        info_.ordinal, info_.name.c_str(), info_.vendorId,
        static_cast<unsigned long long>(info_.deviceLocalBytes),
        opsPipeline_ ? 1u : 0u, qPipeline_ ? 1u : 0u,
        qBatch4RowPipeline_ ? 1u : 0u, qBatch8RowPipeline_ ? 1u : 0u,
        calibratedAvailable_ ? 1u : 0u);
    return true;
}

bool VulkanCompute::ReserveDecodeScratch() {
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    const size_t bytes = 128u * 1024u * 1024u; // 128 MiB
    const size_t floats = bytes / sizeof(float);
    if (!EnsureScratch(104, floats)) {
        std::fprintf(stderr, "[SCRATCH_RESERVE_FAIL] attention bytes=%zu\n", bytes);
        return false;
    }
    scratchReservedBytes_ = bytes;
    std::fprintf(stderr, "[SCRATCH_RESERVE_OK] attention bytes=%zu\n", bytes);
    return true;
}

uint32_t VulkanCompute::findMemoryType(
    uint32_t bits, VkMemoryPropertyFlags required) const
{
    VkPhysicalDeviceMemoryProperties mp{};
    vkGetPhysicalDeviceMemoryProperties(physical_, &mp);
    for (uint32_t i = 0; i < mp.memoryTypeCount; ++i)
        if ((bits & (1u << i)) &&
            (mp.memoryTypes[i].propertyFlags & required) == required)
            return i;
    return UINT32_MAX;
}

size_t VulkanCompute::deviceLocalHeapHeadroom() const {
    if (!memoryBudgetAvailable_) return SIZE_MAX;

    VkPhysicalDeviceMemoryProperties mp{};
    vkGetPhysicalDeviceMemoryProperties(physical_, &mp);

    VkPhysicalDeviceMemoryBudgetPropertiesEXT budget{};
    budget.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MEMORY_BUDGET_PROPERTIES_EXT;

    VkPhysicalDeviceMemoryProperties2 mp2{};
    mp2.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MEMORY_PROPERTIES_2;
    mp2.pNext = &budget;

    vkGetPhysicalDeviceMemoryProperties2(physical_, &mp2);

    size_t total = 0;
    for (uint32_t h = 0; h < mp.memoryHeapCount; ++h) {
        if (mp.memoryHeaps[h].flags & VK_MEMORY_HEAP_DEVICE_LOCAL_BIT) {
            if (budget.heapBudget[h] > budget.heapUsage[h])
                total += static_cast<size_t>(budget.heapBudget[h] - budget.heapUsage[h]);
        }
    }
    return total;
}

bool VulkanCompute::checkLiveHeapAdmission(size_t bytes) const {
    if (!memoryBudgetAvailable_) return true;
    size_t headroom = deviceLocalHeapHeadroom();
    size_t emergency = info_.deviceLocalBytes / 20;
    const size_t minEmergency = (size_t)512 << 20;
    const size_t maxEmergency = (size_t)2048 << 20;
    if (emergency < minEmergency) emergency = minEmergency;
    if (emergency > maxEmergency) emergency = maxEmergency;
    if (headroom <= emergency) return false;
    if (bytes > headroom - emergency) return false;
    return true;
}

bool VulkanCompute::getScratchBuffer(
    VkDeviceSize bytes, VkBufferUsageFlags usage,
    VkMemoryPropertyFlags required, DeviceBuf& out)
{
    out = {};
    if (OneShotBlocked() || !device_ || bytes == 0) return false;

    // Reuse an existing buffer of exactly this size. Exact-match keeps the
    // binding range identical to the previous dispatch, so no descriptor
    // rewrite subtleties are introduced.
    auto it = scratchBuffers_.find(bytes);
    if (it != scratchBuffers_.end() && it->second.buffer) {
        out = it->second;
        return true;
    }

    DeviceBuf fresh{};
    if (!createBuffer(bytes, usage, required, fresh)) return false;
    out = fresh;
    scratchBuffers_.emplace(bytes, fresh);
    return true;
}

bool VulkanCompute::createBuffer(
    VkDeviceSize bytes, VkBufferUsageFlags usage,
    VkMemoryPropertyFlags required, DeviceBuf& out)
{
    if (OneShotBlocked()) return false;
    destroyBuffer(out);
    if (!device_ || bytes == 0) {
        fprintf(stderr, "[CB_FAIL] device=%p bytes=%zu\n", (void*)device_, (size_t)bytes);
        return false;
    }

    VkBufferCreateInfo bi{};
    bi.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
    bi.size = bytes;
    bi.usage = usage;
    bi.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
    VkResult rcb = vkCreateBuffer(device_, &bi, nullptr, &out.buffer);
    if (rcb != VK_SUCCESS) {
        fprintf(stderr, "[CB_FAIL] vkCreateBuffer failed bytes=%zu rc=%d\n", (size_t)bytes, (int)rcb);
        return false;
    }

    VkMemoryRequirements mr{};
    vkGetBufferMemoryRequirements(device_, out.buffer, &mr);
    auto& physicalBudget = PhysicalAllocationBudget();
    RawrXD::Reap::ReapAllocationTicket physicalTicket{};
    const bool budgetEnabled = physicalBudget.snapshot().hard_limit_bytes != 0;
    if (budgetEnabled && !physicalBudget.reserve(
            static_cast<uint64_t>(mr.size), RawrXD::Reap::ReapMemoryDomain::GPU,
            RawrXD::Reap::ReapAllocationClass::Shared, physicalTicket)) {
        fprintf(stderr, "[CB_FAIL] physical budget rejected allocSize=%zu\n", (size_t)mr.size);
        vkDestroyBuffer(device_, out.buffer, nullptr);
        out = {};
        return false;
    }
    uint32_t mt = findMemoryType(mr.memoryTypeBits, required);
    if (mt == UINT32_MAX) {
        fprintf(stderr, "[CB_FAIL] findMemoryType failed bytes=%zu memTypeBits=0x%x required=0x%x\n",
                (size_t)bytes, mr.memoryTypeBits, (unsigned)required);
        vkDestroyBuffer(device_, out.buffer, nullptr);
        out = {};
        return false;
    }

    VkMemoryAllocateInfo ai{};
    ai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    ai.allocationSize = mr.size;
    ai.memoryTypeIndex = mt;
    VkResult ram = vkAllocateMemory(device_, &ai, nullptr, &out.memory);
    if (ram != VK_SUCCESS) {
        if (budgetEnabled) physicalBudget.cancel(physicalTicket);
        fprintf(stderr, "[CB_FAIL] vkAllocateMemory failed bytes=%zu allocSize=%zu mt=%u rc=%d\n",
                (size_t)bytes, (size_t)mr.size, mt, (int)ram);
        vkDestroyBuffer(device_, out.buffer, nullptr);
        out = {};
        return false;
    }
    if (vkBindBufferMemory(device_, out.buffer, out.memory, 0) != VK_SUCCESS) {
        if (budgetEnabled) physicalBudget.cancel(physicalTicket);
        fprintf(stderr, "[CB_FAIL] vkBindBufferMemory failed bytes=%zu\n", (size_t)bytes);
        destroyBuffer(out);
        return false;
    }
    out.size = bytes;
    out.allocationSize = mr.size;
    out.memoryFlags = required;
    out.id = nextBufferId_++;
    out.deviceOrdinal = requestedOrdinal_;
    out.residencyGeneration = deviceGeneration_;
    if (budgetEnabled) {
        if (!physicalBudget.commit(physicalTicket)) {
            destroyBuffer(out);
            return false;
        }
        out.physicalBudgetTicket = physicalTicket;
        out.physicalBudgetCharged = true;
    }
    liveDeviceBytes_ += static_cast<size_t>(mr.size);
    ++liveDeviceAllocations_;
    return true;
}

    // Public wrapper for test access - delegates to private createBuffer
    bool VulkanCompute::createBufferPublic(VkDeviceSize bytes, VkBufferUsageFlags usage,
                                           VkMemoryPropertyFlags required,
                                           DeviceBuf& out) {
        return createBuffer(bytes, usage, required, out);
    }

void VulkanCompute::destroyBuffer(DeviceBuf& b) {
    // Timed-out or lost submissions retain physical ownership in the existing
    // deferred reclaim queue until a safe completion/teardown proof exists.
    if (b.memory && OneShotBlocked() && device_) {
        std::lock_guard<std::mutex> lk(assemblyReclaimMu_);
        pendingDeviceBufferFrees_.push_back(b);
        b = {};
        return;
    }
    RawrXD::Reap::ReapAllocationTicket ticket = b.physicalBudgetTicket;
    const bool budgetCharged = b.physicalBudgetCharged;
    if (b.memory) {
        const size_t allocationBytes = static_cast<size_t>(b.allocationSize);
        liveDeviceBytes_ = allocationBytes <= liveDeviceBytes_
            ? liveDeviceBytes_ - allocationBytes : 0;
        if (liveDeviceAllocations_ != 0) --liveDeviceAllocations_;
    }
    if (!device_) { b = {}; return; }
    if (b.buffer) vkDestroyBuffer(device_, b.buffer, nullptr);
    if (b.memory) vkFreeMemory(device_, b.memory, nullptr);
    b = {};
    if (budgetCharged)
        (void)PhysicalAllocationBudget().retireAfterFence(
            ticket, RawrXD::Reap::ReapFenceOutcome::Complete, true);
}

bool VulkanCompute::ensureMappedStaging(
    bool upload, size_t bytes, DeviceBuf*& buffer, void*& mapped)
{
    if (OneShotBlocked() || DeviceIsLost()) return false;
    buffer = upload ? &uploadStaging_ : &downloadStaging_;
    void*& mapRef = upload ? uploadMapped_ : downloadMapped_;
    size_t& cap = upload ? uploadStagingBytes_ : downloadStagingBytes_;

    if (buffer->buffer && cap >= bytes && mapRef) {
        mapped = mapRef;
        return true;
    }

    if (mapRef && buffer->memory) {
        vkUnmapMemory(device_, buffer->memory);
        mapRef = nullptr;
    }
    destroyBuffer(*buffer);
    cap = 0;

    // Geometric growth prevents repeated realloc when activation dimensions
    // alternate between hidden and FFN widths.
    size_t want = 4096;
    while (want < bytes && want <= std::numeric_limits<size_t>::max() / 2u)
        want *= 2u;
    if (want < bytes) want = bytes;

    const VkBufferUsageFlags usage = upload
        ? VK_BUFFER_USAGE_TRANSFER_SRC_BIT
        : VK_BUFFER_USAGE_TRANSFER_DST_BIT;
    if (!createBuffer(
            want, usage,
            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
            VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
            *buffer))
        return false;

    if (vkMapMemory(device_, buffer->memory, 0, want, 0, &mapRef) != VK_SUCCESS) {
        destroyBuffer(*buffer);
        mapRef = nullptr;
        return false;
    }
    cap = want;
    mapped = mapRef;
    return true;
}

bool VulkanCompute::beginCommand(
    VkCommandBuffer& cmd, VkQueryPool& query, bool timestamped)
{
    cmd = VK_NULL_HANDLE;
    query = VK_NULL_HANDLE;
    if (OneShotBlocked() || !device_ || DeviceIsLost()) return false;
    VkCommandBufferAllocateInfo ai{};
    ai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    ai.commandPool = commandPool_;
    ai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    ai.commandBufferCount = 1;
    if (vkAllocateCommandBuffers(device_, &ai, &cmd) != VK_SUCCESS)
        return false;

    if (timestamped && timestampValidBits_) {
        VkQueryPoolCreateInfo qi{};
        qi.sType = VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO;
        qi.queryType = VK_QUERY_TYPE_TIMESTAMP;
        qi.queryCount = 2;
        if (vkCreateQueryPool(device_, &qi, nullptr, &query) != VK_SUCCESS)
            query = VK_NULL_HANDLE;
    }

    VkCommandBufferBeginInfo bi{};
    bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    bi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    if (vkBeginCommandBuffer(cmd, &bi) != VK_SUCCESS) {
        if (query) vkDestroyQueryPool(device_, query, nullptr);
        vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
        cmd = VK_NULL_HANDLE;
        query = VK_NULL_HANDLE;
        return false;
    }

    if (query) {
        vkCmdResetQueryPool(cmd, query, 0, 2);
        vkCmdWriteTimestamp(cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, query, 0);
    }
    return true;
}

bool VulkanCompute::calibrateTick(uint64_t deviceTick, uint64_t& hostNs) const {
    hostNs = 0;
    if (!calibratedAvailable_ || !fpGetCalibrated_ || !timestampValidBits_)
        return false;

    VkCalibratedTimestampInfoEXT infos[2]{};
    infos[0].sType = VK_STRUCTURE_TYPE_CALIBRATED_TIMESTAMP_INFO_EXT;
    infos[0].timeDomain = VK_TIME_DOMAIN_DEVICE_EXT;
    infos[1].sType = VK_STRUCTURE_TYPE_CALIBRATED_TIMESTAMP_INFO_EXT;
    infos[1].timeDomain = hostTimeDomain_;

    uint64_t ts[2]{};
    uint64_t maxDev = 0;
    if (fpGetCalibrated_(device_, 2, infos, ts, &maxDev) != VK_SUCCESS)
        return false;

    const uint64_t hostCalNs = hostDomainToNs(hostTimeDomain_, ts[1]);
    if (!hostCalNs) return false;

    uint64_t mask = ~0ull;
    if (timestampValidBits_ < 64)
        mask = (1ull << timestampValidBits_) - 1ull;

    const uint64_t cal = ts[0] & mask;
    const uint64_t ev = deviceTick & mask;
    const uint64_t deltaTicks = (cal - ev) & mask;
    const long double deltaNs =
        static_cast<long double>(deltaTicks) *
        static_cast<long double>(timestampPeriodNs_);

    if (deltaNs > static_cast<long double>(hostCalNs)) return false;
    hostNs = hostCalNs - static_cast<uint64_t>(deltaNs);
    return true;
}

bool VulkanCompute::finalizeInterval(
    VkQueryPool query, uint64_t hostSubmitNs, uint64_t hostCompleteNs,
    uint64_t epoch, uint64_t bytes, GpuWorkKind kind,
    GpuWorkInterval& out)
{
    out = {};
    out.epoch = epoch;
    out.hostSubmitNs = hostSubmitNs;
    out.hostCompleteNs = hostCompleteNs;
    out.bytes = bytes;
    out.deviceOrdinal = requestedOrdinal_;
    out.kind = kind;

    if (!query) return true;

    uint64_t q[2]{};
    // All production callers invoke finalizeInterval after the associated
    // submission fence has completed.  Waiting again on a timestamp query is
    // unnecessary and, on some AMD/Vulkan driver paths, can block forever
    // even though the work fence is signaled.  Keep this telemetry read
    // non-blocking: missing timestamps make the interval uncalibrated, never
    // stall model execution.
    const VkResult vr = vkGetQueryPoolResults(
        device_, query, 0, 2, sizeof(q), q, sizeof(uint64_t),
        VK_QUERY_RESULT_64_BIT);
    if (vr != VK_SUCCESS) return false;

    uint64_t s = 0, e = 0;
    if (calibrateTick(q[0], s) && calibrateTick(q[1], e) && e >= s) {
        out.gpuStartNs = s;
        out.gpuEndNs = e;
        out.calibrated = true;
    }
    return true;
}

void VulkanCompute::recordInterval(const GpuWorkInterval& interval) {
    std::lock_guard<std::mutex> lock(intervalMu_);
    intervals_.push_back(interval);
    while (intervals_.size() > 256) intervals_.pop_front();
}

void VulkanCompute::releaseOneShot(const OneShotHandles& h) noexcept {
    // NOTE: endSubmitWait() owns the VkFence it creates internally — destroy it here.
    // The caller retains ownership of VkCommandBuffer (allocated from commandPool_
    // via beginCommand) and VkQueryPool (created via beginCommand) and is
    // responsible for freeing them. Destroying cmd/query here would double-free
    // with caller-side cleanup, causing 0xC0000409 heap corruption.
    if (h.fence) vkDestroyFence(device_, h.fence, nullptr);
}

// RAWRXD_VULKAN_RESOURCE_LIFETIME_022 — bounded submission provenance (Track A).
// Records the last N submissions (monotonic seq, work kind, bytes, submit/wait
// VkResult) so the last successful and first failed submission can be identified
// on device loss. Logging only; no resource-state changes.
namespace {
struct D2SubmitRec { unsigned long long seq; unsigned kind; unsigned long long bytes; int submitVk; int waitVk; };
D2SubmitRec g_d2Ring[16];
unsigned g_d2RingPos = 0;
std::mutex g_d2RingMu;
void D2SubmitRecord(unsigned long long seq, unsigned kind, unsigned long long bytes, int submitVk, int waitVk) {
    std::lock_guard<std::mutex> lk(g_d2RingMu);
    g_d2Ring[g_d2RingPos % 16] = D2SubmitRec{seq, kind, bytes, submitVk, waitVk};
    ++g_d2RingPos;
}
void D2SubmitDump(const char* why) {
    std::lock_guard<std::mutex> lk(g_d2RingMu);
    const unsigned pos = g_d2RingPos;
    std::fprintf(stderr, "[GPU] SUBMIT_RING_DUMP why=%s count=%u\n", why, pos);
    for (unsigned i = 0; i < 16 && i < pos; ++i) {
        const D2SubmitRec& e = g_d2Ring[(pos - 1 - i) % 16];
        std::fprintf(stderr,
            "[GPU] SUBMIT_RING seq=%llu kind=%u bytes=%llu submitVk=%d waitVk=%d\n",
            e.seq, e.kind, e.bytes, e.submitVk, e.waitVk);
    }
    std::fflush(stderr);
}
} // namespace

bool VulkanCompute::endSubmitWait(
    VkCommandBuffer cmd, VkQueryPool query,
    GpuWorkKind kind, uint64_t bytes, uint64_t epoch,
    GpuWorkInterval* interval, uint64_t timeoutNs)
{
    const bool trace = std::getenv("DEEP2_SUBMIT_TRACE") != nullptr;
    static std::atomic<uint64_t> traceSequence{0};
    const uint64_t traceId = trace ? traceSequence.fetch_add(1, std::memory_order_relaxed) + 1 : 0;
    static std::atomic<uint64_t> traceThreadSequence{0};
    static thread_local uint64_t traceThreadId = 0;
    if (trace && !traceThreadId) traceThreadId = traceThreadSequence.fetch_add(1, std::memory_order_relaxed) + 1;
    static thread_local unsigned submitDepth = 0;
    struct SubmitDepthScope {
        unsigned& depth;
        explicit SubmitDepthScope(unsigned& d) noexcept : depth(d) { ++depth; }
        ~SubmitDepthScope() { --depth; }
    } depthScope(submitDepth);
    const uint64_t traceStart = trace ? nowNs() : 0;
    uint64_t tracePrevious = traceStart;
    auto stage = [&](const char* name, int rc = 0) {
        if (trace) {
            const uint64_t stamp = nowNs();
            std::fprintf(stderr, "[ESW] id=%llu thread=%llu depth=%u backend=%p cmd=%p kind=%u bytes=%llu stage=%s rc=%d ns=%llu elapsed_ns=%llu stage_delta_ns=%llu epoch=%llu timeout_ns=%llu\n",
                (unsigned long long)traceId, (unsigned long long)traceThreadId, submitDepth,
                static_cast<void*>(this), (void*)cmd, static_cast<unsigned>(kind),
                (unsigned long long)bytes, name, rc, (unsigned long long)stamp,
                (unsigned long long)(stamp - traceStart),
                (unsigned long long)(stamp - tracePrevious),
                (unsigned long long)epoch, (unsigned long long)timeoutNs);
            tracePrevious = stamp;
            std::fflush(stderr);
        }
    };
    stage("api_lock_begin");
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    stage("api_lock_end");
    if (trace) {
        std::fprintf(stderr, "[ESW_INSTR] stage=after_api_lock cmd=%p device=%p\n", (void*)cmd, (void*)device_);
        std::fflush(stderr);
    }
    if (!cmd || !device_) { stage("invalid_handles", -1); return false; }
    // D03-F: request-scoped submission/fence accounting. The guard bumps
    // MOE_GPU_SUBMISSIONS on entry and MOE_GPU_FENCE_WAITS on exit only when
    // this call actually blocked on a fence (set just before the wait below).
    MoeSubmitGuard moeSubmitGuard;
    {
        static std::atomic<uint64_t> s_eswEnter{0};
        if (s_eswEnter.fetch_add(1) == 0) {
            std::fprintf(stderr,
                "[rawrxd.perf.v1][T05] endSubmitWait ENTER addr=%p enabled=%d\n",
                rawrxd::perf::Recorder::instance().addr(),
                (int)rawrxd::perf::Recorder::instance().enabled());
            std::fflush(stderr);
        }
    }
    if (trace) {
        std::fprintf(stderr, "[ESW_INSTR] stage=after_enter_log oneShotBlocked=%d deviceLost=%d\n",
            OneShotBlocked() ? 1 : 0, DeviceIsLost() ? 1 : 0);
        std::fflush(stderr);
    }
    const auto discardUnsubmitted = [&]() noexcept {
        // Do NOT free cmd/query here — callers own those handles and free them
        // on both success and error returns from endSubmitWait().
        // endSubmitWait() only owns the internally-created VkFence, which is
        // destroyed via releaseOneShot() on success or explicitly below on
        // each failure path after fence creation.
    };
    // RAWRXD_GUARD_5: once the device has been lost, refuse every further
    // submission so callers fail fast instead of executing on a dead queue.
    // Reuses the existing deviceLostCount_ marker (no second flag).
    if (OneShotBlocked() || DeviceIsLost()) {
        std::fprintf(stderr, "[GPU] endSubmitWait refused: device_lost=%llu\n",
                     (unsigned long long)device_lost_.load());
        std::fflush(stderr);
        discardUnsubmitted();
        stage("refused_device_or_ownership", -1);
        return false;
    }
    std::unique_lock<std::recursive_mutex> globalLock;
    const bool globalSerial = GlobalGpuSerialEnabled();
    uint64_t globalSeq = 0;
    if (globalSerial) {
        stage("global_lock_begin");
        globalLock = std::unique_lock<std::recursive_mutex>(g_gpuSubmitGate);
        stage("global_lock_end");
    }
    if (query) {
        stage("timestamp_record_begin");
        vkCmdWriteTimestamp(cmd, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, query, 1);
        stage("timestamp_record_end");
    }
    stage("end_command_begin");
    const VkResult endResult = vkEndCommandBuffer(cmd);
    stage("end_command_end", static_cast<int>(endResult));
    if (trace) {
        std::fprintf(stderr, "[ESW_INSTR] stage=after_end_command vk=%d cmd=%p\n",
            static_cast<int>(endResult), (void*)cmd);
        std::fflush(stderr);
    }
    if (endResult != VK_SUCCESS) {
        std::fprintf(stderr, "[GPU] endSubmitWait stage=end_command vk=%d\n",
                     static_cast<int>(endResult));
        std::fflush(stderr);
        (void)NoteVkResult(static_cast<int>(endResult), "presubmit");
        discardUnsubmitted();
        stage("return_end_command_failed", static_cast<int>(endResult));
        return false;
    }

    VkFenceCreateInfo fi{};
    fi.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
    VkFence fence = VK_NULL_HANDLE;
    stage("create_fence_begin");
    const VkResult fenceResult = vkCreateFence(device_, &fi, nullptr, &fence);
    stage("create_fence_end", static_cast<int>(fenceResult));
    if (trace) {
        std::fprintf(stderr, "[ESW_INSTR] stage=after_create_fence vk=%d fence=%p\n",
            static_cast<int>(fenceResult), (void*)fence);
        std::fflush(stderr);
    }
    if (fenceResult != VK_SUCCESS) {
        std::fprintf(stderr, "[GPU] endSubmitWait stage=create_fence vk=%d\n",
                     static_cast<int>(fenceResult));
        std::fflush(stderr);
        (void)NoteVkResult(static_cast<int>(fenceResult), "presubmit");
        discardUnsubmitted();
        stage("return_create_fence_failed", static_cast<int>(fenceResult));
        return false;
    }

    VkSubmitInfo si{};
    si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount = 1;
    si.pCommandBuffers = &cmd;

    // Own the handles before attempting queue submission. The slot requires
    // no heap allocation during failure handling and blocks reuse until drain.
    // The returned ticket binds Complete() to THIS acquisition (S9.02).
    stage("ownership_begin");
    const uint64_t oneShotTicket =
        oneShot_.Acquire({cmd, query, fence}, deviceGeneration_);
    stage("ownership_end", oneShotTicket ? 0 : -1);
    if (trace) { std::fprintf(stderr, "[ESW_INSTR] after_acquire ticket=%llu\n", (unsigned long long)oneShotTicket); std::fflush(stderr); }
    if (!oneShotTicket) {
        discardUnsubmitted();
        vkDestroyFence(device_, fence, nullptr);
        stage("return_ownership_refused", -1);
        return false;
    }
    if (trace) {
        std::fprintf(stderr,
            "SUBMIT_TRACE kind=endSubmitWait dependency=FENCE_WAIT necessary=1 "
            "work_kind=%u bytes=%llu fused=%d\n",
            static_cast<unsigned>(kind),
            static_cast<unsigned long long>(bytes),
            fused_ ? 1 : 0);
        std::fflush(stderr);
    }
    if (globalSerial) {
        globalSeq = ++g_gpuSubmitSequence;
        const uint32_t prior = g_gpuInFlight.fetch_add(1);
        std::fprintf(stderr,
                     "GLOBAL_GPU_SERIAL SUBMIT_BEGIN seq=%llu cmd=%p "
                     "in_flight_before=%u\n",
                     (unsigned long long)globalSeq, (void*)cmd, prior);
        std::fflush(stderr);
    }
    if (trace) {
        std::fprintf(stderr, "[ESW_OWNERSHIP] id=%llu thread=%llu device=%p queue=%p fence=%p ticket=%llu generation=%llu\n",
            (unsigned long long)traceId, (unsigned long long)traceThreadId,
            (void*)device_, (void*)queue_, (void*)fence,
            (unsigned long long)oneShotTicket, (unsigned long long)deviceGeneration_);
        std::fflush(stderr);
    }
    stage("queue_submit_begin");
    const uint64_t submitNs = nowNs();
    VkResult submit = vkQueueSubmit(queue_, 1, &si, fence);
    const uint64_t submitReturnedNs = nowNs();
    stage("queue_submit_end", static_cast<int>(submit));
    if (trace) { std::fprintf(stderr, "[ESW_INSTR] after_queue_submit submit=%d\n", (int)submit); std::fflush(stderr); }
    if (submit != VK_SUCCESS) {
        // Submission outcome is unresolved. Destroy the internally-created
        // fence since oneShot_.Complete() / releaseOneShot() will not be
        // reached on this failure path (no ticket was acquired).
        vkDestroyFence(device_, fence, nullptr);
        // Track A: record the first FAILED submission (seq is next to be assigned)
        // and dump the ring so the last successful vs first failed is captured.
        D2SubmitRecord(queueSubmitCount_ + 1, (unsigned)kind, bytes, (int)submit, -999);
        D2SubmitDump("queue_submit_failed");
        (void)NoteVkResult(static_cast<int>(submit), "submit");
        if (globalSerial) g_gpuInFlight.fetch_sub(1);
        stage("return_submit_quarantined", static_cast<int>(submit));
        return false;
    }
    stage("mark_submitted_begin");
    oneShot_.MarkSubmitted();   // H47-C: the acquisition reached the GPU queue
    stage("mark_submitted_end");
    ++queueSubmitCount_;
    if (globalSerial) {
        std::fprintf(stderr,
                     "GLOBAL_GPU_SERIAL SUBMIT_END seq=%llu result=%d fence=%p\n",
                     (unsigned long long)globalSeq, (int)submit,
                     (void*)fence);
        std::fflush(stderr);
    }

    moeSubmitGuard.waited = true; // D03-F: this submission blocks on a fence
    stage("fence_wait_begin");
    const uint64_t waitStartedNs = nowNs();
    auto wait_diag = rawrxd::gpu::WaitForFenceBounded(
        reinterpret_cast<rawrxd::gpu::RawVkDevice>(device_),
        reinterpret_cast<rawrxd::gpu::RawVkFence>(fence),
        timeoutNs,
        reinterpret_cast<rawrxd::gpu::PfnVkWaitForFences>(vkWaitForFences));
    VkResult wait = static_cast<VkResult>(wait_diag.vk_result);
    const uint64_t completeNs = nowNs();
    stage("fence_wait_end", static_cast<int>(wait));
    if (trace) { std::fprintf(stderr, "[ESW_INSTR] after_fence_wait wait=%d\n", (int)wait); std::fflush(stderr); }
    if (wait == VK_TIMEOUT) stage("fence_timeout_pending", static_cast<int>(wait));
    else if (wait == VK_ERROR_DEVICE_LOST) stage("fence_device_lost", static_cast<int>(wait));
    else if (wait != VK_SUCCESS) stage("fence_wait_error", static_cast<int>(wait));
    stage("submit_record_begin");
    D2SubmitRecord(queueSubmitCount_, (unsigned)kind, bytes, (int)submit, (int)wait);
    stage("submit_record_end");
    // rawrxd.perf.v1: separate queue-submission CPU cost (P04) from fence
    // blocking (P01). Neither is labelled GPU execution.
    if (rawrxd::perf::Recorder::instance().enabled()) {
        static std::atomic<uint64_t> s_perfDbgCount{0};
        if (s_perfDbgCount.fetch_add(1) == 0) {
            std::fprintf(stderr,
                "[rawrxd.perf.v1][T05] endSubmitWait perf block REACHED "
                "recorder_addr=%p\n",
                rawrxd::perf::Recorder::instance().addr());
            std::fflush(stderr);
        }
        rawrxd::perf::Event ev;
        ev.id = 4; ev.opname = "queue_submit";
        ev.operation = static_cast<uint32_t>(kind); ev.bytes = bytes;
        ev.phase = "ModelCompute"; ev.clock_domain = "cpu_monotonic";
        ev.execution_kind = "cpu"; ev.flags = rawrxd::perf::kFlagCpuBlocking;
        ev.start_ns = submitNs;
        ev.duration_ns = submitReturnedNs - submitNs;
        ev.submission_id = static_cast<uint32_t>(queueSubmitCount_);
        rawrxd::perf::Recorder::instance().record(ev);

        rawrxd::perf::Event wv;
        wv.id = 1; wv.opname = "fence_wait";
        wv.operation = static_cast<uint32_t>(kind); wv.bytes = bytes;
        wv.phase = "ModelCompute"; wv.clock_domain = "cpu_monotonic";
        wv.execution_kind = "cpu"; wv.flags = rawrxd::perf::kFlagCpuBlocking;
        wv.start_ns = waitStartedNs;
        wv.duration_ns = completeNs - waitStartedNs;
        wv.wait_ns = completeNs - waitStartedNs;
        wv.submission_id = static_cast<uint32_t>(queueSubmitCount_);
        rawrxd::perf::Recorder::instance().record(wv);
    }
    if (globalSerial) {
        std::fprintf(stderr,
                     "GLOBAL_GPU_SERIAL WAIT_END seq=%llu result=%d\n",
                     (unsigned long long)globalSeq, (int)wait);
        std::fflush(stderr);
    }

    GpuWorkInterval wi{};
    if (wait == VK_SUCCESS) {
        stage("finalize_interval_begin");
        finalizeInterval(query, submitNs, completeNs, epoch, bytes, kind, wi);
        stage("finalize_interval_end");
        wi.queueSubmitCallNs = submitReturnedNs - submitNs;
        wi.fenceWaitWallNs = completeNs - waitStartedNs;
        stage("record_interval_begin");
        recordInterval(wi);
        stage("record_interval_end");
        if (interval) *interval = wi;
        (void)NoteVkResult(static_cast<int>(VK_SUCCESS), "ok");
    } else {
        if (wait == VK_ERROR_DEVICE_LOST) D2SubmitDump("device_lost");
        std::fprintf(stderr,
                     "[GPU] endSubmitWait stage=fence_wait vk=%d timeout_ns=%llu kind=%u bytes=%llu\n",
                     static_cast<int>(wait),
                     static_cast<unsigned long long>(timeoutNs),
                     static_cast<unsigned>(kind),
                     static_cast<unsigned long long>(bytes));
        std::fflush(stderr);
        (void)NoteVkResult(static_cast<int>(wait),
                           (wait == VK_ERROR_DEVICE_LOST) ? "device_lost"
                                                         : "fence");
    }

    stage("retire_begin");
    const bool reclaimed = oneShot_.Complete(static_cast<int>(wait), oneShotTicket,
        [this](const OneShotHandles& h) noexcept { releaseOneShot(h); });
    stage("retire_end", reclaimed ? 0 : -1);
    if (trace) { std::fprintf(stderr, "[ESW_INSTR] after_complete reclaimed=%d\n", reclaimed ? 1 : 0); std::fflush(stderr); }
    if (!reclaimed) {
        std::fprintf(stderr, "[GPU] endSubmitWait owned quarantine vk=%d\n",
                     static_cast<int>(wait));
        std::fflush(stderr);
    }
    if (globalSerial) {
        g_gpuInFlight.fetch_sub(1);
        std::fprintf(stderr, "GLOBAL_GPU_SERIAL RELEASE seq=%llu\n",
                     (unsigned long long)globalSeq);
        std::fflush(stderr);
    }
    // Return the actual wait result so callers know whether the GPU work
    // completed.  On VK_SUCCESS the OneShot slot is released and reopened.
    // On VK_TIMEOUT or VK_ERROR_DEVICE_LOST the slot is quarantined: resources
    // are retained (GPU may still reference them) and reuse is blocked until
    // cleanup() performs controlled teardown via DrainQuarantined. The caller
    // must not treat a timed-out fence as successful.
    struct ReturnMarker {
        ~ReturnMarker() noexcept {
            std::fprintf(stderr, "[ESW_INSTR] stage=endSubmitWait_destroying_locals result=%d\n", result);
            std::fflush(stderr);
        }
        int result;
    } returnMarker{static_cast<int>(wait == VK_SUCCESS ? 0 : -1)};
    stage("return", wait == VK_SUCCESS ? 0 : -1);
    if (trace) { std::fprintf(stderr, "[ESW_INSTR] before_return result=%d\n", wait == VK_SUCCESS ? 1 : 0); std::fflush(stderr); }
    return wait == VK_SUCCESS;
}

// Gate-protected submit helper. The caller MUST hold g_gpuSubmitGate when
// vkQueueSubmit and decrements it on submit failure. On success the caller
// owns the in_flight reference and must decrement it via the ticket's
// inFlight_ flag in the corresponding wait/cancel path (or at function end
// for synchronous submit+wait sites).
VkResult VulkanCompute::gatedSubmit(
    VkQueue queue, const VkSubmitInfo* si, VkFence fence)
{
    const bool globalSerial = GlobalGpuSerialEnabled();
    uint64_t globalSeq = 0;
    if (globalSerial) {
        globalSeq = ++g_gpuSubmitSequence;
        const uint32_t prior = g_gpuInFlight.fetch_add(1);
        std::fprintf(stderr,
                     "GLOBAL_GPU_SERIAL SUBMIT_BEGIN seq=%llu in_flight_before=%u\n",
                     (unsigned long long)globalSeq, prior);
        std::fflush(stderr);
    }
    VkResult result = vkQueueSubmit(queue, 1, si, fence);
    if (result != VK_SUCCESS) {
        std::fprintf(stderr, "[GPU] gatedSubmit stage=queue_submit vk=%d\n",
                     static_cast<int>(result));
        std::fflush(stderr);
        (void)NoteVkResult(static_cast<int>(result), "submit");
        if (globalSerial) g_gpuInFlight.fetch_sub(1);
        return result;
    }
    ++queueSubmitCount_;
    if (globalSerial) {
        std::fprintf(stderr,
                     "GLOBAL_GPU_SERIAL SUBMIT_END seq=%llu result=%d fence=%p\n",
                     (unsigned long long)globalSeq, (int)result,
                     (void*)fence);
        std::fflush(stderr);
    }
    return VK_SUCCESS;
}

void VulkanCompute::recordComputeBarrier(VkCommandBuffer cmd) {
    VkMemoryBarrier mb{};
    mb.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER;
    mb.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT | VK_ACCESS_TRANSFER_WRITE_BIT;
    mb.dstAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT |
                       VK_ACCESS_TRANSFER_READ_BIT | VK_ACCESS_TRANSFER_WRITE_BIT;
    vkCmdPipelineBarrier(
        cmd,
        VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_TRANSFER_BIT,
        VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_TRANSFER_BIT,
        0, 1, &mb, 0, nullptr, 0, nullptr);
}

bool VulkanCompute::recordCopy(
    VkCommandBuffer cmd, const DeviceBuf& src, DeviceBuf& dst,
    VkDeviceSize bytes, VkDeviceSize srcOffset, VkDeviceSize dstOffset)
{
    if (!cmd || !src || !dst ||
        !Transfer::RangeFits(src.size, srcOffset, bytes) ||
        !Transfer::RangeFits(dst.size, dstOffset, bytes))
        return false;
    VkBufferCopy c{};
    c.srcOffset = srcOffset;
    c.dstOffset = dstOffset;
    c.size = bytes;
    // Copies commonly consume results produced by a prior compute submission
    // (notably the MoE FFN arena).  Queue ordering alone is not a memory
    // dependency; make shader/transfer writes visible to the transfer read
    // before recording the copy.  Keep the existing post-copy barrier below
    // for consumers of the destination buffer.
    VkMemoryBarrier before{};
    before.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER;
    before.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT |
                           VK_ACCESS_TRANSFER_WRITE_BIT;
    before.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
    vkCmdPipelineBarrier(
        cmd,
        VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_TRANSFER_BIT,
        VK_PIPELINE_STAGE_TRANSFER_BIT,
        0, 1, &before, 0, nullptr, 0, nullptr);
    vkCmdCopyBuffer(cmd, src.buffer, dst.buffer, 1, &c);
    recordComputeBarrier(cmd);
    return true;
}

VkDescriptorSet VulkanCompute::getOpsDescriptor(
    DeviceBuf& a,DeviceBuf& b,DeviceBuf& c,DeviceBuf& d)
{
    DescriptorKey key{a.id,b.id,c.id,d.id};
    auto hit=opsDescriptorCache_.find(key);
    if(hit!=opsDescriptorCache_.end()) return hit->second;

    VkDescriptorSetAllocateInfo ai{};
    ai.sType=VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    ai.descriptorPool=descriptorPool_;
    ai.descriptorSetCount=1;
    ai.pSetLayouts=&opsSetLayout_;
    VkDescriptorSet set=VK_NULL_HANDLE;
    if(vkAllocateDescriptorSets(device_,&ai,&set)!=VK_SUCCESS)
        return VK_NULL_HANDLE;

    DeviceBuf* bufs[4]={&a,&b,&c,&d};
    VkDescriptorBufferInfo bi[4]{};
    VkWriteDescriptorSet wr[4]{};
    for(uint32_t i=0;i<4;++i){
        bi[i].buffer=bufs[i]->buffer;
        bi[i].offset=0;
        bi[i].range=bufs[i]->size;
        wr[i].sType=VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
        wr[i].dstSet=set;
        wr[i].dstBinding=i;
        wr[i].descriptorCount=1;
        wr[i].descriptorType=VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        wr[i].pBufferInfo=&bi[i];
    }
    vkUpdateDescriptorSets(device_,4,wr,0,nullptr);
    opsDescriptorCache_.emplace(key,set);
    return set;
}

VkDescriptorSet VulkanCompute::getQuantDescriptor(
    DeviceBuf& w,DeviceBuf& in,DeviceBuf& out)
{
    DescriptorKey key{w.id,in.id,out.id,0};
    auto hit=quantDescriptorCache_.find(key);
    if(hit!=quantDescriptorCache_.end()) return hit->second;

    VkDescriptorSetAllocateInfo ai{};
    ai.sType=VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    ai.descriptorPool=descriptorPool_;
    ai.descriptorSetCount=1;
    ai.pSetLayouts=&qSetLayout_;
    VkDescriptorSet set=VK_NULL_HANDLE;
    const VkResult allocRes = vkAllocateDescriptorSets(device_,&ai,&set);
    if(allocRes!=VK_SUCCESS){
        std::fprintf(stderr,
            "[DESC_ALLOC_FAIL] getQuantDescriptor res=%d pool=%p layout=%p "
            "w=%llu in=%llu out=%llu\n",
            static_cast<int>(allocRes), (void*)descriptorPool_,
            (void*)qSetLayout_, (unsigned long long)w.size,
            (unsigned long long)in.size, (unsigned long long)out.size);
        return VK_NULL_HANDLE;
    }
    DeviceBuf* bufs[3]={&w,&in,&out};
    VkDescriptorBufferInfo bi[3]{};
    VkWriteDescriptorSet wr[3]{};
    for(uint32_t i=0;i<3;++i){
        bi[i].buffer=bufs[i]->buffer;
        bi[i].offset=0;
        bi[i].range=bufs[i]->size;
        wr[i].sType=VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
        wr[i].dstSet=set;
        wr[i].dstBinding=i;
        wr[i].descriptorCount=1;
        wr[i].descriptorType=VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        wr[i].pBufferInfo=&bi[i];
    }
    vkUpdateDescriptorSets(device_,3,wr,0,nullptr);
    quantDescriptorCache_.emplace(key,set);
    return set;
}

VkDescriptorSet VulkanCompute::getQuantDescriptorRange(
    DeviceBuf& w, VkDeviceSize wOffset, VkDeviceSize wRange,
    DeviceBuf& in, DeviceBuf& out)
{
    // DEEP2_COLD_ROW_RACE_001: storage descriptor over a byte RANGE of a
    // (partially promoted) weight buffer so the shader's row indexing
    // starts at rowBase. Range descriptors are never cached: the caller's
    // lane frees them after the fence (vkFreeDescriptorSets), so RCU
    // retirement can never strand a descriptor at a destroyed buffer.
    if (!w || !in || !out || wRange == 0 || wOffset + wRange > w.size)
        return VK_NULL_HANDLE;
    VkDescriptorSetAllocateInfo ai{};
    ai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    ai.descriptorPool = descriptorPool_;
    ai.descriptorSetCount = 1;
    ai.pSetLayouts = &qSetLayout_;
    VkDescriptorSet set = VK_NULL_HANDLE;
    if (vkAllocateDescriptorSets(device_, &ai, &set) != VK_SUCCESS)
        return VK_NULL_HANDLE;
    ++rangedSetAllocs_; // DEEP2_HOT_RESIDENCY_RUNTIME_001 zero-growth gate

    VkDescriptorBufferInfo bi[3]{};
    VkWriteDescriptorSet wr[3]{};
    DeviceBuf* bufs[3] = {&w, &in, &out};
    for (uint32_t i = 0; i < 3; ++i) {
        bi[i].buffer = bufs[i]->buffer;
        bi[i].offset = i == 0 ? wOffset : 0;
        bi[i].range = i == 0 ? wRange : bufs[i]->size;
        wr[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
        wr[i].dstSet = set;
        wr[i].dstBinding = i;
        wr[i].descriptorCount = 1;
        wr[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        wr[i].pBufferInfo = &bi[i];
    }
    vkUpdateDescriptorSets(device_, 3, wr, 0, nullptr);
    return set;
}

// G-stream: descriptor binding the OUTPUT buffer at a byte offset so a tiled
// dispatch writes its rows to the correct arena slice. Not cached.
VkDescriptorSet VulkanCompute::getQuantDescriptorOut(
    DeviceBuf& w, DeviceBuf& in, DeviceBuf& out,
    VkDeviceSize outOffset, VkDeviceSize outRange)
{
    if (!w || !in || !out || outRange == 0 || outOffset + outRange > out.size)
        return VK_NULL_HANDLE;
    VkDescriptorSetAllocateInfo ai{};
    ai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    ai.descriptorPool = descriptorPool_;
    ai.descriptorSetCount = 1;
    ai.pSetLayouts = &qSetLayout_;
    VkDescriptorSet set = VK_NULL_HANDLE;
    if (vkAllocateDescriptorSets(device_, &ai, &set) != VK_SUCCESS)
        return VK_NULL_HANDLE;
    VkDescriptorBufferInfo bi[3]{};
    VkWriteDescriptorSet wr[3]{};
    DeviceBuf* bufs[3] = {&w, &in, &out};
    for (uint32_t i = 0; i < 3; ++i) {
        bi[i].buffer = bufs[i]->buffer;
        bi[i].offset = (i == 2) ? outOffset : 0;
        bi[i].range  = (i == 2) ? outRange  : bufs[i]->size;
        wr[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
        wr[i].dstSet = set;
        wr[i].dstBinding = i;
        wr[i].descriptorCount = 1;
        wr[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        wr[i].pBufferInfo = &bi[i];
    }
    vkUpdateDescriptorSets(device_, 3, wr, 0, nullptr);
    return set;
}

// ============================================================================
// Canonical GPU MoE top-k (deep2_moe_topk.spv). Device-resident routing that
// reproduces moe::Route exactly; consumes router logits on the device and
// writes selected ids + weights to device buffers (no host logits download).
// ============================================================================
bool VulkanCompute::EnsureMoeTopKPipeline() {
    if (moeTopkPipeline_) return true;
    if (!device_) return false;
    VkDescriptorSetLayoutBinding b[5]{};
    for (uint32_t i = 0; i < 5; ++i) {
        b[i].binding = i;
        b[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        b[i].descriptorCount = 1;
        b[i].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    }
    VkDescriptorSetLayoutCreateInfo li{};
    li.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    li.bindingCount = 5;
    li.pBindings = b;
    if (vkCreateDescriptorSetLayout(device_, &li, nullptr, &moeTopkSetLayout_) != VK_SUCCESS) {
        moeTopkSetLayout_ = VK_NULL_HANDLE;
        return false;
    }
    const std::string spv = shaderPath("deep2_moe_topk.spv");
    if (spv.empty()) return false;
    // Persistent host-visible meta (4 uints) so callers can read the compact
    // routing record without a dedicated device->host staging copy.
    if (!moeTopkMeta_) {
        if (!createBuffer(16, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
                          VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                          VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
                          moeTopkMeta_))
            return false;
    }
    return createPipelineFromFile(spv, moeTopkSetLayout_, sizeof(MoeTopKPush),
                                  moeTopkPipelineLayout_, moeTopkPipeline_);
}

void VulkanCompute::DestroyMoeTopKPipeline() noexcept {
    if (!device_) return;
    if (moeTopkPipeline_)      vkDestroyPipeline(device_, moeTopkPipeline_, nullptr);
    if (moeTopkPipelineLayout_) vkDestroyPipelineLayout(device_, moeTopkPipelineLayout_, nullptr);
    if (moeTopkSetLayout_)     vkDestroyDescriptorSetLayout(device_, moeTopkSetLayout_, nullptr);
    if (moeTopkMeta_)          destroyBuffer(moeTopkMeta_);
    if (moeTopkBias_)          destroyBuffer(moeTopkBias_);
    moeTopkPipeline_ = VK_NULL_HANDLE;
    moeTopkPipelineLayout_ = VK_NULL_HANDLE;
    moeTopkSetLayout_ = VK_NULL_HANDLE;
    moeTopkMeta_ = DeviceBuf{};
    moeTopkBias_ = DeviceBuf{};
}

VkDescriptorSet VulkanCompute::getMoeTopkDescriptor(
    DeviceBuf& logits, DeviceBuf& bias, DeviceBuf& ids,
    DeviceBuf& weights, DeviceBuf& meta)
{
    // When no correction bias is present the shader never reads binding 1, so
    // bind the logits buffer there to keep the descriptor valid.
    DeviceBuf* biasPtr = bias ? &bias : &logits;
    VkDescriptorSetAllocateInfo ai{};
    ai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    ai.descriptorPool = descriptorPool_;
    ai.descriptorSetCount = 1;
    ai.pSetLayouts = &moeTopkSetLayout_;
    VkDescriptorSet set = VK_NULL_HANDLE;
    if (vkAllocateDescriptorSets(device_, &ai, &set) != VK_SUCCESS)
        return VK_NULL_HANDLE;

    DeviceBuf* bufs[5] = { &logits, biasPtr, &ids, &weights, &meta };
    VkDescriptorBufferInfo bi[5]{};
    VkWriteDescriptorSet wr[5]{};
    for (uint32_t i = 0; i < 5; ++i) {
        bi[i].buffer = bufs[i]->buffer;
        bi[i].offset = 0;
        bi[i].range = bufs[i]->size;
        wr[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
        wr[i].dstSet = set;
        wr[i].dstBinding = i;
        wr[i].descriptorCount = 1;
        wr[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        wr[i].pBufferInfo = &bi[i];
    }
    vkUpdateDescriptorSets(device_, 5, wr, 0, nullptr);
    return set;
}

bool VulkanCompute::DispatchMoeTopK(
    DeviceBuf& logits, DeviceBuf& bias, DeviceBuf& ids,
    DeviceBuf& weights, DeviceBuf& meta,
    const MoeTopKPush& push, uint32_t& outK)
{
    outK = 0;
    if (lostSeq_.lost) return false;
    if (!logits || !ids || !weights || !push.numExperts || !push.topK)
        return false;
    if (!EnsureMoeTopKPipeline()) return false;

    DeviceBuf* metaPtr = meta ? &meta : &moeTopkMeta_;
    VkCommandBuffer cmd = fusedCmd_;
    VkQueryPool query = fusedQuery_;
    const bool own = !fused_;
    if (own && !beginCommand(cmd, query, true)) return false;

    VkDescriptorSet set = getMoeTopkDescriptor(logits, bias, ids, weights, *metaPtr);
    if (set == VK_NULL_HANDLE) {
        if (own) vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
        return false;
    }
    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, moeTopkPipeline_);
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE,
                            moeTopkPipelineLayout_, 0, 1, &set, 0, nullptr);
    vkCmdPushConstants(cmd, moeTopkPipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT,
                       0, sizeof(MoeTopKPush), &push);
    vkCmdDispatch(cmd, 1, 1, 1);
    recordComputeBarrier(cmd);
    if (own && !endSubmitWait(cmd, query, GpuWorkKind::ModelCompute, 0,
                              workEpoch_, nullptr))
        return false;

    outK = (push.topK < push.numExperts) ? push.topK : push.numExperts;
    return true;
}

bool VulkanCompute::DispatchMoeTopKHostBias(
    DeviceBuf& logits, const float* hostBias, uint32_t nExp,
    const MoeTopKPush& pushIn, DeviceBuf& ids, DeviceBuf& weights,
    uint32_t& outK)
{
    outK = 0;
    if (!logits || !ids || !weights || !pushIn.numExperts || !pushIn.topK)
        return false;
    if (!EnsureMoeTopKPipeline()) return false;

    MoeTopKPush push = pushIn;
    DeviceBuf biasBuf;
    if (hostBias && nExp) {
        const VkDeviceSize bytes = static_cast<VkDeviceSize>(nExp) * sizeof(float);
        if (!moeTopkBias_ || moeTopkBias_.size < bytes) {
            if (moeTopkBias_) destroyBuffer(moeTopkBias_);
            if (!createBuffer(bytes, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT, 0,
                              moeTopkBias_))
                return false;
        }
        if (!uploadToBuffer(moeTopkBias_, hostBias, bytes)) return false;
        push.hasBias = 1;
        biasBuf = moeTopkBias_;
    }
    // meta defaults to the persistent host-visible buffer.
    return DispatchMoeTopK(logits, biasBuf, ids, weights, moeTopkMeta_, push, outK);
}

bool VulkanCompute::DispatchMoeTopKDevice(
    DeviceBuf& logits, const float* hostBias, uint32_t nExp, uint32_t topK,
    uint32_t scoring, uint32_t nGroup, uint32_t topkGroup, uint32_t normTopkProb,
    uint32_t retainedExperts, float routedScalingFactor,
    DeviceBuf& ids, DeviceBuf& weights, uint32_t& outK)
{
    MoeTopKPush push;
    push.numExperts = nExp;
    push.topK = topK;
    push.scoring = scoring;
    push.nGroup = (nGroup > 0) ? nGroup : 1u;
    push.topkGroup = topkGroup;
    push.normTopkProb = normTopkProb;
    push.retainedExperts = retainedExperts;
    push.routedScalingFactor = routedScalingFactor;
    return DispatchMoeTopKHostBias(logits, hostBias, nExp, push, ids, weights, outK);
}

bool VulkanCompute::DownloadMoeTopKRecord(
    DeviceBuf& ids, DeviceBuf& weights, std::vector<int>& outIds,
    std::vector<float>& outW, uint32_t& actualK)
{
    actualK = 0;
    uint32_t m[4] = {0, 0, 0, 0};
    if (moeTopkMeta_) {
        if (!DownloadBufIsolated(moeTopkMeta_, m, sizeof(m))) return false;
    }
    actualK = (m[0] > 0) ? m[0] : 0;
    outIds.assign(actualK, -1);
    outW.assign(actualK, 0.0f);
    if (actualK) {
        if (!DownloadBufIsolated(ids, outIds.data(),
                                 static_cast<size_t>(actualK) * sizeof(int)))
            return false;
        if (!DownloadVector(weights, outW.data(), actualK)) return false;
    }
    return true;
}

bool VulkanCompute::DispatchGemvQuantLmHead(
    int type, const void* packed, size_t bytes, DeviceBuf& input,
    uint32_t rows, uint32_t cols, uint64_t cacheKey, float* output)
{
    if (!output || rows == 0) return false;
    DeviceBuf* deviceOutput = nullptr;
    if (!DispatchGemvQuantLmHeadDevice(type, packed, bytes, input, rows, cols,
                                       cacheKey, deviceOutput))
        return false;
    return DownloadVector(*deviceOutput, output, rows);
}

bool VulkanCompute::DispatchGemvQuantLmHeadDevice(
    int type, const void* packed, size_t bytes, DeviceBuf& input,
    uint32_t rows, uint32_t cols, uint64_t cacheKey, DeviceBuf*& output)
{
    output = nullptr;
    if (!packed || bytes == 0 || !input || rows == 0 || cols == 0) return false;
    const VkDeviceSize need = static_cast<VkDeviceSize>(rows) * sizeof(float);
    if (!lmHeadOut_ || lmHeadOut_.size < need) {
        if (lmHeadOut_) destroyBuffer(lmHeadOut_);
        const VkBufferUsageFlags u =
            VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
            VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
            VK_BUFFER_USAGE_TRANSFER_DST_BIT;
        if (!createBuffer(need, u, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, lmHeadOut_))
            return false;
    }

    // GGML_TYPE_F32 is a dense row-major matrix, not a quantized payload.
    // Keep it on the existing native F32 Vulkan GEMV path; sending it through
    // DispatchGemvQuant would reject type 0 before any GPU work is recorded.
    if (type == 0) {
        if (rows > std::numeric_limits<size_t>::max() / cols ||
            static_cast<size_t>(rows) * static_cast<size_t>(cols) >
                std::numeric_limits<size_t>::max() / sizeof(float))
            return false;
        const size_t expected = static_cast<size_t>(rows) *
                                static_cast<size_t>(cols) * sizeof(float);
        if (bytes < expected) return false;
        const uint64_t key = quantWeightKey(
            cacheKey ? reinterpret_cast<const void*>(static_cast<uintptr_t>(cacheKey))
                     : packed,
            expected, type);
        DeviceBuf* resident = nullptr;
        if (!ensureWeightF32(static_cast<const float*>(packed), key, expected,
                             resident) || !resident)
            return false;
        return DispatchGemvF32Resident(*resident, input, lmHeadOut_, rows, cols)
            ? (output = &lmHeadOut_, true)
            : false;
    }
    if (!DispatchGemvQuant(type, packed, bytes, input, lmHeadOut_, rows, cols, cacheKey))
        return false;
    output = &lmHeadOut_;
    return true;
}

bool VulkanCompute::DispatchGemvQuantLmHeadArgmax(
    int type, const void* packed, size_t bytes, DeviceBuf& input,
    uint32_t rows, uint32_t cols, uint64_t cacheKey, uint32_t& token, float& value)
{
    token = 0;
    value = -FLT_MAX;
    DeviceBuf* logits = nullptr;
    if (!DispatchGemvQuantLmHeadDevice(type, packed, bytes, input, rows, cols,
                                       cacheKey, logits))
        return false;
    DeviceBuf indexBuf = AllocDeviceBuffer(sizeof(uint32_t));
    DeviceBuf valueBuf = AllocDeviceBuffer(sizeof(float));
    if (!indexBuf || !valueBuf) {
        if (indexBuf) FreeDeviceBuffer(indexBuf);
        if (valueBuf) FreeDeviceBuffer(valueBuf);
        return false;
    }
    const bool dispatched = DispatchArgmax(*logits, rows, indexBuf, valueBuf, 1);
    uint32_t index = 0;
    float selected = -FLT_MAX;
    const bool read = dispatched &&
        DownloadBufIsolated(indexBuf, &index, sizeof(index)) &&
        DownloadVector(valueBuf, &selected, 1);
    FreeDeviceBuffer(indexBuf);
    FreeDeviceBuffer(valueBuf);
    if (!read || index >= rows || !std::isfinite(selected)) return false;
    token = index;
    value = selected;
    return true;
}

// D03-F F05-D: device-resident numerical-summary greedy. Reuses the device
// logits, then runs the dedicated 6-binding summary pipeline and reads back the
// 20-byte summary (max, index, min, nonfinite count, valid count).
bool VulkanCompute::DispatchGemvQuantLmHeadArgmaxSummary(
    int type, const void* packed, size_t bytes, DeviceBuf& input,
    uint32_t rows, uint32_t cols, uint64_t cacheKey, uint32_t& token, float& value,
    float& minv, uint32_t& nfc, uint32_t& vcc)
{
    token = 0xFFFFFFFFu;
    value = -FLT_MAX;
    minv = FLT_MAX;
    nfc = 0u;
    vcc = 0u;
    DeviceBuf* logits = nullptr;
    if (!DispatchGemvQuantLmHeadDevice(type, packed, bytes, input, rows, cols,
                                       cacheKey, logits))
        return false;
    return DispatchArgmaxSummary(*logits, rows, token, value, minv, nfc, vcc);
}

// D03-F F05-G1: reusable device numerical-summary reduction over an existing
// device logits buffer. Shared by the production wrapper above and the fixtures.
bool VulkanCompute::DispatchArgmaxSummary(
    DeviceBuf& logits, uint32_t rows,
    uint32_t& token, float& value, float& minv, uint32_t& nfc, uint32_t& vcc)
{
    token = 0xFFFFFFFFu;
    value = -FLT_MAX;
    minv = FLT_MAX;
    nfc = 0u;
    vcc = 0u;
    if (!argmaxSummaryPipeline_ || !argmaxSummaryDescriptorPool_ ||
        !argmaxSummarySetLayout_ || !rows || !logits) return false;
    DeviceBuf maxBuf = AllocDeviceBuffer(sizeof(float));
    DeviceBuf idxBuf = AllocDeviceBuffer(sizeof(uint32_t));
    DeviceBuf minBuf = AllocDeviceBuffer(sizeof(float));
    DeviceBuf nfBuf  = AllocDeviceBuffer(sizeof(uint32_t));
    DeviceBuf vcBuf  = AllocDeviceBuffer(sizeof(uint32_t));
    if (!maxBuf || !idxBuf || !minBuf || !nfBuf || !vcBuf) {
        if (maxBuf) FreeDeviceBuffer(maxBuf);
        if (idxBuf) FreeDeviceBuffer(idxBuf);
        if (minBuf) FreeDeviceBuffer(minBuf);
        if (nfBuf)  FreeDeviceBuffer(nfBuf);
        if (vcBuf)  FreeDeviceBuffer(vcBuf);
        return false;
    }
    // Allocate a descriptor set from the dedicated pool.
    VkDescriptorSet set = VK_NULL_HANDLE;
    VkDescriptorSetAllocateInfo ai{};
    ai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    ai.descriptorPool = argmaxSummaryDescriptorPool_;
    ai.descriptorSetCount = 1;
    ai.pSetLayouts = &argmaxSummarySetLayout_;
    VkResult ar = vkAllocateDescriptorSets(device_, &ai, &set);
    if (ar != VK_SUCCESS || !set) {
        FreeDeviceBuffer(maxBuf); FreeDeviceBuffer(idxBuf); FreeDeviceBuffer(minBuf);
        FreeDeviceBuffer(nfBuf); FreeDeviceBuffer(vcBuf);
        return false;
    }
    DeviceBuf* bufs[6] = { &logits, &maxBuf, &idxBuf, &minBuf, &nfBuf, &vcBuf };
    VkDescriptorBufferInfo bi[6]{};
    for (uint32_t i = 0; i < 6; ++i) {
        bi[i].buffer = bufs[i]->buffer;
        bi[i].offset = 0;
        bi[i].range = bufs[i]->size;
    }
    VkWriteDescriptorSet w[6]{};
    for (uint32_t i = 0; i < 6; ++i) {
        w[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
        w[i].dstSet = set;
        w[i].dstBinding = i;
        w[i].dstArrayElement = 0;
        w[i].descriptorCount = 1;
        w[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        w[i].pBufferInfo = &bi[i];
    }
    vkUpdateDescriptorSets(device_, 6, w, 0, nullptr);

    VkCommandBuffer cmd = fusedCmd_;
    VkQueryPool query = fusedQuery_;
    const bool own = !fused_;
    if (own && !beginCommand(cmd, query, true)) {
        vkFreeDescriptorSets(device_, argmaxSummaryDescriptorPool_, 1, &set);
        FreeDeviceBuffer(maxBuf); FreeDeviceBuffer(idxBuf); FreeDeviceBuffer(minBuf);
        FreeDeviceBuffer(nfBuf); FreeDeviceBuffer(vcBuf);
        return false;
    }
    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, argmaxSummaryPipeline_);
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE,
        argmaxSummaryPipelineLayout_, 0, 1, &set, 0, nullptr);
    ArgmaxPush p{rows, 1u};
    vkCmdPushConstants(cmd, argmaxSummaryPipelineLayout_,
        VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(p), &p);
    vkCmdDispatch(cmd, 1u, 1, 1);
    recordComputeBarrier(cmd);
    bool ok = true;
    if (own)
        ok = endSubmitWait(cmd, query, GpuWorkKind::ModelCompute, 0, workEpoch_, nullptr);
    uint32_t index = 0xFFFFFFFFu;
    float mx = -FLT_MAX, mn = FLT_MAX;
    uint32_t nf = 0, vc = 0;
    if (ok) {
        // D03-F Sprint 04 (B02): consolidated 20-byte readback. One staging
        // allocation, one submission, one fence wait instead of five isolated
        // DownloadBufIsolated calls. Logical layout (per the shader contract):
        //   0: float32 maximum
        //   4: uint32  maximum index
        //   8: float32 minimum
        //  12: uint32  nonfinite count
        //  16: uint32  valid count
        struct Summary20 {
            float mx; uint32_t idx;
            float mn; uint32_t nf; uint32_t vc;
        } s{};
        static_assert(sizeof(Summary20) == 20, "summary layout must be 20 bytes");
        const DeviceBuf srcs[5] = { maxBuf, idxBuf, minBuf, nfBuf, vcBuf };
        const size_t sizes[5] = { sizeof(float), sizeof(uint32_t),
                                  sizeof(float), sizeof(uint32_t), sizeof(uint32_t) };
        const VkDeviceSize offs[5] = { 0, 4, 8, 12, 16 };
        ok = DownloadBufsConsolidated(srcs, sizes, offs, 5, &s, sizeof(s));
        if (ok) {
            mx = s.mx; index = s.idx; mn = s.mn; nf = s.nf; vc = s.vc;
        }
    }
    vkFreeDescriptorSets(device_, argmaxSummaryDescriptorPool_, 1, &set);
    FreeDeviceBuffer(maxBuf); FreeDeviceBuffer(idxBuf); FreeDeviceBuffer(minBuf);
    FreeDeviceBuffer(nfBuf); FreeDeviceBuffer(vcBuf);
    if (!ok || index >= rows) return false;
    token = index;
    value = mx;
    minv = mn;
    nfc = nf;
    vcc = vc;
    return true;
}

bool VulkanCompute::DispatchGemvQuantLargeInput(
    int type, const void* packed, size_t bytes, const float* input,
    uint32_t rows, uint32_t cols, uint64_t cacheKey, float* output)
{
    if (!input || !output || rows == 0 || cols == 0) return false;
    const VkDeviceSize inBytes = static_cast<VkDeviceSize>(cols) * sizeof(float);
    if (!largeGemvIn_ || largeGemvIn_.size < inBytes) {
        if (largeGemvIn_) destroyBuffer(largeGemvIn_);
        const VkBufferUsageFlags u =
            VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
            VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
            VK_BUFFER_USAGE_TRANSFER_DST_BIT;
        if (!createBuffer(inBytes, u, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, largeGemvIn_))
            return false;
    }
    if (!UploadVector(largeGemvIn_, input, cols)) return false;
    return DispatchGemvQuantLmHead(type, packed, bytes, largeGemvIn_, rows, cols, cacheKey, output);
}

// G-stream: cached device minStorageBufferOffsetAlignment (spec min 256).
VkDeviceSize VulkanCompute::minStorageBufferOffsetAlignment() {
    if (minStorageBufferOffsetAlignment_ == 0 && physical_) {
        VkPhysicalDeviceProperties p{};
        vkGetPhysicalDeviceProperties(physical_, &p);
        minStorageBufferOffsetAlignment_ = p.limits.minStorageBufferOffsetAlignment;
    }
    return minStorageBufferOffsetAlignment_ ? minStorageBufferOffsetAlignment_ : 256u;
}

// V01: request-scoped device-state allocation (zero-initialized).
VulkanCompute::DeviceBuf VulkanCompute::AllocDeviceBuffer(size_t bytes)
{
    DeviceBuf b{};
    if (bytes == 0 || lostSeq_.lost) return b;
    if (!createBuffer(bytes,
                      VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
                      VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
                      VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, b))
        return DeviceBuf{};
    VkCommandBuffer cmd = fusedCmd_;
    VkQueryPool query = fusedQuery_;
    const bool own = !fused_;
    if (own && !beginCommand(cmd, query, true)) { destroyBuffer(b); return DeviceBuf{}; }
    vkCmdFillBuffer(cmd, b.buffer, 0, static_cast<VkDeviceSize>(bytes), 0);
    recordComputeBarrier(cmd);
    if (own && !endSubmitWait(cmd, query, GpuWorkKind::ModelCompute, 0, workEpoch_, nullptr)) {
        destroyBuffer(b);
        return DeviceBuf{};
    }
    return b;
}

void VulkanCompute::FreeDeviceBuffer(DeviceBuf& buf)
{
    if (!buf) return;
    if (fused_) {
        // V01-C: a fused command buffer still references this storage; defer
        // the free until the fused fence signals (DrainPendingAssemblyReclaim).
        std::lock_guard<std::mutex> lk(assemblyReclaimMu_);
        pendingDeviceBufferFrees_.push_back(buf);
        buf = DeviceBuf{};
        return;
    }
    destroyBuffer(buf);
    buf = DeviceBuf{};
}

// V02: lazy one-time pipeline creation (4-binding set layout).
bool VulkanCompute::EnsureSsmNormPipeline()
{
    if (ssmNormPipeline_) return true;
    if (!device_) return false;
    VkDescriptorSetLayoutBinding bindings[4]{};
    for (uint32_t i = 0; i < 4; ++i) {
        bindings[i].binding = i;
        bindings[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        bindings[i].descriptorCount = 1;
        bindings[i].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    }
    VkDescriptorSetLayoutCreateInfo li{};
    li.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    li.bindingCount = 4;
    li.pBindings = bindings;
    if (vkCreateDescriptorSetLayout(device_, &li, nullptr, &ssmNormSetLayout_) != VK_SUCCESS)
        return false;
    const std::string spv = shaderPath("deep2_ssm_norm.spv");
    if (spv.empty()) return false;
    return createPipelineFromFile(spv, ssmNormSetLayout_, sizeof(SsmNormPush),
                                  ssmNormPipelineLayout_, ssmNormPipeline_);
}

// V02: native group-local gated RMSNorm.
bool VulkanCompute::DispatchGroupedGatedRmsNorm(DeviceBuf& x, DeviceBuf& z, DeviceBuf& w,
                                               DeviceBuf& out, uint32_t D, uint32_t G, float eps)
{
    if (lostSeq_.lost || D == 0 || G == 0 || (D % G) != 0 || !(eps > 0.0f) ||
        !x || !z || !w || !out) return false;
    const size_t need = static_cast<size_t>(D) * sizeof(float);
    if (x.size < need || z.size < need || w.size < need || out.size < need) return false;
    if (!EnsureSsmNormPipeline()) return false;

    VkCommandBuffer cmd = fusedCmd_;
    VkQueryPool query = fusedQuery_;
    const bool own = !fused_;
    if (own && !beginCommand(cmd, query, true)) return false;

    VkDescriptorSetAllocateInfo ai{};
    ai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    ai.descriptorPool = descriptorPool_;
    ai.descriptorSetCount = 1;
    ai.pSetLayouts = &ssmNormSetLayout_;
    VkDescriptorSet set = VK_NULL_HANDLE;
    if (vkAllocateDescriptorSets(device_, &ai, &set) != VK_SUCCESS) {
        if (own) vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
        return false;
    }
    VkDescriptorBufferInfo bi[4]{};
    VkWriteDescriptorSet wr[4]{};
    DeviceBuf* bufs[4] = {&x, &z, &w, &out};
    for (uint32_t i = 0; i < 4; ++i) {
        bi[i].buffer = bufs[i]->buffer;
        bi[i].offset = 0;
        bi[i].range = bufs[i]->size;
        wr[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
        wr[i].dstSet = set;
        wr[i].dstBinding = i;
        wr[i].descriptorCount = 1;
        wr[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        wr[i].pBufferInfo = &bi[i];
    }
    vkUpdateDescriptorSets(device_, 4, wr, 0, nullptr);

    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, ssmNormPipeline_);
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, ssmNormPipelineLayout_, 0, 1, &set, 0, nullptr);
    SsmNormPush p{}; p.D = D; p.G = G; p.eps = eps;
    vkCmdPushConstants(cmd, ssmNormPipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(p), &p);
    vkCmdDispatch(cmd, (D + 255u) / 256u, 1, 1);   // one thread per element
    recordComputeBarrier(cmd);

    if (own) {
        if (!endSubmitWait(cmd, query, GpuWorkKind::ModelCompute, 0, workEpoch_, nullptr)) {
            vkFreeDescriptorSets(device_, descriptorPool_, 1, &set);
            return false;
        }
        vkFreeDescriptorSets(device_, descriptorPool_, 1, &set);
    } else {
        std::lock_guard<std::mutex> lk(assemblyReclaimMu_);
        pendingTileDescriptorFrees_.push_back(set);
    }
    return true;
}

// V02-C: host-driven parity helper (test only).
bool VulkanCompute::DispatchGroupedGatedRmsNormHost(const float* x, const float* z, const float* w,
                                                    float* out, uint32_t D, uint32_t G, float eps)
{
    if (!x || !z || !w || !out || D == 0) return false;
    const size_t bytes = static_cast<size_t>(D) * sizeof(float);
    DeviceBuf xb{}, zb{}, wb{}, ob{};
    const uint32_t usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
                           VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT;
    if (!createBuffer(bytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, xb) ||
        !createBuffer(bytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, zb) ||
        !createBuffer(bytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, wb) ||
        !createBuffer(bytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, ob)) {
        if (xb) destroyBuffer(xb); if (zb) destroyBuffer(zb);
        if (wb) destroyBuffer(wb); if (ob) destroyBuffer(ob);
        return false;
    }
    bool ok = uploadToBuffer(xb, x, bytes) && uploadToBuffer(zb, z, bytes) &&
              uploadToBuffer(wb, w, bytes) &&
              DispatchGroupedGatedRmsNorm(xb, zb, wb, ob, D, G, eps) &&
              DownloadBufIsolated(ob, out, bytes);
    destroyBuffer(xb); destroyBuffer(zb); destroyBuffer(wb); destroyBuffer(ob);
    return ok;
}

// V03: lazy one-time pipeline creation (6-binding set layout).
bool VulkanCompute::EnsureSsmConvPipeline()
{
    if (ssmConvPipeline_) return true;
    if (!device_) return false;
    VkDescriptorSetLayoutBinding bindings[6]{};
    for (uint32_t i = 0; i < 6; ++i) {
        bindings[i].binding = i;
        bindings[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        bindings[i].descriptorCount = 1;
        bindings[i].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    }
    VkDescriptorSetLayoutCreateInfo li{};
    li.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    li.bindingCount = 6;
    li.pBindings = bindings;
    if (vkCreateDescriptorSetLayout(device_, &li, nullptr, &ssmConvSetLayout_) != VK_SUCCESS)
        return false;
    const std::string spv = shaderPath("deep2_ssm_conv.spv");
    if (spv.empty()) return false;
    return createPipelineFromFile(spv, ssmConvSetLayout_, sizeof(SsmConvPush),
                                  ssmConvPipelineLayout_, ssmConvPipeline_);
}

// V03: native causal depthwise conv1d.
bool VulkanCompute::DispatchSsmCausalConv(DeviceBuf& hist, DeviceBuf& cur, DeviceBuf& w,
                                          DeviceBuf& bias, DeviceBuf& out, DeviceBuf& histOut,
                                          uint32_t convCh, uint32_t K)
{
    if (lostSeq_.lost || convCh == 0 || K < 2) return false;
    if (!hist || !cur || !w || !bias || !out || !histOut) return false;
    const size_t chBytes = static_cast<size_t>(convCh) * sizeof(float);
    if (cur.size < chBytes || w.size < static_cast<size_t>(convCh) * K * sizeof(float) ||
        bias.size < chBytes || out.size < chBytes ||
        hist.size < static_cast<size_t>(K - 1) * chBytes || histOut.size < static_cast<size_t>(K - 1) * chBytes)
        return false;
    if (!EnsureSsmConvPipeline()) return false;

    VkCommandBuffer cmd = fusedCmd_;
    VkQueryPool query = fusedQuery_;
    const bool own = !fused_;
    if (own && !beginCommand(cmd, query, true)) return false;

    VkDescriptorSetAllocateInfo ai{};
    ai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    ai.descriptorPool = descriptorPool_;
    ai.descriptorSetCount = 1;
    ai.pSetLayouts = &ssmConvSetLayout_;
    VkDescriptorSet set = VK_NULL_HANDLE;
    if (vkAllocateDescriptorSets(device_, &ai, &set) != VK_SUCCESS) {
        if (own) vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
        return false;
    }
    VkDescriptorBufferInfo bi[6]{};
    VkWriteDescriptorSet wr[6]{};
    DeviceBuf* bufs[6] = {&hist, &cur, &w, &bias, &out, &histOut};
    for (uint32_t i = 0; i < 6; ++i) {
        bi[i].buffer = bufs[i]->buffer; bi[i].offset = 0; bi[i].range = bufs[i]->size;
        wr[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET; wr[i].dstSet = set; wr[i].dstBinding = i;
        wr[i].descriptorCount = 1; wr[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; wr[i].pBufferInfo = &bi[i];
    }
    vkUpdateDescriptorSets(device_, 6, wr, 0, nullptr);

    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, ssmConvPipeline_);
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, ssmConvPipelineLayout_, 0, 1, &set, 0, nullptr);
    SsmConvPush p{}; p.convCh = convCh; p.K = K;
    vkCmdPushConstants(cmd, ssmConvPipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(p), &p);
    vkCmdDispatch(cmd, (convCh + 255u) / 256u, 1, 1);
    recordComputeBarrier(cmd);

    if (own) {
        if (!endSubmitWait(cmd, query, GpuWorkKind::ModelCompute, 0, workEpoch_, nullptr)) {
            vkFreeDescriptorSets(device_, descriptorPool_, 1, &set);
            return false;
        }
        vkFreeDescriptorSets(device_, descriptorPool_, 1, &set);
    } else {
        std::lock_guard<std::mutex> lk(assemblyReclaimMu_);
        pendingTileDescriptorFrees_.push_back(set);
    }
    return true;
}

// V03-C: host-driven parity helper with persistent history.
bool VulkanCompute::DispatchSsmCausalConvHost(std::vector<float>& hist, const float* cur, const float* w,
                                              const float* bias, float* out, uint32_t convCh, uint32_t K)
{
    if (!cur || !w || !bias || !out || convCh == 0 || K < 2) return false;
    const size_t chBytes = static_cast<size_t>(convCh) * sizeof(float);
    if (hist.size() != static_cast<size_t>(K - 1) * convCh) hist.assign(static_cast<size_t>(K - 1) * convCh, 0.0f);
    DeviceBuf hb{}, cb{}, wb{}, bb{}, ob{}, h2b{};
    const uint32_t usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT;
    const size_t wBytes = static_cast<size_t>(convCh) * K * sizeof(float);
    const size_t hBytes = static_cast<size_t>(K - 1) * chBytes;
    if (!createBuffer(hBytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, hb) ||
        !createBuffer(chBytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, cb) ||
        !createBuffer(wBytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, wb) ||
        !createBuffer(chBytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, bb) ||
        !createBuffer(chBytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, ob) ||
        !createBuffer(hBytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, h2b)) {
        if(hb)destroyBuffer(hb); if(cb)destroyBuffer(cb); if(wb)destroyBuffer(wb);
        if(bb)destroyBuffer(bb); if(ob)destroyBuffer(ob); if(h2b)destroyBuffer(h2b);
        return false;
    }
    bool ok = uploadToBuffer(hb, hist.data(), hBytes) && uploadToBuffer(cb, cur, chBytes) &&
              uploadToBuffer(wb, w, wBytes) && uploadToBuffer(bb, bias, chBytes) &&
              DispatchSsmCausalConv(hb, cb, wb, bb, ob, h2b, convCh, K) &&
              DownloadBufIsolated(ob, out, chBytes) &&
              DownloadBufIsolated(h2b, hist.data(), hBytes);
    destroyBuffer(hb); destroyBuffer(cb); destroyBuffer(wb); destroyBuffer(bb); destroyBuffer(ob); destroyBuffer(h2b);
    return ok;
}

// V04: lazy one-time pipeline creation (9-binding set layout).
bool VulkanCompute::EnsureSsmScanPipeline()
{
    if (ssmScanPipeline_) return true;
    if (!device_) return false;
    VkDescriptorSetLayoutBinding bindings[9]{};
    for (uint32_t i = 0; i < 9; ++i) {
        bindings[i].binding = i;
        bindings[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        bindings[i].descriptorCount = 1;
        bindings[i].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    }
    VkDescriptorSetLayoutCreateInfo li{};
    li.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    li.bindingCount = 9;
    li.pBindings = bindings;
    if (vkCreateDescriptorSetLayout(device_, &li, nullptr, &ssmScanSetLayout_) != VK_SUCCESS)
        return false;
    const std::string spv = shaderPath("deep2_ssm_scan.spv");
    if (spv.empty()) return false;
    return createPipelineFromFile(spv, ssmScanSetLayout_, sizeof(SsmScanPush),
                                  ssmScanPipelineLayout_, ssmScanPipeline_);
}

// V04: native selective recurrent scan.
bool VulkanCompute::DispatchSsmSelectiveScan(DeviceBuf& st, DeviceBuf& x, DeviceBuf& b, DeviceBuf& c,
                                             DeviceBuf& dt, DeviceBuf& dtb, DeviceBuf& a, DeviceBuf& d,
                                             DeviceBuf& out, uint32_t D, uint32_t N, uint32_t heads,
                                             uint32_t headDim, uint32_t groups)
{
    if (lostSeq_.lost || D == 0 || N == 0 || heads == 0 || headDim == 0 || groups == 0 ||
        (heads % groups) != 0) return false;
    if (!st || !x || !b || !c || !dt || !dtb || !a || !d || !out) return false;
    const size_t dBytes = static_cast<size_t>(D) * sizeof(float);
    const size_t hBytes = static_cast<size_t>(heads) * sizeof(float);
    const size_t gNBytes = static_cast<size_t>(groups) * N * sizeof(float);
    if (x.size < dBytes || out.size < dBytes || st.size < static_cast<size_t>(D) * N * sizeof(float) ||
        b.size < gNBytes || c.size < gNBytes || dt.size < hBytes || dtb.size < hBytes ||
        a.size < hBytes || d.size < hBytes) return false;
    if (!EnsureSsmScanPipeline()) return false;

    VkCommandBuffer cmd = fusedCmd_;
    VkQueryPool query = fusedQuery_;
    const bool own = !fused_;
    if (own && !beginCommand(cmd, query, true)) return false;

    VkDescriptorSetAllocateInfo ai{};
    ai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    ai.descriptorPool = descriptorPool_;
    ai.descriptorSetCount = 1;
    ai.pSetLayouts = &ssmScanSetLayout_;
    VkDescriptorSet set = VK_NULL_HANDLE;
    if (vkAllocateDescriptorSets(device_, &ai, &set) != VK_SUCCESS) {
        if (own) vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
        return false;
    }
    VkDescriptorBufferInfo bi[9]{};
    VkWriteDescriptorSet wr[9]{};
    DeviceBuf* bufs[9] = {&st, &x, &b, &c, &dt, &dtb, &a, &d, &out};
    for (uint32_t i = 0; i < 9; ++i) {
        bi[i].buffer = bufs[i]->buffer; bi[i].offset = 0; bi[i].range = bufs[i]->size;
        wr[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET; wr[i].dstSet = set; wr[i].dstBinding = i;
        wr[i].descriptorCount = 1; wr[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; wr[i].pBufferInfo = &bi[i];
    }
    vkUpdateDescriptorSets(device_, 9, wr, 0, nullptr);

    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, ssmScanPipeline_);
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, ssmScanPipelineLayout_, 0, 1, &set, 0, nullptr);
    SsmScanPush p{}; p.D = D; p.N = N; p.heads = heads; p.headDim = headDim; p.groups = groups;
    vkCmdPushConstants(cmd, ssmScanPipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(p), &p);
    vkCmdDispatch(cmd, (D + 255u) / 256u, 1, 1);
    recordComputeBarrier(cmd);

    if (own) {
        if (!endSubmitWait(cmd, query, GpuWorkKind::ModelCompute, 0, workEpoch_, nullptr)) {
            vkFreeDescriptorSets(device_, descriptorPool_, 1, &set);
            return false;
        }
        vkFreeDescriptorSets(device_, descriptorPool_, 1, &set);
    } else {
        std::lock_guard<std::mutex> lk(assemblyReclaimMu_);
        pendingTileDescriptorFrees_.push_back(set);
    }
    return true;
}

// V04-C: host-driven parity helper with persistent state.
bool VulkanCompute::DispatchSsmSelectiveScanHost(std::vector<float>& st, const float* x, const float* b,
                                                 const float* c, const float* dt, const float* dtb,
                                                 const float* a, const float* d, float* out,
                                                 uint32_t D, uint32_t N, uint32_t heads, uint32_t headDim,
                                                 uint32_t groups)
{
    if (!x || !b || !c || !dt || !dtb || !a || !d || !out || D == 0 || N == 0 || heads == 0) return false;
    if (st.size() != static_cast<size_t>(D) * N) st.assign(static_cast<size_t>(D) * N, 0.0f);
    DeviceBuf stb{}, xb{}, bb{}, cb{}, dtb_{}, dtbb{}, ab{}, db{}, ob{};
    const uint32_t usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT;
    const size_t dBytes = static_cast<size_t>(D) * sizeof(float);
    const size_t hBytes = static_cast<size_t>(heads) * sizeof(float);
    const size_t gNBytes = static_cast<size_t>(groups) * N * sizeof(float);
    const size_t sBytes = static_cast<size_t>(D) * N * sizeof(float);
    if (!createBuffer(sBytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, stb) ||
        !createBuffer(dBytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, xb) ||
        !createBuffer(gNBytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, bb) ||
        !createBuffer(gNBytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, cb) ||
        !createBuffer(hBytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, dtb_) ||
        !createBuffer(hBytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, dtbb) ||
        !createBuffer(hBytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, ab) ||
        !createBuffer(hBytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, db) ||
        !createBuffer(dBytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, ob)) {
        if(stb)destroyBuffer(stb); if(xb)destroyBuffer(xb); if(bb)destroyBuffer(bb); if(cb)destroyBuffer(cb);
        if(dtb_)destroyBuffer(dtb_); if(dtbb)destroyBuffer(dtbb); if(ab)destroyBuffer(ab);
        if(db)destroyBuffer(db); if(ob)destroyBuffer(ob);
        return false;
    }
    bool ok = uploadToBuffer(stb, st.data(), sBytes) && uploadToBuffer(xb, x, dBytes) &&
              uploadToBuffer(bb, b, gNBytes) && uploadToBuffer(cb, c, gNBytes) &&
              uploadToBuffer(dtb_, dt, hBytes) && uploadToBuffer(dtbb, dtb, hBytes) &&
              uploadToBuffer(ab, a, hBytes) && uploadToBuffer(db, d, hBytes) &&
              DispatchSsmSelectiveScan(stb, xb, bb, cb, dtb_, dtbb, ab, db, ob,
                                       D, N, heads, headDim, groups) &&
              DownloadBufIsolated(ob, out, dBytes) &&
              DownloadBufIsolated(stb, st.data(), sBytes);
    destroyBuffer(stb); destroyBuffer(xb); destroyBuffer(bb); destroyBuffer(cb);
    destroyBuffer(dtb_); destroyBuffer(dtbb); destroyBuffer(ab); destroyBuffer(db); destroyBuffer(ob);
    return ok;
}

bool VulkanCompute::uploadToBuffer(DeviceBuf& dst, const void* src, size_t bytes) {
    if (!dst || !src || !bytes || bytes > dst.size) return false;

    DeviceBuf* staging = nullptr;
    void* mapped = nullptr;
    if (!ensureMappedStaging(true, bytes, staging, mapped)) return false;
    std::memcpy(mapped, src, bytes);

    VkCommandBuffer cmd{};
    VkQueryPool query{};
    return Transfer::Execute(
        [] { return true; },
        [&] { return beginCommand(cmd, query, true); },
        [&] { return recordCopy(cmd, *staging, dst, bytes); },
        [&] { return endSubmitWait(cmd, query, GpuWorkKind::ModelTransfer,
                                   bytes, workEpoch_, nullptr); },
        [&] {
            vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
            if (query) vkDestroyQueryPool(device_, query, nullptr);
        }) == Transfer::Stage::Complete;
}

bool VulkanCompute::uploadToBufferRange(
    DeviceBuf& dst,const void* src,size_t bytes,VkDeviceSize dstOffset)
{
    if(!dst||!src||!bytes||dstOffset>dst.size||
       bytes>dst.size-dstOffset)
        return false;
    DeviceBuf* staging=nullptr;
    void* mapped=nullptr;
    if(!ensureMappedStaging(true,bytes,staging,mapped)) return false;
    std::memcpy(mapped,src,bytes);
    VkCommandBuffer cmd{};
    VkQueryPool query{};
    return Transfer::Execute(
        [] { return true; },
        [&] { return beginCommand(cmd, query, true); },
        [&] { return recordCopy(cmd, *staging, dst, bytes, 0, dstOffset); },
        [&] { return endSubmitWait(cmd, query, GpuWorkKind::ModelTransfer,
                                   bytes, workEpoch_, nullptr); },
        [&] {
            vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
            if (query) vkDestroyQueryPool(device_, query, nullptr);
        }) == Transfer::Stage::Complete;
}

void VulkanCompute::ResetSpecKvMirror() {
    for(auto& b:specKMirror_) destroyBuffer(b);
    for(auto& b:specVMirror_) destroyBuffer(b);
    specKMirror_.clear();specVMirror_.clear();
    specKvLayers_=specKvHeads_=specKvHeadDim_=specKvCapacity_=0;
}

bool VulkanCompute::EnsureSpecKvMirror(
    uint32_t layers,uint32_t kvHeads,uint32_t headDim,uint32_t maxSeq)
{
    if(!layers||!kvHeads||!headDim||!maxSeq) return false;
    if(specKvLayers_==layers&&specKvHeads_==kvHeads&&
       specKvHeadDim_==headDim&&specKvCapacity_==maxSeq&&
       specKMirror_.size()==layers&&specVMirror_.size()==layers)
        return true;

    ResetSpecKvMirror();
    const uint64_t floats=(uint64_t)kvHeads*maxSeq*headDim;
    if(floats>SIZE_MAX/sizeof(float)) return false;
    const size_t bytes=(size_t)floats*sizeof(float);
    specKMirror_.resize(layers);
    specVMirror_.resize(layers);
    for(uint32_t l=0;l<layers;++l) {
        if(!createBuffer(
                bytes,
                VK_BUFFER_USAGE_STORAGE_BUFFER_BIT|
                VK_BUFFER_USAGE_TRANSFER_DST_BIT|
                VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
                VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,specKMirror_[l])||
           !createBuffer(
                bytes,
                VK_BUFFER_USAGE_STORAGE_BUFFER_BIT|
                VK_BUFFER_USAGE_TRANSFER_DST_BIT|
                VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
                VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,specVMirror_[l])) {
            ResetSpecKvMirror();
            return false;
        }
    }
    specKvLayers_=layers;specKvHeads_=kvHeads;
    specKvHeadDim_=headDim;specKvCapacity_=maxSeq;
    return true;
}

bool VulkanCompute::UploadSpecKvRange(
    uint32_t layer,uint32_t start,uint32_t count,
    const float* kTokenMajor,const float* vTokenMajor)
{
    if(layer>=specKMirror_.size()||!count||!kTokenMajor||!vTokenMajor||
       start>specKvCapacity_||count>specKvCapacity_-start)
        return false;
    const size_t hd=specKvHeadDim_;
    std::vector<float> tmp((size_t)count*hd);
    for(uint32_t h=0;h<specKvHeads_;++h) {
        for(uint32_t t=0;t<count;++t) {
            const float* ks=kTokenMajor+
                ((size_t)t*specKvHeads_+h)*hd;
            std::memcpy(tmp.data()+(size_t)t*hd,ks,hd*sizeof(float));
        }
        const VkDeviceSize off=
            ((VkDeviceSize)h*specKvCapacity_+start)*hd*sizeof(float);
        if(!uploadToBufferRange(
                specKMirror_[layer],tmp.data(),
                tmp.size()*sizeof(float),off))
            return false;
        for(uint32_t t=0;t<count;++t) {
            const float* vs=vTokenMajor+
                ((size_t)t*specKvHeads_+h)*hd;
            std::memcpy(tmp.data()+(size_t)t*hd,vs,hd*sizeof(float));
        }
        if(!uploadToBufferRange(
                specVMirror_[layer],tmp.data(),
                tmp.size()*sizeof(float),off))
            return false;
    }
    return true;
}

bool VulkanCompute::RunSpecAttentionResident(
    uint32_t layer,const float* q,float* output,
    uint32_t heads,uint32_t kvHeads,uint32_t headDim,
    uint32_t seqLen,uint32_t basePos,uint32_t batch,uint64_t epoch)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(layer>=specKMirror_.size()||!q||!output||!heads||!kvHeads||
       !headDim||!seqLen||!batch||batch>4||seqLen>specKvCapacity_)
        return false;
    SetWorkEpoch(epoch);
    const size_t qn=(size_t)batch*heads*headDim;
    if(!EnsureScratch(104,qn)||!EnsureScratch(105,qn))
        return false;
    auto& qb=Scratch(104);auto& ob=Scratch(105);
    if(!UploadVector(qb,q,qn)) return false;
    VkCommandBuffer cmd{};
    VkQueryPool query{};
    if(!beginCommand(cmd,query,true)) return false;
    VkDescriptorSet set=getOpsDescriptor(
        qb,specKMirror_[layer],specVMirror_[layer],ob);
    if(set==VK_NULL_HANDLE) return false;
    vkCmdBindPipeline(cmd,VK_PIPELINE_BIND_POINT_COMPUTE,specAttnPipeline_);
    vkCmdBindDescriptorSets(
        cmd,VK_PIPELINE_BIND_POINT_COMPUTE,specAttnPipelineLayout_,
        0,1,&set,0,nullptr);
    SpecAttnPush p{};
    p.headDim=headDim;p.heads=heads;p.kvHeads=kvHeads;
    p.seqLen=seqLen;p.capacity=specKvCapacity_;
    p.basePos=basePos;p.batch=batch;
    p.scale=1.0f/std::sqrt((float)headDim);
    vkCmdPushConstants(
        cmd,specAttnPipelineLayout_,VK_SHADER_STAGE_COMPUTE_BIT,
        0,sizeof(p),&p);
    const uint32_t total=batch*heads*headDim;
    vkCmdDispatch(cmd,(total+63u)/64u,1,1);
    recordComputeBarrier(cmd);
    if(!endSubmitWait(
            cmd,query,GpuWorkKind::ModelCompute,0,epoch,nullptr))
        return false;
    return DownloadVector(ob,output,qn);
}

bool VulkanCompute::downloadFromBuffer(
    const DeviceBuf& src, void* dst, size_t bytes)
{
    rawrxd::perf::Scope perfScope(12, 0, 0, bytes, 0,
                                  rawrxd::perf::kFlagCpuBlocking,
                                  "Readback", "readback");
    // RAWRXD_GUARD_5: after VK_ERROR_DEVICE_LOST the queue and buffers are
    // invalid; refuse new work so callers abort the request instead of consuming
    // zeroed or stale results.
    if (lostSeq_.lost) return false;

    if (!src || !dst || !bytes || src.offset > src.size || bytes > src.size - src.offset) return false;

    // Small readbacks use dedicated completion-backed staging.  Although the
    // transfer is normally synchronous, the shared staging object can still
    // be referenced by a driver submission from the preceding router/expert
    // boundary on the AMD path.  Reusing it here causes a delayed device loss
    // after the first pure-MoE block.  The dedicated allocation is bounded to
    // the active transfer and is retained on ambiguous completion, so no
    // buffer is reclaimed before the driver has finished with it.
    if (bytes <= 64u * 1024u) return DownloadBufIsolated(src, dst, bytes);

    DeviceBuf* staging = nullptr;
    void* mapped = nullptr;
    if (!ensureMappedStaging(false, bytes, staging, mapped)) return false;

    VkCommandBuffer cmd{};
    VkQueryPool query{};
    const char* failedStage = nullptr;
    const bool traceD2h = [] {
        const char* v = std::getenv("DEEP2_D2H_TRACE");
        return v && v[0] == '1' && v[1] == '\0';
    }();
    if (traceD2h) {
        std::fprintf(stderr,
                     "D2H_BEGIN src=%p src_id=%llu src_bytes=%llu bytes=%zu staging=%p staging_id=%llu staging_bytes=%llu epoch=%llu\n",
                     reinterpret_cast<void*>(src.buffer),
                     static_cast<unsigned long long>(src.id),
                     static_cast<unsigned long long>(src.size), bytes,
                     staging ? reinterpret_cast<void*>(staging->buffer) : nullptr,
                     staging ? static_cast<unsigned long long>(staging->id) : 0ULL,
                     staging ? static_cast<unsigned long long>(staging->size) : 0ULL,
                     static_cast<unsigned long long>(workEpoch_));
        std::fflush(stderr);
    }
    const auto stage = Transfer::Execute(
        [&] {
            const char* idleEnv = std::getenv("DEEP2_D2H_QUEUE_IDLE");
            if (!traceD2h || !idleEnv || idleEnv[0] != '1') return true;
            const VkResult idle = vkQueueWaitIdle(queue_);
            std::fprintf(stderr, "D2H_QUEUE_IDLE vk=%d\n", static_cast<int>(idle));
            std::fflush(stderr);
            if (idle != VK_SUCCESS)
                (void)NoteVkResult(static_cast<int>(idle), "queue_idle");
            return idle == VK_SUCCESS;
        },
        [&] { return beginCommand(cmd, query, true); },
        [&] { return recordCopy(cmd, src, *staging, bytes, src.offset, 0); },
        [&] { return endSubmitWait(cmd, query, GpuWorkKind::ModelTransfer,
                                   bytes, workEpoch_, nullptr, 30000000000ULL); },
        [&] {
            vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
            if (query) vkDestroyQueryPool(device_, query, nullptr);
        });
    const bool ok = stage == Transfer::Stage::Complete;
    if (!ok) failedStage = Transfer::StageName(stage);
    if (traceD2h) {
        std::fprintf(stderr, "D2H_END ok=%d stage=%s last_vk=%d phase=%s\n",
                     ok ? 1 : 0, failedStage ? failedStage : "ok",
                     lastLostVk_, lastLostPhase_ ? lastLostPhase_ : "none");
        std::fflush(stderr);
    }
    if (!ok && failedStage) {
        std::fprintf(stderr,
                     "[GPU] downloadFromBuffer failed stage=%s bytes=%zu\n",
                     failedStage, bytes);
        std::fflush(stderr);
        // NOTE: do NOT destroy/unmap/free downloadStaging_ here. On a failed
        // fence wait the GPU may still be reading that allocation; freeing it
        // reproduces the premature-reclamation defect class (see commits
        // c31a82675a..ea9c94b6d0). Correct containment is completion-backed
        // quarantine of the whole submission dependency graph, which must be
        // implemented centrally in endSubmitWait(), not by invalidating a
        // caller's staging buffer. Left unchanged pending that audit.
    }
    if (ok) std::memcpy(dst, mapped, bytes);
    return ok;
}

// P0-06B: completion-backed readback with a DEDICATED host-visible staging.
// Unlike downloadFromBuffer (which reuses the shared downloadStaging_), this
// allocates a fresh staging per call, so a failed/timed-out transfer can never
// race a subsequent download. On confirmed completion the staging is
// unmapped+destroyed; on failure it is RETAINED (leak-safe) for terminal
// teardown — never freed while the GPU may still reference it.
bool VulkanCompute::DownloadBufIsolated(const DeviceBuf& src, void* dst, size_t bytes) {
    if (lostSeq_.lost) return false;
    if (!src || !dst || !bytes || src.offset > src.size || bytes > src.size - src.offset) return false;

    DeviceBuf staging{};
    if (!createBuffer(bytes, VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                      VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                      VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
                      staging))
        return false;

    void* mapped = nullptr;
    if (vkMapMemory(device_, staging.memory, 0, bytes, 0, &mapped) != VK_SUCCESS) {
        destroyBuffer(staging);
        return false;
    }

    VkCommandBuffer cmd{};
    VkQueryPool query{};
    const auto stage = Transfer::Execute(
        [&] { return true; },
        [&] { return beginCommand(cmd, query, true); },
        [&] { return recordCopy(cmd, src, staging, bytes, src.offset, 0); },
        [&] { return endSubmitWait(cmd, query, GpuWorkKind::ModelTransfer,
                                   bytes, workEpoch_, nullptr, 30000000000ULL); },
        [&] {
            vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
            if (query) vkDestroyQueryPool(device_, query, nullptr);
        });
    const bool ok = stage == Transfer::Stage::Complete;

    if (ok) {
        // Confirmed completion: safe to read and reclaim the dedicated staging.
        std::memcpy(dst, mapped, bytes);
        vkUnmapMemory(device_, staging.memory);
        destroyBuffer(staging);
    } else {
        // Ambiguous completion: RETAIN the staging (leak-safe). The GPU may
        // still reference it; freeing it here would reproduce the premature-
        // reclamation defect. Terminal teardown reclaims it after idle/lost.
        std::fprintf(stderr,
                     "[GPU] DownloadBufIsolated failed stage=%s bytes=%zu (staging retained)\n",
                     Transfer::StageName(stage), bytes);
        std::fflush(stderr);
        vkUnmapMemory(device_, staging.memory);
        // Intentionally do NOT destroy staging — it may be in-flight.
    }
    return ok;
}

// D03-F Sprint 04 (B02): consolidated multi-buffer readback. One staging
// allocation, one command buffer with N vkCmdCopyBuffer calls into distinct
// dst offsets, one fence wait. Eliminates the per-buffer alloc/submit/wait
// overhead of N DownloadBufIsolated calls while preserving leak-safety.
bool VulkanCompute::DownloadBufsConsolidated(
    const DeviceBuf* srcs, const size_t* srcBytes, const VkDeviceSize* dstOffsets,
    uint32_t count, void* dst, size_t totalBytes)
{
    if (lostSeq_.lost) return false;
    if (!srcs || !srcBytes || !dstOffsets || !count || !dst || !totalBytes)
        return false;

    DeviceBuf staging{};
    if (!createBuffer(totalBytes, VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                      VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                      VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
                      staging))
        return false;

    void* mapped = nullptr;
    if (vkMapMemory(device_, staging.memory, 0, totalBytes, 0, &mapped) != VK_SUCCESS) {
        destroyBuffer(staging);
        return false;
    }

    VkCommandBuffer cmd{};
    VkQueryPool query{};
    const auto stage = Transfer::Execute(
        [&] { return true; },
        [&] { return beginCommand(cmd, query, true); },
        [&] {
            for (uint32_t i = 0; i < count; ++i) {
                if (!recordCopy(cmd, srcs[i], staging, srcBytes[i],
                                0, dstOffsets[i]))
                    return false;
            }
            return true;
        },
        [&] { return endSubmitWait(cmd, query, GpuWorkKind::ModelTransfer,
                                   totalBytes, workEpoch_, nullptr, 30000000000ULL); },
        [&] {
            vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
            if (query) vkDestroyQueryPool(device_, query, nullptr);
        });
    const bool ok = stage == Transfer::Stage::Complete;

    if (ok) {
        std::memcpy(dst, mapped, totalBytes);
        vkUnmapMemory(device_, staging.memory);
        destroyBuffer(staging);
    } else {
        std::fprintf(stderr,
                     "[GPU] DownloadBufsConsolidated failed stage=%s bytes=%zu (staging retained)\n",
                     Transfer::StageName(stage), totalBytes);
        std::fflush(stderr);
        vkUnmapMemory(device_, staging.memory);
        // Intentionally do NOT destroy staging — it may be in-flight.
    }
    return ok;
}


bool VulkanCompute::dispatchOps(
    DeviceBuf& aa, DeviceBuf& bb, DeviceBuf& cc, DeviceBuf& dd,
    const OpsPush& push, uint32_t groupsX, GpuWorkKind kind)
{
    if (!opsPipeline_ || !aa || !bb || !cc || !dd || groupsX == 0)
        return false;

    VkCommandBuffer cmd = fusedCmd_;
    VkQueryPool query = fusedQuery_;
    const bool own = !fused_;
    if (own) {
        if (!beginCommand(cmd, query, true)) return false;
    }

    // DEEP2_RESIDENT_OPS_BREAKDOWN_001: sampled GPU timestamp pair around
    // this ops dispatch, tagged by op kind + lane (1-in-N; post-fence
    // collection reuses the parity pool). Op kinds: 0=probe,1=gemv_f32,
    // 2=rmsnorm,3=residual,4=swiglu,5=rope,6=attn,7=mla_attn.
    const uint32_t opKind = push.op & 15u;
    const uint32_t sampleLane = q4kLane_;
    const uint32_t currPipeline = kPipelineOps;
    // FUSED-ONLY sampling (see dispatchQuant): own=true dispatches are
    // never collected — skip them so meta stays in lockstep with ticks.
    const bool sampleOps = !own && q4kParityQuery_ && q4kParitySampleEvery_ &&
        (q4kParitySeq_ % q4kParitySampleEvery_) == 0 &&
        q4kParityNext_ < q4kParityCapacity_;
    const uint32_t opsSlot = sampleOps ? q4kParityNext_ : 0u;
    if (sampleOps) {
        vkCmdWriteTimestamp(cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                            q4kParityQuery_, opsSlot * 3u);
    }
    ++q4kParitySeq_;

    VkDescriptorSet set=getOpsDescriptor(aa,bb,cc,dd);
    if(set==VK_NULL_HANDLE) return false;

    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, opsPipeline_);
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE,
                            opsPipelineLayout_, 0, 1, &set, 0, nullptr);
    vkCmdPushConstants(cmd, opsPipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT,
                       0, sizeof(push), &push);
    vkCmdDispatch(cmd, groupsX, 1, 1);
    recordComputeBarrier(cmd);

    if (sampleOps) {
        vkCmdWriteTimestamp(cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                            q4kParityQuery_, opsSlot * 3u + 1u);
    }
    if (sampleOps) {
        vkCmdWriteTimestamp(cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                            q4kParityQuery_, opsSlot * 3u + 2u);
        // Ops samples are recorded with lane = 16 + laneTag (the op kind
        // rides in `rows`, the work-unit count in `cols`) so the shared
        // accumulator can split them from Q4K samples (lanes 1/2).
        q4kParityMeta_.push_back(
            Q4kParitySample{opKind, push.n, 16u + sampleLane, prevPipelineType_});
        ++q4kParityNext_;
    }
    prevPipelineType_ = currPipeline;

    if (!own) return true;
    return endSubmitWait(cmd, query, kind, 0, workEpoch_, nullptr);
}

bool VulkanCompute::dispatchQuant(
    DeviceBuf& weights, DeviceBuf& input, DeviceBuf& output,
    const QPush& push)
{
    const bool trace = std::getenv("DEEP2_SUBMIT_TRACE") != nullptr;
    const bool traceLargeQ = trace || (push.type == 12 && push.rows >= 24576u);
    auto stage = [&](const char* name, VkCommandBuffer cmd) {
        if (trace) {
            std::fprintf(stderr, "[QGEMV] backend=%p cmd=%p stage=%s type=%u rows=%u cols=%u bytes=%u fused=%d ns=%llu\n",
                static_cast<void*>(this), (void*)cmd, name, push.type, push.rows,
                push.cols, push.weightBytes, fused_ ? 1 : 0, (unsigned long long)nowNs());
            std::fflush(stderr);
        }
    };
    stage("enter", VK_NULL_HANDLE);
    const auto fail = [&](const char* stage) {
        if (traceLargeQ) {
            std::fprintf(stderr,
                         "[MLA_Q_BACKEND_FAIL] stage=%s rows=%u cols=%u "
                         "weightBytes=%u qPipeline=%d w=%d in=%d out=%d fused=%d\n",
                         stage, push.rows, push.cols, push.weightBytes,
                         qPipeline_ ? 1 : 0, weights ? 1 : 0,
                         input ? 1 : 0, output ? 1 : 0, fused_ ? 1 : 0);
            std::fflush(stderr);
        }
        return false;
    };
    // The tiled shader is experimental until its same-input parity test
    // passes on the ACTUAL decode dispatch (the Q4_K decode currently uses the
    // fused Q4K kernel, not this generic dispatchQuant path, so tiled4x is not
    // yet reached). Keep the production path on the reference Q4_K shader unless
    // explicitly opted in for a controlled benchmark.
    const char* tiledEnv = std::getenv("RAWRXD_DEEP2_ENABLE_TILED4X");
    const bool tiledOptIn = tiledEnv && tiledEnv[0] == '1' && tiledEnv[1] == '\0';
    const bool useTiled4x = tiledOptIn && push.type == 12u && push.rows >= 4u &&
        qTiled4xPipeline_ != VK_NULL_HANDLE;
    if (!qPipeline_ && !useTiled4x) return fail("Q_PIPELINE");
    if (!weights) return fail("WEIGHT_BUFFER");
    if (!input) return fail("INPUT_BUFFER");
    if (!output) return fail("OUTPUT_BUFFER");

    QPush dispatchPush = push;
    const char* strictEnv = std::getenv("RAWRXD_DEEP2_GEMV_STRICT_ORDER");
    dispatchPush.strictOrder =
        (strictEnv && strictEnv[0] == '1' && strictEnv[1] == '\0') ? 1u : 0u;

    VkCommandBuffer cmd = fusedCmd_;
    VkQueryPool query = fusedQuery_;
    const bool own = !fused_;
    if (own) {
        stage("begin_command", cmd);
        if (!beginCommand(cmd, query, true)) return fail("BEGIN_COMMAND");
        stage("command_ready", cmd);
    }

    // DEEP2_RESIDENT_Q4K_KERNEL_PARITY_001: lane-tagged counters + geometry
    // capture. Every quant dispatch through this entry point — dual-row
    // (DispatchWeight) and resident (gemv lambda) alike — records rows,
    // lane tag, and the bound pipeline for the shader/layout match law.
    {
        const uint32_t lane = q4kLane_;
        if (lane < 3) {
            ++q4kDispatchCount_[lane];
            q4kRows_[lane] += dispatchPush.rows;
            q4kPipelineSeen_[lane] = qPipeline_;
        }
    }

    // Sampled GPU timestamp pair around this dispatch (mid-buffer writes
    // into the parity pool; collected post-fence). 1-in-N to bound cost.
    // FUSED-ONLY: own=true dispatches run on a fresh command buffer whose
    // samples would never be collected (accumulate runs in EndFusedLayer)
    // — sampling them would desync meta from ticks, so skip them.
    const uint32_t currPipeline = kPipelineQuant;
    const bool sample = !own && q4kParityQuery_ && q4kParitySampleEvery_ &&
        (q4kParitySeq_ % q4kParitySampleEvery_) == 0 &&
        q4kParityNext_ < q4kParityCapacity_;
    const uint32_t slot = sample ? q4kParityNext_ : 0u;
    if (sample) {
        vkCmdWriteTimestamp(cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                            q4kParityQuery_, slot * 3u);
    }
    ++q4kParitySeq_;

    stage("descriptor_begin", cmd);
    VkDescriptorSet set=getQuantDescriptor(weights,input,output);
    stage("descriptor_end", cmd);
    if(set==VK_NULL_HANDLE) return fail("QUANT_DESCRIPTOR");
    if (traceLargeQ) {
        std::fprintf(stderr,
                     "[MLA_Q_BACKEND] stage=READY rows=%u cols=%u "
                     "weightBytes=%u descriptor=1 fused=%d\n",
                     push.rows, push.cols, push.weightBytes, fused_ ? 1 : 0);
        std::fflush(stderr);
    }

    const VkPipeline selectedPipeline = useTiled4x ? qTiled4xPipeline_ : qPipeline_;
    const VkPipelineLayout selectedLayout = useTiled4x
        ? qTiled4xPipelineLayout_ : qPipelineLayout_;
    if (useTiled4x) {
        std::fprintf(stderr, "[Q4K_TILED4X_DISPATCH] rows=%u cols=%u weightBytes=%u\n",
                     dispatchPush.rows, dispatchPush.cols, dispatchPush.weightBytes);
        std::fflush(stderr);
    }
    stage(useTiled4x ? "bind_tiled4x" : "bind_reference", cmd);
    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, selectedPipeline);
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE,
                            selectedLayout, 0, 1, &set, 0, nullptr);
    vkCmdPushConstants(cmd, selectedLayout, VK_SHADER_STAGE_COMPUTE_BIT,
                       0, sizeof(dispatchPush), &dispatchPush);
    // Diagnostic: fill the output with a sentinel before the GEMV so unwritten
    // rows (e.g. from an incomplete/overflowing dispatch) are detectable after
    // readback. Gated by RAWRXD_LMHEAD_SENTINEL=1 and only for large row counts
    // (the vocab-sized lm_head).
    {
        static const bool s_sentinel = [] {
            const char* e = std::getenv("RAWRXD_LMHEAD_SENTINEL");
            return e && e[0] == '1' && e[1] == '\0';
        }();
        if (s_sentinel && dispatchPush.rows > 65535u) {
            vkCmdFillBuffer(cmd, output.buffer, 0, VK_WHOLE_SIZE, 0x7F7FFFFFu);
            recordComputeBarrier(cmd);
            std::fprintf(stderr, "[LMHEAD_SENTINEL] filled output rows=%u\n",
                         dispatchPush.rows);
            std::fflush(stderr);
        }
    }
    // deep2_qgemv.comp maps one 256-lane workgroup to each row. Use a 2D
    // dispatch so rows > 65535 (e.g. the 128256-row lm_head) are covered
    // instead of being silently dropped by the vkCmdDispatch x limit (65535).
    stage("dispatch_record_begin", cmd);
    if (useTiled4x) {
        vkCmdDispatch(cmd, (dispatchPush.rows + 3u) / 4u, 1, 1);
    } else {
        const uint32_t gx = (dispatchPush.rows < 65535u) ? dispatchPush.rows : 65535u;
        const uint32_t gy = (dispatchPush.rows + gx - 1u) / gx;
        vkCmdDispatch(cmd, gx, gy, 1);
    }
    recordComputeBarrier(cmd);

    if (sample) {
        vkCmdWriteTimestamp(cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                            q4kParityQuery_, slot * 3u + 1u);
    }
    if (sample) {
        vkCmdWriteTimestamp(cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                            q4kParityQuery_, slot * 3u + 2u);
        q4kParityMeta_.push_back(
            Q4kParitySample{dispatchPush.rows, dispatchPush.cols, q4kLane_, prevPipelineType_});
        ++q4kParityNext_;
    }
    prevPipelineType_ = currPipeline;
    stage("dispatch_record_end", cmd);

    if (!own) { stage("fused_recorded", cmd); return true; }
    stage("standalone_submit", cmd);
    return endSubmitWait(cmd, query, GpuWorkKind::ModelCompute,
                         dispatchPush.weightBytes, workEpoch_, nullptr);
}

bool VulkanCompute::dispatchQuantNvfp4(
    DeviceBuf& weights, DeviceBuf& input, DeviceBuf& output,
    const QPush& push)
{
    if (!qNvfp4Pipeline_ || !weights || !input || !output) return false;

    VkCommandBuffer cmd = fusedCmd_;
    VkQueryPool query = fusedQuery_;
    const bool own = !fused_;
    if (own) {
        if (!beginCommand(cmd, query, true)) return false;
    }

    VkDescriptorSet set = getQuantDescriptor(weights, input, output);
    if (set == VK_NULL_HANDLE) return false;

    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, qNvfp4Pipeline_);
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE,
                            qNvfp4PipelineLayout_, 0, 1, &set, 0, nullptr);
    vkCmdPushConstants(cmd, qNvfp4PipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT,
                       0, sizeof(push), &push);
    vkCmdDispatch(cmd, push.rows, 1, 1);
    recordComputeBarrier(cmd);

    if (!own) return true;
    return endSubmitWait(cmd, query, GpuWorkKind::ModelCompute,
                         push.weightBytes, workEpoch_, nullptr);
}

bool VulkanCompute::RunComputeProbe(
    size_t elements, float scale, float bias, std::vector<float>* out)
{
    if (!initialized_ || !opsPipeline_ || elements == 0 ||
        elements > std::numeric_limits<uint32_t>::max())
        return false;

    const size_t bytes = elements * sizeof(float);
    DeviceBuf a{}, b{}, c{}, d{};
    const VkBufferUsageFlags usage =
        VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
        VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
        VK_BUFFER_USAGE_TRANSFER_DST_BIT;
    if (!createBuffer(bytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, a) ||
        !createBuffer(bytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, b) ||
        !createBuffer(bytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, c) ||
        !createBuffer(bytes, usage, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, d)) {
        destroyBuffer(a); destroyBuffer(b); destroyBuffer(c); destroyBuffer(d);
        return false;
    }

    std::vector<float> input(elements);
    for (size_t i = 0; i < elements; ++i)
        input[i] = static_cast<float>((i % 127) - 63) * 0.03125f;

    bool ok = uploadToBuffer(a, input.data(), bytes);
    if (ok) {
        OpsPush p{};
        p.op = OP_PROBE;
        p.n = static_cast<uint32_t>(elements);
        p.f0 = scale;
        p.f1 = bias;
        ok = dispatchOps(a,b,c,d,p,
                         (static_cast<uint32_t>(elements)+63u)/64u,
                         GpuWorkKind::CapabilityProbe);
    }

    std::vector<float> result(elements);
    if (ok) ok = downloadFromBuffer(c, result.data(), bytes);
    if (ok) {
        for (size_t i = 0; i < elements; ++i) {
            const float expect = input[i] * scale + bias;
            if (!std::isfinite(result[i]) ||
                std::fabs(result[i] - expect) > 1e-5f * std::max(1.0f,std::fabs(expect))) {
                ok = false;
                break;
            }
        }
    }
    if (ok && out) *out = result;

    destroyBuffer(a); destroyBuffer(b); destroyBuffer(c); destroyBuffer(d);
    return ok;
}

bool VulkanCompute::SubmitMaterialUploadAsync(
    const void* src, size_t bytes, uint64_t epoch, MaterialTicket& t)
{
    t = {};
    if (!initialized_ || !src || !bytes) return false;

    auto abortUpload = [&]() noexcept {
        if (t.fence) { vkDestroyFence(device_, t.fence, nullptr); t.fence = VK_NULL_HANDLE; }
        if (t.query) { vkDestroyQueryPool(device_, t.query, nullptr); t.query = VK_NULL_HANDLE; }
        if (t.cmd) { vkFreeCommandBuffers(device_, commandPool_, 1, &t.cmd); t.cmd = VK_NULL_HANDLE; }
        destroyBuffer(t.staging);
        destroyBuffer(t.target);
        t.submitted = false;
        t.inFlight_ = false;
    };

    const size_t padded = (bytes + 3u) & ~size_t(3u);
    if (!createBuffer(padded, VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
                      VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                      VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, t.staging) ||
        !createBuffer(padded,
                      VK_BUFFER_USAGE_TRANSFER_DST_BIT |
                      VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
                      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, t.target)) {
        destroyBuffer(t.staging); destroyBuffer(t.target);
        return false;
    }

    void* mapped = nullptr;
    if (vkMapMemory(device_, t.staging.memory, 0, padded, 0, &mapped) != VK_SUCCESS) {
        abortUpload();
        return false;
    }
    std::memcpy(mapped, src, bytes);
    if (padded > bytes)
        std::memset(static_cast<unsigned char*>(mapped)+bytes, 0, padded-bytes);
    vkUnmapMemory(device_, t.staging.memory);

    if (!beginCommand(t.cmd, t.query, true) ||
        !recordCopy(t.cmd, t.staging, t.target, padded)) {
        abortUpload();
        return false;
    }
    if (t.query)
        vkCmdWriteTimestamp(
            t.cmd, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, t.query, 1);
    if (vkEndCommandBuffer(t.cmd) != VK_SUCCESS) { abortUpload(); return false; }

    VkFenceCreateInfo fi{};
    fi.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
    if (vkCreateFence(device_, &fi, nullptr, &t.fence) != VK_SUCCESS) {
        abortUpload();
        return false;
    }

    VkSubmitInfo si{};
    si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount = 1;
    si.pCommandBuffers = &t.cmd;

    t.hostSubmitNs = nowNs();
    {
        std::unique_lock<std::recursive_mutex> globalLock;
        const bool globalSerial = GlobalGpuSerialEnabled();
        if (globalSerial)
            globalLock = std::unique_lock<std::recursive_mutex>(g_gpuSubmitGate);
        if (gatedSubmit(queue_, &si, t.fence) != VK_SUCCESS) {
            abortUpload();
            return false;
        }
    }
    t.inFlight_ = true;
    t.epoch = epoch;
    t.bytes = bytes;
    t.generation = deviceGeneration_;
    t.submitted = true;
    return true;
}

bool VulkanCompute::WaitMaterialUpload(
    MaterialTicket& t, GpuWorkInterval* interval)
{
    if (!t.submitted || !t.fence) return false;
    if (t.generation != deviceGeneration_) return false;
    VkResult wait = vkWaitForFences(device_, 1, &t.fence, VK_TRUE, UINT64_MAX);
    const uint64_t done = nowNs();

    GpuWorkInterval wi{};
    if (wait == VK_SUCCESS) {
        finalizeInterval(t.query, t.hostSubmitNs, done, t.epoch, t.bytes,
                         GpuWorkKind::ModelTransfer, wi);
        recordInterval(wi);
        if (interval) *interval = wi;
    } else {
        // Timeout/device loss is not physical completion. Keep the fence and
        // both charged DeviceBuf owners alive so the caller can retry or let
        // the existing quarantine/teardown path establish safe reclamation.
        return false;
    }

    if (t.fence) vkDestroyFence(device_, t.fence, nullptr);
    if (t.query) vkDestroyQueryPool(device_, t.query, nullptr);
    if (t.cmd) vkFreeCommandBuffers(device_, commandPool_, 1, &t.cmd);
    destroyBuffer(t.staging);
    destroyBuffer(t.target);
    if (t.inFlight_) {
        if (GlobalGpuSerialEnabled()) g_gpuInFlight.fetch_sub(1);
        t.inFlight_ = false;
    }
    t = {};
    return wait == VK_SUCCESS;
}

bool VulkanCompute::SubmitWeightPrimeAsync(
    const void* src, size_t bytes, int type,
    uint64_t cacheKey, uint64_t epoch, MaterialTicket& ticket)
{
    (void)cacheKey;
    if (!src || !bytes) return false;
    if (type != 0 && type != 8 && type != 10 && type != 12 && type != 14 && type != 40)
        return false;
    return SubmitMaterialUploadAsync(src, bytes, epoch, ticket);
}

bool VulkanCompute::CommitWeightPrime(
    MaterialTicket& t, int type, uint64_t cacheKey,
    GpuWorkInterval* interval)
{
    if (!t.submitted || !t.fence || !t.target) return false;
    if (t.generation != deviceGeneration_) return false;

    VkResult wait = vkWaitForFences(device_,1,&t.fence,VK_TRUE,UINT64_MAX);
    const uint64_t done=nowNs();
    if(wait!=VK_SUCCESS) return false;

    GpuWorkInterval wi{};
    finalizeInterval(t.query,t.hostSubmitNs,done,t.epoch,t.bytes,
                     GpuWorkKind::ModelTransfer,wi);
    recordInterval(wi);
    if(interval) *interval=wi;

    const uint64_t key = type==0
        ? cacheKey
        : quantWeightKey(
              reinterpret_cast<const void*>(static_cast<uintptr_t>(cacheKey)),
              t.bytes,type);
    if(!key) return false;

    auto old=weightCache_.find(key);
    if(old!=weightCache_.end()){
        weightCacheBytes_-=old->second.bytes;
        destroyBuffer(old->second.buffer);
        weightCache_.erase(old);
    }

    WeightCacheEntry e{};
    e.buffer=t.target;
    e.bytes=t.bytes;
    e.type=type;
    t.target={};
    weightCacheBytes_+=e.bytes;
    weightCache_.emplace(key,std::move(e));
    ++weightUploads_;

    if(t.fence) vkDestroyFence(device_,t.fence,nullptr);
    if(t.query) vkDestroyQueryPool(device_,t.query,nullptr);
    if(t.cmd) vkFreeCommandBuffers(device_,commandPool_,1,&t.cmd);
    destroyBuffer(t.staging);
    t={};
    return true;
}

std::vector<GpuWorkInterval>
VulkanCompute::RecentIntervals(uint64_t epoch) const {
    std::lock_guard<std::mutex> lock(intervalMu_);
    std::vector<GpuWorkInterval> out;
    for (const auto& i : intervals_)
        if (i.epoch == epoch) out.push_back(i);
    return out;
}

GpuWorkInterval VulkanCompute::LastInterval() const {
    std::lock_guard<std::mutex> lock(intervalMu_);
    return intervals_.empty() ? GpuWorkInterval{} : intervals_.back();
}

bool VulkanCompute::EnsureForwardArena(
    uint32_t hidden, uint32_t intermediate,
    uint32_t heads, uint32_t kvHeads, uint32_t headDim,
    uint32_t maxSeq, uint32_t layers, uint32_t kvLayers)
{
    if (!initialized_ || !hidden || !intermediate || !heads ||
        !kvHeads || !headDim || !maxSeq || !layers) return false;

    uint32_t seqCap = std::min<uint32_t>(maxSeq, 4096);
    if (const char* e = std::getenv("DEEP2_GPU_KV_SEQ_CAP")) {
        unsigned long v = std::strtoul(e, nullptr, 10);
        if (v) seqCap = std::min<uint32_t>(maxSeq, static_cast<uint32_t>(v));
    }
    static bool s_capWarned = false;
    if (maxSeq > seqCap && !s_capWarned) {
        s_capWarned = true;
        // Context capacity enforcement: the GPU arena is capped below the
        // requested context. Surface it once instead of silently downgrading
        // mid-generation when pos reaches seqCap.
        std::fprintf(stderr,
            "[Deep2] GPU KV context capped: maxSeq=%u -> seqCap=%u "
            "(set DEEP2_GPU_KV_SEQ_CAP to raise; generation beyond seqCap "
            "will fall back to host)\n", maxSeq, seqCap);
        std::fflush(stderr);
    }

    // kvLayers=0 preserves legacy all-layer K/V sizing. A multi-GPU
    // layer-split slot only executes its own contiguous layer range, so
    // sizing K/V to that range reclaims dead cache VRAM (Batch3 #12).
    const uint32_t kvLayerCount =
        kvLayers ? std::min<uint32_t>(kvLayers, layers) : layers;

    if (hidden_ == hidden && intermediate_ == intermediate &&
        heads_ == heads && kvHeads_ == kvHeads && headDim_ == headDim &&
        maxSeq_ == seqCap && layers_ == layers && arenaHidden_ &&
        kvArenaLayers_ == kvLayerCount &&
        arenaQ_.size >= static_cast<VkDeviceSize>(std::max({hidden_, heads * headDim, 2u * heads * headDim, 3072u})) * sizeof(float) &&
        arenaAttn_.size >= static_cast<VkDeviceSize>(std::max(hidden_, heads * headDim)) * sizeof(float))
        return true;

    auto kill = [&](DeviceBuf& b){ destroyBuffer(b); };
    kill(arenaHidden_); kill(arenaAttnW_); kill(arenaFfnW_); kill(arenaNormed_);
    kill(arenaQ_); kill(arenaK_); kill(arenaV_); kill(arenaAttn_);
    kill(arenaResidual_); kill(arenaGate_); kill(arenaUp_); kill(arenaFFNAct_);
    kill(arenaDown_); kill(arenaKCache_); kill(arenaVCache_);

    hidden_ = hidden; intermediate_ = intermediate; heads_ = heads;
    kvHeads_ = kvHeads; headDim_ = headDim; maxSeq_ = seqCap; layers_ = layers;
    kvDim_ = kvHeads * headDim;
    kvArenaLayers_ = kvLayerCount;

    const VkBufferUsageFlags u =
        VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
        VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
        VK_BUFFER_USAGE_TRANSFER_DST_BIT;
    auto allocF = [&](DeviceBuf& b, uint64_t n) -> bool {
        if (!n || n > std::numeric_limits<VkDeviceSize>::max()/sizeof(float))
            return false;
        return createBuffer(
            static_cast<VkDeviceSize>(n*sizeof(float)), u,
            VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, b);
    };

    uint64_t cacheFloats =
        static_cast<uint64_t>(kvLayerCount) * maxSeq_ * kvDim_;

    // Q projection rows are not necessarily the model hidden width.  MLA
    // direct-Q projections can require 3,072 float elements even when the
    // legacy arena was sized to 2,048.  Keep the arena large enough for the
    // supported topology before descriptors/commands are recorded.
    // Qwen3.5 gated attention packs Q and gate side-by-side, so its input is
    // 2 * heads * headDim elements and its gated attention output is
    // heads * headDim.  The previous arena only reserved one head-width and
    // rejected the first real Vulkan gated dispatch during UploadVector.
    const uint64_t gatedQElements64 = static_cast<uint64_t>(heads) * headDim * 2u;
    if (gatedQElements64 > std::numeric_limits<uint32_t>::max()) return false;
    const uint32_t qElements = std::max({hidden_, heads * headDim,
                                         static_cast<uint32_t>(gatedQElements64), 3072u});
    const uint32_t attnElements = std::max(hidden_, heads * headDim);

    return allocF(arenaHidden_, hidden_) &&
           allocF(arenaAttnW_, hidden_) &&
           allocF(arenaFfnW_, hidden_) &&
           allocF(arenaNormed_, hidden_) &&
           allocF(arenaQ_, qElements) &&
           allocF(arenaK_, kvDim_) &&
           allocF(arenaV_, kvDim_) &&
           allocF(arenaAttn_, attnElements) &&
           // Generic quant GEMV output is not always hidden-sized. MLA
           // attn_q_b uses rows=24576 with hidden/input cols=1536. Reserve
           // that stable capacity at initialization so later GEMV calls do
           // not resize shared buffers while fused work is in flight.
           allocF(arenaResidual_, std::max({hidden_, intermediate_, 24576u})) &&
           allocF(arenaGate_, intermediate_) &&
           allocF(arenaUp_, intermediate_) &&
           allocF(arenaFFNAct_, intermediate_) &&
           allocF(arenaDown_, std::max(hidden_, intermediate_)) &&
           allocF(arenaKCache_, cacheFloats) &&
           allocF(arenaVCache_, cacheFloats);
}

bool VulkanCompute::ApplyWeightWindowPolicy(
    size_t maxWeightBytes, size_t budgetBytes,
    uint32_t, size_t arenaBytes)
{
    if (!maxWeightBytes || !budgetBytes || budgetBytes < maxWeightBytes)
        return false;
    size_t effectiveBudget = budgetBytes;
    if (arenaBytes && effectiveBudget > arenaBytes)
        effectiveBudget -= arenaBytes;
    const size_t emergencyBytes = (size_t)512 << 20;
    if (effectiveBudget > scratchReservedBytes_ + emergencyBytes)
        effectiveBudget -= (scratchReservedBytes_ + emergencyBytes);
    else
        effectiveBudget = 0;
    weightBudgetBytes_ = effectiveBudget;
    return true;
}

bool VulkanCompute::UploadHidden(const float* src, uint32_t count) {
    return src && count <= hidden_ &&
           uploadToBuffer(arenaHidden_, src, count*sizeof(float));
}

bool VulkanCompute::DownloadHidden(float* dst, uint32_t count) {
    return dst && count <= hidden_ &&
           downloadFromBuffer(arenaHidden_, dst, count*sizeof(float));
}

bool VulkanCompute::CopyArenaHiddenTo(VulkanCompute& dst, uint32_t count) {
    lastCrossDeviceCopyUsedHost_ = true;
    dst.lastCrossDeviceCopyUsedHost_ = true;
    if (!count || count > hidden_ || count > dst.hidden_) return false;
    std::vector<float> host(count);
    return DownloadHidden(host.data(), count) &&
           dst.UploadHidden(host.data(), count);
}

bool VulkanCompute::UploadNormWeight(
    DeviceBuf& dst, const float* src, size_t count)
{
    return src && count*sizeof(float) <= dst.size &&
           uploadToBuffer(dst, src, count*sizeof(float));
}

VulkanCompute::DeviceBuf* VulkanCompute::ResolveResidentF32(
    const float* src, uint64_t key, size_t count)
{
    if (!src || !count ||
        count > std::numeric_limits<size_t>::max() / sizeof(float))
        return nullptr;
    // P0-A coordinated admission (caller integration): reclaim GPU-complete
    // retirements BEFORE the cold allocation. No apiMu_ is held here (the fused
    // adapter forwards without the lock), so ProcessRetireQueue may spin on the
    // reader count safely. This keeps pending (P) bounded so the subsequent
    // in-lock eviction/admission is not blocked by not-yet-destroyed buffers.
    DrainRetireOutsideLock();
    DeviceBuf* out = nullptr;
    if (!ensureWeightF32(src, key, count * sizeof(float), out))
        return nullptr;
    return out;
}

bool VulkanCompute::ensureReusableFusedSubmitObjects() {
    if(!device_||!commandPool_) return false;

    if(reusableFusedCmd_==VK_NULL_HANDLE){
        VkCommandBufferAllocateInfo ai{};
        ai.sType=VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
        ai.commandPool=commandPool_;
        ai.level=VK_COMMAND_BUFFER_LEVEL_PRIMARY;
        ai.commandBufferCount=1;
        if(vkAllocateCommandBuffers(device_,&ai,&reusableFusedCmd_)!=VK_SUCCESS)
            return false;
    }
    if(reusableFusedFence_==VK_NULL_HANDLE){
        VkFenceCreateInfo fi{};
        fi.sType=VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
        if(vkCreateFence(device_,&fi,nullptr,&reusableFusedFence_)!=VK_SUCCESS)
            return false;
    }
    if(timestampValidBits_ && reusableFusedQuery_==VK_NULL_HANDLE){
        VkQueryPoolCreateInfo qi{};
        qi.sType=VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO;
        qi.queryType=VK_QUERY_TYPE_TIMESTAMP;
        qi.queryCount=2;
        if(vkCreateQueryPool(device_,&qi,nullptr,&reusableFusedQuery_)!=VK_SUCCESS)
            return false;
    }
    // DEEP2_RESIDENT_Q4K_KERNEL_PARITY_001: parity timestamp pool
    // (2 queries per sample slot; 1-in-N sampled dispatches).
    if(q4kParityQuery_==VK_NULL_HANDLE && timestampValidBits_){
        VkQueryPoolCreateInfo qi{};
        qi.sType=VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO;
        qi.queryType=VK_QUERY_TYPE_TIMESTAMP;
        qi.queryCount=q4kParityCapacity_*3u;
        if(vkCreateQueryPool(device_,&qi,nullptr,&q4kParityQuery_)!=VK_SUCCESS)
            return false;
    }
    return true;
}

void VulkanCompute::accumulateQ4kParitySamples() noexcept {
    if(!q4kParityQuery_ || q4kParityMeta_.empty()) {
        q4kParityMeta_.clear();
        q4kParityNext_=0;
        return;
    }
    // Non-blocking read; incomplete triples are skipped (fence guarantees
    // completion for this fused layer, but defensive check costs nothing).
    std::vector<uint64_t> ticks(q4kParityNext_*3u,0u);
    const size_t n=q4kParityNext_*3u;
    const VkResult vr = n
        ? vkGetQueryPoolResults(
            device_,q4kParityQuery_,0,
            static_cast<uint32_t>(n),
            ticks.size()*sizeof(uint64_t),ticks.data(),
            sizeof(uint64_t),VK_QUERY_RESULT_64_BIT)
        : VK_SUCCESS;
    if(vr==VK_SUCCESS){
        uint64_t mask = ~0ull;
        if (timestampValidBits_ < 64)
            mask = (1ull << timestampValidBits_) - 1ull;
        for(size_t i=0;i<q4kParityMeta_.size();++i){
            const uint64_t s=ticks[i*3u],e=ticks[i*3u+1u],b=ticks[i*3u+2u];
            const Q4kParitySample& m=q4kParityMeta_[i];
            // Skip if any timestamp is identical (uninitialized / unavailable).
            if(e==s && b==e && !(((e-s)&mask)|((b-e)&mask))) continue;
            const uint64_t kernelGap=(e-s)&mask;
            const uint64_t kernelNs=static_cast<uint64_t>(
                static_cast<long double>(kernelGap)*
                static_cast<long double>(timestampPeriodNs_));
            const uint64_t barrierGap=(b-e)&mask;
            const uint64_t barrierNs=static_cast<uint64_t>(
                static_cast<long double>(barrierGap)*
                static_cast<long double>(timestampPeriodNs_));
            uint32_t lane=0;
            uint32_t currPipeline=0;
            if(m.lane>=16u){
                lane=m.lane-16u;
                currPipeline=kPipelineOps;
            } else if(m.lane && m.lane<3){
                lane=m.lane;
                currPipeline=kPipelineQuant;
            }
            if(lane && currPipeline){
                const uint32_t transition=m.prevPipeline*3+currPipeline;
                if(transition<9){
                    transitionKernelNs_[lane][transition]+=kernelNs;
                    ++transitionKernelCount_[lane][transition];
                    transitionBarrierNs_[lane][transition]+=barrierNs;
                }
            }
            if(m.lane>=16u){
                // Ops-pipeline sample: lane = 16 + laneTag, rows = opKind.
                const uint32_t lane=m.lane-16u;
                const uint32_t opKind=m.rows & 15u;
                if(lane && opKind<8){
                    opsSampledNs_[lane][opKind]+=kernelNs;
                    ++opsSampledCount_[lane][opKind];
                    opsSampledUnits_[lane][opKind]+=m.cols;
                }
            } else if(m.lane && m.lane<3){
                q4kSampledNs_[m.lane]+=kernelNs;
                ++q4kSampledCount_[m.lane];
                q4kSampledRows_[m.lane]+=m.rows;
            }
        }
    }
    q4kParityMeta_.clear();
    q4kParityNext_=0;
}

bool VulkanCompute::BeginFusedLayer() {

    if (fused_ || !initialized_ || !opsPipeline_ ||
        cleanupBlocked_.load(std::memory_order_acquire)) return false;
    if(!ensureReusableFusedSubmitObjects()) return false;

    // RAWRXD_VULKAN_REVERSE_ENGINEER_PERMANENT_FIX_028 (Track C): enforce the
    // invariant "never reset/reuse a command buffer while pending". EndFusedLayer
    // waits synchronously on the success path, but any error/early-return path can
    // leave reusableFusedFence_ pending. Guard the reset so a live command buffer
    // is never recycled under the GPU.
    if (reusableFusedFence_ != VK_NULL_HANDLE && fusedFencePending_) {
        // No reuse after timeout or submission ambiguity. Recovery must
        // establish verified device-idle completion before resource teardown.
        return false;
    }

    // Deferred references remain owned until verified device-idle teardown.
    // An unsuccessful submission is not validated by a stale fence status.
    // Prior recording-only resources are retired after command reset below.

    // DEEP2_DENSE_ROW_GPU_TIMING_AUTHORITY_001: invalidate the stale
    // interval so a failed/aborted fused sequence can never leak an
    // older interval into the timing authority.
    lastFusedIntervalValid_ = false;

    // DEEP2_RESIDENT_Q4K_KERNEL_PARITY_001: reset the sampled-slot
    // cursor for this fused layer. The POOL reset must be recorded on
    // the command buffer only AFTER vkBeginCommandBuffer (below) —
    // recording into a non-recording command buffer is undefined
    // behavior and killed the warmup run (log froze right after range
    // pinning with no crash output). The reset is emitted with the
    // existing reusableFusedQuery_ reset inside the recording.
    // Stale meta entries from any un-collected sequence are discarded
    // with the pool reset so meta.size() can never exceed the ticks
    // vector in the accumulator (out-of-bounds read guard).
    q4kParityNext_ = 0;
    q4kParityMeta_.clear();

    if(vkResetCommandBuffer(reusableFusedCmd_,0)!=VK_SUCCESS)
        return false;
    // vkResetCommandBuffer discards an unsubmitted recording; resources from
    // that recording may now be retired. Keep them pinned on reset failure.
    for (int id : fusedAssemblyRetainedLeases_) ReleaseDeviceLease(id);
    fusedAssemblyRetainedLeases_.clear();
    VkCommandBufferBeginInfo bi{};
    bi.sType=VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    bi.flags=VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    if(vkBeginCommandBuffer(reusableFusedCmd_,&bi)!=VK_SUCCESS)
        return false;
    prevPipelineType_ = kPipelineNone;

    if(q4kParityQuery_)
        vkCmdResetQueryPool(reusableFusedCmd_, q4kParityQuery_,
                            0, q4kParityCapacity_ * 3u);

    if(reusableFusedQuery_){
        vkCmdResetQueryPool(reusableFusedCmd_,reusableFusedQuery_,0,2);
        vkCmdWriteTimestamp(
            reusableFusedCmd_,VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT,
            reusableFusedQuery_,0);
    }

    fusedCmd_=reusableFusedCmd_;
    fusedQuery_=reusableFusedQuery_;
    fused_ = true;
    fusedHostSubmitNs_=0;
    return true;
}

bool VulkanCompute::EndFusedLayer() {
    std::unique_lock<std::recursive_mutex> globalLock;
    const bool globalSerial = GlobalGpuSerialEnabled();
    uint64_t globalSeq = 0;
    if (globalSerial)
        globalLock = std::unique_lock<std::recursive_mutex>(g_gpuSubmitGate);
    const bool moeTrace = [] {
        const char* v = std::getenv("DEEP2_MOE_PLACE_TRACE");
        return v && v[0] == '1' && v[1] == '\0';
    }();
    if (!fused_) return false;
    VkCommandBuffer cmd = fusedCmd_;
    VkQueryPool q = fusedQuery_;
    fused_ = false;
    fusedCmd_ = VK_NULL_HANDLE;
    fusedQuery_ = VK_NULL_HANDLE;

    if (moeTrace) {
        std::fprintf(stderr, "LIVE_K2_GPU_END command_end_begin\n");
        std::fflush(stderr);
    }
    if(q)
        vkCmdWriteTimestamp(cmd,VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT,q,1);
    const VkResult endRes = vkEndCommandBuffer(cmd);
    if (moeTrace) {
        std::fprintf(stderr, "LIVE_K2_GPU_END command_end_done vk=%d\n",
                     (int)endRes);
        std::fflush(stderr);
    }
    if(endRes!=VK_SUCCESS) {
        // No submission took place. Retain the references until the recorded
        // command buffer is successfully reset or the device becomes idle.
        return false;
    }
    if (moeTrace) {
        std::fprintf(stderr, "LIVE_K2_GPU_END fence_reset_begin\n");
        std::fflush(stderr);
    }
    const VkResult resetRes = vkResetFences(device_,1,&reusableFusedFence_);
    if (moeTrace) {
        std::fprintf(stderr, "LIVE_K2_GPU_END fence_reset_done vk=%d\n",
                     (int)resetRes);
        std::fflush(stderr);
    }
    if(resetRes!=VK_SUCCESS) {
        // Unknown fence state: retain recording ownership until reset/idle.
        cleanupBlocked_.store(true, std::memory_order_release);
        return false;
    }

    VkSubmitInfo si{};
    si.sType=VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount=1;
    si.pCommandBuffers=&cmd;

    const uint64_t submitNs=nowNs();
    if (moeTrace) {
        std::fprintf(stderr,
                     "LIVE_K2_GPU_END queue_submit_begin cmd=%p fence=%p "
                     "submit_seq=%llu\n",
                     (void*)cmd, (void*)reusableFusedFence_,
                     (unsigned long long)(queueSubmitCount_ + 1));
        std::fflush(stderr);
    }
    if (globalSerial) {
        globalSeq = ++g_gpuSubmitSequence;
        const uint32_t prior = g_gpuInFlight.fetch_add(1);
        std::fprintf(stderr,
                     "GLOBAL_GPU_SERIAL SUBMIT_BEGIN seq=%llu cmd=%p "
                     "in_flight_before=%u fused=1\n",
                     (unsigned long long)globalSeq, (void*)cmd, prior);
        std::fflush(stderr);
    }
    const VkResult submitRes = vkQueueSubmit(queue_,1,&si,reusableFusedFence_);
    if (moeTrace) {
        std::fprintf(stderr,
                     "LIVE_K2_GPU_END queue_submit_done vk=%d cmd=%p "
                     "fence=%p submit_seq=%llu\n",
                     (int)submitRes, (void*)cmd, (void*)reusableFusedFence_,
                     (unsigned long long)(queueSubmitCount_ + 1));
        std::fflush(stderr);
    }
    if(submitRes!=VK_SUCCESS) {
        (void)NoteVkResult(static_cast<int>(submitRes), "submit");
        // A failed submission result does not prove the command never reached
        // the queue; retain resources until verified device idle during cleanup.
        cleanupBlocked_.store(true, std::memory_order_release);
        deferredFusedLeases_.insert(deferredFusedLeases_.end(),
                                    fusedAssemblyRetainedLeases_.begin(),
                                    fusedAssemblyRetainedLeases_.end());
        fusedAssemblyRetainedLeases_.clear();
        fusedFencePending_ = true;
        if (globalSerial) g_gpuInFlight.fetch_sub(1);
        return false;
    }
    fusedFencePending_ = true;
    ++queueSubmitCount_;
    if (globalSerial) {
        std::fprintf(stderr,
                     "GLOBAL_GPU_SERIAL SUBMIT_END seq=%llu result=%d fence=%p\n",
                     (unsigned long long)globalSeq, (int)submitRes,
                     (void*)reusableFusedFence_);
        std::fflush(stderr);
    }
    const uint64_t fusedWaitTimeoutNs = 30000000000ULL; // 30 seconds
    const uint64_t fusedWaitStartNs = nowNs();
    if (moeTrace) {
        std::fprintf(stderr, "LIVE_K2_GPU_END fence_wait_begin timeout_s=30\n");
        std::fflush(stderr);
    }
    VkResult waitRes = vkWaitForFences(
            device_,1,&reusableFusedFence_,VK_TRUE,fusedWaitTimeoutNs);
    if (moeTrace) {
        std::fprintf(stderr,
                     "LIVE_K2_GPU_END fence_wait_done vk=%d cmd=%p "
                     "fence=%p submit_seq=%llu\n",
                     (int)waitRes, (void*)cmd, (void*)reusableFusedFence_,
                     (unsigned long long)(queueSubmitCount_ + 1));
        std::fflush(stderr);
    }
    if(waitRes==VK_TIMEOUT){
        std::fprintf(stderr,"[GPU] EndFusedLayer vkWaitForFences TIMEOUT after 30s\n");
        std::fflush(stderr);
        (void)NoteVkResult(static_cast<int>(waitRes), "fence");
        // A timed-out submission is not complete; block reuse until recovery.
        cleanupBlocked_.store(true, std::memory_order_release);
        // The fused fence is still pending: the assembled source leases must
        // stay alive. Park them until verified device-idle retirement.
        deferredFusedLeases_.insert(deferredFusedLeases_.end(),
                                    fusedAssemblyRetainedLeases_.begin(),
                                    fusedAssemblyRetainedLeases_.end());
        fusedAssemblyRetainedLeases_.clear();
        if (globalSerial) g_gpuInFlight.fetch_sub(1);
        return false;
    }
    if(waitRes!=VK_SUCCESS) {
        (void)NoteVkResult(static_cast<int>(waitRes),
                           (waitRes == VK_ERROR_DEVICE_LOST) ? "device_lost"
                                                            : "fence");
        cleanupBlocked_.store(true, std::memory_order_release);
        deferredFusedLeases_.insert(deferredFusedLeases_.end(),
                                    fusedAssemblyRetainedLeases_.begin(),
                                    fusedAssemblyRetainedLeases_.end());
        fusedAssemblyRetainedLeases_.clear();
        if (globalSerial) g_gpuInFlight.fetch_sub(1);
        return false;
    }
    fusedFencePending_ = false;
    for (int id : deferredFusedLeases_) ReleaseDeviceLease(id);
    deferredFusedLeases_.clear();
    const uint64_t completeNs=nowNs();
    // 085a-3 UNIT007: cumulative fence-wait accounting.
    {
        static std::atomic<uint64_t> s_waits{0}, s_waitNs{0};
        const uint64_t w = completeNs - fusedWaitStartNs;
        s_waitNs.fetch_add(w, std::memory_order_relaxed);
        const uint64_t n = s_waits.fetch_add(1, std::memory_order_relaxed) + 1;
        if (n % 5 == 0)
            std::fprintf(stderr, "[FENCE_085a3] waits=%llu total_ms=%llu last_ms=%llu\n",
                (unsigned long long)n, (unsigned long long)(s_waitNs.load(std::memory_order_relaxed)/1000000ull),
                (unsigned long long)(w/1000000ull));
        std::fflush(stderr);
    }
    // 091-C: fused fence signaled => all recorded staging copies completed.
    // Safe to reset the arena bump offset (reuse ranges for the next layer).
    stagingUsed_ = 0;
    // rawrxd.perf.v1: fused submit (P04) + fence blocking (P01). The submit is
    // async; the dominant cost is the fence wait, never labelled GPU execution.
    if (rawrxd::perf::Recorder::instance().enabled()) {
        rawrxd::perf::Event ev;
        ev.id = 4; ev.opname = "queue_submit";
        ev.operation = 0; ev.bytes = 0; ev.phase = "ModelCompute";
        ev.clock_domain = "cpu_monotonic"; ev.execution_kind = "cpu";
        ev.flags = rawrxd::perf::kFlagCpuBlocking;
        ev.start_ns = submitNs;
        ev.duration_ns = fusedWaitStartNs - submitNs;
        ev.submission_id = static_cast<uint32_t>(queueSubmitCount_);
        rawrxd::perf::Recorder::instance().record(ev);

        rawrxd::perf::Event wv;
        wv.id = 1; wv.opname = "fence_wait";
        wv.operation = 0; wv.bytes = 0; wv.phase = "ModelCompute";
        wv.clock_domain = "cpu_monotonic"; wv.execution_kind = "cpu";
        wv.flags = rawrxd::perf::kFlagCpuBlocking;
        wv.start_ns = fusedWaitStartNs;
        wv.duration_ns = completeNs - fusedWaitStartNs;
        wv.wait_ns = completeNs - fusedWaitStartNs;
        wv.submission_id = static_cast<uint32_t>(queueSubmitCount_);
        rawrxd::perf::Recorder::instance().record(wv);
    }

    // DEEP2_COLD_ROW_RACE_001 endurance fix: the fused fence is signaled —
    // free every ranged descriptor set recorded into this fused layer
    // (recordQuantRowsResident queued them; never cached, never reused).
    if (moeTrace) {
        std::fprintf(stderr, "LIVE_K2_GPU_END drain_descriptors_begin\n");
        std::fflush(stderr);
    }
    if (globalSerial) {
        std::fprintf(stderr,
                     "GLOBAL_GPU_SERIAL WAIT_END seq=%llu result=%d\n",
                     (unsigned long long)globalSeq, (int)waitRes);
        std::fflush(stderr);
    }
    drainPendingDescriptorFrees();
    // G07: the fused fence has signalled — the assembled source leases are no
    // longer referenced by the GPU and can be released. Also reclaim any
    // non-fused pending assembly whose fence has now signalled.
    for (int id : fusedAssemblyRetainedLeases_) ReleaseDeviceLease(id);
    fusedAssemblyRetainedLeases_.clear();
    DrainPendingAssemblyReclaim();
    if (moeTrace) {
        std::fprintf(stderr, "LIVE_K2_GPU_END drain_descriptors_done\n");
        std::fflush(stderr);
    }

    GpuWorkInterval wi{};
    if (moeTrace) {
        std::fprintf(stderr, "LIVE_K2_GPU_END finalize_interval_begin\n");
        std::fflush(stderr);
    }
    if(finalizeInterval(
            q,submitNs,completeNs,workEpoch_,0,
            GpuWorkKind::ModelCompute,wi))
        recordInterval(wi);
    if (moeTrace) {
        std::fprintf(stderr, "LIVE_K2_GPU_END finalize_interval_done\n");
        std::fflush(stderr);
    }
    // DEEP2_DENSE_ROW_GPU_TIMING_AUTHORITY_001: expose the finalized
    // interval to the caller (post-fence; no new synchronization).
    lastFusedInterval_ = wi;
    lastFusedIntervalValid_ = true;
    // DEEP2_RESIDENT_Q4K_KERNEL_PARITY_001: collect this fused layer's
    // sampled Q4K timestamp pairs now that the fence is signaled.
    if (moeTrace) {
        std::fprintf(stderr, "LIVE_K2_GPU_END q4k_collect_begin\n");
        std::fflush(stderr);
    }
    accumulateQ4kParitySamples();
    if (moeTrace) {
        std::fprintf(stderr, "LIVE_K2_GPU_END q4k_collect_done\n");
        std::fflush(stderr);
    }
    if (globalSerial) {
        g_gpuInFlight.fetch_sub(1);
        std::fprintf(stderr, "GLOBAL_GPU_SERIAL RELEASE seq=%llu\n",
                     (unsigned long long)globalSeq);
        std::fflush(stderr);
    }
    return true;
}

bool VulkanCompute::FlushWeightComputes() {
    if (fused_) return true;
    return device_ && vkQueueWaitIdle(queue_) == VK_SUCCESS;
}

bool VulkanCompute::DispatchRmsNorm(
    DeviceBuf& input, DeviceBuf& weight, DeviceBuf& output,
    uint32_t n, float eps)
{
    OpsPush p{}; p.op=OP_RMSNORM; p.n=n; p.f0=eps;
    return n && dispatchOps(input,weight,output,output,p,(n+63u)/64u);
}

bool VulkanCompute::DispatchResidualAdd(
    DeviceBuf& a, DeviceBuf& b, DeviceBuf& out, uint32_t n)
{
    OpsPush p{}; p.op=OP_RESIDUAL; p.n=n;
    return n && dispatchOps(a,b,out,out,p,(n+63u)/64u);
}

bool VulkanCompute::DispatchScaledAdd(
    DeviceBuf& a, DeviceBuf& b, DeviceBuf& out, float scale, uint32_t n)
{
    if (!a || !b || !out || !n || !std::isfinite(scale) ||
        a.size < static_cast<size_t>(n) * sizeof(float) ||
        b.size < static_cast<size_t>(n) * sizeof(float) ||
        out.size < static_cast<size_t>(n) * sizeof(float))
        return false;
    OpsPush p{};
    p.op = OP_SCALED_ADD;
    p.n = n;
    p.f0 = scale;
    // D03-F: counted once at the canonical backend. The fused adapter forwards
    // here, so it must not bump this counter again.
    Deep2::MoEPlaceLive().moe_gpu_scaled_add_ops++;
    return dispatchOps(a, b, out, out, p, (n + 63u) / 64u);
}

// G-stream: zero a device buffer via vkCmdFillBuffer, honoring the fused context.
bool VulkanCompute::DispatchFillZero(DeviceBuf& out, uint32_t n)
{
    if (!out || n == 0 || out.size < static_cast<size_t>(n) * sizeof(float)) return false;
    VkCommandBuffer cmd = fusedCmd_;
    VkQueryPool query = fusedQuery_;
    const bool own = !fused_;
    if (own && !beginCommand(cmd, query, true)) return false;
    vkCmdFillBuffer(cmd, out.buffer, 0, static_cast<VkDeviceSize>(n) * sizeof(float), 0);
    recordComputeBarrier(cmd);
    if (own && !endSubmitWait(cmd, query, GpuWorkKind::ModelCompute, 0, workEpoch_, nullptr)) return false;
    return true;
}

bool VulkanCompute::DispatchSwiGLU(
    DeviceBuf& gate, DeviceBuf& up, DeviceBuf& out, uint32_t n)
{
    OpsPush p{}; p.op=OP_SWIGLU; p.n=n;
    return n && dispatchOps(gate,up,out,out,p,(n+63u)/64u);
}

bool VulkanCompute::DispatchReLUSquared(
    DeviceBuf& input, DeviceBuf& out, uint32_t n)
{
    OpsPush p{}; p.op=OP_RELU2; p.n=n;
    return n && dispatchOps(input,input,out,out,p,(n+63u)/64u);
}

bool VulkanCompute::DispatchSiLU(
    DeviceBuf& input, DeviceBuf& out, uint32_t n)
{
    OpsPush p{}; p.op=OP_SILU; p.n=n;
    return n && dispatchOps(input,input,out,out,p,(n+63u)/64u);
}

bool VulkanCompute::DispatchGptOssActivation(
    DeviceBuf& gate, DeviceBuf& up, DeviceBuf& out, uint32_t n)
{
    OpsPush p{}; p.op=OP_GPTOSS_GLU; p.n=n;
    return n && dispatchOps(gate, up, out, out, p, (n+63u)/64u);
}

bool VulkanCompute::DispatchRope(
    DeviceBuf& q, DeviceBuf& k, uint32_t headDim,
    uint32_t heads, uint32_t kvHeads, uint32_t pos, float theta,
    uint32_t convention, uint32_t rotaryDim)
{
    if (!headDim || (headDim & 1u) || !heads || !kvHeads || theta <= 0.0f)
        return false;
    if (rotaryDim == 0u || rotaryDim > headDim || (rotaryDim & 1u))
        rotaryDim = headDim;
    {
        static bool s_logged = false;
        if (!s_logged) {
            s_logged = true;
            const char* name = convention == 2u ? "IMROPE" :
                               convention == 1u ? "NEOX" : "interleaved";
            std::fprintf(stderr, "[Deep2] RoPE convention=%s rotaryDim=%u/%u\n",
                         name, rotaryDim, headDim);
            std::fflush(stderr);
        }
    }
    OpsPush p{};
    p.op=OP_ROPE; p.p0=headDim; p.p1=heads; p.p2=kvHeads; p.p3=pos;
    p.p4=convention; p.p5=rotaryDim; p.f0=theta;
    const uint32_t pairs = (heads+kvHeads)*(rotaryDim/2u);
    p.n = pairs;
    return dispatchOps(q,k,q,k,p,(pairs+63u)/64u);
}

bool VulkanCompute::AppendKV(
    DeviceBuf& k, DeviceBuf& v, uint32_t kvDim,
    uint32_t pos, uint32_t layer)
{
    // Layer-split slots map absolute layers onto a sized K/V region whose
    // slot 0 is absolute layer kvLayerBase_.
    const uint32_t relLayer =
        layer >= kvLayerBase_ ? layer - kvLayerBase_ : 0u;
    if (relLayer >= kvArenaLayers_) return false;
    if (!k || !v || kvDim != kvDim_ || pos >= maxSeq_)
        return false;
    const VkDeviceSize bytes = static_cast<VkDeviceSize>(kvDim)*sizeof(float);
    const uint64_t elemOff =
        (static_cast<uint64_t>(relLayer)*maxSeq_ + pos)*kvDim_;
    const VkDeviceSize dstOff =
        static_cast<VkDeviceSize>(elemOff*sizeof(float));
    if (dstOff + bytes > arenaKCache_.size ||
        dstOff + bytes > arenaVCache_.size)
        return false;

    VkCommandBuffer cmd = fusedCmd_;
    VkQueryPool query = fusedQuery_;
    const bool own = !fused_;
    if (own && !beginCommand(cmd,query,true)) return false;

    if (!recordCopy(cmd,k,arenaKCache_,bytes,0,dstOff) ||
        !recordCopy(cmd,v,arenaVCache_,bytes,0,dstOff))
        return false;

    if (!own) {
        // Fused path: the append is a transfer (vkCmdCopyBuffer) and the
        // subsequent attention is a compute dispatch. Without a barrier the
        // attention can read the KV cache before the copy is visible, so a
        // decode step (which appends position N then attends over 0..N) can
        // read stale data. Insert a transfer->compute barrier.
        recordComputeBarrier(cmd);
        return true;
    }
    return endSubmitWait(cmd,query,GpuWorkKind::ModelCompute,
                         bytes*2,workEpoch_,nullptr);
}

bool VulkanCompute::DispatchAttnDecode(
    DeviceBuf& q, DeviceBuf& kCache, DeviceBuf& vCache,
    DeviceBuf& out, uint32_t headDim,
    uint32_t heads, uint32_t kvHeads,
    uint32_t seqLen, float scale, uint32_t layer)
{
    // Layer-relative addressing mirrors AppendKV (kvLayerBase_ offset).
    const uint32_t relLayer =
        layer >= kvLayerBase_ ? layer - kvLayerBase_ : 0u;
    if (relLayer >= kvArenaLayers_) return false;
    if (!headDim || !heads || !kvHeads || heads%kvHeads ||
        !seqLen || seqLen>maxSeq_) return false;

    uint64_t base = static_cast<uint64_t>(relLayer)*maxSeq_*kvDim_;
    // Overflow-safe: the shader indexes up to base + seqLen*kvDim - 1
    // (t in [0,seqLen), kh in [0,kvHeads), od in [0,headDim)). Require the
    // whole 32-bit index range to fit, not just the base.
    if (base + static_cast<uint64_t>(seqLen)*kvDim_ >
        std::numeric_limits<uint32_t>::max()) return false;

    OpsPush p{};
    p.op=OP_ATTN;
    p.n=heads*headDim;
    p.p0=headDim; p.p1=heads; p.p2=kvHeads; p.p3=seqLen;
    p.p4=kvDim_; p.p5=static_cast<uint32_t>(base); p.f0=scale;
    return dispatchOps(q,kCache,vCache,out,p,(p.n+63u)/64u);
}

bool VulkanCompute::ensureQwen35GatedPipeline() {
    if (qwen35GatedPipeline_ != VK_NULL_HANDLE) return true;
    VkDescriptorSetLayoutBinding b[6]{};
    for (uint32_t i = 0; i < 6; ++i) {
        b[i].binding = i;
        b[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        b[i].descriptorCount = 1;
        b[i].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    }
    VkDescriptorSetLayoutCreateInfo d{};
    d.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    d.bindingCount = 6; d.pBindings = b;
    if (vkCreateDescriptorSetLayout(device_, &d, nullptr, &qwen35GatedSetLayout_) != VK_SUCCESS)
        return false;
    VkPushConstantRange p{};
    p.stageFlags = VK_SHADER_STAGE_COMPUTE_BIT; p.size = 10u * sizeof(uint32_t);
    VkPipelineLayoutCreateInfo l{};
    l.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
    l.setLayoutCount = 1; l.pSetLayouts = &qwen35GatedSetLayout_;
    l.pushConstantRangeCount = 1; l.pPushConstantRanges = &p;
    if (vkCreatePipelineLayout(device_, &l, nullptr, &qwen35GatedPipelineLayout_) != VK_SUCCESS)
        return false;
    const std::string path = shaderPath("attn_qwen35_gated.spv");
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) return false;
    const std::streamsize sz = f.tellg(); f.seekg(0, std::ios::beg);
    std::vector<uint32_t> code(static_cast<size_t>(sz) / 4u);
    if (!f.read(reinterpret_cast<char*>(code.data()), sz)) return false;
    VkShaderModuleCreateInfo sm{}; sm.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
    sm.codeSize = static_cast<size_t>(sz); sm.pCode = code.data();
    VkShaderModule mod = VK_NULL_HANDLE;
    if (vkCreateShaderModule(device_, &sm, nullptr, &mod) != VK_SUCCESS) return false;
    VkPipelineShaderStageCreateInfo ss{}; ss.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    ss.stage = VK_SHADER_STAGE_COMPUTE_BIT; ss.module = mod; ss.pName = "main";
    VkComputePipelineCreateInfo cp{}; cp.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
    cp.stage = ss; cp.layout = qwen35GatedPipelineLayout_;
    VkResult r = vkCreateComputePipelines(device_, VK_NULL_HANDLE, 1, &cp, nullptr, &qwen35GatedPipeline_);
    vkDestroyShaderModule(device_, mod, nullptr);
    if (r != VK_SUCCESS) return false;
    VkDescriptorSetAllocateInfo a{}; a.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    a.descriptorPool = descriptorPool_; a.descriptorSetCount = 1;
    a.pSetLayouts = &qwen35GatedSetLayout_;
    return vkAllocateDescriptorSets(device_, &a, &qwen35GatedDescriptorSet_) == VK_SUCCESS;
}

bool VulkanCompute::DispatchQwen35GatedAttention(
    DeviceBuf& qGate, DeviceBuf& kCache, DeviceBuf& vCache, DeviceBuf& qNorm,
    DeviceBuf& kNorm, DeviceBuf& out, uint32_t headDim, uint32_t heads,
    uint32_t kvHeads, uint32_t seqLen, uint32_t ropeDim, uint32_t qgStride,
    float theta, float scale, float eps) {
    if (!device_ || !qGate || !kCache || !vCache || !qNorm || !kNorm || !out ||
        !headDim || !heads || !kvHeads || heads % kvHeads || !seqLen ||
        ropeDim > headDim || qgStride < 2u * headDim || theta <= 0.0f || scale <= 0.0f)
        return false;
    if (qGate.size < static_cast<VkDeviceSize>(heads) * qgStride * sizeof(float) ||
        kCache.size < static_cast<VkDeviceSize>(seqLen) * kvHeads * headDim * sizeof(float) ||
        vCache.size < static_cast<VkDeviceSize>(seqLen) * kvHeads * headDim * sizeof(float) ||
        out.size < static_cast<VkDeviceSize>(heads) * headDim * sizeof(float) ||
        qNorm.size < static_cast<VkDeviceSize>(headDim) * sizeof(float) ||
        kNorm.size < static_cast<VkDeviceSize>(headDim) * sizeof(float)) return false;
    if (!ensureQwen35GatedPipeline()) return false;
    DeviceBuf* bufs[6] = {&qGate, &kCache, &vCache, &qNorm, &kNorm, &out};
    VkDescriptorBufferInfo infos[6]{}; VkWriteDescriptorSet w[6]{};
    for (uint32_t i = 0; i < 6; ++i) {
        infos[i] = {bufs[i]->buffer, 0, bufs[i]->size};
        w[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET; w[i].dstSet = qwen35GatedDescriptorSet_;
        w[i].dstBinding = i; w[i].descriptorCount = 1;
        w[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; w[i].pBufferInfo = &infos[i];
    }
    vkUpdateDescriptorSets(device_, 6, w, 0, nullptr);
    VkCommandBuffer cmd = fusedCmd_; VkQueryPool query = fusedQuery_; const bool own = !fused_;
    if (own && !beginCommand(cmd, query, true)) return false;
    struct Push { uint32_t hd,h,kh,seq,kvd,rd,stride; float theta,scale,eps; } p{
        headDim,heads,kvHeads,seqLen,kvHeads*headDim,ropeDim,qgStride,theta,scale,eps};
    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, qwen35GatedPipeline_);
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, qwen35GatedPipelineLayout_, 0, 1,
                            &qwen35GatedDescriptorSet_, 0, nullptr);
    vkCmdPushConstants(cmd, qwen35GatedPipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(p), &p);
    vkCmdDispatch(cmd, (heads * headDim + 63u) / 64u, 1, 1);
    recordComputeBarrier(cmd);
    if (!own) return true;
    return endSubmitWait(cmd, query, GpuWorkKind::ModelCompute,
                         static_cast<size_t>(heads) * headDim * sizeof(float), workEpoch_, nullptr);
}

// ---- Native SSM depthwise causal convolution (deep2_ssm_conv1d.spv) ----
void VulkanCompute::FreeSsmConvHistory(SsmConvHistory& h) {
    if (!device_) return;
    if (h.committed.buffer) { vkDestroyBuffer(device_, h.committed.buffer, nullptr); h.committed.buffer = VK_NULL_HANDLE; }
    if (h.staged.buffer) { vkDestroyBuffer(device_, h.staged.buffer, nullptr); h.staged.buffer = VK_NULL_HANDLE; }
    h.initialized = false;
    h.allocatedBytes = 0;
}

bool VulkanCompute::AllocateSsmConvHistory(uint32_t channels, uint32_t kernelWidth,
                                           SsmConvHistory& h) {
    if (!device_ || channels == 0 || kernelWidth == 0) return false;
    // B = 4 * max(1, C*(K-1)); checked arithmetic.
    const uint64_t elements = static_cast<uint64_t>(channels) * (kernelWidth - 1u);
    const uint64_t count = elements == 0 ? 1 : elements;
    if (count > UINT64_MAX / sizeof(float)) return false;
    const VkDeviceSize bytes = static_cast<VkDeviceSize>(count) * sizeof(float);
    const VkBufferUsageFlags usage =
        VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT;
    const VkMemoryPropertyFlags req = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
    DeviceBuf committed{};
    DeviceBuf staged{};
    // 2D.4: persistent history MUST use dedicated allocations (createBuffer),
    // not recyclable scratch buffers, so request-lifetime ownership is exclusive
    // and cannot be aliased/recycled by transient dispatches.
    if (!createBuffer(bytes, usage, req, committed)) return false;
    if (!createBuffer(bytes, usage, req, staged)) { destroyBuffer(committed); return false; }
    // Zero-initialize both with a transfer-write -> compute barrier.
    VkCommandBuffer cmd = fusedCmd_;
    VkQueryPool query = fusedQuery_;
    const bool own = !fused_;
    if (own && !beginCommand(cmd, query, true)) {
        destroyBuffer(committed); destroyBuffer(staged); return false;
    }
    vkCmdFillBuffer(cmd, committed.buffer, 0, bytes, 0);
    vkCmdFillBuffer(cmd, staged.buffer, 0, bytes, 0);
    recordComputeBarrier(cmd);
    if (own && !endSubmitWait(cmd, query, GpuWorkKind::ModelCompute, bytes, workEpoch_, nullptr)) {
        destroyBuffer(committed); destroyBuffer(staged); return false;
    }
    // Publish only on full success; existing valid history is preserved on failure.
    if (h.committed.buffer) destroyBuffer(h.committed);
    if (h.staged.buffer) destroyBuffer(h.staged);
    h.committed = committed;
    h.staged = staged;
    h.channels = channels;
    h.kernelWidth = kernelWidth;
    h.allocatedBytes = bytes;
    h.initialized = true;
    return true;
}

bool VulkanCompute::EnsureSsmConvHistory(uint32_t layer, uint32_t channels,
                                         uint32_t kernelWidth) {
    auto it = ssmConvHistories_.try_emplace(layer).first;
    if (it->second.initialized) return true;
    return AllocateSsmConvHistory(channels, kernelWidth, it->second);
}

void VulkanCompute::FreeAllSsmConvHistories() {
    for (auto& kv : ssmConvHistories_) FreeSsmConvHistory(kv.second);
    ssmConvHistories_.clear();
    stagedSsmLayers_.clear();
}

void VulkanCompute::StageSsmConv(uint32_t layer) {
    for (uint32_t l : stagedSsmLayers_) if (l == layer) return;
    stagedSsmLayers_.push_back(layer);
}

void VulkanCompute::CommitSsmConvToken() {
    // Swap staged <-> committed only for layers staged this token.  After the
    // swap, committed holds the new state and staged is the reusable buffer.
    for (uint32_t layer : stagedSsmLayers_) {
        auto it = ssmConvHistories_.find(layer);
        if (it == ssmConvHistories_.end()) continue;
        std::swap(it->second.committed, it->second.staged);
    }
    stagedSsmLayers_.clear();
}

void VulkanCompute::DiscardSsmConvToken() {
    // Drop staged updates; committed state is untouched.
    stagedSsmLayers_.clear();
}

bool VulkanCompute::ensureSsmConv1DPipeline() {
    if (ssmConv1DPipeline_ != VK_NULL_HANDLE) return true;
    VkDescriptorSetLayoutBinding b[6]{};
    for (uint32_t i = 0; i < 6; ++i) {
        b[i].binding = i;
        b[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        b[i].descriptorCount = 1;
        b[i].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    }
    VkDescriptorSetLayoutCreateInfo d{};
    d.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    d.bindingCount = 6; d.pBindings = b;
    if (vkCreateDescriptorSetLayout(device_, &d, nullptr, &ssmConv1DSetLayout_) != VK_SUCCESS)
        return false;
    VkPushConstantRange p{};
    p.stageFlags = VK_SHADER_STAGE_COMPUTE_BIT; p.size = 4u * sizeof(uint32_t); // 16 bytes
    VkPipelineLayoutCreateInfo l{};
    l.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
    l.setLayoutCount = 1; l.pSetLayouts = &ssmConv1DSetLayout_;
    l.pushConstantRangeCount = 1; l.pPushConstantRanges = &p;
    if (vkCreatePipelineLayout(device_, &l, nullptr, &ssmConv1DPipelineLayout_) != VK_SUCCESS)
        return false;
    const std::string path = shaderPath("deep2_ssm_conv1d.spv");
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) return false;
    const std::streamsize sz = f.tellg(); f.seekg(0, std::ios::beg);
    std::vector<uint32_t> code(static_cast<size_t>(sz) / 4u);
    if (!f.read(reinterpret_cast<char*>(code.data()), sz)) return false;
    VkShaderModuleCreateInfo sm{}; sm.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
    sm.codeSize = static_cast<size_t>(sz); sm.pCode = code.data();
    VkShaderModule mod = VK_NULL_HANDLE;
    if (vkCreateShaderModule(device_, &sm, nullptr, &mod) != VK_SUCCESS) return false;
    VkPipelineShaderStageCreateInfo ss{}; ss.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    ss.stage = VK_SHADER_STAGE_COMPUTE_BIT; ss.module = mod; ss.pName = "main";
    VkComputePipelineCreateInfo cp{}; cp.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
    cp.stage = ss; cp.layout = ssmConv1DPipelineLayout_;
    VkResult r = vkCreateComputePipelines(device_, VK_NULL_HANDLE, 1, &cp, nullptr, &ssmConv1DPipeline_);
    vkDestroyShaderModule(device_, mod, nullptr);
    if (r != VK_SUCCESS) return false;
    VkDescriptorSetAllocateInfo a{}; a.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    a.descriptorPool = descriptorPool_; a.descriptorSetCount = 1;
    a.pSetLayouts = &ssmConv1DSetLayout_;
    return vkAllocateDescriptorSets(device_, &a, &ssmConv1DDescriptorSet_) == VK_SUCCESS;
}

bool VulkanCompute::DispatchSsmConv1D(DeviceBuf& x, DeviceBuf& weights, DeviceBuf& bias,
                                      DeviceBuf& histIn, DeviceBuf& out, DeviceBuf& histOut,
                                      uint32_t channels, uint32_t kernelWidth,
                                      bool hasBias, bool applySiLU) {
    // 2D.1: serialize the whole synchronous dispatch through GPU completion so
    // concurrent agents cannot overwrite the shared descriptor set's bindings.
    std::lock_guard<std::mutex> lock(ssmConv1DMutex_);
    if (!device_ || !x || !weights || !bias || !histIn || !out || !histOut ||
        !channels || !kernelWidth) return false;
    const uint64_t histWidth = (uint64_t)kernelWidth - 1u;
    if (x.size < (VkDeviceSize)channels * sizeof(float) ||
        out.size < (VkDeviceSize)channels * sizeof(float) ||
        weights.size < (VkDeviceSize)channels * kernelWidth * sizeof(float) ||
        (hasBias && bias.size < (VkDeviceSize)channels * sizeof(float)) ||
        histIn.size < (VkDeviceSize)channels * histWidth * sizeof(float) ||
        histOut.size < (VkDeviceSize)channels * histWidth * sizeof(float)) return false;
    if (!ensureSsmConv1DPipeline()) return false;
    DeviceBuf* bufs[6] = {&x, &weights, &bias, &histIn, &out, &histOut};
    VkDescriptorBufferInfo infos[6]{}; VkWriteDescriptorSet w[6]{};
    for (uint32_t i = 0; i < 6; ++i) {
        infos[i] = {bufs[i]->buffer, 0, bufs[i]->size};
        w[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET; w[i].dstSet = ssmConv1DDescriptorSet_;
        w[i].dstBinding = i; w[i].descriptorCount = 1;
        w[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; w[i].pBufferInfo = &infos[i];
    }
    vkUpdateDescriptorSets(device_, 6, w, 0, nullptr);
    VkCommandBuffer cmd = fusedCmd_; VkQueryPool query = fusedQuery_; const bool own = !fused_;
    if (own && !beginCommand(cmd, query, true)) return false;
    struct Push { uint32_t channels, kernelWidth, hasBias, applySiLU; } p{
        channels, kernelWidth, hasBias ? 1u : 0u, applySiLU ? 1u : 0u};
    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, ssmConv1DPipeline_);
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, ssmConv1DPipelineLayout_, 0, 1,
                            &ssmConv1DDescriptorSet_, 0, nullptr);
    vkCmdPushConstants(cmd, ssmConv1DPipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(p), &p);
    vkCmdDispatch(cmd, (channels + 127u) / 128u, 1, 1);
    recordComputeBarrier(cmd);
    if (!own) return true;
    return endSubmitWait(cmd, query, GpuWorkKind::ModelCompute,
                         (VkDeviceSize)channels * sizeof(float), workEpoch_, nullptr);
}

bool VulkanCompute::DispatchAttnDecodeSplitKV(
    DeviceBuf& q, DeviceBuf& kCache, DeviceBuf& vCache,
    DeviceBuf& out, uint32_t headDim,
    uint32_t heads, uint32_t kvHeads,
    uint32_t seqLen, float scale, uint32_t layer)
{
    // Split-kv dispatch disabled unless explicitly enabled
    if (!cspdEnabled_) return false;

    if (!cspdPartialPipeline_ || !cspdReducePipeline_) return false;
    if (!q || !kCache || !vCache || !out) return false;
    if (!headDim || !heads || !kvHeads || heads % kvHeads ||
        !seqLen || seqLen > maxSeq_) return false;

    const uint32_t relLayer =
        layer >= kvLayerBase_ ? layer - kvLayerBase_ : 0u;
    if (relLayer >= kvArenaLayers_) return false;

    // Chunk configuration
    const uint32_t chunkTokens = 4096;
    uint32_t numChunks = (seqLen + chunkTokens - 1) / chunkTokens;
    if (numChunks == 0) numChunks = 1;

    // Scratch size: numChunks * heads * (headDim + 2) floats
    const uint64_t scratchElems = static_cast<uint64_t>(numChunks) * heads * (headDim + 2);
    if (!EnsureScratch(0, static_cast<size_t>(scratchElems))) return false;
    DeviceBuf& scratch = Scratch(0);
    if (!scratch) return false;

    VkCommandBuffer cmd = fusedCmd_;
    VkQueryPool query = fusedQuery_;
    const bool own = !fused_;
    if (own && !beginCommand(cmd, query, true)) return false;

    // ---- Partial kernel dispatch ----
    {
        VkDescriptorSet set = getOpsDescriptor(q, kCache, vCache, scratch);
        if (set == VK_NULL_HANDLE) return false;

        vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, cspdPartialPipeline_);
        vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE,
                                cspdPartialPipelineLayout_, 0, 1, &set, 0, nullptr);

        CspdPartialPush p{};
        p.headDim = headDim;
        p.heads = heads;
        p.kvHeads = kvHeads;
        p.seqLen = seqLen;
        p.kvDim = kvDim_;
        p.layerBase = static_cast<uint32_t>(static_cast<uint64_t>(relLayer) * maxSeq_ * kvDim_);
        p.chunkTokens = chunkTokens;
        p.numChunks = numChunks;
        p.scale = scale;

        vkCmdPushConstants(cmd, cspdPartialPipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT,
                           0, sizeof(p), &p);

        // One workgroup per (head, chunk)
        uint32_t groupsX = heads * numChunks;
        vkCmdDispatch(cmd, groupsX, 1, 1);
        recordComputeBarrier(cmd);
    }

    // ---- Reduce kernel dispatch ----
    {
        VkDescriptorSet set = getOpsDescriptor(scratch, out, scratch, scratch);
        if (set == VK_NULL_HANDLE) return false;

        vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, cspdReducePipeline_);
        vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE,
                                cspdReducePipelineLayout_, 0, 1, &set, 0, nullptr);

        CspdReducePush p{};
        p.headDim = headDim;
        p.heads = heads;
        p.numChunks = numChunks;

        vkCmdPushConstants(cmd, cspdReducePipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT,
                           0, sizeof(p), &p);

        uint32_t groupsX = (heads * headDim + 63u) / 64u;
        vkCmdDispatch(cmd, groupsX, 1, 1);
        recordComputeBarrier(cmd);
    }

    if (!own) return true;
    GpuWorkInterval wi{};
    const bool ok = endSubmitWait(cmd, query, GpuWorkKind::ModelCompute,
                                  static_cast<size_t>(scratchElems * sizeof(float)), workEpoch_, &wi);
    if (ok) cspdDecodeNs_ += wi.calibratedDurationNs();
    return ok;
}

void VulkanCompute::clearRecordedQ4K() {
    for(auto& kv:recordedQ4K_) {
        auto& r=kv.second;
        if(r.fence) vkDestroyFence(device_,r.fence,nullptr);
        if(r.cmd&&commandPool_)
            vkFreeCommandBuffers(device_,commandPool_,1,&r.cmd);
    }
    recordedQ4K_.clear();
}

bool VulkanCompute::EnsureMlaAttn(uint32_t nHeads, uint32_t qkDim, uint32_t vDim,
                                 uint32_t nope, uint32_t rope, uint32_t maxSeq,
                                 uint32_t nLayers)
{
    // MLA attention pipeline initialization.
    // Creates compute pipeline with descriptor sets for Q, K, V, K_pe buffers.
    // Preconditions: nHeads, qkDim, vDim, nope, rope, maxSeq, nLayers validated against device capabilities.
    if (nHeads == 0 || qkDim == 0 || vDim == 0 || nLayers == 0) return false;

    // Return early if pipeline already created
    if (mlaPipeline_ != VK_NULL_HANDLE) return true;

    // Create MLA descriptor set layout with bindings for Q, K, V, K_pe, output
    VkDescriptorSetLayoutBinding bindings[5]{};
    for (uint32_t i = 0; i < 5; ++i) {
        bindings[i].binding = i;
        bindings[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        bindings[i].descriptorCount = 1;
        bindings[i].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    }
    VkDescriptorSetLayoutCreateInfo dli{};
    dli.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    dli.bindingCount = 5;
    dli.pBindings = bindings;
    VkResult r = vkCreateDescriptorSetLayout(device_, &dli, nullptr, &mlaSetLayout_);
    if (r != VK_SUCCESS) {
        printf("[MLA] Failed to create descriptor set layout: %d\n", (int)r);
        return false;
    }

    // Create MLA pipeline layout with descriptor set and push constants
    VkPushConstantRange pcr{};
    pcr.stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    pcr.offset = 0;
    pcr.size = 7 * sizeof(uint32_t) + 3 * sizeof(float);

    VkPipelineLayoutCreateInfo pli{};
    pli.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
    pli.setLayoutCount = 1;
    pli.pSetLayouts = &mlaSetLayout_;
    pli.pushConstantRangeCount = 1;
    pli.pPushConstantRanges = &pcr;
    r = vkCreatePipelineLayout(device_, &pli, nullptr, &mlaPipelineLayout_);
    if (r != VK_SUCCESS) {
        printf("[MLA] Failed to create pipeline layout: %d\n", (int)r);
        vkDestroyDescriptorSetLayout(device_, mlaSetLayout_, nullptr);
        mlaSetLayout_ = VK_NULL_HANDLE;
        return false;
    }

    // Create MLA compute pipeline from shader
    std::string shader = shaderPath("attn_decode_mla.spv");
    if (shader.empty()) {
        printf("[MLA] Shader attn_decode_mla.spv not found\n");
        return false;
    }

    std::ifstream f(shader, std::ios::binary | std::ios::ate);
    if (!f) {
        printf("[MLA] Failed to open shader file: %s\n", shader.c_str());
        return false;
    }
    std::streamsize sz = f.tellg();
    f.seekg(0, std::ios::beg);
    std::vector<uint32_t> code(static_cast<size_t>(sz) / 4);
    if (!f.read(reinterpret_cast<char*>(code.data()), sz)) {
        printf("[MLA] Failed to read shader file: %s\n", shader.c_str());
        return false;
    }

    VkShaderModuleCreateInfo sm{};
    sm.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
    sm.codeSize = static_cast<size_t>(sz);
    sm.pCode = code.data();
    VkShaderModule module = VK_NULL_HANDLE;
    r = vkCreateShaderModule(device_, &sm, nullptr, &module);
    if (r != VK_SUCCESS) {
        printf("[MLA] Failed to create shader module: %d\n", (int)r);
        return false;
    }

    VkPipelineShaderStageCreateInfo psc{};
    psc.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    psc.stage = VK_SHADER_STAGE_COMPUTE_BIT;
    psc.module = module;
    psc.pName = "main";

    VkComputePipelineCreateInfo cpi{};
    cpi.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
    cpi.stage = psc;
    cpi.layout = mlaPipelineLayout_;
    r = vkCreateComputePipelines(device_, VK_NULL_HANDLE, 1, &cpi, nullptr, &mlaPipeline_);
    if (r != VK_SUCCESS) {
        printf("[MLA] Failed to create compute pipeline: %d\n", (int)r);
        vkDestroyShaderModule(device_, module, nullptr);
        return false;
    }

    vkDestroyShaderModule(device_, module, nullptr);

    // Create descriptor set for MLA
    VkDescriptorSetAllocateInfo dei{};
    dei.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    dei.descriptorPool = descriptorPool_;
    dei.descriptorSetCount = 1;
    dei.pSetLayouts = &mlaSetLayout_;
    r = vkAllocateDescriptorSets(device_, &dei, &mlaDescriptorSet_);
    if (r != VK_SUCCESS) {
        printf("[MLA] Failed to allocate descriptor set: %d\n", (int)r);
        vkDestroyPipelineLayout(device_, mlaPipelineLayout_, nullptr);
        mlaPipelineLayout_ = VK_NULL_HANDLE;
        vkDestroyPipeline(device_, mlaPipeline_, nullptr);
        mlaPipeline_ = VK_NULL_HANDLE;
        return false;
    }

    printf("[MLA] EnsureMlaAttn: pipeline created successfully nHeads=%u qkDim=%u vDim=%u\n",
           nHeads, qkDim, vDim);
    return true;
}

bool VulkanCompute::DispatchAttnDecodeMLA(DeviceBuf& q, DeviceBuf& kb, DeviceBuf& vb,
                                         DeviceBuf& kpe, DeviceBuf& out,
                                         uint32_t qkDim, uint32_t vDim, uint32_t nope,
                                         uint32_t rope, uint32_t nHeads, uint32_t pos,
                                         float theta, float scale, float ropeScale,
                                         uint32_t layer)
{
    // This entry point consumes explicit sequence-major K/V buffers:
    //   Q  [head][qkDim]
    //   K  [position][head][nope]
    //   V  [position][head][vDim]
    //   K-pe [position][rope]
    // It intentionally does not pretend to reconstruct a latent KV cache.
    // Callers using latent MLA storage must use the latent/decompression path.
    if (!q || !kb || !vb || !kpe || !out || pos == UINT32_MAX || theta <= 0.0f ||
        scale <= 0.0f || ropeScale <= 0.0f)
        return false;
    if (qkDim != nope + rope) {
        printf("[MLA] Invalid qkDim=%u, expected nope+%u=%u\n", qkDim, nope, nope + rope);
        return false;
    }
    if (qkDim > 256 || nope == 0 || rope == 0 || vDim == 0 || nHeads == 0 ||
        nHeads > 256 || rope > qkDim || nope > qkDim ||
        (static_cast<uint64_t>(nHeads) * qkDim * sizeof(float)) > q.size ||
        (static_cast<uint64_t>(pos + 1) * nHeads * nope * sizeof(float)) > kb.size ||
        (static_cast<uint64_t>(pos + 1) * nHeads * vDim * sizeof(float)) > vb.size ||
        (static_cast<uint64_t>(pos + 1) * rope * sizeof(float)) > kpe.size ||
        (static_cast<uint64_t>(nHeads) * vDim * sizeof(float)) > out.size) {
        printf("[MLA] Buffer/layout validation failed heads=%u qk=%u nope=%u rope=%u v=%u pos=%u\n",
               nHeads, qkDim, nope, rope, vDim, pos);
        return false;
    }

    // Ensure MLA pipeline is initialized
    if (!EnsureMlaAttn(nHeads, qkDim, vDim, nope, rope, 0, 1)) return false;

    VkDescriptorBufferInfo infos[5]{};
    infos[0] = {q.buffer, 0, q.size};
    infos[1] = {kb.buffer, 0, kb.size};
    infos[2] = {vb.buffer, 0, vb.size};
    infos[3] = {kpe.buffer, 0, kpe.size};
    infos[4] = {out.buffer, 0, out.size};
    VkWriteDescriptorSet writes[5]{};
    for (uint32_t i = 0; i < 5; ++i) {
        writes[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
        writes[i].dstSet = mlaDescriptorSet_;
        writes[i].dstBinding = i;
        writes[i].descriptorCount = 1;
        writes[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        writes[i].pBufferInfo = &infos[i];
    }
    vkUpdateDescriptorSets(device_, 5, writes, 0, nullptr);

    VkCommandBuffer cmd = fusedCmd_;
    VkQueryPool query = fusedQuery_;
    const bool own = !fused_;
    if (own && !beginCommand(cmd, query, true)) return false;

    // Bind the MLA attention pipeline
    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, mlaPipeline_);

    // Bind descriptor sets with Q, K, V, K_pe buffers
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE,
                            mlaPipelineLayout_, 0, 1, &mlaDescriptorSet_, 0, nullptr);

    struct MlaPush {
        uint32_t nHeads, nope, rope, vHeadDim, qkDim, vDim, position;
        float theta, ropeScale, scale;
    } push{nHeads, nope, rope, vDim, qkDim, vDim, pos, theta, ropeScale, scale};
    vkCmdPushConstants(cmd, mlaPipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT,
                       0, sizeof(push), &push);

    // Dispatch: one workgroup per head, 256 lanes per workgroup
    vkCmdDispatch(cmd, nHeads, 1, 1);
    recordComputeBarrier(cmd);

    if (own) {
        if (!endSubmitWait(cmd, query, GpuWorkKind::ModelCompute,
                           static_cast<size_t>(nHeads) * vDim * sizeof(float),
                           workEpoch_, nullptr))
            return false;
    }
    return true;
}

bool VulkanCompute::SubmitRecordedResidentQ4K(
    const GpuWeightView& weight,DeviceBuf& input,DeviceBuf& output,
    uint32_t batch,uint64_t epoch)
{
    if(!weight.valid()||weight.type!=12||!input||!output||
       !batch||batch>4||fused_)
        return false;
    DeviceBuf* wb=nullptr;
    if(!ensureWeightQuant(
            weight.type,weight.data,weight.bytes,wb))
        return false;
    const Q4KBatchTile tile=SelectQ4KBatchTile(
        weight.data,weight.bytes,input,output,
        weight.rows,weight.cols,batch);
    const uint32_t tileN=(uint32_t)tile;
    RecordedQ4KKey key{
        wb->buffer,input.buffer,output.buffer,
        weight.rows,weight.cols,batch,tileN};
    auto it=recordedQ4K_.find(key);
    if(it==recordedQ4K_.end()) {
        RecordedQ4K r{};
        VkCommandBufferAllocateInfo ai{};
        ai.sType=VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
        ai.commandPool=commandPool_;
        ai.level=VK_COMMAND_BUFFER_LEVEL_PRIMARY;
        ai.commandBufferCount=1;
        if(vkAllocateCommandBuffers(device_,&ai,&r.cmd)!=VK_SUCCESS)
            return false;
        VkCommandBufferBeginInfo bi{};
        bi.sType=VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
        bi.flags=VK_COMMAND_BUFFER_USAGE_SIMULTANEOUS_USE_BIT;
        if(vkBeginCommandBuffer(r.cmd,&bi)!=VK_SUCCESS) return false;
        r.set=getQuantDescriptor(*wb,input,output);
        if(r.set==VK_NULL_HANDLE) return false;
        VkPipeline pipe=tile==Q4KBatchTile::Eight
            ? qBatch8RowPipeline_:qBatch4RowPipeline_;
        VkPipelineLayout layout=tile==Q4KBatchTile::Eight
            ? qBatch8RowPipelineLayout_:qBatch4RowPipelineLayout_;
        vkCmdBindPipeline(
            r.cmd,VK_PIPELINE_BIND_POINT_COMPUTE,pipe);
        vkCmdBindDescriptorSets(
            r.cmd,VK_PIPELINE_BIND_POINT_COMPUTE,layout,
            0,1,&r.set,0,nullptr);
        QBatchPush p{};
        p.type=12;p.rows=weight.rows;p.cols=weight.cols;
        p.weightBytes=(uint32_t)weight.bytes;p.batch=batch;
        vkCmdPushConstants(
            r.cmd,layout,VK_SHADER_STAGE_COMPUTE_BIT,
            0,sizeof(p),&p);
        vkCmdDispatch(
            r.cmd,
            (weight.rows+(tileN-1u))/tileN,1,1);
        recordComputeBarrier(r.cmd);
        if(vkEndCommandBuffer(r.cmd)!=VK_SUCCESS) return false;
        VkFenceCreateInfo fi{};
        fi.sType=VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
        if(vkCreateFence(device_,&fi,nullptr,&r.fence)!=VK_SUCCESS)
            return false;
        it=recordedQ4K_.emplace(key,r).first;
        ++recordedQ4KBuilds_;
    }
    auto& r=it->second;
    if(vkWaitForFences(device_,1,&r.fence,VK_TRUE,UINT64_MAX)!=VK_SUCCESS)
        return false;
    if(vkResetFences(device_,1,&r.fence)!=VK_SUCCESS) return false;
    VkSubmitInfo si{};
    si.sType=VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount=1;
    si.pCommandBuffers=&r.cmd;
    {
        std::unique_lock<std::recursive_mutex> globalLock;
        const bool globalSerial = GlobalGpuSerialEnabled();
        if (globalSerial)
            globalLock = std::unique_lock<std::recursive_mutex>(g_gpuSubmitGate);
        if (gatedSubmit(queue_, &si, r.fence) != VK_SUCCESS)
            return false;
    }
    if(vkWaitForFences(device_,1,&r.fence,VK_TRUE,UINT64_MAX)!=VK_SUCCESS)
        return false;
    if (GlobalGpuSerialEnabled()) g_gpuInFlight.fetch_sub(1);
    ++recordedQ4KSubmits_;
    SetWorkEpoch(epoch);
    return true;
}
void VulkanCompute::clearRecordedGroups() {
    for(auto& kv:recordedGroups_) {
        auto& r=kv.second;
        if(r.fence) vkDestroyFence(device_,r.fence,nullptr);
        if(r.cmd&&commandPool_)
            vkFreeCommandBuffers(device_,commandPool_,1,&r.cmd);
    }
    recordedGroups_.clear();
}

static bool deep2RecordedGroupAsyncEnabled() noexcept {
    const char* e=std::getenv("DEEP2_RECORDED_GROUP_ASYNC");
    return e && *e && *e!='0';
}

bool VulkanCompute::SubmitRecordedResidentGroupQ4K(
    const GpuWeightView* weights,size_t weightCount,
    uint32_t cols,uint32_t batch,uint64_t epoch)
{
    if(!weights||weightCount<2||weightCount>3||
       !residentBatchInput_||!batch||batch>4)
        return false;
    if(!EnsureResidentGroupOutputs(weights,weightCount,batch))
        return false;

    DeviceBuf* wb[3]{};
    RecordedGroupKey key{};
    key.input=residentBatchInput_.buffer;
    key.cols=cols;key.batch=batch;key.count=(uint32_t)weightCount;
    for(size_t i=0;i<weightCount;++i) {
        if(!weights[i].valid()||weights[i].type!=12||
           weights[i].cols!=cols||!PinWeightView(weights[i])||
           !ensureWeightQuant(
               weights[i].type,weights[i].data,weights[i].bytes,wb[i]))
            return false;
        key.weight[i]=wb[i]->buffer;
        key.output[i]=residentGroupOutputs_[i].buffer;
        key.rows[i]=weights[i].rows;
    }

    auto it=recordedGroups_.find(key);
    if(it==recordedGroups_.end()) {
        RecordedGroup r{};
        VkCommandBufferAllocateInfo ai{};
        ai.sType=VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
        ai.commandPool=commandPool_;
        ai.level=VK_COMMAND_BUFFER_LEVEL_PRIMARY;
        ai.commandBufferCount=1;
        if(vkAllocateCommandBuffers(device_,&ai,&r.cmd)!=VK_SUCCESS)
            return false;
        VkCommandBufferBeginInfo bi{};
        bi.sType=VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
        bi.flags=VK_COMMAND_BUFFER_USAGE_SIMULTANEOUS_USE_BIT;
        if(vkBeginCommandBuffer(r.cmd,&bi)!=VK_SUCCESS) return false;

        for(size_t i=0;i<weightCount;++i) {
            const Q4KBatchTile tile=SelectQ4KBatchTile(
                weights[i].data,weights[i].bytes,
                residentBatchInput_,residentGroupOutputs_[i],
                weights[i].rows,cols,batch);
            VkPipeline pipe=tile==Q4KBatchTile::Eight
                ? qBatch8RowPipeline_:qBatch4RowPipeline_;
            VkPipelineLayout layout=tile==Q4KBatchTile::Eight
                ? qBatch8RowPipelineLayout_:qBatch4RowPipelineLayout_;
            r.set[i]=getQuantDescriptor(
                *wb[i],residentBatchInput_,residentGroupOutputs_[i]);
            if(r.set[i]==VK_NULL_HANDLE) return false;
            vkCmdBindPipeline(
                r.cmd,VK_PIPELINE_BIND_POINT_COMPUTE,pipe);
            vkCmdBindDescriptorSets(
                r.cmd,VK_PIPELINE_BIND_POINT_COMPUTE,layout,
                0,1,&r.set[i],0,nullptr);
            QBatchPush p{};
            p.type=12;p.rows=weights[i].rows;p.cols=cols;
            p.weightBytes=(uint32_t)weights[i].bytes;p.batch=batch;
            vkCmdPushConstants(
                r.cmd,layout,VK_SHADER_STAGE_COMPUTE_BIT,
                0,sizeof(p),&p);
            const uint32_t tileN=(uint32_t)tile;
            vkCmdDispatch(
                r.cmd,(weights[i].rows+tileN-1u)/tileN,1,1);
            recordComputeBarrier(r.cmd);
        }
        if(vkEndCommandBuffer(r.cmd)!=VK_SUCCESS) return false;
        VkFenceCreateInfo fi{};
        fi.sType=VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
        fi.flags=VK_FENCE_CREATE_SIGNALED_BIT;
        if(vkCreateFence(device_,&fi,nullptr,&r.fence)!=VK_SUCCESS)
            return false;
        it=recordedGroups_.emplace(key,r).first;
        ++recordedGroupBuilds_;
    }

    auto& r=it->second;

    // Timeline fast path. The command buffer was recorded with
    // VK_COMMAND_BUFFER_USAGE_SIMULTANEOUS_USE_BIT in Batch 15, so no host
    // completion wait is needed merely to submit the next immutable group.
    // Same-queue ordering preserves transformer dependency order. The exposed
    // last signal can be consumed by a cross-queue dependent stage.
    if(deep2RecordedGroupAsyncEnabled() && TimelineSemaphoreEnabled()) {
        const uint64_t signal=NextTimelineValue();
        const uint64_t wait=recordedGroupLastSignal_;
        if(!SubmitTimelineCommand(
                r.cmd,queue_,wait,signal,VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT))
            return false;
        recordedGroupLastSignal_=signal;
        ++recordedGroupAsyncSubmits_;
        ++recordedGroupSubmits_;
        SetWorkEpoch(epoch);
        return true;
    }

    ++recordedGroupSyncWaits_;
    if(vkWaitForFences(device_,1,&r.fence,VK_TRUE,UINT64_MAX)!=VK_SUCCESS)
        return false;
    if(vkResetFences(device_,1,&r.fence)!=VK_SUCCESS) return false;
    VkSubmitInfo si{};
    si.sType=VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount=1;si.pCommandBuffers=&r.cmd;
    {
        std::unique_lock<std::recursive_mutex> globalLock;
        const bool globalSerial = GlobalGpuSerialEnabled();
        if (globalSerial)
            globalLock = std::unique_lock<std::recursive_mutex>(g_gpuSubmitGate);
        if (gatedSubmit(queue_, &si, r.fence) != VK_SUCCESS)
            return false;
    }
    if(vkWaitForFences(device_,1,&r.fence,VK_TRUE,UINT64_MAX)!=VK_SUCCESS)
        return false;
    if (GlobalGpuSerialEnabled()) g_gpuInFlight.fetch_sub(1);
    ++recordedGroupSubmits_;
    SetWorkEpoch(epoch);
    return true;
}
void VulkanCompute::clearWeightCache() {
    clearRecordedGroups();
    // Recorded commands reference resident weight buffers.
    // Drop command cache before any unpinned weight buffers are destroyed.
    clearRecordedQ4K();
    for (auto it = weightCache_.begin(); it != weightCache_.end();) {
        if (it->second.pinned) { ++it; continue; }
        weightCacheBytes_ -= it->second.bytes;
        destroyBuffer(it->second.buffer);
        it = weightCache_.erase(it);
    }
}

const VulkanCompute::PeerHandoffCaps&
VulkanCompute::PeerHandoffCapability() const {
    if (peerHandoffCapsProbed_) return peerHandoffCaps_;
    peerHandoffCapsProbed_ = true;
    peerHandoffCaps_ = PeerHandoffCaps{};

    if (!physical_) return peerHandoffCaps_;

    // 1. Device extensions.
    uint32_t extCount = 0;
    if (vkEnumerateDeviceExtensionProperties(
            physical_, nullptr, &extCount, nullptr) == VK_SUCCESS &&
        extCount > 0) {
        std::vector<VkExtensionProperties> ext(extCount);
        if (vkEnumerateDeviceExtensionProperties(
                physical_, nullptr, &extCount, ext.data()) == VK_SUCCESS) {
            for (const auto& e : ext) {
                const std::string name(e.extensionName);
                if (name == "VK_KHR_external_memory")
                    peerHandoffCaps_.externalMemoryExtension = true;
                else if (name == "VK_KHR_external_memory_win32")
                    peerHandoffCaps_.win32 = true;
                else if (name == "VK_KHR_external_semaphore_win32")
                    peerHandoffCaps_.externalSemaphore = true;
                else if (name == "VK_KHR_external_semaphore")
                    peerHandoffCaps_.externalSemaphore = true;
                else if (name == "VK_EXT_external_memory_host")
                    peerHandoffCaps_.externalMemoryHostSupported = true;
            }
        }
    }

    // B5_HOST_IMPORT_PROBE_001: query VkPhysicalDeviceExternalMemoryHostPropertiesEXT
    if (peerHandoffCaps_.externalMemoryHostSupported) {
        VkPhysicalDeviceExternalMemoryHostPropertiesEXT hostProps{
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_MEMORY_HOST_PROPERTIES_EXT
        };
        VkPhysicalDeviceProperties2 p2{
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2
        };
        p2.pNext = &hostProps;
        auto fpGetProps2 = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties2>(
            vkGetInstanceProcAddr(instance_, "vkGetPhysicalDeviceProperties2"));
        if (fpGetProps2) {
            fpGetProps2(physical_, &p2);
            peerHandoffCaps_.minImportedHostPointerAlignment =
                hostProps.minImportedHostPointerAlignment;
        }

        // NOTE: vkGetMemoryHostPointerPropertiesEXT requires the extension to
        // be enabled at device creation. We have added it to the enabled list
        // below (haveExternalMemoryHost), so on fresh instances the device
        // function pointer will be valid.  The honest probe still reports
        // physical-device capability here; the actual import test is done by
        // TestSharedHostImport() after device creation.
        peerHandoffCaps_.hostImportable = false;
        peerHandoffCaps_.hostImportableMemoryTypeBits = 0;
    }
    // B5_SHARED_HOST_IMPORT_001: test actual host pointer import on this device.
    // Must be called after device creation because it uses device-level functions.
    if (!peerHandoffCapsProbed_) {
        peerHandoffCapsProbed_ = true;
    }
    if (!peerHandoffCaps_.externalMemoryExtension || !peerHandoffCaps_.win32)
        return peerHandoffCaps_;

    // 2. Handle-type exportability/importability. The probe asks the device
    // whether an exportable storage buffer of the given Windows handle type
    // is supported at all; unsupported types stay false (fail closed — no
    // fabricated peer support).
    auto probeHandle = [&](VkExternalMemoryHandleTypeFlagBits htype) -> bool {
        VkExternalBufferProperties props{};
        props.sType = VK_STRUCTURE_TYPE_EXTERNAL_BUFFER_PROPERTIES;
        VkPhysicalDeviceExternalBufferInfo info{};
        info.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_BUFFER_INFO;
        info.flags = 0;
        info.usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
                     VK_BUFFER_USAGE_TRANSFER_DST_BIT;
        info.handleType = htype;
        auto fp = reinterpret_cast<PFN_vkGetPhysicalDeviceExternalBufferProperties>(
            vkGetInstanceProcAddr(instance_,
                "vkGetPhysicalDeviceExternalBufferProperties"));
        if (!fp) return false;
        fp(physical_, &info, &props);
        return props.externalMemoryProperties.externalMemoryFeatures != 0;
    };

    peerHandoffCaps_.omtHandle = probeHandle(
        VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT);
    peerHandoffCaps_.d3d12Handle = probeHandle(
        VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D12_RESOURCE_BIT);

    peerHandoffCaps_.externalMemoryApiSupported =
        peerHandoffCaps_.omtHandle || peerHandoffCaps_.d3d12Handle;

    // 3. B5.2a device-group authority. Cross-physical-device OPAQUE_WIN32
    // import is spec-restricted to the SAME underlying physical device, so
    // the API-surface flags above CANNOT license a peer handoff between the
    // two discrete GPUs. The native mechanism is ONE logical
    // VkPhysicalDeviceGroup device spanning both. Probe the instance-level
    // group enumeration: both GPUs must appear in the SAME group, and the
    // group must report subset allocation + we require peer COPY features
    // (checked per-heap at bind time; group presence gates the verdict).
    {
        auto fpGroups = reinterpret_cast<PFN_vkEnumeratePhysicalDeviceGroups>(
            vkGetInstanceProcAddr(instance_,
                "vkEnumeratePhysicalDeviceGroups"));
        if (fpGroups) {
            uint32_t groupCount = 0;
            if (fpGroups(instance_, &groupCount, nullptr) == VK_SUCCESS &&
                groupCount > 0) {
                std::vector<VkPhysicalDeviceGroupProperties> groups(
                    groupCount, VkPhysicalDeviceGroupProperties{});
                groups[0].sType =
                    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_GROUP_PROPERTIES;
                for (size_t i = 1; i < groups.size(); ++i)
                    groups[i].sType =
                        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_GROUP_PROPERTIES;
                if (fpGroups(instance_, &groupCount, groups.data()) ==
                    VK_SUCCESS) {
                    peerHandoffCaps_.groupCount = groupCount;
                    for (const auto& g : groups) {
                        bool hasSelf = false;
                        for (uint32_t i = 0; i < g.physicalDeviceCount; ++i)
                            if (g.physicalDevices[i] == physical_)
                                hasSelf = true;
                        if (hasSelf) {
                            peerHandoffCaps_.subsetAllocation =
                                g.subsetAllocation != VK_FALSE;
                            if (g.physicalDeviceCount > 1) {
                                peerHandoffCaps_.sameDeviceGroup = true;
                                peerHandoffCaps_.deviceGroupSupported = true;
                            }
                        }
                    }
                }
            }
        }
    }

    // Honest verdict: peer handoff is only supported through a device-group
    // logical device. (Peer COPY src/dst features are verified per-heap at
    // bind time when a group device is actually created.)
    peerHandoffCaps_.peerHandoffSupported =
        peerHandoffCaps_.sameDeviceGroup;
    return peerHandoffCaps_;
}

bool VulkanCompute::PinWeightView(const GpuWeightView& view) {
    if (!view.valid()) return false;
    DeviceBuf* b = nullptr;
    if (view.type == 0) {
        const uint64_t key = view.key ? view.key : (uint64_t)(uintptr_t)view.data;
        if (!ensureWeightF32((const float*)view.data, key, view.bytes, b))
            return false;
    } else {
        if (!ensureWeightQuant(view.type, view.data, view.bytes, b, view.key))
            return false;
    }
    const uint64_t key = view.key
        ? view.key
        : ((uint64_t)(uintptr_t)view.data ^
           ((uint64_t)view.bytes << 1) ^
           ((uint64_t)(uint32_t)view.type << 48));
    auto it = weightCache_.find(key);
    if (it == weightCache_.end()) {
        for (auto jt = weightCache_.begin(); jt != weightCache_.end(); ++jt) {
            if (&jt->second.buffer == b || jt->second.buffer.buffer == b->buffer) {
                it = jt; break;
            }
        }
    }
    if (it == weightCache_.end()) return false;
    if (!it->second.pinned) {
        it->second.pinned = true;
        pinnedWeightBytes_ += it->second.bytes;
        ++pinnedWeightEntries_;
    }
    return true;
}

void VulkanCompute::UnpinAllWeights() {
    for (auto& kv : weightCache_) kv.second.pinned = false;
    pinnedWeightBytes_ = 0;
    pinnedWeightEntries_ = 0;
}

bool VulkanCompute::TrimUnpinnedWeightCache(uint32_t completedBlock) {
    if (!device_) return false;
    // NCRO P0-B (budget-aware, lifetime-safe retention):
    //   keepResident == retention && a positive weight budget is active.
    // The destructive block-boundary reclaim (device-wide idle + clearWeightCache
    // + ReclaimAllResidents) is the ONLY VRAM bound when no positive budget is
    // set, so it must run in that case. When a budget IS active the unified LRU
    // (EvictResidentObjectsFor, which counts weightCacheBytes_ + residentObjectBytes_
    // against weightBudgetBytes_) enforces the envelope on demand, so resident
    // buffers and quant slices are RETAINED across the block boundary instead of
    // destroyed and reconstructed. Reclamation is never bypassed without an
    // enforced budget (avoids unbounded resident growth / OOM).
    const bool retention = ::RawrXD::Deep2::QuantDot::WeightCacheRetention();
    const bool budgetEnforced = weightBudgetBytes_ > 0;
    const bool keepResident = retention && budgetEnforced;
    const size_t beforeBytes = weightCacheBytes_;
    const size_t beforeEntries = weightCache_.size();
    const size_t beforeResidentBytes = residentObjectBytes_;
    if (keepResident) {
        // Retain valid allocations: only unpin so the budgeted LRU can reclaim
        // under pressure. No buffer destruction => no device-wide idle wait.
        UnpinAllWeights();
    } else {
        // All Deep2 quant-dot submissions are fence-waited before their outputs
        // are consumed. Waiting here makes destruction safe even when a caller
        // used the recorded-group path immediately before the block boundary.
        if (vkDeviceWaitIdle(device_) != VK_SUCCESS) return false;
        UnpinAllWeights();
        // Non-retention, or retention without an enforced budget: drop unpinned
        // quant slices and reclaim all direct-resident buffers as the VRAM bound.
        clearWeightCache();
        ReclaimAllResidents();
    }
    const size_t evictedBytes = beforeBytes - weightCacheBytes_;
    // NCRO: this per-block diagnostic fires ~27x per generated token; synchronous
    // logging in the hot path is a major non-compute overhead. Routed through the
    // unified, storage-agnostic toggle (rawr::VerboseLogEnabled) -- default OFF,
    // on via env RAWRXD_VERBOSE_LOG or the runtime control file "rawr_verbose.on".
    // The whole fprintf (including the deviceLocalHeapHeadroom() query) is gated
    // before any formatting/collection/output.
    if (rawr::VerboseLogEnabled())
        std::fprintf(stderr,
                     "[GPU_RESIDENCY] instance=%p block=%u pinned_weight_bytes=%zu "
                     "cached_weight_bytes=%zu weight_budget_bytes=%zu "
                     "live_allocation_count=%zu "
                     "live_device_bytes=%zu live_device_allocations=%llu "
                     "evicted_weight_bytes=%zu resident_reclaimed_bytes=%zu "
                     "pending_retire_bytes=%zu committed_bytes=%zu "
                     "heap_headroom_bytes=%zu\n",
                     static_cast<const void*>(this),
                 completedBlock, pinnedWeightBytes_, weightCacheBytes_,
                 weightBudgetBytes_,
                 static_cast<size_t>(liveDeviceAllocations_),
                 liveDeviceBytes_,
                 static_cast<unsigned long long>(liveDeviceAllocations_),
                 evictedBytes, beforeResidentBytes,
                 pendingRetireBytes_, PhysicalCommittedBytes(),
                 deviceLocalHeapHeadroom());
    (void)beforeEntries;
    return true;
}

bool VulkanCompute::evictWeightCacheUntil(size_t incomingBytes) {
    if (weightBudgetBytes_ && incomingBytes > weightBudgetBytes_) return false;

    while (weightBudgetBytes_ && (incomingBytes > weightBudgetBytes_ ||
           weightCacheBytes_ > weightBudgetBytes_ - incomingBytes)) {
        auto victim = weightCache_.end();
        for (auto it = weightCache_.begin(); it != weightCache_.end(); ++it) {
            if (it->second.pinned) continue;
            if (victim == weightCache_.end() ||
                it->second.lastUse < victim->second.lastUse) {
                victim = it;
            }
        }
        if (victim == weightCache_.end()) return false;

        const size_t bytes = victim->second.bytes;
        destroyBuffer(victim->second.buffer);
        weightCache_.erase(victim);
        weightCacheBytes_ = bytes <= weightCacheBytes_
            ? weightCacheBytes_ - bytes : 0;
    }

    if (memoryBudgetAvailable_) {
        while (!checkLiveHeapAdmission(incomingBytes)) {
            auto victim = weightCache_.end();
            for (auto it = weightCache_.begin(); it != weightCache_.end(); ++it) {
                if (it->second.pinned) continue;
                if (victim == weightCache_.end() ||
                    it->second.lastUse < victim->second.lastUse) {
                    victim = it;
                }
            }
            if (victim == weightCache_.end()) return false;

            const size_t bytes = victim->second.bytes;
            destroyBuffer(victim->second.buffer);
            weightCache_.erase(victim);
            weightCacheBytes_ = bytes <= weightCacheBytes_
                ? weightCacheBytes_ - bytes : 0;
        }
    }

    return true;
}

bool VulkanCompute::ensureWeightF32(
    const float* weights, uint64_t key, size_t bytes, DeviceBuf*& out)
{
    out = nullptr;
    // DEEP2_DIRECT_RESIDENT_DISPATCH_001: certification — the resident
    // hot path must never reach admission. Any hit here while a resident
    // dispatch is active is a lookup violation.
    if (residentDispatchDepth_) {
        ++residentLookupViolations_;
#ifdef _DEBUG
        std::fprintf(stderr,
            "[RESIDENT_LOOKUP_VIOLATION] ensureWeightF32 depth=%u key=%llu\n",
            residentDispatchDepth_,
            static_cast<unsigned long long>(key));
#endif
    }
    auto it = weightCache_.find(key);
    if (it != weightCache_.end()) {
        ++weightHits_;
        it->second.lastUse = weightUseClock_++;
        out = &it->second.buffer;
        return true;
    }
    if (!weights || !bytes || bytes % sizeof(float) != 0 ||
        bytes > std::numeric_limits<size_t>::max() - 3u) return false;
    if (weightBudgetBytes_ && bytes > weightBudgetBytes_) return false;
    if (!evictWeightCacheUntil(bytes)) return false;
    if (!checkLiveHeapAdmission(bytes)) {
        fprintf(stderr, "[WEIGHT_BUDGET_BLOCK] key=%llu live_headroom_insufficient need=%zu\n",
                static_cast<unsigned long long>(key), bytes);
        return false;
    }

    // P0-A: reserve `bytes` against the strict physical budget for the duration
    // of the allocation. Released automatically on every exit path (rollback on
    // failure; on success the bytes are committed to weightCacheBytes_ first, so
    // the reservation release does not double-count).
    AllocReservation reservation(allocReservedBytes_, bytes);

    WeightCacheEntry e{};
    size_t padded = (bytes+3u)&~size_t(3u);
    if (!createBuffer(padded,
                      VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
                      VK_BUFFER_USAGE_TRANSFER_DST_BIT |
                      VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
                      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,e.buffer))
        return false;
    if (!uploadToBuffer(e.buffer,weights,bytes)) {
        destroyBuffer(e.buffer);
        return false;
    }
    e.bytes=bytes; e.type=0; e.lastUse=weightUseClock_++;
    decltype(weightCache_)::iterator ins;
    try {
        auto result = weightCache_.try_emplace(key);
        if (!result.second) {
            destroyBuffer(e.buffer);
            return false;
        }
        ins = result.first;
    } catch (...) {
        destroyBuffer(e.buffer);
        return false;
    }
    ins->second = std::move(e);
    // P0-A: transfer reservation -> committed (W) atomically w.r.t. admission
    // (both under apiMu_). Release the reservation immediately before the commit
    // so there is no transient A+W double count.
    reservation.release();
    weightCacheBytes_ += bytes;
    ++weightUploads_;
    out=&ins->second.buffer;
    return true;
}

bool VulkanCompute::ensureWeightQuant(
    int type, const void* weights, size_t bytes, DeviceBuf*& out,
    uint64_t cacheKey)
{
    {
        static std::atomic<uint64_t> s_dbg{0};
        if (s_dbg.fetch_add(1) == 0) {
            std::fprintf(stderr,
                "[rawrxd.perf.v1][T05] ensureWeightQuant ENTER addr=%p "
                "enabled=%d\n",
                rawrxd::perf::Recorder::instance().addr(),
                (int)rawrxd::perf::Recorder::instance().enabled());
            std::fflush(stderr);
        }
    }
    rawrxd::perf::Scope perfScope(15, type, 0, bytes, cacheKey,
                                  rawrxd::perf::kFlagCpuBlocking,
                                  "Residency", "weight_residency");
    // DEEP2_DIRECT_RESIDENT_DISPATCH_001: certification counter — see
    // ensureWeightF32.
    if (residentDispatchDepth_) {
        ++residentLookupViolations_;
#ifdef _DEBUG
        std::fprintf(stderr,
            "[RESIDENT_LOOKUP_VIOLATION] ensureWeightQuant depth=%u type=%d\n",
            residentDispatchDepth_, type);
#endif
    }
    // Streaming shard mappings may recycle the same virtual address for a
    // different tensor.  When the caller has a stable tensor identity, use it
    // for cache ownership; raw pointer identity is only a compatibility path.
    const uint64_t key = cacheKey != 0
        ? quantWeightKey(reinterpret_cast<const void*>(static_cast<uintptr_t>(cacheKey)), bytes, type)
        : quantWeightKey(weights, bytes, type);
    auto it=weightCache_.find(key);
    if(it!=weightCache_.end()){
        ++weightHits_;
        it->second.lastUse = weightUseClock_++;
        out=&it->second.buffer;
        return true;
    }
    if(!weights||!bytes||bytes > std::numeric_limits<size_t>::max() - 3u) {
        fprintf(stderr,"[EWB_Q4K] FAIL1 weights=%p bytes=%zu\n",weights,bytes);
        return false;
    }
    const size_t padded=(bytes+3u)&~size_t(3u);
    if(weightBudgetBytes_ && padded>weightBudgetBytes_) {
        fprintf(stderr,"[EWB_Q4K] FAIL2 budget=%zu bytes=%zu\n",weightBudgetBytes_,bytes);
        return false;
    }

    size_t headroom_before = deviceLocalHeapHeadroom();
    bool evict_ok = evictWeightCacheUntil(padded);
    if(!evict_ok) {
        size_t headroom_after = deviceLocalHeapHeadroom();
        fprintf(stderr,
            "Q4K_ADMISSION_FAIL"
            " stage=EVICT_EXHAUSTED"
            " request=%zu"
            " cacheBytes=%zu"
            " cacheEntries=%zu"
            " headroom_before=%zu"
            " headroom_after=%zu"
            " weightBudget=%zu"
            " memoryBudget=%d\n",
            bytes, weightCacheBytes_, weightCache_.size(), headroom_before, headroom_after,
            weightBudgetBytes_, (int)memoryBudgetAvailable_);
        return false;
    }
    if (!checkLiveHeapAdmission(padded)) {
        size_t headroom_after = deviceLocalHeapHeadroom();
        fprintf(stderr,
            "Q4K_ADMISSION_FAIL"
            " stage=LIVE_HEADROOM"
            " request=%zu"
            " cacheBytes=%zu"
            " cacheEntries=%zu"
            " headroom_before=%zu"
            " headroom_after=%zu"
            " weightBudget=%zu"
            " memoryBudget=%d\n",
            bytes, weightCacheBytes_, weightCache_.size(), headroom_before, headroom_after,
            weightBudgetBytes_, (int)memoryBudgetAvailable_);
        fprintf(stderr, "[WEIGHT_BUDGET_BLOCK] key=%llu live_headroom_insufficient need=%zu\n",
                static_cast<unsigned long long>(key), bytes);
        return false;
    }

    // P0-A: reserve `bytes` against the strict physical budget for the duration
    // of the quantized allocation (mirrors ensureWeightF32). Released on every
    // exit path (rollback on failure); on success weightCacheBytes_ += bytes
    // commits before the guard releases, so no transient A+W double count.
    AllocReservation reservation(allocReservedBytes_, padded);

    WeightCacheEntry e{};
    std::vector<unsigned char> tmp;
    try { tmp.resize(padded,0); } catch (...) { return false; }
    std::memcpy(tmp.data(),weights,bytes);
    if(!createBuffer(padded,
        VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
        VK_BUFFER_USAGE_TRANSFER_DST_BIT |
        VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
        VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,e.buffer)) {
        fprintf(stderr,"[EWB_Q4K] FAIL4 createBuffer padded=%zu\n",padded);
        return false;
    }

    if(!uploadToBuffer(e.buffer,tmp.data(),padded)){
        fprintf(stderr,"[EWB_Q4K] FAIL5 uploadToBuffer padded=%zu\n",padded);
        destroyBuffer(e.buffer); return false;
    }
    e.bytes=padded; e.type=type; e.lastUse=weightUseClock_++;

    decltype(weightCache_)::iterator ins;
    try {
        auto result = weightCache_.try_emplace(key);
        if (!result.second) {
            destroyBuffer(e.buffer);
            return false;
        }
        ins = result.first;
    } catch (...) {
        destroyBuffer(e.buffer);
        return false;
    }
    ins->second = std::move(e);
    reservation.release();
    weightCacheBytes_+=padded;
    ++weightUploads_;
    out=&ins->second.buffer;
    return true;
}

bool VulkanCompute::DispatchGemvDevice(
    const float* weights, uint64_t key,
    DeviceBuf& input, DeviceBuf& output,
    uint32_t rows, uint32_t cols)
{
    // RAWRXD_GUARD_5: after VK_ERROR_DEVICE_LOST the queue and buffers are
    // invalid; refuse new work so callers abort the request instead of consuming
    // zeroed or stale results.
    if (lostSeq_.lost) return false;

    if(!weights||!rows||!cols||rows*sizeof(float)>output.size ||
       cols*sizeof(float)>input.size) return false;
    size_t count=0;
    if(mulOverflow(rows,cols,count) ||
       count>std::numeric_limits<size_t>::max()/sizeof(float)) return false;

    DeviceBuf* w=nullptr;
    if(!ensureWeightF32(weights,key,count*sizeof(float),w)) return false;
    OpsPush p{}; p.op=OP_GEMV_F32; p.n=rows; p.p0=cols;
    bool ok=dispatchOps(*w,input,output,output,p,(rows+63u)/64u);
    if(ok) ++gemvSuccess_;
    return ok;
}

bool VulkanCompute::DispatchGemvQ8KTest(
    const void* weights, size_t weightBytes,
    DeviceBuf& input, DeviceBuf& output, uint32_t rows, uint32_t cols)
{
    if (!initialized_ || lostSeq_.lost || !weights || weightBytes == 0 || !rows || !cols)
        return false;
    const size_t expected = QuantPackedRowBytes(12, cols) * static_cast<size_t>(rows);
    if (expected == 0 || weightBytes < expected) return false;
    if (!q4kQ8Pipeline_) {
        const std::string spv = shaderPath("gemv_q4k.spv");
        if (spv.empty() || !createPipelineFromFile(spv, qSetLayout_, sizeof(QBatchPush),
                                                   q4kQ8PipelineLayout_, q4kQ8Pipeline_))
            return false;
    }
    DeviceBuf* wb = nullptr;
    if (!ensureWeightQuant(12, weights, weightBytes, wb)) return false;
    VkCommandBuffer cmd = fusedCmd_;
    VkQueryPool query = fusedQuery_;
    const bool own = !fused_;
    if (own && !beginCommand(cmd, query, true)) return false;
    VkDescriptorSet set = getQuantDescriptor(*wb, input, output);
    if (set == VK_NULL_HANDLE) return false;
    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, q4kQ8Pipeline_);
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, q4kQ8PipelineLayout_, 0, 1, &set, 0, nullptr);
    QBatchPush p{}; p.type = 12; p.rows = rows; p.cols = cols;
    p.weightBytes = static_cast<uint32_t>(weightBytes); p.batch = 1;
    vkCmdPushConstants(cmd, q4kQ8PipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(p), &p);
    vkCmdDispatch(cmd, rows, 1, 1);
    recordComputeBarrier(cmd);
    // In fused mode the command buffer is owned by the layer; endSubmitWait
    // would free it and the next layer would use a dangling handle.
    if (!own) return true;
    return endSubmitWait(cmd, query, GpuWorkKind::ModelCompute, 0, 0, nullptr);
}

bool VulkanCompute::DispatchGemvQ8KDump(
    const void* weights, size_t weightBytes,
    DeviceBuf& input, DeviceBuf& output, uint32_t rows, uint32_t cols)
{
    if (!initialized_ || !weights || weightBytes == 0 || !rows || !cols) return false;
    if (!q4kDumpPipeline_) {
        std::string spv = shaderPath("gemv_q4k_dump.spv");
        if (const char* overrideSpv = std::getenv("RAWRXD_Q8K_DUMP_SPV")) {
            if (*overrideSpv) spv = overrideSpv;
        }
        if (spv.empty()) {
            spv = (std::filesystem::path(__FILE__).parent_path() / "shaders" / "gemv_q4k_dump.spv").string();
        }
        if (spv.empty() || !createPipelineFromFile(spv, qSetLayout_, sizeof(QBatchPush),
                                                   q4kQ8PipelineLayout_, q4kDumpPipeline_))
            return false;
    }
    DeviceBuf* wb = nullptr;
    if (!ensureWeightQuant(12, weights, weightBytes, wb)) return false;
    VkCommandBuffer cmd = fusedCmd_;
    VkQueryPool query = fusedQuery_;
    const bool own = !fused_;
    if (own && !beginCommand(cmd, query, true)) return false;
    VkDescriptorSet set = getQuantDescriptor(*wb, input, output);
    if (set == VK_NULL_HANDLE) return false;
    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, q4kDumpPipeline_);
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, q4kQ8PipelineLayout_, 0, 1, &set, 0, nullptr);
    QBatchPush p{}; p.type = 12; p.rows = rows; p.cols = cols; p.weightBytes = 144; p.batch = 1;
    vkCmdPushConstants(cmd, q4kQ8PipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(p), &p);
    vkCmdDispatch(cmd, rows, 1, 1);
    recordComputeBarrier(cmd);
    if (!own) return true;
    return endSubmitWait(cmd, query, GpuWorkKind::ModelCompute, 0, 0, nullptr);
}

// G07: zero-copy quantized GEMV. Binds a device-resident weight buffer (a
// REAPSELF device lease) directly as the quantized operand and records a
// compute-write -> consumer-read barrier. No host readback or re-upload.
bool VulkanCompute::DispatchGemvQuantFromDevice(
    int type, DeviceBuf& weights, size_t weightBytes,
    DeviceBuf& input, DeviceBuf& output, uint32_t rows, uint32_t cols) {
    if (lostSeq_.lost) return false;
    if (!weights || !input || !output || !rows || !cols || weightBytes == 0) return false;
    // Use the canonical packed-row geometry and the same reference quant
    // shader used by the host-backed path.  The old implementation was
    // accidentally restricted to Q4_K/type 12, which forced every other
    // provider-backed quantized operand through a host upload.  Keep the
    // capability fail-closed: an unsupported type reports false from
    // QuantPackedRowBytes/dispatchQuant rather than silently decoding bytes
    // with the wrong layout.
    const size_t rowBytes = QuantPackedRowBytes(type, cols);
    if (rowBytes == 0 || !qPipeline_) return false;
    if (rowBytes > std::numeric_limits<size_t>::max() / rows) return false;
    const uint64_t inputRequired = static_cast<uint64_t>(cols) * sizeof(float);
    const uint64_t outputRequired = static_cast<uint64_t>(rows) * sizeof(float);
    if (inputRequired > input.size || outputRequired > output.size) return false;
    const size_t expected = rowBytes * static_cast<size_t>(rows);
    if (expected == 0 || weightBytes < expected || weights.size < weightBytes) return false;
    if (weightBytes > std::numeric_limits<uint32_t>::max()) return false;

    QPush p{};
    p.type = static_cast<uint32_t>(type);
    p.rows = rows;
    p.cols = cols;
    p.weightBytes = static_cast<uint32_t>(weightBytes);
    // dispatchQuant owns fused-vs-standalone command-buffer selection,
    // descriptor binding, barriers, timestamp accounting and completion.
    // Passing the already-resident DeviceBuf here avoids any host copy.
    return dispatchQuant(weights, input, output, p);
}

bool VulkanCompute::RetainNamedDeviceLease(
    const std::string& name, int& lease, DeviceBuf& buffer) {
    // Name -> table is the sole lock order used by all named operations.
    // Mapping ownership cannot disappear between lookup and retain.
    std::lock_guard<std::mutex> nameLock(leaseNameMu_);
    const auto it = leaseByName_.find(name);
    if (it == leaseByName_.end()) return false;
    const int id = it->second;
    std::lock_guard<std::mutex> leaseLock(leaseMu_);
    if (id < 0 || static_cast<size_t>(id) >= deviceLeases_.size())
        return false;
    auto& l = deviceLeases_[static_cast<size_t>(id)];
    if (!l.buf || l.refcount == 0 ||
        l.refcount == std::numeric_limits<uint64_t>::max())
        return false;
    ++l.refcount;
    lease = id;
    buffer = l.buf; // handle is now protected by our additional reference
    return true;
}

void VulkanCompute::RegisterLease(const std::string& name, int lease) {
    // Keep this transfer-only API: the caller contributes one existing
    // reference. A duplicate mapping is not another owned reference.
    int replaced = -1;
    {
        std::lock_guard<std::mutex> lk(leaseNameMu_);
        {
            std::lock_guard<std::mutex> ll(leaseMu_);
            if (lease < 0 || static_cast<size_t>(lease) >= deviceLeases_.size() ||
                !deviceLeases_[static_cast<size_t>(lease)].buf ||
                deviceLeases_[static_cast<size_t>(lease)].refcount == 0)
                return;
        }
        auto it = leaseByName_.find(name);
        if (it != leaseByName_.end()) {
            if (it->second == lease) return;
            replaced = it->second;
        }
        leaseByName_[name] = lease;
    }
    if (replaced >= 0) ReleaseDeviceLease(replaced);
}

// G-stream: completion-driven per-tile reclamation.
void VulkanCompute::ReleaseLease(const std::string& name) {
    int lease = -1;
    {
        std::lock_guard<std::mutex> lk(leaseNameMu_);
        auto it = leaseByName_.find(name);
        if (it == leaseByName_.end()) return;
        lease = it->second;
        leaseByName_.erase(it);
    }
    if (lease >= 0) ReleaseDeviceLease(lease);
}

void VulkanCompute::ClearNamedLeases() {
    std::vector<int> leases;
    {
        std::lock_guard<std::mutex> lk(leaseNameMu_);
        leases.reserve(leaseByName_.size());
        for (const auto& entry : leaseByName_)
            leases.push_back(entry.second);
        leaseByName_.clear();
    }
    for (int lease : leases)
        if (lease >= 0) ReleaseDeviceLease(lease);
}

// G07: named GEMV owns its source through recording and GPU completion.
bool VulkanCompute::TryGemvFromLease(const std::string& name, int type,
                                     DeviceBuf& input, DeviceBuf& output,
                                     uint32_t rows, uint32_t cols) {
    std::lock_guard<std::recursive_mutex> apiLock(apiMu_);
    if (cleanupBlocked_.load(std::memory_order_acquire)) return false;
    int lease = -1;
    DeviceBuf wbuf;
    if (!RetainNamedDeviceLease(name, lease, wbuf)) return false;
    const bool fusedPath = fused_;
    const bool ok = DispatchGemvQuantFromDevice(
        type, wbuf, wbuf.size, input, output, rows, cols);
    if (fusedPath && ok) {
        // EndFusedLayer now owns the retained reference.
        fusedAssemblyRetainedLeases_.push_back(lease);
    } else if (!fusedPath && !ok) {
        // The standalone helper does not currently expose a pre-submit vs
        // uncertain-submit result; conservatively retain until verified idle.
        cleanupBlocked_.store(true, std::memory_order_release);
        uncertainGemvLeases_.push_back(lease);
    } else {
        // A fused failure after partial recording could have left commands
        // referring to this allocation; preserve it until command reset/idle.
        if (fusedPath && !ok) fusedAssemblyRetainedLeases_.push_back(lease);
        else ReleaseDeviceLease(lease);
    }
    return ok;
}

// G-stream: tiled quantized GEMV. Same Q4_K x Q8_K superkernel as
// DispatchGemvQuantFromDevice, but dispatches only `tileRows` rows and writes
// them at output offset `rowStart`. The weight buffer must contain exactly the
// tile's rows (assembled by the caller via a bounded rolling window).
bool VulkanCompute::DispatchGemvQuantTiled(
    int type, DeviceBuf& weights, size_t weightBytes,
    DeviceBuf& input, DeviceBuf& output, uint32_t rows, uint32_t cols,
    uint32_t rowStart, uint32_t tileRows) {
    if (lostSeq_.lost) return false;
    if (!weights || !input || !output || !rows || !cols || weightBytes == 0 || tileRows == 0) return false;
    if (!q4kQ8Pipeline_) return false;
    // G-stream: universal tiled GEMV — any format the authoritative gemv_q4k
    // shader implements (Q4_0/Q5_0/Q5_1/Q8_0/Q2_K/Q3_K/Q4_K/Q5_K/Q6_K/IQ4_NL).
    const size_t rowBytes = QuantPackedRowBytes(type, cols);
    if (rowBytes == 0) return false;   // type not supported by the shader
    if (rowStart >= rows || tileRows > rows - rowStart) return false;
    if (rowBytes > std::numeric_limits<size_t>::max() / tileRows) return false;
    if (weightBytes > std::numeric_limits<uint32_t>::max()) return false;
    const uint64_t inputRequired = static_cast<uint64_t>(cols) * sizeof(float);
    const uint64_t outputRequired = (static_cast<uint64_t>(rowStart) + tileRows) * sizeof(float);
    if (inputRequired > input.size || outputRequired > output.size) return false;
    const size_t expected = rowBytes * static_cast<size_t>(tileRows);
    if (expected == 0 || weightBytes < expected || weights.size < weightBytes) return false;
    // G-stream: the output byte offset must satisfy the device's storage-buffer
    // offset alignment (a real Vulkan descriptor requirement).
    const VkDeviceSize align = minStorageBufferOffsetAlignment();
    const VkDeviceSize outOff = static_cast<VkDeviceSize>(rowStart) * sizeof(float);
    if (align == 0 || (outOff % align) != 0) return false;
    if (fused_) return false;
    VkCommandBuffer cmd = fusedCmd_;
    VkQueryPool query = fusedQuery_;
    if (!beginCommand(cmd, query, true)) return false;
    VkDescriptorSet set = getQuantDescriptorOut(
        weights, input, output, outOff,
        static_cast<VkDeviceSize>(tileRows) * sizeof(float));
    if (set == VK_NULL_HANDLE) {
        vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
        return false;
    }
    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, q4kQ8Pipeline_);
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, q4kQ8PipelineLayout_, 0, 1, &set, 0, nullptr);
    QBatchPush p{}; p.type = static_cast<uint32_t>(type); p.rows = tileRows; p.cols = cols;
    p.weightBytes = static_cast<uint32_t>(weightBytes); p.batch = 1;
    vkCmdPushConstants(cmd, q4kQ8PipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(p), &p);
    vkCmdDispatch(cmd, tileRows, 1, 1);
    recordComputeBarrier(cmd);
    const bool ok = endSubmitWait(cmd, query, GpuWorkKind::ModelCompute, 0, 0, nullptr);
    // G-stream: free the tile descriptor only on confirmed completion. On
    // timeout / device loss the GPU may still reference it, so retain it in the
    // pending list and drain once the device has had time to quiesce.
    if (ok) {
        vkFreeDescriptorSets(device_, descriptorPool_, 1, &set);
    } else {
        std::lock_guard<std::mutex> lk(assemblyReclaimMu_);
        pendingTileDescriptorFrees_.push_back(set);
    }
    return ok;
}

bool VulkanCompute::TryGemvTiledFromLease(const std::string& name, int type,
                                          DeviceBuf& input, DeviceBuf& output,
                                          uint32_t rows, uint32_t cols,
                                          uint32_t rowStart, uint32_t tileRows) {
    std::lock_guard<std::recursive_mutex> apiLock(apiMu_);
    if (cleanupBlocked_.load(std::memory_order_acquire)) return false;
    int lease = -1;
    DeviceBuf wbuf;
    if (!RetainNamedDeviceLease(name, lease, wbuf)) return false;
    const bool ok = DispatchGemvQuantTiled(
        type, wbuf, wbuf.size, input, output, rows, cols, rowStart, tileRows);
    if (ok) ReleaseDeviceLease(lease);
    else {
        // A failed standalone wait may leave the dispatch in flight.
        cleanupBlocked_.store(true, std::memory_order_release);
        uncertainGemvLeases_.push_back(lease);
    }
    return ok;
}

// G07: device-side contiguous assembly (no host readback). Allocates a VRAM
// buffer and device-to-device copies each lease segment into it.
//
// Corrected contract (defects 1-6):
//   1. The segments must tile [0, bytes) exactly: gap-free, non-overlapping,
//      complete. A partial/holed plan is rejected up front — invalid spans are
//      never silently skipped.
//   2. Success requires every requested byte to be assembled (cursor == bytes),
//      not merely "copied > 0".
//   3. Every source/destination range is bounds-checked against the real buffer
//      sizes before anything is recorded.
//   4. When a fused layer is recording, the copies are recorded into the shared
//      fused command buffer and ownership is integrated with the fused submit
//      (EndFusedLayer owns completion) instead of being rejected.
//   5. Source leases are retained (refcount++) for the duration of the transfer
//      so the GPU never reads a freed allocation.
//   6. A non-fused fence timeout / device loss does NOT destroy the destination
//      or release the sources under the GPU; they are parked in the pending
//      reclamation queue and drained once the fence signals.
int VulkanCompute::AssembleDeviceBuffer(uint64_t bytes,
                                        const std::vector<SegCopy>& segs) {
    // PDR01: bounded, env-gated device-assembly instrumentation.
    static const bool s_pkgTrace = std::getenv("RAWRXD_PKG_TRACE") != nullptr;
    auto pkgTrace = [&](const char* stage, int rc) {
        if (s_pkgTrace)
            std::fprintf(stderr, "[PKG_ASSEMBLE] stage=%s bytes=%llu segs=%zu rc=%d\n",
                         stage, (unsigned long long)bytes, segs.size(), rc);
    };
    if (lostSeq_.lost || bytes == 0 || segs.empty()) { pkgTrace("precheck", -1); return -1; }

    // ---- Phase 1: validate the complete segment plan before any allocation.
    // Sort by destination offset so coverage can be verified as a single pass.
    std::vector<SegCopy> ordered(segs);
    std::sort(ordered.begin(), ordered.end(),
              [](const SegCopy& a, const SegCopy& b) { return a.dstOff < b.dstOff; });

    struct ResolvedSeg { DeviceBuf src; uint64_t srcOff, dstOff, len; int lease; };
    std::vector<ResolvedSeg> plan;
    plan.reserve(ordered.size());

    uint64_t cursor = 0;
    for (const auto& s : ordered) {
        if (s.len == 0) continue;                       // zero-length is a no-op
        if (s.dstOff != cursor) return -1;              // gap or overlap
        if (s.len > bytes - s.dstOff) return -1;        // dst range exceeds size
        DeviceBuf src;
        {
            std::lock_guard<std::mutex> lk(leaseMu_);
            if (s.lease < 0 || static_cast<size_t>(s.lease) >= deviceLeases_.size()) return -1;
            const DeviceLease& l = deviceLeases_[static_cast<size_t>(s.lease)];
            if (l.refcount == 0 || !l.buf) return -1;   // dead / empty lease
            src = l.buf;                                // copy handle (retained below)
        }
        if (!Transfer::RangeFits(src.size, s.srcOff, s.len)) return -1;  // src bounds
        plan.push_back({src, s.srcOff, s.dstOff, s.len, s.lease});
        cursor += s.len;
    }
    if (cursor != bytes) { pkgTrace("plan_gap", -1); return -1; }  // not every byte assembled
    pkgTrace("plan_ok", 0);

    // Opportunistically reclaim any prior pending assembly whose fence signalled.
    DrainPendingAssemblyReclaim();

    // ---- Phase 2: allocate destination and pin every source lease.
    DeviceBuf dst{};
    if (!createBuffer(bytes,
                      VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
                      VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
                      VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, dst)) { pkgTrace("alloc_fail", -1); return -1; }
    pkgTrace("alloc_ok", 0);

    std::vector<int> retained;
    retained.reserve(plan.size());
    for (const auto& p : plan) {
        if (!RetainDeviceLease(p.lease)) {              // pin source until GPU done
            for (int id : retained) ReleaseDeviceLease(id);
            destroyBuffer(dst);
            return -1;
        }
        retained.push_back(p.lease);
    }
    auto releaseRetained = [&] { for (int id : retained) ReleaseDeviceLease(id); };

    const bool fusedPath = fused_;
    VkCommandBuffer cmd = fusedPath ? fusedCmd_ : VK_NULL_HANDLE;
    VkQueryPool query = fusedPath ? fusedQuery_ : VK_NULL_HANDLE;
    if (fusedPath) {
        if (!cmd) { releaseRetained(); destroyBuffer(dst); return -1; }
    } else {
        if (!beginCommand(cmd, query, true)) { releaseRetained(); destroyBuffer(dst); return -1; }
    }

    // Ensure prior lease writes are visible to the transfer reads.
    recordComputeBarrier(cmd);
    for (const auto& p : plan) {
        VkBufferCopy c{};
        c.srcOffset = static_cast<VkDeviceSize>(p.srcOff);
        c.dstOffset = static_cast<VkDeviceSize>(p.dstOff);
        c.size      = static_cast<VkDeviceSize>(p.len);
        vkCmdCopyBuffer(cmd, p.src.buffer, dst.buffer, 1, &c);
    }
    recordComputeBarrier(cmd);   // assembled writes -> consumer reads

    if (fusedPath) {
        // The fused layer owns submission and completion. Defer source-lease
        // release to EndFusedLayer (fence-confirmed) so the copies stay valid.
        fusedAssemblyRetainedLeases_.insert(fusedAssemblyRetainedLeases_.end(),
                                            retained.begin(), retained.end());
        return AcquireDeviceLease(std::move(dst));
    }

    // ---- Own submission path.
    if (vkEndCommandBuffer(cmd) != VK_SUCCESS) {
        vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
        releaseRetained();
        destroyBuffer(dst);
        return -1;
    }
    VkFence fence = VK_NULL_HANDLE;
    VkFenceCreateInfo fi{}; fi.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
    if (vkCreateFence(device_, &fi, nullptr, &fence) != VK_SUCCESS) {
        vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
        releaseRetained();
        destroyBuffer(dst);
        return -1;
    }
    VkSubmitInfo si{}; si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount = 1; si.pCommandBuffers = &cmd;
    VkResult submit;
    { std::unique_lock<std::recursive_mutex> gate(g_gpuSubmitGate); submit = vkQueueSubmit(queue_, 1, &si, fence); }
    pkgTrace("submitted", (int)submit);
    if (submit != VK_SUCCESS) {
        // Nothing reached the GPU: safe to reclaim immediately.
        vkDestroyFence(device_, fence, nullptr);
        vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
        releaseRetained();
        destroyBuffer(dst);
        return -1;
    }
    VkResult wait = vkWaitForFences(device_, 1, &fence, VK_TRUE, 30000000000ull);
    pkgTrace("wait_done", (int)wait);
    if (wait == VK_SUCCESS) {
        vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
        vkDestroyFence(device_, fence, nullptr);
        releaseRetained();
        return AcquireDeviceLease(std::move(dst));
    }
    // Timeout or device loss: the GPU may still be reading/writing these
    // buffers. Preserve them; a later DrainPendingAssemblyReclaim() reclaims.
    {
        std::lock_guard<std::mutex> lk(assemblyReclaimMu_);
        pendingAssemblyReclaim_.push_back({std::move(dst), std::move(retained), fence, wait, cmd});
    }
    return -1;
}

int VulkanCompute::UploadDeviceLease(const void* bytes, size_t size) {
    if (lostSeq_.lost || !bytes || size == 0) return -1;
    const auto tk0 = std::chrono::steady_clock::now();
    DeviceBuf dst{};
    // 091-B: reuse a compatible pooled device buffer (size >= requested).
    {
        std::lock_guard<std::mutex> lk(leaseMu_);
        for (auto it = devicePool_.begin(); it != devicePool_.end(); ++it) {
            if (it->size >= size) {
                dst = std::move(*it);
                devicePool_.erase(it);
                devicePoolBytes_ -= dst.size;
                break;
            }
        }
    }
    if (!dst) {
    if (!createBuffer(size,
                      VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
                          VK_BUFFER_USAGE_TRANSFER_DST_BIT |
                          VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
                      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, dst))
        return -1;
    }
    {
        static std::atomic<uint64_t> s_n{0}, s_allocNs{0};
        const auto tk1 = std::chrono::steady_clock::now();
        s_allocNs.fetch_add((uint64_t)std::chrono::duration_cast<std::chrono::nanoseconds>(tk1-tk0).count(), std::memory_order_relaxed);
        if (s_n.fetch_add(1, std::memory_order_relaxed) % 50 == 0)
            std::fprintf(stderr, "[UPLOAD_085a] calls=%llu alloc_ms=%llu\n",
                (unsigned long long)s_n.load(std::memory_order_relaxed),
                (unsigned long long)(s_allocNs.load(std::memory_order_relaxed)/1000000ull));
        std::fflush(stderr);
    }
    if (fused_) {
        // 091-C: persistent staging arena with aligned bump suballocation. Each
        // unfinished copy gets a UNIQUE range; the arena is reset only after the
        // fused fence signals in EndFusedLayer. Growth retires the old page via
        // pendingDeviceBufferFrees_ (freed after fence) — never destroys a page
        // still referenced by a recorded command.
        const size_t need = (size + 3u) / 4u * 4u;
        if (stagingUsed_ + need > stagingCap_ || !stagingArena_) {
            const size_t newCap = (stagingUsed_ + need + (1u << 22) + 3u) / 4u * 4u;
            DeviceBuf nb{};
            if (!createBuffer(newCap,
                              VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
                                  VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                              VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                  VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, nb)) {
                destroyBuffer(dst);
                return -1;
            }
            if (stagingArena_ && stagingUsed_) {
                if (!recordCopy(fusedCmd_, stagingArena_, nb, stagingUsed_, 0, 0)) {
                    destroyBuffer(nb); destroyBuffer(dst); return -1;
                }
                pendingDeviceBufferFrees_.push_back(std::move(stagingArena_));
            }
            stagingArena_ = nb;
            stagingCap_ = newCap;
        }
        void* mapped = nullptr;
        if (vkMapMemory(device_, stagingArena_.memory, stagingUsed_, need, 0, &mapped) != VK_SUCCESS) {
            destroyBuffer(dst);
            return -1;
        }
        std::memcpy(mapped, bytes, size);
        vkUnmapMemory(device_, stagingArena_.memory);
        if (!recordCopy(fusedCmd_, stagingArena_, dst, size, stagingUsed_, 0)) {
            destroyBuffer(dst);
            return -1;
        }
        stagingUsed_ += need;
        recordComputeBarrier(fusedCmd_);
        const int lease = AcquireDeviceLease(std::move(dst));
        if (lease < 0 && dst) destroyBuffer(dst);
        return lease;
    }
    if (!uploadToBuffer(dst, bytes, size)) {
        destroyBuffer(dst);
        return -1;
    }
    const int lease = AcquireDeviceLease(std::move(dst));
    if (lease < 0 && dst) destroyBuffer(dst);
    return lease;
}

// G07: reclaim non-fused assemblies whose fence has signalled (or the device is
// lost). Never destroys a buffer whose transfer may still be in flight.
void VulkanCompute::DrainPendingAssemblyReclaim() {
    std::lock_guard<std::mutex> lk(assemblyReclaimMu_);
    if (!device_) return;
    // Elapsed time is not completion evidence. Keep deferred resources
    // while the canonical one-shot owner is unresolved or fusion is active.
    // Device-loss cleanup belongs to the device retirement path.
    if (OneShotBlocked() || DeviceIsLost() || fused_) return;
    // Reclaim deferred tile descriptors only outside active fusion and
    // unresolved one-shot submissions.
    for (auto sit = pendingTileDescriptorFrees_.begin();
         sit != pendingTileDescriptorFrees_.end();) {
        vkFreeDescriptorSets(device_, descriptorPool_, 1, &*sit);
        sit = pendingTileDescriptorFrees_.erase(sit);
    }
    // V01-C: reclaim device buffers whose free was deferred during fusion.
    for (auto& b : pendingDeviceBufferFrees_) destroyBuffer(b);
    pendingDeviceBufferFrees_.clear();
    for (auto it = pendingAssemblyReclaim_.begin(); it != pendingAssemblyReclaim_.end();) {
        const VkResult st = vkGetFenceStatus(device_, it->fence);
        if (st == VK_SUCCESS || st == VK_ERROR_DEVICE_LOST) {
            if (it->command) vkFreeCommandBuffers(device_, commandPool_, 1, &it->command);
            vkDestroyFence(device_, it->fence, nullptr);
            for (int id : it->retained) ReleaseDeviceLease(id);
            destroyBuffer(it->dst);
            it = pendingAssemblyReclaim_.erase(it);
        } else {
            ++it;   // VK_TIMEOUT / still pending
        }
    }
}

bool VulkanCompute::DispatchGemvQuant(
    int type,const void* weights,size_t weightBytes,
    DeviceBuf& input,DeviceBuf& output,uint32_t rows,uint32_t cols,
    uint64_t cacheKey)
{
    rawrxd::perf::Scope perfScope(46, type, 0, weightBytes, cacheKey,
                                  rawrxd::perf::kFlagCpuBlocking,
                                  "Dispatch", "dispatch_gemv");
    {
        static std::atomic<uint64_t> s_dbgCount{0};
        if (s_dbgCount.fetch_add(1) == 0) {
            std::fprintf(stderr,
                "[rawrxd.perf.v1][T05] DispatchGemvQuant ENTER addr=%p "
                "enabled=%d env=%s\n",
                rawrxd::perf::Recorder::instance().addr(),
                (int)rawrxd::perf::Recorder::instance().enabled(),
                std::getenv("RAWRXD_PERF_V1") ? std::getenv("RAWRXD_PERF_V1")
                                              : "(null)");
            std::fflush(stderr);
        }
    }
    // RAWRXD_GUARD_5: after VK_ERROR_DEVICE_LOST the queue and buffers are
    // invalid; refuse new work so callers abort the request instead of consuming
    // zeroed or stale results.
    if (lostSeq_.lost) return false;

    // The original gate only covered very large Q4_K projections, which hid the
    // failure stage for every other shape. Honour the forward-trace switch too
    // so a failed GEMV reports the exact stage that rejected it.
    const bool traceLargeQ = (type == 12 && rows >= 24576u) ||
                             (std::getenv("DEEP2_GPU_FORWARD_TRACE") != nullptr);
    const auto fail = [&](const char* stage) {
        if (traceLargeQ) {
            std::fprintf(stderr,
                         "[MLA_Q_DISPATCH_BACKEND_FAIL] stage=%s type=%d "
                         "rows=%u cols=%u bytes=%zu input=%d output=%d "
                         "inCap=%llu outCap=%llu inReq=%llu outReq=%llu\n",
                         stage, type, rows, cols, weightBytes,
                         input ? 1 : 0, output ? 1 : 0,
                         static_cast<unsigned long long>(input.size),
                         static_cast<unsigned long long>(output.size),
                         static_cast<unsigned long long>(cols) * 4ull,
                         static_cast<unsigned long long>(rows) * 4ull);
            std::fflush(stderr);
        }
        return false;
    };
    if(type!=2 && type!=3 && type!=6 && type!=7 && type!=8 && type!=10 &&
       type!=11 && type!=12 && type!=13 && type!=14 && type!=20 &&
       type!=39 && type!=40) return fail("TYPE");
    const auto checkedBytes = [](uint32_t count, size_t elem, size_t& out) {
        if (!count || elem > std::numeric_limits<size_t>::max() / count) return false;
        out = static_cast<size_t>(count) * elem;
        return true;
    };
    size_t inputBytes = 0, outputBytes = 0;
    if (!checkedBytes(cols, sizeof(float), inputBytes) ||
        !checkedBytes(rows, sizeof(float), outputBytes) ||
        !weights || !weightBytes || !rows || !cols ||
        inputBytes > input.size || outputBytes > output.size)
        return fail("ARGS_OR_ARENA");

    static const bool useQ8K = std::getenv("DEEP2_Q4K_Q8K") != nullptr;
    if (useQ8K && type == 12 && q4kQ8Pipeline_ && weights && weightBytes && rows && cols) {
        const size_t expected = QuantPackedRowBytes(12, cols) * static_cast<size_t>(rows);
        if (expected == 0 || weightBytes < expected) return fail("q8k_size");
        DeviceBuf* wb = nullptr;
        if (!ensureWeightQuant(12, weights, weightBytes, wb)) return fail("q8k_weight");
        VkCommandBuffer cmd = fusedCmd_;
        VkQueryPool query = fusedQuery_;
        const bool own = !fused_;
        if (own && !beginCommand(cmd, query, true)) return fail("q8k_begin");
        VkDescriptorSet set = getQuantDescriptor(*wb, input, output);
        if (set == VK_NULL_HANDLE) return fail("q8k_desc");
        vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, q4kQ8Pipeline_);
        vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, q4kQ8PipelineLayout_, 0, 1, &set, 0, nullptr);
        QBatchPush p{}; p.type = 12; p.rows = rows; p.cols = cols;
        p.weightBytes = static_cast<uint32_t>(weightBytes); p.batch = 1;
        vkCmdPushConstants(cmd, q4kQ8PipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(p), &p);
        vkCmdDispatch(cmd, rows, 1, 1);
        recordComputeBarrier(cmd);
        if (!own) return true;
        if (!endSubmitWait(cmd, query, GpuWorkKind::ModelCompute, 0, 0, nullptr)) return fail("q8k_submit");
        return true;
    }

    if (std::getenv("DEEP2_MOE_PLACE_TRACE")) {
        std::fprintf(stderr,
                     "[MOE_GEMV_GEOMETRY] type=%d rows=%u cols=%u "
                     "weight_bytes=%zu input_required=%zu input_alloc=%llu "
                     "output_required=%zu output_alloc=%llu fused=%d\n",
                     type, rows, cols, weightBytes, inputBytes,
                     static_cast<unsigned long long>(input.size), outputBytes,
                     static_cast<unsigned long long>(output.size), fused_ ? 1 : 0);
        std::fflush(stderr);
    }

    DeviceBuf* w=nullptr;
    if(!ensureWeightQuant(type,weights,weightBytes,w,cacheKey))
        return fail("WEIGHT_RESIDENCY");
    if (!w || w->size < weightBytes)
        return fail("WEIGHT_BUFFER_RANGE");
    if (traceLargeQ) {
        std::fprintf(stderr,
                     "[MLA_Q_DISPATCH_BACKEND] stage=WEIGHT_READY type=%d "
                     "rows=%u cols=%u bytes=%zu weight_buffer=%d\n",
                     type, rows, cols, weightBytes, (w && *w) ? 1 : 0);
        std::fflush(stderr);
    }
    // Decisive Q2_K test (RAWRXD_GPU_WEIGHT_READBACK=1): read the actual device
    // weight buffer back and compare byte-for-byte with the CPU source tensor.
    // Bytes differ -> upload/allocation/cache-identity bug. Bytes match -> the
    // defect is in the descriptor, shader indexing, dispatch geometry, or sync.
    {
        static bool s_weightReadback = false;
        const char* wrbEnv = std::getenv("RAWRXD_GPU_WEIGHT_READBACK");
        if (!s_weightReadback && (type == 10 || type == 8) && wrbEnv && wrbEnv[0] == '1' && wrbEnv[1] == '\0') {
            s_weightReadback = true;
            std::vector<unsigned char> host(weightBytes, 0);
            const bool ok = downloadFromBuffer(*w, host.data(), weightBytes);
            const unsigned char* src = static_cast<const unsigned char*>(weights);
            size_t mismatch = 0;
            size_t firstMis = static_cast<size_t>(-1);
            for (size_t i = 0; i < weightBytes; ++i) {
                if (host[i] != src[i]) { if (firstMis == static_cast<size_t>(-1)) firstMis = i; ++mismatch; }
            }
            std::fprintf(stderr,
                "[GPU_WEIGHT_READBACK] type=%d rows=%u cols=%u bytes=%zu dl=%d mismatch=%zu first=%lld\n",
                type, rows, cols, weightBytes, ok ? 1 : 0, mismatch, static_cast<long long>(firstMis));
            std::fflush(stderr);
        }
    }
    QPush p{};
    p.type=static_cast<uint32_t>(type);
    p.rows=rows; p.cols=cols;
    if(weightBytes>std::numeric_limits<uint32_t>::max()) return fail("WEIGHT_SIZE_U32");
    p.weightBytes=static_cast<uint32_t>(weightBytes);
    bool ok;
        if(type==2) {
            // Q4_0 (type 2): block-oriented, split-half nibble dequantization
            // dispatched via deep2_qgemv.comp with pc.type=2
            ok=dispatchQuant(*w,input,output,p);
        } else if(type==40) {
            ok=dispatchQuantNvfp4(*w,input,output,p);
    } else {
        ok=dispatchQuant(*w,input,output,p);
    }
    // Frozen-input Q2_K GEMV comparison (RAWRXD_Q2K_FROZEN=1): run a CPU Q2_K
    // reference on the SAME weights + input and compare to the GPU output. Splits
    // "GPU dispatch/descriptor/sync defect" from "shader arithmetic correct".
    {
        static bool s_q2kFrozen = false;
        const char* e = std::getenv("RAWRXD_Q2K_FROZEN");
        if (ok && !s_q2kFrozen && type == 10 && e && e[0] == '1' && e[1] == '\0') {
            s_q2kFrozen = true;
            auto f16f = [](uint16_t h) -> float {
                uint32_t sign = (uint32_t)(h & 0x8000u) << 16;
                uint32_t exp = (h >> 10) & 0x1Fu;
                uint32_t mant = h & 0x3FFu;
                uint32_t bits;
                if (exp == 0) {
                    if (mant == 0) bits = sign;
                    else { exp = 127 - 15 + 1; while ((mant & 0x400u) == 0) { mant <<= 1; exp--; } mant &= 0x3FFu; bits = sign | (exp << 23) | (mant << 13); }
                } else if (exp == 31) bits = sign | 0x7F800000u | (mant << 13);
                else bits = sign | ((exp - 15 + 127) << 23) | (mant << 13);
                float r; std::memcpy(&r, &bits, 4); return r;
            };
            std::vector<float> gpuOut(rows, 0.0f), inHost(cols, 0.0f), cpuOut(rows, 0.0f);
            const bool dl = downloadFromBuffer(output, gpuOut.data(), rows * sizeof(float));
            downloadFromBuffer(input, inHost.data(), cols * sizeof(float));
            const uint8_t* wb = (const uint8_t*)weights;
            const uint32_t bpr = (cols + 255u) / 256u;
            for (uint32_t r = 0; r < rows; ++r) {
                const uint8_t* rowp = wb + (size_t)r * bpr * 84u;
                float sum = 0.0f;
                for (uint32_t j = 0; j < cols; ++j) {
                    uint32_t blk = j / 256u, id = j % 256u;
                    const uint8_t* b = rowp + blk * 84u;
                    float d = f16f((uint16_t)(b[80] | (b[81] << 8)));
                    float dm = f16f((uint16_t)(b[82] | (b[83] << 8)));
                    uint32_t chunk = id / 128u, within = id % 128u;
                    uint32_t subB = within / 32u, grp = (within % 32u) / 16u, pos = within % 16u;
                    uint32_t sc = chunk * 8u + subB * 2u + grp;
                    uint8_t ps = b[sc];
                    float ddl = d * float(ps & 15u);
                    float mml = dm * float(ps >> 4u);
                    uint32_t qs = chunk * 32u + grp * 16u + pos;
                    uint32_t sh = subB * 2u;
                    uint32_t q = (b[16u + qs] >> sh) & 3u;
                    sum += (ddl * float(q) - mml) * inHost[j];
                }
                cpuOut[r] = sum;
            }
            double dot = 0, na = 0, nb2 = 0, maxabs = 0; size_t bad = 0, firstBad = (size_t)-1;
            for (uint32_t r = 0; r < rows; ++r) {
                if (!std::isfinite(gpuOut[r]) || !std::isfinite(cpuOut[r])) { if (firstBad==(size_t)-1) firstBad=r; ++bad; continue; }
                dot += (double)gpuOut[r]*cpuOut[r]; na += (double)gpuOut[r]*gpuOut[r]; nb2 += (double)cpuOut[r]*cpuOut[r];
                double dd = std::fabs((double)gpuOut[r]-cpuOut[r]); if (dd>maxabs) maxabs=dd;
            }
            double cos = (na>0 && nb2>0) ? dot/(std::sqrt(na)*std::sqrt(nb2)) : 0.0;
            std::fprintf(stderr, "[Q2K_FROZEN] dl=%d rows=%u cols=%u cos=%.6f maxabs=%.6g nonfinite=%zu first=%lld gpu0=%.4e cpu0=%.4e\n",
                dl?1:0, rows, cols, cos, maxabs, bad, (long long)firstBad, gpuOut[0], cpuOut[0]);
            std::fflush(stderr);
        }
    }
    if(ok) ++gemvSuccess_;
    return ok;
}

// Accumulating packed GEMV for partial-row tiling. Uses the accumulation shader
// (deep2_qgemv_accum.spv) and the SAME descriptor layout (qSetLayout_) as the
// non-accum path -- no duplicate descriptor cache. `accum`=0 overwrites the
// output (first column tile); `accum`!=0 accumulates. `colOffset` is the
// absolute, block-aligned column base. The output DeviceBuf must persist across
// successive column tiles so accumulation is correct.
// A2-05B: transient (non-cached) quant descriptor for one-shot weight buffers.
// Not inserted into quantDescriptorCache_ -> no descriptor-cache growth.
VkDescriptorSet VulkanCompute::getQuantDescriptorTransient(DeviceBuf& w, DeviceBuf& in, DeviceBuf& out)
{
    VkDescriptorSetAllocateInfo ai{};
    ai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    ai.descriptorPool = descriptorPool_;
    ai.descriptorSetCount = 1;
    ai.pSetLayouts = &qSetLayout_;
    VkDescriptorSet set = VK_NULL_HANDLE;
    if (vkAllocateDescriptorSets(device_, &ai, &set) != VK_SUCCESS) return VK_NULL_HANDLE;
    DeviceBuf* bufs[3] = {&w, &in, &out};
    VkDescriptorBufferInfo bi[3]{};
    VkWriteDescriptorSet wr[3]{};
    for (uint32_t i = 0; i < 3; ++i) {
        bi[i].buffer = bufs[i]->buffer; bi[i].offset = 0; bi[i].range = bufs[i]->size;
        wr[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET; wr[i].dstSet = set;
        wr[i].dstBinding = i; wr[i].descriptorCount = 1;
        wr[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; wr[i].pBufferInfo = &bi[i];
    }
    vkUpdateDescriptorSets(device_, 3, wr, 0, nullptr);
    return set;
}

void VulkanCompute::freeQuantDescriptor(VkDescriptorSet set)
{
    if (set == VK_NULL_HANDLE) return;
    const VkResult res = vkFreeDescriptorSets(device_, descriptorPool_, 1, &set);
    if (res != VK_SUCCESS)
        std::fprintf(stderr, "[DESC_FREE_FAIL] res=%d\n", static_cast<int>(res));
}

bool VulkanCompute::DispatchGemvQuantAccum(
    int type,const void* weights,size_t weightBytes,
    DeviceBuf& input,DeviceBuf& output,uint32_t rows,uint32_t cols,
    uint32_t accum,uint32_t colOffset,uint64_t cacheKey)
{
    if (lostSeq_.lost) return false;
    // Only types the accumulation shader decodes correctly.
    if (type!=2 && type!=8 && type!=12 && type!=14) return false;
    if (!qgemvAccumPipeline_) return false;
    if (!weights || !weightBytes || !rows || !cols) return false;
    if (colOffset > cols) return false;
    if (weightBytes > std::numeric_limits<uint32_t>::max()) return false;
    if ((weightBytes & 3u) != 0) return false;
    const auto checkedBytes = [](uint32_t count, size_t elem, size_t& out) {
        if (!count || elem > std::numeric_limits<size_t>::max() / count) return false;
        out = static_cast<size_t>(count) * elem;
        return true;
    };
    size_t inputBytes = 0, outputBytes = 0;
    if (!checkedBytes(cols, sizeof(float), inputBytes) ||
        !checkedBytes(rows, sizeof(float), outputBytes) ||
        inputBytes > input.size || outputBytes > output.size)
        return false;

    VkCommandBuffer cmd = fusedCmd_;
    VkQueryPool query = fusedQuery_;
    const bool own = !fused_;
    // A2-05C: zero-key fused execution would require completion-owned transient
    // storage (Phase B). Fail closed until that ownership exists.
    if (cacheKey == 0 && !own) return false;
    // A2-05B: cacheKey==0 -> one-shot transient weight buffer + transient
    // descriptor, both reclaimed after GPU completion. Only for own (synchronous)
    // submission; the fused path keeps the cached behavior so resources are not
    // reclaimed before the fused command buffer is submitted.
    const bool useTransient = (cacheKey == 0) && own;

    DeviceBuf transientWb{};
    bool transientWbValid = false;
    VkDescriptorSet set = VK_NULL_HANDLE;
    bool transientSet = false;
    DeviceBuf* wb = nullptr;

    if (useTransient) {
        transientWb = AllocDeviceBuffer(weightBytes);
        if (!transientWb.buffer) return false;
        if (!UploadVector(transientWb, static_cast<const float*>(weights), weightBytes / 4)) {
            destroyBuffer(transientWb);
            return false;
        }
        wb = &transientWb;
        transientWbValid = true;
    } else {
        if (!ensureWeightQuant(type, weights, weightBytes, wb)) return false;
    }

    if (own && !beginCommand(cmd, query, true)) {
        if (transientWbValid) destroyBuffer(transientWb);
        return false;
    }

    if (useTransient) { set = getQuantDescriptorTransient(*wb, input, output); transientSet = true; }
    else              { set = getQuantDescriptor(*wb, input, output); }
    if (set == VK_NULL_HANDLE) {
        if (transientWbValid) destroyBuffer(transientWb);
        return false;
    }

    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, qgemvAccumPipeline_);
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE,
                            qgemvAccumPipelineLayout_, 0, 1, &set, 0, nullptr);
    QAccumPush p{};
    p.type = static_cast<uint32_t>(type);
    p.rows = rows;
    p.cols = cols;
    p.weightBytes = static_cast<uint32_t>(weightBytes);
    p.strictOrder = 0;
    p.accum = accum;
    p.colOffset = colOffset;
    vkCmdPushConstants(cmd, qgemvAccumPipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT,
                       0, sizeof(p), &p);
    const uint32_t gx = (rows < 65535u) ? rows : 65535u;
    const uint32_t gy = (rows + gx - 1u) / gx;
    vkCmdDispatch(cmd, gx, gy, 1);
    recordComputeBarrier(cmd);

    if (!own) return true;  // fused: cached resources persist until submit
    if (!endSubmitWait(cmd, query, GpuWorkKind::ModelCompute, 0, 0, nullptr)) {
        if (transientSet) freeQuantDescriptor(set);
        if (transientWbValid) destroyBuffer(transientWb);
        return false;
    }
    // GPU has completed -> safe to reclaim transient resources.
    if (transientSet) freeQuantDescriptor(set);
    if (transientWbValid) destroyBuffer(transientWb);
    return true;
}

    bool VulkanCompute::DispatchRouter(
        const GpuWeightView& routerWeights,
        const float* hiddenState,
        std::vector<int>& expertIds,
        std::vector<float>& weights,
        int topK)
    {
        // GPU MoE Router: computes logits = W * x, returns top-k expert indices and weights
        // routerWeights: [numExperts, hiddenDim] in row-major (GGUF ffn_gate_inp layout)
        // hiddenState: [hiddenDim]
        // Returns true on success, fills expertIds and weights with top-k results
        if(!routerWeights.valid()) return false;
        if(hiddenState == nullptr) return false;
        if(expertIds.empty()) return false;
        if(weights.empty()) return false;
        if(topK <= 0) return false;
        if(routerWeights.type < 0 || routerWeights.type > 40) return false;

        // GPU MoE router — enabled with the production Vulkan-MoE graph.  Both
        // environment names remain explicit disable switches for quarantine
        // and controlled CPU comparison; otherwise the router must be present
        // whenever a native MoE forward is requested.
        const char* routerEnv = std::getenv("DEEP2_GPU_ROUTER");
        const char* moeEnv = std::getenv("RAWRXD_WHA_VULKAN_MOE");
        const bool routerEnabled =
            !((routerEnv && routerEnv[0] == '0' && routerEnv[1] == '\0') ||
              (moeEnv && moeEnv[0] == '0' && moeEnv[1] == '\0'));
        if (!routerEnabled) return false;
        if (std::getenv("DEEP2_GPU_FORWARD_TRACE")) {
            std::fprintf(stderr, "[MOE_ROUTER_BIND] type=%d rows=%u cols=%u bytes=%zu topK=%d\n",
                         routerWeights.type, routerWeights.rows, routerWeights.cols,
                         routerWeights.bytes, topK);
            std::fflush(stderr);
        }

        // GPT-OSS router projections are BF16.  Use the canonical GGML
        // Vulkan matvec for this narrow router operation, then retain the
        // existing host top-k/softmax selection contract.
        if (routerWeights.type == static_cast<int>(GGMLType::GGML_TYPE_F32)) {
            std::vector<float> logits(routerWeights.rows, 0.0f);
            if (!EnsureScratch(6, routerWeights.cols) ||
                !EnsureScratch(7, routerWeights.rows)) return false;
            DeviceBuf& routerInput = Scratch(6);
            DeviceBuf& routerOutput = Scratch(7);
            const bool upOk = UploadVector(routerInput, hiddenState, routerWeights.cols);
            const bool gemvOk = upOk && DispatchGemvDevice(
                static_cast<const float*>(routerWeights.data), routerWeights.key,
                routerInput, routerOutput, routerWeights.rows, routerWeights.cols);
            const bool downOk = gemvOk &&
                DownloadVector(routerOutput, logits.data(), routerWeights.rows);
            if (std::getenv("DEEP2_GPU_FORWARD_TRACE"))
                std::fprintf(stderr, "[MOE_ROUTER_F32] upload=%d gemv=%d download=%d in=%llu out=%llu\n",
                             upOk ? 1 : 0, gemvOk ? 1 : 0, downOk ? 1 : 0,
                             static_cast<unsigned long long>(routerInput.size),
                             static_cast<unsigned long long>(routerOutput.size));
            if (!downOk)
                return false;
            std::vector<int> order(routerWeights.rows);
            for (uint32_t i = 0; i < routerWeights.rows; ++i)
                order[i] = static_cast<int>(i);
            const int k = std::min<int>(topK, static_cast<int>(routerWeights.rows));
            if (k <= 0) return false;
            std::partial_sort(order.begin(), order.begin() + k, order.end(),
                              [&](int a, int b) { return logits[a] > logits[b]; });
            const double maxv = logits[order[0]];
            double sum = 0.0;
            for (int i = 0; i < k; ++i)
                sum += std::exp(static_cast<double>(logits[order[i]]) - maxv);
            const int n = std::min<int>(k, static_cast<int>(expertIds.size()));
            for (int i = 0; i < n; ++i) {
                expertIds[i] = order[i];
                weights[i] = static_cast<float>(
                    std::exp(static_cast<double>(logits[order[i]]) - maxv) /
                    (sum > 0.0 ? sum : 1.0));
            }
            return true;
        } else if (routerWeights.type == static_cast<int>(GGMLType::GGML_TYPE_BF16)) {
            std::vector<float> logits(routerWeights.rows, 0.0f);
            if (!RawrXD::Deep2::GenericVulkan::MatVec(
                    static_cast<int32_t>(info_.ordinal),
                    static_cast<ggml_type>(routerWeights.type),
                    routerWeights.data, routerWeights.bytes,
                    routerWeights.rows, routerWeights.cols,
                    hiddenState, logits.data()))
                return false;

            std::vector<int> order(routerWeights.rows);
            for (uint32_t i = 0; i < routerWeights.rows; ++i)
                order[i] = static_cast<int>(i);
            const int k = std::min<int>(topK, static_cast<int>(routerWeights.rows));
            if (k <= 0) return false;
            std::partial_sort(order.begin(), order.begin() + k, order.end(),
                              [&](int a, int b) { return logits[a] > logits[b]; });
            const double maxv = logits[order[0]];
            double sum = 0.0;
            for (int i = 0; i < k; ++i)
                sum += std::exp(static_cast<double>(logits[order[i]]) - maxv);
            const int n = std::min<int>(k, static_cast<int>(expertIds.size()));
            for (int i = 0; i < n; ++i) {
                expertIds[i] = order[i];
                weights[i] = static_cast<float>(
                    std::exp(static_cast<double>(logits[order[i]]) - maxv) /
                    (sum > 0.0 ? sum : 1.0));
            }
            return true;
        }

        DeviceBuf* wbuf = nullptr;
        if (!ensureWeightQuant(routerWeights.type, routerWeights.data,
                               routerWeights.bytes, wbuf, routerWeights.key) || !wbuf)
            return false;

        const uint32_t nExp = routerWeights.rows;
        const uint32_t nIn  = routerWeights.cols;
        DeviceBuf inBuf{}, outBuf{};
        bool ok =
            createBuffer(nIn * sizeof(float),
                         VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                         VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
                         inBuf) &&
            createBuffer(nExp * sizeof(float),
                         VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
                         VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
                         outBuf);
        if (ok) ok = uploadToBuffer(inBuf, hiddenState, nIn * sizeof(float));
        QPush p{};
        p.type = static_cast<uint32_t>(routerWeights.type);
        p.rows = nExp;
        p.cols = nIn;
        p.weightBytes = static_cast<uint32_t>(routerWeights.bytes);
        if (ok) ok = dispatchQuant(*wbuf, inBuf, outBuf, p);
        std::vector<float> logits(nExp, 0.0f);
        if (ok) ok = downloadFromBuffer(outBuf, logits.data(), nExp * sizeof(float));
        destroyBuffer(inBuf);
        destroyBuffer(outBuf);
        if (!ok) return false;

        // Host top-k + softmax normalization over the selected experts.
        std::vector<int> order(nExp);
        for (uint32_t i = 0; i < nExp; ++i) order[i] = static_cast<int>(i);
        const int k = std::min<int>(topK, static_cast<int>(nExp));
        std::partial_sort(order.begin(), order.begin() + k, order.end(),
                          [&](int a, int b) { return logits[a] > logits[b]; });
        const double maxv = logits[order[0]];
        double sum = 0.0;
        for (int i = 0; i < k; ++i) sum += std::exp(static_cast<double>(logits[order[i]]) - maxv);
        const int n = std::min<int>(k, static_cast<int>(expertIds.size()));
        for (int i = 0; i < n; ++i) {
            expertIds[i] = order[i];
            weights[i] = static_cast<float>(
                std::exp(static_cast<double>(logits[order[i]]) - maxv) / (sum > 0.0 ? sum : 1.0));
        }
        return true;
    }

bool VulkanCompute::DispatchGemvQ4KBatch(
    const void* weights,size_t weightBytes,
    DeviceBuf& inputBatch,DeviceBuf& outputBatch,
    uint32_t rows,uint32_t cols,uint32_t batch)
{
    {
        static std::atomic<uint64_t> s_dbg{0};
        if (s_dbg.fetch_add(1) == 0) {
            std::fprintf(stderr,
                "[rawrxd.perf.v1][T05] DispatchGemvQ4KBatch ENTER addr=%p "
                "enabled=%d env=%s fused=%d\n",
                rawrxd::perf::Recorder::instance().addr(),
                (int)rawrxd::perf::Recorder::instance().enabled(),
                std::getenv("RAWRXD_PERF_V1") ? std::getenv("RAWRXD_PERF_V1")
                                              : "(null)",
                (int)fused_);
            std::fflush(stderr);
        }
    }
    if(rows>=4 && qBatch4RowPipeline_) {
        const Q4KBatchTile tile=SelectQ4KBatchTile(
            weights,weightBytes,inputBatch,outputBatch,
            rows,cols,batch);
        if(tile==Q4KBatchTile::Eight && rows>=8 && qBatch8RowPipeline_)
            return DispatchGemvQ4KBatch8Row(
                weights,weightBytes,inputBatch,outputBatch,
                rows,cols,batch);
        return DispatchGemvQ4KBatch4Row(
            weights,weightBytes,inputBatch,outputBatch,
            rows,cols,batch);
    }
    if(!qBatchPipeline_||!weights||!weightBytes||
       !rows||!cols||batch==0||batch>4)
        return false;
    if(inputBatch.size < (size_t)batch*cols*sizeof(float) ||
       outputBatch.size < (size_t)batch*rows*sizeof(float))
        return false;

    DeviceBuf* w=nullptr;
    if(!ensureWeightQuant(12,weights,weightBytes,w)) return false;

    VkCommandBuffer cmd=fusedCmd_;
    VkQueryPool query=fusedQuery_;
    const bool own=!fused_;
    if(own){
        if(!beginCommand(cmd,query,true)) return false;
    }

    VkDescriptorSet set=getQuantDescriptor(*w,inputBatch,outputBatch);
    if(set==VK_NULL_HANDLE) return false;
    vkCmdBindPipeline(cmd,VK_PIPELINE_BIND_POINT_COMPUTE,qBatchPipeline_);
    vkCmdBindDescriptorSets(
        cmd,VK_PIPELINE_BIND_POINT_COMPUTE,qBatchPipelineLayout_,
        0,1,&set,0,nullptr);
    QBatchPush p{};
    p.rows=rows;p.cols=cols;p.weightBytes=(uint32_t)weightBytes;p.batch=batch;
    vkCmdPushConstants(
        cmd,qBatchPipelineLayout_,VK_SHADER_STAGE_COMPUTE_BIT,
        0,sizeof(p),&p);
    vkCmdDispatch(cmd,rows,1,1);
    recordComputeBarrier(cmd);
    if(!own) return true;
    const bool ok=endSubmitWait(
        cmd,query,GpuWorkKind::ModelCompute,
        weightBytes,workEpoch_,nullptr);
    if(ok) ++gemvSuccess_;
    return ok;
}

bool VulkanCompute::RunWeightHostBatchQ4K(
    const GpuWeightView& weight,
    const float* inputBatch,float* outputBatch,
    uint32_t batch,uint64_t epoch)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(!weight.valid()||weight.type!=12||!inputBatch||!outputBatch||
       batch==0||batch>4||!initialized_) {
        fprintf(stderr,"[RWHB_Q4K] FAIL1 valid=%d type=%d in=%p out=%p batch=%u init=%d\n",
            (int)weight.valid(),weight.type,(const void*)inputBatch,(void*)outputBatch,batch,(int)initialized_);
        return false;
    }

    SetWorkEpoch(epoch);
    const size_t inCount=(size_t)batch*weight.cols;
    const size_t outCount=(size_t)batch*weight.rows;
    if(!EnsureScratch(70,inCount)||!EnsureScratch(71,outCount)) {
        fprintf(stderr,"[RWHB_Q4K] FAIL2 scratch70=%d scratch71=%d inCount=%zu outCount=%zu\n",
            (int)EnsureScratch(70,inCount),(int)EnsureScratch(71,outCount),inCount,outCount);
        return false;
    }
    DeviceBuf& in=Scratch(70);
    DeviceBuf& out=Scratch(71);

    DeviceBuf* resident=nullptr;
    if(!ensureWeightQuant(
            weight.type,weight.data,weight.bytes,resident)) {
        fprintf(stderr,"[RWHB_Q4K] FAIL3 ensureWeightQuant type=%d bytes=%zu\n",
            weight.type,weight.bytes);
        return false;
    }

    const size_t inBytes=inCount*sizeof(float);
    const size_t outBytes=outCount*sizeof(float);
    DeviceBuf* upStage=nullptr;
    DeviceBuf* downStage=nullptr;
    void* upMap=nullptr;
    void* downMap=nullptr;
    if(!ensureMappedStaging(true,inBytes,upStage,upMap)||
       !ensureMappedStaging(false,outBytes,downStage,downMap)) {
        fprintf(stderr,"[RWHB_Q4K] FAIL4 up=%p down=%p inBytes=%zu outBytes=%zu\n",
            (void*)upStage,(void*)downStage,inBytes,outBytes);
        return false;
    }
    std::memcpy(upMap,inputBatch,inBytes);

    if(!BeginFusedLayer()) {
        fprintf(stderr,"[RWHB_Q4K] FAIL5 BeginFusedLayer\n");
        return false;
    }
    auto abort=[&]{
        if(FusedRecording()) (void)EndFusedLayer();
        return false;
    };
    if(!recordCopy(fusedCmd_,*upStage,in,inBytes)) {
        fprintf(stderr,"[RWHB_Q4K] FAIL6 recordCopy up\n");
        return abort();
    }
    if(!DispatchGemvQ4KBatch(
            weight.data,weight.bytes,in,out,
            weight.rows,weight.cols,batch)) {
        fprintf(stderr,"[RWHB_Q4K] FAIL7 DispatchGemvQ4KBatch rows=%u cols=%u batch=%u\n",
            weight.rows,weight.cols,batch);
        return abort();
    }
    if(!recordCopy(fusedCmd_,out,*downStage,outBytes)) {
        fprintf(stderr,"[RWHB_Q4K] FAIL8 recordCopy down\n");
        return abort();
    }
    if(!EndFusedLayer()) {
        fprintf(stderr,"[RWHB_Q4K] FAIL9 EndFusedLayer\n");
        return false;
    }

    std::memcpy(outputBatch,downMap,outBytes);
    return true;
}

bool VulkanCompute::RunWeightGroupHostBatchQ4K(
    const GpuWeightView* weights,float* const* outputs,size_t weightCount,
    const float* inputBatch,uint32_t batch,uint64_t epoch)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(!weights||!outputs||!inputBatch||weightCount<2||weightCount>3||
       !batch||batch>4) return false;
    const uint32_t cols=weights[0].cols;
    if(!cols) return false;
    for(size_t i=0;i<weightCount;++i)
        if(!weights[i].valid()||weights[i].type!=12||
           weights[i].cols!=cols||!outputs[i])
            return false;

    SetWorkEpoch(epoch);
    const size_t inCount=(size_t)batch*cols;
    if(!EnsureScratch(110,inCount)) return false;
    auto& in=Scratch(110);
    DeviceBuf* us=nullptr;void* um=nullptr;
    const size_t inBytes=inCount*sizeof(float);
    if(!ensureMappedStaging(true,inBytes,us,um)) return false;
    std::memcpy(um,inputBatch,inBytes);

    size_t totalOutBytes=0;
    size_t offsets[3]{};
    for(size_t i=0;i<weightCount;++i) {
        offsets[i]=totalOutBytes;
        const size_t b=(size_t)batch*weights[i].rows*sizeof(float);
        if(totalOutBytes>SIZE_MAX-b) return false;
        totalOutBytes+=b;
        if(!EnsureScratch(111u+(unsigned)i,(size_t)batch*weights[i].rows))
            return false;
    }
    DeviceBuf* ds=nullptr;void* dm=nullptr;
    if(!ensureMappedStaging(false,totalOutBytes,ds,dm)) return false;

    if(!BeginFusedLayer()) return false;
    auto abort=[&]{if(FusedRecording())(void)EndFusedLayer();return false;};
    if(!recordCopy(fusedCmd_,*us,in,inBytes)) return abort();
    for(size_t i=0;i<weightCount;++i) {
        auto& out=Scratch(111u+(unsigned)i);
        if(!DispatchGemvQ4KBatch(
                weights[i].data,weights[i].bytes,in,out,
                weights[i].rows,weights[i].cols,batch))
            return abort();
        const size_t b=(size_t)batch*weights[i].rows*sizeof(float);
        if(!recordCopy(
                fusedCmd_,out,*ds,b,0,(VkDeviceSize)offsets[i]))
            return abort();
    }
    if(!EndFusedLayer()) return false;
    for(size_t i=0;i<weightCount;++i) {
        const size_t b=(size_t)batch*weights[i].rows*sizeof(float);
        std::memcpy(outputs[i],(const uint8_t*)dm+offsets[i],b);
    }
    return true;
}

bool VulkanCompute::PrefetchWeight(
    const void* weights,size_t bytes,uint32_t& slot)
{
    slot=0;
    if(!weights||!bytes) return false;
    PrefetchEntry e{};
    const size_t padded=(bytes+3u)&~size_t(3u);
    if(!createBuffer(padded,
        VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
        VK_BUFFER_USAGE_TRANSFER_DST_BIT |
        VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
        VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,e.buffer))
        return false;
    std::vector<unsigned char> tmp(padded,0);
    std::memcpy(tmp.data(),weights,bytes);
    if(!uploadToBuffer(e.buffer,tmp.data(),padded)){
        destroyBuffer(e.buffer); return false;
    }
    e.bytes=bytes; e.valid=true;
    prefetch_.push_back(std::move(e));
    slot=static_cast<uint32_t>(prefetch_.size()-1);
    ++weightUploads_;
    return true;
}

bool VulkanCompute::SubmitGemvPrefetch(
    uint32_t slot,DeviceBuf& input,DeviceBuf& output,
    uint32_t rows,uint32_t cols,size_t packedBytes,int quantType)
{
    if(slot>=prefetch_.size()||!prefetch_[slot].valid) return false;
    auto& e=prefetch_[slot];
    if(packedBytes && quantType) {
            if(quantType!=2 && quantType!=8 && quantType!=10 && quantType!=12 &&
               quantType!=14 && quantType!=39 && quantType!=40) return false;
            QPush p{}; p.type = static_cast<uint32_t>(quantType); p.rows = rows; p.cols = cols;
            if(e.bytes > std::numeric_limits<uint32_t>::max()) return false;
            p.weightBytes = static_cast<uint32_t>(e.bytes);
        bool ok;
            if(quantType == 40) {
                ok = dispatchQuantNvfp4(e.buffer, input, output, p);
        } else {
                ok = dispatchQuant(e.buffer, input, output, p);
        }
    if(ok) ++gemvSuccess_;
    return ok;
}
    OpsPush p{};p.op=OP_GEMV_F32;p.n=rows;p.p0=cols;
    bool ok=dispatchOps(e.buffer,input,output,output,p,(rows+63u)/64u);
    if(ok) ++gemvSuccess_;
    return ok;
}

bool VulkanCompute::WaitWeightCompute(uint32_t) {
    return !fused_ ? (vkQueueWaitIdle(queue_)==VK_SUCCESS) : true;
}

bool VulkanCompute::WeightPrefetchActive() const noexcept {
    const char* e=std::getenv("DEEP2_WEIGHT_PREFETCH");
    return e && e[0] && e[0]!='0';
}

bool VulkanCompute::EnsureScratch(unsigned index, size_t floatCount) {
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if (OneShotBlocked() || !initialized_ || floatCount == 0 ||
        floatCount > std::numeric_limits<size_t>::max()/sizeof(float))
        return false;
    if (scratch_.size() <= index) scratch_.resize(index + 1);
    DeviceBuf& b = scratch_[index];
    const size_t bytes = floatCount * sizeof(float);
    if (b && b.size >= bytes) return true;
    destroyBuffer(b);
    return createBuffer(
        bytes,
        VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
        VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
        VK_BUFFER_USAGE_TRANSFER_DST_BIT,
        VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,
        b);
}

VulkanCompute::DeviceBuf& VulkanCompute::Scratch(unsigned index) {
    if (scratch_.size() <= index) scratch_.resize(index + 1);
    return scratch_[index];
}

bool VulkanCompute::UploadVector(
    DeviceBuf& dst, const float* src, size_t count)
{
    rawrxd::perf::Scope perfScope(13, 0, 0, count * sizeof(float), 0,
                                  rawrxd::perf::kFlagCpuBlocking,
                                  "ActivationUpload", "activation_upload");
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if (!src || count == 0 ||
        count > std::numeric_limits<size_t>::max()/sizeof(float))
        return false;
    return uploadToBuffer(dst, src, count*sizeof(float));
}

bool VulkanCompute::DownloadVector(
    const DeviceBuf& src, float* dst, size_t count)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if (!dst || count == 0 ||
        count > std::numeric_limits<size_t>::max()/sizeof(float))
        return false;
    return downloadFromBuffer(src, dst, count*sizeof(float));
}

bool VulkanCompute::CopyVector(
    DeviceBuf& src, DeviceBuf& dst, size_t count,
    size_t srcFloatOffset, size_t dstFloatOffset)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if (!count ||
        count > std::numeric_limits<size_t>::max()/sizeof(float) ||
        srcFloatOffset > std::numeric_limits<size_t>::max()/sizeof(float) ||
        dstFloatOffset > std::numeric_limits<size_t>::max()/sizeof(float))
        return false;

    const VkDeviceSize bytes = static_cast<VkDeviceSize>(count*sizeof(float));
    const VkDeviceSize so =
        static_cast<VkDeviceSize>(srcFloatOffset*sizeof(float));
    const VkDeviceSize doff =
        static_cast<VkDeviceSize>(dstFloatOffset*sizeof(float));

    VkCommandBuffer cmd{};
    VkQueryPool query{};
    return beginCommand(cmd,query,true) &&
           recordCopy(cmd,src,dst,bytes,so,doff) &&
           endSubmitWait(cmd,query,GpuWorkKind::ModelTransfer,
                         bytes,workEpoch_,nullptr);
}

bool VulkanCompute::DispatchWeight(
    const GpuWeightView& weight, DeviceBuf& input, DeviceBuf& output)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if (!weight.valid()) {
        std::fprintf(stderr,"[DW] FAIL weight.valid()=0\n"); std::fflush(stderr);
        return false;
    }
    if (static_cast<size_t>(weight.cols)*sizeof(float) > input.size ||
        static_cast<size_t>(weight.rows)*sizeof(float) > output.size) {
        std::fprintf(stderr,"[DW] FAIL size mismatch w.cols=%u w.rows=%u in.size=%zu out.size=%zu\n",
                     weight.cols, weight.rows, (size_t)input.size, (size_t)output.size); std::fflush(stderr);
        return false;
    }

    if (weight.type == 0) {
        const uint64_t key = weight.key
            ? weight.key
            : static_cast<uint64_t>(
                reinterpret_cast<uintptr_t>(weight.data));
        return DispatchGemvDevice(
            static_cast<const float*>(weight.data),key,
            input,output,weight.rows,weight.cols);
    }

    // BF16 dense projections use the canonical GGML Vulkan backend until the
    // Deep2 quant-dot shader has a validated BF16 specialization.
    if (weight.type == static_cast<int>(GGMLType::GGML_TYPE_BF16)) {
        std::vector<float> inputHost(weight.cols);
        std::vector<float> outputHost(weight.rows);
        if (!DownloadVector(input, inputHost.data(), weight.cols)) return false;
        if (!RawrXD::Deep2::GenericVulkan::MatVec(
                static_cast<int32_t>(info_.ordinal),
                static_cast<ggml_type>(weight.type),
                weight.data, weight.bytes, weight.rows, weight.cols,
                inputHost.data(), outputHost.data())) return false;
        return UploadVector(output, outputHost.data(), weight.rows);
    }

    bool ok = DispatchGemvQuant(
        weight.type,weight.data,weight.bytes,
        input,output,weight.rows,weight.cols);
    if(!ok) {
        std::fprintf(stderr,"[DW] DispatchGemvQuant failed type=%d bytes=%zu rows=%u cols=%u\n",
                     weight.type, weight.bytes, weight.rows, weight.cols); std::fflush(stderr);
    }
    return ok;
}

bool VulkanCompute::RunExpertFFNDevice(
    const GpuWeightView& gate,
    const GpuWeightView& up,
    const GpuWeightView& down,
    const float* input, DeviceBuf*& output,
    uint32_t hidden, uint32_t intermediate,
    uint64_t epoch,
    bool reluSquared,
    bool siluOnly)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    output = nullptr;
    if (!input || !hidden || !intermediate ||
        gate.rows != intermediate || gate.cols != hidden ||
        up.rows != intermediate || up.cols != hidden ||
        down.rows != hidden || down.cols != intermediate)
        return false;

    // D03-F: record the actual device expert execution + resident output only
    // after the projections have been recorded. The host-output wrapper
    // (RunExpertFFN) adds the per-expert readback; the device path adds none.
    struct MoeDeviceExecGuard {
        bool done = false;
        ~MoeDeviceExecGuard() {
            if (done) {
                Deep2::MoEPlaceLive().moe_experts_executed++;
                Deep2::MoEPlaceLive().moe_gpu_experts_executed++;
                Deep2::MoEPlaceLive().moe_gpu_resident_outputs++;
            }
        }
    } moeExecGuard;

    SetWorkEpoch(epoch);
    if (!EnsureScratch(0,hidden) ||
        !EnsureScratch(1,intermediate) ||
        !EnsureScratch(2,intermediate) ||
        !EnsureScratch(3,intermediate) ||
        !EnsureScratch(4,hidden))
        return false;

    DeviceBuf& x = Scratch(0);
    DeviceBuf& g = Scratch(1);
    DeviceBuf& u = Scratch(2);
    DeviceBuf& act = Scratch(3);
    DeviceBuf& y = Scratch(4);

    // The Deep2 quant-dot shader accepts MXFP4 structurally but does not yet
    // produce numerically valid GPT-OSS MXFP4 results (zero expert vectors).
    // Keep the packed weights and use the canonical GGML Vulkan implementation
    // for the expert projections until the native shader has parity.
    if (gate.type == static_cast<int>(GGMLType::GGML_TYPE_MXFP4) &&
        up.type == static_cast<int>(GGMLType::GGML_TYPE_MXFP4) &&
        down.type == static_cast<int>(GGMLType::GGML_TYPE_MXFP4)) {
        std::vector<float> projections(2u * intermediate);
        const RawrXD::Deep2::GenericVulkan::MatVecSlice slices[2] = {
            {gate.data, gate.bytes}, {up.data, up.bytes}
        };
        if (!RawrXD::Deep2::GenericVulkan::MatVecBatch(
                static_cast<int32_t>(info_.ordinal),
                static_cast<ggml_type>(GGML_TYPE_MXFP4), slices, 2,
                intermediate, hidden, input, 0, projections.data(), intermediate))
            return false;
        std::vector<float> activation(intermediate);
        for (uint32_t i = 0; i < intermediate; ++i) {
            const float g = std::min(projections[i], 7.0f);
            const float u = std::clamp(projections[intermediate + i], -7.0f, 7.0f);
            activation[i] = (g / (1.0f + std::exp(-1.702f * g))) * (u + 1.0f);
        }
        std::vector<float> result(hidden);
        if (!RawrXD::Deep2::GenericVulkan::MatVec(
                static_cast<int32_t>(info_.ordinal),
                static_cast<ggml_type>(GGML_TYPE_MXFP4), down.data, down.bytes,
                hidden, intermediate, activation.data(), result.data()))
            return false;
        if (!UploadVector(y, result.data(), hidden)) return false;
        output = &y;
        moeExecGuard.done = true;
        return true;
    }

    if (!UploadVector(x,input,hidden)) return false;
    if (reluSquared || siluOnly) {
        if (!DispatchWeight(up, x, g)) return false;
        if (reluSquared) {
            if (!DispatchReLUSquared(g, act, intermediate)) return false;
        } else {
            if (!DispatchSiLU(g, act, intermediate)) return false;
        }
    } else {
        if (!DispatchWeight(gate,x,g)) return false;
        if (!DispatchWeight(up,x,u)) return false;
    }
    const bool gptOssExperts =
        gate.type == static_cast<int>(GGMLType::GGML_TYPE_MXFP4) &&
        up.type == static_cast<int>(GGMLType::GGML_TYPE_MXFP4) &&
        down.type == static_cast<int>(GGMLType::GGML_TYPE_MXFP4);
    if (reluSquared || siluOnly) {
        // The ReLU^2 activation was produced above.
    } else if (gptOssExperts) {
        if (!DispatchGptOssActivation(g, u, act, intermediate)) return false;
    } else if (!DispatchSwiGLU(g, u, act, intermediate)) {
        return false;
    }
    if (!DispatchWeight(down,act,y)) return false;
    {
        static bool s_expertStageTrace = false;
        const char* trace = std::getenv("DEEP2_GPU_FORWARD_TRACE");
        if (!s_expertStageTrace && trace && trace[0] == '1' && trace[1] == '\0') {
            s_expertStageTrace = true;
            auto summarize = [&](const char* name, DeviceBuf& buf, uint32_t count) {
                std::vector<float> values(count, 0.0f);
                const bool ok = DownloadVector(buf, values.data(), count);
                double ss = 0.0;
                size_t bad = 0;
                if (ok) {
                    for (float v : values) {
                        if (!std::isfinite(v)) ++bad;
                        else ss += static_cast<double>(v) * static_cast<double>(v);
                    }
                }
                std::fprintf(stderr,
                    "[GPU_EXPERT_STAGE] name=%s dl=%d bad=%zu norm=%.9e first=%.9e %.9e %.9e %.9e\n",
                    name, ok ? 1 : 0, bad, std::sqrt(ss),
                    values[0], values.size() > 1 ? values[1] : 0.0f,
                    values.size() > 2 ? values[2] : 0.0f,
                    values.size() > 3 ? values[3] : 0.0f);
            };
            summarize("gate", g, intermediate);
            summarize("up", u, intermediate);
            summarize("activation", act, intermediate);
            summarize("down", y, hidden);
            std::fflush(stderr);
        }
    }
    output = &y;
    moeExecGuard.done = true;
    return true;
}

bool VulkanCompute::RunExpertFFN(
    const GpuWeightView& gate,
    const GpuWeightView& up,
    const GpuWeightView& down,
    const float* input, float* output,
    uint32_t hidden, uint32_t intermediate,
    uint64_t epoch,
    bool reluSquared,
    bool siluOnly)
{
    if (!output) return false;
    DeviceBuf* deviceOutput = nullptr;
    if (!RunExpertFFNDevice(gate, up, down, input, deviceOutput,
                            hidden, intermediate, epoch,
                            reluSquared, siluOnly) || !deviceOutput)
        return false;
    // D03-F: this compatibility wrapper performs the per-expert host readback
    // that the native device path eliminates. Count it as an actual readback
    // only when the download succeeds.
    const bool dlOk = DownloadVector(*deviceOutput, output, hidden);
    if (dlOk) Deep2::MoEPlaceLive().moe_expert_host_readbacks++;
    return dlOk;
}

void VulkanCompute::ResetMLACache() {
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if (OneShotBlocked()) return;
    destroyBuffer(mlaKCache_);
    destroyBuffer(mlaVCache_);
    mlaCacheHeads_=0;
    mlaCacheKeyLen_=0;
    mlaCacheValueLen_=0;
    mlaCacheLayers_=0;
    mlaCacheCapacity_=0;
    mlaCacheMaxSeq_=0;
}

void VulkanCompute::ResetGdnState(uint64_t stateKey) {
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if (OneShotBlocked()) return;
    auto it = gdnStates_.find(stateKey);
    if (it == gdnStates_.end()) return;
    destroyBuffer(it->second);
    gdnStates_.erase(it);
}

bool VulkanCompute::DispatchGdn(const float* mixed, size_t mixedSize,
                                const float* beta, size_t betaSize,
                                const float* alpha, size_t alphaSize,
                                const float* aLog, size_t aLogSize,
                                const float* dtBias, size_t dtBiasSize,
                                const float* norm, size_t normSize,
                                const float* z, size_t zSize,
                                uint32_t keyHeads, uint32_t valueHeads,
                                uint32_t headDim,
                                float epsilon, float scale, bool gateSigmoid,
                                uint64_t stateKey, std::vector<float>& output) {
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    output.clear();
    if (OneShotBlocked() || gdnPendingSet_ || !initialized_ ||
        !gdnPipeline_ || !gdnSetLayout_ || !device_ || fused_ ||
        !mixed || !beta || !alpha || !aLog || !dtBias || !norm || !z ||
        !keyHeads || !valueHeads || !headDim || valueHeads % keyHeads != 0 ||
        headDim > 256 || !(epsilon > 0.0f) || !std::isfinite(epsilon) ||
        !(scale > 0.0f) || !std::isfinite(scale))
        return false;

    const size_t qkvWidth =
        (static_cast<size_t>(2) * keyHeads + valueHeads) * headDim;
    const size_t valueWidth = static_cast<size_t>(valueHeads) * headDim;
    const size_t stateElements = valueWidth * headDim;
    if (mixedSize != qkvWidth || betaSize != valueHeads ||
        alphaSize != valueHeads || aLogSize != valueHeads ||
        dtBiasSize != valueHeads || normSize != headDim ||
        zSize != valueWidth || stateElements == 0 ||
        stateElements > std::numeric_limits<size_t>::max() / sizeof(float))
        return false;

    const size_t floatBytes = sizeof(float);
    const VkBufferUsageFlags usage =
        VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
        VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
        VK_BUFFER_USAGE_TRANSFER_DST_BIT;
    const VkMemoryPropertyFlags memory = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;

    // GDN operands must have distinct buffers even when their byte sizes
    // match. The generic scratch cache is keyed by size, so using it for
    // beta/alpha/a_log/dt_bias aliases same-sized inputs and later uploads
    // overwrite earlier operands before dispatch. Keep these bindings owned
    // by this dispatch and release them after the GPU has completed.
    auto upload = [&](const void* src, size_t count, DeviceBuf& dst) -> bool {
        if (!src || count == 0 || count > std::numeric_limits<size_t>::max() / floatBytes)
            return false;
        if (!createBuffer(static_cast<VkDeviceSize>(count * floatBytes),
                          usage, memory, dst))
            return false;
        if (!uploadToBuffer(dst, src, count * floatBytes)) {
            if (!OneShotBlocked()) destroyBuffer(dst);
            return false;
        }
        return true;
    };

    DeviceBuf& qkvBuf = gdnOperands_[0];
    DeviceBuf& betaBuf = gdnOperands_[1];
    DeviceBuf& alphaBuf = gdnOperands_[2];
    DeviceBuf& aLogBuf = gdnOperands_[3];
    DeviceBuf& dtBiasBuf = gdnOperands_[4];
    DeviceBuf& normBuf = gdnOperands_[5];
    DeviceBuf& gateBuf = gdnOperands_[6];
    DeviceBuf& outputBuf = gdnOperands_[7];
    auto releaseInputs = [&]() {
        if (OneShotBlocked()) return;
        for (auto& operand : gdnOperands_) destroyBuffer(operand);
    };

    if (!upload(mixed, mixedSize, qkvBuf) ||
        !upload(beta, betaSize, betaBuf) ||
        !upload(alpha, alphaSize, alphaBuf) ||
        !upload(aLog, aLogSize, aLogBuf) ||
        !upload(dtBias, dtBiasSize, dtBiasBuf) ||
        !upload(norm, normSize, normBuf) ||
        !upload(z, zSize, gateBuf) ||
        !createBuffer(static_cast<VkDeviceSize>(valueWidth * floatBytes),
                      usage, memory, outputBuf)) {
        releaseInputs();
        return false;
    }

    DeviceBuf* state = nullptr;
    auto stateIt = gdnStates_.find(stateKey);
    const VkDeviceSize stateBytes =
        static_cast<VkDeviceSize>(stateElements * floatBytes);
    if (stateIt != gdnStates_.end() && stateIt->second.size != stateBytes) {
        destroyBuffer(stateIt->second);
        gdnStates_.erase(stateIt);
        stateIt = gdnStates_.end();
    }
    if (stateIt == gdnStates_.end()) {
        DeviceBuf& fresh = gdnPendingState_;
        if (!createBuffer(stateBytes, usage, memory, fresh)) {
            releaseInputs();
            return false;
        }
        std::vector<float> zeros(stateElements, 0.0f);
        if (!uploadToBuffer(fresh, zeros.data(),
                            static_cast<size_t>(stateBytes))) {
            if (!OneShotBlocked()) destroyBuffer(fresh);
            releaseInputs();
            return false;
        }
        stateIt = gdnStates_.emplace(stateKey, fresh).first;
        fresh = {};
    }
    state = &stateIt->second;

    VkDescriptorSetAllocateInfo ai{};
    ai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    ai.descriptorPool = descriptorPool_;
    ai.descriptorSetCount = 1;
    ai.pSetLayouts = &gdnSetLayout_;
    VkDescriptorSet set = VK_NULL_HANDLE;
    if (vkAllocateDescriptorSets(device_, &ai, &set) != VK_SUCCESS) {
        releaseInputs();
        return false;
    }
    gdnPendingSet_ = set;

    DeviceBuf* buffers[9] = {
        &qkvBuf, &betaBuf, &alphaBuf, &aLogBuf, &dtBiasBuf,
        &normBuf, &gateBuf, state, &outputBuf
    };
    VkDescriptorBufferInfo infos[9]{};
    VkWriteDescriptorSet writes[9]{};
    for (uint32_t i = 0; i < 9; ++i) {
        infos[i].buffer = buffers[i]->buffer;
        infos[i].offset = 0;
        infos[i].range = buffers[i]->size;
        writes[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
        writes[i].dstSet = set;
        writes[i].dstBinding = i;
        writes[i].descriptorCount = 1;
        writes[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        writes[i].pBufferInfo = &infos[i];
    }
    vkUpdateDescriptorSets(device_, 9, writes, 0, nullptr);

    VkCommandBuffer cmd = VK_NULL_HANDLE;
    VkQueryPool query = VK_NULL_HANDLE;
    if (!beginCommand(cmd, query, true)) {
        vkFreeDescriptorSets(device_, descriptorPool_, 1, &set);
        gdnPendingSet_ = VK_NULL_HANDLE;
        releaseInputs();
        return false;
    }

    GdnPush push{};
    push.tokens = 1;
    push.keyHeads = keyHeads;
    push.valueHeads = valueHeads;
    push.headDim = headDim;
    push.epsilon = epsilon;
    push.scale = scale;
    push.gateSigmoid = gateSigmoid ? 1u : 0u;
    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, gdnPipeline_);
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE,
                            gdnPipelineLayout_, 0, 1, &set, 0, nullptr);
    vkCmdPushConstants(cmd, gdnPipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT,
                       0, sizeof(push), &push);
    vkCmdDispatch(cmd, valueHeads, 1, 1);
    recordComputeBarrier(cmd);

    const bool submitted = endSubmitWait(
        cmd, query, GpuWorkKind::ModelCompute, stateBytes, workEpoch_, nullptr);
    // Preserve both descriptor and all operand/state owners while the
    // one-shot result is unresolved. Teardown drains these after device idle.
    if (OneShotBlocked()) return false;
    vkFreeDescriptorSets(device_, descriptorPool_, 1, &set);
    gdnPendingSet_ = VK_NULL_HANDLE;
    if (!submitted) {
        auto failed = gdnStates_.find(stateKey);
        if (failed != gdnStates_.end()) {
            destroyBuffer(failed->second);
            gdnStates_.erase(failed);
        }
        releaseInputs();
        return false;
    }

    output.resize(valueWidth);
    if (!downloadFromBuffer(outputBuf, output.data(), valueWidth * floatBytes)) {
        output.clear();
        releaseInputs();
        return false;
    }
    increment_dispatch_count();
    releaseInputs();
    return true;
}

bool VulkanCompute::RunMLAAttentionHost(
    const float* q, const float* k, const float* v,
    float* output,
    uint32_t heads, uint32_t keyLen, uint32_t valueLen,
    uint32_t layer, uint32_t pos,
    uint32_t layers, uint32_t maxSeq,
    float scale, uint64_t epoch)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if (OneShotBlocked() || !initialized_ || !opsPipeline_ || fused_ ||
        !q || !k || !v || !output ||
        !heads || !keyLen || !valueLen ||
        !layers || !maxSeq || layer>=layers || pos>=maxSeq ||
        !(scale>0.0f) || !std::isfinite(scale))
        return false;

    const bool shapeChanged =
        mlaCacheHeads_!=heads ||
        mlaCacheKeyLen_!=keyLen ||
        mlaCacheValueLen_!=valueLen ||
        mlaCacheLayers_!=layers ||
        mlaCacheMaxSeq_!=maxSeq;
    if (shapeChanged) ResetMLACache();

    if (mlaCacheCapacity_ <= pos) {
        uint32_t newCap = mlaCacheCapacity_ ? mlaCacheCapacity_ : 16u;
        while (newCap <= pos) {
            if (newCap > maxSeq/2u) { newCap=maxSeq; break; }
            newCap*=2u;
        }
        newCap=std::min(newCap,maxSeq);
        if(newCap<=pos) return false;

        Mla::Geometry nextGeometry;
        if (!Mla::Build(heads,keyLen,valueLen,layers,newCap,layer,pos,nextGeometry))
            return false;
        const uint64_t kElems = nextGeometry.keyCacheElements;
        const uint64_t vElems = nextGeometry.valueCacheElements;

        DeviceBuf& newK = mlaPendingK_;
        DeviceBuf& newV = mlaPendingV_;
        const VkBufferUsageFlags usage =
            VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
            VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
            VK_BUFFER_USAGE_TRANSFER_DST_BIT;
        if(!createBuffer(kElems*sizeof(float),usage,
                         VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,newK) ||
           !createBuffer(vElems*sizeof(float),usage,
                         VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,newV)) {
            destroyBuffer(newK);destroyBuffer(newV);return false;
        }

        if(mlaKCache_ && mlaVCache_ && mlaCacheCapacity_) {
            VkCommandBuffer cmd{};
            VkQueryPool query{};
            if(!beginCommand(cmd,query,true)) {
                destroyBuffer(newK);destroyBuffer(newV);return false;
            }
            for(uint32_t l=0;l<layers;++l){
                const uint64_t oldKBase=
                    static_cast<uint64_t>(l)*mlaCacheCapacity_*heads*keyLen;
                const uint64_t newKBase=
                    static_cast<uint64_t>(l)*newCap*heads*keyLen;
                const uint64_t oldVBase=
                    static_cast<uint64_t>(l)*mlaCacheCapacity_*heads*valueLen;
                const uint64_t newVBase=
                    static_cast<uint64_t>(l)*newCap*heads*valueLen;
                const uint64_t copyK=
                    static_cast<uint64_t>(mlaCacheCapacity_)*heads*keyLen;
                const uint64_t copyV=
                    static_cast<uint64_t>(mlaCacheCapacity_)*heads*valueLen;
                if(!recordCopy(cmd,mlaKCache_,newK,copyK*sizeof(float),
                               oldKBase*sizeof(float),newKBase*sizeof(float)) ||
                   !recordCopy(cmd,mlaVCache_,newV,copyV*sizeof(float),
                               oldVBase*sizeof(float),newVBase*sizeof(float))) {
                    vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
                    if (query) vkDestroyQueryPool(device_, query, nullptr);
                    destroyBuffer(newK);destroyBuffer(newV);return false;
                }
            }
            if(!endSubmitWait(cmd,query,GpuWorkKind::ModelTransfer,
                              0,epoch,nullptr)) {
                if (!OneShotBlocked()) {
                    destroyBuffer(newK);
                    destroyBuffer(newV);
                }
                return false;
            }
        }

        destroyBuffer(mlaKCache_);
        destroyBuffer(mlaVCache_);
        mlaKCache_=newK;
        mlaVCache_=newV;
        newK={};
        newV={};
        mlaCacheHeads_=heads;
        mlaCacheKeyLen_=keyLen;
        mlaCacheValueLen_=valueLen;
        mlaCacheLayers_=layers;
        mlaCacheCapacity_=newCap;
        mlaCacheMaxSeq_=maxSeq;
    } else if (mlaCacheCapacity_ && mlaCacheHeads_==0) {
        return false;
    }

    // Upload the single query/key/value vectors for this position.
    Mla::Geometry geometry;
    if (!Mla::Build(heads,keyLen,valueLen,layers,mlaCacheCapacity_,layer,pos,geometry))
        return false;
    const size_t qElems = geometry.keyElements;
    const size_t vElems = geometry.valueElements;
    if(!EnsureScratch(40,qElems)||
       !EnsureScratch(41,qElems)||
       !EnsureScratch(42,vElems)||
       !EnsureScratch(43,vElems))
        return false;
    DeviceBuf& qBuf=Scratch(40);
    DeviceBuf& kSlice=Scratch(41);
    DeviceBuf& vSlice=Scratch(42);
    DeviceBuf& outBuf=Scratch(43);
    if(!UploadVector(qBuf,q,qElems)||
       !UploadVector(kSlice,k,qElems)||
       !UploadVector(vSlice,v,vElems))
        return false;

    // Copy the K/V slice into the device cache at (layer, pos).
    {
        const uint64_t kBase = geometry.keyOffset;
        const uint64_t vBase = geometry.valueOffset;
        VkCommandBuffer cmd{};
        VkQueryPool query{};
        if(!beginCommand(cmd,query,true)) return false;
        if(!recordCopy(cmd,kSlice,mlaKCache_,static_cast<VkDeviceSize>(qElems*sizeof(float)),
                       0,(VkDeviceSize)(kBase*sizeof(float)))||
           !recordCopy(cmd,vSlice,mlaVCache_,static_cast<VkDeviceSize>(vElems*sizeof(float)),
                       0,(VkDeviceSize)(vBase*sizeof(float)))) {
            vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
            if (query) vkDestroyQueryPool(device_, query, nullptr);
            return false;
        }
        recordComputeBarrier(cmd);
        if(!endSubmitWait(cmd,query,GpuWorkKind::ModelTransfer,
                          (uint64_t(qElems)+vElems)*sizeof(float),
                          epoch,nullptr))
            return false;
    }

    // Dispatch attention: q . cached_K^T -> softmax -> . cached_V -> output.
    OpsPush push{};
    push.op=OP_MLA_ATTN;
    push.n=static_cast<uint32_t>(vElems);
    push.p0=geometry.p0;
    push.p1=geometry.p1;
    push.p2=geometry.p2;
    push.p3=geometry.p3;
    push.p4=geometry.p4;
    push.p5=geometry.p5;
    push.f0=scale;
    if(!dispatchOps(qBuf,mlaKCache_,mlaVCache_,outBuf,push,
                    geometry.groups,GpuWorkKind::ModelCompute))
        return false;

    return DownloadVector(outBuf,output,vElems);
}

bool VulkanCompute::RunWeightHostRoundTrip(
    const GpuWeightView& weight,
    const float* input,
    float* output,
    uint64_t epoch)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(!weight.valid()||!input||!output||!initialized_)
        return false;

    // PARITY: dual-row lane tag (dispatches inside this round-trip).
    SetQ4kLaneTag(kQ4kLaneDual);
    struct LaneTagRestore {
        VulkanCompute* self; uint32_t prev;
        ~LaneTagRestore(){ self->SetQ4kLaneTag(prev); }
    } laneRestore{this, q4kLane_};

    SetWorkEpoch(epoch);
    if(!EnsureScratch(60,weight.cols)||
       !EnsureScratch(61,weight.rows))
        return false;
    DeviceBuf& in=Scratch(60);
    DeviceBuf& out=Scratch(61);

    DeviceBuf* resident=nullptr;
    if(weight.type==0){
        const uint64_t key=weight.key
            ? weight.key
            : static_cast<uint64_t>(
                reinterpret_cast<uintptr_t>(weight.data));
        if(!ensureWeightF32(
                static_cast<const float*>(weight.data),key,
                weight.bytes,resident))
            return false;
    }else{
        if(!ensureWeightQuant(
                weight.type,weight.data,weight.bytes,resident))
            return false;
    }

    const size_t inBytes=
        static_cast<size_t>(weight.cols)*sizeof(float);
    const size_t outBytes=
        static_cast<size_t>(weight.rows)*sizeof(float);

    DeviceBuf* upStage=nullptr;
    DeviceBuf* downStage=nullptr;
    void* upMap=nullptr;
    void* downMap=nullptr;
    if(!ensureMappedStaging(true,inBytes,upStage,upMap)||
       !ensureMappedStaging(false,outBytes,downStage,downMap))
        return false;
    std::memcpy(upMap,input,inBytes);

    if(!BeginFusedLayer()) return false;
    auto abort=[&]{
        if(FusedRecording()) (void)EndFusedLayer();
        return false;
    };

    // BeginFusedLayer made fusedCmd_ active, so DispatchWeight records only.
    if(!recordCopy(fusedCmd_,*upStage,in,inBytes))
        return abort();
    if(!DispatchWeight(weight,in,out))
        return abort();
    if(!recordCopy(fusedCmd_,out,*downStage,outBytes))
        return abort();
    if(!EndFusedLayer())
        return false;

    std::memcpy(output,downMap,outBytes);

    // DEEP2_DENSE_ROW_GPU_TIMING_AUTHORITY_001: accumulate the interval
    // EndFusedLayer finalized (timestamp queries, post-fence) into the
    // dense-row timing authority. No new synchronization point.
    if (lastFusedIntervalValid_)
        RecordDenseRowGpuInterval(lastFusedInterval_, /*isGroup=*/false);
    return true;
}

bool VulkanCompute::RunWeightGroupHostRoundTrip(
    const GpuWeightView* weights,
    float* const* outputs,
    size_t count,
    const float* input,
    uint32_t inputCount,
    uint64_t epoch)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(!weights||!outputs||!input||count<2||count>3||!inputCount)
        return false;

    // PARITY: dual-row lane tag (dispatches inside this group round-trip).
    SetQ4kLaneTag(kQ4kLaneDual);
    struct LaneTagRestore {
        VulkanCompute* self; uint32_t prev;
        ~LaneTagRestore(){ self->SetQ4kLaneTag(prev); }
    } laneRestore{this, q4kLane_};

    SetWorkEpoch(epoch);
    if(!EnsureScratch(62,inputCount)) return false;
    DeviceBuf& in=Scratch(62);

    size_t totalOutBytes=0;
    size_t offsets[3]{};
    DeviceBuf* resident[3]{};

    for(size_t i=0;i<count;++i){
        const auto& w=weights[i];
        if(!w.valid()||w.cols!=inputCount||!outputs[i])
            return false;
        if(!EnsureScratch(63u+(unsigned)i,w.rows))
            return false;

        offsets[i]=totalOutBytes;
        const size_t b=static_cast<size_t>(w.rows)*sizeof(float);
        if(totalOutBytes>std::numeric_limits<size_t>::max()-b)
            return false;
        totalOutBytes+=b;

        if(w.type==0){
            const uint64_t key=w.key
                ? w.key
                : static_cast<uint64_t>(
                    reinterpret_cast<uintptr_t>(w.data));
            if(!ensureWeightF32(
                    static_cast<const float*>(w.data),key,
                    w.bytes,resident[i]))
                return false;
        }else{
            if(!ensureWeightQuant(
                    w.type,w.data,w.bytes,resident[i]))
                return false;
        }
    }

    const size_t inBytes=static_cast<size_t>(inputCount)*sizeof(float);
    DeviceBuf* upStage=nullptr;
    DeviceBuf* downStage=nullptr;
    void* upMap=nullptr;
    void* downMap=nullptr;
    if(!ensureMappedStaging(true,inBytes,upStage,upMap)||
       !ensureMappedStaging(false,totalOutBytes,downStage,downMap))
        return false;
    std::memcpy(upMap,input,inBytes);

    if(!BeginFusedLayer()) return false;
    auto abort=[&]{
        if(FusedRecording()) (void)EndFusedLayer();
        return false;
    };
    if(!recordCopy(fusedCmd_,*upStage,in,inBytes))
        return abort();

    for(size_t i=0;i<count;++i){
        DeviceBuf& out=Scratch(63u+(unsigned)i);
        if(!DispatchWeight(weights[i],in,out))
            return abort();
        const VkDeviceSize b=
            static_cast<VkDeviceSize>(weights[i].rows)*sizeof(float);
        if(!recordCopy(
                fusedCmd_,out,*downStage,b,0,
                static_cast<VkDeviceSize>(offsets[i])))
            return abort();
    }
    if(!EndFusedLayer()) return false;

    for(size_t i=0;i<count;++i){
        std::memcpy(
            outputs[i],
            static_cast<const uint8_t*>(downMap)+offsets[i],
            static_cast<size_t>(weights[i].rows)*sizeof(float));
    }

    // DEEP2_DENSE_ROW_GPU_TIMING_AUTHORITY_001 (group lane): same
    // post-fence interval accumulation as the single lane.
    if (lastFusedIntervalValid_)
        RecordDenseRowGpuInterval(lastFusedInterval_, /*isGroup=*/true);
    return true;
}

bool VulkanCompute::DispatchWeightResident(
    const GpuWeightView& weight,
    DeviceBuf& residentWeight,
    DeviceBuf& input, DeviceBuf& output)
{
    // DEEP2_DIRECT_RESIDENT_DISPATCH_001: once residency is resolved the
    // dispatch binds the resident DeviceBuf directly. There is NO route
    // from this function into ensureWeightF32/ensureWeightQuant — the
    // meta is used only for geometry/type push constants.
    ResidentDispatchGuard guard(this);
    ++residentDirectDispatches_;

    if (weight.rows == 0 || weight.cols == 0)
        return false;
    if (!residentWeight ||
        residentWeight.buffer == VK_NULL_HANDLE)
        return false;
    if (residentWeight.size < weight.bytes)
        return false;
    if (static_cast<size_t>(weight.cols)*sizeof(float) > input.size ||
        static_cast<size_t>(weight.rows)*sizeof(float) > output.size)
        return false;

    if (weight.type == 0) {
        return DispatchGemvF32Resident(
            residentWeight, input, output,
            weight.rows, weight.cols);
    }

    if (weight.bytes > std::numeric_limits<uint32_t>::max())
        return false;

    QPush p{};
    p.type = static_cast<uint32_t>(weight.type);
    p.rows = weight.rows;
    p.cols = weight.cols;
    p.weightBytes = static_cast<uint32_t>(weight.bytes);
    const bool ok = weight.type == 40
        ? dispatchQuantNvfp4(residentWeight, input, output, p)
        : dispatchQuant(residentWeight, input, output, p);
    if (ok) ++gemvSuccess_;
    return ok;
}

bool VulkanCompute::DispatchGemvF32Resident(
    DeviceBuf& residentWeight, DeviceBuf& input, DeviceBuf& output,
    uint32_t rows, uint32_t cols)
{
    // Admission-free F32 mirror of the quant resident dispatch.
    ResidentDispatchGuard guard(this);
    if (!residentWeight || !rows || !cols)
        return false;
    if (static_cast<size_t>(rows)*static_cast<size_t>(cols)*sizeof(float) >
        static_cast<size_t>(residentWeight.size))
        return false;
    OpsPush p{};
    p.op = OP_GEMV_F32;
    p.n = rows;
    p.p0 = cols;
    const bool ok = dispatchOps(
        residentWeight, input, output, output, p, (rows+63u)/64u);
    if (ok) ++gemvSuccess_;
    return ok;
}

bool VulkanCompute::DispatchQuantRowsResident(
    const GpuWeightView& meta, DeviceBuf& target,
    uint32_t rowBase, uint32_t rowCount,
    DeviceBuf& input, DeviceBuf& output)
{
    // DEEP2_COLD_ROW_RACE_001: ranged dispatch into a (partially)
    // promoted whole-tensor target. Must run inside a fused layer so the
    // only synchronization is the layer's terminal fence.
    ResidentDispatchGuard guard(this);
    if (!meta.valid() || !target || !input || !output || !rowCount)
        return false;
    const size_t rowBytes = QuantPackedRowBytes(meta.type, meta.cols);
    if (!rowBytes || meta.bytes < rowBytes) return false;
    const uint64_t rowsPerSlice = meta.bytes / rowBytes;
    if (rowBase + rowCount > rowsPerSlice) return false;
    if (static_cast<size_t>(meta.cols)*sizeof(float) > input.size)
        return false;
    if (static_cast<size_t>(rowCount)*sizeof(float) > output.size)
        return false;

    // Reuse the existing single-row quant GEMV shader by binding a
    // byte RANGE of the target as the weight storage buffer so the
    // shader's row indexing starts at rowBase.
    return recordQuantRowsResident(
        fusedCmd_, meta, target, rowBase, rowCount, input, output);
}

bool VulkanCompute::recordQuantRowsResident(
    VkCommandBuffer cmd, const GpuWeightView& meta, DeviceBuf& target,
    uint32_t rowBase, uint32_t rowCount,
    DeviceBuf& input, DeviceBuf& output,
    VkDescriptorSet* setOut)
{
    if (cmd == VK_NULL_HANDLE || !qPipeline_) return false;
    const size_t rowBytes = QuantPackedRowBytes(meta.type, meta.cols);
    if (!rowBytes) return false;
    const VkDescriptorSet set = getQuantDescriptorRange(
        target,
        static_cast<VkDeviceSize>(rowBase)*static_cast<VkDeviceSize>(rowBytes),
        static_cast<VkDeviceSize>(rowCount)*static_cast<VkDeviceSize>(rowBytes),
        input, output);
    if (set == VK_NULL_HANDLE) return false;

    // Endurance fix: ranged descriptors are never cached. Either the
    // caller captures the set (setOut) to free after its own fence, or —
    // fused recording — the set is queued and drained by EndFusedLayer()
    // once the fused fence confirms the GPU is done with it.
    if (setOut) {
        *setOut = set;
    } else {
        pendingDescriptorFrees_.push_back(set);
    }

    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, qPipeline_);
    vkCmdBindDescriptorSets(
        cmd, VK_PIPELINE_BIND_POINT_COMPUTE,
        qPipelineLayout_, 0, 1, &set, 0, nullptr);
    QPush push{};
    push.type = static_cast<uint32_t>(meta.type);
    push.rows = rowCount;
    push.cols = meta.cols;
    push.weightBytes = static_cast<uint32_t>(rowCount*rowBytes);
    const char* strictEnv = std::getenv("RAWRXD_DEEP2_GEMV_STRICT_ORDER");
    push.strictOrder =
        (strictEnv && strictEnv[0] == '1' && strictEnv[1] == '\0') ? 1u : 0u;
    vkCmdPushConstants(
        cmd, qPipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT,
        0, sizeof(push), &push);
    vkCmdDispatch(cmd, rowCount, 1, 1);
    recordComputeBarrier(cmd);
    ++residentDirectDispatches_;
    return true;
}

void VulkanCompute::drainPendingDescriptorFrees()
{
    // Called under apiMu_ AFTER the owning fence has been waited on —
    // the GPU is guaranteed done with these sets. Sets allocated with
    // VK_DESCRIPTOR_POOL_CREATE_FREE_DESCRIPTOR_SET_BIT may be freed
    // individually.
    if (pendingDescriptorFrees_.empty()) return;
    if (descriptorPool_ != VK_NULL_HANDLE) {
        vkFreeDescriptorSets(
            device_, descriptorPool_,
            static_cast<uint32_t>(pendingDescriptorFrees_.size()),
            pendingDescriptorFrees_.data());
        rangedSetFrees_ += pendingDescriptorFrees_.size();
    }
    pendingDescriptorFrees_.clear();
}

size_t VulkanCompute::QuantPackedRowBytes(int type, uint32_t cols) noexcept
{
    // TRAP-5: the one authoritative packed-row stride. Any call site
    // needing "bytes of packed weights per row" goes through this.
    //
    // This used to call LookupQuantType()/QuantTypeDesc, which only exists in
    // the other tree's QuantKernelRegistry.hpp. This tree exposes the same
    // information as Deep2::BlockGeometry + Deep2::GetBlockGeometryForType(),
    // with blockBytes->blockSize and blockElements->elemsPerBlock. A type we do
    // not know reports blockSize == 0 / elemsPerBlock == 0, and "not
    // quantized" is exactly "no block geometry".
    if (cols == 0) return 0;
    if (type == 0) {
        if (cols > std::numeric_limits<uint32_t>::max()/sizeof(float))
            return 0;
        return static_cast<size_t>(cols)*sizeof(float);
    }
    const BlockGeometry geom = GetBlockGeometryForType(static_cast<int>(type));
    if (geom.blockSize == 0 || geom.elemsPerBlock == 0)
        return 0;
    if (cols % geom.elemsPerBlock != 0)
        return 0;
    const size_t blocksPerRow = cols / geom.elemsPerBlock;
    if (blocksPerRow > std::numeric_limits<size_t>::max()/geom.blockSize)
        return 0;
    return blocksPerRow * geom.blockSize;
}

VulkanCompute::ResidentHotHandle* VulkanCompute::GetHotHandle(uint64_t weightKey)
{
    // Handle nodes are pointer-stable and LIVE FOR THE LIFETIME OF THE
    // VULKANCOMPUTE OBJECT: unordered_map nodes do not move on rehash,
    // and ReclaimAllResidents() invalidates views but NEVER erases
    // nodes (clearing the map would dangle every caller-cached handle
    // across cleanup()/initialize()).
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    auto it = hotHandles_.find(weightKey);
    if (it != hotHandles_.end())
        return &it->second;
    // ResidentHotHandle holds a std::atomic (non-movable): construct the
    // node in place instead of emplacing a temporary.
    return &hotHandles_.try_emplace(weightKey).first->second;
}

VulkanCompute::ResidentWeight* VulkanCompute::AcquireHotView(
    ResidentHotHandle* handle)
{
    // RCU reader protocol (review fix): register the reader count BEFORE
    // observing the pointer, both seq_cst. The evictor removes the pointer
    // and then observes readerCount the same way; the seq_cst pairing
    // makes the interleaving
    //   reader load -> evictor null + count==0 -> destroy -> reader use
    // impossible. Either the reader's registration is visible to the
    // evictor before its count check (it waits), or the null is visible
    // to the reader before its load (it sees cold). A hazard-pointer /
    // epoch scheme can replace the global counter later without changing
    // this external contract.
    if (!handle) return nullptr;
    residentReaderCount_.fetch_add(1, std::memory_order_seq_cst);

    ResidentWeight* v = handle->view.load(std::memory_order_seq_cst);
    if (!v ||
        v == ResidentHotHandle::Promoting() ||
        v == ResidentHotHandle::Failed()) {
        residentReaderCount_.fetch_sub(1, std::memory_order_seq_cst);
        return nullptr;
    }
    ++rcuHotAcquires_;
    // DEEP2_HOT_RESIDENCY_RUNTIME_001: an RCU hot acquire IS resident
    // reuse — count it in the same hit authority the decode gates read
    // (RESIDENT_REUSE reads WeightHitCount). weightCache_ hits and RCU
    // acquires are both "no upload happened" events.
    ++weightHits_;
    return v;
}

void VulkanCompute::ReleaseHotView() noexcept
{
    residentReaderCount_.fetch_sub(1, std::memory_order_release);
}

bool VulkanCompute::TryBeginHotPromotion(ResidentHotHandle* handle)
{
    if (!handle) return false;
    ResidentWeight* expected = nullptr;
    return handle->view.compare_exchange_strong(
        expected, ResidentHotHandle::Promoting(),
        std::memory_order_acq_rel, std::memory_order_acquire);
}

bool VulkanCompute::PublishHotView(
    ResidentHotHandle* handle, ResidentWeight* view)
{
    // CAS-based publication (promotion ownership, review fix): ownership
    // is taken ONLY when the handle is in the Promoting() state — i.e.
    // the same caller that won TryBeginHotPromotion(). A racing loser
    // can never publish its duplicate buffer over the winner's view.
    if (!handle || !view) return false;
    ResidentWeight* expected = ResidentHotHandle::Promoting();
    const bool taken = handle->view.compare_exchange_strong(
        expected, view,
        std::memory_order_seq_cst, std::memory_order_seq_cst);
    if (taken) ++rcuPublishes_;
    return taken;
}

void VulkanCompute::FailHotView(ResidentHotHandle* handle)
{
    if (!handle) return;
    ResidentWeight* expected = ResidentHotHandle::Promoting();
    handle->view.compare_exchange_strong(
        expected, ResidentHotHandle::Failed(),
        std::memory_order_acq_rel, std::memory_order_relaxed);
}

bool VulkanCompute::RunWeightResidentHot(
    const GpuWeightView& weight, DeviceBuf* residentWeight,
    const float* input, float* output,
    uint64_t epoch)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(!weight.valid()||!residentWeight||!input||!output||!initialized_)
        return false;

    SetQ4kLaneTag(kQ4kLaneDual);
    struct LaneTagRestore {
        VulkanCompute* self; uint32_t prev;
        ~LaneTagRestore(){ self->SetQ4kLaneTag(prev); }
    } laneRestore{this, q4kLane_};

    SetWorkEpoch(epoch);
    if(!EnsureScratch(60,weight.cols)||
       !EnsureScratch(61,weight.rows))
        return false;
    DeviceBuf& in=Scratch(60);
    DeviceBuf& out=Scratch(61);

    const size_t inBytes=static_cast<size_t>(weight.cols)*sizeof(float);
    const size_t outBytes=static_cast<size_t>(weight.rows)*sizeof(float);

    DeviceBuf* upStage=nullptr;
    DeviceBuf* downStage=nullptr;
    void* upMap=nullptr;
    void* downMap=nullptr;
    if(!ensureMappedStaging(true,inBytes,upStage,upMap)||
       !ensureMappedStaging(false,outBytes,downStage,downMap))
        return false;
    std::memcpy(upMap,input,inBytes);

    if(!BeginFusedLayer()) return false;
    auto abort=[&]{
        if(FusedRecording()) (void)EndFusedLayer();
        return false;
    };

    if(!recordCopy(fusedCmd_,*upStage,in,inBytes))
        return abort();
    // DEEP2_DIRECT_RESIDENT_DISPATCH_001: the resolved resident buffer is
    // bound directly — no re-entry into weightCache_ admission (the old
    // code validated residentWeight and then routed through DispatchWeight,
    // which re-looked the weight up).
    if(!DispatchWeightResident(weight,*residentWeight,in,out))
        return abort();
    if(!recordCopy(fusedCmd_,out,*downStage,outBytes))
        return abort();
    if(!EndFusedLayer())
        return false;

    std::memcpy(output,downMap,outBytes);

    if(lastFusedIntervalValid_)
        RecordDenseRowGpuInterval(lastFusedInterval_, /*isGroup=*/false);
    return true;
}

bool VulkanCompute::RunWeightGroupResidentHot(
    const GpuWeightView* weights, DeviceBuf* const* residentWeights,
    float* const* outputs, size_t count,
    const float* input, uint32_t inputCount,
    uint64_t epoch)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(!weights||!residentWeights||!outputs||!input||count<2||count>3||!inputCount)
        return false;

    SetQ4kLaneTag(kQ4kLaneDual);
    struct LaneTagRestore {
        VulkanCompute* self; uint32_t prev;
        ~LaneTagRestore(){ self->SetQ4kLaneTag(prev); }
    } laneRestore{this, q4kLane_};

    SetWorkEpoch(epoch);
    if(!EnsureScratch(62,inputCount)) return false;
    DeviceBuf& in=Scratch(62);

    size_t totalOutBytes=0;
    size_t offsets[3]{};
    for(size_t i=0;i<count;++i){
        if(!weights[i].valid()||weights[i].cols!=inputCount||!outputs[i])
            return false;
        if(!EnsureScratch(63u+(unsigned)i,weights[i].rows))
            return false;
        offsets[i]=totalOutBytes;
        const size_t b=static_cast<size_t>(weights[i].rows)*sizeof(float);
        if(totalOutBytes>std::numeric_limits<size_t>::max()-b)
            return false;
        totalOutBytes+=b;
    }

    const size_t inBytes=static_cast<size_t>(inputCount)*sizeof(float);
    DeviceBuf* upStage=nullptr;
    DeviceBuf* downStage=nullptr;
    void* upMap=nullptr;
    void* downMap=nullptr;
    if(!ensureMappedStaging(true,inBytes,upStage,upMap)||
       !ensureMappedStaging(false,totalOutBytes,downStage,downMap))
        return false;
    std::memcpy(upMap,input,inBytes);

    if(!BeginFusedLayer()) return false;
    auto abort=[&]{
        if(FusedRecording()) (void)EndFusedLayer();
        return false;
    };
    if(!recordCopy(fusedCmd_,*upStage,in,inBytes))
        return abort();

    for(size_t i=0;i<count;++i){
        DeviceBuf& out=Scratch(63u+(unsigned)i);
        // DEEP2_DIRECT_RESIDENT_DISPATCH_001: consume the caller-resolved
        // resident buffer per member — Q/K/V or gate/up/down members no
        // longer rediscover residency through DispatchWeight (which
        // re-enters ensureWeight*/weightCache_ admission).
        if(!residentWeights[i] ||
           !DispatchWeightResident(weights[i],*residentWeights[i],in,out))
            return abort();
        const VkDeviceSize b=
            static_cast<VkDeviceSize>(weights[i].rows)*sizeof(float);
        if(!recordCopy(
                fusedCmd_,out,*downStage,b,0,
                static_cast<VkDeviceSize>(offsets[i])))
            return abort();
    }
    if(!EndFusedLayer()) return false;

    for(size_t i=0;i<count;++i){
        std::memcpy(
            outputs[i],
            static_cast<const uint8_t*>(downMap)+offsets[i],
            static_cast<size_t>(weights[i].rows)*sizeof(float));
    }

    if(lastFusedIntervalValid_)
        RecordDenseRowGpuInterval(lastFusedInterval_, /*isGroup=*/true);
    return true;
}

bool VulkanCompute::BeginLayerResidencyLease(uint32_t layerIndex) {
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(layerIndex == currentLayerLease_)
        return true;
    // End any previous lease to avoid double-pinning.
    if(currentLayerLease_ != ~0u)
        UnpinAllWeights();
    currentLayerLease_ = layerIndex;
    layerLeaseEpoch_   = weightUseClock_++;
    return true;
}

bool VulkanCompute::EndLayerResidencyLease(uint32_t layerIndex) {
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(currentLayerLease_ != layerIndex)
        return true;
    UnpinAllWeights();
    currentLayerLease_ = ~0u;
    return true;
}

// ============================================================================
// DEEP2_COLD_ROW_RACE_001 + DEEP2_HOT_LANE_CONTEXT_001 implementation
// ============================================================================

bool VulkanCompute::SubmitMaterialRangeAsync(
    DeviceBuf& target, VkDeviceSize targetOffset,
    const void* src, size_t bytes, uint64_t epoch,
    MaterialTicket& t)
{
    t = {};
    if (!initialized_ || !target || !src || !bytes ||
        targetOffset + bytes > target.size)
        return false;

    // Reuse the shared upload staging (mapped, geometric-growth). The copy
    // into staging happens on the calling thread; the device copy into the
    // promotion target is what gets fenced.
    DeviceBuf* staging = nullptr;
    void* mapped = nullptr;
    if (!ensureMappedStaging(true, bytes, staging, mapped))
        return false;
    std::memcpy(mapped, src, bytes);

    if (!beginCommand(t.cmd, t.query, true) ||
        !recordCopy(t.cmd, *staging, target, bytes, 0, targetOffset)) {
        return false;
    }
    if (t.query)
        vkCmdWriteTimestamp(
            t.cmd, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, t.query, 1);
    if (vkEndCommandBuffer(t.cmd) != VK_SUCCESS)
        return false;

    VkFenceCreateInfo fi{};
    fi.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
    if (vkCreateFence(device_, &fi, nullptr, &t.fence) != VK_SUCCESS)
        return false;

    VkSubmitInfo si{};
    si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount = 1;
    si.pCommandBuffers = &t.cmd;

    t.hostSubmitNs = nowNs();
    {
        std::unique_lock<std::recursive_mutex> globalLock;
        const bool globalSerial = GlobalGpuSerialEnabled();
        if (globalSerial)
            globalLock = std::unique_lock<std::recursive_mutex>(g_gpuSubmitGate);
        if (gatedSubmit(queue_, &si, t.fence) != VK_SUCCESS) {
            vkDestroyFence(device_, t.fence, nullptr);
            t.fence = VK_NULL_HANDLE;
            return false;
        }
    }
    t.inFlight_ = true;
    t.epoch = epoch;
    t.bytes = bytes;
    t.generation = deviceGeneration_;
    t.submitted = true;
    return true;
}

bool VulkanCompute::PollMaterialUpload(MaterialTicket& t)
{
    if (!t.submitted || !t.fence)
        return false;
    return vkGetFenceStatus(device_, t.fence) == VK_SUCCESS;
}

bool VulkanCompute::PublishCompletedPrime(
    MaterialTicket& t, int type, uint64_t cacheKey,
    uint64_t hotWeightKey, GpuWorkInterval* interval)
{
    if (!t.submitted || !t.fence || !t.target)
        return false;

    // Final blocking wait (the poll variant calls this only after the
    // fence is already signaled, so this is instant).
    if (!PollMaterialUpload(t)) {
        VkResult wait =
            vkWaitForFences(device_, 1, &t.fence, VK_TRUE, UINT64_MAX);
        if (wait != VK_SUCCESS)
            return false;
    }
    if (t.inFlight_) {
        if (GlobalGpuSerialEnabled()) g_gpuInFlight.fetch_sub(1);
        t.inFlight_ = false;
    }
    const uint64_t done = nowNs();

    // TRAP-4: stale generation can never poison the current residency.
    if (t.generation != deviceGeneration_) {
        ++rcuStaleRejects_;
        if (t.fence) vkDestroyFence(device_, t.fence, nullptr);
        if (t.query) vkDestroyQueryPool(device_, t.query, nullptr);
        if (t.cmd) vkFreeCommandBuffers(device_, commandPool_, 1, &t.cmd);
        destroyBuffer(t.target);
        t = {};
        return false;
    }

    GpuWorkInterval wi{};
    finalizeInterval(t.query, t.hostSubmitNs, done, t.epoch, t.bytes,
                     GpuWorkKind::ModelTransfer, wi);
    recordInterval(wi);
    if (interval) *interval = wi;

    // Destroy transfer ticket objects; the target buffer ownership moves
    // to the heap-stable ResidentWeight.
    if (t.fence) vkDestroyFence(device_, t.fence, nullptr);
    if (t.query) vkDestroyQueryPool(device_, t.query, nullptr);
    if (t.cmd) vkFreeCommandBuffers(device_, commandPool_, 1, &t.cmd);
    t.fence = VK_NULL_HANDLE;
    t.cmd = VK_NULL_HANDLE;
    t.query = VK_NULL_HANDLE;

    if (hotWeightKey) {
        // RCU publication path: ownership goes to a heap-stable
        // ResidentWeight, published lock-free. weightCache_ is NOT the
        // publication authority. NOTE: this path assumes the caller won
        // TryBeginHotPromotion() BEFORE submitting the promotion ticket —
        // the CAS publish only completes a Promoting() sentinel.
        ResidentHotHandle* handle = GetHotHandle(hotWeightKey);
        if (!handle) {
            destroyBuffer(t.target);
            t = {};
            return false;
        }
        // LRU eviction first (pointer removal before retirement).
        if (!EvictResidentObjectsFor(t.bytes)) {
            FailHotView(handle);
            destroyBuffer(t.target);
            t = {};
            return false;
        }

        auto obj = std::make_unique<ResidentWeight>();
        obj->buffer = t.target;
        t.target = {};
        obj->key = hotWeightKey;
        obj->generation = deviceGeneration_;
        obj->bytes = t.bytes;
        obj->type = type;
        obj->handle = handle;

        // CAS publication: on ownership loss (racing winner already
        // published), destroy the duplicate instead of tracking it.
        if (!PublishHotView(handle, obj.get())) {
            destroyBuffer(obj->buffer);
            t = {};
            return false;
        }
        residentObjectBytes_ += obj->bytes;
        residentObjects_.push_back(std::move(obj));
        ++coldRacePromotionsCompleted_;
        t = {};
        return true;
    }

    // Legacy cache-commit path (CommitWeightPrime semantics).
    const uint64_t key = type == 0
        ? cacheKey
        : quantWeightKey(
              reinterpret_cast<const void*>(
                  static_cast<uintptr_t>(cacheKey)),
              t.bytes, type);
    if (!key) {
        destroyBuffer(t.target);
        t = {};
        return false;
    }
    auto old = weightCache_.find(key);
    if (old != weightCache_.end()) {
        weightCacheBytes_ -= old->second.bytes;
        destroyBuffer(old->second.buffer);
        weightCache_.erase(old);
    }
    WeightCacheEntry e{};
    e.buffer = t.target;
    e.bytes = t.bytes;
    e.type = type;
    t.target = {};
    weightCacheBytes_ += e.bytes;
    weightCache_.emplace(key, std::move(e));
    ++weightUploads_;
    t = {};
    return true;
}

bool VulkanCompute::EvictResidentObjectsFor(size_t incomingBytes)
{
    // Called under apiMu_. Removes hot pointers FIRST, then waits for
    // reader grace, then destroys. Pinned-cache-style budget: residents
    // share the same weightBudgetBytes_ envelope as weightCache_.
    if (weightBudgetBytes_ &&
        incomingBytes > weightBudgetBytes_)
        return false;

    // A live MoE fused graph owns all published resident views until its
    // matching EndMoePinHold. Refuse eviction during that interval; callers
    // then fail closed instead of invalidating a device-visible weight.
    // NOTE (P0-A admission progress): pendingRetireBytes_ is intentionally NOT
    // added to the eviction-loop budget here. This function runs under apiMu_ and
    // cannot drain retireQueue_ (spinning on residentReaderCount_ under the lock
    // would deadlock). Charging pending bytes in the loop would move every
    // resident into pending without freeing memory and then falsely fail
    // admission. Pending memory is reclaimed by ProcessRetireQueue() immediately
    // after each dispatch (outside apiMu_); full GPU-completion-aware inclusion
    // in the budget is deferred to that coordinated drain (P0-A open).
    if (weightBudgetBytes_ && MoePinHoldActive() &&
        weightCacheBytes_ + residentObjectBytes_ + incomingBytes >
            weightBudgetBytes_)
        return false;

    auto totalResidentBytes = [&]() -> size_t {
        return residentObjectBytes_;
    };

    while (weightBudgetBytes_ &&
           weightCacheBytes_ + residentObjectBytes_ + incomingBytes >
               weightBudgetBytes_) {
        if (residentObjects_.empty())
            return false;
        // LRU: front of vector is oldest.
        ResidentWeight* victim = residentObjects_.front().get();
        ResidentHotHandle* handle = victim->handle;
        // Pointer removal FIRST, seq_cst to pair with AcquireHotView's
        // register-before-load (review fix): either a reader registered
        // before this store became visible (it will be counted in the
        // grace wait below), or the reader observes null and stays cold.
        if (handle) {
            ResidentWeight* expected = victim;
            (void)handle->view.compare_exchange_strong(
                expected, nullptr,
                std::memory_order_seq_cst, std::memory_order_seq_cst);
        }
        residentObjectBytes_ -= victim->bytes;
        // P0-A: the detached buffer is not yet destroyed; account it as pending
        // retirement so the budget covers live + deferred-destroy memory.
        pendingRetireBytes_ += victim->bytes;
        // P0-A: stamp the outstanding GPU frontier. The buffer is destroyed only
        // after the timeline reaches this value (all referencing submissions done)
        // AND CPU readers released. 0 => synchronous path / no timeline => eligible
        // as soon as readers drain (the per-op endSubmitWait already fenced it).
        victim->retireTimeline =
            TimelineSemaphoreEnabled() ? timelineNextValue_ : 0;
        // DETACH ONLY (liveness architecture): the grace spin + buffer
        // destroy happen in ProcessRetireQueue() OUTSIDE apiMu_. A hot-path
        // reader may hold the RCU reader count across a locked fallback
        // (apiMu_ acquisition) — that is only deadlock-free if no evictor
        // ever spins on the count while holding the mutex.
        retireQueue_.push_back(std::move(residentObjects_.front()));
        residentObjects_.erase(residentObjects_.begin());
        ++rcuEvictions_;
    }
    (void)totalResidentBytes;
    return true;
}

void VulkanCompute::ProcessRetireQueue()
{
    // LIVENESS ARCHITECTURE (DEEP2_HOT_RESIDENCY_RUNTIME_001): called
    // WITHOUT apiMu_ (hot-path safe). Eviction detaches victims under
    // the mutex but never spins on the RCU reader count there — a reader
    // may legitimately hold the count across a locked fallback. Here,
    // with no mutex held, waiting for every in-flight reader is
    // deadlock-free: readers release either before their apiMu_ wait or
    // immediately after their dispatch, and apiMu_ waiters never wait on
    // this thread.
    if (retireQueue_.empty()) return;
    while (residentReaderCount_.load(std::memory_order_seq_cst) != 0) {
        std::this_thread::yield();
    }
    // P0-A: destroy only allocations whose referencing GPU work has completed.
    // retireTimeline==0 -> synchronous path (per-op fence already waited) or no
    // timeline: eligible now. Otherwise eligible only once the signaled timeline
    // value reaches the stamped frontier. Non-eligible entries are retained for a
    // later drain (never destroyed early; bounded by in-flight GPU work).
    const uint64_t signaled = TimelineSignaledValue();
    size_t kept = 0;
    for (auto& obj : retireQueue_) {
        if (!obj) continue;
        const bool gpuDone =
            obj->retireTimeline == 0 || signaled >= obj->retireTimeline;
        if (!gpuDone) { retireQueue_[kept++] = std::move(obj); continue; }
        pendingRetireBytes_ -= obj->bytes;
        destroyBuffer(obj->buffer);
        obj.reset();
    }
    retireQueue_.resize(kept);
}

void VulkanCompute::ProcessRetireQueueLocked()
{
    // Same grace discipline for callers already holding apiMu_ that need
    // synchronous reclamation (e.g. ReclaimAllResidents during cleanup:
    // device idle — readers impossible — so the spin is trivially done).
    if (retireQueue_.empty()) return;
    while (residentReaderCount_.load(std::memory_order_seq_cst) != 0) {
        std::this_thread::yield();
    }
    for (auto& obj : retireQueue_) {
        if (obj) { pendingRetireBytes_ -= obj->bytes; destroyBuffer(obj->buffer); }
        obj.reset();
    }
    retireQueue_.clear();
}

size_t VulkanCompute::PhysicalCommittedBytes() const noexcept {
    // P0-A strict physical accounting: active cached weights + active resident
    // objects + pending (detached, not-yet-destroyed) retirement bytes +
    // outstanding allocation reservations. These categories are mutually exclusive
    // (a detached victim is subtracted from residentObjectBytes_ and added to
    // pendingRetireBytes_; a reservation is released when its bytes are committed
    // to weightCache_/residentObjects_), so no double count. Saturating add.
    const size_t m = std::numeric_limits<size_t>::max();
    auto sat = [m](size_t a, size_t b) noexcept -> size_t {
        return b > m - a ? m : a + b;
    };
    return sat(sat(sat(weightCacheBytes_, residentObjectBytes_), pendingRetireBytes_),
               allocReservedBytes_.load(std::memory_order_relaxed));
}

bool VulkanCompute::StrictAdmissionFits(size_t incomingBytes) const noexcept {
    // W+R+P+I <= B, overflow-safe (subtraction form avoids c+I overflow).
    if (weightBudgetBytes_ == 0) return true;          // no physical bound
    if (incomingBytes > weightBudgetBytes_) return false; // incoming alone > B
    return PhysicalCommittedBytes() <= weightBudgetBytes_ - incomingBytes;
}

void VulkanCompute::DrainRetireOutsideLock() {
    // P0-A coordinated-admission step: reclaim GPU-complete retirements. MUST be
    // called WITHOUT apiMu_ (ProcessRetireQueue spins on residentReaderCount_).
    ProcessRetireQueue();
}

void VulkanCompute::ReclaimAllResidents()
{
    // cleanup()-only: device idle, no readers possible. Invalidate every
    // published view BUT DO NOT ERASE THE HANDLE NODES — caller-cached
    // ResidentHotHandle* values must survive cleanup()/initialize()
    // (the resolve-once contract; review fix). The map dies only with
    // the VulkanCompute object itself. Views become cold (nullptr), so
    // post-reinit calls take the cold-race path and re-promote under the
    // fresh deviceGeneration_.
    for (auto& kv : hotHandles_)
        kv.second.view.store(nullptr, std::memory_order_seq_cst);
    for (auto& obj : residentObjects_) {
        destroyBuffer(obj->buffer);
        obj.reset();
    }
    residentObjects_.clear();
    residentObjectBytes_ = 0;
    // Any detached-but-undrained retirements also die here; device idle
    // means the grace spin is trivially satisfied.
    ProcessRetireQueueLocked();
    pendingRetireBytes_ = 0;
}

bool VulkanCompute::RunCpuQuantRowsFull(
    const GpuWeightView& weight,
    const float* input, float* output)
{
    // CPU-only Q4_K GEMV straight from immutable GGUF bytes via the
    // registry's AVX512-backed kernel table.
    if (!weight.valid() || !input || !output)
        return false;
    if (weight.type == 0) {
        // F32: naive dot products (rare path).
        const float* w = static_cast<const float*>(weight.data);
        for (uint32_t r = 0; r < weight.rows; ++r) {
            float acc = 0.0f;
            const float* row = w + static_cast<size_t>(r)*weight.cols;
            for (uint32_t c = 0; c < weight.cols; ++c)
                acc += row[c]*input[c];
            output[r] = acc;
        }
        return true;
    }
    GEMVKernelFn kernel =
        QuantKernelRegistry::Instance().GetGEMV(weight.type);
    if (!kernel) return false;
    kernel(static_cast<const uint8_t*>(weight.data),
           input, output,
           weight.rows, weight.cols);
    return true;
}

bool VulkanCompute::RunWeightColdRowRace(
    const GpuWeightView& weight,
    const float* input, float* output,
    uint64_t epoch)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if (!weight.valid() || !input || !output || !initialized_)
        return false;
    const size_t rowBytes =
        QuantPackedRowBytes(weight.type, weight.cols);
    if (!rowBytes || weight.bytes < rowBytes)
        return false;
    const uint64_t rowsPerSlice = weight.bytes / rowBytes;
    if (rowsPerSlice == 0 || rowsPerSlice > UINT32_MAX)
        return false;
    const uint32_t totalRows = static_cast<uint32_t>(rowsPerSlice);
    if (totalRows < 2)
        return RunCpuQuantRowsFull(weight, input, output);

    ++coldRaceCalls_;

    // ---- Promotion ownership (review fix): take the Promoting()
    // sentinel BEFORE allocating the target. If another caller won,
    // this invocation still computes the current token on CPU-only
    // (the winner's promotion is already in flight) — duplicate
    // promotion is structurally impossible.
    ResidentHotHandle* handle = GetHotHandle(weight.key);
    if (!handle) return RunCpuQuantRowsFull(weight, input, output);
    const bool ownsPromotion = TryBeginHotPromotion(handle);
    if (!ownsPromotion)
        return RunCpuQuantRowsFull(weight, input, output);

    // ---- Promotion target: ONE complete whole-tensor allocation. ----
    DeviceBuf target{};
    const size_t padded = (weight.bytes + 3u) & ~size_t(3u);
    if (!createBuffer(padded,
            VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
            VK_BUFFER_USAGE_TRANSFER_DST_BIT |
            VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
            VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, target)) {
        ++coldRaceCpuOnlyCalls_;
        return RunCpuQuantRowsFull(weight, input, output);
    }

    GEMVKernelFn cpuKernel = weight.type == 0
        ? nullptr
        : QuantKernelRegistry::Instance().GetGEMV(weight.type);

    const uint32_t chunkRows = 64; // coarse chunks (autotune later)
    const size_t inBytes =
        static_cast<size_t>(weight.cols)*sizeof(float);

    // Scratch: input activation (device) + full-row output (device).
    if (!EnsureScratch(170, weight.cols) ||
        !EnsureScratch(171, totalRows)) {
        destroyBuffer(target);
        ++coldRaceCpuOnlyCalls_;
        return RunCpuQuantRowsFull(weight, input, output);
    }
    DeviceBuf& inBuf = Scratch(170);
    DeviceBuf& outBuf = Scratch(171);

    DeviceBuf* upStage = nullptr;
    DeviceBuf* downStage = nullptr;
    void* upMap = nullptr;
    void* downMap = nullptr;
    if (!ensureMappedStaging(true, inBytes, upStage, upMap) ||
        !ensureMappedStaging(
            false,
            static_cast<size_t>(totalRows)*sizeof(float),
            downStage, downMap)) {
        destroyBuffer(target);
        ++coldRaceCpuOnlyCalls_;
        return RunCpuQuantRowsFull(weight, input, output);
    }
    std::memcpy(upMap, input, inBytes);

    // Upload the input ONCE (fenced) before racing.
    {
        VkCommandBuffer cmd{};
        VkQueryPool query{};
        if (!beginCommand(cmd, query, true) ||
            !recordCopy(cmd, *upStage, inBuf, inBytes) ||
            !endSubmitWait(cmd, query, GpuWorkKind::ModelTransfer,
                           inBytes, epoch, nullptr)) {
            destroyBuffer(target);
            return RunCpuQuantRowsFull(weight, input, output);
        }
    }

    // Race frontiers. gpuLo: next unclaimed row from the head (GPU owns
    // [0, gpuLo)). cpuHi: next unclaimed row from the tail (CPU owns
    // [cpuHi, totalRows)). Frontiers meeting ends the current-token work
    // with no merge and no duplicate rows.
    std::atomic<uint32_t> gpuLo{0};
    std::atomic<uint32_t> cpuHi{totalRows};
    // TRAP-3: residency completeness is tracked SEPARATELY from output
    // ownership. uploadedRows == contiguous GPU-head rows present in the
    // target buffer; RCU publish requires uploadedRows == totalRows.
    uint32_t uploadedRows = 0;
    uint32_t gpuComputed = 0;
    uint32_t cpuComputed = 0;
    bool raceOk = true;

    MaterialTicket rangeTicket{};

    while (raceOk) {
        const uint32_t lo = gpuLo.load(std::memory_order_acquire);
        const uint32_t hi = cpuHi.load(std::memory_order_acquire);
        if (lo >= hi) break;

        // ---- GPU claims a head chunk (claim BEFORE compute/upload so
        // the CPU can never duplicate these rows). ----
        const uint32_t gpuCount = std::min(chunkRows, hi - lo);
        uint32_t expectedLo = lo;
        if (!gpuLo.compare_exchange_strong(
                expectedLo, lo + gpuCount, std::memory_order_acq_rel))
            continue;

        // Submit the range upload (PCIe DMA in flight).
        if (!SubmitMaterialRangeAsync(
                target,
                static_cast<VkDeviceSize>(lo)*rowBytes,
                static_cast<const uint8_t*>(weight.data) +
                    static_cast<size_t>(lo)*rowBytes,
                static_cast<size_t>(gpuCount)*rowBytes,
                epoch, rangeTicket)) {
            gpuLo.store(lo, std::memory_order_release); // unclaim
            raceOk = false;
            break;
        }
        ++coldRaceRangeSubmits_;
        coldRaceRangeBytes_ += static_cast<uint64_t>(gpuCount)*rowBytes;

        // ---- CPU tail chunk WHILE the range upload is in flight. ----
        while (cpuKernel && raceOk) {
            const uint32_t hi2 = cpuHi.load(std::memory_order_acquire);
            const uint32_t lo2 = gpuLo.load(std::memory_order_acquire);
            const uint32_t avail = hi2 > lo2 ? hi2 - lo2 : 0;
            if (avail == 0) break;
            const uint32_t cpuCount = std::min(chunkRows, avail);
            const uint32_t begin = hi2 - cpuCount;
            uint32_t expectedHi = hi2;
            if (!cpuHi.compare_exchange_strong(
                    expectedHi, begin, std::memory_order_acq_rel))
                continue;

            // The CPU kernel ACCUMULATES (y[r] += dot); zero the rows
            // first so exactly-once computation yields the true dot.
            for (uint32_t r = 0; r < cpuCount; ++r)
                output[begin + r] = 0.0f;
            const uint8_t* wRows =
                static_cast<const uint8_t*>(weight.data) +
                static_cast<size_t>(begin)*rowBytes;
            cpuKernel(wRows, input, output + begin,
                      cpuCount, weight.cols);
            cpuComputed += cpuCount;
            coldRaceCpuRows_ += cpuCount;

            if (begin <= lo + gpuCount) break; // frontiers met
        }

        // ---- Wait for the range upload, then GPU-compute the chunk.
        // The fence also guarantees the shared upload staging is idle
        // before the next range submit. ----
        (void)vkWaitForFences(
            device_, 1, &rangeTicket.fence, VK_TRUE, UINT64_MAX);
        uploadedRows = lo + gpuCount;
        vkDestroyFence(device_, rangeTicket.fence, nullptr);
        vkFreeCommandBuffers(device_, commandPool_, 1, &rangeTicket.cmd);
        if (rangeTicket.query)
            vkDestroyQueryPool(device_, rangeTicket.query, nullptr);
        rangeTicket = {};

        VkCommandBuffer gcmd{};
        VkQueryPool gquery{};
        VkDescriptorSet chunkSet = VK_NULL_HANDLE;
        if (!beginCommand(gcmd, gquery, true) ||
            !recordQuantRowsResident(
                gcmd, weight, target, lo, gpuCount, inBuf, outBuf,
                &chunkSet)) {
            raceOk = false;
            break;
        }
        // Shader wrote chunk rows [0..gpuCount) at the START of outBuf;
        // copy them to the download staging at their final row offset.
        if (!recordCopy(
                gcmd, outBuf, *downStage,
                static_cast<VkDeviceSize>(gpuCount)*sizeof(float),
                0,
                static_cast<VkDeviceSize>(lo)*sizeof(float)) ||
            !endSubmitWait(gcmd, gquery, GpuWorkKind::ModelCompute,
                           static_cast<uint64_t>(gpuCount)*rowBytes,
                           epoch, nullptr)) {
            raceOk = false;
            break;
        }
        // endSubmitWait waited the fence: the GPU is done with the set —
        // free it now (endurance fix; ranged sets are never cached).
        if (chunkSet != VK_NULL_HANDLE && descriptorPool_) {
            vkFreeDescriptorSets(
                device_, descriptorPool_, 1, &chunkSet);
            ++rangedSetFrees_;
        }
        gpuComputed += gpuCount;
        coldRaceGpuRows_ += gpuCount;
    }

    // ---- Merge: only the GPU-owned head rows come from the download
    // staging; the CPU already wrote its tail rows into final output.
    // (Copying the whole buffer would clobber CPU results.) ----
    const uint32_t gpuHeadRows = gpuComputed;
    if (gpuHeadRows > 0) {
        // endSubmitWait above guarantees the staging content is final.
        std::memcpy(
            output, downMap,
            static_cast<size_t>(gpuHeadRows)*sizeof(float));
    }

    const uint32_t computedTotal = gpuComputed + cpuComputed;
    if (computedTotal < totalRows) {
        // Frontiers met with a gap only on CAS failure paths; finish on
        // CPU so COLD_RACE_UNCOMPUTED_ROWS can never ship silently.
        const uint32_t missing = totalRows - computedTotal;
        coldRaceUncomputedRows_ += missing;
        // Zero + compute the full missing span via the CPU kernel.
        // (The claim frontiers may have diverged under CAS retries; the
        // simple correct recovery is a full CPU pass over rows missing
        // from both counters.)
        // Track claimed spans instead: recompute ownership exactly.
        // gpuComputed is contiguous [0,g); cpuComputed is contiguous
        // [g, totalRows) when the race ran cleanly, so missing rows
        // only occur on the aborted-race path handled below.
        if (!raceOk) {
            // Aborted race: rows outside the GPU head may be partially
            // computed by the CPU. A conservative full CPU pass over the
            // tail guarantees correctness (duplicates in ABORTED runs
            // are re-zeroed first).
            for (uint32_t r = gpuComputed; r < totalRows; ++r)
                output[r] = 0.0f;
            if (cpuKernel) {
                cpuKernel(
                    static_cast<const uint8_t*>(weight.data) +
                        static_cast<size_t>(gpuComputed)*rowBytes,
                    input, output + gpuComputed,
                    totalRows - gpuComputed, weight.cols);
            } else if (weight.type == 0) {
                const float* w = static_cast<const float*>(weight.data);
                for (uint32_t r = gpuComputed; r < totalRows; ++r) {
                    float acc = 0.0f;
                    const float* row =
                        w + static_cast<size_t>(r)*weight.cols;
                    for (uint32_t c = 0; c < weight.cols; ++c)
                        acc += row[c]*input[c];
                    output[r] = acc;
                }
            }
        }
    }

    // ---- TRAP-3: promotion completeness. Rows the CPU computed for the
    // current token still must reach the target before RCU publish. ----
    if (raceOk && uploadedRows < totalRows) {
        const uint32_t base = uploadedRows;
        const uint32_t remaining = totalRows - base;
        MaterialTicket tailTicket{};
        if (!SubmitMaterialRangeAsync(
                target,
                static_cast<VkDeviceSize>(base)*rowBytes,
                static_cast<const uint8_t*>(weight.data) +
                    static_cast<size_t>(base)*rowBytes,
                static_cast<size_t>(remaining)*rowBytes,
                epoch, tailTicket)) {
            if (tailTicket.submitted) {
                (void)vkWaitForFences(
                    device_, 1, &tailTicket.fence, VK_TRUE, UINT64_MAX);
                vkDestroyFence(device_, tailTicket.fence, nullptr);
                vkFreeCommandBuffers(
                    device_, commandPool_, 1, &tailTicket.cmd);
                if (tailTicket.query)
                    vkDestroyQueryPool(
                        device_, tailTicket.query, nullptr);
            }
            destroyBuffer(target);
            return true; // current-token output complete; no publish
        }
        (void)vkWaitForFences(
            device_, 1, &tailTicket.fence, VK_TRUE, UINT64_MAX);
        vkDestroyFence(device_, tailTicket.fence, nullptr);
        vkFreeCommandBuffers(device_, commandPool_, 1, &tailTicket.cmd);
        if (tailTicket.query)
            vkDestroyQueryPool(device_, tailTicket.query, nullptr);
        ++coldRaceRangeSubmits_;
        coldRaceRangeBytes_ +=
            static_cast<uint64_t>(remaining)*rowBytes;
        uploadedRows = totalRows;
    }

    if (!raceOk) {
        // Aborted race: the current token's output was recovered on CPU
        // above. Abandon the promotion so the next cold miss can retry
        // (Promoting→Failed CAS; Failed is cold-equivalent for readers).
        FailHotView(handle);
        destroyBuffer(target);
        return true;
    }

    // ---- Full-weight residency proof → heap-stable ResidentWeight
    // object → lock-free RCU publish (weightCache_ is NOT the authority).
    // The CAS publish only completes when this invocation owns the
    // Promoting() sentinel taken above; on loss the duplicate buffer is
    // destroyed inside PublishResidentTarget.
    // ----
    (void)PublishResidentTarget(target, weight.type, weight.key);
    return true;
}

bool VulkanCompute::RunWeightAutoHot(
    const GpuWeightView& weight,
    const float* input, float* output,
    uint64_t epoch)
{
    if (!weight.valid() || !input || !output)
        return false;

    // Cold/compatibility entry: resolve the stable handle (map + apiMu_
    // here only). Steady-state decode callers should resolve the handle
    // ONCE at layer/model preparation and call the handle-taking
    // overload — that path is genuinely zero-map/zero-mutex.
    ResidentHotHandle* handle = GetHotHandle(weight.key);
    if (!handle) return false;
    return RunWeightAutoHot(handle, weight, input, output, epoch);
}

bool VulkanCompute::RunWeightAutoHot(
    ResidentHotHandle* handle,
    const GpuWeightView& weight,
    const float* input, float* output,
    uint64_t epoch)
{
    // Steady-state entry: the caller resolved the pointer-stable handle
    // at preparation time. No unordered_map, no apiMu_, no cache
    // admission, no allocation on this path.
    if (!handle || !weight.valid() || !input || !output)
        return false;

    // 1) RCU hot view: register reader (seq_cst), then one atomic load.
    //
    // LIFETIME/LIVENESS PROTOCOL (certified by
    // DEEP2_HOT_RESIDENCY_RUNTIME_001 + the two-thread stress gate):
    //   - The reader count is held ONLY across the lock-free lane
    //     dispatch, which never acquires apiMu_ — an evictor (which holds
    //     apiMu_, detaches the victim, and never spins on the count
    //     under the mutex) cannot deadlock with it.
    //   - The locked fallback NEVER consumes the RCU snapshot after
    //     releasing the count: it re-resolves residency with its own
    //     acquire/release inside the critical section. Using the stale
    //     snapshot would race retirement (UAF); re-resolving keeps
    //     every buffer use under a live reader epoch.
    ResidentWeight* hot = AcquireHotView(handle);
    if (hot) {
        DeviceBuf* hotBuf = &hot->buffer;
        // Hold the reader count across the LANE dispatch only.
        bool dispatched = false;
        if (hotLane_.initialized &&
            hotLane_.ownerThreadId.load(std::memory_order_acquire) ==
                hotLaneCurrentThreadId()) {
            dispatched = RunWeightResidentHotDirect(
                hotLane_, weight, *hotBuf, input, output, epoch);
        }
        ReleaseHotView();

        if (!dispatched) {
            // Locked compatibility path: re-resolve under apiMu_. The
            // handle is pointer-stable, so this is one atomic re-load
            // inside the critical section — never a stale snapshot.
            std::lock_guard<std::recursive_mutex> lock(apiMu_);
            ResidentWeight* again = AcquireHotView(handle);
            if (again) {
                DeviceBuf* againBuf = &again->buffer;
                ReleaseHotView();
                dispatched = RunWeightResidentHot(
                    weight, againBuf, input, output, epoch);
            }
        }
        // Drain detached retirements lock-free (the grace spin never
        // happens under apiMu_).
        ProcessRetireQueue();
        return dispatched;
    }

    // 2) Cold miss → compute-on-miss race (promotion behind execution).
    return RunWeightColdRowRace(weight, input, output, epoch);
}

bool VulkanCompute::PublishResidentTarget(
    DeviceBuf& target, int type, uint64_t hotWeightKey)
{
    // FinalizeWeightPrime shape: transfer the completed promotion target
    // directly into a heap-stable ResidentWeight and RCU-publish it.
    // weightCache_ never becomes the publication authority. Assumes the
    // caller holds apiMu_ and the transfer fence has completed.
    if (!target || !hotWeightKey)
        return false;

    ResidentHotHandle* handle = GetHotHandle(hotWeightKey);
    if (!handle) {
        destroyBuffer(target);
        return false;
    }

    // LRU eviction first (pointer removal before retirement).
    if (!EvictResidentObjectsFor(target.size)) {
        FailHotView(handle);
        destroyBuffer(target);
        return false;
    }

    auto obj = std::make_unique<ResidentWeight>();
    obj->buffer = target;
    obj->key = hotWeightKey;
    obj->generation = deviceGeneration_;
    obj->bytes = target.size;
    obj->type = type;
    obj->handle = handle;

    // CAS publication: if ownership was NOT taken (handle not in
    // Promoting() — a racing winner already published), destroy the
    // duplicate buffer instead of leaking it.
    if (!PublishHotView(handle, obj.get())) {
        destroyBuffer(target);
        return false;
    }
    residentObjectBytes_ += obj->bytes;
    residentObjects_.push_back(std::move(obj));
    ++coldRacePromotionsCompleted_;
    return true;
}

uint32_t VulkanCompute::hotLaneCurrentThreadId() noexcept
{
#ifdef _WIN32
    return static_cast<uint32_t>(GetCurrentThreadId());
#else
    return 0;
#endif
}

bool VulkanCompute::PrepareHotLane(size_t maxInputFloats,
                                   size_t maxOutputFloats,
                                   size_t maxGroupOutputFloats)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if (!initialized_) return false;

    auto mk = [&](DeviceBuf& b, size_t floats) -> bool {
        if (!floats || floats > SIZE_MAX/sizeof(float))
            return false;
        return createBuffer(
            floats*sizeof(float),
            VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
            VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
            VK_BUFFER_USAGE_TRANSFER_DST_BIT,
            VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, b);
    };

    if (!mk(hotLane_.input, maxInputFloats) ||
        !mk(hotLane_.output, maxOutputFloats)) {
        ResetHotLane();
        return false;
    }
    for (int i = 0; i < 3; ++i) {
        if (!mk(hotLane_.groupOutput[i], maxGroupOutputFloats)) {
            ResetHotLane();
            return false;
        }
    }

    // Persistent mapped staging owned by the lane.
    const size_t upBytes = maxInputFloats*sizeof(float);
    const size_t downBytes = maxOutputFloats*sizeof(float);
    if (!createBuffer(upBytes,
            VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
            VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
            hotLane_.upStaging) ||
        vkMapMemory(device_, hotLane_.upStaging.memory, 0, upBytes, 0,
                    &hotLane_.upMapped) != VK_SUCCESS) {
        ResetHotLane();
        return false;
    }
    if (!createBuffer(downBytes,
            VK_BUFFER_USAGE_TRANSFER_DST_BIT,
            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
            VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
            hotLane_.downStaging) ||
        vkMapMemory(device_, hotLane_.downStaging.memory, 0, downBytes, 0,
                    &hotLane_.downMapped) != VK_SUCCESS) {
        ResetHotLane();
        return false;
    }
    hotLane_.upCapacity = upBytes;
    hotLane_.downCapacity = downBytes;

    // Lane-owned command buffer + fence + query pool.
    VkCommandBufferAllocateInfo ai{};
    ai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    ai.commandPool = commandPool_;
    ai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    ai.commandBufferCount = 1;
    if (vkAllocateCommandBuffers(
            device_, &ai, &hotLane_.cmd) != VK_SUCCESS) {
        ResetHotLane();
        return false;
    }
    VkFenceCreateInfo fi{};
    fi.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
    if (vkCreateFence(
            device_, &fi, nullptr, &hotLane_.fence) != VK_SUCCESS) {
        ResetHotLane();
        return false;
    }
    if (timestampValidBits_) {
        VkQueryPoolCreateInfo qi{};
        qi.sType = VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO;
        qi.queryType = VK_QUERY_TYPE_TIMESTAMP;
        qi.queryCount = 2;
        if (vkCreateQueryPool(
                device_, &qi, nullptr, &hotLane_.query) != VK_SUCCESS) {
            ResetHotLane();
            return false;
        }
    }

    hotLane_.gpuOrdinal = requestedOrdinal_;
    hotLane_.generation = deviceGeneration_;
    // Lanes start UNOWNED: exactly one dual-row worker claims each
    // device's lane on first use (ClaimHotLaneForCurrentThread).
    hotLane_.ownerThreadId.store(0, std::memory_order_release);
    hotLane_.initialized = true;
    return true;
}

bool VulkanCompute::ClaimHotLaneForCurrentThread() noexcept
{
    // CAS unowned->me; idempotent when this thread already owns it.
    if (!hotLane_.initialized) return false;
    const uint32_t me = hotLaneCurrentThreadId();
    uint32_t expected = 0;
    if (hotLane_.ownerThreadId.load(std::memory_order_acquire) == me)
        return true;
    if (hotLane_.ownerThreadId.compare_exchange_strong(
            expected, me,
            std::memory_order_acq_rel, std::memory_order_acquire))
        return true;
    return hotLane_.ownerThreadId.load(std::memory_order_acquire) == me;
}

void VulkanCompute::ResetHotLane()
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if (hotLane_.upMapped && hotLane_.upStaging.memory)
        vkUnmapMemory(device_, hotLane_.upStaging.memory);
    if (hotLane_.downMapped && hotLane_.downStaging.memory)
        vkUnmapMemory(device_, hotLane_.downStaging.memory);
    destroyBuffer(hotLane_.upStaging);
    destroyBuffer(hotLane_.downStaging);
    destroyBuffer(hotLane_.input);
    destroyBuffer(hotLane_.output);
    for (auto& b : hotLane_.groupOutput) destroyBuffer(b);
    if (hotLane_.fence) vkDestroyFence(device_, hotLane_.fence, nullptr);
    if (hotLane_.query)
        vkDestroyQueryPool(device_, hotLane_.query, nullptr);
    if (hotLane_.cmd && commandPool_)
        vkFreeCommandBuffers(
            device_, commandPool_, 1, &hotLane_.cmd);
    // Atomic member: reset explicitly (aggregate zero-init is deleted).
    hotLane_.ownerThreadId.store(0, std::memory_order_release);
    hotLane_.gpuOrdinal = 0;
    hotLane_.epoch = 0;
    hotLane_.q4kLaneTag = 0;
    hotLane_.generation = 0;
    hotLane_.input = {};
    hotLane_.output = {};
    for (auto& b : hotLane_.groupOutput) b = {};
    hotLane_.upStaging = {};
    hotLane_.downStaging = {};
    hotLane_.upMapped = nullptr;
    hotLane_.downMapped = nullptr;
    hotLane_.upCapacity = 0;
    hotLane_.downCapacity = 0;
    hotLane_.cmd = VK_NULL_HANDLE;
    hotLane_.fence = VK_NULL_HANDLE;
    hotLane_.query = VK_NULL_HANDLE;
    for (uint32_t i = 0; i < 4; ++i)
        hotLane_.pendingSets[i] = VK_NULL_HANDLE;
    hotLane_.pendingSetCount = 0;
    hotLane_.residentDispatches = 0;
    hotLane_.submits = 0;
    hotLane_.initialized = false;
}

bool VulkanCompute::RunWeightResidentHotDirect(
    HotLaneContext& lane,
    const GpuWeightView& meta,
    DeviceBuf& residentWeight,
    const float* input, float* output,
    uint64_t epoch)
{
    // ZERO apiMu_ acquisition. Owner-thread confined.
    if (!lane.initialized) return false;
    if (lane.ownerThreadId.load(std::memory_order_acquire) !=
        hotLaneCurrentThreadId()) {
        ++laneOwnerViolations_;
        return false;
    }
    if (!meta.valid() || !input || !output)
        return false;

    const size_t inBytes =
        static_cast<size_t>(meta.cols)*sizeof(float);
    const size_t outBytes =
        static_cast<size_t>(meta.rows)*sizeof(float);
    if (lane.input.size < inBytes || lane.output.size < outBytes)
        return false;
    if (lane.upCapacity < inBytes || lane.downCapacity < outBytes)
        return false;

    lane.epoch = epoch;
    lane.q4kLaneTag = kQ4kLaneDual;

    std::memcpy(lane.upMapped, input, inBytes);

    if (vkResetCommandBuffer(lane.cmd, 0) != VK_SUCCESS)
        return false;
    VkCommandBufferBeginInfo bi{};
    bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    bi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    if (vkBeginCommandBuffer(lane.cmd, &bi) != VK_SUCCESS)
        return false;

    if (lane.query) {
        vkCmdResetQueryPool(lane.cmd, lane.query, 0, 2);
        vkCmdWriteTimestamp(
            lane.cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT,
            lane.query, 0);
    }

    if (!recordCopy(
            lane.cmd, lane.upStaging, lane.input, inBytes) ||
        !DispatchWeightResidentLane(
            lane, meta, residentWeight,
            lane.input, lane.output)) {
        (void)vkEndCommandBuffer(lane.cmd);
        return false;
    }
    if (!recordCopy(
            lane.cmd, lane.output, lane.downStaging, outBytes)) {
        (void)vkEndCommandBuffer(lane.cmd);
        return false;
    }

    if (lane.query)
        vkCmdWriteTimestamp(
            lane.cmd, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT,
            lane.query, 1);
    if (vkEndCommandBuffer(lane.cmd) != VK_SUCCESS)
        return false;
    if (vkResetFences(device_, 1, &lane.fence) != VK_SUCCESS)
        return false;

    VkSubmitInfo si{};
    si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount = 1;
    si.pCommandBuffers = &lane.cmd;
    const uint64_t submitNs = nowNs();
    {
        std::unique_lock<std::recursive_mutex> globalLock;
        const bool globalSerial = GlobalGpuSerialEnabled();
        if (globalSerial)
            globalLock = std::unique_lock<std::recursive_mutex>(g_gpuSubmitGate);
        if (gatedSubmit(queue_, &si, lane.fence) != VK_SUCCESS)
            return false;
    }
    ++lane.submits;
    if (vkWaitForFences(
            device_, 1, &lane.fence, VK_TRUE, UINT64_MAX) != VK_SUCCESS)
        return false;
    if (GlobalGpuSerialEnabled()) g_gpuInFlight.fetch_sub(1);
    const uint64_t completeNs = nowNs();

    // Endurance fix: the fence is signaled — the GPU is done with every
    // ranged descriptor set this submit bound. Free them all now (quant
    // pushes 1 on the single path, up to 3 on the group path; the F32
    // path used a CACHED ops descriptor and pushed nothing).
    if (lane.pendingSetCount > 0 && descriptorPool_) {
        vkFreeDescriptorSets(
            device_, descriptorPool_, lane.pendingSetCount,
            lane.pendingSets);
        rangedSetFrees_ += lane.pendingSetCount;
        for (uint32_t i = 0; i < lane.pendingSetCount; ++i)
            lane.pendingSets[i] = VK_NULL_HANDLE;
        lane.pendingSetCount = 0;
    }

    // DEEP2_DENSE_ROW_GPU_TIMING_AUTHORITY_001: the lane owns its query
    // pool; finalize its timestamp pair into the dense-row authority so
    // GPU compute time remains attributed on the lock-free path (the
    // fused path did this via lastFusedInterval; without it the receipts
    // read DENSE_ROW_GPUx_COMPUTE_NS=0).
    if (lane.query) {
        GpuWorkInterval laneWi{};
        if (finalizeInterval(
                lane.query, submitNs, completeNs, epoch, 0,
                GpuWorkKind::ModelCompute, laneWi)) {
            RecordDenseRowGpuInterval(laneWi, /*isGroup=*/false);
            lane.lastLaneGpuNs = laneWi.calibratedDurationNs();
        } else {
            lane.lastLaneGpuNs = 0;
        }
    } else {
        lane.lastLaneGpuNs = completeNs > submitNs
            ? completeNs - submitNs : 0;
    }

    std::memcpy(output, lane.downMapped, outBytes);
    ++lane.residentDispatches;
    return true;
}

bool VulkanCompute::DispatchWeightResidentLane(
    HotLaneContext& lane,
    const GpuWeightView& meta,
    DeviceBuf& residentWeight,
    DeviceBuf& input, DeviceBuf& output)
{
    // Lane-local dispatch: no shared epoch/lanetag mutation, no mutex.
    // Uses the per-submit range descriptor (never cached; freed after the
    // fence wait in RunWeightResidentHotDirect's caller context).
    if (meta.rows == 0 || meta.cols == 0)
        return false;
    if (!residentWeight || residentWeight.size < meta.bytes)
        return false;
    if (static_cast<size_t>(meta.cols)*sizeof(float) > input.size ||
        static_cast<size_t>(meta.rows)*sizeof(float) > output.size)
        return false;

    if (meta.type == 0) {
        OpsPush p{};
        p.op = OP_GEMV_F32;
        p.n = meta.rows;
        p.p0 = meta.cols;
        const VkDescriptorSet set = getOpsDescriptor(
            residentWeight, input, output, output);
        if (set == VK_NULL_HANDLE) return false;
        vkCmdBindPipeline(
            lane.cmd, VK_PIPELINE_BIND_POINT_COMPUTE, opsPipeline_);
        vkCmdBindDescriptorSets(
            lane.cmd, VK_PIPELINE_BIND_POINT_COMPUTE,
            opsPipelineLayout_, 0, 1, &set, 0, nullptr);
        vkCmdPushConstants(
            lane.cmd, opsPipelineLayout_,
            VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(p), &p);
        vkCmdDispatch(lane.cmd, (meta.rows+63u)/64u, 1, 1);
        recordComputeBarrier(lane.cmd);
        ++residentDirectDispatches_;
        ++lane.residentDispatches;
        return true;
    }

    if (meta.bytes > std::numeric_limits<uint32_t>::max())
        return false;
    const size_t rowBytes = QuantPackedRowBytes(meta.type, meta.cols);
    if (!rowBytes) return false;

    const VkDescriptorSet set = getQuantDescriptorRange(
        residentWeight, 0,
        static_cast<VkDeviceSize>(meta.bytes),
        input, output);
    if (set == VK_NULL_HANDLE) return false;
    if (lane.pendingSetCount >= 4) return false; // single submit capacity
    lane.pendingSets[lane.pendingSetCount++] = set;
    vkCmdBindPipeline(
        lane.cmd, VK_PIPELINE_BIND_POINT_COMPUTE, qPipeline_);
    vkCmdBindDescriptorSets(
        lane.cmd, VK_PIPELINE_BIND_POINT_COMPUTE,
        qPipelineLayout_, 0, 1, &set, 0, nullptr);
    QPush push{};
    push.type = static_cast<uint32_t>(meta.type);
    push.rows = meta.rows;
    push.cols = meta.cols;
    push.weightBytes = static_cast<uint32_t>(meta.bytes);
    const char* strictEnv = std::getenv("RAWRXD_DEEP2_GEMV_STRICT_ORDER");
    push.strictOrder =
        (strictEnv && strictEnv[0] == '1' && strictEnv[1] == '\0') ? 1u : 0u;
    vkCmdPushConstants(
        lane.cmd, qPipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT,
        0, sizeof(push), &push);
    vkCmdDispatch(lane.cmd, meta.rows, 1, 1);
    recordComputeBarrier(lane.cmd);
    ++residentDirectDispatches_;
    ++lane.residentDispatches;
    return true;
}

bool VulkanCompute::RunWeightGroupResidentHotDirect(
    HotLaneContext& lane,
    const GpuWeightView* metas,
    ResidentWeight* const* views, size_t count,
    const float* input, uint32_t inputCount,
    float* const* outputs, uint64_t epoch)
{
    // DEEP2_SUBMIT_AMORTIZATION_001: grouped lock-free lane dispatch.
    // ONE input staging memcpy, ONE command buffer, ONE queue submit,
    // ONE fence wait for all 2-3 members. The per-member AutoHot wiring
    // cost count submits + count waits per QKV/gate-up group; this
    // restores the fused-group property on the zero-lock path.
    if (!lane.initialized || count < 2 || count > 3) return false;
    if (lane.ownerThreadId.load(std::memory_order_acquire) !=
        hotLaneCurrentThreadId())
        return false;

    const size_t inBytes =
        static_cast<size_t>(inputCount) * sizeof(float);
    if (lane.input.size < inBytes || lane.upCapacity < inBytes)
        return false;
    size_t totalOutBytes = 0;
    for (size_t i = 0; i < count; ++i) {
        const size_t b =
            static_cast<size_t>(metas[i].rows) * sizeof(float);
        if (lane.groupOutput[i].size < b || lane.downCapacity < b)
            return false;
        if (totalOutBytes > SIZE_MAX - b) return false;
        totalOutBytes += b;
    }

    lane.epoch = epoch;
    lane.q4kLaneTag = kQ4kLaneDual;

    std::memcpy(lane.upMapped, input, inBytes);

    if (vkResetCommandBuffer(lane.cmd, 0) != VK_SUCCESS)
        return false;
    VkCommandBufferBeginInfo bi{};
    bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    bi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    if (vkBeginCommandBuffer(lane.cmd, &bi) != VK_SUCCESS)
        return false;

    if (lane.query) {
        vkCmdResetQueryPool(lane.cmd, lane.query, 0, 2);
        vkCmdWriteTimestamp(
            lane.cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT,
            lane.query, 0);
    }

    // Reset the per-submit set list; members push as they record.
    lane.pendingSetCount = 0;

    if (!recordCopy(lane.cmd, lane.upStaging, lane.input, inBytes))
        return false;
    for (size_t i = 0; i < count; ++i) {
        if (!metas[i].valid() || !views[i] ||
            views[i]->buffer.size < metas[i].bytes)
            return false;
        if (!DispatchWeightResidentLane(
                lane, metas[i], views[i]->buffer,
                lane.input, lane.groupOutput[i]))
            return false;
    }
    // Download each member's rows into the shared down staging at its
    // byte offset — one copy per member inside the SAME submit.
    size_t offset = 0;
    for (size_t i = 0; i < count; ++i) {
        const VkDeviceSize b =
            static_cast<VkDeviceSize>(metas[i].rows) * sizeof(float);
        if (!recordCopy(
                lane.cmd, lane.groupOutput[i], lane.downStaging,
                b, 0, static_cast<VkDeviceSize>(offset)))
            return false;
        offset += b;
    }

    if (lane.query)
        vkCmdWriteTimestamp(
            lane.cmd, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT,
            lane.query, 1);
    if (vkEndCommandBuffer(lane.cmd) != VK_SUCCESS)
        return false;
    if (vkResetFences(device_, 1, &lane.fence) != VK_SUCCESS)
        return false;

    VkSubmitInfo si{};
    si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount = 1;
    si.pCommandBuffers = &lane.cmd;
    const uint64_t groupSubmitNs = nowNs();
    {
        std::unique_lock<std::recursive_mutex> globalLock;
        const bool globalSerial = GlobalGpuSerialEnabled();
        if (globalSerial)
            globalLock = std::unique_lock<std::recursive_mutex>(g_gpuSubmitGate);
        if (gatedSubmit(queue_, &si, lane.fence) != VK_SUCCESS)
            return false;
    }
    ++lane.submits;
    if (vkWaitForFences(
            device_, 1, &lane.fence, VK_TRUE, UINT64_MAX) != VK_SUCCESS)
        return false;
    if (GlobalGpuSerialEnabled()) g_gpuInFlight.fetch_sub(1);
    const uint64_t groupCompleteNs = nowNs();

    // Free every ranged set this submit bound.
    if (lane.pendingSetCount > 0 && descriptorPool_) {
        vkFreeDescriptorSets(
            device_, descriptorPool_, lane.pendingSetCount,
            lane.pendingSets);
        rangedSetFrees_ += lane.pendingSetCount;
        for (uint32_t i = 0; i < lane.pendingSetCount; ++i)
            lane.pendingSets[i] = VK_NULL_HANDLE;
        lane.pendingSetCount = 0;
    }

    // Dense-row authority accounting (see the single path): the group
    // submit's GPU interval rides the lane's own query pool.
    if (lane.query) {
        GpuWorkInterval laneWi{};
        if (finalizeInterval(
                lane.query, groupSubmitNs, groupCompleteNs, epoch, 0,
                GpuWorkKind::ModelCompute, laneWi)) {
            RecordDenseRowGpuInterval(laneWi, /*isGroup=*/true);
            lane.lastLaneGpuNs = laneWi.calibratedDurationNs();
        } else {
            lane.lastLaneGpuNs = 0;
        }
    } else {
        lane.lastLaneGpuNs = groupCompleteNs > groupSubmitNs
            ? groupCompleteNs - groupSubmitNs : 0;
    }

    // Scatter from the shared down staging into the member outputs.
    offset = 0;
    for (size_t i = 0; i < count; ++i) {
        const size_t b =
            static_cast<size_t>(metas[i].rows) * sizeof(float);
        std::memcpy(
            outputs[i],
            static_cast<const uint8_t*>(lane.downMapped) + offset,
            b);
        offset += b;
    }
    ++lane.residentDispatches;
    return true;
}

bool VulkanCompute::RunWeightGroupAutoHot(
    ResidentHotHandle* const* handles,
    const GpuWeightView* metas, size_t count,
    const float* input, uint32_t inputCount,
    float* const* outputs, uint64_t epoch)
{
    // Group policy chain (zero-lock fast path): register readers for ALL
    // members first, then decide. If every member is hot AND the lane is
    // owned -> single-submit group dispatch (one upload, one submit, one
    // wait). Otherwise release and fall back per-member (cold members
    // take the compute-on-miss race). The all-or-nothing rule keeps the
    // RCU lifetime contract trivially correct: either every buffer use
    // is inside the reader window or the group path is not taken.
    if (!handles || !metas || !outputs || count < 2 || count > 3)
        return false;

    ResidentWeight* views[3] = {};
    size_t acquired = 0;
    bool allHot = true;
    for (size_t i = 0; i < count; ++i) {
        if (!handles[i]) { allHot = false; break; }
        views[i] = AcquireHotView(handles[i]);
        if (!views[i]) { allHot = false; break; }
        ++acquired;
    }

    if (allHot &&
        hotLane_.initialized &&
        hotLane_.ownerThreadId.load(std::memory_order_acquire) ==
            hotLaneCurrentThreadId()) {
        const bool dispatched = RunWeightGroupResidentHotDirect(
            hotLane_, metas, views, count,
            input, inputCount, outputs, epoch);
        for (size_t i = 0; i < acquired; ++i) ReleaseHotView();
        ProcessRetireQueue();
        if (dispatched) return true;
        // Lane dispatch failed (capacity/geometry) -> fall through to
        // per-member, but re-acquire below because we released above.
    } else {
        for (size_t i = 0; i < acquired; ++i) ReleaseHotView();
        ProcessRetireQueue();
    }

    // Per-member fallback: cold members race, hot members dispatch
    // through their own AutoHot chain.
    bool ok = true;
    for (size_t i = 0; i < count && ok; ++i)
        ok = RunWeightAutoHot(handles[i], metas[i],
                              input, outputs[i], epoch);
    return ok;
}

VulkanCompute::HotResidencyStats
VulkanCompute::HotResidencyStatsReport() const noexcept
{
    HotResidencyStats s{};
    s.residentDirectDispatches = residentDirectDispatches_;
    s.residentLookupViolations = residentLookupViolations_;
    s.rcuHotAcquires = rcuHotAcquires_;
    s.rcuPublishes = rcuPublishes_;
    s.rcuStaleRejects = rcuStaleRejects_;
    s.coldRaceCalls = coldRaceCalls_;
    s.coldRaceCpuOnlyCalls = coldRaceCpuOnlyCalls_;
    s.coldRaceGpuRows = coldRaceGpuRows_;
    s.coldRaceCpuRows = coldRaceCpuRows_;
    s.coldRaceDuplicateRows = coldRaceDuplicateRows_;
    s.coldRaceUncomputedRows = coldRaceUncomputedRows_;
    s.coldRaceRangeSubmits = coldRaceRangeSubmits_;
    s.coldRaceRangeBytes = coldRaceRangeBytes_;
    s.coldRacePromotionsCompleted = coldRacePromotionsCompleted_;
    s.laneOwnerViolations = laneOwnerViolations_;
    s.laneResidentDispatches = hotLane_.residentDispatches;
    s.laneSubmits = hotLane_.submits;
    s.rcuEvictions = rcuEvictions_;
    s.rangedSetAllocs = rangedSetAllocs_;
    s.rangedSetFrees = rangedSetFrees_;
    s.residentObjectsLive = residentObjects_.size();
    s.residentBytesLive = residentObjectBytes_;
    return s;
}

void VulkanCompute::ResetSpecBatchArena() {
    for(auto& a:specArenas_) {
        destroyBuffer(a.hidden); destroyBuffer(a.norm);
        destroyBuffer(a.q);      destroyBuffer(a.k);
        destroyBuffer(a.v);      destroyBuffer(a.attn);
        destroyBuffer(a.proj);   destroyBuffer(a.gate);
        destroyBuffer(a.up);     destroyBuffer(a.act);
        destroyBuffer(a.down);   destroyBuffer(a.tmp);
        a={};
    }
    specArenaIndex_=0;
}

bool VulkanCompute::EnsureSpecBatchArena(
    uint32_t hidden,uint32_t kvWidth,uint32_t intermediate,uint32_t batch)
{
    if(!hidden||!kvWidth||!intermediate||!batch||batch>4) return false;
    if(specArenas_[0].valid()&&specArenas_[1].valid()&&
       specArenas_[0].hiddenWidth>=hidden&&
       specArenas_[0].kvWidth>=kvWidth&&
       specArenas_[0].intermediate>=intermediate&&
       specArenas_[0].batchCapacity>=batch)
        return true;

    ResetSpecBatchArena();
    auto mk=[&](DeviceBuf& b,uint64_t floats)->bool {
        if(!floats||floats>SIZE_MAX/sizeof(float)) return false;
        return createBuffer(
            (size_t)floats*sizeof(float),
            VK_BUFFER_USAGE_STORAGE_BUFFER_BIT|
            VK_BUFFER_USAGE_TRANSFER_SRC_BIT|
            VK_BUFFER_USAGE_TRANSFER_DST_BIT,
            VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,b);
    };
    const uint64_t B=batch;
    for(auto& a:specArenas_) {
        if(!mk(a.hidden,B*hidden) ||
           !mk(a.norm,B*hidden)   ||
           !mk(a.q,B*hidden)      ||
           !mk(a.k,B*kvWidth)     ||
           !mk(a.v,B*kvWidth)     ||
           !mk(a.attn,B*hidden)   ||
           !mk(a.proj,B*hidden)   ||
           !mk(a.gate,B*intermediate) ||
           !mk(a.up,B*intermediate)   ||
           !mk(a.act,B*intermediate)  ||
           !mk(a.down,B*hidden)   ||
           !mk(a.tmp,B*std::max(hidden,intermediate))) {
            ResetSpecBatchArena();
            return false;
        }
        a.hiddenWidth=hidden;a.kvWidth=kvWidth;
        a.intermediate=intermediate;a.batchCapacity=batch;
    }
    return true;
}

bool VulkanCompute::UploadSpecHidden(
    const float* src,uint32_t hidden,uint32_t batch)
{
    if(!src||!EnsureSpecBatchArena(
            hidden,SpecArena().kvWidth?SpecArena().kvWidth:hidden,
            SpecArena().intermediate?SpecArena().intermediate:hidden*4,batch))
        return false;
    return uploadToBuffer(
        SpecArena().hidden,src,(size_t)hidden*batch*sizeof(float));
}

bool VulkanCompute::DownloadSpecHidden(
    float* dst,uint32_t hidden,uint32_t batch)
{
    if(!dst||!SpecArena().hidden||
       hidden>SpecArena().hiddenWidth||batch>SpecArena().batchCapacity)
        return false;
    return downloadFromBuffer(
        SpecArena().hidden,dst,(size_t)hidden*batch*sizeof(float));
}
bool VulkanCompute::EnsureResidentBatchInput(
    uint32_t cols,uint32_t batch)
{
    if(!cols||!batch||batch>4) return false;
    if(residentBatchInput_ &&
       residentBatchCols_>=cols &&
       residentBatchCapacity_>=batch)
        return true;

    destroyBuffer(residentBatchInput_);
    residentBatchCols_=0;
    residentBatchCapacity_=0;
    const uint64_t elems=(uint64_t)cols*batch;
    if(elems>SIZE_MAX/sizeof(float)) return false;
    if(!createBuffer(
            (size_t)elems*sizeof(float),
            VK_BUFFER_USAGE_STORAGE_BUFFER_BIT|
            VK_BUFFER_USAGE_TRANSFER_SRC_BIT|
            VK_BUFFER_USAGE_TRANSFER_DST_BIT,
            VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,
            residentBatchInput_))
        return false;
    residentBatchCols_=cols;
    residentBatchCapacity_=batch;
    return true;
}

bool VulkanCompute::UploadResidentBatchInput(
    const float* input,uint32_t cols,uint32_t batch,uint64_t epoch)
{
    if(!input||!EnsureResidentBatchInput(cols,batch)) return false;
    SetWorkEpoch(epoch);
    const size_t bytes=(size_t)cols*batch*sizeof(float);
    if(!uploadToBuffer(residentBatchInput_,input,bytes)) return false;
    ++residentBatchInputUploads_;
    return true;
}
bool VulkanCompute::EnsureResidentGroupOutputs(
    const GpuWeightView* weights,size_t weightCount,uint32_t batch)
{
    if(!weights||weightCount<2||weightCount>3||!batch||batch>4)
        return false;
    for(size_t i=0;i<weightCount;++i) {
        if(!weights[i].valid()) return false;
        const size_t need=(size_t)weights[i].rows*batch;
        if(residentGroupOutputs_[i] &&
           residentGroupOutputFloats_[i]>=need)
            continue;
        destroyBuffer(residentGroupOutputs_[i]);
        residentGroupOutputFloats_[i]=0;
        if(!createBuffer(
                need*sizeof(float),
                VK_BUFFER_USAGE_STORAGE_BUFFER_BIT|
                VK_BUFFER_USAGE_TRANSFER_SRC_BIT|
                VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,
                residentGroupOutputs_[i]))
            return false;
        residentGroupOutputFloats_[i]=need;
        ++residentGroupOutputReallocs_;
    }
    return true;
}
bool VulkanCompute::EnsureResidentFullOutput(
    uint32_t rows,uint32_t batch)
{
    if(!rows||!batch||batch>4) return false;
    if(residentFullOutput_&&
       residentFullOutputRows_>=rows&&
       residentFullOutputBatch_>=batch)
        return true;
    destroyBuffer(residentFullOutput_);
    residentFullOutputRows_=residentFullOutputBatch_=0;
    const uint64_t elems=(uint64_t)rows*batch;
    if(elems>SIZE_MAX/sizeof(float)) return false;
    if(!createBuffer(
            (size_t)elems*sizeof(float),
            VK_BUFFER_USAGE_STORAGE_BUFFER_BIT|
            VK_BUFFER_USAGE_TRANSFER_SRC_BIT|
            VK_BUFFER_USAGE_TRANSFER_DST_BIT,
            VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,
            residentFullOutput_))
        return false;
    residentFullOutputRows_=rows;
    residentFullOutputBatch_=batch;
    return true;
}

bool VulkanCompute::CopyDeviceSliceIntoFullOutput(
    DeviceBuf& src,uint32_t srcRows,uint32_t rowBegin,
    uint32_t fullRows,uint32_t batch)
{
    if(!src||!srcRows||!fullRows||!batch||batch>4||
       rowBegin>fullRows||srcRows>fullRows-rowBegin||
       !EnsureResidentFullOutput(fullRows,batch))
        return false;
    VkCommandBuffer cmd{};
    VkQueryPool query{};
    if(!beginCommand(cmd,query,true)) return false;
    const VkDeviceSize rowBytes=(VkDeviceSize)srcRows*sizeof(float);
    for(uint32_t b=0;b<batch;++b) {
        const VkDeviceSize so=(VkDeviceSize)b*rowBytes;
        const VkDeviceSize doff=
            ((VkDeviceSize)b*fullRows+rowBegin)*sizeof(float);
        if(!recordCopy(
                cmd,src,residentFullOutput_,rowBytes,so,doff))
            return false;
    }
    if(!endSubmitWait(
            cmd,query,GpuWorkKind::ModelTransfer,
            (uint64_t)rowBytes*batch,workEpoch_,nullptr))
        return false;
    residentFullOutputCopies_+=batch;
    return true;
}
void VulkanCompute::ResetDownloadRing() {
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    (void)resetDownloadRing(false);
}

bool VulkanCompute::resetDownloadRing(bool teardownAuthorized) {
    if ((!teardownAuthorized && OneShotBlocked()) ||
        !Submit::MayResetRing(downloadRing_, teardownAuthorized)) return false;
    for(auto& s:downloadRing_) {
        const VkCommandPool pool = transferCommandPool_ ? transferCommandPool_ : commandPool_;
        if(s.cmd && pool) vkFreeCommandBuffers(device_,pool,1,&s.cmd);
        if(s.fence) vkDestroyFence(device_,s.fence,nullptr);
        if(s.mapped&&s.staging.memory)
            vkUnmapMemory(device_,s.staging.memory);
        destroyBuffer(s.staging);
        s={};
    }
    downloadRingHead_=0;
    return true;
}

bool VulkanCompute::EnsureDownloadRing(size_t bytes) {
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(OneShotBlocked() || !bytes) return false;
    bool good=true;
    for(const auto& s:downloadRing_)
        good=good&&s.staging&&s.capacity>=bytes&&s.mapped&&s.fence&&s.cmd;
    if(good) return true;
    if(!resetDownloadRing(false)) return false;
    for(auto& s:downloadRing_) {
        if(!createBuffer(
                bytes,VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT|
                VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,s.staging))
            return false;
        if(vkMapMemory(
                device_,s.staging.memory,0,bytes,0,&s.mapped)!=VK_SUCCESS)
            return false;
        VkFenceCreateInfo fi{};
        fi.sType=VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
        fi.flags=VK_FENCE_CREATE_SIGNALED_BIT;
        if(vkCreateFence(device_,&fi,nullptr,&s.fence)!=VK_SUCCESS)
            return false;
        VkCommandBufferAllocateInfo ai{};
        ai.sType=VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
        ai.commandPool=transferCommandPool_
            ? transferCommandPool_:commandPool_;
        ai.level=VK_COMMAND_BUFFER_LEVEL_PRIMARY;
        ai.commandBufferCount=1;
        if(vkAllocateCommandBuffers(device_,&ai,&s.cmd)!=VK_SUCCESS)
            return false;
        s.capacity=bytes;
    }
    return true;
}

bool VulkanCompute::SubmitDownloadRing(
    DeviceBuf& src,size_t bytes,uint32_t& slotOut)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(OneShotBlocked() || !src||!bytes||bytes>src.size||!EnsureDownloadRing(bytes))
        return false;
    unsigned idx=0;
    if(!Submit::FindFreeRingSlot(downloadRing_,downloadRingHead_,idx)) return false;
    auto& s=downloadRing_[idx];

    if(vkResetCommandBuffer(s.cmd,0)!=VK_SUCCESS) return false;
    VkCommandBufferBeginInfo bi{};
    bi.sType=VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    bi.flags=VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    if(vkBeginCommandBuffer(s.cmd,&bi)!=VK_SUCCESS) return false;
    if(!recordCopy(s.cmd,src,s.staging,bytes)) return false;
    if(vkEndCommandBuffer(s.cmd)!=VK_SUCCESS) return false;
    VkSubmitInfo si{};
    si.sType=VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount=1;si.pCommandBuffers=&s.cmd;
    VkQueue tq=transferQueue_?transferQueue_:queue_;
    if(vkResetFences(device_,1,&s.fence)!=VK_SUCCESS) return false;
    s.inFlight=true;
    s.bytes=0;
    {
        std::unique_lock<std::recursive_mutex> globalLock;
        const bool globalSerial = GlobalGpuSerialEnabled();
        if (globalSerial)
            globalLock = std::unique_lock<std::recursive_mutex>(g_gpuSubmitGate);
        if (gatedSubmit(tq, &si, s.fence) != VK_SUCCESS) {
            cleanupBlocked_.store(true, std::memory_order_release);
            return false;
        }
    }
    s.bytes=bytes;
    slotOut=idx;
    ++downloadRingSubmits_;
    ++transferQueueSubmits_;
    return true;
}

bool VulkanCompute::WaitDownloadRing(
    uint32_t idx,void* dst,size_t bytes)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(OneShotBlocked() || idx>=3||!dst||!bytes) return false;
    auto& s=downloadRing_[idx];
    if(!s.inFlight||bytes>s.bytes) return false;
    const auto a=std::chrono::steady_clock::now();
    if(vkWaitForFences(device_,1,&s.fence,VK_TRUE,UINT64_MAX)!=VK_SUCCESS)
        return false;
    const auto b=std::chrono::steady_clock::now();
    downloadRingWaitNs_+=(uint64_t)std::chrono::duration_cast<
        std::chrono::nanoseconds>(b-a).count();
    std::memcpy(dst,s.mapped,bytes);
    if (s.inFlight) {
        if (GlobalGpuSerialEnabled()) g_gpuInFlight.fetch_sub(1);
        s.inFlight=false;
    }
    return true;
}
bool VulkanCompute::CaptureVerifiedHidden(
    DeviceBuf& hiddenBatch,uint32_t tokenIndex,
    uint32_t hiddenWidth,uint32_t batch)
{
    if(!hiddenBatch||!hiddenWidth||!batch||tokenIndex>=batch) return false;
    const size_t bytes=(size_t)hiddenWidth*sizeof(float);
    if(!verifiedHidden_||verifiedHiddenWidth_<hiddenWidth) {
        destroyBuffer(verifiedHidden_);
        if(!createBuffer(
                bytes,VK_BUFFER_USAGE_STORAGE_BUFFER_BIT|
                VK_BUFFER_USAGE_TRANSFER_SRC_BIT|
                VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,verifiedHidden_))
            return false;
        verifiedHiddenWidth_=hiddenWidth;
    }
    VkCommandBuffer cmd{};
    VkQueryPool query{};
    if(!beginCommand(cmd,query,true)) return false;
    const VkDeviceSize src=(VkDeviceSize)tokenIndex*bytes;
    if(!recordCopy(cmd,hiddenBatch,verifiedHidden_,bytes,src,0))
        return false;
    if(!endSubmitWait(
            cmd,query,GpuWorkKind::ModelTransfer,
            bytes,workEpoch_,nullptr))
        return false;
    ++verifiedHiddenHandoffs_;
    return true;
}

bool VulkanCompute::RestoreVerifiedHiddenToArena(uint32_t hiddenWidth) {
    if(!verifiedHidden_||hiddenWidth>verifiedHiddenWidth_||
       !SpecArena().hidden)
        return false;
    const size_t bytes=(size_t)hiddenWidth*sizeof(float);
    VkCommandBuffer cmd{};
    VkQueryPool query{};
    if(!beginCommand(cmd,query,true)) return false;
    if(!recordCopy(cmd,verifiedHidden_,SpecArena().hidden,bytes,0,0))
        return false;
    return endSubmitWait(
        cmd,query,GpuWorkKind::ModelTransfer,
        bytes,workEpoch_,nullptr);
}

bool VulkanCompute::DownloadVerifiedHidden(
    float* dst,uint32_t hiddenWidth)
{
    if(!dst||!verifiedHidden_||hiddenWidth>verifiedHiddenWidth_) return false;
    return downloadFromBuffer(
        verifiedHidden_,dst,(size_t)hiddenWidth*sizeof(float));
}
void VulkanCompute::cleanup() {
    // H47: close submission admission BEFORE destroying any resource, so no new
    // submission can reference a buffer being reclaimed. Cleared at the end of
    // a successful cleanup; left set on early (quarantine) returns (terminal).
    cleanupBlocked_.store(true, std::memory_order_release);
    oneShot_.SetBlocked(true);   // H47-B: atomic admission close under the owner mutex
    // Caller must have quiesced every submission/reader before cleanup.
    // Only an actual idle result can authorize teardown; synthetic host-loss
    // markers do not prove Vulkan completion or terminal device loss.
    if (device_) {
        // Capture the active ticket BEFORE the idle wait (H39): if a new
        // acquisition occurs after idle evidence is collected, the stale
        // ticket will not match epoch_ and Drain() refuses.
        const uint64_t oneShotDrainTicket =
            oneShot_.Active() ? oneShot_.CurrentTicket() : 0;
        // RAWRXD_GPU_TEARDOWN_001: bounded device idle wait replaces unbounded
        // vkDeviceWaitIdle. First wait on primary queue's fence, then verify
        // full device idle with a short vkDeviceWaitIdle timeout in a worker
        // thread. Only if BOTH succeed (or device lost) is it safe to drain
        // quarantined resources. A hung vkQueueSubmit or pending work on other
        // queues must not authorize reclamation.
        VkResult idleRes = VK_ERROR_DEVICE_LOST;
        bool deviceIdleVerified = false;
        if (queue_) {
            VkFence idleFence = VK_NULL_HANDLE;
            VkFenceCreateInfo fi{}; fi.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
            if (vkCreateFence(device_, &fi, nullptr, &idleFence) == VK_SUCCESS) {
                VkSubmitInfo emptySi{}; emptySi.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
                VkResult submitRes = vkQueueSubmit(queue_, 1, &emptySi, idleFence);
                if (submitRes == VK_SUCCESS) {
                    auto diag = rawrxd::gpu::WaitForFenceBounded(
                        reinterpret_cast<rawrxd::gpu::RawVkDevice>(device_),
                        reinterpret_cast<rawrxd::gpu::RawVkFence>(idleFence),
                        rawrxd::gpu::kDefaultBoundedFenceTimeoutNs,
                        reinterpret_cast<rawrxd::gpu::PfnVkWaitForFences>(vkWaitForFences));
                    idleRes = static_cast<VkResult>(diag.vk_result);
                    if (idleRes == VK_SUCCESS) {
                        // Primary queue idle. Now verify full device idle with a
                        // short bounded wait (5s) in a worker thread so a hung
                        // driver cannot block teardown indefinitely.
                        std::atomic<bool> deviceWaitDone{false};
                        VkResult deviceWaitRes = VK_TIMEOUT;
                        std::thread deviceWaitThread([&]() {
                            deviceWaitRes = vkDeviceWaitIdle(device_);
                            deviceWaitDone.store(true, std::memory_order_release);
                        });
                        const auto start = std::chrono::steady_clock::now();
                        const auto timeout = std::chrono::seconds(5);
                        while (!deviceWaitDone.load(std::memory_order_acquire)) {
                            if (std::chrono::steady_clock::now() - start > timeout) {
                                // Device wait exceeded short timeout - do not join
                                // the thread (it will complete on its own). Treat
                                // as timeout; resources remain quarantined.
                                deviceWaitRes = VK_TIMEOUT;
                                break;
                            }
                            std::this_thread::sleep_for(std::chrono::milliseconds(10));
                        }
                        if (deviceWaitThread.joinable())
                            deviceWaitThread.join();
                        if (deviceWaitRes == VK_SUCCESS || deviceWaitRes == VK_ERROR_DEVICE_LOST) {
                            deviceIdleVerified = true;
                            idleRes = deviceWaitRes; // prefer device-lost if that occurred
                        } else {
                            // Full device idle not verified - treat as timeout
                            idleRes = VK_TIMEOUT;
                        }
                    }
                }
                vkDestroyFence(device_, idleFence, nullptr);
            }
        }
        if (!Submit::MayTeardownAfterIdle(static_cast<int>(idleRes)) || !deviceIdleVerified) {
            cleanupBlocked_.store(true, std::memory_order_release);
            std::fprintf(stderr, "[GPU] cleanup quarantined vk=%d deviceIdleVerified=%d\n",
                         static_cast<int>(idleRes), deviceIdleVerified ? 1 : 0);
            std::fflush(stderr);
            return;
        }
        if (idleRes == VK_ERROR_DEVICE_LOST)
            (void)NoteVkResult(static_cast<int>(idleRes), "cleanup");
        if (oneShot_.Active() &&
            !oneShot_.Drain(static_cast<int>(idleRes), oneShotDrainTicket,
                [this](const OneShotHandles& h) noexcept { releaseOneShot(h); })) {
            cleanupBlocked_.store(true, std::memory_order_release);
            return;
        }
        // RAWRXD_GPU_OWNERSHIP_001: release any quarantined (timed-out or
        // device-lost) submission resources now that the device is idle or
        // terminally lost. This is the controlled teardown that permits safe
        // reclamation of handles the GPU may still have been referencing.
        if (oneShot_.Quarantined()) {
            oneShot_.DrainQuarantined(
                [this](const OneShotHandles& h) noexcept { releaseOneShot(h); });
        }
        if (!downloadOwners_.Drain(deviceGeneration_,static_cast<int>(idleRes),
                [this](DownloadTicket& item) noexcept { releaseDownloadTicket(item); })) {
            cleanupBlocked_.store(true,std::memory_order_release);
            return;
        }
    }
    // Device idle or confirmed terminal loss above authorizes these drains.
    // The caller must quiesce all readers before cleanup, matching the
    // existing teardown contract. Ownership is retired only after the
    // teardown predicate has accepted the device state.
    {
        std::lock_guard<std::recursive_mutex> apiLock(apiMu_);
        // Retire the entire lease table before destroying the Vulkan device;
        // do not recycle anything after a quarantined failed wait.
        { std::lock_guard<std::mutex> nameLock(leaseNameMu_);
          leaseByName_.clear(); }
        { std::lock_guard<std::mutex> leaseLock(leaseMu_);
          for (auto& l : deviceLeases_) {
              if (l.buf) destroyBuffer(l.buf);
              l.refcount = 0;
          }
          deviceLeases_.clear();
          for (auto& b : devicePool_) destroyBuffer(b);
          devicePool_.clear();
          devicePoolBytes_ = 0;
        }
        fusedAssemblyRetainedLeases_.clear();
        deferredFusedLeases_.clear();
        uncertainGemvLeases_.clear();
        fusedFencePending_ = false;
        { std::lock_guard<std::mutex> lk(assemblyReclaimMu_);
          for (auto& pending : pendingAssemblyReclaim_) {
              if (pending.command)
                  vkFreeCommandBuffers(device_, commandPool_, 1, &pending.command);
              if (pending.fence) vkDestroyFence(device_, pending.fence, nullptr);
              destroyBuffer(pending.dst);
          }
          pendingAssemblyReclaim_.clear();
          for (auto& d : pendingTileDescriptorFrees_)
              if (descriptorPool_) vkFreeDescriptorSets(device_, descriptorPool_, 1, &d);
          pendingTileDescriptorFrees_.clear();
          for (auto& b : pendingDeviceBufferFrees_) destroyBuffer(b);
          pendingDeviceBufferFrees_.clear();
        }
    }
    if (!resetDownloadRing(true) || !resetAsyncCmdRing(true)) return;
    DestroyEntropyDecodePipeline();
    // Caller quiescence and device-idle evidence authorize entropy teardown.
    DestroyEntropyDecodePipeline();

    clearRecordedQ4K();
    clearRecordedGroups();

    ResetSpecBatchArena();

    ResetSpecKvMirror();
    ResetResidentBatchInput();
    ResetResidentGroupOutputs();
    ResetResidentFullOutput();

    // DEEP2_HOT_LANE_CONTEXT_001 / DEEP2_RCU_RESIDENCY_HANDLES_001:
    // device idle — drop the lock-free lane and every heap-stable
    // resident object without reader-grace spinning.
    ResetHotLane();
    ReclaimAllResidents();
    ++deviceGeneration_; // stale async promotions can never publish

    if(device_ && reusableFusedFence_)
        vkDestroyFence(device_,reusableFusedFence_,nullptr);
    if(device_ && reusableFusedQuery_)
        vkDestroyQueryPool(device_,reusableFusedQuery_,nullptr);
    if(device_ && reusableFusedCmd_ && commandPool_)
        vkFreeCommandBuffers(device_,commandPool_,1,&reusableFusedCmd_);
    reusableFusedFence_=VK_NULL_HANDLE;
    reusableFusedQuery_=VK_NULL_HANDLE;
    reusableFusedCmd_=VK_NULL_HANDLE;

    if (device_ && uploadMapped_ && uploadStaging_.memory)
        vkUnmapMemory(device_, uploadStaging_.memory);
    if (device_ && downloadMapped_ && downloadStaging_.memory)
        vkUnmapMemory(device_, downloadStaging_.memory);
    uploadMapped_ = downloadMapped_ = nullptr;
    destroyBuffer(uploadStaging_);
    destroyBuffer(downloadStaging_);
    uploadStagingBytes_ = downloadStagingBytes_ = 0;

    for (auto& e : prefetch_) destroyBuffer(e.buffer);

    prefetch_.clear();
    clearWeightCache();
    // Device idle: any ranged sets still queued are GPU-unused — free
    // them before the descriptor pool dies (endurance fix).
    drainPendingDescriptorFrees();
    opsDescriptorCache_.clear();
    quantDescriptorCache_.clear();

    for (auto& b : scratch_) destroyBuffer(b);
    scratch_.clear();
    destroyBuffer(mlaKCache_);
    destroyBuffer(mlaVCache_);
    destroyBuffer(mlaPendingK_);
    destroyBuffer(mlaPendingV_);
    if (device_ && descriptorPool_ && gdnPendingSet_)
        vkFreeDescriptorSets(device_, descriptorPool_, 1, &gdnPendingSet_);
    gdnPendingSet_ = VK_NULL_HANDLE;
    for (auto& operand : gdnOperands_) destroyBuffer(operand);
    destroyBuffer(gdnPendingState_);
    mlaCacheHeads_=mlaCacheKeyLen_=mlaCacheValueLen_=0;
    mlaCacheLayers_=mlaCacheCapacity_=mlaCacheMaxSeq_=0;
    for (auto& entry : gdnStates_) destroyBuffer(entry.second);
    gdnStates_.clear();

    auto kill=[&](DeviceBuf& b){destroyBuffer(b);};
    kill(arenaHidden_);kill(arenaAttnW_);kill(arenaFfnW_);kill(arenaNormed_);
    kill(arenaQ_);kill(arenaK_);kill(arenaV_);kill(arenaAttn_);
    kill(arenaResidual_);kill(arenaGate_);kill(arenaUp_);kill(arenaFFNAct_);
    kill(arenaDown_);kill(arenaKCache_);kill(arenaVCache_);
    // PC125.42: independent diagnostic output buffer reclamation.
    if (qgemvOrderedOutBuf_) { destroyBuffer(qgemvOrderedOutBuf_); qgemvOrderedOutBuf_ = DeviceBuf{}; }

    if(device_ && opsPipeline_) vkDestroyPipeline(device_,opsPipeline_,nullptr);
    if(device_ && qPipeline_) vkDestroyPipeline(device_,qPipeline_,nullptr);
    if(device_ && qgemvAccumPipeline_) vkDestroyPipeline(device_,qgemvAccumPipeline_,nullptr);
    // PC125.40: ordered diagnostic pipeline destruction.
    if(device_ && qgemvOrderedPipeline_) vkDestroyPipeline(device_,qgemvOrderedPipeline_,nullptr);
    if(device_ && qBatchPipeline_)
        vkDestroyPipeline(device_,qBatchPipeline_,nullptr);
    if(device_ && qBatch4RowPipeline_)
        vkDestroyPipeline(device_,qBatch4RowPipeline_,nullptr);
    if(device_ && qTiled4xPipeline_)
        vkDestroyPipeline(device_, qTiled4xPipeline_, nullptr);
    if(device_ && qBatch8RowPipeline_)
        vkDestroyPipeline(device_,qBatch8RowPipeline_,nullptr);
    if(device_ && argmaxPipeline_)
        vkDestroyPipeline(device_,argmaxPipeline_,nullptr);
    if(device_ && specOpsPipeline_)
        vkDestroyPipeline(device_,specOpsPipeline_,nullptr);
    if(device_ && specAttnPipeline_)
        vkDestroyPipeline(device_,specAttnPipeline_,nullptr);
    if(device_ && specAcceptPipeline_)
        vkDestroyPipeline(device_,specAcceptPipeline_,nullptr);
    if(device_ && gdnPipeline_)
        vkDestroyPipeline(device_,gdnPipeline_,nullptr);
    if(device_ && opsPipelineLayout_) vkDestroyPipelineLayout(device_,opsPipelineLayout_,nullptr);
    if(device_ && qPipelineLayout_) vkDestroyPipelineLayout(device_,qPipelineLayout_,nullptr);
    if(device_ && qgemvAccumPipelineLayout_) vkDestroyPipelineLayout(device_,qgemvAccumPipelineLayout_,nullptr);
    // PC125.41: ordered diagnostic pipeline layout destruction.
    if(device_ && qgemvOrderedPipelineLayout_) vkDestroyPipelineLayout(device_,qgemvOrderedPipelineLayout_,nullptr);
    if(device_ && qBatchPipelineLayout_)
        vkDestroyPipelineLayout(device_,qBatchPipelineLayout_,nullptr);
    if(device_ && qBatch4RowPipelineLayout_)
        vkDestroyPipelineLayout(
            device_,qBatch4RowPipelineLayout_,nullptr);
    if(device_ && qTiled4xPipelineLayout_)
        vkDestroyPipelineLayout(device_, qTiled4xPipelineLayout_, nullptr);
    if(device_ && qBatch8RowPipelineLayout_)
        vkDestroyPipelineLayout(
            device_,qBatch8RowPipelineLayout_,nullptr);

    if(device_ && argmaxPipelineLayout_)
        vkDestroyPipelineLayout(device_,argmaxPipelineLayout_,nullptr);
    if(device_ && specOpsPipelineLayout_)
        vkDestroyPipelineLayout(device_,specOpsPipelineLayout_,nullptr);
    if(device_ && specAttnPipelineLayout_)
        vkDestroyPipelineLayout(device_,specAttnPipelineLayout_,nullptr);
    if(device_ && specAcceptPipelineLayout_)
        vkDestroyPipelineLayout(device_,specAcceptPipelineLayout_,nullptr);
    if(device_ && gdnPipelineLayout_)
        vkDestroyPipelineLayout(device_,gdnPipelineLayout_,nullptr);

    if(device_ && opsSetLayout_) vkDestroyDescriptorSetLayout(device_,opsSetLayout_,nullptr);
    if(device_ && qSetLayout_) vkDestroyDescriptorSetLayout(device_,qSetLayout_,nullptr);
    // D03-F F05-B: destroy dedicated summary resources (GPU work already idle).
    if(device_ && argmaxSummaryPipeline_) { vkDestroyPipeline(device_,argmaxSummaryPipeline_,nullptr); argmaxSummaryPipeline_=VK_NULL_HANDLE; }
    if(device_ && argmaxSummaryPipelineLayout_) { vkDestroyPipelineLayout(device_,argmaxSummaryPipelineLayout_,nullptr); argmaxSummaryPipelineLayout_=VK_NULL_HANDLE; }
    if(device_ && argmaxSummaryDescriptorPool_) { vkDestroyDescriptorPool(device_,argmaxSummaryDescriptorPool_,nullptr); argmaxSummaryDescriptorPool_=VK_NULL_HANDLE; }
    if(device_ && argmaxSummarySetLayout_) vkDestroyDescriptorSetLayout(device_,argmaxSummarySetLayout_,nullptr);
    if(device_ && gdnSetLayout_) vkDestroyDescriptorSetLayout(device_,gdnSetLayout_,nullptr);
    DestroyMoeTopKPipeline();
    if (lmHeadOut_) destroyBuffer(lmHeadOut_);
    if (largeGemvIn_) destroyBuffer(largeGemvIn_);
    if(device_ && descriptorPool_) vkDestroyDescriptorPool(device_,descriptorPool_,nullptr);
    if(device_ && commandPool_) vkDestroyCommandPool(device_,commandPool_,nullptr);
    if(device_) vkDestroyDevice(device_,nullptr);
    if(instance_) vkDestroyInstance(instance_,nullptr);

    instance_=VK_NULL_HANDLE;physical_=VK_NULL_HANDLE;device_=VK_NULL_HANDLE;
    queue_=VK_NULL_HANDLE;commandPool_=VK_NULL_HANDLE;descriptorPool_=VK_NULL_HANDLE;
    opsSetLayout_=qSetLayout_=VK_NULL_HANDLE;
    gdnSetLayout_=VK_NULL_HANDLE;
    opsPipelineLayout_=qPipelineLayout_=VK_NULL_HANDLE;
    gdnPipelineLayout_=VK_NULL_HANDLE;
    opsPipeline_=qPipeline_=qBatchPipeline_=gdnPipeline_=VK_NULL_HANDLE;
    qBatchPipelineLayout_=VK_NULL_HANDLE;

    fpGetCalibrated_=nullptr;
    calibratedAvailable_=false;
    initialized_=false;
    fused_=false;
    fusedCmd_=VK_NULL_HANDLE;
    fusedQuery_=VK_NULL_HANDLE;
    hidden_=intermediate_=heads_=kvHeads_=headDim_=maxSeq_=layers_=kvDim_=0;
    weightBudgetBytes_=weightCacheBytes_=0;
    cleanupBlocked_.store(false, std::memory_order_release);
    oneShot_.SetBlocked(false);   // H47-G: reopen admission after successful cleanup
}

bool VulkanCompute::SpecBatchRmsNorm(
    DeviceBuf& input,DeviceBuf& weight,DeviceBuf& output,
    uint32_t width,uint32_t batch,float eps)
{
    if(!input||!weight||!output||!width||!batch||batch>4) return false;
    SpecOpsPush p{};p.op=0;p.width=width;p.batch=batch;p.eps=eps;
    return dispatchSpecOps(input,weight,output,SpecArena().tmp,p);
}

bool VulkanCompute::SpecBatchSwiGLU(
    DeviceBuf& gate,DeviceBuf& up,DeviceBuf& output,
    uint32_t width,uint32_t batch)
{
    if(!gate||!up||!output||!width||!batch||batch>4) return false;
    SpecOpsPush p{};p.op=1;p.width=width;p.batch=batch;
    return dispatchSpecOps(gate,up,output,SpecArena().tmp,p);
}

bool VulkanCompute::SpecBatchResidual(
    DeviceBuf& a,DeviceBuf& b,DeviceBuf& output,
    uint32_t width,uint32_t batch)
{
    if(!a||!b||!output||!width||!batch||batch>4) return false;
    SpecOpsPush p{};p.op=2;p.width=width;p.batch=batch;
    return dispatchSpecOps(a,b,output,SpecArena().tmp,p);
}
bool VulkanCompute::ReduceHostPartialInto(
    DeviceBuf& primary,const float* partial,uint32_t count)
{
    if(!primary||!partial||!count) return false;
    if(!EnsureScratch(120,count)) return false;
    auto& incoming=Scratch(120);
    if(!UploadVector(incoming,partial,count)) return false;
    OpsPush p{};
    p.op=3; // existing OP_RESIDUAL
    p.n=count;
    return dispatchOps(
        primary,incoming,SpecArena().tmp,SpecArena().tmp,
        p,(count+63u)/64u,GpuWorkKind::ModelCompute);
}

void VulkanCompute::ResetResidentBatchInput() {
    destroyBuffer(residentBatchInput_);
    residentBatchInput_={};
    residentBatchCols_=residentBatchCapacity_=0;
}

bool VulkanCompute::RunWeightGroupResidentInputQ4K(
    const GpuWeightView* weights,float* const* outputs,size_t weightCount,
    uint32_t cols,uint32_t batch,uint64_t epoch)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(!weights||!outputs||weightCount<2||weightCount>3||
       !residentBatchInput_||cols>residentBatchCols_||
       batch>residentBatchCapacity_||!batch)
        return false;
    SetWorkEpoch(epoch);

    size_t totalBytes=0, offsets[3]{};
    for(size_t i=0;i<weightCount;++i) {
        if(!weights[i].valid()||weights[i].type!=12||
           weights[i].cols!=cols||!outputs[i])
            return false;
        if(!PinWeightView(weights[i])) return false;
        offsets[i]=totalBytes;
        totalBytes+=(size_t)batch*weights[i].rows*sizeof(float);
        if(!EnsureScratch(
                130u+(unsigned)i,
                (size_t)batch*weights[i].rows))
            return false;
    }
    DeviceBuf* ds=nullptr;void* dm=nullptr;
    if(!ensureMappedStaging(false,totalBytes,ds,dm)) return false;
    if(!BeginFusedLayer()) return false;
    auto abort=[&]{
        if(FusedRecording()) (void)EndFusedLayer();
        return false;
    };
    for(size_t i=0;i<weightCount;++i) {
        auto& out=Scratch(130u+(unsigned)i);
        if(!DispatchGemvQ4KBatch(
                weights[i].data,weights[i].bytes,
                residentBatchInput_,out,
                weights[i].rows,cols,batch))
            return abort();
        const size_t bytes=(size_t)batch*weights[i].rows*sizeof(float);
        if(!recordCopy(
                fusedCmd_,out,*ds,bytes,0,(VkDeviceSize)offsets[i]))
            return abort();
    }
    if(!EndFusedLayer()) return false;
    for(size_t i=0;i<weightCount;++i) {
        const size_t bytes=(size_t)batch*weights[i].rows*sizeof(float);
        std::memcpy(outputs[i],(const uint8_t*)dm+offsets[i],bytes);
    }
    return true;
}
void VulkanCompute::releaseDownloadTicket(DownloadTicket& owner) noexcept {
    if (owner.cmd && commandPool_) vkFreeCommandBuffers(device_,commandPool_,1,&owner.cmd);
    if (owner.query) vkDestroyQueryPool(device_,owner.query,nullptr);
    if (owner.fence) vkDestroyFence(device_,owner.fence,nullptr);
    if (owner.mapped && owner.staging.memory) vkUnmapMemory(device_,owner.staging.memory);
    destroyBuffer(owner.staging);
    if (owner.counted_) g_gpuInFlight.fetch_sub(1);
    owner={};
}

bool VulkanCompute::SubmitDownloadAsync(
    DeviceBuf& src,size_t bytes,DownloadTicket& t)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if (OneShotBlocked() || DeviceIsLost() || t.active || t.ownershipId ||
        !src || !bytes || bytes>src.size) return false;
    const auto lease = downloadOwners_.Reserve(deviceGeneration_);
    if (!lease.payload) return false;
    auto& owner = *lease.payload;
    owner.ownershipId=lease.id;
    owner.deviceGeneration=deviceGeneration_;
    auto discard = [&] {
        (void)downloadOwners_.DiscardUnsubmitted(lease.id,deviceGeneration_,
            [this](DownloadTicket& item) noexcept { releaseDownloadTicket(item); });
        return false;
    };
    if (!createBuffer(bytes,VK_BUFFER_USAGE_TRANSFER_DST_BIT,
            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT|VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
            owner.staging)) return discard();
    if (vkMapMemory(device_,owner.staging.memory,0,bytes,0,&owner.mapped)!=VK_SUCCESS)
        return discard();
    if (!beginCommand(owner.cmd,owner.query,false) ||
        !recordCopy(owner.cmd,src,owner.staging,bytes)) return discard();
    if (vkEndCommandBuffer(owner.cmd)!=VK_SUCCESS) return discard();
    VkFenceCreateInfo fi{};
    fi.sType=VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
    if (vkCreateFence(device_,&fi,nullptr,&owner.fence)!=VK_SUCCESS) return discard();
    VkSubmitInfo si{};
    si.sType=VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount=1;
    si.pCommandBuffers=&owner.cmd;
    std::unique_lock<std::recursive_mutex> globalLock;
    const bool globalSerial=GlobalGpuSerialEnabled();
    if (globalSerial) globalLock=std::unique_lock<std::recursive_mutex>(g_gpuSubmitGate);
    if (!downloadOwners_.MarkAttempt(lease.id,deviceGeneration_)) return discard();
    owner.inFlight_=true;
    const VkResult result=gatedSubmit(queue_,&si,owner.fence);
    if (result!=VK_SUCCESS) {
        // The owner remains reachable even though no caller ticket was published.
        cleanupBlocked_.store(true,std::memory_order_release);
        return false;
    }
    owner.bytes=bytes;
    owner.active=true;
    owner.counted_=globalSerial;
    t=owner;
    return true;
}

bool VulkanCompute::WaitDownloadAsync(
    DownloadTicket& t,void* dst,size_t bytes)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if (OneShotBlocked() || DeviceIsLost() || !t.active || !dst || !bytes ||
        t.deviceGeneration!=deviceGeneration_) return false;
    auto* owner=downloadOwners_.Find(t.ownershipId,t.deviceGeneration);
    if (!owner || !owner->active || !owner->mapped || bytes>owner->bytes) return false;
    const VkResult result=vkWaitForFences(device_,1,&owner->fence,VK_TRUE,UINT64_MAX);
    if (result!=VK_SUCCESS) {
        (void)NoteVkResult(static_cast<int>(result),"download_wait");
        cleanupBlocked_.store(true,std::memory_order_release);
        return false;
    }
    std::memcpy(dst,owner->mapped,bytes);
    const bool released=downloadOwners_.Complete(t.ownershipId,t.deviceGeneration,
        static_cast<int>(result),
        [this](DownloadTicket& item) noexcept { releaseDownloadTicket(item); });
    if (released) t={};
    return released;
}

void VulkanCompute::CancelDownloadTicket(DownloadTicket& t) {
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if (!t.ownershipId || t.deviceGeneration!=deviceGeneration_) {
        t={};
        return;
    }
    auto* owner=downloadOwners_.Find(t.ownershipId,t.deviceGeneration);
    if (!owner) { t={}; return; }
    if (!device_ || !owner->fence || !owner->active) return;
    const VkResult result=vkWaitForFences(device_,1,&owner->fence,VK_TRUE,30000000000ULL);
    if (result!=VK_SUCCESS) {
        (void)NoteVkResult(static_cast<int>(result),"download_cancel");
        cleanupBlocked_.store(true,std::memory_order_release);
        // Caller may discard its receipt; the backend still owns all handles.
        return;
    }
    if (downloadOwners_.Complete(t.ownershipId,t.deviceGeneration,static_cast<int>(result),
            [this](DownloadTicket& item) noexcept { releaseDownloadTicket(item); }))
        t={};
}

void VulkanCompute::ResetResidentGroupOutputs() {
    for(auto& b:residentGroupOutputs_) destroyBuffer(b);
    for(auto& n:residentGroupOutputFloats_) n=0;
}

bool VulkanCompute::RunWeightGroupResidentInputQ4KSingleReturn(
    const GpuWeightView* weights,float* contiguousOutput,
    size_t* outputOffsets,size_t weightCount,
    uint32_t cols,uint32_t batch,uint64_t epoch)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(!weights||!contiguousOutput||!outputOffsets||
       weightCount<2||weightCount>3||!batch||batch>4||
       !residentBatchInput_)
        return false;
    if(!EnsureResidentGroupOutputs(weights,weightCount,batch))
        return false;

    size_t totalBytes=0;
    for(size_t i=0;i<weightCount;++i) {
        if(!PinWeightView(weights[i])||weights[i].cols!=cols)
            return false;
        outputOffsets[i]=totalBytes/sizeof(float);
        totalBytes+=(size_t)batch*weights[i].rows*sizeof(float);
    }

    DeviceBuf* ds=nullptr;void* dm=nullptr;
    if(!ensureMappedStaging(false,totalBytes,ds,dm)) return false;
    if(!BeginFusedLayer()) return false;
    auto abort=[&]{
        if(FusedRecording()) (void)EndFusedLayer();
        return false;
    };

    size_t byteOffset=0;
    for(size_t i=0;i<weightCount;++i) {
        auto& out=residentGroupOutputs_[i];
        if(!DispatchGemvQ4KBatch(
                weights[i].data,weights[i].bytes,
                residentBatchInput_,out,
                weights[i].rows,cols,batch))
            return abort();
        const size_t bytes=(size_t)batch*weights[i].rows*sizeof(float);
        if(!recordCopy(
                fusedCmd_,out,*ds,bytes,0,(VkDeviceSize)byteOffset))
            return abort();
        byteOffset+=bytes;
    }
    if(!EndFusedLayer()) return false;
    std::memcpy(contiguousOutput,dm,totalBytes);
    return true;
}
bool VulkanCompute::AppendSpecKvFromDevice(
    uint32_t layer,uint32_t start,uint32_t count,
    DeviceBuf& kTokenMajor,DeviceBuf& vTokenMajor)
{
    if(layer>=specKMirror_.size()||!count||
       !kTokenMajor||!vTokenMajor||
       start>specKvCapacity_||count>specKvCapacity_-start)
        return false;

    // Device source is token-major [token][kvHead][headDim].
    // Mirror is head-major [kvHead][capacity][headDim].
    // Use small device copies per head/token; no host materialization.
    VkCommandBuffer cmd{};
    VkQueryPool query{};
    if(!beginCommand(cmd,query,true)) return false;
    const VkDeviceSize hdBytes=(VkDeviceSize)specKvHeadDim_*sizeof(float);
    for(uint32_t t=0;t<count;++t) {
        for(uint32_t h=0;h<specKvHeads_;++h) {
            const VkDeviceSize src=
                ((VkDeviceSize)t*specKvHeads_+h)*hdBytes;
            const VkDeviceSize dst=
                ((VkDeviceSize)h*specKvCapacity_+start+t)*hdBytes;
            if(!recordCopy(
                    cmd,kTokenMajor,specKMirror_[layer],
                    hdBytes,src,dst)||
               !recordCopy(
                    cmd,vTokenMajor,specVMirror_[layer],
                    hdBytes,src,dst))
                return false;
        }
    }
    if(!endSubmitWait(
            cmd,query,GpuWorkKind::ModelTransfer,
            (uint64_t)count*specKvHeads_*hdBytes*2,
            workEpoch_,nullptr))
        return false;
    directSpecKvAppends_+=count;
    return true;
}

void VulkanCompute::ResetResidentFullOutput() {
    destroyBuffer(residentFullOutput_);
    residentFullOutput_={};
    residentFullOutputRows_=residentFullOutputBatch_=0;
}

bool VulkanCompute::ImportHostRowsIntoFullOutput(
    const float* rows,uint32_t rowCount,uint32_t rowBegin,
    uint32_t fullRows,uint32_t batch)
{
    if(!rows||!rowCount||!fullRows||!batch||batch>4||
       rowBegin>fullRows||rowCount>fullRows-rowBegin||
       !EnsureResidentFullOutput(fullRows,batch))
        return false;
    const size_t slab=(size_t)rowCount*batch;
    DeviceBuf* staging=nullptr;
    void* mapped=nullptr;
    if(!ensureMappedStaging(
            true,slab*sizeof(float),staging,mapped))
        return false;
    std::memcpy(mapped,rows,slab*sizeof(float));
    VkCommandBuffer cmd{};
    VkQueryPool query{};
    if(!beginCommand(cmd,query,true)) return false;
    const VkDeviceSize rowBytes=(VkDeviceSize)rowCount*sizeof(float);
    for(uint32_t b=0;b<batch;++b) {
        const VkDeviceSize so=(VkDeviceSize)b*rowBytes;
        const VkDeviceSize doff=
            ((VkDeviceSize)b*fullRows+rowBegin)*sizeof(float);
        if(!recordCopy(
                cmd,*staging,residentFullOutput_,rowBytes,so,doff))
            return false;
    }
    if(!endSubmitWait(
            cmd,query,GpuWorkKind::ModelTransfer,
            slab*sizeof(float),workEpoch_,nullptr))
        return false;
    secondaryImportBytes_+=slab*sizeof(float);
    return true;
}
bool VulkanCompute::DownloadResidentFullOutput(
    float* dst,uint32_t rows,uint32_t batch)
{
    if(!dst||!residentFullOutput_||
       rows>residentFullOutputRows_||
       batch>residentFullOutputBatch_)
        return false;
    const size_t bytes=(size_t)rows*batch*sizeof(float);
    if(!downloadFromBuffer(residentFullOutput_,dst,bytes))
        return false;
    fullOutputBoundaryBytes_+=bytes;
    return true;
}
bool VulkanCompute::BeginSpecLayerGraph(uint64_t epoch) {
    if(specLayerGraphActive_||fused_) return false;
    SetWorkEpoch(epoch);
    if(!BeginFusedLayer()) return false;
    specLayerGraphActive_=true;
    return true;
}

bool VulkanCompute::EndSpecLayerGraph() {
    if(!specLayerGraphActive_) return false;
    const bool ok=EndFusedLayer();
    specLayerGraphActive_=false;
    if(ok) ++specLayerGraphSubmits_;
    return ok;
}
void VulkanCompute::ResetAsyncCmdRing() {
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    (void)resetAsyncCmdRing(false);
}

bool VulkanCompute::resetAsyncCmdRing(bool teardownAuthorized) {
    if ((!teardownAuthorized && OneShotBlocked()) ||
        !Submit::MayResetRing(asyncCmdRing_, teardownAuthorized)) return false;
    for(auto& s:asyncCmdRing_) {
        if(s.cmd&&commandPool_) vkFreeCommandBuffers(device_,commandPool_,1,&s.cmd);
        if(s.query) vkDestroyQueryPool(device_,s.query,nullptr);
        if(s.fence) vkDestroyFence(device_,s.fence,nullptr);
        s={};
    }
    asyncCmdRingHead_=0;
    return true;
}

bool VulkanCompute::EnsureAsyncCmdRing() {
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(OneShotBlocked()) return false;
    bool good=true;
    for(const auto& s:asyncCmdRing_)
        good=good&&s.cmd&&s.fence;
    if(good) return true;
    if(!resetAsyncCmdRing(false)) return false;
    for(auto& s:asyncCmdRing_) {
        VkCommandBufferAllocateInfo ai{};
        ai.sType=VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
        ai.commandPool=commandPool_;
        ai.level=VK_COMMAND_BUFFER_LEVEL_PRIMARY;
        ai.commandBufferCount=1;
        if(vkAllocateCommandBuffers(device_,&ai,&s.cmd)!=VK_SUCCESS)
            return false;
        VkFenceCreateInfo fi{};
        fi.sType=VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
        fi.flags=VK_FENCE_CREATE_SIGNALED_BIT;
        if(vkCreateFence(device_,&fi,nullptr,&s.fence)!=VK_SUCCESS)
            return false;
    }
    return true;
}
bool VulkanCompute::BeginQ4KResidentAsync(
    const GpuWeightView& weight,DeviceBuf& input,DeviceBuf& output,
    uint32_t batch,uint64_t epoch,Q4KAsyncTicket& t)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(OneShotBlocked() || t.active||!weight.valid()||weight.type!=12||!input||!output||
       !batch||batch>4||fused_)
        return false;
    DeviceBuf* wb=nullptr;
    if(!ensureWeightQuant(weight.type,weight.data,weight.bytes,wb))
        return false;

    Q4KBatchTile tile=SelectQ4KBatchTile(
        weight.data,weight.bytes,input,output,
        weight.rows,weight.cols,batch);
    VkPipeline pipe=tile==Q4KBatchTile::Eight
        ? qBatch8RowPipeline_:qBatch4RowPipeline_;
    VkPipelineLayout layout=tile==Q4KBatchTile::Eight
        ? qBatch8RowPipelineLayout_:qBatch4RowPipelineLayout_;
    if(!pipe||!layout) return false;

    if(!EnsureAsyncCmdRing()) return false;
    unsigned idx=0;
    if(!Submit::FindFreeRingSlot(asyncCmdRing_,asyncCmdRingHead_,idx)) return false;
    auto& slot=asyncCmdRing_[idx];
    if(vkResetCommandBuffer(slot.cmd,0)!=VK_SUCCESS) return false;
    t.cmd=slot.cmd;
    t.fence=slot.fence;
    ++asyncCmdRingReuses_;

    VkCommandBufferBeginInfo bi{};
    bi.sType=VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    bi.flags=VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    if(vkBeginCommandBuffer(t.cmd,&bi)!=VK_SUCCESS) {
        CancelQ4KAsync(t); return false;
    }
    VkDescriptorSet set=getQuantDescriptor(*wb,input,output);
    if(set==VK_NULL_HANDLE) {
        CancelQ4KAsync(t); return false;
    }
    vkCmdBindPipeline(t.cmd,VK_PIPELINE_BIND_POINT_COMPUTE,pipe);
    vkCmdBindDescriptorSets(
        t.cmd,VK_PIPELINE_BIND_POINT_COMPUTE,layout,
        0,1,&set,0,nullptr);
    QBatchPush p{};
    p.type=12;p.rows=weight.rows;p.cols=weight.cols;
    p.weightBytes=(uint32_t)weight.bytes;p.batch=batch;
    vkCmdPushConstants(
        t.cmd,layout,VK_SHADER_STAGE_COMPUTE_BIT,
        0,sizeof(p),&p);
    const uint32_t tileN=(uint32_t)tile;
    vkCmdDispatch(t.cmd,(weight.rows+tileN-1u)/tileN,1,1);
    recordComputeBarrier(t.cmd);
    if(vkEndCommandBuffer(t.cmd)!=VK_SUCCESS) {
        CancelQ4KAsync(t); return false;
    }
    VkSubmitInfo si{};
    si.sType=VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount=1;
    si.pCommandBuffers=&t.cmd;
    const auto now=std::chrono::steady_clock::now();
    std::unique_lock<std::recursive_mutex> globalLock;
    const bool globalSerial = GlobalGpuSerialEnabled();
    if (globalSerial) globalLock = std::unique_lock<std::recursive_mutex>(g_gpuSubmitGate);
    if(vkResetFences(device_,1,&slot.fence)!=VK_SUCCESS) {
        CancelQ4KAsync(t);
        return false;
    }
    slot.inFlight=true;
    if (gatedSubmit(queue_, &si, t.fence) != VK_SUCCESS) {
        cleanupBlocked_.store(true, std::memory_order_release);
        // Ring retains cmd/fence after an unresolved submit attempt.
        t={};
        return false;
    }
    t.inFlight_ = true;
    t.submitNs=(uint64_t)std::chrono::duration_cast<
        std::chrono::nanoseconds>(now.time_since_epoch()).count();
    t.weightBytes=weight.bytes;
    t.active=true;
    ++q4kAsyncSubmits_;
    ++queueSubmitCount_;
    SetWorkEpoch(epoch);
    return true;
}

bool VulkanCompute::WaitQ4KResidentAsync(
    Q4KAsyncTicket& t,uint64_t* gpuNs)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(OneShotBlocked() || !t.active) return false;
    const auto w0=std::chrono::steady_clock::now();
    if(vkWaitForFences(device_,1,&t.fence,VK_TRUE,UINT64_MAX)!=VK_SUCCESS)
        return false;
    const auto w1=std::chrono::steady_clock::now();
    q4kAsyncWaitNs_+=(uint64_t)std::chrono::duration_cast<
        std::chrono::nanoseconds>(w1-w0).count();
    t.completeNs=(uint64_t)std::chrono::duration_cast<
        std::chrono::nanoseconds>(w1.time_since_epoch()).count();
    if(gpuNs) *gpuNs=t.completeNs>t.submitNs
        ? t.completeNs-t.submitNs:0;
    if (t.inFlight_) {
        if (GlobalGpuSerialEnabled()) g_gpuInFlight.fetch_sub(1);
        t.inFlight_=false;
    }
    CancelQ4KAsync(t);
    return true;
}

void VulkanCompute::CancelQ4KAsync(Q4KAsyncTicket& t) {
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    // Cancellation cannot release the slot before a confirmed completion.
    // Failed waits leave the ticket and ring ownership intact.
    if (t.inFlight_) {
        if (!t.fence || !device_) return;
        const VkResult result = vkWaitForFences(device_,1,&t.fence,VK_TRUE,30000000000ULL);
        if (result != VK_SUCCESS) {
            (void)NoteVkResult(static_cast<int>(result), "cancel_q4k");
            cleanupBlocked_.store(true, std::memory_order_release);
            return;
        }
        if (GlobalGpuSerialEnabled()) g_gpuInFlight.fetch_sub(1);
        t.inFlight_=false;
    }
    // Ring owns cmd/fence. Locate and release logical in-flight state only.
    for(auto& s:asyncCmdRing_) {
        if(s.cmd==t.cmd&&s.fence==t.fence) {
            s.inFlight=false;
            break;
        }
    }
    if(t.query) vkDestroyQueryPool(device_,t.query,nullptr);
    t={};
}
bool VulkanCompute::SubmitQ4KThenDownloadTimeline(
    const GpuWeightView& weight,DeviceBuf& input,DeviceBuf& output,
    uint32_t batch,uint64_t epoch,TimelineTicket& ticket)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(OneShotBlocked() || ticket.active || ticket.inFlight_) return false;
    ticket={};
    if(!TimelineSemaphoreEnabled()||!weight.valid()||weight.type!=12||
       !input||!output||!batch||batch>4)
        return false;

    DeviceBuf* wb=nullptr;
    if(!ensureWeightQuant(weight.type,weight.data,weight.bytes,wb))
        return false;
    const Q4KBatchTile tile=SelectQ4KBatchTile(
        weight.data,weight.bytes,input,output,
        weight.rows,weight.cols,batch);
    VkPipeline pipe=tile==Q4KBatchTile::Eight
        ? qBatch8RowPipeline_:qBatch4RowPipeline_;
    VkPipelineLayout layout=tile==Q4KBatchTile::Eight
        ? qBatch8RowPipelineLayout_:qBatch4RowPipelineLayout_;
    if(!pipe||!layout) return false;

    // Compute command.
    VkCommandBuffer ccmd{};
    VkCommandBufferAllocateInfo cai{};
    cai.sType=VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    cai.commandPool=commandPool_;
    cai.level=VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    cai.commandBufferCount=1;
    if(vkAllocateCommandBuffers(device_,&cai,&ccmd)!=VK_SUCCESS) return false;
    VkCommandBufferBeginInfo bi{};
    bi.sType=VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    bi.flags=VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    if(vkBeginCommandBuffer(ccmd,&bi)!=VK_SUCCESS) return false;
    VkDescriptorSet set=getQuantDescriptor(*wb,input,output);
    if(set==VK_NULL_HANDLE) return false;
    vkCmdBindPipeline(ccmd,VK_PIPELINE_BIND_POINT_COMPUTE,pipe);
    vkCmdBindDescriptorSets(
        ccmd,VK_PIPELINE_BIND_POINT_COMPUTE,layout,0,1,&set,0,nullptr);
    QBatchPush p{};
    p.type=12;p.rows=weight.rows;p.cols=weight.cols;
    p.weightBytes=(uint32_t)weight.bytes;p.batch=batch;
    vkCmdPushConstants(
        ccmd,layout,VK_SHADER_STAGE_COMPUTE_BIT,0,sizeof(p),&p);
    const uint32_t tileN=(uint32_t)tile;
    vkCmdDispatch(ccmd,(weight.rows+tileN-1u)/tileN,1,1);
    recordComputeBarrier(ccmd);
    if(vkEndCommandBuffer(ccmd)!=VK_SUCCESS) return false;

    const size_t bytes=(size_t)batch*weight.rows*sizeof(float);
    if(!EnsureDownloadRing(bytes)) return false;
    unsigned slot=0;
    if(!Submit::FindFreeRingSlot(downloadRing_,downloadRingHead_,slot)) {
        vkFreeCommandBuffers(device_,commandPool_,1,&ccmd);
        return false;
    }
    auto& rs=downloadRing_[slot];
    if(vkResetFences(device_,1,&rs.fence)!=VK_SUCCESS) return false;
    if(vkResetCommandBuffer(rs.cmd,0)!=VK_SUCCESS) return false;
    if(vkBeginCommandBuffer(rs.cmd,&bi)!=VK_SUCCESS) return false;
    if(!recordCopy(rs.cmd,output,rs.staging,bytes)) return false;
    if(vkEndCommandBuffer(rs.cmd)!=VK_SUCCESS) return false;

    const uint64_t computeValue=NextTimelineValue();
    const uint64_t transferValue=NextTimelineValue();
    VkTimelineSemaphoreSubmitInfo ctsi{};
    ctsi.sType=VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO;
    ctsi.signalSemaphoreValueCount=1;
    ctsi.pSignalSemaphoreValues=&computeValue;
    VkSubmitInfo csi{};
    csi.sType=VK_STRUCTURE_TYPE_SUBMIT_INFO;
    csi.pNext=&ctsi;
    csi.commandBufferCount=1;csi.pCommandBuffers=&ccmd;
    csi.signalSemaphoreCount=1;csi.pSignalSemaphores=&timelineSemaphore_;
    std::unique_lock<std::recursive_mutex> globalLock;
    const bool globalSerial = GlobalGpuSerialEnabled();
    if (globalSerial) globalLock = std::unique_lock<std::recursive_mutex>(g_gpuSubmitGate);
    rs.inFlight=true;
    rs.bytes=0;
    if (gatedSubmit(queue_, &csi, VK_NULL_HANDLE) != VK_SUCCESS) {
        cleanupBlocked_.store(true, std::memory_order_release);
        return false;
    }
    ticket.inFlight_++;
    ++timelineSignals_;++queueSubmitCount_;

    VkPipelineStageFlags waitStage=VK_PIPELINE_STAGE_TRANSFER_BIT;
    VkTimelineSemaphoreSubmitInfo ttsi{};
    ttsi.sType=VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO;
    ttsi.waitSemaphoreValueCount=1;
    ttsi.pWaitSemaphoreValues=&computeValue;
    ttsi.signalSemaphoreValueCount=1;
    ttsi.pSignalSemaphoreValues=&transferValue;
    VkSubmitInfo tsi{};
    tsi.sType=VK_STRUCTURE_TYPE_SUBMIT_INFO;
    tsi.pNext=&ttsi;
    tsi.waitSemaphoreCount=1;tsi.pWaitSemaphores=&timelineSemaphore_;
    tsi.pWaitDstStageMask=&waitStage;
    tsi.commandBufferCount=1;tsi.pCommandBuffers=&rs.cmd;
    tsi.signalSemaphoreCount=1;tsi.pSignalSemaphores=&timelineSemaphore_;
    VkQueue tq=transferQueue_?transferQueue_:queue_;
    std::unique_lock<std::recursive_mutex> globalLock2;
    const bool globalSerial2 = GlobalGpuSerialEnabled();
    if (globalSerial2) globalLock2 = std::unique_lock<std::recursive_mutex>(g_gpuSubmitGate);
    if (gatedSubmit(tq, &tsi, rs.fence) != VK_SUCCESS) {
        cleanupBlocked_.store(true, std::memory_order_release);
        return false;
    }
    ticket.inFlight_++;
    ++timelineSignals_;++transferQueueSubmits_;++queueSubmitCount_;

    rs.bytes=bytes;rs.inFlight=true;
    ticket.computeDone=computeValue;
    ticket.transferDone=transferValue;
    ticket.ringSlot=slot;
    ticket.bytes=bytes;
    ticket.active=true;
    ++timelineComputeTransferChains_;
    SetWorkEpoch(epoch);
    return true;
}

bool VulkanCompute::WaitTimelineDownload(
    TimelineTicket& t,void* dst,size_t bytes)
{
    std::lock_guard<std::recursive_mutex> lock(apiMu_);
    if(OneShotBlocked() || !t.active||!dst||!bytes||bytes>t.bytes||t.ringSlot>=3) return false;
    if(!WaitTimelineValue(t.transferDone)) return false;
    auto& rs=downloadRing_[t.ringSlot];
    if (!rs.inFlight || !rs.fence ||
        vkWaitForFences(device_,1,&rs.fence,VK_TRUE,UINT64_MAX)!=VK_SUCCESS) return false;
    std::memcpy(dst,rs.mapped,bytes);
    if (t.inFlight_) {
        if (GlobalGpuSerialEnabled()) g_gpuInFlight.fetch_sub(t.inFlight_);
        t.inFlight_=0;
    }
    rs.inFlight=false;
    t={};
    return true;
}

bool VulkanCompute::RunSpecAcceptPrefix(
    const uint32_t* target,const uint32_t* proposal,
    uint32_t count,SpecAcceptResult& result)
{
    result={};
    if(!target||!proposal||!count||count>4||!specAcceptPipeline_)
        return false;
    if(!EnsureScratch(160,count)||!EnsureScratch(161,count)||
       !EnsureScratch(162,3)||!EnsureScratch(163,1))
        return false;
    auto& t=Scratch(160);auto& p=Scratch(161);
    auto& o=Scratch(162);auto& d=Scratch(163);
    if(!uploadToBuffer(t,target,count*sizeof(uint32_t))||
       !uploadToBuffer(p,proposal,count*sizeof(uint32_t)))
        return false;
    specAcceptInputUploadBytes_ +=
        (uint64_t)count*sizeof(uint32_t)*2ull;
    VkCommandBuffer cmd{};
    VkQueryPool query{};
    if(!beginCommand(cmd,query,true)) return false;
    VkDescriptorSet set=getOpsDescriptor(t,p,o,d);
    if(set==VK_NULL_HANDLE) return false;
    vkCmdBindPipeline(cmd,VK_PIPELINE_BIND_POINT_COMPUTE,specAcceptPipeline_);
    vkCmdBindDescriptorSets(
        cmd,VK_PIPELINE_BIND_POINT_COMPUTE,specAcceptPipelineLayout_,
        0,1,&set,0,nullptr);
    vkCmdPushConstants(
        cmd,specAcceptPipelineLayout_,VK_SHADER_STAGE_COMPUTE_BIT,
        0,sizeof(count),&count);
    vkCmdDispatch(cmd,1,1,1);
    recordComputeBarrier(cmd);
    if(!endSubmitWait(
            cmd,query,GpuWorkKind::ModelCompute,0,workEpoch_,nullptr))
        return false;
    uint32_t h[3]{};
    if(!downloadFromBuffer(o,h,3*sizeof(uint32_t))) return false;
    result.accepted=h[0];
    result.replacement=h[1];
    result.bonus=h[2];
    ++specAcceptGpuOps_;
    return true;
}

bool VulkanCompute::RunSpecAcceptPrefixResident(
    DeviceBuf& targetIds,DeviceBuf& proposalIds,
    uint32_t count,SpecAcceptResult& result)
{
    result={};
    if(!targetIds||!proposalIds||!count||count>4||!specAcceptPipeline_)
        return false;
    if(!EnsureScratch(162,3)||!EnsureScratch(163,1))
        return false;
    auto& o=Scratch(162);
    auto& d=Scratch(163);

    VkCommandBuffer cmd{};
    VkQueryPool query{};
    if(!beginCommand(cmd,query,true)) return false;
    VkDescriptorSet set=getOpsDescriptor(targetIds,proposalIds,o,d);
    if(set==VK_NULL_HANDLE) return false;
    vkCmdBindPipeline(
        cmd,VK_PIPELINE_BIND_POINT_COMPUTE,specAcceptPipeline_);
    vkCmdBindDescriptorSets(
        cmd,VK_PIPELINE_BIND_POINT_COMPUTE,specAcceptPipelineLayout_,
        0,1,&set,0,nullptr);
    vkCmdPushConstants(
        cmd,specAcceptPipelineLayout_,VK_SHADER_STAGE_COMPUTE_BIT,
        0,sizeof(count),&count);
    vkCmdDispatch(cmd,1,1,1);
    recordComputeBarrier(cmd);
    if(!endSubmitWait(
            cmd,query,GpuWorkKind::ModelCompute,0,workEpoch_,nullptr))
        return false;

    uint32_t h[3]{};
    if(!downloadFromBuffer(o,h,3*sizeof(uint32_t))) return false;
    result.accepted=h[0];
    result.replacement=h[1];
    result.bonus=h[2];
    ++specAcceptGpuOps_;
    ++specAcceptResidentOps_;
    return true;
}

void VulkanCompute::ResetVerifiedHidden() {
    destroyBuffer(verifiedHidden_);
    verifiedHidden_={};
    verifiedHiddenWidth_=0;
}

bool VulkanCompute::WaitTimelineValue(uint64_t value, uint64_t timeoutNs) {
    if(!TimelineSemaphoreEnabled()||!value) return false;
    VkSemaphoreWaitInfo wi{};
    wi.sType = VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO;
    wi.flags = 0;
    wi.semaphoreCount = 1;
    wi.pSemaphores = &timelineSemaphore_;
    wi.pValues = &value;
    const VkResult r = vkWaitSemaphores(device_, &wi, timeoutNs);
    if(r == VK_SUCCESS) {
        ++timelineWaits_;
        return true;
    }
    return false;
}

uint64_t VulkanCompute::TimelineSignaledValue() const {
    // P0-A: current signaled value of the timeline semaphore. Conservative:
    // returns 0 (treated as "not beyond any stamp" -> keep) if the timeline is
    // disabled or the query fails, so a retired buffer is never destroyed early.
    if (!TimelineSemaphoreEnabled()) return 0;
    uint64_t value = 0;
    if (vkGetSemaphoreCounterValue(device_, timelineSemaphore_, &value) != VK_SUCCESS)
        return 0;
    return value;
}

bool VulkanCompute::SubmitTimelineCommand(
    VkCommandBuffer cmd,VkQueue q,
    uint64_t waitValue,uint64_t signalValue,
    VkPipelineStageFlags waitStage)
{
    if(!TimelineSemaphoreEnabled()||cmd==VK_NULL_HANDLE||q==VK_NULL_HANDLE||
       !signalValue)
        return false;
    VkTimelineSemaphoreSubmitInfo ti{};
    ti.sType=VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO;
    if(waitValue) {
        ti.waitSemaphoreValueCount=1;
        ti.pWaitSemaphoreValues=&waitValue;
    }
    ti.signalSemaphoreValueCount=1;
    ti.pSignalSemaphoreValues=&signalValue;
    VkSubmitInfo si{};
    si.sType=VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.pNext=&ti;
    if(waitValue) {
        si.waitSemaphoreCount=1;
        si.pWaitSemaphores=&timelineSemaphore_;
        si.pWaitDstStageMask=&waitStage;
    }
    si.commandBufferCount=1;
    si.pCommandBuffers=&cmd;
    si.signalSemaphoreCount=1;
    si.pSignalSemaphores=&timelineSemaphore_;
    std::unique_lock<std::recursive_mutex> globalLock;
    const bool globalSerial = GlobalGpuSerialEnabled();
    if (globalSerial) globalLock = std::unique_lock<std::recursive_mutex>(g_gpuSubmitGate);
    if (gatedSubmit(q, &si, VK_NULL_HANDLE) != VK_SUCCESS)
        return false;
    ++timelineSignals_;
    ++queueSubmitCount_;
    ++layerTimelineChains_;
    return true;
}
static bool deep2BeginOneShot(
    VkDevice device,VkCommandPool pool,VkCommandBuffer& cmd)
{
    VkCommandBufferAllocateInfo ai{};
    ai.sType=VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    ai.commandPool=pool;
    ai.level=VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    ai.commandBufferCount=1;
    if(vkAllocateCommandBuffers(device,&ai,&cmd)!=VK_SUCCESS) return false;
    VkCommandBufferBeginInfo bi{};
    bi.sType=VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    bi.flags=VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    return vkBeginCommandBuffer(cmd,&bi)==VK_SUCCESS;
}

bool VulkanCompute::CaptureVerifiedHiddenTimeline(
    DeviceBuf& hiddenBatch,uint32_t tokenIndex,
    uint32_t hiddenWidth,uint32_t batch,
    uint64_t waitValue,HiddenCopyTicket& ticket)
{
    ticket={};
    if(!TimelineSemaphoreEnabled()||!hiddenBatch||!hiddenWidth||
       !batch||tokenIndex>=batch)
        return false;
    const size_t bytes=(size_t)hiddenWidth*sizeof(float);
    if(!verifiedHidden_||verifiedHiddenWidth_<hiddenWidth) {
        destroyBuffer(verifiedHidden_);
        if(!createBuffer(
                bytes,VK_BUFFER_USAGE_STORAGE_BUFFER_BIT|
                VK_BUFFER_USAGE_TRANSFER_SRC_BIT|
                VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,verifiedHidden_))
            return false;
        verifiedHiddenWidth_=hiddenWidth;
    }
    if(!deep2BeginOneShot(device_,commandPool_,ticket.cmd)) return false;
    const VkDeviceSize src=(VkDeviceSize)tokenIndex*bytes;
    if(!recordCopy(ticket.cmd,hiddenBatch,verifiedHidden_,bytes,src,0))
        return false;
    if(vkEndCommandBuffer(ticket.cmd)!=VK_SUCCESS) return false;
    ticket.signalValue=NextTimelineValue();
    if(!SubmitTimelineCommand(
            ticket.cmd,queue_,waitValue,ticket.signalValue,
            VK_PIPELINE_STAGE_TRANSFER_BIT))
        return false;
    ticket.inFlight_ = true;
    ticket.active=true;
    ++hiddenTimelineSubmits_;
    ++verifiedHiddenHandoffs_;
    return true;
}

bool VulkanCompute::RestoreVerifiedHiddenTimeline(
    uint32_t hiddenWidth,uint64_t waitValue,
    HiddenCopyTicket& ticket)
{
    ticket={};
    if(!TimelineSemaphoreEnabled()||!verifiedHidden_||
       hiddenWidth>verifiedHiddenWidth_||!SpecArena().hidden)
        return false;
    const size_t bytes=(size_t)hiddenWidth*sizeof(float);
    if(!deep2BeginOneShot(device_,commandPool_,ticket.cmd)) return false;
    if(!recordCopy(
            ticket.cmd,verifiedHidden_,SpecArena().hidden,bytes,0,0))
        return false;
    if(vkEndCommandBuffer(ticket.cmd)!=VK_SUCCESS) return false;
    ticket.signalValue=NextTimelineValue();
    if(!SubmitTimelineCommand(
            ticket.cmd,queue_,waitValue,ticket.signalValue,
            VK_PIPELINE_STAGE_TRANSFER_BIT))
        return false;
    ticket.inFlight_ = true;
    ticket.active=true;
    ++hiddenTimelineSubmits_;
    return true;
}

bool VulkanCompute::WaitHiddenCopy(HiddenCopyTicket& ticket) {
    if(!ticket.active) return true;
    const bool ok=WaitTimelineValue(ticket.signalValue);
    if (ok && ticket.inFlight_) {
        if (GlobalGpuSerialEnabled()) g_gpuInFlight.fetch_sub(1);
        ticket.inFlight_=false;
    }
    if(ticket.cmd&&commandPool_)
        vkFreeCommandBuffers(device_,commandPool_,1,&ticket.cmd);
    ticket={};
    return ok;
}

// ---------------------------------------------------------------------------
// RAWRXD_DEEP2_SPEC_FUSED_LMHEAD_001: global accessor for the primary
// Deep2::VulkanCompute instance. Used by the executor for fused LM-head
// batch dispatch. Mirrors the canonical VulkanCompute::Gpu() pattern.
VulkanCompute& GetDeep2VulkanCompute() {
    static std::unique_ptr<VulkanCompute> g_deep2_vk;
    static std::once_flag init_flag;
    std::call_once(init_flag, []() {
        g_deep2_vk = std::make_unique<VulkanCompute>(0);
        if (!g_deep2_vk->Initialize()) {
            std::cerr << "Failed to initialize Deep2::VulkanCompute for fused LM-head\n";
            g_deep2_vk.reset();
        }
    });
    if (!g_deep2_vk) {
        // Return a dummy reference that will fail gracefully - the executor
        // checks for null and falls back to serial path.
        static VulkanCompute dummy;
        return dummy;
    }
    return *g_deep2_vk;
}

// ============================================================================
// D10-B: Native REAPSELF entropy-decode pipeline (Deep2-owned, isolated).
// Dedicated 2-storage-buffer descriptor layout; no dependency on the unrelated
// global ::VulkanCompute class or the quant GEMV descriptor layout.
// ============================================================================
bool VulkanCompute::EnsureEntropyDecodePipeline() {
    if (entropyPipeline_ && entropyPipelineLayout_ && entropySetLayout_) return true;
    // Load the compiled SPIR-V (manual read; no global LoadSPIRVCode dependency).
    std::vector<uint32_t> code;
    std::vector<std::string> candidates;
#ifdef DEEP2_SHADER_DIR
    candidates.emplace_back(std::string(DEEP2_SHADER_DIR) + "\\deep2_entropy_decode.spv");
#endif
    candidates.emplace_back("src/deep2/shaders/deep2_entropy_decode.spv");
    // Never search a developer-specific drive: stale local SPIR-V can carry
    // an obsolete descriptor ABI while the host expects a completion word.
    std::string selected;
    for (const auto& c : candidates) {
        std::ifstream probe(c, std::ios::binary | std::ios::ate);
        if (!probe.good()) continue;
        const std::streamoff sz = probe.tellg();
        if (sz <= 0 || (sz % 4) != 0) continue;
        probe.seekg(0);
        code.resize(static_cast<size_t>(sz / 4));
        probe.read(reinterpret_cast<char*>(code.data()), sz);
        if (probe.good() && !code.empty()) { selected = c; break; }
    }
    if (selected.empty()) return false;
    VkShaderModuleCreateInfo sm{};
    sm.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
    sm.codeSize = code.size() * sizeof(uint32_t);
    sm.pCode = code.data();
    VkShaderModule mod = VK_NULL_HANDLE;
    if (vkCreateShaderModule(device_, &sm, nullptr, &mod) != VK_SUCCESS) return false;
    // Three descriptors: encoded words, decoded words, and explicit completion status.
    VkDescriptorSetLayoutBinding b[3]{};
    b[0].binding = 0; b[0].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
    b[0].descriptorCount = 1; b[0].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    b[1].binding = 1; b[1].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
    b[1].descriptorCount = 1; b[1].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    b[2].binding = 2; b[2].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
    b[2].descriptorCount = 1; b[2].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    VkDescriptorSetLayoutCreateInfo dl{};
    dl.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    dl.bindingCount = 3; dl.pBindings = b;
    if (vkCreateDescriptorSetLayout(device_, &dl, nullptr, &entropySetLayout_) != VK_SUCCESS) {
        vkDestroyShaderModule(device_, mod, nullptr);
        return false;
    }
    VkPushConstantRange pc{};
    pc.stageFlags = VK_SHADER_STAGE_COMPUTE_BIT; pc.offset = 0; pc.size = 12;
    VkPipelineLayoutCreateInfo pl{};
    pl.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
    pl.setLayoutCount = 1; pl.pSetLayouts = &entropySetLayout_;
    pl.pushConstantRangeCount = 1; pl.pPushConstantRanges = &pc;
    if (vkCreatePipelineLayout(device_, &pl, nullptr, &entropyPipelineLayout_) != VK_SUCCESS) {
        vkDestroyDescriptorSetLayout(device_, entropySetLayout_, nullptr); entropySetLayout_ = VK_NULL_HANDLE;
        vkDestroyShaderModule(device_, mod, nullptr);
        return false;
    }
    VkComputePipelineCreateInfo cp{};
    cp.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
    cp.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    cp.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT; cp.stage.module = mod; cp.stage.pName = "main";
    cp.layout = entropyPipelineLayout_;
    if (vkCreateComputePipelines(device_, VK_NULL_HANDLE, 1, &cp, nullptr, &entropyPipeline_) != VK_SUCCESS) {
        vkDestroyShaderModule(device_, mod, nullptr);
        DestroyEntropyDecodePipeline();
        return false;
    }
    vkDestroyShaderModule(device_, mod, nullptr);
    return true;
}

void VulkanCompute::DestroyEntropyDecodePipeline() noexcept {
    // D10-G: release the independent entropy dispatch contexts (pools + buffers)
    // before the pipeline objects, so a device reset/rebuild starts clean.
    {
        std::lock_guard<std::mutex> lk(entropyCtxMu_);
        for (auto& c : entropyContexts_) {
            if (device_) {
                if (c.fence) { vkDestroyFence(device_, c.fence, nullptr); c.fence = VK_NULL_HANDLE; }
                if (c.fence) { vkDestroyFence(device_, c.fence, nullptr); c.fence = VK_NULL_HANDLE; }
                if (c.descPool) { vkDestroyDescriptorPool(device_, c.descPool, nullptr); c.descPool = VK_NULL_HANDLE; }
                if (c.cmdPool) { vkDestroyCommandPool(device_, c.cmdPool, nullptr); c.cmdPool = VK_NULL_HANDLE; }
            }
            destroyBuffer(c.enc);
            destroyBuffer(c.dec);
            destroyBuffer(c.status);
            c.encWords = c.decWords = 0;
        }
        entropyContexts_.clear();
        entropyBudget_.outstandingBytes = 0;
        entropyContextsReady_ = false;
        entropyCtxCv_.notify_all();
    }
    if (entropyPipeline_) { vkDestroyPipeline(device_, entropyPipeline_, nullptr); entropyPipeline_ = VK_NULL_HANDLE; }
    if (entropyPipelineLayout_) { vkDestroyPipelineLayout(device_, entropyPipelineLayout_, nullptr); entropyPipelineLayout_ = VK_NULL_HANDLE; }
    if (entropySetLayout_) { vkDestroyDescriptorSetLayout(device_, entropySetLayout_, nullptr); entropySetLayout_ = VK_NULL_HANDLE; }
}

// ============================================================================
// D10-Batch: Batched REAPSELF entropy-decode pipeline for parallel independent blocks.
// Uses a block descriptor table to process multiple blocks in a single dispatch.
// GPU timestamp queries enable shader execution profiling (R11).
// ============================================================================
bool VulkanCompute::EnsureEntropyBatchDecodePipeline() {
    if (entropyBatchPipeline_ && entropyBatchPipelineLayout_ && entropyBatchSetLayout_ && entropyTimestampPool_) return true;
    // Load the compiled SPIR-V for the batched shader.
    std::vector<uint32_t> code;
    std::vector<std::string> candidates;
#ifdef DEEP2_SHADER_DIR
    candidates.emplace_back(std::string(DEEP2_SHADER_DIR) + "\\deep2_entropy_decode_batch.spv");
#endif
    candidates.emplace_back("src/deep2/shaders/deep2_entropy_decode_batch.spv");
    std::string selected;
    for (const auto& c : candidates) {
        std::ifstream probe(c, std::ios::binary | std::ios::ate);
        if (!probe.good()) continue;
        const std::streamoff sz = probe.tellg();
        if (sz <= 0 || (sz % 4) != 0) continue;
        probe.seekg(0);
        code.resize(static_cast<size_t>(sz / 4));
        probe.read(reinterpret_cast<char*>(code.data()), sz);
        if (probe.good() && !code.empty()) { selected = c; break; }
    }
    if (selected.empty()) return false;
    VkShaderModuleCreateInfo sm{};
    sm.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
    sm.codeSize = code.size() * sizeof(uint32_t);
    sm.pCode = code.data();
    VkShaderModule mod = VK_NULL_HANDLE;
    if (vkCreateShaderModule(device_, &sm, nullptr, &mod) != VK_SUCCESS) return false;
    // Four descriptors: encoded words, decoded words, status array, block descriptor table.
    VkDescriptorSetLayoutBinding b[4]{};
    b[0].binding = 0; b[0].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
    b[0].descriptorCount = 1; b[0].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    b[1].binding = 1; b[1].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
    b[1].descriptorCount = 1; b[1].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    b[2].binding = 2; b[2].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
    b[2].descriptorCount = 1; b[2].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    b[3].binding = 3; b[3].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
    b[3].descriptorCount = 1; b[3].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    VkDescriptorSetLayoutCreateInfo dl{};
    dl.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    dl.bindingCount = 4; dl.pBindings = b;
    if (vkCreateDescriptorSetLayout(device_, &dl, nullptr, &entropyBatchSetLayout_) != VK_SUCCESS) {
        vkDestroyShaderModule(device_, mod, nullptr);
        return false;
    }
    VkPushConstantRange pc{};
    pc.stageFlags = VK_SHADER_STAGE_COMPUTE_BIT; pc.offset = 0; pc.size = 16;
    VkPipelineLayoutCreateInfo pl{};
    pl.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
    pl.setLayoutCount = 1; pl.pSetLayouts = &entropyBatchSetLayout_;
    pl.pushConstantRangeCount = 1; pl.pPushConstantRanges = &pc;
    if (vkCreatePipelineLayout(device_, &pl, nullptr, &entropyBatchPipelineLayout_) != VK_SUCCESS) {
        vkDestroyDescriptorSetLayout(device_, entropyBatchSetLayout_, nullptr); entropyBatchSetLayout_ = VK_NULL_HANDLE;
        vkDestroyShaderModule(device_, mod, nullptr);
        return false;
    }
    VkComputePipelineCreateInfo cp{};
    cp.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
    cp.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    cp.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT; cp.stage.module = mod; cp.stage.pName = "main";
    cp.layout = entropyBatchPipelineLayout_;
    if (vkCreateComputePipelines(device_, VK_NULL_HANDLE, 1, &cp, nullptr, &entropyBatchPipeline_) != VK_SUCCESS) {
        vkDestroyShaderModule(device_, mod, nullptr);
        DestroyEntropyBatchDecodePipeline();
        return false;
    }
    vkDestroyShaderModule(device_, mod, nullptr);
    // Create timestamp query pool for GPU profiling (2 queries per block: start + end).
    // Max 1024 blocks per dispatch (sufficient for 638 blocks).
    VkQueryPoolCreateInfo qp{};
    qp.sType = VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO;
    qp.queryType = VK_QUERY_TYPE_TIMESTAMP;
    qp.queryCount = 2048; // 2 per block * 1024 max blocks
    qp.pipelineStatistics = 0;
    if (vkCreateQueryPool(device_, &qp, nullptr, &entropyTimestampPool_) != VK_SUCCESS) {
        DestroyEntropyBatchDecodePipeline();
        return false;
    }
    entropyTimestampQueryCount_ = 2048;
    return true;
}

void VulkanCompute::DestroyEntropyBatchDecodePipeline() noexcept {
    if (entropyTimestampPool_) { vkDestroyQueryPool(device_, entropyTimestampPool_, nullptr); entropyTimestampPool_ = VK_NULL_HANDLE; }
    if (entropyBatchPipeline_) { vkDestroyPipeline(device_, entropyBatchPipeline_, nullptr); entropyBatchPipeline_ = VK_NULL_HANDLE; }
    if (entropyBatchPipelineLayout_) { vkDestroyPipelineLayout(device_, entropyBatchPipelineLayout_, nullptr); entropyBatchPipelineLayout_ = VK_NULL_HANDLE; }
    if (entropyBatchSetLayout_) { vkDestroyDescriptorSetLayout(device_, entropyBatchSetLayout_, nullptr); entropyBatchSetLayout_ = VK_NULL_HANDLE; }
    entropyTimestampQueryCount_ = 0;
}

bool VulkanCompute::EnsureEntropyContextsLocked() {
    if (entropyContextsReady_) return true;
    if (!device_ || !initialized_) return false;
    const uint32_t qfam = queueFamily_;
    while (entropyContexts_.size() < entropyContextTarget_) {
        EntropyContext ctx;
        VkCommandPoolCreateInfo pci{};
        pci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
        pci.queueFamilyIndex = qfam;
        pci.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
        if (vkCreateCommandPool(device_, &pci, nullptr, &ctx.cmdPool) != VK_SUCCESS)
            return false;
        VkDescriptorPoolSize ps{};
        ps.type = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        ps.descriptorCount = 24;   // 8 sets x 3 storage-buffer bindings
        VkDescriptorPoolCreateInfo dpci{};
        dpci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO;
        dpci.flags = VK_DESCRIPTOR_POOL_CREATE_FREE_DESCRIPTOR_SET_BIT;
        dpci.maxSets = 8;
        dpci.poolSizeCount = 1;
        dpci.pPoolSizes = &ps;
        if (vkCreateDescriptorPool(device_, &dpci, nullptr, &ctx.descPool) != VK_SUCCESS) {
            vkDestroyCommandPool(device_, ctx.cmdPool, nullptr);
            ctx.cmdPool = VK_NULL_HANDLE;
            return false;
        }
        entropyContexts_.push_back(std::move(ctx));
    }
    entropyContextsReady_ = true;
    return true;
}

int VulkanCompute::AcquireEntropyContext() {
    std::unique_lock<std::mutex> lk(entropyCtxMu_);
    if (cleanupBlocked_.load(std::memory_order_acquire) || !EnsureEntropyContextsLocked()) return -1;
    // Reclaim only abandoned/cancelled submissions, never a live ticket.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    for (;;) {
        if (cleanupBlocked_.load(std::memory_order_acquire)) return -1;
        if (DeviceIsLost()) {
            // Device is quarantined: wake all waiters with terminal error.
            entropyCtxCv_.notify_all();
            return -1;
        }
        for (auto& c : entropyContexts_) {
            if (!c.busy || !c.inFlight || !c.cancelled || !c.fence) continue;
            if (vkGetFenceStatus(device_, c.fence) != VK_SUCCESS) continue;
            vkDestroyFence(device_, c.fence, nullptr);
            if (c.cmd) vkFreeCommandBuffers(device_, c.cmdPool, 1, &c.cmd);
            c.fence = VK_NULL_HANDLE;
            c.cmd = VK_NULL_HANDLE;
            vkResetDescriptorPool(device_, c.descPool, 0);
            entropyBudget_.outstandingBytes -=
                std::min(entropyBudget_.outstandingBytes, c.decBytes);
            c.decBytes = 0;
            c.inFlight = false;
            c.cancelled = false;
            c.generation = 0;
            c.busy = false;
        }

        // Reclamation pass: reclaim any context whose fence has signaled
        // (VK_SUCCESS or VK_NULL_HANDLE). This recovers contexts stranded by
        // CompleteEntropyTicketToLease timeouts and successful completions alike,
        // without prematurely touching GPU-owned resources.
        for (auto& c : entropyContexts_) {
            if (!c.fence) continue;
            VkResult fence_status = vkGetFenceStatus(device_, c.fence);
            if (fence_status == VK_SUCCESS) {
                // Fence confirmed complete - safe to reclaim
                vkDestroyFence(device_, c.fence, nullptr);
                if (c.cmd) { vkFreeCommandBuffers(device_, c.cmdPool, 1, &c.cmd); c.cmd = VK_NULL_HANDLE; }
                c.fence = VK_NULL_HANDLE;
                c.cmd = VK_NULL_HANDLE;
                vkResetDescriptorPool(device_, c.descPool, 0);
                entropyBudget_.outstandingBytes -=
                    std::min(entropyBudget_.outstandingBytes, c.decBytes);
                c.decBytes = 0;
                c.inFlight = false;
                c.cancelled = false;
                c.generation = 0;
                c.busy = false;
            }
        }

        bool available = false;
        for (const auto& c : entropyContexts_) if (!c.busy) { available = true; break; }
        if (available) break;
        if (std::chrono::steady_clock::now() >= deadline) {
            entropyContextWaitTimeouts_.fetch_add(1, std::memory_order_relaxed);
            return -1;
        }
        entropyCtxCv_.wait_until(lk, std::min(deadline,
            std::chrono::steady_clock::now() + std::chrono::milliseconds(10)));
    }
    for (size_t i = 0; i < entropyContexts_.size(); ++i) {
        if (!entropyContexts_[i].busy && i <= 0x7FFFFFFFu) {
            entropyContexts_[i].busy = true;
            entropyContextAcquired_.fetch_add(1, std::memory_order_relaxed);
            return static_cast<int>(i);
        }
    }
    return -1;
}

void VulkanCompute::ReleaseEntropyContext(int idx) {
    std::lock_guard<std::mutex> lk(entropyCtxMu_);
    if (idx >= 0 && static_cast<size_t>(idx) < entropyContexts_.size()) {
        entropyContexts_[idx].generation = 0;
        entropyContexts_[idx].busy = false;
        entropyContextReleased_.fetch_add(1, std::memory_order_relaxed);
        entropyCtxCv_.notify_one();
    }
}

// G04: asynchronous entropy submission. Records and submits the dispatch against
// an exclusively leased context and returns a completion ticket (the context
// index). The context stays busy/inFlight until CompleteEntropyTicket or
// CancelEntropyTicket reclaims it. No host readback happens here.
int VulkanCompute::SubmitEntropyAsync(const uint8_t* enc, size_t encBytes,
                                      size_t decBytes) {
    if (DeviceIsLost()) {
        if (GpuLost::OptInEnabled()) {
            (void)RecoverDeviceIfOptIn();
        }
        if (DeviceIsLost()) {
            gpuEntropyDeviceLoss_.fetch_add(1, std::memory_order_relaxed);
            gpuEntropyRejected_.fetch_add(1, std::memory_order_relaxed);
            return -1;
        }
    }
    if (!enc || encBytes == 0 || decBytes == 0 ||
        encBytes > UINT32_MAX || decBytes > UINT32_MAX ||
        encBytes > SIZE_MAX-3 || decBytes > SIZE_MAX-3) return -1;
    std::vector<float> paddedEnc;
    try { paddedEnc.resize((encBytes+3)/4, 0.0f); }
    catch (...) { return -1; }
    std::memcpy(paddedEnc.data(), enc, encBytes);
    const bool trace = std::getenv("RAWRXD_PKG_TRACE") != nullptr;
    auto stage = [&](const char* name, int rc) {
        if (trace) {
            std::fprintf(stderr, "[PKG_ENTROPY] backend=%p stage=%s enc=%zu dec=%zu rc=%d\n",
                         static_cast<void*>(this), name, encBytes, decBytes, rc);
            std::fflush(stderr);
        }
    };
    stage("pipeline_begin", 0);
    if (!EnsureEntropyDecodePipeline()) { stage("pipeline_fail", -1); gpuEntropyRejected_.fetch_add(1, std::memory_order_relaxed); return -1; }
    stage("admission_begin", 0);
    const int ctxIdx = AcquireEntropyContext();
    stage("admission_end", ctxIdx);
    if (ctxIdx < 0) { gpuEntropyRejected_.fetch_add(1, std::memory_order_relaxed); return -1; }
    EntropyContext& ctx = entropyContexts_[static_cast<size_t>(ctxIdx)];
    // Opaque positive ticket: use the entire signed ABI for process-wide identity.
    // Resolve the owning context under entropyCtxMu_, not by packed index.
    static std::atomic<uint32_t> nextGeneration{1};
    const int generation = RawrXD::EntropyIdentity::Reserve(nextGeneration);
    if (generation < 0) {
        ReleaseEntropyContext(ctxIdx);
        gpuEntropyRejected_.fetch_add(1, std::memory_order_relaxed);
        return -1;
    }
    const size_t encWords = (encBytes + 3) / 4;
    const size_t decWords = (decBytes + 3) / 4;
    if (ctx.encWords < encWords) {
        DeviceBuf nb{};
        if (!createBuffer(encWords * 4,
                          VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
                          VK_BUFFER_USAGE_TRANSFER_DST_BIT, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, nb)) {
            ReleaseEntropyContext(ctxIdx); return -1;
        }
        destroyBuffer(ctx.enc); ctx.enc = nb; ctx.encWords = encWords;
    }
    if (ctx.decWords < decWords) {
        DeviceBuf nb{};
        if (!createBuffer(decWords * 4,
                          VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
                          VK_BUFFER_USAGE_TRANSFER_DST_BIT, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, nb)) {
            ReleaseEntropyContext(ctxIdx); return -1;
        }
        destroyBuffer(ctx.dec); ctx.dec = nb; ctx.decWords = decWords;
    }
    // Every leased context owns a fresh completion word. A completed fence alone
    // does not imply that the shader decoded a complete, valid range stream.
    if (ctx.status.size < sizeof(uint32_t)) {
        DeviceBuf nb{};
        if (!createBuffer(sizeof(uint32_t),
                          VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
                          VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                          VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, nb)) {
            ReleaseEntropyContext(ctxIdx); return -1;
        }
        destroyBuffer(ctx.status); ctx.status = nb;
    }
    const float pendingStatus = 0.0f; // zero bit-pattern is status=INCOMPLETE
    if (!UploadVector(ctx.status, &pendingStatus, 1)) {
        ReleaseEntropyContext(ctxIdx); return -1;
    }
    stage("upload_begin", ctxIdx);
    if (!UploadVector(ctx.enc, paddedEnc.data(), encWords)) {
        stage("upload_fail", -1);
        ReleaseEntropyContext(ctxIdx); return -1;
    }
    stage("upload_end", ctxIdx);
    VkDescriptorSet set = VK_NULL_HANDLE;
    VkDescriptorSetAllocateInfo ai{};
    ai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    ai.descriptorPool = ctx.descPool;
    ai.descriptorSetCount = 1;
    ai.pSetLayouts = &entropySetLayout_;
    if (vkAllocateDescriptorSets(device_, &ai, &set) != VK_SUCCESS) {
        vkResetDescriptorPool(device_, ctx.descPool, 0);
        ReleaseEntropyContext(ctxIdx); return -1;
    }
    VkDescriptorBufferInfo bi[3]{};
    bi[0].buffer = ctx.enc.buffer; bi[0].offset = 0; bi[0].range = ctx.enc.size;
    bi[1].buffer = ctx.dec.buffer; bi[1].offset = 0; bi[1].range = ctx.dec.size;
    bi[2].buffer = ctx.status.buffer; bi[2].offset = 0; bi[2].range = sizeof(uint32_t);
    VkWriteDescriptorSet w[3]{};
    w[0].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET; w[0].dstSet = set; w[0].dstBinding = 0;
    w[0].descriptorCount = 1; w[0].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; w[0].pBufferInfo = &bi[0];
    w[1].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET; w[1].dstSet = set; w[1].dstBinding = 1;
    w[1].descriptorCount = 1; w[1].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; w[1].pBufferInfo = &bi[1];
    w[2].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET; w[2].dstSet = set; w[2].dstBinding = 2;
    w[2].descriptorCount = 1; w[2].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; w[2].pBufferInfo = &bi[2];
    vkUpdateDescriptorSets(device_, 3, w, 0, nullptr);

    VkCommandBuffer cmd = VK_NULL_HANDLE;
    VkCommandBufferAllocateInfo cai{};
    cai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    cai.commandPool = ctx.cmdPool;
    cai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    cai.commandBufferCount = 1;
    if (vkAllocateCommandBuffers(device_, &cai, &cmd) != VK_SUCCESS) {
        vkResetDescriptorPool(device_, ctx.descPool, 0); ReleaseEntropyContext(ctxIdx); return -1;
    }
    VkCommandBufferBeginInfo bi2{};
    bi2.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    bi2.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    if (vkBeginCommandBuffer(cmd, &bi2) != VK_SUCCESS) {
        vkFreeCommandBuffers(device_, ctx.cmdPool, 1, &cmd);
        vkResetDescriptorPool(device_, ctx.descPool, 0); ReleaseEntropyContext(ctxIdx); return -1;
    }
    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, entropyPipeline_);
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, entropyPipelineLayout_, 0, 1, &set, 0, nullptr);
    struct { uint32_t encBytes; uint32_t decBytes; uint32_t payloadWordBase; } p{
        static_cast<uint32_t>(encBytes), static_cast<uint32_t>(decBytes), 0u };
    vkCmdPushConstants(cmd, entropyPipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(p), &p);
    vkCmdDispatch(cmd, 1, 1, 1);
    recordComputeBarrier(cmd);
    if (vkEndCommandBuffer(cmd) != VK_SUCCESS) {
        vkFreeCommandBuffers(device_, ctx.cmdPool, 1, &cmd);
        vkResetDescriptorPool(device_, ctx.descPool, 0); ReleaseEntropyContext(ctxIdx); return -1;
    }
    VkFence fence = VK_NULL_HANDLE;
    VkFenceCreateInfo fi{};
    fi.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
    if (vkCreateFence(device_, &fi, nullptr, &fence) != VK_SUCCESS) {
        vkFreeCommandBuffers(device_, ctx.cmdPool, 1, &cmd);
        vkResetDescriptorPool(device_, ctx.descPool, 0); ReleaseEntropyContext(ctxIdx); return -1;
    }
    VkSubmitInfo si{};
    si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount = 1;
    si.pCommandBuffers = &cmd;
    VkResult submit;
    {
        stage("submit_gate_begin", ctxIdx);
        std::unique_lock<std::recursive_mutex> gate(g_gpuSubmitGate);
        stage("queue_submit_begin", ctxIdx);
        submit = vkQueueSubmit(queue_, 1, &si, fence);
    }
    stage("queue_submit_end", static_cast<int>(submit));
    if (submit != VK_SUCCESS) {
        // Record device loss and attempt opt-in recovery before giving up.
        NoteVkResult(static_cast<int>(submit), "submit");
        if (submit == static_cast<VkResult>(VK_ERROR_DEVICE_LOST)) {
            gpuEntropyDeviceLoss_.fetch_add(1, std::memory_order_relaxed);
        }
        vkDestroyFence(device_, fence, nullptr);
        vkFreeCommandBuffers(device_, ctx.cmdPool, 1, &cmd);
        vkResetDescriptorPool(device_, ctx.descPool, 0); ReleaseEntropyContext(ctxIdx); return -1;
    }
    // Step 2: Increment GPU entropy dispatch counter on successful submission
    gpuEntropyDispatches_.fetch_add(1, std::memory_order_relaxed);
    gpuEntropySubmitted_.fetch_add(1, std::memory_order_relaxed);
    std::lock_guard<std::mutex> lk(entropyCtxMu_);
    ctx.cmd = cmd;
    ctx.fence = fence;
    ctx.decBytes = decBytes;
    ctx.encBytes = encBytes;
    ctx.inFlight = true;
    ctx.cancelled = false;
    ctx.generation = generation;
    entropyBudget_.outstandingBytes += decBytes;
    return static_cast<int>(generation); // opaque process-wide handle
}

// R12: Batched parallel-block entropy decode submission.
// Single vkCmdDispatch(cmd, numBlocks, 1, 1) across all independent blocks.
// Records GPU timestamps (R11) around the dispatch for profiling.
VulkanCompute::BatchDecodeTimingResult VulkanCompute::SubmitEntropyBatchAsync(
    VkBuffer srcBitstreamBuf, VkDeviceSize srcBitstreamBytes,
    VkBuffer dstOutputBuf, VkDeviceSize dstOutputBytes,
    VkBuffer statusBuf, VkDeviceSize statusBytes,
    const std::vector<EntropyBlockDescGPU>& blockDescs)
{
    BatchDecodeTimingResult res{};
    const uint32_t numBlocks = static_cast<uint32_t>(blockDescs.size());
    if (numBlocks == 0) return res;

    if (!EnsureEntropyBatchDecodePipeline()) {
        fprintf(stderr, "[ENT_BATCH] FAIL: EnsureEntropyBatchDecodePipeline\n");
        return res;
    }

    // 1. Create host-visible coherent staging buffer for block descriptors
    DeviceBuf descBuf{};
    const VkDeviceSize descBytes = sizeof(EntropyBlockDescGPU) * numBlocks;
    if (!createBuffer(descBytes,
                      VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
                      VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
                      descBuf)) {
        fprintf(stderr, "[ENT_BATCH] FAIL: createBuffer descBytes=%zu\n", (size_t)descBytes);
        return res;
    }

    // Map and copy block descriptors
    void* mapped = nullptr;
    if (vkMapMemory(device_, descBuf.memory, 0, descBytes, 0, &mapped) != VK_SUCCESS) {
        destroyBuffer(descBuf);
        return res;
    }
    std::memcpy(mapped, blockDescs.data(), static_cast<size_t>(descBytes));
    vkUnmapMemory(device_, descBuf.memory);

    // 2. Allocate descriptor set for batch pipeline (4 storage buffer bindings)
    VkDescriptorSet descSet = VK_NULL_HANDLE;
    VkDescriptorSetAllocateInfo allocInfo{};
    allocInfo.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    allocInfo.descriptorPool = descriptorPool_;
    allocInfo.descriptorSetCount = 1;
    allocInfo.pSetLayouts = &entropyBatchSetLayout_;
    if (vkAllocateDescriptorSets(device_, &allocInfo, &descSet) != VK_SUCCESS) {
        destroyBuffer(descBuf);
        return res;
    }

    VkDescriptorBufferInfo bufInfos[4] = {
        { srcBitstreamBuf, 0, srcBitstreamBytes },   // binding 0: compressed input
        { dstOutputBuf,    0, dstOutputBytes },      // binding 1: decoded output
        { statusBuf,       0, statusBytes },         // binding 2: per-block status
        { descBuf.buffer,  0, descBytes }            // binding 3: block descriptors
    };

    VkWriteDescriptorSet writes[4]{};
    for (uint32_t i = 0; i < 4; ++i) {
        writes[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
        writes[i].dstSet = descSet;
        writes[i].dstBinding = i;
        writes[i].descriptorCount = 1;
        writes[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        writes[i].pBufferInfo = &bufInfos[i];
    }
    vkUpdateDescriptorSets(device_, 4, writes, 0, nullptr);

    // 3. Allocate one-time command buffer
    VkCommandBuffer cmd = VK_NULL_HANDLE;
    VkCommandBufferAllocateInfo cai{};
    cai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    cai.commandPool = commandPool_;
    cai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    cai.commandBufferCount = 1;
    if (vkAllocateCommandBuffers(device_, &cai, &cmd) != VK_SUCCESS) {
        vkFreeDescriptorSets(device_, descriptorPool_, 1, &descSet);
        destroyBuffer(descBuf);
        return res;
    }

    // 4. Record command buffer with R11 GPU timestamps and R12 batched dispatch
    VkCommandBufferBeginInfo cbbi{};
    cbbi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    cbbi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    if (vkBeginCommandBuffer(cmd, &cbbi) != VK_SUCCESS) {
        vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
        vkFreeDescriptorSets(device_, descriptorPool_, 1, &descSet);
        destroyBuffer(descBuf);
        return res;
    }

    // Query indices for this batch (slot 0 = first batch)
    const uint32_t qStart = 0;
    const uint32_t qEnd = 1;

    vkCmdResetQueryPool(cmd, entropyTimestampPool_, qStart, 2);

    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, entropyBatchPipeline_);
    vkCmdBindDescriptorSets(
        cmd, VK_PIPELINE_BIND_POINT_COMPUTE, entropyBatchPipelineLayout_,
        0, 1, &descSet, 0, nullptr);

    vkCmdPushConstants(
        cmd, entropyBatchPipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT,
        0, sizeof(uint32_t), &numBlocks);

    // R11: Start timestamp immediately before dispatch
    vkCmdWriteTimestamp(cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, entropyTimestampPool_, qStart);

    // R12: Single parallel dispatch - one workgroup per independent block
    vkCmdDispatch(cmd, numBlocks, 1, 1);

    // Memory barrier: ensure shader writes visible to host readback
    VkMemoryBarrier barrier{};
    barrier.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER;
    barrier.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT;
    barrier.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
    vkCmdPipelineBarrier(
        cmd,
        VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
        VK_PIPELINE_STAGE_HOST_BIT,
        0, 1, &barrier, 0, nullptr, 0, nullptr);

    // R11: End timestamp after compute completion
    vkCmdWriteTimestamp(cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, entropyTimestampPool_, qEnd);

    if (vkEndCommandBuffer(cmd) != VK_SUCCESS) {
        vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
        vkFreeDescriptorSets(device_, descriptorPool_, 1, &descSet);
        destroyBuffer(descBuf);
        return res;
    }

    // 5. Submit and wait on fence (bounded)
    VkFence fence = VK_NULL_HANDLE;
    VkFenceCreateInfo fi{};
    fi.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
    if (vkCreateFence(device_, &fi, nullptr, &fence) != VK_SUCCESS) {
        vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
        vkFreeDescriptorSets(device_, descriptorPool_, 1, &descSet);
        destroyBuffer(descBuf);
        return res;
    }

    VkSubmitInfo si{};
    si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount = 1;
    si.pCommandBuffers = &cmd;

    VkResult submit = vkQueueSubmit(queue_, 1, &si, fence);
    if (submit != VK_SUCCESS) {
        vkDestroyFence(device_, fence, nullptr);
        vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
        vkFreeDescriptorSets(device_, descriptorPool_, 1, &descSet);
        destroyBuffer(descBuf);
        return res;
    }

    // Bounded 30-second fence wait
    constexpr uint64_t kTimeoutNs = 30'000'000'000ULL;
    VkResult waitRes = vkWaitForFences(device_, 1, &fence, VK_TRUE, kTimeoutNs);
    if (waitRes != VK_SUCCESS) {
        vkDestroyFence(device_, fence, nullptr);
        vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
        vkFreeDescriptorSets(device_, descriptorPool_, 1, &descSet);
        destroyBuffer(descBuf);
        return res;
    }
    // Step 6: Increment GPU entropy dispatch counter on successful batch submission
    gpuEntropyDispatches_.fetch_add(1, std::memory_order_relaxed);
    gpuEntropySubmitted_.fetch_add(1, std::memory_order_relaxed);

    // 6. R11: Read back GPU timestamps
    uint64_t tsData[4] = {0, 0, 0, 0};
    VkResult qRes = vkGetQueryPoolResults(
        device_, entropyTimestampPool_, qStart, 2,
        sizeof(tsData), tsData, sizeof(uint64_t) * 2,
        VK_QUERY_RESULT_64_BIT | VK_QUERY_RESULT_WITH_AVAILABILITY_BIT | VK_QUERY_RESULT_WAIT_BIT);

    if (qRes == VK_SUCCESS && tsData[1] != 0 && tsData[3] != 0 && tsData[2] >= tsData[0]) {
        const double deltaTicks = static_cast<double>(tsData[2] - tsData[0]);
        const double nsPerTick = static_cast<double>(timestampPeriodNs_);
        res.gpuElapsedMs = (deltaTicks * nsPerTick) * 1e-6;

        uint64_t totalOutBytes = 0;
        for (const auto& b : blockDescs) totalOutBytes += b.decodedBytes;
        if (res.gpuElapsedMs > 0.0) {
            res.effectiveGBps = (static_cast<double>(totalOutBytes) / 1e9) / (res.gpuElapsedMs / 1e3);
        }
    }

    // 7. Fence wait succeeded; descriptor buffer contains only input metadata.
    //    Per-block decoder status is read back from statusBuf by SubmitBlockBatch.
    vkDestroyFence(device_, fence, nullptr);
    vkFreeCommandBuffers(device_, commandPool_, 1, &cmd);
    vkFreeDescriptorSets(device_, descriptorPool_, 1, &descSet);
    destroyBuffer(descBuf);

    res.success = true;
    res.blocksDispatched = numBlocks;
    return res;
}

// G04/G06/G11: complete a generation-safe async ticket. Waits on the context
// fence, copies the DEVICE-RESIDENT result to the caller's host destination
// (only at completion, so no host pointer is retained across the async window),
// then reclaims command/descriptor/fence resources and releases the lease.
bool VulkanCompute::CompleteEntropyTicket(int ticket, uint8_t* hostDst,
                                          uint64_t timeoutNs) {
    if (ticket <= 0) return false;
    int idx = -1;
    const uint64_t gen = static_cast<uint64_t>(ticket);
    EntropyContext* ctxp = nullptr;
    {
        std::unique_lock<std::mutex> lk(entropyCtxMu_);
        for (size_t i = 0; i < entropyContexts_.size(); ++i)
            if (entropyContexts_[i].inFlight && entropyContexts_[i].generation == gen) {
                idx = static_cast<int>(i); break;
            }
        if (idx < 0) return false;
        EntropyContext& c = entropyContexts_[static_cast<size_t>(idx)];
        // Reject stale tickets: the generation must match the current lease.
        if (!c.inFlight || c.generation != gen) return false;
        ctxp = &c;
        c.inFlight = false;   // exclusive owner still holds the busy lease
    }
    EntropyContext& ctx = *ctxp;   // stable: vector fixed after ready, ctx busy
    const size_t doneBytes = ctx.decBytes;
    const bool trace = std::getenv("RAWRXD_PKG_TRACE") != nullptr;
    if (trace) {
        std::fprintf(stderr,
            "[PKG_ENTROPY] ticket=%d fence_begin enc=%zu dec=%zu dispatch=1,1,1 local=1,1,1\n",
            ticket, ctx.encBytes, ctx.decBytes);
        std::fflush(stderr);
    }
    // Poll fence status instead of entering the driver's blocking wait path.
    // This preserves the same bounded timeout while making progress observable
    // and allowing the caller to retain the in-flight context on timeout.
    const auto waitStart = std::chrono::steady_clock::now();
    VkResult wait = vkGetFenceStatus(device_, ctx.fence);
    while (wait == VK_NOT_READY) {
        const auto elapsed = std::chrono::steady_clock::now() - waitStart;
        const auto elapsedNs = std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed).count();
        if (elapsedNs >= 0 && static_cast<uint64_t>(elapsedNs) >= timeoutNs) {
            wait = VK_TIMEOUT;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        wait = vkGetFenceStatus(device_, ctx.fence);
    }
    if (trace) {
        std::fprintf(stderr, "[PKG_ENTROPY] ticket=%d fence_end rc=%d\n",
                     ticket, static_cast<int>(wait));
        std::fflush(stderr);
    }
    if (wait != VK_SUCCESS && wait != VK_ERROR_DEVICE_LOST) {
        // Abandon the result but preserve the pending GPU submission.
        std::lock_guard<std::mutex> lk(entropyCtxMu_);
        ctx.cancelled = true; // failed completion abandons the result
        ctx.inFlight = true;
        return false;
    }
    bool ok = false;
    {
        std::lock_guard<std::mutex> lk(entropyCtxMu_);
        ok = (wait == VK_SUCCESS) && !ctx.cancelled;
        // Commit the completion decision. Later cancellation is a no-op.
        ctx.generation = 0;
        if (ok) {
            gpuEntropyCompleted_.fetch_add(1, std::memory_order_relaxed);
        }
    }
    // The explicit shader status guards against partial output on early return.
    if (ok) {
        float rawStatus = 0.0f;
        uint32_t status = 0;
        ok = DownloadVector(ctx.status, &rawStatus, 1);
        if (ok) std::memcpy(&status, &rawStatus, sizeof(status));
        ok = ok && status == 1u;
    }
    if (ok && hostDst) {
        try {
            std::vector<float> padded((ctx.decBytes + 3) / 4);
            ok = DownloadVector(ctx.dec, padded.data(), padded.size());
            if (ok) std::memcpy(hostDst, padded.data(), ctx.decBytes);
        } catch (...) { ok = false; }
    }
    vkDestroyFence(device_, ctx.fence, nullptr);
    if (ctx.cmd) { vkFreeCommandBuffers(device_, ctx.cmdPool, 1, &ctx.cmd); ctx.cmd = VK_NULL_HANDLE; }
    vkResetDescriptorPool(device_, ctx.descPool, 0);
    ctx.fence = VK_NULL_HANDLE;
    ctx.decBytes = 0; ctx.cancelled = false;
    {
        std::lock_guard<std::mutex> lk(entropyCtxMu_);
        entropyBudget_.outstandingBytes =
            (doneBytes <= entropyBudget_.outstandingBytes) ? entropyBudget_.outstandingBytes - doneBytes : 0;
    }
    ReleaseEntropyContext(idx);
    return ok;
}

// G11: request-scoped cancellation. Marks the ticket cancelled (suppresses the
// host copy) without destroying the in-flight submission or any shared/leased
// resource; reclamation still happens in CompleteEntropyTicket.
void VulkanCompute::CancelEntropyTicket(int ticket) {
    if (ticket <= 0) return;
    const uint64_t gen = static_cast<uint64_t>(ticket);
    std::lock_guard<std::mutex> lk(entropyCtxMu_);
    for (auto& c : entropyContexts_) {
        if (c.busy && c.generation == gen) { c.cancelled = true; break; }
    }
}

// G12: unified memory budget snapshot (pool + staging + persistent + outstanding).
VulkanCompute::EntropyBudget VulkanCompute::EntropyBudgetSnapshot() const {
    std::lock_guard<std::mutex> lk(entropyCtxMu_);
    EntropyBudget b = entropyBudget_;
    b.poolBytes = 0;
    for (const auto& c : entropyContexts_) b.poolBytes += c.enc.size + c.dec.size + c.status.size;
    // G12: allocation-lifetime — device leases count toward the live budget.
    { std::lock_guard<std::mutex> ll(leaseMu_); for (const auto& l : deviceLeases_) b.poolBytes += l.buf.size; }
    if (b.budgetBytes == 0) b.budgetBytes = static_cast<size_t>(1) << 30;  // 1 GiB default
    return b;
}

void VulkanCompute::SetEntropyBudgetBytes(size_t bytes) {
    std::lock_guard<std::mutex> lk(entropyCtxMu_);
    entropyBudget_.budgetBytes = bytes;
}

size_t VulkanCompute::EntropyPoolBytes() const {
    std::lock_guard<std::mutex> lk(entropyCtxMu_);
    size_t b = 0;
    for (const auto& c : entropyContexts_) b += c.enc.size + c.dec.size + c.status.size;
    return b;
}

// G06: move a device buffer into an independently refcounted lease.
int VulkanCompute::AcquireDeviceLease(DeviceBuf&& buf) {
    std::lock_guard<std::mutex> lk(leaseMu_);
    if (!buf || deviceLeases_.size() > static_cast<size_t>(std::numeric_limits<int>::max())) return -1;
    DeviceLease l;
    l.buf = std::move(buf);
    l.refcount = 1;
    l.generation = static_cast<uint64_t>(deviceLeases_.size()) + 1;
    deviceLeases_.push_back(std::move(l));
    return static_cast<int>(deviceLeases_.size() - 1);
}

// Test-facing lease readback (entropy parity adapter).
bool VulkanCompute::readDeviceLease(int leaseId, void* dst, size_t bytes) {
    if (!dst || bytes == 0) return false;
    DeviceBuf buf{};
    {
        std::lock_guard<std::mutex> lk(leaseMu_);
        if (leaseId < 0 || static_cast<size_t>(leaseId) >= deviceLeases_.size()) return false;
        DeviceLease& l = deviceLeases_[static_cast<size_t>(leaseId)];
        if (!l.buf || l.refcount == 0 ||
            l.refcount == std::numeric_limits<uint64_t>::max()) return false;
        if (bytes > l.buf.size) return false;
        ++l.refcount;               // pin: buffer cannot be pooled/destroyed mid-copy
        buf = l.buf;
    }
    bool ok = false;
    if (bytes % sizeof(float) == 0 &&
        reinterpret_cast<uintptr_t>(dst) % alignof(float) == 0) {
        ok = DownloadVector(buf, static_cast<float*>(dst), bytes / sizeof(float));
    } else {
        // Byte-granular span (entropy outputs need not be word multiples):
        // same primitive and lock DownloadVector uses, without word rounding.
        std::lock_guard<std::recursive_mutex> lock(apiMu_);
        ok = downloadFromBuffer(buf, dst, bytes);
    }
    ReleaseDeviceLease(leaseId);    // drop the pin; owner's reference is untouched
    return ok;
}

// G11: a shared consumer retains the lease (refcount++).
bool VulkanCompute::RetainDeviceLease(int id) {
    std::lock_guard<std::mutex> lk(leaseMu_);
    if (id < 0 || static_cast<size_t>(id) >= deviceLeases_.size()) return false;
    DeviceLease& l = deviceLeases_[id];
    if (!l.buf || l.refcount == 0 || l.refcount == std::numeric_limits<uint64_t>::max()) return false;
    ++l.refcount;
    return true;
}

// G11: release a lease; the device buffer is destroyed only at refcount 0.
void VulkanCompute::ReleaseDeviceLease(int id) {
    std::lock_guard<std::mutex> lk(leaseMu_);
    if (id < 0 || static_cast<size_t>(id) >= deviceLeases_.size()) return;
    DeviceLease& l = deviceLeases_[id];
    if (l.refcount == 0) return;
    --l.refcount;
    if (l.refcount == 0 && l.buf) {
        // 091-B: return compatible device-local buffers to a bounded pool
        // instead of destroying; reused by UploadDeviceLease. Bounded to avoid
        // unbounded VRAM growth.
        const size_t cap = 512ull * 1024ull * 1024ull;
        if (devicePoolBytes_ <= cap && l.buf.size <= cap - devicePoolBytes_) {
            const auto bytes = l.buf.size;
            devicePool_.push_back(std::move(l.buf));
            l.buf = DeviceBuf{};
            devicePoolBytes_ += bytes;
        } else {
            destroyBuffer(l.buf);
        }
    }
}

// G06: complete a ticket by transferring the device-resident result into a
// lease that survives context reuse. Returns the lease id, or -1 on failure.
int VulkanCompute::CompleteEntropyTicketToLease(int ticket, uint64_t timeoutNs) {
    if (ticket <= 0) return -1;
    // Allow environment override for fence timeout (testing / slow GPUs).
    if (const char* env_timeout = std::getenv("RAWRXD_ENTROPY_TIMEOUT_NS")) {
        char* end = nullptr;
        unsigned long long v = std::strtoull(env_timeout, &end, 10);
        if (end && *end == 0 && v > 0) {
            timeoutNs = v;
            if (std::getenv("RAWRXD_PKG_TRACE")) {
                std::fprintf(stderr, "[PKG_ENTROPY] backend=%p stage=timeout_override timeout_s=%d\n",
                             static_cast<void*>(this), static_cast<int>(timeoutNs / 1000000000));
                std::fflush(stderr);
            }
        }
    }
    int idx = -1;
    const uint64_t gen = static_cast<uint64_t>(ticket);
    EntropyContext* ctxp = nullptr;
    {
        std::unique_lock<std::mutex> lk(entropyCtxMu_);
        for (size_t i = 0; i < entropyContexts_.size(); ++i)
            if (entropyContexts_[i].inFlight && entropyContexts_[i].generation == gen) {
                idx = static_cast<int>(i); break;
            }
        if (idx < 0) return -1;
        EntropyContext& c = entropyContexts_[static_cast<size_t>(idx)];
        if (!c.inFlight || c.generation != gen) return -1;   // stale ticket
        ctxp = &c;
        c.inFlight = false;
    }
    EntropyContext& ctx = *ctxp;
    const size_t doneBytes = ctx.decBytes;
    const bool trace = std::getenv("RAWRXD_PKG_TRACE") != nullptr;
    auto stage = [&](const char* name, int rc) {
        if (trace) {
            std::fprintf(stderr, "[PKG_ENTROPY] backend=%p stage=%s enc=%zu dec=%zu rc=%d\n",
                         static_cast<void*>(this), name, ctx.encBytes, ctx.decBytes, rc);
            std::fflush(stderr);
        }
    };
    if (trace) {
        std::fprintf(stderr,
            "[PKG_ENTROPY] ticket=%d lease_fence_begin enc=%zu dec=%zu dispatch=1,1,1 local=1,1,1 fence=%p\n",
            ticket, ctx.encBytes, ctx.decBytes, (void*)ctx.fence);
        std::fflush(stderr);
    }
    // Use bounded fence wait (matching endSubmitWait at line ~2010) instead of
    // vkGetFenceStatus polling. This preserves the same bounded timeout while
    // yielding to the Vulkan ICD/WDDM scheduler on each poll quantum.
    const auto waitStart = std::chrono::steady_clock::now();
    auto wait_diag = rawrxd::gpu::WaitForFenceBounded(
        reinterpret_cast<rawrxd::gpu::RawVkDevice>(device_),
        reinterpret_cast<rawrxd::gpu::RawVkFence>(ctx.fence),
        timeoutNs,
        reinterpret_cast<rawrxd::gpu::PfnVkWaitForFences>(vkWaitForFences),
        reinterpret_cast<rawrxd::gpu::PfnVkGetFenceStatus>(vkGetFenceStatus));
    VkResult wait = static_cast<VkResult>(wait_diag.vk_result);
    const auto waitMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - waitStart).count();

    // EP16 instrumentation: log every ticket fence wait result
    std::fprintf(stderr,
        "[EP16_INSTR] ticket=%d wait_rc=%d (%s) wait_ms=%lld\n",
        ticket, static_cast<int>(wait),
        (wait == VK_SUCCESS) ? "VK_SUCCESS" :
        (wait == VK_TIMEOUT) ? "VK_TIMEOUT" :
        (wait == VK_ERROR_DEVICE_LOST) ? "VK_ERROR_DEVICE_LOST" : "VK_ERROR_OTHER",
        static_cast<long long>(waitMs));
    std::fflush(stderr);

    if (trace) {
        std::fprintf(stderr,
            "[PKG_ENTROPY] ticket=%d lease_fence_end rc=%d wait_ms=%lld\n",
            ticket, static_cast<int>(wait), static_cast<long long>(waitMs));
        std::fflush(stderr);
    }
    if (wait == VK_ERROR_DEVICE_LOST) {
        // Device lost: quarantine the context, invalidate the ticket,
        // and record the device-loss transition. Do NOT attempt to read
        // from a lost device.
        gpuEntropyDeviceLoss_.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lk(entropyCtxMu_);
        ctx.cancelled = true;
        ctx.generation = 0;
        vkDestroyFence(device_, ctx.fence, nullptr);
        if (ctx.cmd) { vkFreeCommandBuffers(device_, ctx.cmdPool, 1, &ctx.cmd); ctx.cmd = VK_NULL_HANDLE; }
        vkResetDescriptorPool(device_, ctx.descPool, 0);
        ctx.fence = VK_NULL_HANDLE;
        ctx.encBytes = 0; ctx.decBytes = 0; ctx.cancelled = false;
        ReleaseEntropyContext(idx);
        return -1;
    }
    if (wait != VK_SUCCESS) {
        // Timeout or other unrecoverable wait failure: do NOT destroy GPU
        // resources. VK_TIMEOUT means GPU execution may still be in-flight;
        // destroying fences, command buffers or descriptor pools while GPU
        // work is pending causes use-after-free and device loss.
        //
        // Instead, mark the context cancelled so AcquireEntropyContext can
        // reclaim it once the fence signals. The context stays in-flight
        // (busy=true, inFlight=true, fence intact) until fence completion is
        // confirmed, at which point AcquireEntropyContext destroys the fence,
        // frees command buffers and resets the descriptor pool.
        std::lock_guard<std::mutex> lk(entropyCtxMu_);
        ctx.cancelled = true; // failed completion abandons the result
        if (wait == VK_TIMEOUT) {
            gpuEntropyTimedOut_.fetch_add(1, std::memory_order_relaxed);
        } else {
            gpuEntropyFailed_.fetch_add(1, std::memory_order_relaxed);
        }
        return -1;
    }
    bool ok = false;
    {
        std::lock_guard<std::mutex> lk(entropyCtxMu_);
        ok = (wait == VK_SUCCESS) && !ctx.cancelled;
        // Commit the completion decision. Later cancellation is a no-op.
        ctx.generation = 0;
        if (ok) {
            gpuEntropyCompleted_.fetch_add(1, std::memory_order_relaxed);
        }
    }
    // The explicit shader status guards against partial output on early return.
    if (ok) {
        float rawStatus = 0.0f;
        uint32_t status = 0;
        ok = DownloadVector(ctx.status, &rawStatus, 1);
        if (ok) std::memcpy(&status, &rawStatus, sizeof(status));
        ok = ok && status == 1u;
    }
    vkDestroyFence(device_, ctx.fence, nullptr);
    if (ctx.cmd) { vkFreeCommandBuffers(device_, ctx.cmdPool, 1, &ctx.cmd); ctx.cmd = VK_NULL_HANDLE; }
    vkResetDescriptorPool(device_, ctx.descPool, 0);
    ctx.fence = VK_NULL_HANDLE;
    ctx.encBytes = 0; ctx.decBytes = 0; ctx.cancelled = false;
    int lease = -1;
    if (ok) {
        DeviceBuf moved = std::move(ctx.dec);
        ctx.dec = DeviceBuf{};
        ctx.decWords = 0;   // context recreates its dec buffer on next use
        lease = AcquireDeviceLease(std::move(moved));
    }
    {
        std::lock_guard<std::mutex> lk(entropyCtxMu_);
        entropyBudget_.outstandingBytes =
            (doneBytes <= entropyBudget_.outstandingBytes) ? entropyBudget_.outstandingBytes - doneBytes : 0;
    }
    ReleaseEntropyContext(idx);
    if (trace) {
        std::fprintf(stderr, "[PKG_ENTROPY] ticket=%d lease_retire lease=%d ok=%d\n",
                     ticket, lease, ok ? 1 : 0);
        std::fflush(stderr);
    }
    return lease;
}

// G09: submit-or-join by canonical block identity. The first consumer submits
// an async reconstruction; later consumers for the same block join the shared
// ticket (waiters++). The dedup table is keyed by (hash, decBytes).
int VulkanCompute::SubmitBlockShared(const BlockKey& key, const uint8_t* enc,
                                     size_t encBytes) {
    std::lock_guard<std::mutex> lk(dedupMu_);
    auto it = blockDedup_.find(key);
    if (it != blockDedup_.end() && it->second.ticket >= 0 && !it->second.completed) {
        ++it->second.waiters;
        return it->second.ticket;
    }
    int t = SubmitEntropyAsync(enc, encBytes, key.decBytes);
    if (t < 0) return -1;
    InFlightBlock b;
    b.ticket = t;
    b.waiters = 1;
    blockDedup_[key] = b;
    return t;
}

// G09/G06/G11: each waiter completes by downloading from the shared
// device-resident lease; the last waiter releases the lease and erases the entry.
bool VulkanCompute::CompleteBlockShared(const BlockKey& key, uint8_t* hostDst,
                                        uint64_t timeoutNs) {
    std::lock_guard<std::mutex> lk(dedupMu_);
    auto it = blockDedup_.find(key);
    if (it == blockDedup_.end()) return false;
    InFlightBlock& b = it->second;
    if (!b.completed) {
        int lease = CompleteEntropyTicketToLease(b.ticket, timeoutNs);
        if (lease < 0) { blockDedup_.erase(it); return false; }
        b.lease = lease;
        b.completed = true;
        b.ticket = -1;
    }
    bool ok = true;
    if (hostDst && b.lease >= 0) {
        std::lock_guard<std::mutex> ll(leaseMu_);
        DeviceLease& dl = deviceLeases_[static_cast<size_t>(b.lease)];
        ok = false;
        if (dl.buf && key.decBytes <= SIZE_MAX-3) {
            try {
                std::vector<float> padded((key.decBytes + 3) / 4);
                ok = DownloadVector(dl.buf, padded.data(), padded.size());
                if (ok) std::memcpy(hostDst, padded.data(), key.decBytes);
            } catch (...) { ok = false; }
        }
    }
    if (b.waiters > 0) --b.waiters;
    if (b.waiters == 0) {
        const int lease = b.lease;
        blockDedup_.erase(it);          // release the map entry first
        if (lease >= 0) ReleaseDeviceLease(lease);  // acquires leaseMu_ (no re-entry)
    }
    return ok;
}

// G11: request-scoped cancellation of a shared block. The in-flight submission
// is marked cancelled; reclamation still happens when waiters complete.
void VulkanCompute::CancelBlockShared(const BlockKey& key) {
    std::lock_guard<std::mutex> lk(dedupMu_);
    auto it = blockDedup_.find(key);
    if (it == blockDedup_.end()) return;
    it->second.cancelled = true;
    if (it->second.ticket >= 0) CancelEntropyTicket(it->second.ticket);
}

// G05: real adaptive batch submission. Each batch submits up to `target`
// independent blocks concurrently (one per leased context), then completes them
// into device-resident leases. The target adapts from measured throughput and is
// capped at the context-pool size to avoid submit-phase starvation.
std::vector<VulkanCompute::BatchOut> VulkanCompute::SubmitBlockBatch(
    const std::vector<BlockReq>& reqs) {
    const uint32_t numBlocks = static_cast<uint32_t>(reqs.size());
    std::vector<BatchOut> results(numBlocks);
    for (uint32_t i = 0; i < numBlocks; ++i) {
        results[i].index = i;
        results[i].ok = false;
    }
    if (numBlocks == 0) {
        return results;
    }

    // 1. Build 32-byte std430 descriptors and compute 4-byte-aligned shared buffer offsets
    std::vector<EntropyBlockDescGPU> hostDescs(numBlocks);
    std::vector<VkDeviceSize> srcOffsets(numBlocks, 0);
    std::vector<VkDeviceSize> dstOffsets(numBlocks, 0);
    std::vector<VkDeviceSize> dstByteSizes(numBlocks, 0);

    VkDeviceSize totalEncBytes = 0;
    VkDeviceSize totalDecBytes = 0;

    for (uint32_t i = 0; i < numBlocks; ++i) {
        const auto& r = reqs[i];
        const VkDeviceSize encSize = static_cast<VkDeviceSize>(r.encBytes);
        const VkDeviceSize decSize = static_cast<VkDeviceSize>(r.key.decBytes);

        if (r.enc == nullptr || encSize == 0 || decSize == 0) {
            return results; // Fail-closed on invalid block request
        }

        const VkDeviceSize alignedSrc = (totalEncBytes + 3ULL) & ~3ULL;
        const VkDeviceSize alignedDst = (totalDecBytes + 3ULL) & ~3ULL;

        srcOffsets[i] = alignedSrc;
        dstOffsets[i] = alignedDst;
        dstByteSizes[i] = decSize;

        EntropyBlockDescGPU& d = hostDescs[i];
        std::memset(&d, 0, sizeof(EntropyBlockDescGPU));
        d.srcWordBase = static_cast<uint32_t>(alignedSrc >> 2);
        d.encodedBytes = static_cast<uint32_t>(encSize);
        d.dstWordBase = static_cast<uint32_t>(alignedDst >> 2);
        d.decodedBytes = static_cast<uint32_t>(decSize);
        d.statusIndex = i;
        d.stridePad = 0u;

        totalEncBytes = alignedSrc + ((encSize + 3ULL) & ~3ULL);
        totalDecBytes = alignedDst + ((decSize + 3ULL) & ~3ULL);
    }

    // 2. Allocate shared source buffer, shared destination buffer, and host-visible status buffer
    DeviceBuf srcBuf{};
    DeviceBuf dstBuf{};
    DeviceBuf statusBuf{};
    const VkDeviceSize statusBytes = static_cast<VkDeviceSize>(numBlocks) * sizeof(uint32_t);

    auto cleanupShared = [&]() {
        if (statusBuf.buffer != VK_NULL_HANDLE) destroyBuffer(statusBuf);
        if (dstBuf.buffer != VK_NULL_HANDLE) destroyBuffer(dstBuf);
        if (srcBuf.buffer != VK_NULL_HANDLE) destroyBuffer(srcBuf);
    };

    if (!createBuffer(totalEncBytes,
                      VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,
                      srcBuf)) {
        cleanupShared();
        return results;
    }

    if (!createBuffer(totalDecBytes,
                      VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
                      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,
                      dstBuf)) {
        cleanupShared();
        return results;
    }

    if (!createBuffer(statusBytes,
                      VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
                      VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
                      statusBuf)) {
        cleanupShared();
        return results;
    }

    // 3. Zero host-visible/coherent status buffer before dispatch
    {
        void* statusMapped = nullptr;
        if (vkMapMemory(device_, statusBuf.memory, 0, statusBytes, 0, &statusMapped) != VK_SUCCESS) {
            cleanupShared();
            return results;
        }
        std::memset(statusMapped, 0, static_cast<size_t>(statusBytes));
        vkUnmapMemory(device_, statusBuf.memory);
    }

    // 4. Upload all compressed inputs into srcBuf at their 4-byte-aligned offsets
    for (uint32_t i = 0; i < numBlocks; ++i) {
        if (!uploadToBufferRange(srcBuf, reqs[i].enc, reqs[i].encBytes, srcOffsets[i])) {
            cleanupShared();
            return results;
        }
    }

    // 5. Execute single batched compute dispatch: vkCmdDispatch(cmd, numBlocks, 1, 1)
    BatchDecodeTimingResult timing = SubmitEntropyBatchAsync(
        srcBuf.buffer,
        totalEncBytes,
        dstBuf.buffer,
        totalDecBytes,
        statusBuf.buffer,
        statusBytes,
        hostDescs);

    if (!timing.success) {
        cleanupShared();
        return results;
    }

    // 6. Read back per-block statuses from statusBuf.memory (HOST_VISIBLE | HOST_COHERENT)
    std::vector<uint32_t> blockStatuses(numBlocks, 0u);
    {
        void* statusMapped = nullptr;
        if (vkMapMemory(device_, statusBuf.memory, 0, statusBytes, 0, &statusMapped) != VK_SUCCESS) {
            cleanupShared();
            return results;
        }
        std::memcpy(blockStatuses.data(), statusMapped, static_cast<size_t>(statusBytes));
        vkUnmapMemory(device_, statusBuf.memory);
    }

    // EP16 instrumentation: log per-block status for regression analysis
    for (uint32_t i = 0; i < numBlocks; ++i) {
        if (blockStatuses[i] != 1u) {
            std::fprintf(stderr,
                "[EP16_INSTR] block=%u status=%u (expected 1) -- block %u will be skipped\n",
                i, blockStatuses[i], i);
            std::fflush(stderr);
        }
    }
    std::fprintf(stderr,
        "[EP16_INSTR] SubmitBlockBatch numBlocks=%u status1=%u\n",
        numBlocks, static_cast<unsigned int>(std::count(blockStatuses.begin(), blockStatuses.end(), 1u)));
    std::fflush(stderr);

    // 7. Allocate isolated per-block output buffers & record ALL copies in ONE command buffer
    std::vector<DeviceBuf> blockOutBufs(numBlocks);
    std::vector<bool> blockAllocated(numBlocks, false);
    bool anyCopyRecorded = false;
    VkDeviceSize totalCopyBytes = 0;

    VkCommandBuffer copyCmd = VK_NULL_HANDLE;
    VkQueryPool copyQuery = VK_NULL_HANDLE;
    if (!beginCommand(copyCmd, copyQuery, true)) {
        cleanupShared();
        return results;
    }

    for (uint32_t i = 0; i < numBlocks; ++i) {
        if (blockStatuses[i] != 1u) {
            continue;
        }

        if (!createBuffer(dstByteSizes[i],
                          VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
                              VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
                              VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                          VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,
                          blockOutBufs[i])) {
            continue;
        }

        blockAllocated[i] = true;
        recordCopy(copyCmd, dstBuf, blockOutBufs[i], dstByteSizes[i], dstOffsets[i], 0);
        totalCopyBytes += dstByteSizes[i];
        anyCopyRecorded = true;
    }

    // Execute all isolated block copies in ONE queue submission + fence wait
    if (anyCopyRecorded) {
        if (!endSubmitWait(copyCmd, copyQuery, GpuWorkKind::ModelTransfer,
                           totalCopyBytes, workEpoch_, nullptr, 30000000000ULL)) {
            std::fprintf(stderr,
                "[EP16_INSTR] SubmitBlockBatch endSubmitWait FAILED totalCopyBytes=%llu\n",
                static_cast<unsigned long long>(totalCopyBytes));
            std::fflush(stderr);
            for (uint32_t i = 0; i < numBlocks; ++i) {
                if (blockAllocated[i]) {
                    destroyBuffer(blockOutBufs[i]);
                }
            }
            if (copyQuery) vkDestroyQueryPool(device_, copyQuery, nullptr);
            vkFreeCommandBuffers(device_, commandPool_, 1, &copyCmd);
            cleanupShared();
            return results;
        }

        std::fprintf(stderr,
            "[EP16_INSTR] SubmitBlockBatch endSubmitWait OK totalCopyBytes=%llu\n",
            static_cast<unsigned long long>(totalCopyBytes));
        std::fflush(stderr);

        std::fprintf(stderr, "[ESW_INSTR] after_endSubmitWait_in_SubmitBlockBatch\n"); std::fflush(stderr);

        for (uint32_t i = 0; i < numBlocks; ++i) {
            if (blockAllocated[i]) {
                results[i].lease = AcquireDeviceLease(std::move(blockOutBufs[i]));
                results[i].ok = true;
            }
        }
    }

    if (copyQuery) vkDestroyQueryPool(device_, copyQuery, nullptr);
    vkFreeCommandBuffers(device_, commandPool_, 1, &copyCmd);

    cleanupShared();
    return results;
}

std::vector<int> VulkanCompute::SubmitEntropyLeaseBatch(
    const std::vector<EntropyBlockInput>& blocks) {
    std::vector<BlockReq> reqs;
    reqs.reserve(blocks.size());
    for (const auto& b : blocks) {
        if (!b.encoded || b.encodedBytes == 0 || b.decodedBytes == 0 ||
            b.decodedBytes > UINT32_MAX || b.encodedBytes > UINT32_MAX) return {};
        BlockKey key{};
        key.hash = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(b.encoded)) ^
                   (static_cast<uint64_t>(b.encodedBytes) << 17);
        key.decBytes = static_cast<uint32_t>(b.decodedBytes);
        reqs.push_back({key, b.encoded, b.encodedBytes});
    }
    // Allocate the return storage before acquiring device resources.
    std::vector<int> leases(blocks.size(), -1);
    const auto results = SubmitBlockBatch(reqs);
    bool complete = results.size() == blocks.size();
    for (const auto& r : results)
        if (!r.ok || r.lease < 0) complete = false;
    if (!complete) {
        // Every successful completion owns one reference on THIS backend.
        // Do not return a partially acquired batch to the package reader.
        for (const auto& r : results)
            if (r.ok && r.lease >= 0) ReleaseDeviceLease(r.lease);
        return {};
    }
    for (size_t i = 0; i < results.size(); ++i) leases[i] = results[i].lease;
    return leases;
}

// G08: predictive prefetch. Issues real asynchronous reconstruction workloads
// (deduplicated) for predicted blocks and retains the device-resident leases so
// downstream consumers hit a warm lease instead of re-decoding.
std::vector<int> VulkanCompute::PrefetchBlocks(const std::vector<BlockReq>& reqs) {
    std::vector<int> leases;
    leases.reserve(reqs.size());
    for (const auto& r : reqs) {
        const int ticket = SubmitBlockShared(r.key, r.enc, r.encBytes);
        if (ticket < 0) { leases.push_back(-1); continue; }
        leases.push_back(CompleteEntropyTicketToLease(ticket, 30000000000ull));
    }
    return leases;
}

bool VulkanCompute::DispatchEntropyDecode(const uint8_t* enc, size_t encBytes,
                                          uint8_t* dec, size_t decBytes) {
    if (!enc || !dec || encBytes == 0 || decBytes == 0 ||
        encBytes > UINT32_MAX || decBytes == UINT32_MAX ||
        encBytes > SIZE_MAX-3 || decBytes > SIZE_MAX-3) return false;
    // D10-G (G02/G03): lease an INDEPENDENT dispatch context. The context owns
    // its encoded/decoded buffers, command pool and descriptor pool for the
    // whole submit+wait, so parallel block reconstruction never shares mutable
    // dispatch state and no global dispatch lock is held across recording,
    // execution, fence wait or readback. This removes both the shared-Scratch
    // race and the fused_ fallback dependency.
    if (DeviceIsLost()) {
        // Attempt controlled device recovery before failing.
        if (GpuLost::OptInEnabled()) {
            (void)RecoverDeviceIfOptIn();
        }
        if (DeviceIsLost()) {
            gpuEntropyDeviceLoss_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
    }
    if (!EnsureEntropyDecodePipeline()) { return false; }
    // Allocate padded host storage before leasing a context. Word-oriented
    // transfers must not read or write beyond the caller's byte ranges.
    std::vector<float> paddedEnc((encBytes+3)/4, 0.0f);
    std::vector<float> paddedDec((decBytes+3)/4);
    std::memcpy(paddedEnc.data(), enc, encBytes);
    const int ctxIdx = AcquireEntropyContext();
    if (ctxIdx < 0) {
        if (std::getenv("RAWRXD_ENTROPY_TRACE"))
            std::fprintf(stderr, "[ENTROPY_CTX_FAIL] stage=0 (acquire)\n");
        cpuEntropyFallbacks_.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    EntropyContext& ctx = entropyContexts_[static_cast<size_t>(ctxIdx)];
    bool ok = false;
    int failStage = 0;
    do {
        const size_t encWords = (encBytes + 3) / 4;
        const size_t decWords = (decBytes + 3) / 4;
        // Grow the context's own buffers on demand (exclusive ownership).
        if (ctx.encWords < encWords) {
            DeviceBuf nb{};
            if (!createBuffer(encWords * 4,
                              VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
                              VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
                              VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                              VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, nb)) { failStage = 1; break; }
            destroyBuffer(ctx.enc); ctx.enc = nb; ctx.encWords = encWords;
        }
        if (ctx.decWords < decWords) {
            DeviceBuf nb{};
            if (!createBuffer(decWords * 4,
                              VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
                              VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
                              VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                              VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, nb)) { failStage = 2; break; }
            destroyBuffer(ctx.dec); ctx.dec = nb; ctx.decWords = decWords;
        }
        if (ctx.status.size < sizeof(uint32_t)) {
            DeviceBuf nb{};
            if (!createBuffer(sizeof(uint32_t),
                              VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
                              VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                              VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, nb)) { failStage = 13; break; }
            destroyBuffer(ctx.status); ctx.status = nb;
        }
        const float pendingStatus = 0.0f;
        if (!UploadVector(ctx.status, &pendingStatus, 1)) { failStage = 14; break; }
        if (!UploadVector(ctx.enc, paddedEnc.data(), encWords)) { failStage = 3; break; }

        VkDescriptorSet set = VK_NULL_HANDLE;
        VkDescriptorSetAllocateInfo ai{};
        ai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
        ai.descriptorPool = ctx.descPool;
        ai.descriptorSetCount = 1;
        ai.pSetLayouts = &entropySetLayout_;
        if (vkAllocateDescriptorSets(device_, &ai, &set) != VK_SUCCESS) { failStage = 4; break; }
        VkDescriptorBufferInfo bi[3]{};
        bi[0].buffer = ctx.enc.buffer; bi[0].offset = 0; bi[0].range = ctx.enc.size;
        bi[1].buffer = ctx.dec.buffer; bi[1].offset = 0; bi[1].range = ctx.dec.size;
    bi[2].buffer = ctx.status.buffer; bi[2].offset = 0; bi[2].range = sizeof(uint32_t);
        VkWriteDescriptorSet w[3]{};
        w[0].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET; w[0].dstSet = set; w[0].dstBinding = 0;
        w[0].descriptorCount = 1; w[0].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; w[0].pBufferInfo = &bi[0];
        w[1].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET; w[1].dstSet = set; w[1].dstBinding = 1;
        w[1].descriptorCount = 1; w[1].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; w[1].pBufferInfo = &bi[1];
    w[2].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET; w[2].dstSet = set; w[2].dstBinding = 2;
    w[2].descriptorCount = 1; w[2].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; w[2].pBufferInfo = &bi[2];
        vkUpdateDescriptorSets(device_, 3, w, 0, nullptr);

        VkCommandBuffer cmd = VK_NULL_HANDLE;
        VkCommandBufferAllocateInfo cai{};
        cai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
        cai.commandPool = ctx.cmdPool;
        cai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
        cai.commandBufferCount = 1;
        if (vkAllocateCommandBuffers(device_, &cai, &cmd) != VK_SUCCESS) { failStage = 5; break; }
        VkCommandBufferBeginInfo bi2{};
        bi2.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
        bi2.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
        if (vkBeginCommandBuffer(cmd, &bi2) != VK_SUCCESS) {
            vkFreeCommandBuffers(device_, ctx.cmdPool, 1, &cmd); failStage = 6; break;
        }
        vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, entropyPipeline_);
        vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, entropyPipelineLayout_, 0, 1, &set, 0, nullptr);
        struct { uint32_t encBytes; uint32_t decBytes; uint32_t payloadWordBase; } p{
            static_cast<uint32_t>(encBytes), static_cast<uint32_t>(decBytes), 0u };
        vkCmdPushConstants(cmd, entropyPipelineLayout_, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(p), &p);
        vkCmdDispatch(cmd, 1, 1, 1);
        recordComputeBarrier(cmd);
        if (vkEndCommandBuffer(cmd) != VK_SUCCESS) {
            vkFreeCommandBuffers(device_, ctx.cmdPool, 1, &cmd); failStage = 7; break;
        }

        VkFence fence = VK_NULL_HANDLE;
        VkFenceCreateInfo fi{};
        fi.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
        if (vkCreateFence(device_, &fi, nullptr, &fence) != VK_SUCCESS) {
            vkFreeCommandBuffers(device_, ctx.cmdPool, 1, &cmd); failStage = 8; break;
        }
        VkSubmitInfo si{};
        si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
        si.commandBufferCount = 1;
        si.pCommandBuffers = &cmd;
        // VkQueue is externally synchronized: ALWAYS serialize the submission
        // (entropy decodes run on parallel reconstruction workers). The gate is
        // held only for the submit call, never across the fence wait or readback.
        VkResult submit = VK_ERROR_UNKNOWN;
        {
            std::unique_lock<std::recursive_mutex> globalLock(g_gpuSubmitGate);
            submit = vkQueueSubmit(queue_, 1, &si, fence);
        }
        VkResult wait = VK_SUCCESS;
        if (submit == VK_SUCCESS)
            wait = vkWaitForFences(device_, 1, &fence, VK_TRUE, 30000000000ull);
        if (submit == VK_SUCCESS && wait != VK_SUCCESS && wait != VK_ERROR_DEVICE_LOST) {
            std::lock_guard<std::mutex> lk(entropyCtxMu_);
            ctx.cmd = cmd;
            ctx.fence = fence;
            ctx.decBytes = decBytes;
            ctx.inFlight = true;
            ctx.cancelled = true;
            entropyBudget_.outstandingBytes += decBytes;
            return false; // admission-driven reclamation owns the submission
        }
        vkDestroyFence(device_, fence, nullptr);
        vkFreeCommandBuffers(device_, ctx.cmdPool, 1, &cmd);
        if (submit != VK_SUCCESS || wait != VK_SUCCESS) { failStage = (submit != VK_SUCCESS) ? 9 : 10; break; }

        float rawStatus = 0.0f;
        uint32_t status = 0;
        if (!DownloadVector(ctx.status, &rawStatus, 1)) { failStage = 15; break; }
        std::memcpy(&status, &rawStatus, sizeof(status));
        if (status != 1u) { failStage = 16; break; }
        if (!DownloadVector(ctx.dec, paddedDec.data(), decWords)) { failStage = 11; break; }
        std::memcpy(dec, paddedDec.data(), decBytes);
        ok = true;
    } while (false);
    if (!ok && std::getenv("RAWRXD_ENTROPY_TRACE"))
        std::fprintf(stderr, "[ENTROPY_CTX_FAIL] stage=%d enc=%zu dec=%zu\n", failStage, encBytes, decBytes);
    // The fence has completed (or we failed before submit); safe to recycle the
    // context's descriptor pool for the next lease.
    vkResetDescriptorPool(device_, ctx.descPool, 0);
    ReleaseEntropyContext(ctxIdx);
    return ok;
}

} // namespace Deep2
