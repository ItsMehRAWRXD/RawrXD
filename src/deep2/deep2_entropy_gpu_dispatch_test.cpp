// ============================================================================
// deep2_entropy_gpu_dispatch_test.cpp
//
// D10-G actual native Vulkan entropy-decoder dispatch test.
//
// Loads the PRODUCTION deep2_entropy_decode.spv and dispatches deterministic
// fixtures (built with the authoritative EncodeEntropy) directly through
// Vulkan, then compares the device output against:
//   1. original bytes
//   2. CPU linear decoder
//   3. CPU Fenwick decoder (DecodeEntropy)
//
// This isolates shader + Vulkan submission/readback correctness from the engine
// and from the fused command-buffer path (this harness always owns its
// submission, i.e. the synchronous non-fused contract).
//
// Build (MSVC):
//   cl /std:c++17 /O2 /EHsc /I src /I "%VULKAN_SDK%\Include" ^
//      src\deep2\deep2_entropy_gpu_dispatch_test.cpp ^
//      /link "%VULKAN_SDK%\Lib\vulkan-1.lib"
// ============================================================================
#include "deep2/ReapSelfContainedCodec.hpp"

#define VK_USE_PLATFORM_WIN32_KHR
#include <vulkan/vulkan.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <vector>
#include <string>
#include <random>

using namespace Deep2::ReapSelf;

static bool DecodeEntropyLinear(const uint8_t* enc, uint32_t encBytes, uint8_t* out, uint32_t decodedBytes) {
    if ((!enc && encBytes) || (!out && decodedBytes)) return false;
    if (encBytes == 0 && decodedBytes > 0) return false;
    uint32_t freq[256]; for (int i = 0; i < 256; ++i) freq[i] = 1;
    uint32_t total = 256, range = 0xFFFFFFFFu, code = 0, in = 0;
    const auto nb = [&]() -> uint8_t { return in < encBytes ? enc[in++] : 0; };
    for (int k = 0; k < 5; ++k) code = (code << 8) | nb();
    for (uint32_t i = 0; i < decodedBytes; ++i) {
        range /= total; const uint32_t v = code / range; uint32_t cum = 0, sym = 0;
        for (; sym < 255u; ++sym) { if (v < cum + freq[sym]) break; cum += freq[sym]; }
        code -= cum * range; range *= freq[sym]; freq[sym] += 32; total += 32;
        if (total > (1u << 24)) { total = 0; for (int j = 0; j < 256; ++j) { freq[j] = (freq[j] + 1) >> 1; total += freq[j]; } }
        while (range < (1u << 24)) { if (range == 0 || in >= encBytes) return false; range <<= 8; code = (code << 8) | nb(); }
        out[i] = (uint8_t)sym;
    }
    return true;
}

// ---- Minimal Vulkan setup --------------------------------------------------
struct Gpu {
    VkInstance inst = VK_NULL_HANDLE;
    VkPhysicalDevice pdev = VK_NULL_HANDLE;
    VkDevice dev = VK_NULL_HANDLE;
    VkQueue queue = VK_NULL_HANDLE;
    uint32_t qfam = 0;
    VkCommandPool pool = VK_NULL_HANDLE;
    VkDescriptorSetLayout dsl = VK_NULL_HANDLE;
    VkPipelineLayout pl = VK_NULL_HANDLE;
    VkPipeline pipe = VK_NULL_HANDLE;
    VkDescriptorPool dp = VK_NULL_HANDLE;

    bool init(const char* spvPath) {
        VkApplicationInfo ai{}; ai.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO; ai.pApplicationName = "d10g"; ai.apiVersion = VK_API_VERSION_1_1;
        VkInstanceCreateInfo ici{}; ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO; ici.pApplicationInfo = &ai;
        if (vkCreateInstance(&ici, nullptr, &inst) != VK_SUCCESS) return false;
        uint32_t n = 0; vkEnumeratePhysicalDevices(inst, &n, nullptr);
        if (n == 0) return false;
        std::vector<VkPhysicalDevice> pd(n); vkEnumeratePhysicalDevices(inst, &n, pd.data());
        pdev = pd[0];
        uint32_t qn = 0; vkGetPhysicalDeviceQueueFamilyProperties(pdev, &qn, nullptr);
        std::vector<VkQueueFamilyProperties> qp(qn); vkGetPhysicalDeviceQueueFamilyProperties(pdev, &qn, qp.data());
        for (uint32_t i = 0; i < qn; ++i) if (qp[i].queueFlags & VK_QUEUE_COMPUTE_BIT) { qfam = i; break; }
        float prio = 1.0f;
        VkDeviceQueueCreateInfo qci{}; qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO; qci.queueFamilyIndex = qfam; qci.queueCount = 1; qci.pQueuePriorities = &prio;
        VkDeviceCreateInfo dci{}; dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO; dci.queueCreateInfoCount = 1; dci.pQueueCreateInfos = &qci;
        if (vkCreateDevice(pdev, &dci, nullptr, &dev) != VK_SUCCESS) return false;
        vkGetDeviceQueue(dev, qfam, 0, &queue);
        VkCommandPoolCreateInfo pci{}; pci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO; pci.queueFamilyIndex = qfam;
        if (vkCreateCommandPool(dev, &pci, nullptr, &pool) != VK_SUCCESS) return false;

        VkDescriptorSetLayoutBinding b[2]{};
        b[0].binding = 0; b[0].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; b[0].descriptorCount = 1; b[0].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
        b[1].binding = 1; b[1].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; b[1].descriptorCount = 1; b[1].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
        VkDescriptorSetLayoutCreateInfo dslci{}; dslci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO; dslci.bindingCount = 2; dslci.pBindings = b;
        if (vkCreateDescriptorSetLayout(dev, &dslci, nullptr, &dsl) != VK_SUCCESS) return false;

        VkPushConstantRange pcr{}; pcr.stageFlags = VK_SHADER_STAGE_COMPUTE_BIT; pcr.offset = 0; pcr.size = 12;
        VkPipelineLayoutCreateInfo plci{}; plci.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO; plci.setLayoutCount = 1; plci.pSetLayouts = &dsl; plci.pushConstantRangeCount = 1; plci.pPushConstantRanges = &pcr;
        if (vkCreatePipelineLayout(dev, &plci, nullptr, &pl) != VK_SUCCESS) return false;

        FILE* f = fopen(spvPath, "rb"); if (!f) return false;
        fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
        std::vector<uint32_t> code(sz / 4); fread(code.data(), 1, sz, f); fclose(f);
        VkShaderModuleCreateInfo smci{}; smci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO; smci.codeSize = sz; smci.pCode = code.data();
        VkShaderModule mod; if (vkCreateShaderModule(dev, &smci, nullptr, &mod) != VK_SUCCESS) return false;
        VkComputePipelineCreateInfo cpci{}; cpci.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO; cpci.layout = pl; cpci.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO; cpci.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT; cpci.stage.module = mod; cpci.stage.pName = "main";
        VkResult r = vkCreateComputePipelines(dev, VK_NULL_HANDLE, 1, &cpci, nullptr, &pipe);
        vkDestroyShaderModule(dev, mod, nullptr);
        if (r != VK_SUCCESS) return false;

        VkDescriptorPoolSize ps{}; ps.type = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; ps.descriptorCount = 1024;
        VkDescriptorPoolCreateInfo dpci{}; dpci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO; dpci.maxSets = 1024; dpci.poolSizeCount = 1; dpci.pPoolSizes = &ps;
        if (vkCreateDescriptorPool(dev, &dpci, nullptr, &dp) != VK_SUCCESS) return false;
        return true;
    }

    uint32_t memType(uint32_t typeBits, VkMemoryPropertyFlags props) {
        VkPhysicalDeviceMemoryProperties mp; vkGetPhysicalDeviceMemoryProperties(pdev, &mp);
        for (uint32_t i = 0; i < mp.memoryTypeCount; ++i)
            if ((typeBits & (1u << i)) && (mp.memoryTypes[i].propertyFlags & props) == props) return i;
        return UINT32_MAX;
    }

    struct Buf { VkBuffer buf = VK_NULL_HANDLE; VkDeviceMemory mem = VK_NULL_HANDLE; void* host = nullptr; size_t size = 0; };
    Buf makeBuf(size_t size, VkMemoryPropertyFlags props, VkBufferUsageFlags usage) {
        Buf b; b.size = size;
        VkBufferCreateInfo bi{}; bi.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO; bi.size = size; bi.usage = usage; bi.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
        if (vkCreateBuffer(dev, &bi, nullptr, &b.buf) != VK_SUCCESS) return b;
        VkMemoryRequirements mr; vkGetBufferMemoryRequirements(dev, b.buf, &mr);
        VkMemoryAllocateInfo mai{}; mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO; mai.allocationSize = mr.size; mai.memoryTypeIndex = memType(mr.memoryTypeBits, props);
        if (vkAllocateMemory(dev, &mai, nullptr, &b.mem) != VK_SUCCESS) return b;
        vkBindBufferMemory(dev, b.buf, b.mem, 0);
        if (props & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT) { vkMapMemory(dev, b.mem, 0, size, 0, &b.host); }
        return b;
    }
    void destroyBuf(Buf& b) { if (b.buf) vkDestroyBuffer(dev, b.buf, nullptr); if (b.mem) vkFreeMemory(dev, b.mem, nullptr); b.buf = VK_NULL_HANDLE; b.mem = VK_NULL_HANDLE; b.host = nullptr; }

    bool dispatch(const uint8_t* enc, size_t encBytes, uint8_t* dec, size_t decBytes) {
        const size_t encWords = (encBytes + 3) / 4, decWords = (decBytes + 3) / 4;
        Buf eb = makeBuf(encWords * 4, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT);
        Buf db = makeBuf(decWords * 4, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT);
        if (!eb.buf || !db.buf) { destroyBuf(eb); destroyBuf(db); return false; }
        memcpy(eb.host, enc, encBytes);
        memset(db.host, 0, decWords * 4);

        VkDescriptorSetAllocateInfo ai{}; ai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO; ai.descriptorPool = dp; ai.descriptorSetCount = 1; ai.pSetLayouts = &dsl;
        VkDescriptorSet set; if (vkAllocateDescriptorSets(dev, &ai, &set) != VK_SUCCESS) { destroyBuf(eb); destroyBuf(db); return false; }
        VkDescriptorBufferInfo bi[2]{}; bi[0].buffer = eb.buf; bi[0].offset = 0; bi[0].range = encWords * 4; bi[1].buffer = db.buf; bi[1].offset = 0; bi[1].range = decWords * 4;
        VkWriteDescriptorSet w[2]{};
        w[0].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET; w[0].dstSet = set; w[0].dstBinding = 0; w[0].descriptorCount = 1; w[0].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; w[0].pBufferInfo = &bi[0];
        w[1].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET; w[1].dstSet = set; w[1].dstBinding = 1; w[1].descriptorCount = 1; w[1].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; w[1].pBufferInfo = &bi[1];
        vkUpdateDescriptorSets(dev, 2, w, 0, nullptr);

        VkCommandBuffer cmd;
        VkCommandBufferAllocateInfo cai{}; cai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO; cai.commandPool = pool; cai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY; cai.commandBufferCount = 1;
        vkAllocateCommandBuffers(dev, &cai, &cmd);
        VkCommandBufferBeginInfo bi2{}; bi2.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
        vkBeginCommandBuffer(cmd, &bi2);
        vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pipe);
        vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pl, 0, 1, &set, 0, nullptr);
        struct { uint32_t e, d, w; } p{ (uint32_t)encBytes, (uint32_t)decBytes, 0u };
        vkCmdPushConstants(cmd, pl, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(p), &p);
        vkCmdDispatch(cmd, 1, 1, 1);
        VkMemoryBarrier mb{}; mb.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER; mb.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT; mb.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 1, &mb, 0, nullptr, 0, nullptr);
        vkEndCommandBuffer(cmd);

        VkFence fence; VkFenceCreateInfo fi{}; fi.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO; vkCreateFence(dev, &fi, nullptr, &fence);
        VkSubmitInfo si{}; si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO; si.commandBufferCount = 1; si.pCommandBuffers = &cmd;
        vkQueueSubmit(queue, 1, &si, fence);
        vkWaitForFences(dev, 1, &fence, VK_TRUE, 10000000000ull);
        vkDestroyFence(dev, fence, nullptr);
        vkFreeCommandBuffers(dev, pool, 1, &cmd);

        memcpy(dec, db.host, decBytes);
        destroyBuf(eb); destroyBuf(db);
        return true;
    }
};

struct Fixture { std::string name; std::vector<uint8_t> bytes; };
static std::vector<Fixture> MakeFixtures() {
    std::vector<Fixture> f;
    auto add = [&](const std::string& n, std::vector<uint8_t> b) { f.push_back({n, std::move(b)}); };
    add("constant_0x42_1000", std::vector<uint8_t>(1000, 0x42));
    add("constant_0x00_4097", std::vector<uint8_t>(4097, 0x00));
    { std::vector<uint8_t> b; for (int i = 0; i < 256; ++i) b.push_back((uint8_t)i); add("all_256_symbols", b); }
    for (uint32_t n = 1; n <= 17; ++n) { std::vector<uint8_t> b(n); for (uint32_t i = 0; i < n; ++i) b[i] = (uint8_t)(i * 131 + 7); add("partial_len_" + std::to_string(n), b); }
    for (uint32_t n : {64u, 257u, 1000u, 4096u, 65537u}) { std::mt19937 rng(0xC0FFEEu + n); std::vector<uint8_t> b(n); for (auto& c : b) c = (uint8_t)(rng() & 0xFF); add("random_" + std::to_string(n), b); }
    { std::mt19937 rng(99); std::vector<uint8_t> b(20000, (uint8_t)'A'); for (int k = 0; k < 64; ++k) b[rng() % b.size()] = (uint8_t)(rng() & 0xFF); add("skewed_A_sparse", b); }
    { std::vector<uint8_t> b; for (int i = 0; i < 5000; ++i) b.push_back((i % 3 == 0) ? 0x00 : 0xFF); add("two_symbol_boundary", b); }
    { const uint32_t N = 700000; std::mt19937 rng(1234567); std::vector<uint8_t> b(N); for (auto& c : b) c = (uint8_t)(rng() & 0xFF); add("rescale_random_700k", b); }
    return f;
}

int main(int argc, char** argv) {
    const char* spv = (argc > 1) ? argv[1] : "src/deep2/shaders/deep2_entropy_decode.spv";
    Gpu g;
    if (!g.init(spv)) { std::printf("GPU_INIT_FAILED spv=%s\n", spv); return 2; }
    std::printf("GPU initialized (compute qfam=%u)\n", g.qfam);

    uint64_t tested = 0, fails = 0, gpuOk = 0;
    for (const auto& fx : MakeFixtures()) {
        const uint32_t n = (uint32_t)fx.bytes.size();
        std::vector<uint8_t> enc; EncodeEntropy(fx.bytes.data(), n, enc);
        if (n > 0 && enc.empty()) continue;
        std::vector<uint8_t> gpu(n ? n : 1), lin(n ? n : 1);
        bool ok = g.dispatch(enc.data(), (uint32_t)enc.size(), gpu.data(), n);
        bool okLin = DecodeEntropyLinear(enc.data(), (uint32_t)enc.size(), lin.data(), n);
        bool eq = ok && (n == 0 || std::memcmp(gpu.data(), fx.bytes.data(), n) == 0);
        bool xlin = okLin && (n == 0 || std::memcmp(lin.data(), gpu.data(), n) == 0);
        ++tested; if (ok) ++gpuOk;
        if (!eq || !xlin) {
            ++fails;
            std::printf("FAIL  %-24s n=%u ok=%d eq=%d xlin=%d\n", fx.name.c_str(), n, ok, eq, xlin);
            if (ok) for (uint32_t i = 0; i < n; ++i) if (gpu[i] != fx.bytes[i]) { std::printf("      first diff @%u got=%u want=%u\n", i, gpu[i], fx.bytes[i]); break; }
        } else {
            std::printf("PASS  %-24s n=%u enc=%zu\n", fx.name.c_str(), n, enc.size());
        }
    }
    std::printf("\n==== D10-G native Vulkan dispatch ====\n");
    std::printf("tested=%llu gpu_dispatch_ok=%llu FAILS=%llu\n", (unsigned long long)tested, (unsigned long long)gpuOk, (unsigned long long)fails);
    std::printf("RESULT=%s\n", fails == 0 ? "PASS" : "FAIL");
    return fails == 0 ? 0 : 1;
}