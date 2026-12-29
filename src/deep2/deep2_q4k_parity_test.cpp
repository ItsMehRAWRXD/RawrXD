// ============================================================================
// deep2_q4k_parity_test.cpp
//
// Isolated production-kernel Q4_K GEMV parity fixture. Loads the AUTHORITATIVE
// deep2_qgemv.spv and compares the device output against an independent scalar
// FP32 dequantization oracle (w = d*s_g*q - dmin*m_g; y = sum w*x).
//
// Q4_K block layout (authoritative, 144 bytes, 256 weights, 8 subblocks of 32):
//   offset 0  : uint16 d      (FP16)
//   offset 2  : uint16 dmin   (FP16)
//   offset 4  : uint8  scales[12]  (packed 6-bit scales + minimums)
//   offset 16 : uint8  qs[128]     (interleaved low/high nibbles)
//
// The production shader quantizes the activation to Q8_K, so the device result
// equals the Q4_K x Q8_K integer dot and differs from the pure-FP32 oracle by
// activation-quantization error (~1e-3 relative). Tolerances account for that;
// a gross addressing/scale/min defect (e.g. cosine 0.857) is detected.
//
// Build (MSVC, from repo root, after vcvars64.bat):
//   cl /nologo /D NOMINMAX /std:c++17 /O2 /EHsc /I src /I "%VULKAN_SDK%\Include" ^
//      src\deep2\deep2_q4k_parity_test.cpp /Fe:bin\Release\deep2_q4k_parity_test.exe ^
//      /link "%VULKAN_SDK%\Lib\vulkan-1.lib"
// ============================================================================
#define VK_USE_PLATFORM_WIN32_KHR
#include <vulkan/vulkan.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cmath>
#include <vector>
#include <string>
#include <random>

// ---- FP16 conversion (software) --------------------------------------------
static float h2f(uint16_t h) {
    uint32_t sign = (h >> 15) & 1u, exp = (h >> 10) & 0x1Fu, mant = h & 0x3FFu, f;
    if (exp == 0) {
        if (mant == 0) f = sign << 31;
        else { exp = 127 - 15 + 1; while ((mant & 0x400u) == 0) { mant <<= 1; exp--; } mant &= 0x3FFu; f = (sign << 31) | (exp << 23) | (mant << 13); }
    } else if (exp == 0x1Fu) f = (sign << 31) | (0xFFu << 23) | (mant << 13);
    else f = (sign << 31) | ((exp - 15 + 127) << 23) | (mant << 13);
    float out; std::memcpy(&out, &f, 4); return out;
}
static uint16_t f2h(float fl) {
    uint32_t f; std::memcpy(&f, &fl, 4);
    uint32_t sign = (f >> 16) & 0x8000u;
    int32_t exp = (int32_t)((f >> 23) & 0xFFu) - 127 + 15;
    uint32_t mant = f & 0x7FFFFFu;
    if (exp <= 0) return (uint16_t)sign;
    if (exp >= 31) return (uint16_t)(sign | 0x7C00u);
    uint32_t m = mant >> 13; if (mant & 0x1000u) m++;
    return (uint16_t)(sign | (exp << 10) | m);
}

// ---- Authoritative Q4_K unpacking ------------------------------------------
static inline void unpack_scale_min(unsigned g, const uint8_t* p, uint8_t& scale, uint8_t& minimum) {
    if (g < 4) { scale = p[g] & 63; minimum = p[g + 4] & 63; }
    else {
        scale = (p[g + 4] & 15) | ((p[g - 4] >> 6) << 4);
        minimum = (p[g + 4] >> 4) | ((p[g] >> 6) << 4);
    }
}
struct Q4KBlock { uint16_t d, dmin; uint8_t scales[12]; uint8_t qs[128]; };
static_assert(sizeof(Q4KBlock) == 144, "Q4K block must be 144 bytes");
static inline uint8_t unpack_q4k(const Q4KBlock& b, unsigned i) {
    const unsigned group = i / 32, lane = i % 32;
    const uint8_t packed = b.qs[(group / 2) * 32 + lane];
    return (group & 1) ? (packed >> 4) : (packed & 15);
}

// ---- CPU FP32 oracle --------------------------------------------------------
static void cpu_oracle(const std::vector<Q4KBlock>& blocks, uint32_t rows, uint32_t cols,
                       const std::vector<float>& x, std::vector<float>& y) {
    const uint32_t bpr = cols / 256;
    for (uint32_t r = 0; r < rows; ++r) {
        float sum = 0.0f;
        for (uint32_t b = 0; b < bpr; ++b) {
            const Q4KBlock& blk = blocks[(size_t)r * bpr + b];
            const float d = h2f(blk.d), dmin = h2f(blk.dmin);
            for (unsigned g = 0; g < 8; ++g) {
                uint8_t sc, mn; unpack_scale_min(g, blk.scales, sc, mn);
                const float ds = d * (float)sc, dm = dmin * (float)mn;
                const size_t base = (size_t)b * 256 + g * 32;
                for (unsigned lane = 0; lane < 32; ++lane) {
                    const float w = ds * (float)unpack_q4k(blk, g * 32 + lane) - dm;
                    sum += w * x[base + lane];
                }
            }
        }
        y[r] = sum;
    }
}

// ---- Authoritative Q6_K unpacking (210-byte block, 256 weights) ------------
struct Q6KBlock { uint8_t ql[128]; uint8_t qh[64]; int8_t scales[16]; uint16_t d; };
static_assert(sizeof(Q6KBlock) == 210, "Q6K block must be 210 bytes");
static void cpu_oracle_q6k(const std::vector<Q6KBlock>& blocks, uint32_t rows, uint32_t cols,
                           const std::vector<float>& x, std::vector<float>& y) {
    // Authoritative ggml dequantize_row_q6_K layout (ggml-quants.c:1773).
    // QK_K=256 values per block are stored as TWO 128-value halves: the outer
    // n loop advances ql by 64, qh by 32, scales by 8 for the second half.
    // Omitting it sums only columns 0..127 of every 256-block, which yields
    // cos ~= 1/sqrt(2) against the full 256-lane GPU reduction (the R5-A3
    // false-negative: the production shader was correct, the oracle was not).
    const uint32_t bpr = cols / 256;
    for (uint32_t r = 0; r < rows; ++r) {
        float sum = 0.0f;
        for (uint32_t b = 0; b < bpr; ++b) {
            const Q6KBlock& blk = blocks[(size_t)r * bpr + b];
            const float d = h2f(blk.d);
            const uint8_t* ql = blk.ql;
            const uint8_t* qh = blk.qh;
            const int8_t* sc = blk.scales;
            for (int n = 0; n < 256; n += 128) {
                const size_t base = (size_t)b * 256 + (size_t)n;
                for (unsigned l = 0; l < 32; ++l) {
                    const int is = (int)(l / 16);
                    const int q1 = ((ql[l] & 0xF) | (((qh[l] >> 0) & 3) << 4)) - 32;
                    const int q2 = ((ql[l + 32] & 0xF) | (((qh[l] >> 2) & 3) << 4)) - 32;
                    const int q3 = ((ql[l] >> 4) | (((qh[l] >> 4) & 3) << 4)) - 32;
                    const int q4 = ((ql[l + 32] >> 4) | (((qh[l] >> 6) & 3) << 4)) - 32;
                    sum += d * (float)sc[is + 0] * (float)q1 * x[base + l];
                    sum += d * (float)sc[is + 2] * (float)q2 * x[base + l + 32];
                    sum += d * (float)sc[is + 4] * (float)q3 * x[base + l + 64];
                    sum += d * (float)sc[is + 6] * (float)q4 * x[base + l + 96];
                }
                ql += 64; qh += 32; sc += 8;
            }
        }
        y[r] = sum;
    }
}

// ---- Minimal Vulkan harness (3 storage buffers, push constants) ------------
struct Gpu {
    VkInstance inst = VK_NULL_HANDLE; VkPhysicalDevice pdev = VK_NULL_HANDLE; VkDevice dev = VK_NULL_HANDLE;
    VkQueue queue = VK_NULL_HANDLE; uint32_t qfam = 0; VkCommandPool pool = VK_NULL_HANDLE;
    VkDescriptorSetLayout dsl = VK_NULL_HANDLE; VkPipelineLayout pl = VK_NULL_HANDLE; VkPipeline pipe = VK_NULL_HANDLE;
    VkDescriptorPool dp = VK_NULL_HANDLE;
    uint32_t type = 12;  // 12 = Q4_K, 14 = Q6_K
    bool init(const char* spv) {
        VkApplicationInfo ai{}; ai.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO; ai.pApplicationName = "q4k"; ai.apiVersion = VK_API_VERSION_1_1;
        VkInstanceCreateInfo ici{}; ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO; ici.pApplicationInfo = &ai;
        if (vkCreateInstance(&ici, nullptr, &inst) != VK_SUCCESS) return false;
        uint32_t n = 0; vkEnumeratePhysicalDevices(inst, &n, nullptr); if (!n) return false;
        std::vector<VkPhysicalDevice> pd(n); vkEnumeratePhysicalDevices(inst, &n, pd.data()); pdev = pd[0];
        uint32_t qn = 0; vkGetPhysicalDeviceQueueFamilyProperties(pdev, &qn, nullptr);
        std::vector<VkQueueFamilyProperties> qp(qn); vkGetPhysicalDeviceQueueFamilyProperties(pdev, &qn, qp.data());
        for (uint32_t i = 0; i < qn; ++i) if (qp[i].queueFlags & VK_QUEUE_COMPUTE_BIT) { qfam = i; break; }
        float pr = 1.0f; VkDeviceQueueCreateInfo qci{}; qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO; qci.queueFamilyIndex = qfam; qci.queueCount = 1; qci.pQueuePriorities = &pr;
        VkDeviceCreateInfo dci{}; dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO; dci.queueCreateInfoCount = 1; dci.pQueueCreateInfos = &qci;
        if (vkCreateDevice(pdev, &dci, nullptr, &dev) != VK_SUCCESS) return false;
        vkGetDeviceQueue(dev, qfam, 0, &queue);
        VkCommandPoolCreateInfo pci{}; pci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO; pci.queueFamilyIndex = qfam;
        if (vkCreateCommandPool(dev, &pci, nullptr, &pool) != VK_SUCCESS) return false;
        VkDescriptorSetLayoutBinding b[3]{};
        for (uint32_t i = 0; i < 3; ++i) { b[i].binding = i; b[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; b[i].descriptorCount = 1; b[i].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT; }
        VkDescriptorSetLayoutCreateInfo dli{}; dli.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO; dli.bindingCount = 3; dli.pBindings = b;
        if (vkCreateDescriptorSetLayout(dev, &dli, nullptr, &dsl) != VK_SUCCESS) return false;
        VkPushConstantRange pcr{}; pcr.stageFlags = VK_SHADER_STAGE_COMPUTE_BIT; pcr.offset = 0; pcr.size = 20;
        VkPipelineLayoutCreateInfo pli{}; pli.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO; pli.setLayoutCount = 1; pli.pSetLayouts = &dsl; pli.pushConstantRangeCount = 1; pli.pPushConstantRanges = &pcr;
        if (vkCreatePipelineLayout(dev, &pli, nullptr, &pl) != VK_SUCCESS) return false;
        FILE* f = fopen(spv, "rb"); if (!f) return false; fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
        std::vector<uint32_t> code((size_t)sz / 4); if (fread(code.data(), 1, (size_t)sz, f) != (size_t)sz) { fclose(f); return false; } fclose(f);
        VkShaderModuleCreateInfo smi{}; smi.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO; smi.codeSize = (size_t)sz; smi.pCode = code.data();
        VkShaderModule mod; if (vkCreateShaderModule(dev, &smi, nullptr, &mod) != VK_SUCCESS) return false;
        VkComputePipelineCreateInfo cpci{}; cpci.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO; cpci.layout = pl; cpci.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO; cpci.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT; cpci.stage.module = mod; cpci.stage.pName = "main";
        VkResult r = vkCreateComputePipelines(dev, VK_NULL_HANDLE, 1, &cpci, nullptr, &pipe); vkDestroyShaderModule(dev, mod, nullptr); if (r != VK_SUCCESS) return false;
        VkDescriptorPoolSize ps{}; ps.type = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; ps.descriptorCount = 1024;
        VkDescriptorPoolCreateInfo dpi{}; dpi.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO; dpi.maxSets = 1024; dpi.poolSizeCount = 1; dpi.pPoolSizes = &ps;
        if (vkCreateDescriptorPool(dev, &dpi, nullptr, &dp) != VK_SUCCESS) return false;
        return true;
    }
    uint32_t memType(uint32_t bits, VkMemoryPropertyFlags props) {
        VkPhysicalDeviceMemoryProperties mp; vkGetPhysicalDeviceMemoryProperties(pdev, &mp);
        for (uint32_t i = 0; i < mp.memoryTypeCount; ++i) if ((bits & (1u << i)) && (mp.memoryTypes[i].propertyFlags & props) == props) return i;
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
        if (props & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT) vkMapMemory(dev, b.mem, 0, size, 0, &b.host);
        return b;
    }
    void destroyBuf(Buf& b) { if (b.buf) vkDestroyBuffer(dev, b.buf, nullptr); if (b.mem) vkFreeMemory(dev, b.mem, nullptr); b.buf = VK_NULL_HANDLE; b.mem = VK_NULL_HANDLE; b.host = nullptr; }
    bool dispatch(const std::vector<char>& packed, const std::vector<float>& x, std::vector<float>& y, uint32_t rows, uint32_t cols) {
        // Bounded device-local staging: one reusable weight tile + one staging
        // buffer, per-tile submit (production WHA contract). No full-tensor
        // host-visible allocation.
        const size_t rowBytes = (size_t)(cols / 256) * (type == 14 ? 210 : 144);
        const size_t budget = 16ULL * 1024ULL * 1024ULL;
        uint32_t rowsPerTile = rowBytes ? (uint32_t)(budget / rowBytes) : rows;
        if (rowsPerTile == 0) rowsPerTile = 1;
        const size_t tileBytes = (size_t)rowsPerTile * rowBytes;
        Buf wb = makeBuf(tileBytes, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT);
        Buf st = makeBuf(tileBytes, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, VK_BUFFER_USAGE_TRANSFER_SRC_BIT);
        Buf xb = makeBuf(x.size() * 4, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT);
        Buf yb = makeBuf(y.size() * 4, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT);
        if (!wb.buf || !st.buf || !xb.buf || !yb.buf) { destroyBuf(wb); destroyBuf(st); destroyBuf(xb); destroyBuf(yb); return false; }
        std::memcpy(xb.host, x.data(), x.size() * 4);
        std::memset(yb.host, 0, y.size() * 4);
        VkDescriptorBufferInfo xbi{}; xbi.buffer = xb.buf; xbi.range = x.size() * 4;
        for (uint32_t first = 0; first < rows; first += rowsPerTile) {
            uint32_t tileRows = (std::min)(rowsPerTile, rows - first);
            const size_t srcOff = (size_t)first * rowBytes;
            const size_t copyBytes = (size_t)tileRows * rowBytes;
            std::memcpy(st.host, packed.data() + srcOff, copyBytes);
            VkDescriptorSet set;
            { VkDescriptorSetAllocateInfo ai{}; ai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO; ai.descriptorPool = dp; ai.descriptorSetCount = 1; ai.pSetLayouts = &dsl;
              if (vkAllocateDescriptorSets(dev, &ai, &set) != VK_SUCCESS) { destroyBuf(wb); destroyBuf(st); destroyBuf(xb); destroyBuf(yb); return false; } }
            VkDescriptorBufferInfo wbi{}; wbi.buffer = wb.buf; wbi.range = copyBytes;
            VkDescriptorBufferInfo obi{}; obi.buffer = yb.buf; obi.offset = (VkDeviceSize)first * sizeof(float); obi.range = (VkDeviceSize)tileRows * sizeof(float);
            VkWriteDescriptorSet w[3]{};
            w[0] = { VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, nullptr, set, 0u, 0u, 1u, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, nullptr, &wbi, nullptr };
            w[1] = { VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, nullptr, set, 1u, 0u, 1u, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, nullptr, &xbi, nullptr };
            w[2] = { VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, nullptr, set, 2u, 0u, 1u, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, nullptr, &obi, nullptr };
            vkUpdateDescriptorSets(dev, 3, w, 0, nullptr);
            VkCommandBuffer cmd; VkCommandBufferAllocateInfo cai{}; cai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO; cai.commandPool = pool; cai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY; cai.commandBufferCount = 1;
            vkAllocateCommandBuffers(dev, &cai, &cmd);
            VkCommandBufferBeginInfo bi2{}; bi2.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO; vkBeginCommandBuffer(cmd, &bi2);
            VkBufferCopy bc{}; bc.size = copyBytes;
            vkCmdCopyBuffer(cmd, st.buf, wb.buf, 1, &bc);
            VkMemoryBarrier tb{}; tb.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER; tb.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT; tb.dstAccessMask = VK_ACCESS_SHADER_READ_BIT;
            vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, 0, 1, &tb, 0, nullptr, 0, nullptr);
            vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pipe);
            uint32_t pc2[5] = { type, tileRows, cols, (uint32_t)copyBytes, 0u };
            vkCmdPushConstants(cmd, pl, VK_SHADER_STAGE_COMPUTE_BIT, 0, 20, pc2);
            vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pl, 0, 1, &set, 0, nullptr);
            vkCmdDispatch(cmd, tileRows, 1, 1);
            VkMemoryBarrier mb{}; mb.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER; mb.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT; mb.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
            vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_HOST_BIT, 0, 1, &mb, 0, nullptr, 0, nullptr);
            vkEndCommandBuffer(cmd);
            VkFence fence; VkFenceCreateInfo fi{}; fi.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO; vkCreateFence(dev, &fi, nullptr, &fence);
            VkSubmitInfo si{}; si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO; si.commandBufferCount = 1; si.pCommandBuffers = &cmd;
            vkQueueSubmit(queue, 1, &si, fence); vkWaitForFences(dev, 1, &fence, VK_TRUE, 10000000000ull);
            vkDestroyFence(dev, fence, nullptr); vkFreeCommandBuffers(dev, pool, 1, &cmd);
        }
        std::memcpy(y.data(), yb.host, y.size() * 4);
        destroyBuf(wb); destroyBuf(st); destroyBuf(xb); destroyBuf(yb);
        return true;
    }
};

static std::vector<Q4KBlock> genBlocks(uint32_t rows, uint32_t cols, uint32_t seed) {
    const uint32_t bpr = cols / 256;
    std::mt19937 rng(seed);
    std::uniform_real_distribution<float> ddist(-0.05f, 0.05f), mindist(0.0f, 0.05f);
    std::vector<Q4KBlock> blocks((size_t)rows * bpr);
    for (auto& blk : blocks) {
        blk.d = f2h(ddist(rng));
        blk.dmin = f2h(mindist(rng));
        for (int i = 0; i < 12; ++i) blk.scales[i] = (uint8_t)(rng() & 0xFF);
        for (int i = 0; i < 128; ++i) blk.qs[i] = (uint8_t)(rng() & 0xFF);
    }
    return blocks;
}

static int runCase(Gpu& g, const char* name, const std::vector<Q4KBlock>& blocks,
                   const std::vector<float>& x, uint32_t rows, uint32_t cols) {
    std::vector<char> packed((const char*)blocks.data(), (const char*)blocks.data() + blocks.size() * sizeof(Q4KBlock));
    std::vector<float> y(rows, 0.0f), ref(rows, 0.0f);
    cpu_oracle(blocks, rows, cols, x, ref);
    if (!g.dispatch(packed, x, y, rows, cols)) { std::printf("FAIL  %-22s gpu_dispatch_failed\n", name); return 1; }
    double maxAbs = 0, sumSq = 0, dot = 0, na = 0, nb = 0; int argA = 0, argB = 0; double bA = -1e30, bB = -1e30;
    for (uint32_t i = 0; i < rows; ++i) {
        double d = (double)y[i] - (double)ref[i]; if (std::fabs(d) > maxAbs) maxAbs = std::fabs(d);
        sumSq += d * d; dot += (double)y[i] * ref[i]; na += (double)y[i] * y[i]; nb += (double)ref[i] * ref[i];
        if (ref[i] > bA) { bA = ref[i]; argA = (int)i; } if (y[i] > bB) { bB = y[i]; argB = (int)i; }
    }
    double rmse = std::sqrt(sumSq / rows);
    double cos = (na < 1e-30 && nb < 1e-30) ? 1.0 : dot / (std::sqrt(na) * std::sqrt(nb) + 1e-30);
    const bool ok = (cos > 0.9999) && (maxAbs < 0.05);
    std::printf("%s  %-22s rows=%u maxAbs=%.3e RMSE=%.3e cos=%.6f argmax(cpu=%d gpu=%d)\n",
                ok ? "PASS" : "FAIL", name, rows, maxAbs, rmse, cos, argA, argB);
    return ok ? 0 : 1;
}

static std::vector<Q6KBlock> genQ6KBlocks(uint32_t rows, uint32_t cols, uint32_t seed) {
    const uint32_t bpr = cols / 256;
    std::mt19937 rng(seed);
    std::uniform_real_distribution<float> ddist(-0.05f, 0.05f);
    std::vector<Q6KBlock> blocks((size_t)rows * bpr);
    for (auto& blk : blocks) {
        for (int i = 0; i < 128; ++i) blk.ql[i] = (uint8_t)(rng() & 0xFF);
        for (int i = 0; i < 64; ++i) blk.qh[i] = (uint8_t)(rng() & 0xFF);
        for (int i = 0; i < 16; ++i) blk.scales[i] = (int8_t)(rng() & 0xFF);
        blk.d = f2h(ddist(rng));
    }
    return blocks;
}

static int runCaseQ6K(Gpu& g, const char* name, const std::vector<Q6KBlock>& blocks,
                      const std::vector<float>& x, uint32_t rows, uint32_t cols) {
    g.type = 14;
    std::vector<char> packed((const char*)blocks.data(), (const char*)blocks.data() + blocks.size() * sizeof(Q6KBlock));
    std::vector<float> y(rows, 0.0f), ref(rows, 0.0f);
    cpu_oracle_q6k(blocks, rows, cols, x, ref);
    if (!g.dispatch(packed, x, y, rows, cols)) { std::printf("FAIL  %-22s gpu_dispatch_failed\n", name); return 1; }
    double maxAbs = 0, sumSq = 0, dot = 0, na = 0, nb = 0; int argA = 0, argB = 0; double bA = -1e30, bB = -1e30;
    for (uint32_t i = 0; i < rows; ++i) {
        double d = (double)y[i] - (double)ref[i]; if (std::fabs(d) > maxAbs) maxAbs = std::fabs(d);
        sumSq += d * d; dot += (double)y[i] * ref[i]; na += (double)y[i] * y[i]; nb += (double)ref[i] * ref[i];
        if (ref[i] > bA) { bA = ref[i]; argA = (int)i; } if (y[i] > bB) { bB = y[i]; argB = (int)i; }
    }
    double rmse = std::sqrt(sumSq / rows);
    double cos = (na < 1e-30 && nb < 1e-30) ? 1.0 : dot / (std::sqrt(na) * std::sqrt(nb) + 1e-30);
    double maxRef = 0; for (uint32_t i = 0; i < rows; ++i) maxRef = (std::max)(maxRef, std::fabs((double)ref[i]));
    // Q6_K uses pure FP32 dequant on both sides (no Q8 activation error), so
    // require both scale-invariant direction (cos) and a relative magnitude
    // bound. The relative bound makes single-row cases meaningful (cos is
    // sign-only for one element).
    const bool ok = (cos > 0.9999) && (maxAbs <= 1e-3 * (maxRef + 1.0));
    std::printf("%s  %-22s rows=%u maxAbs=%.3e RMSE=%.3e cos=%.6f argmax(cpu=%d gpu=%d)\n",
                ok ? "PASS" : "FAIL", name, rows, maxAbs, rmse, cos, argA, argB);
    return ok ? 0 : 1;
}

int main(int argc, char** argv) {
    const char* spv = (argc > 1) ? argv[1] : "src/deep2/shaders/deep2_qgemv.spv";
    Gpu g; if (!g.init(spv)) { std::printf("GPU_INIT_FAILED spv=%s\n", spv); return 2; }
    std::printf("GPU initialized (compute qfam=%u)\n", g.qfam);
    int fails = 0;
    // Small fixtures (1 row, 1 block = 256 cols) to isolate addressing/scale/min.
    {
        const uint32_t rows = 1, cols = 256;
        auto blocks = genBlocks(rows, cols, 1);
        std::vector<float> zero(cols, 0.0f), onehot(cols, 0.0f), alt(cols), cst(cols, 1.0f);
        onehot[0] = 1.0f;
        for (uint32_t i = 0; i < cols; ++i) alt[i] = (i & 1) ? -1.0f : 1.0f;
        fails += runCase(g, "zero_input", blocks, zero, rows, cols);
        fails += runCase(g, "onehot_input", blocks, onehot, rows, cols);
        fails += runCase(g, "alternating", blocks, alt, rows, cols);
        fails += runCase(g, "constant", blocks, cst, rows, cols);
    }
    // Production-sized fixture: 3072 rows x 6144 cols.
    {
        const uint32_t rows = 3072, cols = 6144;
        auto blocks = genBlocks(rows, cols, 7);
        std::mt19937 rng(11); std::uniform_real_distribution<float> d(-1.0f, 1.0f);
        std::vector<float> x(cols); for (auto& v : x) v = d(rng);
        fails += runCase(g, "full_3072x6144", blocks, x, rows, cols);
    }
    // LM-head geometry (multi-tile, host-visible-budget-friendly): 40000 x 3072.
    {
        const uint32_t rows = 40000, cols = 3072;
        auto blocks = genBlocks(rows, cols, 13);
        std::mt19937 rng(17); std::uniform_real_distribution<float> d(-1.0f, 1.0f);
        std::vector<float> x(cols); for (auto& v : x) v = d(rng);
        fails += runCase(g, "lmhead_40000x3072", blocks, x, rows, cols);
    }
    // Q6_K (type 14) — the actual LM-head quantization.
    {
        g.type = 12;
        const uint32_t rows = 1, cols = 256;
        auto blocks = genQ6KBlocks(rows, cols, 21);
        std::vector<float> x(cols, 1.0f);
        fails += runCaseQ6K(g, "q6k_onehot", blocks, x, rows, cols);
    }
    {
        const uint32_t rows = 40000, cols = 3072;
        auto blocks = genQ6KBlocks(rows, cols, 23);
        std::mt19937 rng(29); std::uniform_real_distribution<float> d(-1.0f, 1.0f);
        std::vector<float> x(cols); for (auto& v : x) v = d(rng);
        fails += runCaseQ6K(g, "q6k_40000x3072", blocks, x, rows, cols);
    }
    // Production LM-head geometry: full 200064-row Q6_K output.weight with the
    // real rowStride=2520 (12 blocks/row x 210). At the 16 MiB staging budget,
    // rowsPerTile = 6553, so the final tile is PARTIAL (200064 - 30*6553 = 3474
    // rows). This exercises complete output coverage, partial-tile handling,
    // per-tile source/dest offsets and descriptor alignment end to end.
    {
        const uint32_t rows = 200064, cols = 3072;
        auto blocks = genQ6KBlocks(rows, cols, 31);
        std::mt19937 rng(37); std::uniform_real_distribution<float> d(-1.0f, 1.0f);
        std::vector<float> x(cols); for (auto& v : x) v = d(rng);
        fails += runCaseQ6K(g, "q6k_200064x3072", blocks, x, rows, cols);
    }
    std::printf("\n==== Q4_K production-kernel parity ====\nRESULT=%s (failures=%d)\n", fails == 0 ? "PASS" : "FAIL", fails);
    return fails == 0 ? 0 : 1;
}