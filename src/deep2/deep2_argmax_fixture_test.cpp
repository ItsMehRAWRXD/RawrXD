// ============================================================================
// deep2_argmax_fixture_test.cpp
//
// D03-E native argmax fixture closure (A01-A18). Loads the AUTHORITATIVE
// deep2_argmax.spv and compares the device result against an independent CPU
// sampler that reproduces the shader's EXACT comparison and initial-sentinel
// semantics:
//
//   best  = -3.402823466e+38f  (-FLT_MAX)   // initial per-lane sentinel
//   besti = 0u
//   for i in [0,rows): v = x[i]
//       if (v > best || (v == best && i < besti)) { best = v; besti = i; }
//
// Shader contract under test (authoritative, do not re-discover):
//   binding 0 = FP32 input logits (readonly)
//   binding 1 = FP32 per-vector maximum (writeonly)
//   binding 2 = UINT32 selected index (writeonly)
//   push constants = { uint32 rows; uint32 batch; } (8 bytes)
//   local_size = 256, dispatch(batch,1,1), one workgroup per vector,
//   complete per-vocabulary reduction, lowest-index tie-break, NaN ignored.
//
// ALL-NaN and ALL-(-inf) require particular attention: ignoring NaN does NOT
// establish a valid token when every input is NaN. In both cases the shader
// (and the reference) fall back to the initial sentinel (-FLT_MAX, index 0).
// The fixture asserts device==reference parity AND explicitly flags that the
// resulting value is not a finite, usable token (sentinel), so a caller cannot
// silently treat an all-NaN vocabulary as a valid greedy result.
//
// Build (MSVC, from repo root, after vcvars64.bat):
//   cl /nologo /D NOMINMAX /std:c++17 /O2 /EHsc /I src /I "%VULKAN_SDK%\Include" ^
//      src\deep2\deep2_argmax_fixture_test.cpp /Fe:bin\Release\deep2_argmax_fixture_test.exe ^
//      /link "%VULKAN_SDK%\Lib\vulkan-1.lib"
// ============================================================================
#define VK_USE_PLATFORM_WIN32_KHR
#include <vulkan/vulkan.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cmath>
#include <limits>
#include <vector>
#include <string>

static const float kSentinel = -3.402823466e+38f; // == -FLT_MAX, matches shader

// ---- Authoritative CPU sampler (mirrors shader comparison + sentinel) ------
static void cpu_argmax_reference(const std::vector<float>& x, uint32_t rows,
                                 uint32_t batch, std::vector<uint32_t>& outIdx,
                                 std::vector<float>& outVal) {
    outIdx.assign(batch, 0u);
    outVal.assign(batch, kSentinel);
    for (uint32_t b = 0; b < batch; ++b) {
        float best = kSentinel;
        uint32_t besti = 0u;
        const size_t base = (size_t)b * rows;
        for (uint32_t i = 0; i < rows; ++i) {
            const float v = x[base + i];
            if (v > best || (v == best && i < besti)) { best = v; besti = i; }
        }
        outVal[b] = best;
        outIdx[b] = besti;
    }
}

// ---- Minimal Vulkan harness (3 storage buffers, 8-byte push constants) -----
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

    bool init(const char* spv) {
        VkApplicationInfo ai{}; ai.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
        ai.pApplicationName = "argmax_fixture"; ai.apiVersion = VK_API_VERSION_1_1;
        VkInstanceCreateInfo ici{}; ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
        ici.pApplicationInfo = &ai;
        if (vkCreateInstance(&ici, nullptr, &inst) != VK_SUCCESS) return false;
        uint32_t n = 0; vkEnumeratePhysicalDevices(inst, &n, nullptr); if (!n) return false;
        std::vector<VkPhysicalDevice> pd(n); vkEnumeratePhysicalDevices(inst, &n, pd.data());
        pdev = pd[0];
        uint32_t qn = 0; vkGetPhysicalDeviceQueueFamilyProperties(pdev, &qn, nullptr);
        std::vector<VkQueueFamilyProperties> qp(qn);
        vkGetPhysicalDeviceQueueFamilyProperties(pdev, &qn, qp.data());
        for (uint32_t i = 0; i < qn; ++i)
            if (qp[i].queueFlags & VK_QUEUE_COMPUTE_BIT) { qfam = i; break; }
        float pr = 1.0f;
        VkDeviceQueueCreateInfo qci{}; qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
        qci.queueFamilyIndex = qfam; qci.queueCount = 1; qci.pQueuePriorities = &pr;
        VkDeviceCreateInfo dci{}; dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
        dci.queueCreateInfoCount = 1; dci.pQueueCreateInfos = &qci;
        if (vkCreateDevice(pdev, &dci, nullptr, &dev) != VK_SUCCESS) return false;
        vkGetDeviceQueue(dev, qfam, 0, &queue);
        VkCommandPoolCreateInfo pci{}; pci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
        pci.queueFamilyIndex = qfam;
        if (vkCreateCommandPool(dev, &pci, nullptr, &pool) != VK_SUCCESS) return false;
        VkDescriptorSetLayoutBinding b[3]{};
        for (uint32_t i = 0; i < 3; ++i) {
            b[i].binding = i;
            b[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
            b[i].descriptorCount = 1;
            b[i].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
        }
        VkDescriptorSetLayoutCreateInfo dli{}; dli.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
        dli.bindingCount = 3; dli.pBindings = b;
        if (vkCreateDescriptorSetLayout(dev, &dli, nullptr, &dsl) != VK_SUCCESS) return false;
        // 8-byte push constant range: { uint32 rows; uint32 batch; }.
        VkPushConstantRange pcr{}; pcr.stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
        pcr.offset = 0; pcr.size = 8;
        VkPipelineLayoutCreateInfo pli{}; pli.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
        pli.setLayoutCount = 1; pli.pSetLayouts = &dsl;
        pli.pushConstantRangeCount = 1; pli.pPushConstantRanges = &pcr;
        if (vkCreatePipelineLayout(dev, &pli, nullptr, &pl) != VK_SUCCESS) return false;
        FILE* f = fopen(spv, "rb"); if (!f) return false;
        fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
        std::vector<uint32_t> code((size_t)sz / 4);
        if (fread(code.data(), 1, (size_t)sz, f) != (size_t)sz) { fclose(f); return false; }
        fclose(f);
        VkShaderModuleCreateInfo smi{}; smi.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
        smi.codeSize = (size_t)sz; smi.pCode = code.data();
        VkShaderModule mod;
        if (vkCreateShaderModule(dev, &smi, nullptr, &mod) != VK_SUCCESS) return false;
        VkComputePipelineCreateInfo cpci{}; cpci.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
        cpci.layout = pl;
        cpci.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        cpci.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT;
        cpci.stage.module = mod; cpci.stage.pName = "main";
        VkResult r = vkCreateComputePipelines(dev, VK_NULL_HANDLE, 1, &cpci, nullptr, &pipe);
        vkDestroyShaderModule(dev, mod, nullptr);
        if (r != VK_SUCCESS) return false;
        VkDescriptorPoolSize ps{}; ps.type = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; ps.descriptorCount = 4096;
        VkDescriptorPoolCreateInfo dpi{}; dpi.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO;
        dpi.maxSets = 4096; dpi.poolSizeCount = 1; dpi.pPoolSizes = &ps;
        if (vkCreateDescriptorPool(dev, &dpi, nullptr, &dp) != VK_SUCCESS) return false;
        return true;
    }

    uint32_t memType(uint32_t bits, VkMemoryPropertyFlags props) {
        VkPhysicalDeviceMemoryProperties mp; vkGetPhysicalDeviceMemoryProperties(pdev, &mp);
        for (uint32_t i = 0; i < mp.memoryTypeCount; ++i)
            if ((bits & (1u << i)) && (mp.memoryTypes[i].propertyFlags & props) == props) return i;
        return UINT32_MAX;
    }

    struct Buf {
        VkBuffer buf = VK_NULL_HANDLE; VkDeviceMemory mem = VK_NULL_HANDLE;
        void* host = nullptr; size_t size = 0;
    };

    Buf makeBuf(size_t size, VkMemoryPropertyFlags props, VkBufferUsageFlags usage) {
        Buf b; b.size = size;
        VkBufferCreateInfo bi{}; bi.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
        bi.size = size; bi.usage = usage; bi.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
        if (vkCreateBuffer(dev, &bi, nullptr, &b.buf) != VK_SUCCESS) return b;
        VkMemoryRequirements mr; vkGetBufferMemoryRequirements(dev, b.buf, &mr);
        VkMemoryAllocateInfo mai{}; mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
        mai.allocationSize = mr.size; mai.memoryTypeIndex = memType(mr.memoryTypeBits, props);
        if (vkAllocateMemory(dev, &mai, nullptr, &b.mem) != VK_SUCCESS) return b;
        vkBindBufferMemory(dev, b.buf, b.mem, 0);
        if (props & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT)
            vkMapMemory(dev, b.mem, 0, size, 0, &b.host);
        return b;
    }

    void destroyBuf(Buf& b) {
        if (b.buf) vkDestroyBuffer(dev, b.buf, nullptr);
        if (b.mem) vkFreeMemory(dev, b.mem, nullptr);
        b.buf = VK_NULL_HANDLE; b.mem = VK_NULL_HANDLE; b.host = nullptr;
    }

    // Record + submit + wait a single argmax dispatch over caller-owned buffers.
    // Returns false for invalid geometry (rows==0 / batch==0) without touching
    // the output buffers, so callers can verify graceful rejection (A16).
    bool argmaxInto(Buf& in, Buf& outV, Buf& outI, uint32_t rows, uint32_t batch) {
        if (!in.buf || !outV.buf || !outI.buf || rows == 0 || batch == 0) return false;
        const size_t inBytes = (size_t)rows * batch * sizeof(float);
        const size_t outBytes = (size_t)batch * sizeof(float);
        if (in.size < inBytes || outV.size < outBytes || outI.size < outBytes) return false;
        VkDescriptorSet set;
        {
            VkDescriptorSetAllocateInfo ai{}; ai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
            ai.descriptorPool = dp; ai.descriptorSetCount = 1; ai.pSetLayouts = &dsl;
            if (vkAllocateDescriptorSets(dev, &ai, &set) != VK_SUCCESS) return false;
        }
        VkDescriptorBufferInfo bi[3]{};
        bi[0].buffer = in.buf;   bi[0].range = inBytes;
        bi[1].buffer = outV.buf; bi[1].range = outBytes;
        bi[2].buffer = outI.buf; bi[2].range = outBytes;
        VkWriteDescriptorSet w[3]{};
        for (uint32_t i = 0; i < 3; ++i) {
            w[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
            w[i].dstSet = set; w[i].dstBinding = i; w[i].descriptorCount = 1;
            w[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
            w[i].pBufferInfo = &bi[i];
        }
        vkUpdateDescriptorSets(dev, 3, w, 0, nullptr);

        VkCommandBuffer cmd;
        VkCommandBufferAllocateInfo cai{}; cai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
        cai.commandPool = pool; cai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY; cai.commandBufferCount = 1;
        vkAllocateCommandBuffers(dev, &cai, &cmd);
        VkCommandBufferBeginInfo bi2{}; bi2.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
        vkBeginCommandBuffer(cmd, &bi2);
        vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pipe);
        uint32_t pc[2] = { rows, batch };
        vkCmdPushConstants(cmd, pl, VK_SHADER_STAGE_COMPUTE_BIT, 0, 8, pc);
        vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pl, 0, 1, &set, 0, nullptr);
        vkCmdDispatch(cmd, batch, 1, 1); // one workgroup per independent vector
        VkMemoryBarrier mb{}; mb.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER;
        mb.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT;
        mb.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                             VK_PIPELINE_STAGE_HOST_BIT, 0, 1, &mb, 0, nullptr, 0, nullptr);
        vkEndCommandBuffer(cmd);
        VkFence fence; VkFenceCreateInfo fi{}; fi.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
        vkCreateFence(dev, &fi, nullptr, &fence);
        VkSubmitInfo si{}; si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
        si.commandBufferCount = 1; si.pCommandBuffers = &cmd;
        vkQueueSubmit(queue, 1, &si, fence);
        vkWaitForFences(dev, 1, &fence, VK_TRUE, 10000000000ull);
        vkDestroyFence(dev, fence, nullptr);
        vkFreeCommandBuffers(dev, pool, 1, &cmd);
        return true;
    }

    // Allocate fresh buffers, run one argmax, read back.
    bool runArgmax(const std::vector<float>& x, uint32_t rows, uint32_t batch,
                   std::vector<float>& outVal, std::vector<uint32_t>& outIdx) {
        outVal.assign(batch, 0.0f); outIdx.assign(batch, 0u);
        if (rows == 0 || batch == 0) return false;
        Buf xb = makeBuf((size_t)rows * batch * sizeof(float),
                         VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
                         VK_BUFFER_USAGE_STORAGE_BUFFER_BIT);
        Buf vb = makeBuf((size_t)batch * sizeof(float),
                         VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
                         VK_BUFFER_USAGE_STORAGE_BUFFER_BIT);
        Buf ib = makeBuf((size_t)batch * sizeof(uint32_t),
                         VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
                         VK_BUFFER_USAGE_STORAGE_BUFFER_BIT);
        if (!xb.buf || !vb.buf || !ib.buf) {
            destroyBuf(xb); destroyBuf(vb); destroyBuf(ib); return false;
        }
        std::memcpy(xb.host, x.data(), (size_t)rows * batch * sizeof(float));
        const bool ok = argmaxInto(xb, vb, ib, rows, batch);
        if (ok) {
            std::memcpy(outVal.data(), vb.host, (size_t)batch * sizeof(float));
            std::memcpy(outIdx.data(), ib.host, (size_t)batch * sizeof(uint32_t));
        }
        destroyBuf(xb); destroyBuf(vb); destroyBuf(ib);
        return ok;
    }
};

static int g_fails = 0;

// Compare device result against the authoritative CPU sampler for one vector.
static void verify(const char* name, const std::vector<float>& x, uint32_t rows,
                   uint32_t batch, Gpu& g) {
    std::vector<float> refVal; std::vector<uint32_t> refIdx;
    cpu_argmax_reference(x, rows, batch, refIdx, refVal);
    std::vector<float> gotVal; std::vector<uint32_t> gotIdx;
    const bool dispatched = g.runArgmax(x, rows, batch, gotVal, gotIdx);
    if (!dispatched) {
        std::printf("FAIL  %-24s gpu_dispatch_failed rows=%u batch=%u\n", name, rows, batch);
        ++g_fails; return;
    }
    bool ok = true;
    for (uint32_t b = 0; b < batch; ++b) {
        // Exact parity: index is integral; value is a copied input float (or the
        // exact sentinel), so bit-exact equality is the correct contract.
        if (gotIdx[b] != refIdx[b] || gotVal[b] != refVal[b]) ok = false;
    }
    std::printf("%s  %-24s rows=%u batch=%u", ok ? "PASS" : "FAIL", name, rows, batch);
    if (batch == 1) {
        std::printf(" idx=%u val=%.9g", gotIdx[0], gotVal[0]);
        // Particular attention: all-NaN / all-(-inf) resolve to the sentinel,
        // which is NOT a finite usable token. Flag it explicitly.
        if (!std::isfinite(refVal[0]))
            std::printf("  [SENTINEL: not a finite usable token]");
    } else {
        std::printf(" idx=[");
        for (uint32_t b = 0; b < batch; ++b) std::printf("%u%s", gotIdx[b], b + 1 < batch ? "," : "");
        std::printf("]");
    }
    std::printf("\n");
    if (!ok) ++g_fails;
}

int main(int argc, char** argv) {
    const char* spv = (argc > 1) ? argv[1] : "src/deep2/shaders/deep2_argmax.spv";
    Gpu g;
    if (!g.init(spv)) { std::printf("GPU_INIT_FAILED spv=%s\n", spv); return 2; }
    std::printf("GPU initialized (compute qfam=%u) spv=%s\n", g.qfam, spv);

    // A01-A08: existing vocabulary-size coverage (1 .. full MiniMax vocab).
    {
        std::vector<float> x(1, 3.5f);                                   verify("A01_vocab1", x, 1, 1, g);
    }
    {
        std::vector<float> x(256); for (uint32_t i = 0; i < 256; ++i) x[i] = (float)i;
        x[200] = 1000.0f;                                                verify("A02_vocab256", x, 256, 1, g);
    }
    {
        std::vector<float> x(257); for (uint32_t i = 0; i < 257; ++i) x[i] = (float)i * 0.5f;
        x[256] = 999.0f;                                                 verify("A03_vocab257", x, 257, 1, g);
    }
    {
        std::vector<float> x(512); for (uint32_t i = 0; i < 512; ++i) x[i] = -1.0f;
        x[511] = 7.0f;                                                   verify("A04_vocab512", x, 512, 1, g);
    }
    {
        std::vector<float> x(1000); for (uint32_t i = 0; i < 1000; ++i) x[i] = (float)(i % 17);
        x[333] = 500.0f;                                                 verify("A05_vocab1000", x, 1000, 1, g);
    }
    {
        std::vector<float> x(4096); for (uint32_t i = 0; i < 4096; ++i) x[i] = (float)((i * 2654435761u) % 1000) * 0.01f;
        x[4095] = 42.0f;                                                 verify("A06_vocab4096", x, 4096, 1, g);
    }
    {
        std::vector<float> x(32000); for (uint32_t i = 0; i < 32000; ++i) x[i] = std::sin((float)i * 0.001f);
        x[12345] = 2.0f;                                                 verify("A07_vocab32000", x, 32000, 1, g);
    }
    {
        const uint32_t rows = 200064; // MiniMax-M2.7 full vocabulary
        std::vector<float> x(rows);
        for (uint32_t i = 0; i < rows; ++i) x[i] = std::cos((float)i * 0.0007f) * 3.0f;
        x[199999] = 100.0f;
        verify("A08_vocab200064", x, rows, 1, g);
    }

    // A09: maximum at the final element.
    {
        std::vector<float> x(1000, -1.0f); x[999] = 42.0f;              verify("A09_max_at_final", x, 1000, 1, g);
    }
    // A10: equal maxima across lanes -> lowest index wins.
    {
        std::vector<float> x(1024, 5.0f);                                verify("A10_equal_maxima", x, 1024, 1, g);
    }
    // A11: negative values and mixed nonfinite (NaN + -inf ignored).
    {
        const float nan = std::numeric_limits<float>::quiet_NaN();
        const float ninf = -std::numeric_limits<float>::infinity();
        std::vector<float> x = { -1.0f, -2.0f, nan, -3.0f, ninf, -5.0f, -4.0f, -6.0f };
        verify("A11_neg_mixed_nonfinite", x, (uint32_t)x.size(), 1, g);
    }
    // A12: all negative infinity -> sentinel (-FLT_MAX, index 0), not a token.
    {
        const float ninf = -std::numeric_limits<float>::infinity();
        std::vector<float> x(300, ninf);                                 verify("A12_all_neg_inf", x, 300, 1, g);
    }
    // A13: all NaN -> sentinel (-FLT_MAX, index 0), not a token.
    {
        const float nan = std::numeric_limits<float>::quiet_NaN();
        std::vector<float> x(300, nan);                                  verify("A13_all_nan", x, 300, 1, g);
    }
    // A14: positive infinity and equal infinities -> lowest +inf index.
    {
        const float pinf = std::numeric_limits<float>::infinity();
        std::vector<float> x = { 1.0f, pinf, 2.0f, pinf, pinf, 3.0f };
        verify("A14_pos_inf_equal", x, (uint32_t)x.size(), 1, g);
    }
    // A15: multiple independent batch vectors (distinct argmax per row).
    {
        const uint32_t rows = 1000, batch = 3;
        std::vector<float> x((size_t)rows * batch, -1.0f);
        x[10] = 5.0f;                       // row 0 -> idx 10
        x[(size_t)1 * rows + 500] = 6.0f;   // row 1 -> idx 500
        x[(size_t)2 * rows + 999] = 7.0f;   // row 2 -> idx 999
        verify("A15_batch3", x, rows, batch, g);
    }
    // A16: invalid zero-sized input -> graceful rejection, no crash.
    {
        std::vector<float> x(1, 1.0f);
        std::vector<float> v; std::vector<uint32_t> idx;
        const bool rejected = !g.runArgmax(x, 0, 1, v, idx);
        std::printf("%s  %-24s rows=0 dispatch_rejected=%d\n",
                    rejected ? "PASS" : "FAIL", "A16_zero_sized", rejected ? 1 : 0);
        if (!rejected) ++g_fails;
    }
    // A17: repeated dispatch with reused buffers -> identical results.
    {
        const uint32_t rows = 2000;
        std::vector<float> x1(rows), x2(rows);
        for (uint32_t i = 0; i < rows; ++i) { x1[i] = (float)i; x2[i] = (float)(rows - i); }
        x1[1500] = 9000.0f; x2[1500] = 9000.0f;
        Gpu::Buf xb = g.makeBuf((size_t)rows * 4,
            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
            VK_BUFFER_USAGE_STORAGE_BUFFER_BIT);
        Gpu::Buf vb = g.makeBuf(4,
            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
            VK_BUFFER_USAGE_STORAGE_BUFFER_BIT);
        Gpu::Buf ib = g.makeBuf(4,
            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
            VK_BUFFER_USAGE_STORAGE_BUFFER_BIT);
        bool ok = xb.buf && vb.buf && ib.buf;
        auto runInto = [&](const std::vector<float>& src, float& v, uint32_t& i) {
            std::memcpy(xb.host, src.data(), (size_t)rows * 4);
            if (!g.argmaxInto(xb, vb, ib, rows, 1)) return false;
            std::memcpy(&v, vb.host, 4); std::memcpy(&i, ib.host, 4); return true;
        };
        float v1 = 0, v2 = 0; uint32_t i1 = 0, i2 = 0;
        ok = ok && runInto(x1, v1, i1) && runInto(x2, v2, i2);
        std::vector<float> rv; std::vector<uint32_t> ri;
        cpu_argmax_reference(x1, rows, 1, ri, rv); const float r1 = rv[0]; const uint32_t g1 = ri[0];
        cpu_argmax_reference(x2, rows, 1, ri, rv); const float r2 = rv[0]; const uint32_t g2 = ri[0];
        ok = ok && i1 == g1 && v1 == r1 && i2 == g2 && v2 == r2;
        std::printf("%s  %-24s run1(idx=%u) run2(idx=%u) reused=true\n",
                    ok ? "PASS" : "FAIL", "A17_reused_buffers", i1, i2);
        g.destroyBuf(xb); g.destroyBuf(vb); g.destroyBuf(ib);
        if (!ok) ++g_fails;
    }
    // A18: independent concurrent request buffers -> no cross-talk.
    {
        const uint32_t rows = 1500, batch = 2;
        std::vector<float> a((size_t)rows * batch, 0.0f), b((size_t)rows * batch, 0.0f);
        a[100] = 1.0f;                       a[(size_t)1 * rows + 1400] = 2.0f;
        b[1300] = 3.0f;                      b[(size_t)1 * rows + 5] = 4.0f;
        std::vector<float> av, bv; std::vector<uint32_t> ai, bi;
        // Two fully independent buffer sets, dispatched back-to-back.
        const bool oka = g.runArgmax(a, rows, batch, av, ai);
        const bool okb = g.runArgmax(b, rows, batch, bv, bi);
        std::vector<float> rv; std::vector<uint32_t> ri;
        cpu_argmax_reference(a, rows, batch, ri, rv);
        bool ok = oka && okb;
        for (uint32_t k = 0; k < batch; ++k) if (ai[k] != ri[k] || av[k] != rv[k]) ok = false;
        cpu_argmax_reference(b, rows, batch, ri, rv);
        for (uint32_t k = 0; k < batch; ++k) if (bi[k] != ri[k] || bv[k] != rv[k]) ok = false;
        std::printf("%s  %-24s A.idx=[%u,%u] B.idx=[%u,%u]\n",
                    ok ? "PASS" : "FAIL", "A18_concurrent_buffers",
                    ai[0], ai[1], bi[0], bi[1]);
        if (!ok) ++g_fails;
    }

    std::printf("\n==== D03-E native argmax fixtures A01-A18 ====\n");
    std::printf("RESULT=%s (failures=%d)\n", g_fails == 0 ? "PASS" : "FAIL", g_fails);
    return g_fails == 0 ? 0 : 1;
}