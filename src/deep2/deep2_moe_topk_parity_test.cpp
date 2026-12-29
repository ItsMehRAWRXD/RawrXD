// ============================================================================
// deep2_moe_topk_parity_test.cpp
//
// Routing-parity gate for the canonical GPU MoE top-k operator
// (deep2_moe_topk.spv). Loads the PRODUCTION shader, dispatches a corpus of
// routing configurations (softmax/sigmoid, correction bias, REAP retained mask,
// group-limited routing, top-k normalization, routed scaling, ties, nonfinite),
// and compares the DEVICE output against the authoritative CPU reference
// Deep2::moe::Route (MoERoutingCore.hpp).
//
// Acceptance:
//   * EXACT expert-selection parity (ids AND order) on every finite case.
//   * Numerical weight error recorded separately (max abs / max rel).
//
// This harness owns its submission (synchronous, non-fused contract) so it
// isolates shader + Vulkan correctness from the engine and the fused path.
//
// Build (MSVC, from repo root, after vcvars64.bat):
//   cl /std:c++17 /O2 /EHsc /I src /I "%VULKAN_SDK%\Include" ^
//      src\deep2\deep2_moe_topk_parity_test.cpp ^
//      /link "%VULKAN_SDK%\Lib\vulkan-1.lib"
// ============================================================================
#include "deep2/MoERoutingCore.hpp"

#define VK_USE_PLATFORM_WIN32_KHR
#include <vulkan/vulkan.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cmath>
#include <vector>
#include <string>
#include <random>
#include <limits>

using Deep2::moe::Route;
using Deep2::moe::RoutingParams;
using Deep2::moe::RoutingResult;
using Deep2::moe::ScoringFunc;

// Must match the shader's push_constant layout (9 x 4-byte scalars = 36 bytes).
struct PC {
    uint32_t numExperts;
    uint32_t topK;
    uint32_t scoring;          // 0 = softmax, 1 = sigmoid
    uint32_t nGroup;
    uint32_t topkGroup;
    uint32_t normTopkProb;
    uint32_t hasBias;
    uint32_t retainedExperts;
    float    routedScalingFactor;
};
static_assert(sizeof(PC) == 36, "PC layout mismatch");

// ---- Minimal Vulkan setup (5 storage buffers, push constants) --------------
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
        VkApplicationInfo ai{}; ai.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO; ai.pApplicationName = "moetopk"; ai.apiVersion = VK_API_VERSION_1_1;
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

        VkDescriptorSetLayoutBinding b[5]{};
        for (uint32_t i = 0; i < 5; ++i) {
            b[i].binding = i; b[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
            b[i].descriptorCount = 1; b[i].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
        }
        VkDescriptorSetLayoutCreateInfo dslci{}; dslci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO; dslci.bindingCount = 5; dslci.pBindings = b;
        if (vkCreateDescriptorSetLayout(dev, &dslci, nullptr, &dsl) != VK_SUCCESS) return false;

        VkPushConstantRange pcr{}; pcr.stageFlags = VK_SHADER_STAGE_COMPUTE_BIT; pcr.offset = 0; pcr.size = sizeof(PC);
        VkPipelineLayoutCreateInfo plci{}; plci.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO; plci.setLayoutCount = 1; plci.pSetLayouts = &dsl; plci.pushConstantRangeCount = 1; plci.pPushConstantRanges = &pcr;
        if (vkCreatePipelineLayout(dev, &plci, nullptr, &pl) != VK_SUCCESS) return false;

        FILE* f = fopen(spvPath, "rb"); if (!f) return false;
        fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
        std::vector<uint32_t> code((size_t)sz / 4); if (fread(code.data(), 1, (size_t)sz, f) != (size_t)sz) { fclose(f); return false; } fclose(f);
        VkShaderModuleCreateInfo smci{}; smci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO; smci.codeSize = (size_t)sz; smci.pCode = code.data();
        VkShaderModule mod; if (vkCreateShaderModule(dev, &smci, nullptr, &mod) != VK_SUCCESS) return false;
        VkComputePipelineCreateInfo cpci{}; cpci.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO; cpci.layout = pl; cpci.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO; cpci.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT; cpci.stage.module = mod; cpci.stage.pName = "main";
        VkResult r = vkCreateComputePipelines(dev, VK_NULL_HANDLE, 1, &cpci, nullptr, &pipe);
        vkDestroyShaderModule(dev, mod, nullptr);
        if (r != VK_SUCCESS) return false;

        VkDescriptorPoolSize ps{}; ps.type = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; ps.descriptorCount = 4096;
        VkDescriptorPoolCreateInfo dpci{}; dpci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO; dpci.maxSets = 4096; dpci.poolSizeCount = 1; dpci.pPoolSizes = &ps;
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
        if (props & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT) vkMapMemory(dev, b.mem, 0, size, 0, &b.host);
        return b;
    }
    void destroyBuf(Buf& b) { if (b.buf) vkDestroyBuffer(dev, b.buf, nullptr); if (b.mem) vkFreeMemory(dev, b.mem, nullptr); b.buf = VK_NULL_HANDLE; b.mem = VK_NULL_HANDLE; b.host = nullptr; }

    struct Out { std::vector<int> ids; std::vector<float> w; uint32_t meta[4]; bool ok; };

    Out dispatch(const std::vector<float>& logits, const std::vector<float>& bias, const PC& pc) {
        Out o; o.ok = false; o.meta[0] = o.meta[1] = o.meta[2] = o.meta[3] = 0;
        const size_t n = logits.size();
        const size_t kB = bias.empty() ? 1 : bias.size();
        Buf lb = makeBuf(n * sizeof(float), VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT);
        Buf bb = makeBuf(kB * sizeof(float), VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT);
        Buf ib = makeBuf((n ? n : 1) * sizeof(int), VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT);
        Buf wb = makeBuf((n ? n : 1) * sizeof(float), VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT);
        Buf mb = makeBuf(4 * sizeof(uint32_t), VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT);
        if (!lb.buf || !bb.buf || !ib.buf || !wb.buf || !mb.buf) goto cleanup;
        memcpy(lb.host, logits.data(), n * sizeof(float));
        if (!bias.empty()) memcpy(bb.host, bias.data(), bias.size() * sizeof(float));
        memset(ib.host, 0, (n ? n : 1) * sizeof(int));
        memset(wb.host, 0, (n ? n : 1) * sizeof(float));
        memset(mb.host, 0, 4 * sizeof(uint32_t));

        {
            VkDescriptorSetAllocateInfo ai{}; ai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO; ai.descriptorPool = dp; ai.descriptorSetCount = 1; ai.pSetLayouts = &dsl;
            VkDescriptorSet set;
            if (vkAllocateDescriptorSets(dev, &ai, &set) != VK_SUCCESS) goto cleanup;
            VkDescriptorBufferInfo bi[5]{};
            bi[0].buffer = lb.buf; bi[0].range = n * sizeof(float);
            bi[1].buffer = bb.buf; bi[1].range = kB * sizeof(float);
            bi[2].buffer = ib.buf; bi[2].range = (n ? n : 1) * sizeof(int);
            bi[3].buffer = wb.buf; bi[3].range = (n ? n : 1) * sizeof(float);
            bi[4].buffer = mb.buf; bi[4].range = 4 * sizeof(uint32_t);
            VkWriteDescriptorSet w[5]{};
            for (uint32_t i = 0; i < 5; ++i) {
                w[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET; w[i].dstSet = set; w[i].dstBinding = i;
                w[i].descriptorCount = 1; w[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; w[i].pBufferInfo = &bi[i];
            }
            vkUpdateDescriptorSets(dev, 5, w, 0, nullptr);

            VkCommandBuffer cmd;
            VkCommandBufferAllocateInfo cai{}; cai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO; cai.commandPool = pool; cai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY; cai.commandBufferCount = 1;
            vkAllocateCommandBuffers(dev, &cai, &cmd);
            VkCommandBufferBeginInfo bi2{}; bi2.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
            vkBeginCommandBuffer(cmd, &bi2);
            vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pipe);
            vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pl, 0, 1, &set, 0, nullptr);
            vkCmdPushConstants(cmd, pl, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(PC), &pc);
            vkCmdDispatch(cmd, 1, 1, 1);
            VkMemoryBarrier mb2{}; mb2.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER; mb2.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT; mb2.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
            vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_HOST_BIT, 0, 1, &mb2, 0, nullptr, 0, nullptr);
            vkEndCommandBuffer(cmd);

            VkFence fence; VkFenceCreateInfo fi{}; fi.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO; vkCreateFence(dev, &fi, nullptr, &fence);
            VkSubmitInfo si{}; si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO; si.commandBufferCount = 1; si.pCommandBuffers = &cmd;
            vkQueueSubmit(queue, 1, &si, fence);
            vkWaitForFences(dev, 1, &fence, VK_TRUE, 10000000000ull);
            vkDestroyFence(dev, fence, nullptr);
            vkFreeCommandBuffers(dev, pool, 1, &cmd);

            uint32_t k = ((uint32_t*)mb.host)[0];
            if (k > n) k = (uint32_t)n;
            o.ids.resize(k); o.w.resize(k);
            for (uint32_t i = 0; i < k; ++i) { o.ids[i] = ((int*)ib.host)[i]; o.w[i] = ((float*)wb.host)[i]; }
            for (int i = 0; i < 4; ++i) o.meta[i] = ((uint32_t*)mb.host)[i];
            o.ok = true;
        }
    cleanup:
        destroyBuf(lb); destroyBuf(bb); destroyBuf(ib); destroyBuf(wb); destroyBuf(mb);
        return o;
    }
};

// ---- Corpus ----------------------------------------------------------------
struct Case {
    std::string name;
    std::vector<float> logits;
    std::vector<float> bias;   // empty = no correction bias
    uint32_t topK;
    uint32_t scoring;          // 0 softmax, 1 sigmoid
    uint32_t nGroup;
    uint32_t topkGroup;
    uint32_t normTopkProb;
    uint32_t retainedExperts;
    float    routedScalingFactor;
    bool     informational;    // nonfinite: record, do not hard-gate
};

static std::vector<float> RandLogits(uint32_t n, uint32_t seed, float lo, float hi) {
    std::mt19937 rng(seed);
    std::uniform_real_distribution<float> d(lo, hi);
    std::vector<float> v(n);
    for (auto& x : v) x = d(rng);
    return v;
}

static std::vector<Case> MakeCorpus() {
    std::vector<Case> c;
    auto add = [&](const char* n, std::vector<float> lg, std::vector<float> b,
                   uint32_t k, uint32_t sc, uint32_t ng, uint32_t tg,
                   uint32_t norm, uint32_t ret, float scale, bool info = false) {
        c.push_back({n, std::move(lg), std::move(b), k, sc, ng, tg, norm, ret, scale, info});
    };

    // 1. softmax, small, no bias
    add("softmax_n8_k2", RandLogits(8, 1, -5.f, 5.f), {}, 2, 0, 1, 0, 1, 0, 1.0f);
    // 2. softmax, realistic 128 experts, k=8
    add("softmax_n128_k8", RandLogits(128, 2, -8.f, 8.f), {}, 8, 0, 1, 0, 1, 0, 1.0f);
    // 3. sigmoid, no bias
    add("sigmoid_n64_k6", RandLogits(64, 3, -6.f, 6.f), {}, 6, 1, 1, 0, 1, 0, 1.0f);
    // 4. sigmoid + correction bias + routed scaling (DeepSeek-V3 style)
    add("sigmoid_bias_scale_n128_k8", RandLogits(128, 4, -4.f, 4.f), RandLogits(128, 40, -1.f, 1.f), 8, 1, 1, 0, 1, 0, 2.827f);
    // 5. softmax + group-limited routing (top-2 sum, keep 4 of 8 groups)
    add("softmax_group_n128_g8_t4", RandLogits(128, 5, -8.f, 8.f), {}, 8, 0, 8, 4, 1, 0, 1.0f);
    // 6. full DeepSeek-V3 style: sigmoid + bias + group + scale, 256 experts
    add("deepseek_style_n256", RandLogits(256, 6, -4.f, 4.f), RandLogits(256, 60, -1.f, 1.f), 8, 1, 8, 4, 1, 0, 2.827f);
    // 7. REAP retained-expert mask (experts >= 100 unroutable)
    add("retained_mask_n128_k8", RandLogits(128, 7, -8.f, 8.f), {}, 8, 0, 1, 0, 1, 100, 1.0f);
    // 8. exact ties -> must select lowest ids 0..k-1
    add("exact_ties_n16_k4", std::vector<float>(16, 1.0f), {}, 4, 0, 1, 0, 1, 0, 1.0f);
    // 9. negative logits, no normalization
    add("neg_logits_n32_k3_nonorm", RandLogits(32, 9, -20.f, -1.f), {}, 3, 0, 1, 0, 0, 0, 1.0f);
    // 10. topK >= nExp (clamped)
    add("kclamp_n8_k8", RandLogits(8, 10, -5.f, 5.f), {}, 8, 0, 1, 0, 1, 0, 1.0f);
    // 11. k = 1
    add("k1_n64", RandLogits(64, 11, -5.f, 5.f), {}, 1, 0, 1, 0, 1, 0, 1.0f);
    // 12. large magnitude logits (softmax stability)
    add("large_mag_n64_k4", RandLogits(64, 12, -1000.f, 1000.f), {}, 4, 0, 1, 0, 1, 0, 1.0f);
    // 13. sigmoid + group + bias, no norm, scale 1.5
    add("sigmoid_group_bias_n128", RandLogits(128, 13, -4.f, 4.f), RandLogits(128, 61, -1.f, 1.f), 6, 1, 8, 2, 0, 0, 1.5f);
    // 14. retained mask + sigmoid + bias
    add("sigmoid_retained_bias_n128", RandLogits(128, 14, -4.f, 4.f), RandLogits(128, 62, -1.f, 1.f), 8, 1, 1, 0, 1, 110, 1.0f);
    // 15. nonfinite (informational): one +inf logit
    {
        std::vector<float> lg = RandLogits(32, 15, -5.f, 5.f);
        lg[7] = (float)HUGE_VAL;   // +inf (nonfinite stress; informational)
        add("nonfinite_inf_n32", std::move(lg), {}, 4, 0, 1, 0, 1, 0, 1.0f, true);
    }
    return c;
}

int main(int argc, char** argv) {
    const char* spv = (argc > 1) ? argv[1] : "src/deep2/shaders/deep2_moe_topk.spv";
    Gpu g;
    if (!g.init(spv)) { std::printf("GPU_INIT_FAILED spv=%s\n", spv); return 2; }
    std::printf("GPU initialized (compute qfam=%u)\n", g.qfam);

    uint64_t tested = 0, selFail = 0, infoFail = 0;
    double maxAbsW = 0.0, maxRelW = 0.0;

    for (const auto& cs : MakeCorpus()) {
        const uint32_t n = (uint32_t)cs.logits.size();
        PC pc{}; pc.numExperts = n; pc.topK = cs.topK; pc.scoring = cs.scoring;
        pc.nGroup = cs.nGroup; pc.topkGroup = cs.topkGroup; pc.normTopkProb = cs.normTopkProb;
        pc.hasBias = cs.bias.empty() ? 0u : 1u; pc.retainedExperts = cs.retainedExperts;
        pc.routedScalingFactor = cs.routedScalingFactor;

        RoutingParams rp;
        rp.scoring = (cs.scoring == 1u) ? ScoringFunc::Sigmoid : ScoringFunc::Softmax;
        rp.topK = (int)cs.topK;
        rp.nGroup = (int)cs.nGroup;
        rp.topkGroup = (int)cs.topkGroup;
        rp.normTopkProb = (cs.normTopkProb != 0u);
        rp.routedScalingFactor = cs.routedScalingFactor;
        rp.retainedExperts = (int)cs.retainedExperts;
        rp.hasCorrectionBias = !cs.bias.empty();
        rp.correctionBias = cs.bias.empty() ? nullptr : cs.bias.data();
        RoutingResult ref = Route(cs.logits.data(), (int)n, rp);

        typename Gpu::Out go = g.dispatch(cs.logits, cs.bias, pc);
        ++tested;
        if (!go.ok) { std::printf("FAIL  %-28s gpu_dispatch_failed\n", cs.name.c_str()); ++selFail; continue; }

        bool selEq = (go.ids.size() == ref.expertIds.size());
        if (selEq) for (size_t i = 0; i < go.ids.size(); ++i) if (go.ids[i] != ref.expertIds[i]) { selEq = false; break; }

        double caseAbs = 0.0, caseRel = 0.0;
        if (go.w.size() == ref.weights.size()) {
            for (size_t i = 0; i < go.w.size(); ++i) {
                double a = std::fabs((double)go.w[i] - (double)ref.weights[i]);
                double r = a / (std::fabs((double)ref.weights[i]) + 1e-12);
                caseAbs = std::max(caseAbs, a); caseRel = std::max(caseRel, r);
            }
            maxAbsW = std::max(maxAbsW, caseAbs); maxRelW = std::max(maxRelW, caseRel);
        }

        if (!selEq) {
            if (cs.informational) {
                ++infoFail;
                std::printf("INFO  %-28s nonfinite selection differs (recorded)\n", cs.name.c_str());
            } else {
                ++selFail;
                std::printf("FAIL  %-28s selection mismatch\n", cs.name.c_str());
                std::printf("      gpu ids:");
                for (int id : go.ids) std::printf(" %d", id);
                std::printf("\n      ref ids:");
                for (int id : ref.expertIds) std::printf(" %d", id);
                std::printf("\n");
            }
        } else {
            std::printf("PASS  %-28s n=%u k=%zu wmaxabs=%.3e wmaxrel=%.3e\n",
                        cs.name.c_str(), n, go.ids.size(), caseAbs, caseRel);
        }
    }

    std::printf("\n==== DEEP2 canonical GPU MoE top-k routing parity ====\n");
    std::printf("tested=%llu selection_failures=%llu nonfinite_info=%llu\n",
                (unsigned long long)tested, (unsigned long long)selFail, (unsigned long long)infoFail);
    std::printf("weight_error max_abs=%.3e max_rel=%.3e\n", maxAbsW, maxRelW);
    std::printf("RESULT=%s\n", selFail == 0 ? "PASS" : "FAIL");
    return selFail == 0 ? 0 : 1;
}