// ============================================================================
// deep2_qgemv_onehot_diag.cpp
// Standalone Vulkan diagnostic for src/deep2/shaders/deep2_qgemv.spv (Q2_K,
// GGML type 10). Drives the REAL shader on the GPU and compares against a CPU
// authority that uses the identical getb/geth byte/half decode.
//
// Executes:
//   * runtime push-constant echo (probe type 3)
//   * zero-input control (x == 0  ->  y == 0)
//   * 19 one-hot boundary tests (x == e_j  ->  y[i] == W(i,j))
//   * GPU-visible getb / geth capture (probe type 0/1)
//   * GPU-visible x[j] capture (probe type 2)
//   * complete lane coverage (random x -> full GEMV dot)
//
// Usage: deep2_qgemv_onehot_diag <main.spv> <probe.spv> [rows] [cols]
// Exit code 0 iff every check passes.
// ============================================================================
#include <vulkan/vulkan.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <vector>
#include <string>
#include <cmath>
#include <algorithm>

static void die(const char* msg, VkResult r) {
    std::fprintf(stderr, "FATAL: %s (VkResult=%d)\n", msg, (int)r);
    std::exit(2);
}
static void die(const char* msg) {
    std::fprintf(stderr, "FATAL: %s\n", msg);
    std::exit(2);
}

// ---- IEEE half -> float (round-to-nearest-even not needed for exactness) ----
static float half_to_float(uint16_t h) {
    uint32_t sign = (h >> 15) & 1u;
    uint32_t exp  = (h >> 10) & 0x1Fu;
    uint32_t mant = h & 0x3FFu;
    uint32_t f;
    if (exp == 0) {
        if (mant == 0) {
            f = sign << 31;
        } else {
            // subnormal half -> normalized float
            int e = -1;
            do { ++e; mant <<= 1; } while ((mant & 0x400u) == 0);
            mant &= 0x3FFu;
            uint32_t fe = uint32_t(127 - 15 - e);
            f = (sign << 31) | (fe << 23) | (mant << 13);
        }
    } else if (exp == 0x1F) {
        f = (sign << 31) | (0xFFu << 23) | (mant << 13);
    } else {
        f = (sign << 31) | ((exp + (127 - 15)) << 23) | (mant << 13);
    }
    float out;
    std::memcpy(&out, &f, sizeof(out));
    return out;
}

// ---- CPU authority: identical byte/half decode to the shader ----
static inline uint32_t getb(const std::vector<uint8_t>& w, uint32_t i) { return w[i]; }
static inline float geth(const std::vector<uint8_t>& w, uint32_t i) {
    uint16_t h = (uint16_t)(w[i] | (w[i + 1] << 8));
    return half_to_float(h);
}
static float q2k_weight_cpu(const std::vector<uint8_t>& w, uint32_t rowBase, uint32_t col) {
    uint32_t block = col / 256u;
    uint32_t idx   = col % 256u;
    uint32_t b = rowBase + block * 84u;
    float ds = geth(w, b + 80u);
    float dm = geth(w, b + 82u);
    uint32_t chunk = idx / 128u;
    uint32_t rem   = idx % 128u;
    uint32_t subBlock = rem / 32u;
    uint32_t group = (rem % 32u) / 16u;
    uint32_t pos   = rem % 16u;
    uint32_t scaleIdx = chunk * 8u + subBlock * 2u + group;
    uint32_t packedScale = getb(w, b + scaleIdx);
    float dl = ds * float(packedScale & 15u);
    float ml = dm * float(packedScale >> 4u);
    uint32_t qsIdx = chunk * 32u + group * 16u + pos;
    uint32_t shift = subBlock * 2u;
    uint32_t q = (getb(w, b + 16u + qsIdx) >> shift) & 3u;
    return dl * float(q) - ml;
}
static uint32_t q2k_row_bytes(uint32_t cols) { return (cols / 256u + uint32_t(cols % 256u != 0u)) * 84u; }
static uint32_t q3k_row_bytes(uint32_t cols) { return (cols / 256u + uint32_t(cols % 256u != 0u)) * 110u; }
static uint32_t q4_0_row_bytes(uint32_t cols) { return (cols / 32u + uint32_t(cols % 32u != 0u)) * 18u; }
static uint32_t q4_1_row_bytes(uint32_t cols) { return (cols / 32u + uint32_t(cols % 32u != 0u)) * 20u; }
static uint32_t q5_1_row_bytes(uint32_t cols) { return (cols / 32u + uint32_t(cols % 32u != 0u)) * 24u; }
static uint32_t q4k_row_bytes(uint32_t cols) { return (cols / 256u + uint32_t(cols % 256u != 0u)) * 144u; }
static uint32_t q5k_row_bytes(uint32_t cols) { return (cols / 256u + uint32_t(cols % 256u != 0u)) * 176u; }
static uint32_t iq4nl_row_bytes(uint32_t cols) { return (cols / 32u + uint32_t(cols % 32u != 0u)) * 18u; }
static uint32_t q5_0_row_bytes(uint32_t cols) { return (cols / 32u + uint32_t(cols % 32u != 0u)) * 22u; }
static uint32_t q8_0_row_bytes(uint32_t cols) { return (cols / 32u + uint32_t(cols % 32u != 0u)) * 34u; }

static float q5_0_weight_cpu(const std::vector<uint8_t>& w, uint32_t rowBase, uint32_t col) {
    uint32_t b = rowBase + (col/32u)*22u, idx = col%32u;
    float d = geth(w, b);
    uint32_t high = getb(w,b+2u)|(getb(w,b+3u)<<8)|(getb(w,b+4u)<<16)|(getb(w,b+5u)<<24);
    uint32_t packed = getb(w, b+6u+(idx&15u));
    uint32_t q = idx<16u ? (packed&15u) : (packed>>4u);
    q |= ((high>>idx)&1u)<<4u;
    return d * (float(int(q)) - 16.0f);
}
static float q8_0_weight_cpu(const std::vector<uint8_t>& w, uint32_t rowBase, uint32_t col) {
    uint32_t b = rowBase + (col/32u)*34u, i = col%32u;
    return geth(w, b) * float((int8_t)getb(w, b+2u+i));
}

// IQ4_NL: fp16 d + qs[16] (18 B), non-linear LUT.
static float iq4nl_weight_cpu(const std::vector<uint8_t>& w, uint32_t rowBase, uint32_t col) {
    static const int lut[16] = {-127,-104,-83,-65,-49,-35,-22,-10,1,13,25,38,53,69,89,113};
    uint32_t b = rowBase + (col/32u)*18u, i = col%32u;
    uint32_t qbyte = getb(w, b+2u+(i%16u));
    uint32_t q = (i<16u)?(qbyte&15u):(qbyte>>4u);
    return geth(w, b) * float(lut[q]);
}

// Q5_K weight (d + dmin + scales[12] + qh[32] + ql[128]), 176 B.
static float q5k_weight_cpu(const std::vector<uint8_t>& w, uint32_t rowBase, uint32_t col) {
    uint32_t block=col/256u, idx=col%256u, b=rowBase+block*176u;
    uint32_t group=idx/32u, pos=idx%32u;
    uint32_t sc, mn;
    if(group<4u){ sc=getb(w,b+4u+group)&63u; mn=getb(w,b+8u+group)&63u; }
    else { uint32_t j=group-4u; sc=(getb(w,b+12u+j)&15u)|((getb(w,b+4u+j)>>6u)<<4u); mn=(getb(w,b+12u+j)>>4u)|((getb(w,b+8u+j)>>6u)<<4u); }
    uint32_t chunk=group/2u, qlByte=b+48u+chunk*32u+pos;
    uint32_t qlow=(group&1u)==0u?(getb(w,qlByte)&15u):(getb(w,qlByte)>>4u);
    uint32_t qhBit=2u*chunk+(group&1u);
    uint32_t qhigh=(getb(w,b+16u+pos)>>qhBit)&1u;
    uint32_t q=qlow|(qhigh<<4u);
    return geth(w,b)*float(sc)*float(q)-geth(w,b+2u)*float(mn);
}

// Q4_K weight (fp16 d + fp16 dmin + GGML packed scales/mins + qs), 144 B.
static void q4k_scale_min(const std::vector<uint8_t>& w, uint32_t b, uint32_t sb, uint32_t& sc, uint32_t& mn) {
    if (sb < 4u) { sc = getb(w, b+4u+sb) & 63u; mn = getb(w, b+8u+sb) & 63u; }
    else { uint32_t j=sb-4u; sc=(getb(w,b+12u+j)&15u)|((getb(w,b+4u+j)>>6u)<<4u); mn=(getb(w,b+12u+j)>>4u)|((getb(w,b+8u+j)>>6u)<<4u); }
}
static float q4k_weight_cpu(const std::vector<uint8_t>& w, uint32_t rowBase, uint32_t col) {
    uint32_t block=col/256u, idx=col%256u, b=rowBase+block*144u;
    float ds=geth(w,b), dm=geth(w,b+2u);
    uint32_t sb=idx/32u, l=idx%32u, sc, mn; q4k_scale_min(w,b,sb,sc,mn);
    uint32_t pair=sb/2u, packed=getb(w,b+16u+pair*32u+l);
    uint32_t q=(sb&1u)==0u?(packed&15u):(packed>>4u);
    return ds*float(sc)*float(q)-dm*float(mn);
}
// Q4_K full GEMV with Q8_K activation (mirrors deep2_qgemv.comp type 12).
static std::vector<float> q4k_gemv_cpu(const std::vector<uint8_t>& w, const std::vector<float>& x,
                                       uint32_t rows, uint32_t cols) {
    const uint32_t rowBytes = q4k_row_bytes(cols);
    std::vector<float> y(rows, 0.0f);
    for (uint32_t block=0; block<(cols+255u)/256u; ++block) {
        float amax=0.0f, maxValue=0.0f;
        for (uint32_t i=0;i<256u;++i){ uint32_t c=block*256u+i; float v=c<cols?x[c]:0.0f; float av=std::fabs(v); if(av>amax){amax=av;maxValue=v;} }
        float q8InvScale=0.0f, q8D=0.0f;
        if(amax!=0.0f){ q8InvScale=-127.0f/maxValue; q8D=1.0f/q8InvScale; }
        int q8[256];
        for(uint32_t i=0;i<256u;++i){ uint32_t c=block*256u+i; float v=c<cols?x[c]:0.0f; int q=0; if(q8InvScale!=0.0f){ float t=q8InvScale*v+12582912.0f; int32_t bits; std::memcpy(&bits,&t,4); q=(bits&0x007fffff)-0x00400000; } q8[i]=std::max(-127,std::min(127,q)); }
        for(uint32_t r=0;r<rows;++r){ uint32_t rb=r*rowBytes; for(uint32_t lane=0;lane<256u;++lane){ uint32_t c=block*256u+lane; if(c<cols) y[r]+=q8D*float(q8[lane])*q4k_weight_cpu(w,rb,c); } }
    }
    return y;
}

// Q4_1 CPU authority (split-half, d*nibble + m).
static float q4_1_weight_cpu(const std::vector<uint8_t>& w, uint32_t rowBase, uint32_t col) {
    uint32_t block = col / 32u, i = col % 32u;
    uint32_t b = rowBase + block * 20u;
    uint32_t q = getb(w, b + 4u + (i % 16u));
    uint32_t nibble = (i < 16u) ? (q & 15u) : (q >> 4);
    return geth(w, b) * float(nibble) + geth(w, b + 2u);
}
// Q5_1 CPU authority (5th bit from qh, d*nibble + m).
static float q5_1_weight_cpu(const std::vector<uint8_t>& w, uint32_t rowBase, uint32_t col) {
    uint32_t block = col / 32u, i = col % 32u;
    uint32_t b = rowBase + block * 24u;
    uint32_t j = i % 16u;
    uint32_t qh = getb(w, b+4u) | (getb(w, b+5u)<<8) | (getb(w, b+6u)<<16) | (getb(w, b+7u)<<24);
    uint32_t q = getb(w, b + 8u + j);
    uint32_t nib;
    if (i < 16u) { uint32_t xh = ((qh >> j) << 4) & 0x10u; nib = (q & 15u) | xh; }
    else { uint32_t xh = (qh >> (j + 12u)) & 0x10u; nib = (q >> 4) | xh; }
    return geth(w, b) * float(nib) + geth(w, b + 2u);
}

// Q4_0 CPU authority (split-half nibbles, qs at block offset 2).
static float q4_0_weight_cpu(const std::vector<uint8_t>& w, uint32_t rowBase, uint32_t col) {
    uint32_t block = col / 32u, i = col % 32u;
    uint32_t b = rowBase + block * 18u;
    uint32_t q = getb(w, b + 2u + (i % 16u));
    uint32_t nibble = (i < 16u) ? (q & 15u) : (q >> 4);
    return geth(w, b) * (float(int(nibble)) - 8.0f);
}

// Q3_K CPU authority (matches shader q3k_weight bit-for-bit).
static float q3k_weight_cpu(const std::vector<uint8_t>& w, uint32_t rowBase, uint32_t col) {
    uint32_t block = col / 256u, idx = col % 256u;
    uint32_t b = rowBase + block * 110u;
    uint32_t n = idx / 128u;
    uint32_t qsi = n * 32u + (idx % 32u);
    uint32_t hmi = idx % 32u;
    uint32_t halfsplit = (idx % 128u) / 32u;
    uint32_t qshift = halfsplit * 2u;
    uint32_t mask = 1u << (4u * n + halfsplit);
    uint32_t is = idx / 16u;
    uint32_t s0 = is < 8u ? is : is - 8u;
    uint32_t s0shift = is < 8u ? 0u : 4u;
    uint32_t s1 = is + 8u - (is / 4u) * 4u;
    uint32_t s1shift = (is / 4u) * 2u;
    uint32_t scalesBase = b + 96u;
    int us = int(((getb(w, scalesBase + s0) >> s0shift) & 15u) |
                 (((getb(w, scalesBase + s1) >> s1shift) & 3u) << 4u));
    float d = geth(w, b + 108u) * float(us - 32);
    uint32_t q = (getb(w, b + 32u + qsi) >> qshift) & 3u;
    int centered = int(q) - ((getb(w, b + hmi) & mask) != 0u ? 0 : 4);
    return d * float(centered);
}

static int g_type = 10;
static uint32_t row_bytes_for(uint32_t type, uint32_t cols) {
    if (type == 10u) return q2k_row_bytes(cols);
    if (type == 11u) return q3k_row_bytes(cols);
    if (type == 2u) return q4_0_row_bytes(cols);
    if (type == 3u) return q4_1_row_bytes(cols);
    if (type == 7u) return q5_1_row_bytes(cols);
    if (type == 12u) return q4k_row_bytes(cols);
    if (type == 13u) return q5k_row_bytes(cols);
    if (type == 20u) return iq4nl_row_bytes(cols);
    if (type == 6u) return q5_0_row_bytes(cols);
    if (type == 8u) return q8_0_row_bytes(cols);
    if (type == 14u) return (cols / 256u + uint32_t(cols % 256u != 0u)) * 210u;
    return 0;
}
static float weight_cpu(const std::vector<uint8_t>& w, uint32_t rowBase, uint32_t col) {
    if (g_type == 10u) return q2k_weight_cpu(w, rowBase, col);
    if (g_type == 11u) return q3k_weight_cpu(w, rowBase, col);
    if (g_type == 2u) return q4_0_weight_cpu(w, rowBase, col);
    if (g_type == 3u) return q4_1_weight_cpu(w, rowBase, col);
    if (g_type == 7u) return q5_1_weight_cpu(w, rowBase, col);
    if (g_type == 13u) return q5k_weight_cpu(w, rowBase, col);
    if (g_type == 20u) return iq4nl_weight_cpu(w, rowBase, col);
    if (g_type == 6u) return q5_0_weight_cpu(w, rowBase, col);
    if (g_type == 8u) return q8_0_weight_cpu(w, rowBase, col);
    return 0.0f;
}

static inline int8_t gets8(const std::vector<uint8_t>& w, uint32_t i) {
    return (int8_t)w[i];
}
// Q6_K full GEMV with Q8_K activation quantization (mirrors deep2_qgemv.comp
// type 14 path). Returns y[rows].
static std::vector<float> q6k_gemv_cpu(const std::vector<uint8_t>& w,
                                       const std::vector<float>& x,
                                       uint32_t rows, uint32_t cols) {
    const uint32_t rowBytes = (cols / 256u + uint32_t(cols % 256u != 0u)) * 210u;
    std::vector<float> y(rows, 0.0f);
    for (uint32_t block = 0; block < (cols + 255u) / 256u; ++block) {
        // Q8_K activation quant over this 256-block.
        float amax = 0.0f, maxValue = 0.0f;
        for (uint32_t i = 0; i < 256u; ++i) {
            uint32_t col = block * 256u + i;
            float v = col < cols ? x[col] : 0.0f;
            float av = std::fabs(v);
            if (av > amax) { amax = av; maxValue = v; }
        }
        float q8InvScale = 0.0f, q8D = 0.0f;
        if (amax != 0.0f) { q8InvScale = -127.0f / maxValue; q8D = 1.0f / q8InvScale; }
        int q8[256];
        for (uint32_t i = 0; i < 256u; ++i) {
            uint32_t col = block * 256u + i;
            float v = col < cols ? x[col] : 0.0f;
            int q = 0;
            if (q8InvScale != 0.0f) {
                float t = q8InvScale * v + 12582912.0f;
                int32_t bits; std::memcpy(&bits, &t, 4);
                q = (bits & 0x007fffff) - 0x00400000;
            }
            q8[i] = std::max(-127, std::min(127, q));
        }
        for (uint32_t r = 0; r < rows; ++r) {
            const uint32_t rb = r * rowBytes;
            const uint32_t b = rb + block * 210u;
            const float d = geth(w, b + 208u);
            for (uint32_t lane = 0; lane < 256u; ++lane) {
                uint32_t idx = lane;
                uint32_t hi128 = idx / 128u, within = idx % 128u;
                uint32_t cat = within / 32u, l = within % 32u, is = l / 16u;
                uint32_t qlBase = b + hi128 * 64u;
                uint32_t qhBase = b + 128u + hi128 * 32u;
                uint32_t scBase = b + 192u + hi128 * 8u;
                uint32_t q = 0, scIndex = 0;
                if (cat == 0u) { q = (getb(w, qlBase+l)&15u) | (((getb(w,qhBase+l)>>0u)&3u)<<4u); scIndex=is+0u; }
                else if (cat == 1u) { q = (getb(w, qlBase+l+32u)&15u) | (((getb(w,qhBase+l)>>2u)&3u)<<4u); scIndex=is+2u; }
                else if (cat == 2u) { q = (getb(w, qlBase+l)>>4u) | (((getb(w,qhBase+l)>>4u)&3u)<<4u); scIndex=is+4u; }
                else { q = (getb(w, qlBase+l+32u)>>4u) | (((getb(w,qhBase+l)>>6u)&3u)<<4u); scIndex=is+6u; }
                int qs = int(q) - 32;
                int scale = gets8(w, scBase + scIndex);
                y[r] += q8D * float(q8[lane]) * d * float(scale) * float(qs);
            }
        }
    }
    return y;
}

// ---------------- Vulkan scaffolding ----------------
struct Gpu {
    VkInstance inst = VK_NULL_HANDLE;
    VkPhysicalDevice pdev = VK_NULL_HANDLE;
    VkDevice dev = VK_NULL_HANDLE;
    VkQueue q = VK_NULL_HANDLE;
    uint32_t qfam = 0;
    VkDescriptorSetLayout dsl = VK_NULL_HANDLE;
    VkPipelineLayout pl = VK_NULL_HANDLE;
    VkPipeline pipeMain = VK_NULL_HANDLE;
    VkPipeline pipeProbe = VK_NULL_HANDLE;
    VkDescriptorPool pool = VK_NULL_HANDLE;
    VkDescriptorSet set = VK_NULL_HANDLE;
    VkCommandPool cmdpool = VK_NULL_HANDLE;
    std::string name;
};

static VkPipeline load_pipeline(Gpu& g, const char* path) {
    FILE* f = std::fopen(path, "rb");
    if (!f) die("cannot open spv");
    std::fseek(f, 0, SEEK_END);
    long sz = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    std::vector<uint32_t> code(sz / 4);
    if (std::fread(code.data(), 1, sz, f) != (size_t)sz) die("short read spv");
    std::fclose(f);

    VkShaderModuleCreateInfo smci{};
    smci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
    smci.codeSize = code.size() * 4;
    smci.pCode = code.data();
    VkShaderModule mod;
    if (vkCreateShaderModule(g.dev, &smci, nullptr, &mod) != VK_SUCCESS) die("shader module");

    VkComputePipelineCreateInfo ci{};
    ci.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
    ci.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    ci.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT;
    ci.stage.module = mod;
    ci.stage.pName = "main";
    ci.layout = g.pl;
    VkPipeline p = VK_NULL_HANDLE;
    VkResult r = vkCreateComputePipelines(g.dev, VK_NULL_HANDLE, 1, &ci, nullptr, &p);
    vkDestroyShaderModule(g.dev, mod, nullptr);
    if (r != VK_SUCCESS) die("pipeline create", r);
    return p;
}

static void init_gpu(Gpu& g, const char* mainSpv, const char* probeSpv, uint32_t wantDevice) {
    VkApplicationInfo app{};
    app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app.apiVersion = VK_API_VERSION_1_1;
    VkInstanceCreateInfo ici{};
    ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pApplicationInfo = &app;
    if (vkCreateInstance(&ici, nullptr, &g.inst) != VK_SUCCESS) die("instance");

    uint32_t n = 0;
    vkEnumeratePhysicalDevices(g.inst, &n, nullptr);
    if (n == 0) die("no physical devices");
    std::vector<VkPhysicalDevice> devs(n);
    vkEnumeratePhysicalDevices(g.inst, &n, devs.data());

    // Prefer the requested index if given, else first discrete.
    uint32_t pick = wantDevice < n ? wantDevice : 0;
    if (wantDevice >= n) {
        for (uint32_t i = 0; i < n; ++i) {
            VkPhysicalDeviceProperties p;
            vkGetPhysicalDeviceProperties(devs[i], &p);
            if (p.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU) { pick = i; break; }
        }
    }
    g.pdev = devs[pick];
    VkPhysicalDeviceProperties p;
    vkGetPhysicalDeviceProperties(g.pdev, &p);
    g.name = p.deviceName;

    uint32_t qn = 0;
    vkGetPhysicalDeviceQueueFamilyProperties(g.pdev, &qn, nullptr);
    std::vector<VkQueueFamilyProperties> qprops(qn);
    vkGetPhysicalDeviceQueueFamilyProperties(g.pdev, &qn, qprops.data());
    for (uint32_t i = 0; i < qn; ++i)
        if (qprops[i].queueFlags & VK_QUEUE_COMPUTE_BIT) { g.qfam = i; break; }
    if (g.qfam == UINT32_MAX) die("no compute queue");

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci{};
    qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
    qci.queueFamilyIndex = g.qfam;
    qci.queueCount = 1;
    qci.pQueuePriorities = &prio;
    VkDeviceCreateInfo dci{};
    dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
    dci.queueCreateInfoCount = 1;
    dci.pQueueCreateInfos = &qci;
    if (vkCreateDevice(g.pdev, &dci, nullptr, &g.dev) != VK_SUCCESS) die("device");
    vkGetDeviceQueue(g.dev, g.qfam, 0, &g.q);

    VkDescriptorSetLayoutBinding b[3]{};
    b[0].binding = 0; b[0].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; b[0].descriptorCount = 1; b[0].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    b[1].binding = 1; b[1].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; b[1].descriptorCount = 1; b[1].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    b[2].binding = 2; b[2].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; b[2].descriptorCount = 1; b[2].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    VkDescriptorSetLayoutCreateInfo dlci{};
    dlci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    dlci.bindingCount = 3;
    dlci.pBindings = b;
    if (vkCreateDescriptorSetLayout(g.dev, &dlci, nullptr, &g.dsl) != VK_SUCCESS) die("dsl");

    VkPushConstantRange pcr{};
    pcr.stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    pcr.offset = 0;
    pcr.size = 20;
    VkPipelineLayoutCreateInfo plci{};
    plci.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
    plci.setLayoutCount = 1;
    plci.pSetLayouts = &g.dsl;
    plci.pushConstantRangeCount = 1;
    plci.pPushConstantRanges = &pcr;
    if (vkCreatePipelineLayout(g.dev, &plci, nullptr, &g.pl) != VK_SUCCESS) die("pipeline layout");

    g.pipeMain = load_pipeline(g, mainSpv);
    g.pipeProbe = load_pipeline(g, probeSpv);

    VkDescriptorPoolSize ps{};
    ps.type = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
    ps.descriptorCount = 3;
    VkDescriptorPoolCreateInfo pci{};
    pci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO;
    pci.poolSizeCount = 1;
    pci.pPoolSizes = &ps;
    pci.maxSets = 1;
    if (vkCreateDescriptorPool(g.dev, &pci, nullptr, &g.pool) != VK_SUCCESS) die("pool");

    VkDescriptorSetAllocateInfo ai{};
    ai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    ai.descriptorPool = g.pool;
    ai.descriptorSetCount = 1;
    ai.pSetLayouts = &g.dsl;
    if (vkAllocateDescriptorSets(g.dev, &ai, &g.set) != VK_SUCCESS) die("alloc set");

    VkCommandPoolCreateInfo cpi{};
    cpi.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
    cpi.queueFamilyIndex = g.qfam;
    if (vkCreateCommandPool(g.dev, &cpi, nullptr, &g.cmdpool) != VK_SUCCESS) die("cmd pool");
}

struct HostBuf {
    VkBuffer buf = VK_NULL_HANDLE;
    VkDeviceMemory mem = VK_NULL_HANDLE;
    void* ptr = nullptr;
    VkDeviceSize size = 0;
};
static HostBuf make_hostbuf(Gpu& g, VkDeviceSize size) {
    HostBuf hb;
    hb.size = size;
    VkBufferCreateInfo bi{};
    bi.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
    bi.size = size;
    bi.usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT;
    bi.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
    if (vkCreateBuffer(g.dev, &bi, nullptr, &hb.buf) != VK_SUCCESS) die("buffer");
    VkMemoryRequirements mr;
    vkGetBufferMemoryRequirements(g.dev, hb.buf, &mr);
    VkPhysicalDeviceMemoryProperties mp;
    vkGetPhysicalDeviceMemoryProperties(g.pdev, &mp);
    uint32_t mt = UINT32_MAX;
    for (uint32_t i = 0; i < mp.memoryTypeCount; ++i) {
        if ((mr.memoryTypeBits & (1u << i)) &&
            (mp.memoryTypes[i].propertyFlags & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT) &&
            (mp.memoryTypes[i].propertyFlags & VK_MEMORY_PROPERTY_HOST_COHERENT_BIT)) { mt = i; break; }
    }
    if (mt == UINT32_MAX) die("no host-visible coherent memory");
    VkMemoryAllocateInfo ai{};
    ai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    ai.allocationSize = mr.size;
    ai.memoryTypeIndex = mt;
    if (vkAllocateMemory(g.dev, &ai, nullptr, &hb.mem) != VK_SUCCESS) die("alloc mem");
    if (vkBindBufferMemory(g.dev, hb.buf, hb.mem, 0) != VK_SUCCESS) die("bind mem");
    vkMapMemory(g.dev, hb.mem, 0, VK_WHOLE_SIZE, 0, &hb.ptr);
    return hb;
}
static void destroy_hostbuf(Gpu& g, HostBuf& hb) {
    if (hb.ptr) vkUnmapMemory(g.dev, hb.mem);
    if (hb.mem) vkFreeMemory(g.dev, hb.mem, nullptr);
    if (hb.buf) vkDestroyBuffer(g.dev, hb.buf, nullptr);
}

static void update_set(Gpu& g, HostBuf& w, HostBuf& x, HostBuf& y) {
    VkDescriptorBufferInfo bi[3]{};
    bi[0].buffer = w.buf; bi[0].offset = 0; bi[0].range = VK_WHOLE_SIZE;
    bi[1].buffer = x.buf; bi[1].offset = 0; bi[1].range = VK_WHOLE_SIZE;
    bi[2].buffer = y.buf; bi[2].offset = 0; bi[2].range = VK_WHOLE_SIZE;
    VkWriteDescriptorSet wd{};
    wd.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
    wd.dstSet = g.set;
    wd.descriptorCount = 1;
    wd.descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
    for (int i = 0; i < 3; ++i) {
        wd.dstBinding = (uint32_t)i;
        wd.pBufferInfo = &bi[i];
        vkUpdateDescriptorSets(g.dev, 1, &wd, 0, nullptr);
    }
}

struct Push { uint32_t type, rows, cols, weightBytes, strictOrder; };

// Run one dispatch of `pipe` with `push`, read back `ylen` floats.
static void run(Gpu& g, VkPipeline pipe, Push push, HostBuf& w, HostBuf& x, HostBuf& y, std::vector<float>& out, uint32_t ylen) {
    update_set(g, w, x, y);
    VkCommandBuffer cmd;
    VkCommandBufferAllocateInfo ai{};
    ai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    ai.commandPool = g.cmdpool;
    ai.commandBufferCount = 1;
    if (vkAllocateCommandBuffers(g.dev, &ai, &cmd) != VK_SUCCESS) die("alloc cmd");
    VkCommandBufferBeginInfo bi{};
    bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    vkBeginCommandBuffer(cmd, &bi);
    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pipe);
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, g.pl, 0, 1, &g.set, 0, nullptr);
    vkCmdPushConstants(cmd, g.pl, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(Push), &push);
    // Mirror the host 2D dispatch: rows > 65535 are split across y so the
    // x-dimension never overflows vkCmdDispatch's 65535 limit.
    if (push.rows < 65535u) {
        vkCmdDispatch(cmd, push.rows, 1, 1);
    } else {
        const uint32_t gx = 65535u;
        const uint32_t gy = (push.rows + gx - 1u) / gx;
        vkCmdDispatch(cmd, gx, gy, 1);
    }
    vkEndCommandBuffer(cmd);
    VkSubmitInfo si{};
    si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount = 1;
    si.pCommandBuffers = &cmd;
    VkFence fence;
    VkFenceCreateInfo fi{};
    fi.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
    vkCreateFence(g.dev, &fi, nullptr, &fence);
    if (vkQueueSubmit(g.q, 1, &si, fence) != VK_SUCCESS) die("submit");
    vkWaitForFences(g.dev, 1, &fence, VK_TRUE, UINT64_MAX);
    vkDestroyFence(g.dev, fence, nullptr);
    vkFreeCommandBuffers(g.dev, g.cmdpool, 1, &cmd);
    out.resize(ylen);
    std::memcpy(out.data(), y.ptr, ylen * sizeof(float));
}

int main(int argc, char** argv) {
    const char* mainSpv = argc > 1 ? argv[1] : "deep2_qgemv.spv";
    const char* probeSpv = argc > 2 ? argv[2] : "deep2_qgemv_probe.spv";
    uint32_t rows = argc > 3 ? (uint32_t)std::atoi(argv[3]) : 6;
    uint32_t cols = argc > 4 ? (uint32_t)std::atoi(argv[4]) : 768;
    uint32_t wantDev = argc > 5 ? (uint32_t)std::atoi(argv[5]) : 999;
    bool exhaustive = argc > 6 && std::string(argv[6]) == "exhaustive";
    if (argc > 7) g_type = std::atoi(argv[7]);

    Gpu g;
    init_gpu(g, mainSpv, probeSpv, wantDev);
    std::printf("GPU: %s\n", g.name.c_str());
    std::printf("rows=%u cols=%u type=10(Q2_K)\n", rows, cols);

    uint32_t rowBytes = row_bytes_for(g_type, cols);
    uint32_t weightBytes = rows * rowBytes;
    std::printf("rowBytes=%u weightBytes=%u type=%d\n", rowBytes, weightBytes, g_type);

    // Deterministic pseudo-random weight bytes.
    std::vector<uint8_t> wbytes(weightBytes);
    uint32_t s = 0x1234567u;
    for (auto& b : wbytes) { s = s * 1664525u + 1013904223u; b = (uint8_t)(s >> 24); }

    HostBuf w = make_hostbuf(g, weightBytes);
    HostBuf x = make_hostbuf(g, cols * sizeof(float));
    // y must hold up to 256 floats for the getb/geth/x probe captures, and at
    // least `rows` floats for the GEMV result.
    uint32_t ycap = (rows > 256u ? rows : 256u);
    HostBuf y = make_hostbuf(g, ycap * sizeof(float));
    std::memcpy(w.ptr, wbytes.data(), weightBytes);

    int failures = 0;
    auto fail = [&](const char* what) { std::printf("  FAIL: %s\n", what); ++failures; };

    // ---- Item 2: runtime push-constant echo ----
    {
        Push pc{3, rows, cols, weightBytes, 0};
        std::vector<float> o;
        run(g, g.pipeProbe, pc, w, x, y, o, 8);
        std::printf("[push-echo] type=%g rows=%g cols=%g weightBytes=%g strict=%g\n",
                    o[0], o[1], o[2], o[3], o[4]);
        if (o[1] != (float)rows || o[2] != (float)cols || o[3] != (float)weightBytes)
            fail("push constants mismatch");
    }

    // ---- Item 3: zero-input control ----
    {
        std::vector<float> xz(cols, 0.0f);
        std::memcpy(x.ptr, xz.data(), cols * sizeof(float));
        Push pc{(uint32_t)g_type, rows, cols, weightBytes, 0};
        std::vector<float> o;
        run(g, g.pipeMain, pc, w, x, y, o, rows);
        double maxabs = 0;
        for (float v : o) maxabs = std::max(maxabs, (double)std::fabs(v));
        std::printf("[zero-input] max|y|=%.3g\n", maxabs);
        if (maxabs != 0.0) fail("zero-input not zero");
    }

    // ---- Item 4/10: one-hot boundary tests (or exhaustive all-columns) ----
    {
        auto test_col = [&](uint32_t j) -> double {
            std::vector<float> xh(cols, 0.0f);
            xh[j] = 1.0f;
            std::memcpy(x.ptr, xh.data(), cols * sizeof(float));
            Push pc{(uint32_t)g_type, rows, cols, weightBytes, 0};
            std::vector<float> o;
            run(g, g.pipeMain, pc, w, x, y, o, rows);
            double maxerr = 0;
            for (uint32_t i = 0; i < rows; ++i) {
                float ref = weight_cpu(wbytes, i * rowBytes, j);
                double e = std::fabs((double)o[i] - (double)ref);
                if (e > maxerr) maxerr = e;
            }
            return maxerr;
        };
        if (g_type == 14u) {
            // Q6_K uses Q8_K activation quantization that couples all x in a
            // 256-block, so one-hot is not a single-weight probe; the full
            // random-x GEMV below is the check.
        } else if (g_type == 12u) {
            // Q4_K likewise uses Q8_K activation; full GEMV check below.
        } else if (exhaustive) {
            uint32_t bad = 0; double worst = 0; uint32_t worstJ = 0;
            for (uint32_t j = 0; j < cols; ++j) {
                double e = test_col(j);
                if (e > worst) { worst = e; worstJ = j; }
                if (e > 1e-3) {
                    if (bad < 8) std::printf("  exhaustive onehot j=%-4u FAIL maxerr=%.6g\n", j, e);
                    ++bad;
                }
            }
            std::printf("[exhaustive-onehot] cols=%u bad=%u worst=%.3g@j=%u\n", cols, bad, worst, worstJ);
            if (bad) ++failures;
        } else {
            uint32_t bnd[19] = {0,1,15,16,17,31,32,33,63,64,65,127,128,129,255,256,257,511,cols-1};
            for (int t = 0; t < 19; ++t) {
                uint32_t j = bnd[t] < cols ? bnd[t] : cols - 1;
                double maxerr = test_col(j);
                if (maxerr > 1e-3) {
                    std::printf("  onehot j=%-4u FAIL maxerr=%.6g\n", j, maxerr);
                    ++failures;
                } else {
                    std::printf("  onehot j=%-4u ok (maxerr=%.3g)\n", j, maxerr);
                }
            }
        }
    }

    // ---- Items 5/6: GPU-visible getb / geth / x capture ----
    {
        // getb: 256 bytes starting at offset 0
        Push pc{0, 1, 0, weightBytes, 0};
        std::vector<float> o;
        run(g, g.pipeProbe, pc, w, x, y, o, 256);
        int bad = 0;
        for (uint32_t i = 0; i < 256; ++i)
            if (o[i] != (float)getb(wbytes, i)) ++bad;
        std::printf("[getb] mismatches=%d/256\n", bad);
        if (bad) fail("getb mismatch");

        // geth: 256 halfs starting at offset 0
        Push pc2{1, 1, 0, weightBytes, 0};
        run(g, g.pipeProbe, pc2, w, x, y, o, 256);
        bad = 0;
        for (uint32_t i = 0; i < 256; ++i)
            if (std::fabs(o[i] - geth(wbytes, i * 2u)) > 1e-6) ++bad;
        std::printf("[geth] mismatches=%d/256\n", bad);
        if (bad) fail("geth mismatch");

        // x capture
        std::vector<float> xh(cols);
        uint32_t ss = 99;
        for (auto& v : xh) { ss = ss * 1664525u + 1013904223u; v = (float)((int32_t)(ss >> 8) % 2001 - 1000) / 1000.0f; }
        std::memcpy(x.ptr, xh.data(), cols * sizeof(float));
        Push pc3{2, 1, 0, weightBytes, 0};
        run(g, g.pipeProbe, pc3, w, x, y, o, 256);
        bad = 0;
        for (uint32_t i = 0; i < 256; ++i)
            if (o[i] != xh[i]) ++bad;
        std::printf("[x] mismatches=%d/256\n", bad);
        if (bad) fail("x capture mismatch");
    }

    // ---- Item 7: complete lane coverage (random x, full dot) ----
    {
        std::vector<float> xh(cols);
        uint32_t ss = 7;
        for (auto& v : xh) { ss = ss * 1664525u + 1013904223u; v = (float)((int32_t)(ss >> 8) % 2001 - 1000) / 1000.0f; }
        std::memcpy(x.ptr, xh.data(), cols * sizeof(float));
        Push pc{(uint32_t)g_type, rows, cols, weightBytes, 0};
        std::vector<float> o;
        run(g, g.pipeMain, pc, w, x, y, o, rows);
        double maxrel = 0; uint32_t firstBad = UINT32_MAX; float gv = 0, cv = 0;
        std::vector<float> q6ref;
        if (g_type == 14u) q6ref = q6k_gemv_cpu(wbytes, xh, rows, cols);
        if (g_type == 12u) q6ref = q4k_gemv_cpu(wbytes, xh, rows, cols);
        for (uint32_t i = 0; i < rows; ++i) {
            double ref = 0, sumabs = 0;
            if (g_type == 14u || g_type == 12u) {
                ref = q6ref[i];
                sumabs = std::fabs(ref);  // relative-to-value (huge magnitudes)
            } else {
                for (uint32_t j = 0; j < cols; ++j) {
                    double term = (double)weight_cpu(wbytes, i * rowBytes, j) * (double)xh[j];
                    ref += term;
                    sumabs += std::fabs(term);
                }
            }
            // Normalize by the total contribution magnitude so catastrophic
            // cancellation in ill-conditioned random data is not mistaken for
            // a coverage/decode bug.
            double rel = std::fabs((double)o[i] - ref) / (sumabs + 1e-30);
            if (rel > maxrel) maxrel = rel;
            if (rel > 1e-4 && firstBad == UINT32_MAX) { firstBad = i; gv = o[i]; cv = (float)ref; }
        }
        std::printf("[lane-coverage] maxrel(sumabs)=%.3g firstBadRow=%u gpu=%.6g cpu=%.6g\n", maxrel, firstBad, gv, cv);
        if (maxrel > 1e-4) fail("lane coverage mismatch");
    }

    destroy_hostbuf(g, w);
    destroy_hostbuf(g, x);
    destroy_hostbuf(g, y);
    vkDestroyCommandPool(g.dev, g.cmdpool, nullptr);
    vkDestroyDescriptorPool(g.dev, g.pool, nullptr);
    vkDestroyPipelineLayout(g.dev, g.pl, nullptr);
    vkDestroyDescriptorSetLayout(g.dev, g.dsl, nullptr);
    vkDestroyPipeline(g.dev, g.pipeMain, nullptr);
    vkDestroyPipeline(g.dev, g.pipeProbe, nullptr);
    vkDestroyDevice(g.dev, nullptr);
    vkDestroyInstance(g.inst, nullptr);

    std::printf(failures ? "RESULT: FAIL (%d)\n" : "RESULT: PASS\n", failures);
    return failures ? 1 : 0;
}