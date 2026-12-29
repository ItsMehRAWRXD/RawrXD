#pragma once

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <vector>

namespace RawrXD::Q11GK {

inline constexpr char Magic[8] = {'Q','1','1','G','K','R','O','M'};
inline constexpr uint32_t Version = 1;
inline constexpr uint32_t GroupSize = 256;
inline constexpr uint32_t SubgroupSize = 32;
inline constexpr uint32_t Subgroups = 8;
inline constexpr uint32_t QuantBits = 11;
inline constexpr uint32_t QuantMax = 2047;
inline constexpr uint32_t CodeBytes = GroupSize * QuantBits / 8;

enum class Encoding : uint32_t { OriginalPayload = 0, Q11Affine = 1, Q11WithResidual = 2 };
enum class Backend : uint32_t { Canonical = 0, PyreMASM = 1, Vulkan = 2, NvidiaPTX = 3 };

#pragma pack(push, 1)
struct ContainerHeader {
    char magic[8];
    uint32_t version;
    uint32_t flags;
    uint64_t tensorCount;
    uint64_t blockCount;
    uint64_t tensorDirectoryOffset;
    uint64_t blockDirectoryOffset;
    uint64_t payloadOffset;
    uint64_t payloadBytes;
    uint8_t sourceSha256[32];
};

struct TensorEntry {
    uint64_t nameOffset;
    uint32_t type;
    uint32_t rank;
    uint64_t dimensions[4];
    uint64_t logicalBytes;
    uint64_t firstBlock;
    uint64_t blockCount;
    uint64_t payloadOffset;
    uint64_t payloadBytes;
};

struct BlockEntry {
    uint64_t tensorIndex;
    uint64_t logicalOffset;
    uint64_t payloadOffset;
    uint32_t encoding;
    uint32_t backend;
};
#pragma pack(pop)

static_assert(sizeof(ContainerHeader) == 96, "Q11_GK header ABI changed");
static_assert(sizeof(TensorEntry) == 88, "Q11_GK tensor ABI changed");
static_assert(sizeof(BlockEntry) == 32, "Q11_GK block index ABI changed");

inline bool validHeader(const ContainerHeader& h, uint64_t fileBytes) noexcept {
    if (std::memcmp(h.magic, Magic, sizeof(Magic)) != 0 || h.version != Version) return false;
    if (h.tensorDirectoryOffset > fileBytes || h.blockDirectoryOffset > fileBytes || h.payloadOffset > fileBytes) return false;
    if (h.payloadBytes > fileBytes - h.payloadOffset) return false;
    if (h.tensorCount > (fileBytes - h.tensorDirectoryOffset) / sizeof(TensorEntry)) return false;
    if (h.blockCount > (fileBytes - h.blockDirectoryOffset) / sizeof(BlockEntry)) return false;
    return true;
}

// Checked arithmetic and directory validation used by both offline writers and
// range-backed readers.  These deliberately validate metadata only; callers do
// not need to map or scan the payload to reject malformed containers.
inline bool checkedAdd(uint64_t a, uint64_t b, uint64_t& out) noexcept {
    if (b > UINT64_MAX - a) return false;
    out = a + b;
    return true;
}

inline bool checkedMul(uint64_t a, uint64_t b, uint64_t& out) noexcept {
    if (a != 0 && b > UINT64_MAX / a) return false;
    out = a * b;
    return true;
}

inline bool validTensorEntry(const TensorEntry& t, uint64_t tensorIndex,
                             const ContainerHeader& h, uint64_t fileBytes) noexcept {
    if (t.rank == 0 || t.rank > 4 || t.type > 0xFFFFFFFFu) return false;
    uint64_t elements = 1;
    for (uint32_t i = 0; i < t.rank; ++i) {
        if (t.dimensions[i] == 0 || !checkedMul(elements, t.dimensions[i], elements)) return false;
    }
    if (t.logicalBytes == 0 || t.firstBlock > h.blockCount ||
        t.blockCount > h.blockCount - t.firstBlock) return false;
    if (t.payloadOffset < h.payloadOffset ||
        t.payloadOffset > fileBytes ||
        t.payloadBytes > fileBytes - t.payloadOffset) return false;
    (void)tensorIndex;
    return true;
}

inline bool validBlockEntry(const BlockEntry& b, const ContainerHeader& h,
                            uint64_t fileBytes) noexcept {
    if (b.tensorIndex >= h.tensorCount || b.payloadOffset < h.payloadOffset ||
        b.payloadOffset > fileBytes) return false;
    constexpr uint64_t blockBytes = sizeof(float) * Subgroups +
                                    sizeof(uint16_t) * Subgroups + CodeBytes;
    return b.payloadOffset <= fileBytes - blockBytes;
}

inline bool validateDirectories(const ContainerHeader& h,
                                const TensorEntry* tensors,
                                const BlockEntry* blocks,
                                uint64_t fileBytes) noexcept {
    if (!validHeader(h, fileBytes) || (!tensors && h.tensorCount) ||
        (!blocks && h.blockCount)) return false;
    for (uint64_t i = 0; i < h.tensorCount; ++i)
        if (!validTensorEntry(tensors[i], i, h, fileBytes)) return false;
    for (uint64_t i = 0; i < h.blockCount; ++i)
        if (!validBlockEntry(blocks[i], h, fileBytes)) return false;
    return true;
}

struct Geometry {
    uint32_t elementsPerBlock = 0;
    uint32_t bytesPerBlock = 0;
};

// Canonical GGML geometry needed by Q11_GK import and exact reconstruction.
// Types not listed here must be rejected by the importer, never guessed.
inline bool geometry(uint32_t type, Geometry& g) noexcept {
    switch (type) {
    case 0:  g = {1, 4};   return true;   // F32
    case 1:  g = {1, 2};   return true;   // F16
    case 2:  g = {32, 18}; return true;   // Q4_0
    case 8:  g = {32, 34}; return true;   // Q8_0
    case 12: g = {256, 144}; return true; // Q2_K
    case 14: g = {256, 210}; return true; // Q4_K
    case 30: g = {1, 2};   return true;   // BF16
    case 39: g = {32, 17}; return true;   // IQ2/packed byte-compatible input
    default: return false;
    }
}

inline bool tensorPayloadBytes(uint32_t type, const uint64_t* dims, uint32_t rank,
                               uint64_t& bytes) noexcept {
    if (!dims || rank == 0 || rank > 4) return false;
    Geometry g;
    if (!geometry(type, g) || dims[0] == 0 || dims[0] % g.elementsPerBlock) return false;
    uint64_t elements = 1;
    for (uint32_t i = 0; i < rank; ++i)
        if (dims[i] == 0 || !checkedMul(elements, dims[i], elements)) return false;
    uint64_t blocks = elements / g.elementsPerBlock;
    return checkedMul(blocks, g.bytesPerBlock, bytes);
}

inline constexpr uint32_t crc32cStep(uint32_t crc, uint8_t value) noexcept {
    crc ^= value;
    for (uint32_t i = 0; i < 8; ++i) {
        const uint32_t mask = 0u - (crc & 1u);
        crc = (crc >> 1u) ^ (0x82F63B78u & mask);
    }
    return crc;
}

inline bool crc32c(const uint8_t* data, uint64_t bytes, uint32_t& result) noexcept {
    if ((!data && bytes) || bytes > SIZE_MAX) return false;
    uint32_t crc = 0xFFFFFFFFu;
    for (uint64_t i = 0; i < bytes; ++i) crc = crc32cStep(crc, data[i]);
    result = ~crc;
    return true;
}

#pragma pack(push, 1)
struct Block {
    float scale[Subgroups];
    uint16_t zero[Subgroups];
    uint8_t payload[CodeBytes];
};
#pragma pack(pop)

static_assert(sizeof(Block) == 400, "Q11_GK block ABI changed");

inline uint16_t readCode(const Block& b, uint32_t index) noexcept {
    if (index >= GroupSize) return 0;
    const uint32_t bit = index * QuantBits;
    const uint32_t byte = bit >> 3u;
    const uint32_t shift = bit & 7u;
    uint32_t word = b.payload[byte];
    if (byte + 1u < CodeBytes) word |= uint32_t(b.payload[byte + 1u]) << 8u;
    if (byte + 2u < CodeBytes) word |= uint32_t(b.payload[byte + 2u]) << 16u;
    return uint16_t((word >> shift) & QuantMax);
}

inline bool writeCode(Block& b, uint32_t index, uint16_t code) noexcept {
    if (index >= GroupSize || code > QuantMax) return false;
    const uint32_t start = index * QuantBits;
    for (uint32_t i = 0; i < QuantBits; ++i) {
        const uint32_t bit = start + i;
        const uint32_t byte = bit >> 3u;
        const uint8_t mask = uint8_t(1u << (bit & 7u));
        if (code & (1u << i)) b.payload[byte] |= mask;
        else b.payload[byte] &= uint8_t(~mask);
    }
    return true;
}

inline bool validate(const Block& b) noexcept {
    for (uint32_t g = 0; g < Subgroups; ++g)
        if (!std::isfinite(b.scale[g]) || b.scale[g] <= 0.0f || b.zero[g] > QuantMax) return false;
    return true;
}

inline float decode(const Block& b, uint32_t index) noexcept {
    if (index >= GroupSize) return std::numeric_limits<float>::quiet_NaN();
    const uint32_t g = index / SubgroupSize;
    return b.scale[g] * (float(int32_t(readCode(b, index)) - int32_t(b.zero[g])));
}

inline bool encode(const float* input, Block& output) noexcept {
    if (!input) return false;
    Block result{};
    for (uint32_t g = 0; g < Subgroups; ++g) {
        const uint32_t base = g * SubgroupSize;
        float lo = input[base], hi = input[base];
        for (uint32_t i = 0; i < SubgroupSize; ++i) {
            if (!std::isfinite(input[base + i])) return false;
            lo = std::min(lo, input[base + i]); hi = std::max(hi, input[base + i]);
        }
        const double range = double(hi) - double(lo);
        const float scale = range == 0.0 ? 1.0f : float(range / double(QuantMax));
        if (!std::isfinite(scale) || scale <= 0.0f) return false;
        const uint16_t zero = uint16_t(std::clamp(std::llround(-double(lo) / scale), 0ll, 2047ll));
        result.scale[g] = scale; result.zero[g] = zero;
        for (uint32_t i = 0; i < SubgroupSize; ++i) {
            const auto q = uint16_t(std::clamp(std::llround(double(input[base+i]) / scale + zero), 0ll, 2047ll));
            if (!writeCode(result, base + i, q)) return false;
        }
    }
    output = result;
    return true;
}

inline bool decodeBlock(const Block& b, float* output) noexcept {
    if (!output || !validate(b)) return false;
    for (uint32_t i = 0; i < GroupSize; ++i) output[i] = decode(b, i);
    return true;
}

inline double dot(const Block& b, const float* activation) noexcept {
    if (!activation || !validate(b)) return std::numeric_limits<double>::quiet_NaN();
    double sum = 0.0;
    for (uint32_t i = 0; i < GroupSize; ++i) sum += double(decode(b, i)) * double(activation[i]);
    return sum;
}

} // namespace RawrXD::Q11GK
