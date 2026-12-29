#include "deep2/ReapTransformedWriter.hpp"

#include <cstdint>
#include <limits>
#include <vector>

using namespace Deep2::ReapTransform;

int main() {
    uint64_t bytes = 0;
    if (!packedBytes(0, {1}, bytes) || bytes != 4) return 1;
    if (!packedBytes(1, {17}, bytes) || bytes != 34) return 2;
    if (!packedBytes(2, {32}, bytes) || bytes != 18) return 3;
    if (!packedBytes(12, {256}, bytes) || bytes != 144) return 4;
    if (packedBytes(12, {255}, bytes)) return 5;
    if (packedBytes(0xffffffffu, {256}, bytes)) return 6;
    if (packedBytes(0, {}, bytes)) return 7;
    if (packedBytes(0, {0}, bytes)) return 8;
    if (packedBytes(0, {-1}, bytes)) return 9;

    if (alignUp(0, 64) != 0 || alignUp(64, 64) != 64 ||
        alignUp(65, 64) != 128) return 10;
    if (alignUp(std::numeric_limits<uint64_t>::max(), 64) != 0) return 11;

    std::vector<SrcTensor> tensors(1);
    tensors[0].name = "tensor";
    tensors[0].shape = {256};
    std::vector<uint32_t> types{12};
    const auto valid = planLayout(tensors, types, 4096, 64);
    if (!valid.ok || valid.dataStart != 4096 || valid.prefixBytes != 4096 ||
        valid.tensors.size() != 1 || valid.tensors[0].dstBytes != 144 ||
        valid.totalPhysicalBytes != 4240) return 12;

    const auto badAlignment = planLayout(tensors, types, 4096, 0);
    if (badAlignment.ok) return 13;
    const auto nonPowerOfTwo = planLayout(tensors, types, 4096, 48);
    if (nonPowerOfTwo.ok) return 14;
    const auto typeMismatch = planLayout(tensors, {}, 4096, 64);
    if (typeMismatch.ok) return 15;

    // Multi-tensor placement must include exact inter-tensor alignment padding.
    std::vector<SrcTensor> pair(2);
    pair[0].name = "first"; pair[0].shape = {256};
    pair[1].name = "second"; pair[1].shape = {256};
    const auto paired = planLayout(pair, {12, 12}, 4096, 64);
    if (!paired.ok || paired.tensors[0].dstRelOffset != 0 ||
        paired.tensors[1].dstRelOffset != 192 ||
        paired.tensors[1].padBefore != 48 ||
        paired.payloadBytes != 288 || paired.paddingBytes != 48 ||
        paired.totalPhysicalBytes != 4432) return 16;

    // Dimension products and packed row totals must reject uint64 overflow.
    const auto maxDim = std::numeric_limits<int64_t>::max();
    if (packedBytes(0, {maxDim, 2}, bytes)) return 17;
    if (packedBytes(12, {256, maxDim}, bytes)) return 18;
    if (packedBytes(12, {257}, bytes)) return 19;

    // The final absolute file size must be checked before addition.
    const auto maxFile = std::numeric_limits<uint64_t>::max();
    if (planLayout(tensors, types, maxFile - 143, 64).ok) return 20;
    if (planLayout(tensors, types, maxFile, 64).ok) return 21;
    auto malformed = tensors;
    malformed[0].shape = {0};
    if (planLayout(malformed, types, 4096, 64).ok) return 22;

    // Exercise the default GGUF alignment and the empty-layout boundary.
    const auto aligned32 = planLayout(pair, {12, 12}, 4096, 32);
    if (!aligned32.ok || aligned32.tensors[1].dstRelOffset != 160 ||
        aligned32.tensors[1].padBefore != 16 ||
        aligned32.totalPhysicalBytes != 4400) return 23;
    const auto empty = planLayout({}, {}, 4096, 32);
    if (!empty.ok || empty.totalPhysicalBytes != 4096 ||
        !empty.tensors.empty() || empty.payloadBytes || empty.paddingBytes) return 24;

    // Full supported scalar/block geometry table.
    struct GeometryCase { uint32_t type; size_t elements; size_t blockBytes; };
    const GeometryCase geometry[] = {
        {0,1,4},{1,1,2},{2,32,18},{3,32,20},{6,32,22},{7,32,24},
        {8,32,34},{9,32,36},{10,256,84},{11,256,110},{12,256,144},
        {13,256,176},{14,256,210},{15,256,292},{24,1,1},{25,1,2},
        {26,1,4},{27,1,8},{28,1,8},{30,1,2}
    };
    for (const auto& g : geometry) {
        size_t elements = 0, blockBytes = 0;
        if (!typeGeometry(g.type, elements, blockBytes) ||
            elements != g.elements || blockBytes != g.blockBytes) return 25;
    }
    size_t invalidElements = 1, invalidBytes = 1;
    if (typeGeometry(5, invalidElements, invalidBytes) ||
        invalidElements != 0 || invalidBytes != 0) return 26;

    // Sweep valid power-of-two alignments and independently recompute layout.
    std::vector<SrcTensor> sweep(4);
    for (size_t i = 0; i < sweep.size(); ++i) {
        sweep[i].name = "sweep-" + std::to_string(i);
        sweep[i].shape = {256};
    }
    for (uint64_t alignment = 1; alignment <= 4096; alignment *= 2) {
        const auto layout = planLayout(sweep, {12,12,12,12}, 8192, alignment);
        if (!layout.ok || layout.tensors.size() != sweep.size()) return 27;
        uint64_t cursor = 0, payload = 0, padding = 0;
        for (const auto& item : layout.tensors) {
            const uint64_t expectedOffset = alignUp(cursor, alignment);
            if (item.dstRelOffset != expectedOffset ||
                item.padBefore != expectedOffset - cursor ||
                item.dstBytes != 144) return 28;
            padding += item.padBefore;
            payload += item.dstBytes;
            cursor = expectedOffset + item.dstBytes;
        }
        if (layout.payloadBytes != payload || layout.paddingBytes != padding ||
            layout.totalPhysicalBytes != 8192 + cursor) return 29;
    }

    // Multidimensional tensors use row-wise block packing.
    if (!packedBytes(0, {7, 3, 2}, bytes) || bytes != 168) return 30;
    if (!packedBytes(8, {64, 2}, bytes) || bytes != 136) return 31;
    if (!packedBytes(12, {512, 3, 2}, bytes) || bytes != 1728) return 32;
    if (!packedBytes(10, {512, 1}, bytes) || bytes != 168) return 33;
    if (packedBytes(12, {512, 3, 0}, bytes)) return 34;
    if (packedBytes(12, {512, 3, -2}, bytes)) return 35;

    // Mixed tensor types preserve per-entry byte sizes and alignment gaps.
    std::vector<SrcTensor> mixed(3);
    mixed[0].name = "q4k"; mixed[0].shape = {256};
    mixed[1].name = "f32"; mixed[1].shape = {3};
    mixed[2].name = "q8"; mixed[2].shape = {32};
    const auto mixedLayout = planLayout(mixed, {12,0,8}, 16384, 64);
    if (!mixedLayout.ok || mixedLayout.tensors[0].dstBytes != 144 ||
        mixedLayout.tensors[1].dstBytes != 12 ||
        mixedLayout.tensors[2].dstBytes != 34 ||
        mixedLayout.tensors[1].dstRelOffset != 192 ||
        mixedLayout.tensors[2].dstRelOffset != 256 ||
        mixedLayout.payloadBytes != 190 || mixedLayout.paddingBytes != 100 ||
        mixedLayout.totalPhysicalBytes != 16674) return 36;

    // Very large valid power-of-two alignment is handled with checked offsets.
    const uint64_t hugeAlignment = uint64_t(1) << 63;
    const auto hugeAligned = planLayout(pair, {12,12}, 0, hugeAlignment);
    if (!hugeAligned.ok || hugeAligned.tensors[0].dstRelOffset != 0 ||
        hugeAligned.tensors[1].dstRelOffset != hugeAlignment ||
        hugeAligned.tensors[1].padBefore != hugeAlignment - 144 ||
        hugeAligned.totalPhysicalBytes != hugeAlignment + 144) return 37;

    // Accounting fields must partition the complete payload cursor exactly.
    for (const auto& layout : {valid, paired, aligned32, mixedLayout}) {
        if (!layout.ok || layout.payloadBytes > UINT64_MAX - layout.paddingBytes ||
            layout.payloadBytes + layout.paddingBytes !=
                layout.totalPhysicalBytes - layout.dataStart) return 38;
    }
    return 0;
}
