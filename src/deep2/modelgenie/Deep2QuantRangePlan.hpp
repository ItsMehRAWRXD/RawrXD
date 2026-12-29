//=============================================================================
// Deep2QuantRangePlan.hpp — quant-block-aligned range planning (unit 227)
//=============================================================================
// Given a tensor's physical location and GGML type, compute the block-aligned
// logical range and split it into bounded, block-aligned sub-ranges suitable
// for provider-backed streaming / device upload. Fail-closed on unknown type,
// misalignment, or overflow. No dependencies. Standard C++20, header-only.
//=============================================================================
#pragma once

#include <cstdint>
#include <limits>

namespace RawrXD {
namespace Deep2 {

struct QuantGeom {
    uint32_t elementsPerBlock = 0;
    uint32_t bytesPerBlock = 0;
};

// Canonical GGML block geometry (elements, physical bytes).
inline bool quantGeometry(uint32_t type, QuantGeom& g) noexcept {
    switch (type) {
        case 0:  g = {1, 4};     return true;   // F32
        case 1:  g = {1, 2};     return true;   // F16
        case 2:  g = {32, 18};   return true;   // Q4_0
        case 8:  g = {32, 34};   return true;   // Q8_0
        case 10: g = {256, 84};  return true;   // Q2_K
        case 12: g = {256, 144}; return true;   // Q4_K
        case 14: g = {256, 210}; return true;   // Q6_K
        case 30: g = {1, 2};     return true;   // BF16
        case 39: g = {32, 17};   return true;   // MXFP4 (packed)
        default: return false;
    }
}

struct QuantRangePlan {
    uint64_t offset = 0;       // absolute start (block-aligned)
    uint64_t bytes = 0;        // total block-aligned bytes
    uint64_t blocks = 0;       // number of blocks
    uint32_t bytesPerBlock = 0;
    bool valid() const noexcept { return bytes != 0 && bytesPerBlock != 0; }
};

// Validate that [loc.offset, loc.bytes) is a whole number of blocks and build
// the plan. Fail-closed otherwise.
inline bool planQuantRange(const void* /*loc*/,
                           uint64_t locOffset,
                           uint64_t locBytes,
                           uint32_t type,
                           QuantRangePlan& out) noexcept {
    out = QuantRangePlan{};
    QuantGeom g;
    if (!quantGeometry(type, g)) return false;
    if (locBytes == 0) return false;
    if ((locBytes % g.bytesPerBlock) != 0) return false;   // partial block
    uint64_t blocks = locBytes / g.bytesPerBlock;
    if (blocks == 0) return false;
    out.offset = locOffset;
    out.bytes = locBytes;
    out.blocks = blocks;
    out.bytesPerBlock = g.bytesPerBlock;
    return true;
}

// Produce the next bounded sub-range (<= maxBytes, block-aligned except the
// final chunk). Returns false when the plan is exhausted or maxBytes is not a
// multiple of the block size (fail-closed for the streaming contract).
struct QuantSubRange { uint64_t offset; uint64_t bytes; uint64_t blocks; };

inline bool nextQuantSubRange(const QuantRangePlan& plan,
                              uint64_t cursor,        // in [0, plan.bytes]
                              uint64_t maxBytes,
                              QuantSubRange& out) noexcept {
    out = QuantSubRange{};
    if (!plan.valid()) return false;
    if (cursor >= plan.bytes) return false;
    if (maxBytes == 0) return false;
    if ((maxBytes % plan.bytesPerBlock) != 0) return false;  // must be whole blocks
    uint64_t remaining = plan.bytes - cursor;
    uint64_t chunk = remaining < maxBytes ? remaining : maxBytes;
    out.offset = plan.offset + cursor;
    out.bytes = chunk;
    out.blocks = chunk / plan.bytesPerBlock;
    return true;
}

// ---------------------------------------------------------------------------
// Partial-row (single row exceeds budget) checked column-range math.
// Supports Q4_0(2), Q8_0(8), Q4_K(12), Q6_K(14) via quantGeometry.
// ---------------------------------------------------------------------------
inline bool mulChecked(uint64_t a, uint64_t b, uint64_t& out) noexcept {
    if (a != 0 && b > std::numeric_limits<uint64_t>::max() / a) return false;
    out = a * b;
    return true;
}
inline bool addChecked(uint64_t a, uint64_t b, uint64_t& out) noexcept {
    if (a > std::numeric_limits<uint64_t>::max() - b) return false;
    out = a + b;
    return true;
}

// Largest block-aligned column chunk that fits `budget` (<= cols).
inline bool colChunkForBudget(uint32_t type, uint64_t cols, uint64_t budget,
                              uint64_t& out) noexcept {
    out = 0;
    QuantGeom g;
    if (!quantGeometry(type, g) || g.elementsPerBlock == 0 || g.bytesPerBlock == 0)
        return false;
    if (cols == 0 || (cols % g.elementsPerBlock) != 0) return false;
    uint64_t chunkBlocks = budget / g.bytesPerBlock;
    if (chunkBlocks == 0) return false;                 // budget < one block
    uint64_t chunkCols;
    if (!mulChecked(chunkBlocks, g.elementsPerBlock, chunkCols)) return false;
    if (chunkCols > cols)
        chunkCols = (cols / g.elementsPerBlock) * g.elementsPerBlock;
    if (chunkCols == 0 || (chunkCols % g.elementsPerBlock) != 0) return false;
    out = chunkCols;
    return true;
}

struct PartialRowRange {
    uint64_t row = 0;
    uint64_t col = 0;
    uint64_t actualCols = 0;
    uint64_t byteOffset = 0;   // absolute within the tensor
    uint64_t chunkBytes = 0;
};

// Compute one block-aligned column-chunk range for a single row. Fail-closed on
// invalid dims, unsupported type, misalignment, overflow or out-of-bounds.
inline bool planPartialRowRange(uint64_t row, uint64_t col, uint64_t cols,
                                uint32_t type, uint64_t colChunk,
                                PartialRowRange& out) noexcept {
    out = PartialRowRange{};
    QuantGeom g;
    if (!quantGeometry(type, g) || g.elementsPerBlock == 0 || g.bytesPerBlock == 0)
        return false;
    if (cols == 0 || (cols % g.elementsPerBlock) != 0) return false;
    if (colChunk == 0 || (colChunk % g.elementsPerBlock) != 0) return false;
    if (col >= cols || (col % g.elementsPerBlock) != 0) return false;

    uint64_t blocksPerRow = cols / g.elementsPerBlock;
    uint64_t bytesPerRow;
    if (!mulChecked(blocksPerRow, g.bytesPerBlock, bytesPerRow)) return false;

    uint64_t actualCols = (cols - col < colChunk) ? (cols - col) : colChunk;
    if (actualCols == 0 || (actualCols % g.elementsPerBlock) != 0) return false;
    uint64_t chunkBytes;
    if (!mulChecked(actualCols / g.elementsPerBlock, g.bytesPerBlock, chunkBytes))
        return false;

    uint64_t rowOffset, colOffset, byteOffset;
    if (!mulChecked(row, bytesPerRow, rowOffset)) return false;
    if (!mulChecked(col / g.elementsPerBlock, g.bytesPerBlock, colOffset)) return false;
    if (!addChecked(rowOffset, colOffset, byteOffset)) return false;
    if (byteOffset > std::numeric_limits<uint64_t>::max() - chunkBytes) return false;

    out.row = row; out.col = col; out.actualCols = actualCols;
    out.byteOffset = byteOffset; out.chunkBytes = chunkBytes;
    return true;
}

} // namespace Deep2
} // namespace RawrXD