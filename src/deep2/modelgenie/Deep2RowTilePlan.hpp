//=============================================================================
// Deep2RowTilePlan.hpp — complete-row tiling planner (Sprint 03D-02/03/04)
//=============================================================================
// Partitions a quantized weight matrix W[M x K] into bounded, COMPLETE-ROW
// tiles so provider-backed GPU GEMV can run without partial-sum accumulation.
// Each tile covers whole rows [firstRow, firstRow+rows) and a block-aligned
// byte range. If one row exceeds the scratch budget, complete-row tiling is
// impossible and `partialRowRequired` is set (03D-04 follow-up).
//
// Row-stride is validated against the GGML block geometry: K must be a whole
// number of blocks, else fail-closed (QUANT_ROW_STRIDE_ERRORS).
// Standard C++20, header-only, no dependencies.
//=============================================================================
#pragma once
#include <cstdint>
#include "deep2/modelgenie/Deep2QuantRangePlan.hpp"

namespace RawrXD {
namespace Deep2 {

struct RowTile {
    uint64_t firstRow = 0;
    uint32_t rows = 0;
    uint64_t byteOffset = 0;   // relative to the matrix base
    uint64_t bytes = 0;        // = rows * bytesPerRow (block-aligned)
    bool partialRow = false;   // set when a single row exceeds budget
};

struct RowTilePlan {
    uint64_t rows = 0;
    uint32_t cols = 0;
    uint64_t bytesPerRow = 0;
    uint32_t rowsPerTile = 0;
    uint64_t totalBytes = 0;
    bool partialRowRequired = false;
    bool valid() const noexcept { return rows != 0 && bytesPerRow != 0; }
};

// Validate row stride and compute the complete-row tiling geometry.
inline bool planRowTiles(uint64_t rows, uint32_t cols, uint32_t type,
                         uint64_t scratchBudget, RowTilePlan& out) noexcept {
    out = RowTilePlan{};
    QuantGeom g;
    if (!quantGeometry(type, g)) return false;          // unknown type
    if (rows == 0 || cols == 0) return false;
    if (g.elementsPerBlock == 0 || (cols % g.elementsPerBlock) != 0)
        return false;                                    // row-stride misaligned
    uint64_t blocksPerRow = cols / g.elementsPerBlock;
    uint64_t bytesPerRow = blocksPerRow * g.bytesPerBlock;
    if (bytesPerRow == 0) return false;
    uint64_t total = rows * bytesPerRow;                 // rows*bytesPerRow fits (rows<=2^32)
    out.rows = rows;
    out.cols = cols;
    out.bytesPerRow = bytesPerRow;
    out.totalBytes = total;
    if (scratchBudget < bytesPerRow) {
        out.partialRowRequired = true;                   // 03D-04: needs partial-row accumulation
        out.rowsPerTile = 0;
        return true;
    }
    uint64_t rowsPerTile = scratchBudget / bytesPerRow;
    if (rowsPerTile == 0) rowsPerTile = 1;
    if (rowsPerTile > rows) rowsPerTile = rows;
    out.rowsPerTile = static_cast<uint32_t>(rowsPerTile);
    return true;
}

// Next complete-row tile starting at `cursorRow`. Returns false when exhausted
// or when the plan requires partial-row handling.
inline bool nextRowTile(const RowTilePlan& plan, uint64_t cursorRow,
                        RowTile& out) noexcept {
    out = RowTile{};
    if (!plan.valid() || plan.partialRowRequired) return false;
    if (cursorRow >= plan.rows) return false;
    uint64_t rows = plan.rowsPerTile;
    if (rows == 0) return false;
    if (cursorRow + rows > plan.rows) rows = plan.rows - cursorRow;
    out.firstRow = cursorRow;
    out.rows = static_cast<uint32_t>(rows);
    out.byteOffset = cursorRow * plan.bytesPerRow;
    out.bytes = rows * plan.bytesPerRow;
    out.partialRow = false;
    return true;
}

} // namespace Deep2
} // namespace RawrXD