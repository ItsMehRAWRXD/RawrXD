//=============================================================================
// Deep2TiledGemv.hpp — provider-backed complete-row tiled GEMV (03D-05/08/11)
//=============================================================================
// Consumes RowTilePlan + a range provider to run bounded, COMPLETE-ROW tiled
// GEMV. Each tile is materialized into bounded scratch (or leased zero-copy),
// dispatched to a backend, and reclaimed according to an explicit lifetime
// policy:
//
//   ReleaseMode::Sync     - reclaim immediately after dispatch returns
//                           (correct only when the backend consumed synchronously)
//   ReleaseMode::Deferred - DO NOT reclaim; the caller retains every lease and
//                           releases it after verified GPU completion
//
// This distinction prevents use-after-release when dispatch records async
// Vulkan commands that outlive the recording call.
//
// dispatchTile(tilePtr, tileBytes, x, outRows, rows, cols) must write
// outRows[0..rows) = W_tile * x. Standard C++20, header-only.
//=============================================================================
#pragma once
#include <cstdint>
#include <cstring>
#include <vector>
#include "deep2/modelgenie/Deep2RowTilePlan.hpp"
#include "deep2/modelgenie/Deep2TensorLease.hpp"

namespace RawrXD {
namespace Deep2 {

enum class ReleaseMode : uint8_t { Sync = 0, Deferred = 1 };

struct TiledGemvLoc { uint64_t offset; uint64_t bytes; };

// Complete-row tiled GEMV. Returns false on any bounds/budget/dispatch failure
// or when partial-row handling is required (use tiledGemvPartialRow).
template <class Provider, class Dispatch>
bool tiledGemv(Provider& provider,
               const TiledGemvLoc& loc,
               uint32_t rows, uint32_t cols, uint32_t type,
               const float* x, float* y,
               uint64_t scratchBudget,
               BoundedLeasePool& pool,
               Dispatch&& dispatchTile,
               ReleaseMode releaseMode = ReleaseMode::Sync) noexcept {
    if (!x || !y) return false;
    RowTilePlan plan;
    if (!planRowTiles(rows, cols, type, scratchBudget, plan)) return false;
    if (plan.partialRowRequired) return false;

    uint64_t cursor = 0;
    RowTile tile;
    while (nextRowTile(plan, cursor, tile)) {
        TensorLease lease;
        if (!materializeRange(provider, loc, tile.byteOffset,
                              static_cast<size_t>(tile.bytes), pool, lease))
            return false;
        const bool ok = dispatchTile(lease.pointer, tile.bytes, x,
                                     y + tile.firstRow,
                                     static_cast<uint32_t>(tile.rows), cols);
        if (releaseMode == ReleaseMode::Sync)
            pool.release((void*)lease.pointer, lease.bytes);
        if (!ok) return false;
        cursor = tile.firstRow + tile.rows;
    }
    return cursor == rows;
}

// Partial-row tiled GEMV for the case where a single quantized row exceeds the
// scratch budget. Each output row is split into block-aligned COLUMN chunks;
// each chunk accumulates a partial dot product into that row. Deterministic
// accumulation order (ascending column chunks) is preserved.
//
// dispatchCol(chunkPtr, chunkBytes, xChunk, outRow, colsChunk) must add
// W_row[:, colsChunk] * xChunk into outRow[0..colsChunk).
template <class Provider, class Dispatch>
bool tiledGemvPartialRow(Provider& provider,
                         const TiledGemvLoc& loc,
                         uint32_t rows, uint32_t cols, uint32_t type,
                         const float* x, float* y,
                         uint64_t scratchBudget,
                         BoundedLeasePool& pool,
                         Dispatch&& dispatchCol,
                         ReleaseMode releaseMode = ReleaseMode::Sync) noexcept {
    if (!x || !y) return false;
    QuantGeom g;
    if (!quantGeometry(type, g)) return false;
    if (g.elementsPerBlock == 0 || (cols % g.elementsPerBlock) != 0) return false;
    const uint64_t blocksPerRow = cols / g.elementsPerBlock;
    const uint64_t bytesPerRow = blocksPerRow * g.bytesPerBlock;
    const uint64_t bytesPerElem = bytesPerRow / cols;          // >=1
    uint64_t colsPerChunk = scratchBudget / bytesPerElem;
    if (colsPerChunk == 0) return false;
    // round colsPerChunk down to a whole number of blocks
    colsPerChunk = (colsPerChunk / g.elementsPerBlock) * g.elementsPerBlock;
    if (colsPerChunk == 0) return false;

    for (uint32_t r = 0; r < rows; ++r) {
        std::memset(y + r, 0, sizeof(float));                  // one output elem per row
        for (uint64_t col = 0; col < cols; col += colsPerChunk) {
            uint64_t chunkCols = cols - col;
            if (chunkCols > colsPerChunk) chunkCols = colsPerChunk;
            uint64_t chunkBytes = chunkCols * bytesPerElem;
            uint64_t byteOffset = r * bytesPerRow + col * bytesPerElem;
            TensorLease lease;
            if (!materializeRange(provider, loc, byteOffset,
                                  static_cast<size_t>(chunkBytes), pool, lease))
                return false;
            const bool ok = dispatchCol(lease.pointer, chunkBytes,
                                        x + col, y + r,
                                        static_cast<uint32_t>(chunkCols));
            if (releaseMode == ReleaseMode::Sync)
                pool.release((void*)lease.pointer, lease.bytes);
            if (!ok) return false;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// Rolling completion-driven tiled GEMV (bounded-memory, async-safe).
// Reclaims COMPLETED tiles to reuse their allocations instead of retaining the
// whole tensor. Peak residency is bounded by the pool budget, not tensor size.
//
// dispatchTile(...) returns a completion token (0 == synchronously complete).
// pollComplete(token) returns true once that tile's GPU work has completed.
// When the pool lacks room for the next tile, completed in-flight tiles are
// reclaimed and their slots reused; if none are complete the call fails closed
// (the caller retries after observing completion) rather than exceeding budget.
// The caller must ensure all tiles are complete before the final drain.
template <class Provider, class Dispatch, class Poll>
bool rollingTiledGemv(Provider& provider,
                      const TiledGemvLoc& loc,
                      uint32_t rows, uint32_t cols, uint32_t type,
                      const float* x, float* y,
                      uint64_t scratchBudget,
                      BoundedLeasePool& pool,
                      Dispatch&& dispatchTile,
                      Poll&& pollComplete) noexcept {
    if (!x || !y) return false;
    RowTilePlan plan;
    if (!planRowTiles(rows, cols, type, scratchBudget, plan)) return false;
    if (plan.partialRowRequired) return false;

    struct InFlight { TensorLease lease; uint64_t token; };
    std::vector<InFlight> inflight;

    uint64_t cursor = 0;
    RowTile tile;
    while (nextRowTile(plan, cursor, tile)) {
        // Make room: reclaim completed tiles (rolling) before acquiring.
        while (pool.remaining() < tile.bytes) {
            size_t before = inflight.size();
            for (size_t i = 0; i < inflight.size();) {
                if (!pollComplete(inflight[i].token)) { ++i; continue; }
                pool.release((void*)inflight[i].lease.pointer, inflight[i].lease.bytes);
                inflight.erase(inflight.begin() + static_cast<std::ptrdiff_t>(i));
            }
            if (inflight.size() == before) return false;  // nothing reclaimable -> fail-closed
        }
        TensorLease lease;
        if (!materializeRange(provider, loc, tile.byteOffset,
                              static_cast<size_t>(tile.bytes), pool, lease))
            return false;
        const uint64_t token = dispatchTile(lease.pointer, tile.bytes, x,
                                            y + tile.firstRow,
                                            static_cast<uint32_t>(tile.rows), cols);
        inflight.push_back(InFlight{lease, token});
        cursor = tile.firstRow + tile.rows;
    }
    // Drain: caller guarantees completion; release all remaining leases.
    for (const auto& f : inflight)
        pool.release((void*)f.lease.pointer, f.lease.bytes);
    return cursor == rows;
}

} // namespace Deep2
} // namespace RawrXD