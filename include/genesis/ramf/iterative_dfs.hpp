#pragma once

//==============================================================================
// iterative_dfs.hpp
//
// Iterative depth-first dependency traversal with an explicitly bounded
// worklist. Replaces recursive DFS to prevent unbounded stack growth on
// large dependency graphs.
//
// Provides:
//   * IterativeDfs - bounded iterative DFS with 3-color cycle detection
//   * DfsResult - visitation order, cycle detection, capacity exhaustion
//
// Zero external dependencies (C++17 standard library only).
//==============================================================================

#include <cstddef>
#include <cstdint>
#include <optional>
#include <unordered_map>
#include <vector>

namespace genesis::ramf::dfs {

//------------------------------------------------------------------------------
// DfsResult
//------------------------------------------------------------------------------

enum class DfsStatus : uint32_t {
    Ok              = 0,   // Traversal completed successfully
    CycleDetected   = 1,   // A dependency cycle was found
    CapacityExhaust = 2,   // Worklist capacity limit reached
    MissingDep      = 3,   // A dependency node is not in the graph
};

struct DfsResult {
    DfsStatus status{DfsStatus::Ok};
    std::vector<uint64_t> visit_order;  // Nodes in post-order (dependencies first)
    std::vector<uint64_t> cycle_path;   // Nodes forming the detected cycle (if any)
    uint64_t nodes_visited{0};
    uint64_t max_worklist_size{0};
};

//------------------------------------------------------------------------------
// IterativeDfs
//
// Iterative DFS over a dependency graph where each node has a list of
// dependency node IDs. Uses an explicit stack (worklist) instead of
// recursion, with configurable capacity limits.
//
// Graph representation: caller provides a lookup function that maps
// node_id -> vector<dependency_node_ids>.
//------------------------------------------------------------------------------

template <typename DepLookupFn>
class IterativeDfs {
public:
    explicit IterativeDfs(uint64_t max_worklist_size = 1'000'000ULL)
        : max_worklist_size_(max_worklist_size) {}

    // Traverse from start_node, visiting all reachable dependencies in
    // post-order (dependencies before dependents).
    // Returns DfsResult with status, visit order, and optional cycle path.
    DfsResult traverse(uint64_t start_node, DepLookupFn lookup) {
        DfsResult result{};
        result.status = DfsStatus::Ok;

        // 3-color marking: White=unvisited, Gray=in-progress (on stack),
        // Black=fully processed.
        enum Color : uint8_t { White = 0, Gray = 1, Black = 2 };

        std::unordered_map<uint64_t, Color> color;

        // Explicit worklist stack: (node_id, phase)
        // phase 0 = entering node (first time seen)
        // phase 1 = exiting node (all deps processed)
        struct StackFrame {
            uint64_t node_id;
            uint8_t  phase;
        };

        std::vector<StackFrame> worklist;
        worklist.reserve(1024);

        // Helper to push a frame, checking capacity.
        auto push_frame = [&](uint64_t nid, uint8_t ph) -> bool {
            if (worklist.size() >= max_worklist_size_) {
                result.status = DfsStatus::CapacityExhaust;
                return false;
            }
            worklist.push_back({nid, ph});
            result.max_worklist_size =
                std::max(result.max_worklist_size, worklist.size());
            return true;
        };

        // Start traversal.
        if (!push_frame(start_node, 0)) return result;

        while (!worklist.empty()) {
            StackFrame& frame = worklist.back();
            uint64_t node = frame.node_id;

            if (frame.phase == 0) {
                // Entering node.
                Color& c = color[node];
                if (c == Gray) {
                    // Back-edge: cycle detected.
                    result.status = DfsStatus::CycleDetected;
                    // Build cycle path from worklist.
                    for (auto it = worklist.rbegin(); it != worklist.rend(); ++it) {
                        result.cycle_path.push_back(it->node_id);
                        if (it->node_id == node) break;
                    }
                    result.cycle_path.push_back(node);
                    return result;
                }
                if (c == Black) {
                    // Already fully processed; pop and continue.
                    worklist.pop_back();
                    continue;
                }

                c = Gray;  // Mark as in-progress.

                // Look up dependencies.
                auto deps = lookup(node);
                if (!deps.has_value()) {
                    // Missing dependency node.
                    result.status = DfsStatus::MissingDep;
                    result.visit_order.push_back(node);
                    worklist.pop_back();
                    continue;
                }

                // Store dep list for resumption.
                dep_lists_[node] = std::move(deps.value());

                // Push exit frame so we record node after deps.
                if (!push_frame(node, 1)) return result;

                // Push dependency frames (in reverse order so first dep
                // is processed first due to LIFO).
                auto& deps_ref = dep_lists_[node];
                for (auto dit = deps_ref.rbegin(); dit != deps_ref.rend(); ++dit) {
                    if (!push_frame(*dit, 0)) return result;
                }
            } else {
                // Exiting node: all dependencies processed.
                color[node] = Black;
                result.visit_order.push_back(node);
                ++result.nodes_visited;

                // Clean up temporary dep list.
                dep_lists_.erase(node);

                worklist.pop_back();
            }
        }

        return result;
    }

private:
    uint64_t max_worklist_size_;
    std::unordered_map<uint64_t, std::vector<uint64_t>> dep_lists_;
};

} // namespace genesis::ramf::dfs
