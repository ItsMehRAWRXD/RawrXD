#pragma once

#include "ReverseModel.hpp"

namespace Deep2::ReverseModel {

struct TargetResult {
    uint32_t nodeId = INVALID;

    // Target-selected token AFTER this node.
    Token nextToken = 0;

    bool valid = false;
};

struct CommitResult {
    Sequence accepted;
    std::vector<uint32_t> committedNodes;

    Token correction = 0;

    bool hasCorrection = false;
    bool valid = false;
    bool eos = false;
};

inline CommitResult verifyGreedy(
    const ReverseTree& tree,
    const VerificationPlan& plan,
    Token rootTargetToken,
    const std::vector<TargetResult>& results,
    Token eosToken
) {
    CommitResult out{};

    if (!plan.valid)
        return out;

    const auto& nodes = tree.nodes();

    std::vector<uint8_t> verified(nodes.size(), 0);
    std::vector<uint8_t> selected(nodes.size(), 0);
    std::vector<Token> next(nodes.size(), 0);

    for (uint32_t id : plan.nodeIds) {
        if (id == 0 || id >= nodes.size())
            return CommitResult{};

        selected[id] = 1;
    }

    for (const auto& r : results) {
        if (!r.valid ||
            r.nodeId >= nodes.size() ||
            !selected[r.nodeId] ||
            verified[r.nodeId])
            return CommitResult{};

        verified[r.nodeId] = 1;
        next[r.nodeId] = r.nextToken;
    }

    uint32_t parent = 0;
    Token target = rootTargetToken;

    for (;;) {
        uint32_t child = tree.find(parent, target);

        if (child == INVALID ||
            !selected[child] ||
            !verified[child]) {

            out.correction = target;
            out.hasCorrection = true;
            out.eos = target == eosToken;
            out.valid = true;

            return out;
        }

        out.accepted.push_back(target);
        out.committedNodes.push_back(child);

        if (target == eosToken) {
            out.eos = true;
            out.valid = true;
            return out;
        }

        parent = child;
        target = next[child];
    }
}

} // namespace Deep2::ReverseModel