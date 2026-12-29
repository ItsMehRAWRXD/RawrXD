#pragma once

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <vector>

namespace Deep2::ReverseModel {

using Token = uint32_t;
using Sequence = std::vector<Token>;

constexpr uint32_t INVALID =
    std::numeric_limits<uint32_t>::max();

struct Node {
    Token token = 0;
    uint32_t parent = INVALID;
    uint32_t depth = 0;
    double probability = 0.0;
    std::vector<uint32_t> children;
};

struct Candidate {
    Sequence tokens;
    double probability = 0.0;
};

class ReverseTree {
public:
    ReverseTree() {
        clear();
    }

    void clear() {
        nodes_.clear();
        nodes_.push_back(Node{});
        nodes_[0].probability = 1.0;
    }

    bool insert(const Candidate& candidate) {
        if (candidate.tokens.empty() ||
            candidate.tokens.size() > 1024 ||
            !std::isfinite(candidate.probability) ||
            candidate.probability <= 0.0 ||
            candidate.probability > 1.0)
            return false;

        uint32_t parent = 0;

        for (Token token : candidate.tokens) {
            uint32_t child = find(parent, token);

            if (child == INVALID) {
                if (nodes_.size() >= INVALID)
                    return false;

                Node node{};
                node.token = token;
                node.parent = parent;
                node.depth = nodes_[parent].depth + 1;

                child = static_cast<uint32_t>(
                    nodes_.size()
                );

                nodes_.push_back(std::move(node));
                nodes_[parent].children.push_back(child);
            }

            nodes_[child].probability = std::max(
                nodes_[child].probability,
                candidate.probability
            );

            parent = child;
        }

        return true;
    }

    uint32_t find(
        uint32_t parent,
        Token token
    ) const noexcept {
        if (parent >= nodes_.size())
            return INVALID;

        for (uint32_t child : nodes_[parent].children)
            if (nodes_[child].token == token)
                return child;

        return INVALID;
    }

    bool isAncestor(
        uint32_t ancestor,
        uint32_t node
    ) const noexcept {
        if (ancestor >= nodes_.size() ||
            node >= nodes_.size())
            return false;

        while (node != INVALID) {
            if (node == ancestor)
                return true;

            node = nodes_[node].parent;
        }

        return false;
    }

    const std::vector<Node>& nodes() const noexcept {
        return nodes_;
    }

private:
    std::vector<Node> nodes_;
};

struct VerificationPlan {
    Sequence tokens;
    std::vector<uint32_t> nodeIds;
    std::vector<uint32_t> positions;

    // Row-major causal attention mask.
    std::vector<uint8_t> attentionMask;

    uint32_t width = 0;
    bool valid = false;
};

inline VerificationPlan buildPlan(
    const ReverseTree& tree,
    uint32_t contextLength,
    uint32_t maxNodes
) {
    VerificationPlan plan{};

    const auto& nodes = tree.nodes();

    if (nodes.size() <= 1 ||
        maxNodes == 0 ||
        maxNodes > 4096)
        return plan;

    std::vector<uint32_t> frontier =
        nodes[0].children;

    // Select high-confidence candidates while
    // preserving parent-before-child ordering.
    while (!frontier.empty() &&
           plan.nodeIds.size() < maxNodes) {

        auto best = std::max_element(
            frontier.begin(),
            frontier.end(),
            [&](uint32_t a, uint32_t b) {
                return nodes[a].probability <
                       nodes[b].probability;
            }
        );

        uint32_t id = *best;
        frontier.erase(best);

        if (nodes[id].depth - 1 >
            UINT32_MAX - contextLength)
            return VerificationPlan{};

        plan.nodeIds.push_back(id);
        plan.tokens.push_back(nodes[id].token);

        plan.positions.push_back(
            contextLength + nodes[id].depth - 1
        );

        for (uint32_t child : nodes[id].children)
            frontier.push_back(child);
    }

    plan.width = static_cast<uint32_t>(
        plan.tokens.size()
    );

    plan.attentionMask.resize(
        size_t(plan.width) * plan.width,
        0
    );

    for (uint32_t row = 0; row < plan.width; ++row) {
        for (uint32_t col = 0; col < plan.width; ++col) {
            plan.attentionMask[
                size_t(row) * plan.width + col
            ] = tree.isAncestor(
                plan.nodeIds[col],
                plan.nodeIds[row]
            ) ? 1 : 0;
        }
    }

    plan.valid = plan.width > 0;
    return plan;
}

} // namespace Deep2::ReverseModel