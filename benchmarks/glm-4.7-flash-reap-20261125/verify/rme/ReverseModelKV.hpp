#pragma once

#include "ReverseModelVerify.hpp"
#include <utility>

namespace Deep2::ReverseModel {

struct KVPage {
    uint32_t nodeId = INVALID;

    std::vector<uint8_t> key;
    std::vector<uint8_t> value;
};

class TransactionalKV {
public:
    bool begin() {
        if (active_)
            return false;

        pending_.clear();
        active_ = true;
        return true;
    }

    bool stage(KVPage page) {
        if (!active_ ||
            page.nodeId == INVALID ||
            page.key.empty() ||
            page.value.empty())
            return false;

        for (const auto& existing : pending_)
            if (existing.nodeId == page.nodeId)
                return false;

        pending_.push_back(std::move(page));
        return true;
    }

    bool commit(
        const ReverseTree& tree,
        const CommitResult& result
    ) {
        if (!active_ || !result.valid ||
            result.accepted.size() !=
            result.committedNodes.size())
            return false;

        std::vector<size_t> indices;
        uint32_t parent = 0;

        const auto& nodes = tree.nodes();

        for (size_t n = 0;
             n < result.committedNodes.size();
             ++n) {

            uint32_t id = result.committedNodes[n];

            if (id == 0 ||
                id >= nodes.size() ||
                nodes[id].parent != parent ||
                nodes[id].token != result.accepted[n])
                return false;

            auto it = std::find_if(
                pending_.begin(),
                pending_.end(),
                [&](const KVPage& p) {
                    return p.nodeId == id;
                }
            );

            if (it == pending_.end())
                return false;

            indices.push_back(
                size_t(it - pending_.begin())
            );

            parent = id;
        }

        committed_.reserve(
            committed_.size() + indices.size()
        );

        for (size_t index : indices)
            committed_.push_back(
                std::move(pending_[index])
            );

        pending_.clear();
        active_ = false;
        return true;
    }

    void rollback() noexcept {
        pending_.clear();
        active_ = false;
    }

    size_t committedCount() const noexcept {
        return committed_.size();
    }

    size_t pendingCount() const noexcept {
        return pending_.size();
    }

private:
    bool active_ = false;

    std::vector<KVPage> pending_;
    std::vector<KVPage> committed_;
};

} // namespace Deep2::ReverseModel