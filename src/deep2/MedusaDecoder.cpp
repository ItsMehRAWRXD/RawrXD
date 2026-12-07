// ============================================================================
// MedusaDecoder.cpp — Speculative multi-head decoding (production implementation)
//
// Batch 211: out-of-line implementations for the declared MedusaDecoder
// interface, with a CORRECTED multi-position verification contract. The
// previous verifyCandidates accepted a single position of main-model logits
// ([vocabSize]); that is insufficient to certify multi-token speculative
// acceptance. The corrected contract takes [numPositions][vocabSize] so each
// speculative depth is verified against its own main-model position.
//
// Head weights are non-owning views (MedusaHeadWeights::weightData); the
// decoder does not take ownership. FP32 (quantType 0) is the reference path.
// ============================================================================
#include "deep2/MedusaDecoder.hpp"
#include <limits>

namespace Deep2 {

MedusaDecoder::MedusaDecoder() = default;

MedusaDecoder::~MedusaDecoder() = default;

bool MedusaDecoder::initialize(const MedusaConfig& config) {
    if (config.numHeads == 0 || config.numHeads > 16) return false;
    config_ = config;
    numHeads_ = config.numHeads;
    for (size_t i = 0; i < 16; ++i) heads_[i] = MedusaHeadWeights{};
    stats_ = MedusaStats{};
    return true;
}

void MedusaDecoder::setHeadWeights(size_t headIndex, const MedusaHeadWeights& weights) {
    if (headIndex >= 16) return;
    if (headIndex >= numHeads_) numHeads_ = headIndex + 1;
    heads_[headIndex] = weights;
}

void MedusaDecoder::projectHead(size_t headIndex, const float* hiddenState,
                                float* logits, size_t vocabSize) {
    if (headIndex >= numHeads_ || !hiddenState || !logits || vocabSize == 0) return;
    const MedusaHeadWeights& w = heads_[headIndex];
    if (!w.weightData || w.quantType != 0 || w.cols == 0) {
        for (size_t v = 0; v < vocabSize; ++v) logits[v] = 0.0f;
        return;
    }
    const float* wd = static_cast<const float*>(w.weightData);
    const size_t cols = w.cols;
    for (size_t v = 0; v < vocabSize; ++v) {
        const float* row = wd + v * cols;
        float acc = 0.0f;
        for (size_t h = 0; h < cols; ++h) acc += row[h] * hiddenState[h];
        logits[v] = acc;
    }
}

void MedusaDecoder::topKFromLogits(const float* logits, size_t vocabSize,
                                   size_t k, std::vector<MedusaCandidate>& out,
                                   int headIndex, int parentIndex) {
    if (!logits || vocabSize == 0 || k == 0) return;
    // Partial selection of top-k (greedy temperature 0 path).
    std::vector<std::pair<float,int>> scored;
    scored.reserve(vocabSize);
    for (size_t v = 0; v < vocabSize; ++v)
        scored.emplace_back(logits[v], (int)v);
    const size_t kk = (std::min)(k, vocabSize);
    std::partial_sort(scored.begin(), scored.begin() + kk, scored.end(),
        [](const auto& a, const auto& b){ return a.first > b.first; });
    for (size_t i = 0; i < kk; ++i) {
        out.push_back(MedusaCandidate{scored[i].second, scored[i].first, headIndex, parentIndex});
    }
}

std::vector<SpeculativeTreeNode> MedusaDecoder::buildTree(
    const std::vector<std::vector<MedusaCandidate>>& perHeadCandidates,
    const int* lastAcceptedToken, size_t numLastTokens) {
    (void)lastAcceptedToken; (void)numLastTokens;
    std::vector<SpeculativeTreeNode> nodes;
    int parentToken = -1;
    for (size_t depth = 1; depth <= perHeadCandidates.size(); ++depth) {
        const auto& headCands = perHeadCandidates[depth - 1];
        if (headCands.empty()) break;
        // One node per depth on the greedy path (tree width bounded by config).
        const MedusaCandidate& c = headCands.front();
        nodes.push_back(SpeculativeTreeNode{c.tokenId, c.probability, parentToken,
                                            (int)depth, false});
        parentToken = c.tokenId;
    }
    return nodes;
}

std::vector<SpeculativeTreeNode> MedusaDecoder::generateCandidates(
    const float* hiddenState, size_t hiddenDim,
    const int* lastAcceptedToken, size_t numLastTokens) {
    if (!hiddenState || hiddenDim == 0 || !config_.enabled || numHeads_ == 0)
        return {};
    std::vector<std::vector<MedusaCandidate>> perHead;
    perHead.reserve(numHeads_);
    std::vector<float> logits(config_.topKPerHead > 0 ? 0 : 0);  // sized per head below
    for (size_t h = 0; h < numHeads_; ++h) {
        const MedusaHeadWeights& w = heads_[h];
        if (!w.weightData || w.rows == 0) { perHead.emplace_back(); continue; }
        std::vector<float> headLogits(w.rows);
        projectHead(h, hiddenState, headLogits.data(), w.rows);
        std::vector<MedusaCandidate> cands;
        topKFromLogits(headLogits.data(), w.rows, config_.topKPerHead, cands, (int)h, -1);
        perHead.push_back(std::move(cands));
    }
    return buildTree(perHead, lastAcceptedToken, numLastTokens);
}

// CORRECTED multi-position verification: mainLogits is [numPositions][vocabSize].
size_t MedusaDecoder::verifyCandidates(
    const std::vector<SpeculativeTreeNode>& candidates,
    const float* mainLogits, size_t numPositions, size_t vocabSize,
    int* acceptedTokens, size_t maxAccept) {
    if (!mainLogits || vocabSize == 0 || !acceptedTokens || maxAccept == 0)
        return 0;
    size_t accepted = 0;
    int lastToken = -1;  // root
    const size_t limit = (std::min)(maxAccept, numPositions);
    for (size_t d = 1; d <= limit; ++d) {
        const SpeculativeTreeNode* pick = nullptr;
        for (const auto& c : candidates) {
            if (c.depth == (int)d && c.parentId == lastToken) { pick = &c; break; }
        }
        if (!pick) break;
        const float* lg = mainLogits + (d - 1) * vocabSize;
        int argmax = 0; float best = lg[0];
        for (size_t v = 1; v < vocabSize; ++v) {
            if (lg[v] > best) { best = lg[v]; argmax = (int)v; }
        }
        if (argmax != pick->tokenId) break;  // longest verified prefix only
        acceptedTokens[accepted++] = pick->tokenId;
        lastToken = pick->tokenId;
    }
    stats_.update(accepted > 0, accepted);
    return accepted;
}

bool MedusaDecoder::shouldSpeculate() const {
    if (!config_.enabled || numHeads_ == 0 || stats_.autoDisabled) return false;
    if (stats_.consecutiveFails >= config_.maxConsecutiveFails) return false;
    return true;
}

} // namespace Deep2