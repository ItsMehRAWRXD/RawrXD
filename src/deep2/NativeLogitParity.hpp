#pragma once

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <numeric>
#include <queue>
#include <limits>
#include <vector>
#include "NativeLogitCapture.hpp"

namespace RawrXD::Deep2::Parity {

// Strict defaults are diagnostic defaults. Product acceptance profiles should
// choose their thresholds explicitly and record them with the receipt.
struct Thresholds {
    double maxAbs = 0.01;
    double rms = 0.001;
    double minCosine = 0.9999;
    double maxKL = 0.0001;
    std::size_t topK = 10;
    std::size_t minTopKMatches = 10;
    bool requireTop1 = true;
};

struct Result {
    bool valid = false;
    bool passed = false;
    std::size_t count = 0;
    std::size_t worstToken = 0;
    std::size_t referenceTop1 = 0;
    std::size_t candidateTop1 = 0;
    std::size_t topKMatches = 0;
    double maxAbs = 0.0;
    double rms = 0.0;
    double cosine = 0.0;
    double kl = 0.0;
    double referenceMean = 0.0;
    double candidateMean = 0.0;
    double referenceLogit = 0.0;
    double candidateLogit = 0.0;
};

inline bool ValidThresholds(const Thresholds& t, std::size_t vocabulary) noexcept {
    return std::isfinite(t.maxAbs) && std::isfinite(t.rms) &&
           std::isfinite(t.minCosine) && std::isfinite(t.maxKL) &&
           t.maxAbs >= 0.0 && t.rms >= 0.0 && t.maxKL >= 0.0 &&
           t.minCosine >= -1.0 && t.minCosine <= 1.0 &&
           t.topK > 0 && t.topK <= vocabulary &&
           t.minTopKMatches <= t.topK;
}

inline std::vector<std::size_t> TopK(const std::vector<float>& values, std::size_t k) {
    if (std::any_of(values.begin(), values.end(), [](float v) { return !std::isfinite(v); })) return {};
    k = (std::min)(k, values.size());
    if(!k)return {};
    auto better=[&](std::size_t a,std::size_t b){return values[a]==values[b]?a<b:values[a]>values[b];};
    std::vector<std::size_t> ids;ids.reserve(k);
    for(std::size_t i=0;i<values.size();++i){
        if(ids.size()<k){ids.push_back(i);std::push_heap(ids.begin(),ids.end(),better);}
        else if(better(i,ids.front())){std::pop_heap(ids.begin(),ids.end(),better);ids.back()=i;std::push_heap(ids.begin(),ids.end(),better);}
    }
    std::sort(ids.begin(),ids.end(),better);return ids;
}

inline double LogSumExp(const std::vector<float>& values) {
    if (values.empty()) return -std::numeric_limits<double>::infinity();
    if (std::any_of(values.begin(), values.end(), [](float v){return !std::isfinite(v);}))
        return std::numeric_limits<double>::quiet_NaN();
    const double maximum = *std::max_element(values.begin(), values.end());
    double sum = 0.0;
    for (float value : values) sum += std::exp(static_cast<double>(value) - maximum);
    return maximum + std::log(sum);
}

inline Result Compare(const std::vector<float>& reference,
                      const std::vector<float>& candidate,
                      const Thresholds& limits = {}) {
    Result result{};
    if (reference.empty() || reference.size() != candidate.size() ||
        !ValidThresholds(limits, reference.size())) {
        return result;
    }

    result.count = reference.size();
    double squared = 0.0;
    double dot = 0.0;
    double normA = 0.0;
    double normB = 0.0;
    double sumA = 0.0;
    double sumB = 0.0;

    for (std::size_t i = 0; i < result.count; ++i) {
        const double a = reference[i];
        const double b = candidate[i];
        if (!std::isfinite(a) || !std::isfinite(b)) {
            // Do not leak partial RMS or absolute-error metrics into an
            // invalid parity receipt after a late nonfinite logit.
            Result invalid{};
            invalid.count = result.count;
            invalid.worstToken = i;
            invalid.referenceLogit = a;
            invalid.candidateLogit = b;
            return invalid;
        }
        const double error = b - a;
        const double absolute = std::abs(error);
        squared += error * error;
        dot += a * b;
        normA += a * a;
        normB += b * b;
        sumA += a;
        sumB += b;
        if (i == 0 || absolute > result.maxAbs) {
            result.maxAbs = absolute;
            result.worstToken = i;
            result.referenceLogit = a;
            result.candidateLogit = b;
        }
    }

    result.rms = std::sqrt(squared / static_cast<double>(result.count));
    result.referenceMean = sumA / static_cast<double>(result.count);
    result.candidateMean = sumB / static_cast<double>(result.count);
    if (normA == 0.0 && normB == 0.0) {
        result.cosine = 1.0;
    } else if (normA == 0.0 || normB == 0.0) {
        result.cosine = 0.0;
    } else {
        result.cosine = std::clamp(dot / (std::sqrt(normA) * std::sqrt(normB)), -1.0, 1.0);
    }

    const auto referenceTop = TopK(reference, limits.topK);
    const auto candidateTop = TopK(candidate, limits.topK);
    if (referenceTop.size() != limits.topK || candidateTop.size() != limits.topK) return result;
    result.referenceTop1 = referenceTop.front();
    result.candidateTop1 = candidateTop.front();
    auto membership=candidateTop;
    std::sort(membership.begin(),membership.end());
    for(auto id:referenceTop) if(std::binary_search(membership.begin(),membership.end(),id)) ++result.topKMatches;

    const double maxA = *std::max_element(reference.begin(), reference.end());
    const double maxB = *std::max_element(candidate.begin(), candidate.end());
    double sumExpA = 0.0, sumExpB = 0.0;
    for (std::size_t i = 0; i < result.count; ++i) {
        sumExpA += std::exp(static_cast<double>(reference[i]) - maxA);
        sumExpB += std::exp(static_cast<double>(candidate[i]) - maxB);
    }
    const double logZA = std::log(sumExpA), logZB = std::log(sumExpB);
    for (std::size_t i = 0; i < result.count; ++i) {
        const double logP = (static_cast<double>(reference[i]) - maxA) - logZA;
        const double logQ = (static_cast<double>(candidate[i]) - maxB) - logZB;
        result.kl += std::exp(logP) * (logP - logQ);
    }
    if (!std::isfinite(result.rms) || !std::isfinite(result.cosine) ||
        !std::isfinite(result.kl)) {
        return result;
    }
    result.kl = std::max(0.0, result.kl);
    result.valid = true;
    result.passed = result.maxAbs <= limits.maxAbs &&
                    result.rms <= limits.rms &&
                    result.cosine >= limits.minCosine &&
                    result.kl <= limits.maxKL &&
                    result.topKMatches >= limits.minTopKMatches &&
                    (!limits.requireTop1 || result.referenceTop1 == result.candidateTop1);
    return result;
}

struct SequenceResult {
    bool valid = false;
    bool passed = false;
    std::size_t positions = 0;
    std::size_t firstFailure = (std::numeric_limits<std::size_t>::max)();
    // First failing token and the location of the largest finite difference.
    // A malformed frame/shape has no attributable token (max sentinel).
    std::size_t firstFailureToken = (std::numeric_limits<std::size_t>::max)();
    std::size_t worstPosition = (std::numeric_limits<std::size_t>::max)();
    std::size_t worstToken = (std::numeric_limits<std::size_t>::max)();
    double worstAbs = 0.0;
};

inline SequenceResult CompareSequence(const std::vector<std::vector<float>>& reference,
                                      const std::vector<std::vector<float>>& candidate,
                                      const Thresholds& limits = {}) {
    SequenceResult result;
    if (reference.empty() || reference.size() != candidate.size()) return result;
    const auto vocabulary = reference.front().size();
    if (!ValidThresholds(limits, vocabulary)) return result;
    for (std::size_t i = 0; i < reference.size(); ++i) {
        if (reference[i].size() != vocabulary || candidate[i].size() != vocabulary) {
            result.firstFailure = i;
            return result;
        }
    }
    result.valid = true;
    result.passed = true;
    for (std::size_t i = 0; i < reference.size(); ++i) {
        const auto r = Compare(reference[i], candidate[i], limits);
        ++result.positions;
        if (r.valid && (result.worstPosition == (std::numeric_limits<std::size_t>::max)() ||
            r.maxAbs > result.worstAbs)) {
            result.worstAbs = r.maxAbs;
            result.worstPosition = i;
            result.worstToken = r.worstToken;
        }
        if (!r.valid || reference[i].size() != vocabulary) result.valid = false;
        if (!r.passed || !r.valid || reference[i].size() != vocabulary) {
            result.passed = false;
            if (result.firstFailure == (std::numeric_limits<std::size_t>::max)()) {
                result.firstFailure = i;
                result.firstFailureToken = r.worstToken;
            }
        }
    }
    return result;
}

// Compare captured CPU/GPU sequences without retaining either full logits matrix.
inline SequenceResult CompareCaptures(CaptureReader& reference,CaptureReader& candidate,
                                     const Thresholds& limits={}) {
    SequenceResult result;
    if(&reference==&candidate||reference.SharesSourceWith(candidate)||
       reference.FramesRead()!=0||candidate.FramesRead()!=0||
       !reference.Ready()||!candidate.Ready()||reference.Vocabulary()!=candidate.Vocabulary()||
       reference.Positions()!=candidate.Positions()||!ValidThresholds(limits,reference.Vocabulary()))return result;
    // Two distinct reader objects are not independent witnesses if they read
    // the same inode/file ID (including hard links or path aliases).
    // Fail closed if identity cannot be verified: the caller must supply two
    // independently published capture artifacts.
    std::error_code identityError;
    if (reference.SourcePath().empty() || candidate.SourcePath().empty() ||
        std::filesystem::equivalent(reference.SourcePath(), candidate.SourcePath(),
                                    identityError) || identityError) return result;
    result.valid=true;result.passed=true;
    LogitFrame a,b;
    for(std::size_t i=0;i<reference.Positions();++i){
        if(!reference.Next(a)||!candidate.Next(b)||a.position!=i||b.position!=i||a.inputToken!=b.inputToken){
            result.valid=false;result.passed=false;
            if(result.firstFailure==(std::numeric_limits<std::size_t>::max)())result.firstFailure=i;
            return result;
        }
        const auto r=Compare(a.values,b.values,limits);++result.positions;
        if(r.valid && (result.worstPosition==(std::numeric_limits<std::size_t>::max)() ||
           r.maxAbs>result.worstAbs)) {
            result.worstAbs=r.maxAbs;
            result.worstPosition=i;
            result.worstToken=r.worstToken;
        }
        if(!r.valid)result.valid=false;
        if(!r.valid||!r.passed) {
            result.passed=false;
            if(result.firstFailure==(std::numeric_limits<std::size_t>::max)()) {
                result.firstFailure=i;
                result.firstFailureToken=r.worstToken;
            }
        }
    }
    if(!reference.Complete()||!candidate.Complete()) {
        result.valid=false;result.passed=false;
        if(result.firstFailure==(std::numeric_limits<std::size_t>::max)())result.firstFailure=result.positions;
    }
    return result;
}

} // namespace RawrXD::Deep2::Parity
