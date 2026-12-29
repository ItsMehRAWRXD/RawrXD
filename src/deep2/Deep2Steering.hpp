#pragma once
// RawrXD Deep2 — dependency-free, header-only, C++17 session steering.
// Apply only to a COPY of raw logits. Never use steered logits for parity evidence.
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <array>

namespace rawrxd::deep2 {
struct SteeringConfig {
    bool enabled = false;
    bool certification_mode = false;
    float temperature = 1.0f; // 0 => deterministic argmax (not applied as a logit transform)
    float repetition_penalty = 1.0f; // >= 1
    std::unordered_map<uint32_t, float> logit_bias;
    std::unordered_set<uint32_t> blocked_tokens;
    std::unordered_set<uint32_t> allowed_tokens; // empty => no allowlist
    size_t history_window = 128;
    bool degeneration_recovery = false;
    float recovery_strength = 1.0f;
    size_t recovery_capacity = 1024;
};

struct RecoveryEntry {
    uint64_t fingerprint = 0;
    uint32_t repeated_token = 0;
    uint32_t alternative_token = 0;
    int16_t correction_q8 = 0;
    uint16_t severity = 0;
    uint32_t age = 0;
};

class SteeringController final {
    SteeringConfig cfg_;
    std::vector<uint32_t> history_;
    std::vector<RecoveryEntry> recovery_;
    uint32_t recovery_age_ = 0;

    static uint64_t Fingerprint(const std::vector<uint32_t>& v, size_t begin) noexcept {
        uint64_t h = 1469598103934665603ull;
        for (size_t i = begin; i < v.size(); ++i) { h ^= v[i] + 0x9e3779b97f4a7c15ull; h *= 1099511628211ull; }
        return h;
    }
    bool RepeatedSuffix(size_t width) const noexcept {
        if (history_.size() < width * 2) return false;
        const size_t a = history_.size() - width * 2, b = history_.size() - width;
        for (size_t i = 0; i < width; ++i) if (history_[a+i] != history_[b+i]) return false;
        return true;
    }
public:
    void Configure(const SteeringConfig& cfg) {
        if (!std::isfinite(cfg.temperature) || cfg.temperature < 0.0f ||
            !std::isfinite(cfg.repetition_penalty) || cfg.repetition_penalty < 1.0f)
            throw std::invalid_argument("invalid steering temperature or repetition penalty");
        for (const auto& p : cfg.logit_bias)
            if (!std::isfinite(p.second)) throw std::invalid_argument("nonfinite logit bias");
        cfg_ = cfg;
    }
    const SteeringConfig& Config() const noexcept { return cfg_; }
    void Reset() noexcept { history_.clear(); recovery_.clear(); recovery_age_ = 0; }
    void Observe(uint32_t token) {
        if (!cfg_.history_window) return;
        history_.push_back(token);
        if (history_.size() > cfg_.history_window)
            history_.erase(history_.begin(), history_.begin() + (history_.size() - cfg_.history_window));
    }
    bool Active() const noexcept { return cfg_.enabled && !cfg_.certification_mode; }

    void ObserveRecovery(uint32_t selected, uint32_t alternative, float correction, uint16_t severity = 1) {
        if (!cfg_.degeneration_recovery || cfg_.certification_mode || !cfg_.recovery_capacity || !std::isfinite(correction)) return;
        const size_t width = history_.size() >= 8 && RepeatedSuffix(8) ? 8 : history_.size() >= 4 && RepeatedSuffix(4) ? 4 : 1;
        const uint64_t fp = Fingerprint(history_, history_.size() > width ? history_.size() - width : 0);
        ++recovery_age_;
        RecoveryEntry e{}; e.fingerprint = fp; e.repeated_token = selected; e.alternative_token = alternative;
        e.correction_q8 = static_cast<int16_t>(std::clamp(correction * 256.0f, -32768.0f, 32767.0f)); e.severity = severity; e.age = recovery_age_;
        for (auto& old : recovery_) if (old.fingerprint == fp && old.repeated_token == selected) { old = e; return; }
        if (recovery_.size() < cfg_.recovery_capacity) recovery_.push_back(e);
        else *std::min_element(recovery_.begin(), recovery_.end(), [](const auto& a, const auto& b){ return a.age < b.age; }) = e;
    }

    // Mutates caller-owned working logits only; caller must retain original raw logits.
    // Returns false if no selectable token remains. Does not sample or execute tools.
    bool Apply(std::vector<float>& logits) const {
        if (!Active()) return !logits.empty();
        if (logits.empty()) return false;
        const float neg_inf = -std::numeric_limits<float>::infinity();
        for (size_t i = 0; i < logits.size(); ++i) {
            if (!std::isfinite(logits[i])) return false;
            if ((!cfg_.allowed_tokens.empty() && !cfg_.allowed_tokens.count(static_cast<uint32_t>(i))) ||
                cfg_.blocked_tokens.count(static_cast<uint32_t>(i))) {
                logits[i] = neg_inf;
                continue;
            }
            auto bias = cfg_.logit_bias.find(static_cast<uint32_t>(i));
            if (bias != cfg_.logit_bias.end()) logits[i] += bias->second;
        }
        if (cfg_.repetition_penalty != 1.0f) {
            std::unordered_set<uint32_t> unique(history_.begin(), history_.end());
            for (uint32_t token : unique) {
                if (token >= logits.size() || !std::isfinite(logits[token])) continue;
                logits[token] = logits[token] < 0.0f
                    ? logits[token] * cfg_.repetition_penalty
                    : logits[token] / cfg_.repetition_penalty;
            }
        }
        if (cfg_.degeneration_recovery && !history_.empty()) {
            for (size_t width : {size_t(8), size_t(4), size_t(2), size_t(1)}) {
                if (!RepeatedSuffix(width)) continue;
                const uint64_t fp = Fingerprint(history_, history_.size() - width);
                for (const auto& e : recovery_) {
                    if (e.fingerprint != fp || e.repeated_token >= logits.size()) continue;
                    const float delta = std::abs(static_cast<float>(e.correction_q8) / 256.0f * cfg_.recovery_strength);
                    logits[e.repeated_token] -= delta * std::max<uint16_t>(1, e.severity);
                    if (e.alternative_token < logits.size()) logits[e.alternative_token] += delta;
                }
                break;
            }
        }
        // Temperature zero selects greedy decoding; for >0 scale logits.
        if (cfg_.temperature > 0.0f && cfg_.temperature != 1.0f)
            for (float& x : logits) if (std::isfinite(x)) x /= cfg_.temperature;
        bool selectable = false;
        for (float x : logits) {
            if (std::isnan(x) || x == std::numeric_limits<float>::infinity()) return false;
            if (std::isfinite(x)) selectable = true;
        }
        return selectable;
    }

    static uint32_t Argmax(const std::vector<float>& logits) {
        uint32_t best = 0;
        float value = -std::numeric_limits<float>::infinity();
        bool found = false;
        for (size_t i = 0; i < logits.size(); ++i) {
            if (std::isfinite(logits[i]) && (!found || logits[i] > value)) {
                value = logits[i]; best = static_cast<uint32_t>(i); found = true;
            }
        }
        if (!found) throw std::runtime_error("no selectable tokens");
        return best;
    }
};
} // namespace rawrxd::deep2
