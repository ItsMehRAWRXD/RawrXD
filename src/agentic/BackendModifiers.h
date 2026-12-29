// =============================================================================
// BackendModifiers.h — backend-independent request/response policy seam
// =============================================================================
// Keeps quality, safety, and observability adjustments at the shared routing
// boundary.  Backends remain transport-only; every backend receives the same
// normalized request and every result is finalized by the same policy.
#pragma once

#include "InferenceBackend.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

namespace RawrXD::Agent {

struct BackendModifierConfig {
    bool sanitize_control_characters = true;
    bool trim_message_whitespace = true;
    bool collapse_blank_messages = true;
    bool clamp_generation_options = true;
    bool reject_empty_requests = true;
    uint32_t max_message_chars = 0; // 0 means unlimited
    uint32_t max_response_chars = 0; // 0 means unlimited
};

struct BackendModifierStats {
    uint64_t requests_modified = 0;
    uint64_t responses_modified = 0;
    uint64_t rejected_requests = 0;
};

class BackendModifiers final {
public:
    using ResponseModifier = std::function<std::string(const std::string&, const InferenceResult&)>;

    BackendModifiers() = default;

    void SetConfig(const BackendModifierConfig& config);
    BackendModifierConfig GetConfig() const;

    // Returns false only when the request is invalid under the active policy.
    bool PrepareRequest(std::vector<ChatMessage>& messages, BackendConfig& config,
                        std::string& error) const;
    bool PrepareFIM(std::string& prefix, std::string& suffix, BackendConfig& config,
                    std::string& error) const;
    bool PreparePrompt(std::string& prompt, std::string& error) const;

    InferenceResult FinalizeResult(InferenceResult result) const;
    std::string SanitizeToken(const std::string& token) const;
    std::string SanitizeStreamResult(const std::string& response) const;

    void AddResponseModifier(ResponseModifier modifier);
    BackendModifierStats GetStats() const;

private:
    static std::string TrimAndSanitize(const std::string& value, bool trim,
                                       bool sanitize, uint32_t max_chars);
    static void ClampConfig(BackendConfig& config);

    mutable std::mutex mutex_;
    BackendModifierConfig config_;
    std::vector<ResponseModifier> response_modifiers_;
    mutable std::atomic<uint64_t> requests_modified_{0};
    mutable std::atomic<uint64_t> responses_modified_{0};
    mutable std::atomic<uint64_t> rejected_requests_{0};
};

} // namespace RawrXD::Agent
