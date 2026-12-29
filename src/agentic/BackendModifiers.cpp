#include "BackendModifiers.h"

#include <algorithm>
#include <cctype>

namespace RawrXD::Agent {

void BackendModifiers::SetConfig(const BackendModifierConfig& config) {
    std::lock_guard<std::mutex> lock(mutex_);
    config_ = config;
}

BackendModifierConfig BackendModifiers::GetConfig() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return config_;
}

std::string BackendModifiers::TrimAndSanitize(const std::string& value, bool trim,
                                               bool sanitize, uint32_t max_chars) {
    std::string out;
    out.reserve(value.size());
    for (unsigned char ch : value) {
        // Preserve newlines and tabs, but never pass other control bytes to a
        // transport or a model.  This also makes streamed and sync paths agree.
        if (sanitize && std::iscntrl(ch) && ch != '\n' && ch != '\r' && ch != '\t') {
            continue;
        }
        out.push_back(static_cast<char>(ch));
    }
    if (trim) {
        const auto first = out.find_first_not_of(" \t\r\n");
        if (first == std::string::npos) return {};
        const auto last = out.find_last_not_of(" \t\r\n");
        out = out.substr(first, last - first + 1);
    }
    if (max_chars != 0 && out.size() > max_chars) out.resize(max_chars);
    return out;
}

void BackendModifiers::ClampConfig(BackendConfig& config) {
    config.temperature = std::max(0.0f, std::min(config.temperature, 2.0f));
    config.top_p = std::max(0.0f, std::min(config.top_p, 1.0f));
    config.max_tokens = std::max(1, std::min(config.max_tokens, 1'048'576));
    config.fim_max_tokens = std::max(1, std::min(config.fim_max_tokens, config.max_tokens));
    config.num_ctx = std::max(1, std::min(config.num_ctx, 16'777'216));
    config.timeout_ms = std::max(1'000, std::min(config.timeout_ms, 3'600'000));
}

bool BackendModifiers::PrepareRequest(std::vector<ChatMessage>& messages, BackendConfig& config,
                                      std::string& error) const {
    const BackendModifierConfig policy = GetConfig();
    bool changed = false;
    std::vector<ChatMessage> normalized;
    normalized.reserve(messages.size());
    for (const ChatMessage& original : messages) {
        ChatMessage message = original;
        message.role = TrimAndSanitize(message.role, true, policy.sanitize_control_characters, 64);
        message.content = TrimAndSanitize(message.content, policy.trim_message_whitespace,
                                          policy.sanitize_control_characters,
                                          policy.max_message_chars);
        if (message.role.empty() || (message.content.empty() && policy.collapse_blank_messages)) {
            changed = true;
            continue;
        }
        changed = changed || message.role != original.role || message.content != original.content;
        normalized.push_back(std::move(message));
    }
    if (policy.reject_empty_requests && normalized.empty()) {
        rejected_requests_.fetch_add(1);
        error = "backend request contains no usable messages";
        return false;
    }
    if (policy.clamp_generation_options) {
        const BackendConfig before = config;
        ClampConfig(config);
        changed = changed || before.temperature != config.temperature ||
                  before.top_p != config.top_p || before.max_tokens != config.max_tokens ||
                  before.num_ctx != config.num_ctx || before.timeout_ms != config.timeout_ms;
    }
    messages = std::move(normalized);
    if (changed) requests_modified_.fetch_add(1);
    return true;
}

bool BackendModifiers::PrepareFIM(std::string& prefix, std::string& suffix,
                                  BackendConfig& config, std::string& error) const {
    const BackendModifierConfig policy = GetConfig();
    if (policy.reject_empty_requests && prefix.empty() && suffix.empty()) {
        rejected_requests_.fetch_add(1);
        error = "FIM request contains no prefix or suffix";
        return false;
    }
    const std::string old_prefix = prefix;
    const std::string old_suffix = suffix;
    // Whitespace is significant for fill-in-middle prompts, so only remove
    // unsafe control bytes here; ordinary chat messages use the stricter trim.
    prefix = TrimAndSanitize(prefix, false, policy.sanitize_control_characters,
                             policy.max_message_chars);
    suffix = TrimAndSanitize(suffix, false, policy.sanitize_control_characters,
                             policy.max_message_chars);
    if (policy.clamp_generation_options) ClampConfig(config);
    if (prefix != old_prefix || suffix != old_suffix) requests_modified_.fetch_add(1);
    return true;
}

bool BackendModifiers::PreparePrompt(std::string& prompt, std::string& error) const {
    const BackendModifierConfig policy = GetConfig();
    const std::string original = prompt;
    prompt = TrimAndSanitize(prompt, policy.trim_message_whitespace,
                             policy.sanitize_control_characters,
                             policy.max_message_chars);
    if (policy.reject_empty_requests && prompt.empty()) {
        rejected_requests_.fetch_add(1);
        error = "backend prompt is empty";
        return false;
    }
    if (prompt != original) requests_modified_.fetch_add(1);
    return true;
}

std::string BackendModifiers::SanitizeStreamResult(const std::string& response) const {
    const BackendModifierConfig policy = GetConfig();
    return TrimAndSanitize(response, policy.trim_message_whitespace,
                           policy.sanitize_control_characters, policy.max_response_chars);
}

std::string BackendModifiers::SanitizeToken(const std::string& token) const {
    const BackendModifierConfig policy = GetConfig();
    return TrimAndSanitize(token, false, policy.sanitize_control_characters, 0);
}

InferenceResult BackendModifiers::FinalizeResult(InferenceResult result) const {
    const std::string before = result.response;
    result.response = SanitizeStreamResult(result.response);
    result.reasoning = SanitizeStreamResult(result.reasoning);
    std::vector<ResponseModifier> modifiers;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        modifiers = response_modifiers_;
    }
    for (const auto& modifier : modifiers) {
        if (modifier) result.response = modifier(result.response, result);
    }
    if (result.response != before) responses_modified_.fetch_add(1);
    return result;
}

void BackendModifiers::AddResponseModifier(ResponseModifier modifier) {
    if (!modifier) return;
    std::lock_guard<std::mutex> lock(mutex_);
    response_modifiers_.push_back(std::move(modifier));
}

BackendModifierStats BackendModifiers::GetStats() const {
    return {requests_modified_.load(), responses_modified_.load(), rejected_requests_.load()};
}

} // namespace RawrXD::Agent
