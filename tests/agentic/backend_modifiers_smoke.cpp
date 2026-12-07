#include "agentic/BackendModifiers.h"

#include <cstdlib>
#include <iostream>

using namespace RawrXD::Agent;

#define CHECK(expr) do { if (!(expr)) { std::cerr << "FAIL: " #expr << '\n'; return EXIT_FAILURE; } } while (false)

int main() {
    BackendModifiers modifiers;
    BackendModifierConfig policy;
    policy.max_message_chars = 32;
    policy.max_response_chars = 12;
    modifiers.SetConfig(policy);

    std::vector<ChatMessage> messages{{" user\t", "  hello\x01 world  ", {}, json::array()}};
    BackendConfig config;
    config.temperature = 4.0f;
    config.top_p = -1.0f;
    config.max_tokens = 0;
    std::string error;
    CHECK(modifiers.PrepareRequest(messages, config, error));
    CHECK(messages.size() == 1);
    CHECK(messages[0].role == "user");
    CHECK(messages[0].content == "hello world");
    CHECK(config.temperature == 2.0f);
    CHECK(config.top_p == 0.0f);
    CHECK(config.max_tokens == 1);

    InferenceResult result = InferenceResult::Ok("  response that is too long  ");
    result = modifiers.FinalizeResult(std::move(result));
    CHECK(result.response == "response tha");

    std::string prefix = "  pre\x02";
    std::string suffix = "\npost  ";
    CHECK(modifiers.PrepareFIM(prefix, suffix, config, error));
    CHECK(prefix == "  pre");
    CHECK(suffix == "\npost  ");

    std::string prompt = "  strata\x03 prompt  ";
    CHECK(modifiers.PreparePrompt(prompt, error));
    CHECK(prompt == "strata prompt");

    policy.reject_empty_requests = true;
    policy.sanitize_control_characters = true;
    modifiers.SetConfig(policy);
    prefix = std::string(1, '\x01');
    suffix = std::string(1, '\x02');
    CHECK(!modifiers.PrepareFIM(prefix, suffix, config, error));
    CHECK(prefix.empty() && suffix.empty());

    std::vector<ChatMessage> clean{{"user", "hello", {}, json::array()}};
    config.fim_max_tokens = 0;
    const auto before = modifiers.GetStats();
    CHECK(modifiers.PrepareRequest(clean, config, error));
    CHECK(config.fim_max_tokens == 1);
    const auto after = modifiers.GetStats();
    CHECK(after.requests_modified == before.requests_modified + 1);

    std::cout << "backend_modifiers_smoke: PASS\n";
    return 0;
}
