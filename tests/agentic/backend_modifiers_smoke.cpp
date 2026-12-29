#include "agentic/BackendModifiers.h"

#include <cassert>
#include <iostream>

using namespace RawrXD::Agent;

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
    assert(modifiers.PrepareRequest(messages, config, error));
    assert(messages.size() == 1);
    assert(messages[0].role == "user");
    assert(messages[0].content == "hello world");
    assert(config.temperature == 2.0f);
    assert(config.top_p == 0.0f);
    assert(config.max_tokens == 1);

    InferenceResult result = InferenceResult::Ok("  response that is too long  ");
    result = modifiers.FinalizeResult(std::move(result));
    assert(result.response == "response tha");

    std::string prefix = "  pre\x02";
    std::string suffix = "\npost  ";
    assert(modifiers.PrepareFIM(prefix, suffix, config, error));
    assert(prefix == "  pre");
    assert(suffix == "\npost  ");

    std::string prompt = "  strata\x03 prompt  ";
    assert(modifiers.PreparePrompt(prompt, error));
    assert(prompt == "strata prompt");

    std::cout << "backend_modifiers_smoke: PASS\n";
    return 0;
}
