// Strict model-metadata prompt selection, isolated from Deep2Engine.h.
#pragma once
#include "ChatTemplate.hpp"
#include <string>
#include <vector>
namespace Deep2 {
// An unsupported model family must not silently become a generic chat prompt.
// Unknown GPT-OSS Harmony is NOT considered supported by this policy.
inline std::string Deep2ApplySupportedPromptTemplate(
        const std::string& architecture, const std::string& alias,
        const std::string& chatTemplate, const std::string& bosToken,
        const std::string& eosToken, const std::string& user) {
    ChatTemplate t;
    if (!t.initFromMetadata(architecture, alias, chatTemplate,
                            bosToken, eosToken)) return user;
    std::vector<ChatMessage> messages{{"user", user, ""}};
    const std::string formatted = t.format(messages);
    return formatted.empty() ? user : formatted;
}
} // namespace Deep2
