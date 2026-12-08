#pragma once
#include "Deep2PromptTemplatePolicy.hpp"
#include "Deep2Engine.h"
#include <string>
namespace Deep2 {
inline std::string Deep2ApplyPromptTemplate(const ModelMetadata& meta,
                                            const std::string& alias,
                                            const std::string& user) {
    return Deep2ApplySupportedPromptTemplate(meta.architecture, alias,
                                            meta.chatTemplate, meta.bosToken,
                                            meta.eosToken, user);
}
} // namespace Deep2
