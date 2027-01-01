#pragma once

#include <cstdint>
#include <string>

// Genesis aiXD GhostText reconstruction. The engine reads surrounding source
// (language, prefix/suffix, scope, locals, members, comments, indentation)
// and either emits one language-appropriate insertion at the caret or abstains.
// Unique verified reconstructions stay preferred. When several identifiers
// match, the engine ranks them from scope, recency, suffix, keywords and
// members and emits the best candidate only when the score margin is
// sufficient. Semantic abstention is reported separately from transport
// failure.

struct GhostTextGenesisRequest {
    std::string prefix;
    std::string suffix;
    std::string currentFile;
    std::string languageHint;
};

struct GhostTextGenesisResult {
    bool emitted = false;
    bool multiline = false;
    std::string text;
    std::string language;
    std::string mechanism;
    std::string abstainReason;
    uint64_t elapsedUs = 0;
};

// Parse the NativeGhostTextController prompt (GHOSTTEXT/1) or a raw document.
bool parseGhostTextGenesisPrompt(const std::string& prompt,
                                 GhostTextGenesisRequest& request);

GhostTextGenesisResult completeGhostTextGenesis(const GhostTextGenesisRequest& request);
