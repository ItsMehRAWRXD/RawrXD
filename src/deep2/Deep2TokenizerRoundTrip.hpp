#pragma once
#include <cstddef>
#include <string>

namespace Deep2 {

// A tokenizer round-trip receipt must compare the *entire* original input,
// not a matching prefix or merely nonempty encode/decode results. Empty
// prompts are not sufficient evidence of successful tokenizer behavior.
inline bool ExactTokenizerRoundTrip(const std::string& input,
                                    const std::string& decoded,
                                    std::size_t tokenCount) noexcept {
    return tokenCount != 0 && !input.empty() && input == decoded;
}

} // namespace Deep2
