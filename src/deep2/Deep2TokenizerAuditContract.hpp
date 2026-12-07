#pragma once
#include "Deep2TokenizerRoundTrip.hpp"
#include <cstddef>
#include <string>

namespace Deep2 {
struct TokenizerAudit {
    int encodeOk = 0;
    int decodeOk = 0;
    int roundTripOk = 0;
    std::size_t nTokens = 0;
};

// A nonempty decoded fragment is not proof of a lossless round trip.
// Empty input provides no evidence that the tokenizer is operational.
template<class Engine>
inline TokenizerAudit AuditTokenizerExact(Engine& e, const std::string& input) {
    TokenizerAudit a{};
    const auto ids = e.tokenize(input);
    a.nTokens = ids.size();
    a.encodeOk = !ids.empty();
    const std::string decoded = e.detokenize(ids);
    a.decodeOk = !decoded.empty();
    a.roundTripOk = a.encodeOk && a.decodeOk &&
                    ExactTokenizerRoundTrip(input, decoded, ids.size());
    return a;
}
} // namespace Deep2
