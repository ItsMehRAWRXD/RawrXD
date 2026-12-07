#pragma once
#include "Deep2Engine.h"
#include "Deep2TokenizerRoundTrip.hpp"
#include <string>
namespace Deep2 {
struct TokenizerAudit {
    int encodeOk = 0;
    int decodeOk = 0;
    int roundTripOk = 0;
    size_t nTokens = 0;
};
inline TokenizerAudit AuditTokenizer(Deep2Engine& e, const std::string& s) {
    TokenizerAudit a{};
    auto ids = e.tokenize(s);
    a.encodeOk = !ids.empty() ? 1 : 0;
    a.nTokens = ids.size();
    std::string back = e.detokenize(ids);
    a.decodeOk = !back.empty() ? 1 : 0;
    a.roundTripOk = ExactTokenizerRoundTrip(s, back, ids.size()) ? 1 : 0;
    return a;
}
} // namespace Deep2
