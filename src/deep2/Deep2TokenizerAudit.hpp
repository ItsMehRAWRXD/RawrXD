#pragma once
#include "Deep2Engine.h"
#include "Deep2TokenizerAuditContract.hpp"

namespace Deep2 {
inline TokenizerAudit AuditTokenizer(Deep2Engine& e, const std::string& s) {
    return AuditTokenizerExact(e, s);
}
} // namespace Deep2
