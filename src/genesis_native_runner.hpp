#pragma once

#include <string>

namespace rawrxd::genesis {

// Run the native Genesis knowledge engine in-process.  The objective is queried
// against a persistent RAMF state rooted in workspace.  Returns the Rawr CLI
// process status: 0 on a grounded Genesis completion, non-zero on fail-closed
// load/learn/verify/query failure.
int runNative(const std::string& objective,
              const std::string& workspace,
              bool jsonMode);

// Acceptance-only restore path: never learns or creates RAMF state.
int runNativeRestoreOnly(const std::string& objective,
                         const std::string& workspace,
                         bool jsonMode);

} // namespace rawrxd::genesis
