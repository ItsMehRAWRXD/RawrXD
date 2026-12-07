// ============================================================================
// MlaCertAuthority.cpp — independent MLA witness for each execution thread.
// ============================================================================

#include "MlaCertAuthority.hpp"

namespace Deep2 {
namespace MlaCertAuthority {

Witness& W() {
    // MLA completion from one request cannot certify another concurrent worker.
    static thread_local Witness w;
    return w;
}

} // namespace MlaCertAuthority
} // namespace Deep2
