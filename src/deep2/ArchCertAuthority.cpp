// ArchCertAuthority.cpp — one process-wide architecture certification witness.
#include "ArchCertAuthority.hpp"

namespace Deep2 {
namespace ArchCert {

Witness& W() {
    // A process-global witness lets one concurrent model request certify
    // another request's forward pass. Keep execution evidence on its
    // originating thread; cross-thread handoff must explicitly supply its
    // own completed witness rather than borrowing another thread's state.
    static thread_local Witness w;
    return w;
}

} // namespace ArchCert
} // namespace Deep2