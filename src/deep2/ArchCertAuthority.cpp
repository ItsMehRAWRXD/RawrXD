// ArchCertAuthority.cpp — thread-isolated architecture certification witness.
#include "ArchCertAuthority.hpp"

namespace Deep2 {
namespace ArchCert {

Witness& W() {
    // A process-global success witness can certify another concurrent request.
    // A worker must earn its own local witness, never inherit another thread's.
    static thread_local Witness w;
    return w;
}

} // namespace ArchCert
} // namespace Deep2