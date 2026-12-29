// ArchCertAuthority.cpp — one process-wide architecture certification witness.
#include "ArchCertAuthority.hpp"

namespace Deep2 {
namespace ArchCert {

Witness& W() {
    static Witness w;
    return w;
}

} // namespace ArchCert
} // namespace Deep2