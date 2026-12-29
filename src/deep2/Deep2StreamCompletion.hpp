#pragma once
#include <cstdint>

namespace Deep2 { namespace stream_parity {

// The engine's completion receipt is authoritative. A generated EOS may be
// withheld from the text callback, so observed <= generated is permitted;
// an extra callback or no delivered tokens is not.
inline bool StreamCompletionPass(bool engineCompleted, bool wasCancelled,
                                 std::uint64_t generated, std::uint64_t observed) noexcept {
    return engineCompleted && !wasCancelled &&
           generated > 0 && observed > 0 && observed <= generated;
}

} } // namespace Deep2::stream_parity
