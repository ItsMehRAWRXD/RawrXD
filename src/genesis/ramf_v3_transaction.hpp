#pragma once
#include "ramf_integrity_binding.hpp"
#include <cstddef>
#include <functional>

namespace rawr::genesis {
// Validation gates candidate construction; promotion is called only after all
// integrity checks pass. A failed loader never receives the live-state handle.
RamfIntegrityStatus RestoreRamfV3Transaction(
    const std::byte* image, std::size_t length,
    const std::function<bool()>& deserialize_candidate,
    const std::function<void()>& promote_candidate);
}
