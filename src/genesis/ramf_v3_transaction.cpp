#include "ramf_v3_transaction.hpp"
namespace rawr::genesis {
RamfIntegrityStatus RestoreRamfV3Transaction(
    const std::byte* image, std::size_t length,
    const std::function<bool()>& deserialize_candidate,
    const std::function<void()>& promote_candidate) {
  const auto status = VerifyRamfV3(image, length);
  if (status != RamfIntegrityStatus::ok) return status;
  if (!deserialize_candidate || !deserialize_candidate())
    return RamfIntegrityStatus::bad_directory;
  if (promote_candidate) promote_candidate();
  return RamfIntegrityStatus::ok;
}
}
