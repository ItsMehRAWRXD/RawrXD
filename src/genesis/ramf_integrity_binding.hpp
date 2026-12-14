#pragma once
#include "ramf_v3_abi.hpp"
#include <cstddef>
#include <cstdint>

namespace rawr::genesis {
enum class RamfIntegrityStatus : std::uint32_t {
  ok = 0, null_image, truncated, bad_header, bad_directory,
  section_crc_mismatch, payload_digest_mismatch, file_crc_mismatch
};

RamfIntegrityStatus VerifyRamfV3(const std::byte* image, std::size_t length);
}
