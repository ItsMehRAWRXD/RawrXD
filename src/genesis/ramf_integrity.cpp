#include "ramf_integrity.hpp"
#include "../security/audit_log.h"
#include <array>
#include <iomanip>
#include <sstream>
#include <string>

namespace rawr::genesis {
std::uint64_t RamfCrc64Xz(const std::byte* data, std::size_t length) {
  constexpr std::uint64_t poly = 0xC96C5795D7870F42ull;
  std::uint64_t crc = ~0ull;
  for (std::size_t i = 0; i < length; ++i) {
    crc ^= std::uint64_t(std::to_integer<unsigned char>(data[i]));
    for (int bit = 0; bit < 8; ++bit) {
      const auto mask = std::uint64_t(0) - (crc & 1ull);
      crc = (crc >> 1) ^ (mask & poly);
    }
  }
  return ~crc;
}

std::string RamfSha256(const std::byte* data, std::size_t length) {
  std::string input(reinterpret_cast<const char*>(data), length);
  return rawrxd::security::Sha256::Hash(input);
}
}
