#pragma once
#include <cstddef>
#include <cstdint>
#include <string>

namespace rawr::genesis {
std::uint64_t RamfCrc64Xz(const std::byte* data, std::size_t length);
extern "C" std::uint64_t Genesis_RamfCrc64XzNative(
    const std::byte* data, std::size_t length);
std::string RamfSha256(const std::byte* data, std::size_t length);
}
