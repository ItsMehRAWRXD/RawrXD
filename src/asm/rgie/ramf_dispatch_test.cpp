#include "../../genesis/ramf_dispatch.hpp"
#include <array>
#include <cstddef>
#include <cstdint>

int main() {
  constexpr std::array<std::byte, 8> v2{
      std::byte{0x52}, std::byte{0x41}, std::byte{0x4d}, std::byte{0x46},
      std::byte{0x02}, std::byte{0x00}, std::byte{0}, std::byte{0}};
  constexpr std::array<std::byte, 8> v3{
      std::byte{0x52}, std::byte{0x41}, std::byte{0x4d}, std::byte{0x46},
      std::byte{0x03}, std::byte{0x00}, std::byte{0}, std::byte{0}};
  constexpr std::array<std::byte, 8> bad{
      std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
      std::byte{0x03}, std::byte{0x00}, std::byte{0}, std::byte{0}};
  std::uint16_t version = 0;
  if (rawr::genesis::Genesis_RamfDispatch(v2.data(), v2.size(), &version) != rawr::genesis::RamfDispatchStatus::ok || version != 2) return 1;
  if (rawr::genesis::Genesis_RamfDispatch(v3.data(), v3.size(), &version) != rawr::genesis::RamfDispatchStatus::ok || version != 3) return 2;
  if (rawr::genesis::Genesis_RamfDispatch(v3.data(), 5, &version) != rawr::genesis::RamfDispatchStatus::truncated) return 3;
  if (rawr::genesis::Genesis_RamfDispatch(bad.data(), bad.size(), &version) != rawr::genesis::RamfDispatchStatus::bad_magic) return 4;
  if (rawr::genesis::Genesis_RamfDispatch(nullptr, 0, &version) != rawr::genesis::RamfDispatchStatus::null_image) return 5;
  std::array<std::byte, 8> unknown = v3;
  unknown[4] = std::byte{0x7f};
  if (rawr::genesis::Genesis_RamfDispatch(unknown.data(), unknown.size(), &version) != rawr::genesis::RamfDispatchStatus::unsupported) return 6;
  return 0;
}
