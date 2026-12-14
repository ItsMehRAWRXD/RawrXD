#include "../../genesis/ramf_validate.hpp"
#include <array>
#include <cstddef>
#include <cstdint>

template<class T> static void put(std::array<std::byte, 1024>& b, std::size_t o, T v) {
  for (std::size_t i=0; i<sizeof(T); ++i) b[o+i]=std::byte((std::uint64_t(v)>>(8*i))&255);
}
static int check(const std::array<std::byte,1024>& b, std::size_t n, rawr::genesis::RamfHeaderStatus s) {
  return rawr::genesis::Genesis_RamfValidateHeader(b.data(), n)==s ? 0 : 1;
}
int main() {
  std::array<std::byte,1024> b{};
  put<std::uint32_t>(b,0,0x464D4152); put<std::uint16_t>(b,4,2);
  put<std::uint16_t>(b,6,6); put<std::uint32_t>(b,0x30,0x180);
  put<std::uint64_t>(b,0x20,0x180);
  if(check(b,0x180,rawr::genesis::RamfHeaderStatus::ok)) return 1;
  put<std::uint16_t>(b,4,3); put<std::uint32_t>(b,8,64); put<std::uint32_t>(b,12,48);
  put<std::uint16_t>(b,16,12); put<std::uint64_t>(b,20,64);
  put<std::uint64_t>(b,28,640); put<std::uint64_t>(b,44,640);
  if(check(b,640,rawr::genesis::RamfHeaderStatus::ok)) return 2;
  if(check(b,63,rawr::genesis::RamfHeaderStatus::truncated)) return 3;
  put<std::uint16_t>(b,16,11);
  if(check(b,640,rawr::genesis::RamfHeaderStatus::invalid_header)) return 4;
  put<std::uint16_t>(b,16,12); put<std::uint64_t>(b,44,641);
  if(check(b,704,rawr::genesis::RamfHeaderStatus::invalid_geometry)) return 5;
  put<std::uint16_t>(b,4,7);
  if(check(b,640,rawr::genesis::RamfHeaderStatus::unsupported_version)) return 6;
  return 0;
}
