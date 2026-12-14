#include "../../genesis/ramf_integrity.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
using rawr::genesis::Genesis_RamfCrc64XzNative;
int main(){const auto* text=reinterpret_cast<const std::byte*>("123456789");if(rawr::genesis::RamfCrc64Xz(text,9)!=0x995DC9BBDF1939FAull)return 1;if(Genesis_RamfCrc64XzNative(text,9)!=0x995DC9BBDF1939FAull)return 2;const auto* abc=reinterpret_cast<const std::byte*>("abc");if(rawr::genesis::RamfSha256(abc,3)!="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")return 3;std::array<std::byte,9> altered{};for(std::size_t i=0;i<9;++i)altered[i]=text[i];auto a=Genesis_RamfCrc64XzNative(altered.data(),altered.size());altered[3]=std::byte('X');auto b=Genesis_RamfCrc64XzNative(altered.data(),altered.size());if(a==b)return 4;return 0;}
