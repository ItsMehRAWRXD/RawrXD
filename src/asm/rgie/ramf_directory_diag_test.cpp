#include "../../genesis/ramf_directory_diag.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
template<class T> static void put(std::array<std::byte,704>&b,std::size_t o,T v){for(std::size_t i=0;i<sizeof(T);++i)b[o+i]=std::byte((std::uint64_t(v)>>(8*i))&255);}
int main(){std::array<std::byte,704>b{};put<std::uint32_t>(b,0,0x464D4152);put<std::uint16_t>(b,4,3);put<std::uint16_t>(b,16,12);put<std::uint64_t>(b,28,704);put<std::uint64_t>(b,44,640);put<std::uint32_t>(b,64,1);put<std::uint64_t>(b,72,640);put<std::uint64_t>(b,80,0);for(std::uint32_t s=0;s<=5;++s)if(Genesis_RamfDirectoryDiag(b.data(),b.size(),s)!=0)return int(s+1);return 0;}
