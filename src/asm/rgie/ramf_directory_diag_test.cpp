#include "../../genesis/ramf_directory_diag.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
template<class T> static void put(std::array<std::byte,1408>&b,std::size_t o,T v){for(std::size_t i=0;i<sizeof(T);++i)b[o+i]=std::byte((std::uint64_t(v)>>(8*i))&255);}
int main(){std::array<std::byte,1408>b{};put<std::uint32_t>(b,0,0x464D4152);put<std::uint16_t>(b,4,3);put<std::uint16_t>(b,16,12);put<std::uint64_t>(b,28,1408);put<std::uint64_t>(b,44,640);for(std::uint32_t i=0;i<12;++i){auto o=64+i*48;put<std::uint32_t>(b,o,i+1);put<std::uint64_t>(b,o+8,640+i*64);put<std::uint64_t>(b,o+16,1);put<std::uint32_t>(b,o+0x18,1);put<std::uint32_t>(b,o+0x1C,1);}for(std::uint32_t s=0;s<=12;++s)if(Genesis_RamfDirectoryDiag(b.data(),b.size(),s)!=0)return int(s+1);put<std::uint64_t>(b,120,640);if(Genesis_RamfDirectoryDiag(b.data(),b.size(),11)==0)return 20;if(Genesis_RamfDirectoryDiag(b.data(),b.size(),12)==0)return 21;put<std::uint64_t>(b,72,641);if(Genesis_RamfDirectoryDiag(b.data(),b.size(),10)==0)return 22;put<std::uint64_t>(b,72,640);put<std::uint32_t>(b,64+48,1);if(Genesis_RamfDirectoryDiag(b.data(),b.size(),8)==0)return 23;put<std::uint32_t>(b,0,0);if(Genesis_RamfDirectoryDiag(b.data(),b.size(),0)==0)return 24;put<std::uint32_t>(b,0,0x464D4152);put<std::uint32_t>(b,64,0);if(Genesis_RamfDirectoryDiag(b.data(),b.size(),7)==0)return 25;put<std::uint32_t>(b,64,1);put<std::uint64_t>(b,72,641);if(Genesis_RamfDirectoryDiag(b.data(),b.size(),10)==0)return 26;return 0;}
