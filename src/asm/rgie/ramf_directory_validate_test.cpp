#include "../../genesis/ramf_directory_validate.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
using rawr::genesis::RamfDirectoryStatus;
using rawr::genesis::Genesis_RamfValidateDirectory;
using rawr::genesis::Genesis_RamfValidateDirectoryNative;
template<class T> static void put(std::array<std::byte,1408>& b,std::size_t o,T v){for(std::size_t i=0;i<sizeof(T);++i)b[o+i]=std::byte((std::uint64_t(v)>>(8*i))&255);}
static void valid(std::array<std::byte,1408>& b){put<std::uint32_t>(b,0,0x464D4152);put<std::uint16_t>(b,4,3);put<std::uint32_t>(b,8,64);put<std::uint32_t>(b,12,48);put<std::uint16_t>(b,16,12);put<std::uint64_t>(b,20,64);put<std::uint64_t>(b,28,1408);put<std::uint64_t>(b,44,640);for(std::uint32_t i=0;i<12;++i){auto o=64+i*48;put<std::uint32_t>(b,o,i+1);put<std::uint64_t>(b,o+8,640+i*64);put<std::uint64_t>(b,o+16,1);put<std::uint32_t>(b,o+24,1);put<std::uint32_t>(b,o+28,1);}}
int main(){std::array<std::byte,1408>b{};valid(b);if(Genesis_RamfValidateDirectory(b.data(),b.size())!=RamfDirectoryStatus::ok)return 1;if(Genesis_RamfValidateDirectoryNative(b.data(),b.size())!=0)return 2;put<std::uint64_t>(b,120,640);if(Genesis_RamfValidateDirectory(b.data(),b.size())!=RamfDirectoryStatus::overlapping_sections)return 3;if(Genesis_RamfValidateDirectoryNative(b.data(),b.size())!=10)return 4;valid(b);put<std::uint32_t>(b,112,1);if(Genesis_RamfValidateDirectory(b.data(),b.size())!=RamfDirectoryStatus::duplicate_identifier)return 5;if(Genesis_RamfValidateDirectoryNative(b.data(),b.size())!=6)return 6;valid(b);put<std::uint64_t>(b,72,1400);if(Genesis_RamfValidateDirectory(b.data(),b.size())!=RamfDirectoryStatus::invalid_alignment)return 7;if(Genesis_RamfValidateDirectoryNative(b.data(),b.size())!=8)return 8;valid(b);put<std::uint32_t>(b,16,11);if(Genesis_RamfValidateDirectory(b.data(),b.size())!=RamfDirectoryStatus::bad_header)return 9;if(Genesis_RamfValidateDirectoryNative(b.data(),b.size())!=3)return 10;return 0;}
