#include "../../genesis/ramf_directory_validate.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
template<class T> static void put(std::array<std::byte,1408>& b,std::size_t o,T v){for(std::size_t i=0;i<sizeof(T);++i)b[o+i]=std::byte((std::uint64_t(v)>>(8*i))&255);}
static std::uint32_t width(std::uint32_t id){return id==1?32:id==3?24:id==4?64:id==6?16:id==7?48:id==8?64:id==9?48:id==10?48:id==11?48:id==12?56:1;}
static void image(std::array<std::byte,1408>& b){put<std::uint32_t>(b,0,0x464D4152);put<std::uint16_t>(b,4,3);put<std::uint32_t>(b,8,64);put<std::uint32_t>(b,12,48);put<std::uint32_t>(b,16,12);put<std::uint64_t>(b,20,64);put<std::uint64_t>(b,28,1408);put<std::uint64_t>(b,44,640);for(std::uint32_t i=0;i<12;++i){auto o=64+i*48;auto w=width(i+1);put<std::uint32_t>(b,o,i+1);put<std::uint64_t>(b,o+8,640+i*64);put<std::uint64_t>(b,o+16,w);put<std::uint32_t>(b,o+24,1);put<std::uint32_t>(b,o+28,w);}}
int main(){for(std::uint32_t id:{1u,3u,4u,6u,7u,8u,9u,10u,11u,12u}){std::array<std::byte,1408>b{};image(b);auto o=64+(id-1)*48;auto w=width(id);put<std::uint64_t>(b,o+16,w+1);put<std::uint32_t>(b,o+28,w+1);if(rawr::genesis::Genesis_RamfValidateDirectory(b.data(),b.size())!=rawr::genesis::RamfDirectoryStatus::invalid_geometry)return int(id);if(rawr::genesis::Genesis_RamfValidateDirectoryNative(b.data(),b.size())!=7)return int(20+id);}return 0;}
