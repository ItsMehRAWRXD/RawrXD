#pragma once
#include <cstddef>
#include <cstdint>
namespace rawr::genesis {
struct Crc64StreamContext { std::uint64_t state; };
extern "C" std::uint32_t Genesis_RamfCrc64StreamInit(Crc64StreamContext*);
extern "C" std::uint32_t Genesis_RamfCrc64StreamUpdate(Crc64StreamContext*, const std::byte*, std::size_t);
extern "C" std::uint64_t Genesis_RamfCrc64StreamFinal(const Crc64StreamContext*);
}
