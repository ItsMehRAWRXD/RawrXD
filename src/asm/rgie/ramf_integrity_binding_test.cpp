#include "../../genesis/ramf_integrity_binding.hpp"
#include "../../genesis/ramf_integrity.hpp"
#include "../../genesis/ramf_crc64_stream_native.hpp"
#include <array>
#include <cstring>
#include <vector>
using namespace rawr::genesis;
int main() {
  const auto* kat = reinterpret_cast<const std::byte*>("123456789");
  Crc64StreamContext stream{};
  if (Genesis_RamfCrc64StreamInit(&stream) || Genesis_RamfCrc64StreamUpdate(&stream, kat, 3) ||
      Genesis_RamfCrc64StreamUpdate(&stream, kat + 3, 2) || Genesis_RamfCrc64StreamUpdate(&stream, kat + 5, 4) ||
      Genesis_RamfCrc64StreamFinal(&stream) != 0x995DC9BBDF1939FAull) return 1;
  std::array<std::byte, 64> bad{};
  if (VerifyRamfV3(bad.data(), bad.size()) != RamfIntegrityStatus::bad_header) return 2;
  if (VerifyRamfV3(nullptr, 0) != RamfIntegrityStatus::null_image) return 3;
  constexpr std::size_t total = 1472;
  std::vector<std::byte> image(total); auto* h = reinterpret_cast<ramf_v3::Header*>(image.data());
  h->magic=ramf_v3::magic; h->version=3; h->header_size=64; h->descriptor_size=48;
  h->section_count=12; h->directory_offset=64; h->total_file_size=total;
  h->first_payload_offset=ramf_v3::first_payload_offset;
  auto* d=reinterpret_cast<ramf_v3::SectionDescriptor*>(image.data()+64);
  for (std::uint32_t i=0;i<12;++i) { d[i].id=1+i; d[i].file_offset=640+i*64; d[i].byte_length=1; image[d[i].file_offset]=std::byte(i+1); d[i].section_crc64=RamfCrc64Xz(image.data()+d[i].file_offset,1); }
  d[11].byte_length=0; d[11].section_crc64=RamfCrc64Xz(nullptr,0);
  std::array<std::byte, total> normalized{}; std::memcpy(normalized.data(), image.data(), total);
  std::memcpy(image.data(), normalized.data(), total);
  h=reinterpret_cast<ramf_v3::Header*>(image.data()); h->file_crc64=0;
  h->file_crc64=RamfCrc64Xz(image.data(), total);
  if (h->magic != ramf_v3::magic || h->version != 3 || h->header_size != 64 || h->descriptor_size != 48 || h->section_count != 12 || h->directory_offset != 64 || h->total_file_size != total || h->first_payload_offset != 640) return 20;
  if (VerifyRamfV3(image.data(), image.size()) != RamfIntegrityStatus::ok) return 4;
  for (std::size_t i = 0; i < image.size(); ++i) {
    const auto saved = image[i]; image[i] ^= std::byte{0x01};
    if (VerifyRamfV3(image.data(), image.size()) == RamfIntegrityStatus::ok) return 6;
    image[i] = saved;
  }
  for (std::size_t n = 0; n < image.size(); ++n)
    if (VerifyRamfV3(image.data(), n) == RamfIntegrityStatus::ok) return 7;
  auto saved_length = reinterpret_cast<ramf_v3::Header*>(image.data())->total_file_size;
  reinterpret_cast<ramf_v3::Header*>(image.data())->total_file_size = UINT64_MAX;
  if (VerifyRamfV3(image.data(), image.size()) == RamfIntegrityStatus::ok) return 8;
  reinterpret_cast<ramf_v3::Header*>(image.data())->total_file_size = saved_length;
  image[640]=std::byte(0x7f);
  if (VerifyRamfV3(image.data(), image.size()) != RamfIntegrityStatus::section_crc_mismatch) return 5;
  return 0;
}
