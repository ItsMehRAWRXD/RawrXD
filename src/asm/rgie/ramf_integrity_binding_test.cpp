#include "../../genesis/ramf_integrity_binding.hpp"
#include "../../genesis/ramf_integrity.hpp"
#include "../../genesis/ramf_crc64_stream_native.hpp"
#include "../../genesis/ramf_sha256_native.hpp"
#include "../../genesis/ramf_v3_transaction.hpp"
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
  constexpr std::size_t total = 1536;
  std::vector<std::byte> image(total); auto* h = reinterpret_cast<ramf_v3::Header*>(image.data());
  h->magic=ramf_v3::magic; h->version=3; h->header_size=64; h->descriptor_size=48;
  h->section_count=12; h->directory_offset=64; h->total_file_size=total;
  h->first_payload_offset=ramf_v3::first_payload_offset;
  auto* d=reinterpret_cast<ramf_v3::SectionDescriptor*>(image.data()+64);
  for (std::uint32_t i=0;i<12;++i) { d[i].id=1+i; d[i].file_offset=640+i*64; d[i].byte_length=1; image[d[i].file_offset]=std::byte(i+1); d[i].section_crc64=RamfCrc64Xz(image.data()+d[i].file_offset,1); }
  d[11].file_offset=1344; d[11].byte_length=sizeof(ramf_v3::PayloadRecord);
  d[11].record_count=1; d[11].record_stride=sizeof(ramf_v3::PayloadRecord);
  auto* pr=reinterpret_cast<ramf_v3::PayloadRecord*>(image.data()+1344);
  pr->payload_id=1; pr->byte_offset=1472; pr->byte_length=8;
  const std::array<std::byte,8> payload={std::byte{'p'},std::byte{'a'},std::byte{'y'},std::byte{'l'},std::byte{'o'},std::byte{'a'},std::byte{'d'},std::byte{'!'}};
  std::memcpy(image.data()+1472,payload.data(),payload.size());
  std::array<std::byte,32> digest{};
  if (Genesis_RamfSha256Native(payload.data(), payload.size(), digest.data()) != 0) return 9;
  std::memcpy(&pr->sha256_lo,digest.data(),32);
  d[11].section_crc64=RamfCrc64Xz(image.data()+d[11].file_offset,d[11].byte_length);
  std::array<std::byte, total> normalized{}; std::memcpy(normalized.data(), image.data(), total);
  std::memcpy(image.data(), normalized.data(), total);
  h=reinterpret_cast<ramf_v3::Header*>(image.data()); h->file_crc64=0;
  h->file_crc64=RamfCrc64Xz(image.data(), total);
  if (h->magic != ramf_v3::magic || h->version != 3 || h->header_size != 64 || h->descriptor_size != 48 || h->section_count != 12 || h->directory_offset != 64 || h->total_file_size != total || h->first_payload_offset != 640) return 20;
  if (VerifyRamfV3(image.data(), image.size()) != RamfIntegrityStatus::ok) return 4;
  bool promoted=false;
  if (RestoreRamfV3Transaction(image.data(), image.size(), [] { return true; }, [&] { promoted=true; }) != RamfIntegrityStatus::ok || !promoted) return 6;
  for (std::size_t i = 0; i < image.size(); ++i) {
    const auto saved = image[i]; image[i] ^= std::byte{0x01};
    if (VerifyRamfV3(image.data(), image.size()) == RamfIntegrityStatus::ok) return 6;
    image[i] = saved;
  }
  for (std::size_t n = 0; n < image.size(); ++n)
    if (RestoreRamfV3Transaction(image.data(), n, [] { return true; }, [&] { promoted=true; }) == RamfIntegrityStatus::ok) return 7;
  auto saved_length = reinterpret_cast<ramf_v3::Header*>(image.data())->total_file_size;
  reinterpret_cast<ramf_v3::Header*>(image.data())->total_file_size = UINT64_MAX;
  if (VerifyRamfV3(image.data(), image.size()) == RamfIntegrityStatus::ok) return 8;
  reinterpret_cast<ramf_v3::Header*>(image.data())->total_file_size = saved_length;
  auto* payload_record=reinterpret_cast<ramf_v3::PayloadRecord*>(image.data()+1344);
  payload_record->sha256_lo ^= 1;
  d[11].section_crc64=RamfCrc64Xz(image.data()+d[11].file_offset,d[11].byte_length);
  auto* final_header=reinterpret_cast<ramf_v3::Header*>(image.data()); final_header->file_crc64=0;
  Crc64StreamContext final_crc{}; std::array<std::byte,8> final_zeros{};
  Genesis_RamfCrc64StreamInit(&final_crc); Genesis_RamfCrc64StreamUpdate(&final_crc,image.data(),36);
  Genesis_RamfCrc64StreamUpdate(&final_crc,final_zeros.data(),8);
  Genesis_RamfCrc64StreamUpdate(&final_crc,image.data()+44,total-44);
  final_header->file_crc64=Genesis_RamfCrc64StreamFinal(&final_crc);
  promoted=false;
  if (RestoreRamfV3Transaction(image.data(), image.size(), [] { return false; }, [&] { promoted=true; }) == RamfIntegrityStatus::ok || promoted) return 5;
  return 0;
}
