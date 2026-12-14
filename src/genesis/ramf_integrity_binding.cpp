#include "ramf_integrity_binding.hpp"
#include "ramf_integrity.hpp"
#include "ramf_sha256_native.hpp"
#include "ramf_crc64_stream_native.hpp"
#include <array>
#include <cstring>
#include <limits>
#include <vector>

namespace rawr::genesis {
namespace {
using namespace ramf_v3;
bool extent(std::uint64_t off, std::uint64_t size, std::size_t total) {
  return off <= total && size <= total - off;
}
const SectionDescriptor* find(const std::byte* image, std::uint32_t id) {
  auto* d = reinterpret_cast<const SectionDescriptor*>(image + directory_offset);
  for (std::uint32_t i = 0; i < default_section_count; ++i)
    if (d[i].id == id) return &d[i];
  return nullptr;
}
}

RamfIntegrityStatus VerifyRamfV3(const std::byte* image, std::size_t length) {
  if (!image) return RamfIntegrityStatus::null_image;
  if (length < sizeof(Header)) return RamfIntegrityStatus::truncated;
  Header h{}; std::memcpy(&h, image, sizeof h);
  if (h.magic != magic || h.version != version || h.header_size != sizeof(Header) ||
      h.descriptor_size != sizeof(SectionDescriptor) || h.section_count != default_section_count ||
      h.directory_offset != directory_offset || h.first_payload_offset != first_payload_offset)
    return RamfIntegrityStatus::bad_header;
  const auto dirBytes = std::uint64_t(h.section_count) * h.descriptor_size;
  if (h.total_file_size != length || !extent(h.directory_offset, dirBytes, length) ||
      h.first_payload_offset < h.directory_offset + dirBytes || h.first_payload_offset > length)
    return RamfIntegrityStatus::bad_directory;
  const auto* d = reinterpret_cast<const SectionDescriptor*>(image + h.directory_offset);
  for (std::uint32_t i = 0; i < h.section_count; ++i) {
    if (d[i].id < 1 || d[i].id > payload || !extent(d[i].file_offset, d[i].byte_length, length) ||
        (d[i].byte_length && d[i].file_offset < h.first_payload_offset) ||
        (d[i].file_offset & (payload_alignment - 1))) return RamfIntegrityStatus::bad_directory;
    for (std::uint32_t j = 0; j < i; ++j)
      if (d[i].id == d[j].id || (d[i].byte_length && d[j].byte_length &&
          d[i].file_offset < d[j].file_offset + d[j].byte_length &&
          d[j].file_offset < d[i].file_offset + d[i].byte_length))
        return RamfIntegrityStatus::bad_directory;
    if (RamfCrc64Xz(image + d[i].file_offset, static_cast<std::size_t>(d[i].byte_length)) != d[i].section_crc64)
      return RamfIntegrityStatus::section_crc_mismatch;
  }
  if (const auto* p = find(image, payload)) {
    if (p->byte_length && (p->record_stride != sizeof(PayloadRecord) || p->byte_length % sizeof(PayloadRecord)))
      return RamfIntegrityStatus::bad_directory;
    const auto* records = reinterpret_cast<const PayloadRecord*>(image + p->file_offset);
    for (std::uint64_t i = 0; i < p->byte_length / sizeof(PayloadRecord); ++i) {
      if (!extent(records[i].byte_offset, records[i].byte_length, length)) return RamfIntegrityStatus::bad_directory;
      std::array<std::byte, 32> digest{};
      if (Genesis_RamfSha256Native(image + records[i].byte_offset,
          static_cast<std::size_t>(records[i].byte_length), digest.data()) != 0) return RamfIntegrityStatus::payload_digest_mismatch;
      if (std::memcmp(digest.data() + 0, &records[i].sha256_lo, 8) != 0 ||
          std::memcmp(digest.data() + 8, &records[i].sha256_mid, 8) != 0 ||
          std::memcmp(digest.data() + 16, &records[i].sha256_hi, 8) != 0 ||
          std::memcmp(digest.data() + 24, &records[i].sha256_top, 8) != 0)
        return RamfIntegrityStatus::payload_digest_mismatch;
    }
  }
  Crc64StreamContext crc{}; std::array<std::byte, 8> zeros{};
  if (Genesis_RamfCrc64StreamInit(&crc) != 0 ||
      Genesis_RamfCrc64StreamUpdate(&crc, image, offsetof(Header, file_crc64)) != 0 ||
      Genesis_RamfCrc64StreamUpdate(&crc, zeros.data(), zeros.size()) != 0 ||
      Genesis_RamfCrc64StreamUpdate(&crc, image + offsetof(Header, file_crc64) + zeros.size(),
          length - offsetof(Header, file_crc64) - zeros.size()) != 0 ||
      Genesis_RamfCrc64StreamFinal(&crc) != h.file_crc64)
    return RamfIntegrityStatus::file_crc_mismatch;
  return RamfIntegrityStatus::ok;
}
}
