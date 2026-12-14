#pragma once

// RAMF v3 extension contract. RAMF v2 remains defined by ramf_v2_abi.hpp and
// is never widened in place. This header only defines the versioned wire ABI.
#include <cstddef>
#include <cstdint>

namespace rawr::genesis::ramf_v3 {
inline constexpr std::uint32_t magic = 0x464D4152u; // little-endian 'RAMF'
inline constexpr std::uint16_t version = 3;
inline constexpr std::uint16_t base_section_count = 6;
inline constexpr std::uint32_t directory_offset = 64;
inline constexpr std::uint32_t descriptor_size = 48;
inline constexpr std::uint32_t payload_alignment = 64;
inline constexpr std::uint16_t default_section_count = 12;
constexpr std::uint64_t align_up(std::uint64_t value, std::uint64_t alignment) {
  return alignment && value <= UINT64_MAX - (alignment - 1)
      ? (value + alignment - 1) / alignment * alignment : 0;
}
inline constexpr std::uint64_t first_payload_offset = align_up(
    directory_offset + std::uint64_t(default_section_count) * descriptor_size,
    payload_alignment);

enum : std::uint32_t {
  scope = 7, memory = 8, generation = 9, association = 10,
  tombstone = 11, payload = 12
};

#pragma pack(push, 1)
struct Header {
  std::uint32_t magic;
  std::uint16_t version;
  std::uint16_t flags;
  std::uint32_t header_size;
  std::uint32_t descriptor_size;
  std::uint32_t section_count;
  std::uint64_t directory_offset;
  std::uint64_t total_file_size;
  std::uint64_t file_crc64;
  std::uint64_t first_payload_offset;
  std::uint64_t reserved0;
  std::uint32_t reserved1;
};

struct SectionDescriptor {
  std::uint32_t id;
  std::uint32_t flags;
  std::uint64_t file_offset;
  std::uint64_t byte_length;
  std::uint32_t record_count;
  std::uint32_t record_stride;
  std::uint64_t section_crc64;
  std::uint64_t reserved0;
};

struct ScopeRecord {
  std::uint64_t scope_id;
  std::uint64_t project_id;
  std::uint64_t conversation_payload;
  std::uint64_t project_payload;
  std::uint64_t generation;
  std::uint64_t reserved0;
};

struct MemoryRecord {
  std::uint64_t memory_id;
  std::uint64_t scope_id;
  std::uint64_t question_payload;
  std::uint64_t answer_payload;
  std::uint64_t kind_payload;
  std::uint64_t generation;
  std::uint64_t provenance_id;
  std::uint64_t flags;
};

struct GenerationRecord {
  std::uint64_t memory_id;
  std::uint64_t generation;
  std::uint64_t previous_generation;
  std::uint64_t supersedes_memory_id;
  std::uint64_t provenance_id;
  std::uint64_t reserved0;
};

struct AssociationRecord {
  std::uint64_t scope_id;
  std::uint64_t memory_id;
  std::uint64_t keyword_payload;
  std::uint32_t weight_q16;
  std::uint32_t flags;
  std::uint64_t reserved0;
  std::uint64_t reserved1;
};

struct TombstoneRecord {
  std::uint64_t memory_id;
  std::uint64_t scope_id;
  std::uint64_t deleted_generation;
  std::uint64_t deletion_provenance_id;
  std::uint64_t flags;
  std::uint64_t reserved0;
};

struct PayloadRecord {
  std::uint64_t payload_id;
  std::uint64_t byte_offset;
  std::uint64_t byte_length;
  std::uint64_t sha256_lo;
  std::uint64_t sha256_mid;
  std::uint64_t sha256_hi;
  std::uint64_t sha256_top;
};
#pragma pack(pop)

static_assert(sizeof(Header) == 64);
static_assert(offsetof(Header, directory_offset) == 20);
static_assert(offsetof(Header, total_file_size) == 28);
static_assert(offsetof(Header, file_crc64) == 36);
static_assert(offsetof(Header, first_payload_offset) == 44);
static_assert(offsetof(Header, reserved0) == 52);
static_assert(offsetof(Header, reserved1) == 60);
static_assert(sizeof(SectionDescriptor) == 48);
static_assert(offsetof(SectionDescriptor, file_offset) == 8);
static_assert(offsetof(SectionDescriptor, byte_length) == 16);
static_assert(offsetof(SectionDescriptor, section_crc64) == 32);
static_assert(sizeof(ScopeRecord) == 48);
static_assert(offsetof(ScopeRecord, conversation_payload) == 16);
static_assert(sizeof(MemoryRecord) == 64);
static_assert(offsetof(MemoryRecord, generation) == 40);
static_assert(sizeof(GenerationRecord) == 48);
static_assert(sizeof(AssociationRecord) == 48);
static_assert(sizeof(TombstoneRecord) == 48);
static_assert(sizeof(PayloadRecord) == 56);
static_assert(offsetof(PayloadRecord, sha256_lo) == 24);
}
