#pragma once

// C++ view of the canonical native RAMF v2 ABI in genesis_g19.inc.
// This header is layout-only: it does not define a second persistence format.
#include <cstddef>
#include <cstdint>

namespace rawr::genesis::ramf_v2 {
inline constexpr std::uint32_t magic = 0x464D4152u; // little-endian 'RAMF'
inline constexpr std::uint16_t version = 2;
inline constexpr std::uint16_t section_count = 6;
inline constexpr std::uint32_t first_payload_offset = 0x180u;

enum : std::uint32_t {
  concepts = 1, csr_row_ptr = 2, csr_edges = 3,
  provenance = 4, lexicon = 5, triples = 6
};

#pragma pack(push, 1)
struct Header {
  std::uint32_t magic;
  std::uint16_t version;
  std::uint16_t section_count;
  std::uint32_t flags;
  std::uint32_t concept_count;
  std::uint32_t edge_count;
  std::uint32_t provenance_count;
  std::uint32_t triple_count;
  std::uint32_t lexicon_bytes;
  std::uint64_t total_file_size;
  std::uint64_t file_crc64;
  std::uint32_t first_payload_offset;
  std::uint32_t reserved0;
  std::uint64_t reserved1;
};

struct SectionDescriptor {
  std::uint32_t id;
  std::uint32_t flags;
  std::uint64_t file_offset;
  std::uint64_t byte_length;
  std::uint32_t record_count;
  std::uint32_t record_stride;
  std::uint64_t crc64;
  std::uint64_t reserved0;
};

struct ConceptRecord {
  std::uint32_t id;
  std::uint16_t kind;
  std::uint16_t flags;
  std::uint32_t lex_offset;
  std::uint16_t lex_length;
  std::uint16_t frequency;
  std::uint64_t hash64;
  std::uint32_t first_provenance_id;
  std::uint32_t reserved0;
};

struct CsrEdge {
  std::uint32_t destination;
  std::uint16_t relation;
  std::uint16_t flags;
  std::uint32_t weight_q16;
  std::uint32_t provenance_id;
  std::uint64_t sequence_order;
};

struct ProvenanceRecord {
  std::uint32_t id;
  std::uint16_t source_kind;
  std::uint16_t flags;
  std::uint32_t path_offset;
  std::uint32_t path_length;
  std::uint64_t source_offset;
  std::uint32_t source_length;
  std::uint32_t line_number;
  std::uint8_t sha256[32];
};

struct TripleRecord {
  std::uint32_t subject;
  std::uint16_t relation;
  std::uint16_t flags;
  std::uint32_t object;
  std::uint32_t provenance_id;
};
#pragma pack(pop)

static_assert(sizeof(Header) == 64 && offsetof(Header, file_crc64) == 40);
static_assert(sizeof(SectionDescriptor) == 48);
static_assert(sizeof(ConceptRecord) == 32);
static_assert(sizeof(CsrEdge) == 24);
static_assert(sizeof(ProvenanceRecord) == 64);
static_assert(sizeof(TripleRecord) == 16);
}
