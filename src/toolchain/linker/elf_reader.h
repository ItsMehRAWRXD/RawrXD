#ifndef ELF_READER_H
#define ELF_READER_H

/*==========================================================================
 * Phase 6 (R1): ELF64 Loader - Fully Reverse Engineered
 *
 * Parses 64-bit little-endian ELF64 executable images:
 *   - ELF identification (magic, class, data, version)
 *   - ELF header fields (type, machine, entry, program header table)
 *   - Program headers -> load segments (PT_LOAD)
 *
 * Layout: [ELF Header][Program Headers][Segment Data]
 *=========================================================================*/

#include <stdint.h>
#include <stddef.h>

/* ---- ELF constants ---- */
#define ELF_MAGIC0       0x7F
#define ELFCLASS64       2
#define ELFDATA2LSB      1
#define EV_CURRENT       1
#define ET_EXEC          2
#define ET_DYN           3
#define EM_X86_64        62
#define PT_LOAD          1

#define ELF_HEADER_SIZE 64
#define ELF_PHDR_SIZE   56
#define ELF_MAX_SEGMENTS 64

/* ---- Program header (56 bytes in file) ---- */
typedef struct elf_segment {
  uint32_t type;
  uint32_t flags;
  uint64_t offset;
  uint64_t vaddr;
  uint64_t paddr;
  uint64_t filesz;
  uint64_t memsz;
  uint64_t align;
} elf_segment_t;

/* ---- ELF64 container ---- */
typedef struct elf_info {
  uint16_t type;
  uint16_t machine;
  uint32_t version;
  uint64_t entry;
  uint16_t phnum;
  uint16_t shnum;
  elf_segment_t segments[ELF_MAX_SEGMENTS];
} elf_info_t;

/* ---- API ---- */
int  elf_read(const char *path, elf_info_t *info, char *err, size_t errlen);

#endif