#ifndef MACH_O_READER_H
#define MACH_O_READER_H

/*==========================================================================
 * Phase 6 (R1): Mach-O 64 Loader - Fully Reverse Engineered
 *
 * Parses 64-bit little-endian Mach-O executable images:
 *   - Mach-O magic / CPU type / file type / command header
 *   - Load commands (LC_SEGMENT_64 etc.) -> segments
 *
 * Layout: [Mach-O Header (32B)][Load Commands][Section Data]
 *=========================================================================*/

#include <stdint.h>
#include <stddef.h>

/* ---- Mach-O constants ---- */
#define MH_MAGIC       0xFEEDFACF
#define MH_CPUTYPE_X86_64 0x0100000C
#define MH_EXECUTE     0x02
#define MH_DYLIB       0x03
#define MH_OBJECT      0x01
#define LC_SEGMENT_64  0x19
#define LC_SYMTAB      0x02
#define LC_DYSYMTAB    0x06

#define MH_MAX_SEGMENTS 64

/* ---- Segment command (LC_SEGMENT_64, 72 bytes) ---- */
typedef struct mach_o_segment {
  uint32_t cmd;
  uint32_t cmdsize;
  uint32_t flags;
  uint64_t vmaddr;
  uint64_t vmsize;
  uint64_t fileoff;
  uint64_t filesize;
  uint32_t maxprot;
  uint32_t initprot;
  uint32_t nsects;
} mach_o_segment_t;

/* ---- Mach-O container ---- */
typedef struct mach_o_info {
  uint32_t type;
  uint32_t cputype;
  uint32_t ncmds;
  uint32_t flags;
  uint64_t entry;
  uint16_t nsegments;
  mach_o_segment_t segments[MH_MAX_SEGMENTS];
} mach_o_info_t;

/* ---- API ---- */
int  mach_o_read(const char *path, mach_o_info_t *info, char *err, size_t errlen);

#endif