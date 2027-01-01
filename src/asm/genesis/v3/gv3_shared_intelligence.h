/* Read-mostly shared retained-knowledge view. One engine, no model copies.
   Kernel32 only. Writers take an exclusive view; sessions read snapshots. */
#ifndef GV3_SHARED_INTELLIGENCE_H
#define GV3_SHARED_INTELLIGENCE_H
#include "gv3.h"

int gv3_si_bind(const wchar_t *root);
void gv3_si_read_lock(void);
void gv3_si_read_unlock(void);
void gv3_si_write_lock(void);
void gv3_si_write_unlock(void);
u32 gv3_si_generation(void);
u32 gv3_si_bump(void);
const wchar_t *gv3_si_root(void);
const wchar_t *gv3_si_shared_path(void);
u64 gv3_si_shared_bytes(void);
u32 gv3_si_readonly(void);
#endif
