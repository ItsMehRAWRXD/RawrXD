/* On-demand capability acquisition. Kernel32 only. Verified skills persist.
   Each bound skills.acq root owns an independent mutable skill table.
   Bind selects the calling thread's current acquire session. */
#ifndef GV3_ACQUIRE_H
#define GV3_ACQUIRE_H
#include "gv3.h"

enum { ACQ_OK = 1, ACQ_GAP = 0, ACQ_INVALID = -1, ACQ_UNVERIFIED = -2, ACQ_CAPACITY = -3 };

int gv3_acquire_bind(const wchar_t *root);
int gv3_acquire_mode(const char *name);
u32 gv3_acquire_mode_on(void);
const char *gv3_acquire_mode_name(void);
int gv3_acquire_learn(const char *name, const char *formula, char *why, u32 wcap);
int gv3_acquire_learn_integer(const char *name, const char *formula, char *why, u32 wcap);
int gv3_acquire_verify(const char *name, const char *examples, char *why, u32 wcap);
u32 gv3_acquire_bound(void);
int gv3_acquire_ask(const char *question, char *answer, u32 acap, char *trace, u32 tcap);
int gv3_acquire_gap(const char *question, char *gap, u32 cap);
u32 gv3_acquire_count(void);
u32 gv3_acquire_verified(void);
u32 gv3_acquire_skill_verified(const char *name);
u32 gv3_acquire_list(char *out, u32 cap);
u64 gv3_acquire_bytes(void);
u64 gv3_acquire_last_acq_us(void);
u64 gv3_acquire_last_reuse_us(void);
#endif
