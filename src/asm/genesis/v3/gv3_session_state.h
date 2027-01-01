/* Per-session locks, TLS current-slot, cancellation and evidence identity.
   Kernel32 only. One Genesis engine; independent mutable session ownership. */
#ifndef GV3_SESSION_STATE_H
#define GV3_SESSION_STATE_H
#include "gv3.h"

#define GV3_SS_MAX 16

int gv3_ss_init(void);
void gv3_ss_engine_lock(void);
void gv3_ss_engine_unlock(void);
void gv3_ss_helper_lock(void);
void gv3_ss_helper_unlock(void);
int gv3_ss_slot_lock(u32 slot);
void gv3_ss_slot_unlock(u32 slot);
void gv3_ss_set_cur(u32 slot);
u32 gv3_ss_cur(void);
void gv3_ss_reset_slots(void);
void gv3_ss_cancel_slot(u32 slot);
void gv3_ss_clear_cancel(u32 slot);
int gv3_ss_cancelled(u32 slot);
u32 gv3_ss_evidence(u32 slot);
u32 gv3_ss_bump_evidence(u32 slot);
void gv3_ss_bind_name(u32 slot, const char *name);
const char *gv3_ss_name(u32 slot);
int gv3_ss_find_name(const char *name);
void *gv3_ss_tls_block(u32 bytes);
void gv3_ss_tls_release(void);
void gv3_ss_clear_intervals(void);
void gv3_ss_note_interval(u64 start_us, u64 end_us, u32 slot);
u32 gv3_ss_last_overlap(void);
u32 gv3_ss_helper_serialize(void);
#endif
