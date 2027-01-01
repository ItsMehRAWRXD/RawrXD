/* In-process concurrent full Mind sessions. Isolation is measured, not assumed.
   Kernel32 only. MIND_INPROCESS_CONCURRENT is 1 only after overlapped success. */
#ifndef GV3_PARALLEL_MIND_H
#define GV3_PARALLEL_MIND_H
#include "gv3.h"

#define GV3_PM_MAX 8
#define GV3_PM_REPLY 65536

typedef struct {
    u32 sessions;
    u32 completed;
    u32 failed;
    u32 overlap;
    u32 isolated;
    u32 concurrent;
    u64 wall_us;
    int rc[GV3_PM_MAX];
    char session[GV3_PM_MAX][32];
    char reply[GV3_PM_MAX][GV3_PM_REPLY];
} GvPmResult;

int gv3_parallel_mind(const wchar_t *root, const char *const *requests, u32 n, GvPmResult *out);
u32 gv3_mind_inprocess_concurrent(void);
void gv3_mind_cancel_session(const char *name);
u32 gv3_parallel_mind_report(const GvPmResult *r, char *out, u32 cap);
#endif
