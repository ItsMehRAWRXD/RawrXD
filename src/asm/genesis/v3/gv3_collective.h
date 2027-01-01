/* Collective consolidation of independently verified session discoveries.
   Kernel32 only. Compatible records append; incompatible records fail closed. */
#ifndef GV3_COLLECTIVE_H
#define GV3_COLLECTIVE_H
#include "gv3_conflict.h"

#define GV3_COLLECTIVE_BUDGET 52428800ull
#define GC_KEY 64
#define GC_VAL 160
#define GC_SESS 32
#define GC_FORMULA 160
#define GC_RECON 192
#define GC_WHY 160
#define GC_SESS_MAX 16
#define GC_STAGE_MAX 32
#define GC_REC_MAX 2048

enum {
    GC_OK = 1,
    GC_REJECT_UNVERIFIED = 0,
    GC_CONFLICT = -1,
    GC_ISOLATION = -2,
    GC_CAPACITY = -3,
    GC_IO = -4,
    GC_INVALID = -5
};

enum { GC_FACT = 1, GC_RULE = 2, GC_PROCEDURE = 3 };
enum { GC_V_NONE = 0, GC_V_REEVAL = 1, GC_V_HOLDOUT = 2, GC_V_RECONSTRUCT = 3 };

typedef struct {
    u32 kind;
    char session[GC_SESS];
    char actor[GC_SESS];
    char key[GC_KEY];
    char value[GC_VAL];
    u32 method;
    char formula[GC_FORMULA];
    i64 x, y, expect;
    i64 hx, hy, hexpect;
    char recon[GC_RECON];
    u32 train_used;
} GcProposal;

typedef struct {
    u32 kind;
    char key[GC_KEY];
    char value[GC_VAL];
    char session[GC_SESS];
    u32 method;
} GcRecord;

int gv3_collective_bind(const wchar_t *root);
int gv3_collective_unbind(void);
int gv3_collective_restart(const wchar_t *root);
int gv3_collective_session_open(const char *session);
int gv3_collective_session_close(const char *session);
int gv3_collective_stage(const GcProposal *p, u32 *stage_id, char *why, u32 wcap);
int gv3_collective_certify(const char *actor, u32 stage_id, const GcProposal *evidence,
    char *why, u32 wcap);
int gv3_collective_propose(const GcProposal *p, char *why, u32 wcap);
int gv3_collective_lookup(u32 kind, const char *key, char *value, u32 cap);
int gv3_collective_record(u32 i, GcRecord *out);
u32 gv3_collective_count(void);
u32 gv3_collective_conflicts(void);
u64 gv3_collective_bytes(void);
u32 gv3_collective_conflict_list(char *out, u32 cap);
int gv3_collective_save(void);
int gv3_collective_load(void);
u64 gv3_collective_budget(void);
#endif
