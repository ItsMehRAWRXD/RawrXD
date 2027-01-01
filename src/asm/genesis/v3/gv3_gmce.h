/* Genesis Manifest Completion Engine. Kernel32 only, no CRT.
   Extends GMG with a fail-closed capability lifecycle:
   MISSING SCAFFOLDED ANALYZED IMPLEMENTED COMPILED EXECUTED
   VERIFIED INTEGRATED COMPLETE.
   SCAFFOLDED is never COMPLETE. COMPLETE requires compile, runtime,
   unseen, and independent verification evidence. This module does not
   award scores. Isolated PASS is not autonomous 50K completion. */
#ifndef GV3_GMCE_H
#define GV3_GMCE_H
#include "gv3.h"

enum {
    GMCE_OK = 1,
    GMCE_GAP = 0,
    GMCE_INVALID = -1,
    GMCE_CAPACITY = -2,
    GMCE_REJECT = -3,
    GMCE_MISSING = -4,
    GMCE_UNVERIFIED = -5,
    GMCE_INCOMPLETE = -6
};

enum {
    GMCE_ST_MISSING = 0,
    GMCE_ST_SCAFFOLDED = 1,
    GMCE_ST_ANALYZED = 2,
    GMCE_ST_IMPLEMENTED = 3,
    GMCE_ST_COMPILED = 4,
    GMCE_ST_EXECUTED = 5,
    GMCE_ST_VERIFIED = 6,
    GMCE_ST_INTEGRATED = 7,
    GMCE_ST_COMPLETE = 8
};

enum {
    GMCE_EV_COMPILE = 1u,
    GMCE_EV_RUNTIME = 2u,
    GMCE_EV_UNSEEN = 4u,
    GMCE_EV_INDEP = 8u,
    GMCE_EV_INTEGRATED = 16u
};

enum {
    GMCE_KIND_REAL = 1,
    GMCE_KIND_SCAFFOLD = 2,
    GMCE_KIND_MISSING = 3
};

enum {
    GMCE_NAME = 32,
    GMCE_PATH = 260,
    GMCE_WHY = 160,
    GMCE_MAX_CAP = 32,
    GMCE_MANIFEST_MAX = 16384,
    GMCE_STATUS = 4096
};

typedef struct {
    char name[GMCE_NAME];
    char source[GMCE_PATH];
    u32 kind;
    u32 stub;
    u32 declared;
    u32 state;
    u32 evidence;
    u32 source_present;
    u32 stub_detected;
    i64 observed;
    i64 independent;
    u32 have_result;
    char why[GMCE_WHY];
} GmceCap;

typedef struct {
    int status;
    u32 ncap;
    u32 stubs_remaining;
    u32 complete_count;
    u32 verified_count;
    u32 scaffolded_count;
    u32 missing_count;
    u32 rejected;
    u32 teacher_off;
    u32 providers_off;
    u32 score_claimed;
    u32 scaffolded_ne_complete;
    char why[GMCE_WHY];
} GmceStatus;

int gv3_gmce_bind(const wchar_t *root);
int gv3_gmce_load_manifest(const wchar_t *path);
int gv3_gmce_analyze_all(void);
int gv3_gmce_set_evidence(const char *name, u32 flags);
int gv3_gmce_record_exec(const char *name, i64 observed, i64 independent, u32 unseen);
int gv3_gmce_advance(const char *name);
int gv3_gmce_try_complete(const char *name);
int gv3_gmce_cap(const char *name, GmceCap *out);
int gv3_gmce_status(GmceStatus *out);
int gv3_gmce_format(char *out, u32 cap);
u32 gv3_gmce_stubs_remaining(void);
int gv3_gmce_score_claimed(void);
const char *gv3_gmce_state_name(u32 state);
int gv3_gmce_scaffolded_is_complete(void);

#endif
