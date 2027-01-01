/* Internal GSR store. Kernel32 only. Not a public API. */
#ifndef GV3_GSR_PRIV_H
#define GV3_GSR_PRIV_H
#include "gv3_gsr.h"

typedef struct {
    u32 used;
    u32 id;
    u32 n;
    u32 step[GSR_STEP_MAX];
} GsrPathRec;

typedef struct {
    u32 ready;
    u32 nprim;
    u32 ncomp;
    u32 npath;
    u32 next_comp;
    u32 verified_sum;
    GsrRule prim[GSR_PRIM_MAX];
    GsrRule comp[GSR_COMP_MAX];
    GsrPathRec path[GSR_PATH_MAX];
} GsrStore;

extern GsrStore gsr;

void gsr_copy(char *d, u32 cap, const char *s);
int gsr_eq(const char *a, const char *b);
int gsr_ieq(const char *a, const char *b);
u32 gsr_len(const char *s);
void gsr_zero(void *d, u32 n);
void gsr_cpyb(void *d, const void *s, u32 n);
int gsr_find(u32 id, const GsrRule **out);
int gsr_need(void);
int gsr_fill_canon(GsrRule *r);
u32 gsr_crc32(const void *p, u32 n);
int gsr_apply_state(u32 id, const GsrRule **op, u32 *filled, u32 *arity);
int gsr_rule_complete(const GsrRule *r);
int gsr_fold_family(const GsrRule *r, u32 *ident);

#endif
