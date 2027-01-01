/* Dynamic demonstration-domain registry. Shared semantic types, not handlers. */
#ifndef GV3_DOMAIN_H
#define GV3_DOMAIN_H
#include "gv3.h"

#define GD_DOM_MAX 32

typedef struct {
    char id[8];
    char name[40];
    char primitives[80];
    char missing[80];
} GvDomain;

u32 gv3_domain_count(void);
const GvDomain *gv3_domain_at(u32 i);
int gv3_domain_identify(const char *text, GvDomain *out);
u32 gv3_domain_spec(const char *text, char *out, u32 cap);
u32 gv3_domain_list(char *out, u32 cap);
int gv3_map_count(void);
int gv3_map_retain(const char *src, const char *dst, const i64 *a, const i64 *b, u32 n);
int gv3_compose_eval(const char *expr, i64 *out);
#endif
