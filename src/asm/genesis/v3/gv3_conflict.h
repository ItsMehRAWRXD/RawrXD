/* Fail-closed conflict recording for collective consolidation. Kernel32 only. */
#ifndef GV3_CONFLICT_H
#define GV3_CONFLICT_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long u64;
typedef long long i64;
typedef unsigned int u32;
typedef unsigned char u8;

#define GCFL_KEY 64
#define GCFL_VAL 160
#define GCFL_SESS 32
#define GCFL_REC 64

enum {
    GCFL_OK = 1,
    GCFL_NONE = 0,
    GCFL_FULL = -1,
    GCFL_INVALID = -2
};

typedef struct {
    u32 kind;
    char key[GCFL_KEY];
    char retained[GCFL_VAL];
    char incoming[GCFL_VAL];
    char session[GCFL_SESS];
    u32 method;
} GcflRec;

int gv3_conflict_reset(void);
int gv3_conflict_record(u32 kind, const char *key, const char *retained,
    const char *incoming, const char *session, u32 method);
u32 gv3_conflict_count(void);
int gv3_conflict_get(u32 i, GcflRec *out);
u32 gv3_conflict_emit(char *out, u32 cap);
int gv3_conflict_parse(const char *text, u32 n);
int gv3_conflict_same(u32 kind, const char *key, const char *a, const char *b);
#endif
