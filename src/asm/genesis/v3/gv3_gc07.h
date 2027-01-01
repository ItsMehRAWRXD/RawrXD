/* GC07 reversible-tokenizer correction learning. Kernel32 only, no CRT.
   Defective tokenizers are executed, compared with an independent splitter,
   diagnosed from probes, corrected, retained as a principle, restarted, and
   transferred. Isolated PASS is not product COMPLETE. */
#ifndef GV3_GC07_H
#define GV3_GC07_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long u64;
typedef long long i64;
typedef unsigned int u32;
typedef unsigned char u8;

enum {
    GC07_OK = 1,
    GC07_GAP = 0,
    GC07_INVALID = -1,
    GC07_CAPACITY = -2,
    GC07_REJECT = -3,
    GC07_MISSING = -4,
    GC07_UNVERIFIED = -5
};

enum {
    GC07_NAME = 32,
    GC07_PATH = 260,
    GC07_WHY = 192,
    GC07_PRINCIPLE = 48,
    GC07_JSON = 768,
    GC07_STR = 192,
    GC07_TOK = 96,
    GC07_MAX_TOK = 48,
    GC07_MAX_PROBE = 16
};

enum {
    GC07_TASK_NONE = 0,
    GC07_TASK_WS = 1,
    GC07_TASK_CSV = 2,
    GC07_TASK_KV = 3
};

enum {
    GC07_IMPL_DROP_DELIM = 1,
    GC07_IMPL_UTF8_BYTE = 2,
    GC07_IMPL_COALESCE = 3,
    GC07_IMPL_LOSE_EMPTY = 4,
    GC07_IMPL_WS_REV = 5,
    GC07_IMPL_CSV_REV = 6,
    GC07_IMPL_KV_REV = 7,
    GC07_IMPL_WS_IDENT = 8
};

enum {
    GC07_CLS_NONE = 0,
    GC07_CLS_DROP_DELIM = 1,
    GC07_CLS_UTF8_SPLIT = 2,
    GC07_CLS_COALESCE = 3,
    GC07_CLS_LOSE_EMPTY = 4,
    GC07_CLS_SEMANTIC = 5
};

typedef struct {
    u32 n;
    u32 len[GC07_MAX_TOK];
    char tok[GC07_MAX_TOK][GC07_TOK];
} Gc07Seq;

typedef struct {
    char input[GC07_STR];
    u32 in_len;
    char recovered[GC07_STR];
    u32 rec_len;
    Gc07Seq expected;
    Gc07Seq actual;
    u32 status_fail;
    u32 roundtrip_fail;
    u32 sequence_fail;
} Gc07Case;

typedef struct {
    char name[GC07_NAME];
    u32 task;
    u32 impl;
    u32 cls;
    char principle[GC07_PRINCIPLE];
    u32 generated;
    u32 executed;
    u32 observed;
    u32 diagnosed;
    u32 inferred;
    u32 corrected;
    u32 retained;
    u32 verified;
    u32 restarted;
    u32 transferred;
    char why[GC07_WHY];
    char json[GC07_JSON];
    Gc07Case first_fail;
} Gc07Trace;

int gv3_gc07_bind(const wchar_t *root);
int gv3_gc07_generate(void);
int gv3_gc07_load_impl(const wchar_t *path, Gc07Trace *tr);
int gv3_gc07_eval_tokenize(u32 impl, const char *s, u32 n, Gc07Seq *out);
int gv3_gc07_eval_detokenize(u32 impl, const Gc07Seq *seq, char *out, u32 cap, u32 *n);
int gv3_gc07_oracle_tokenize(u32 task, const char *s, u32 n, Gc07Seq *out);
int gv3_gc07_oracle_detokenize(u32 task, const Gc07Seq *seq, char *out, u32 cap, u32 *n);
int gv3_gc07_execute(const wchar_t *impl_path, const wchar_t *probe_path, Gc07Trace *tr);
int gv3_gc07_diagnose(Gc07Trace *tr);
int gv3_gc07_infer(Gc07Trace *tr);
int gv3_gc07_correct(Gc07Trace *tr);
int gv3_gc07_verify(u32 impl, u32 task, Gc07Trace *tr);
int gv3_gc07_retain(const Gc07Trace *tr);
int gv3_gc07_load_principle(char *principle, u32 cap, u32 *task);
int gv3_gc07_restart(Gc07Trace *tr);
int gv3_gc07_transfer(const wchar_t *impl_path, const wchar_t *probe_path, Gc07Trace *tr);
int gv3_gc07_format(const Gc07Trace *tr, char *out, u32 cap);
const char *gv3_gc07_class_name(u32 cls);
const char *gv3_gc07_impl_name(u32 impl);
const char *gv3_gc07_task_name(u32 task);

#endif
