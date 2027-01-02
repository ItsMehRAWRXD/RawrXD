/* Freestanding support layer for the Genesis V3 command line. Kernel32 only. */
#ifndef GV3_H
#define GV3_H
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <stddef.h> /* wchar_t for platform-independent core declarations */
#endif

typedef unsigned long long u64;
typedef long long i64;
typedef unsigned int u32;
typedef unsigned char u8;

enum { GV3_OK = 0, GV3_ARGS = 1, GV3_IO = 2, GV3_CAPACITY = 7, GV3_CORRUPT = 8, GV3_FAIL = 9, GV3_OOM = 10 };

typedef struct { u32 op, imm; } GvIns;
typedef struct { u32 count, reserved; GvIns ins[7]; } GvProg;
typedef struct { u64 x, y, out; } GvEx;
typedef struct { u32 ntrain, ntest; GvEx train[8], test[8]; } GvDesc;
#pragma pack(push, 4)
typedef struct {
    char name[32];
    unsigned short len, argc;
    GvProg prog;
    u32 bytes;
    u64 sig;
    u32 valid, pad[3];
} GvSkill;
typedef struct { u32 count, reserved; GvSkill e[256]; } GvReg;
typedef struct { char op[32]; unsigned short len, argc; u64 args[8]; u32 pad; } GvCall;
#pragma pack(pop)
typedef char gv_chk1[sizeof(GvSkill) == 128 ? 1 : -1];
typedef char gv_chk2[sizeof(GvCall) == 104 ? 1 : -1];
typedef struct { u32 op, inbytes, outbytes, reserved; const void *in; void *out; } GvSolve;

int gs_fit(const GvDesc *d, u32 bytes, GvProg *p);
int gs_eval(const GvProg *p, u64 x, u64 y, u64 *out);
u64 gd_emit_masm(const GvProg *p, u32 bytes, char *out, u32 cap);
int ExprParse(const char *s, GvCall *out, u32 cap);
u64 SkillHash(const void *p, u64 n);
GvSkill *SkillLookup(GvReg *r, const char *name);
int SkillRegister(GvReg *r, const char *name, const GvProg *p, u32 argc);
int SkillDispatch(GvReg *r, const char *name, const u64 *args, u32 argc, u64 *out);
int ComposeRun(GvReg *r, const char *const *names, u32 n, u64 *state);
int SkillRamfSave(GvReg *r, const wchar_t *path);
int SkillRamfLoad(GvReg *r, const wchar_t *path);
int genesis_solve(GvSolve *q);

/* Bounded generalization synthesizer (gv3_gen.c). */
enum { GEN_NONE, GEN_SCALAR, GEN_EXT, GEN_BRANCH, GEN_LOOP, GEN_RECUR, GEN_FOLD, GEN_PAIR, GEN_CHAIN };
enum { GF_SUM, GF_PROD, GF_MIN, GF_MAX, GF_XOR, GF_FIRST, GF_LAST, GF_COUNT };
typedef struct {
    u32 magic, kind, arity, nins, pred, init, stop, update, result, fold, aux;
    u32 ins[24][2];
    GvProg left, right, body;
    char helper[32];
} GvGen;
int gen_fit(const GvEx *ex, u32 n, u32 arity, GvGen *g);
int gen_fit_fold(const u32 *lens, const u64 *outs, const u64 *vals, u32 rows, u32 width, GvGen *g);
int gen_eval(const GvGen *g, u64 x, u64 y, u64 *out);
int gen_eval_vec(const GvGen *g, const u64 *v, u32 n, u64 *out);
int gen_valid(const GvGen *g);
u32 gen_emit(const GvGen *g, char *out, u32 cap);
u32 gen_emit_helper(const GvGen *g, const GvProg *p, u32 arity, char *out, u32 cap);
u32 gen_emit_chain(const GvProg *progs, u32 n, char *out, u32 cap);
u32 gen_explain(const GvGen *g, const char *skill, char *out, u32 cap);
int gen_extract_doc(const char *text, GvEx *ex, u32 cap, u32 *n);
int gen_text(const GvGen *g, char *out, u32 cap);

void *gv_alloc(u64 n);
void gv_free(void *p);
void gv_copy(void *d, const void *s, u64 n);
void gv_zero(void *d, u64 n);
u32 gv_len(const char *s);
int gv_eq(const char *a, const char *b);
int gv_ieq(const char *a, const char *b);
int gv_starts(const char *s, const char *prefix);
int gv_isid(int c);
int gv_isid0(int c);
int gv_isspace(int c);
int gv_u64(const char *s, u64 *out);

void gv_puts(const char *s);
void gv_putn(const char *s, u32 n);
void gv_putu(u64 v);
void gv_puti(i64 v);
void gv_kv(const char *k, u64 v);
void gv_flush(void);
void gv_mute(int on);
int gv_error(int code, const char *msg);

char *gv_utf8(const wchar_t *w);
char *gv_read(const wchar_t *path, u32 max, u32 *len);
int gv_write(const wchar_t *path, const void *data, u32 len);
int gv_replace(const wchar_t *path, const wchar_t *tmp, const void *data, u32 len);

enum { EV_OK, EV_SYNTAX, EV_DIV0, EV_OVERFLOW, EV_DEPTH, EV_UNKNOWN };
int gv3_eval(const char *s, GvReg *reg, i64 *out);
const char *gv3_eval_error(int code);
int gv3_revise(GvDesc *d, GvProg *p, const GvEx *ex);

int gv3_ingest(const wchar_t *root, const wchar_t *index);
int gv3_refresh(const wchar_t *root, const wchar_t *index);
int gv3_lookup(const wchar_t *index, const char *symbol, void *ctx);
int gv3_chat(const wchar_t *corpus, const char *question);
int gv3_solve(const char *request);

typedef struct { u32 h[8]; u64 total; u8 b[64]; } GvSha;
void gv_sha_init(GvSha *s);
void gv_sha_add(GvSha *s, const void *data, u64 n);
void gv_sha_end(GvSha *s, u8 *out);
void gv_sha(const void *data, u64 n, u8 *out);
int gv_same(const void *a, const void *b, u64 n);
void gv_puthex(const u8 *p, u32 n);
wchar_t *gv_wide(const char *s);
int gv_split(char *s, char **t, int max, const char *extra);
char *gv_line(char **cur);
int gv_u32(const char *s, u32 *out);
void gv_ks(const char *k, const char *v);

/* Versioned, audited RAMF store (gv3_ramf.c). */
typedef struct RamfStore RamfStore;
/* Persistent fields of the HexMag HX_EXPERT descriptor plus a name. */
typedef struct { u64 id, generation, caps; u32 kind, flags; u64 provenance, budget; char name[32]; } RamfExpert;
RamfStore *RAMF_Open(const wchar_t *path, u32 maxVersions, u32 maxBytes, int *err);
void RAMF_Close(RamfStore *s);
int RAMF_SetActor(RamfStore *s, const char *actor, const char *provenance);
int RAMF_Begin(RamfStore *s);
int RAMF_Commit(RamfStore *s, u64 *version);
int RAMF_Abort(RamfStore *s);
int RAMF_Write(RamfStore *s, const char *key, const void *data, u32 len);
int RAMF_Delete(RamfStore *s, const char *key);
int RAMF_Read(RamfStore *s, u64 version, const char *key, void *out, u32 cap, u32 *len);
int RAMF_Increment(RamfStore *s, const char *key, u64 *value);
int RAMF_Rollback(RamfStore *s, u64 version, u64 *created);
u64 RAMF_Head(RamfStore *s);
int RAMF_Backup(RamfStore *s);
int RAMF_Recover(const wchar_t *path, u64 *version);
int RAMF_ExpertRegister(RamfStore *s, const RamfExpert *e);
int RAMF_ExpertLookup(RamfStore *s, u64 caps, RamfExpert *out, u32 max, u32 *found);
int RAMF_ExpertRemove(RamfStore *s, u64 id);
/* Knowledge graph access supplied by genesis.exe, so the store links without it. */
typedef struct { void *ctx; int (*save)(void *, const wchar_t *); int (*load)(void *, const wchar_t *); int (*compact)(void *); } GvGraph;
int gv3_ramf(const wchar_t *path, const char *cmd, const GvGraph *graph, GvReg *reg);
int gv3_ramf_close(void);

int gv3_engine(const wchar_t *script, GvReg *reg);
int gv3_session(const wchar_t *journal, const wchar_t *script, GvReg *reg);

/* Decision engine for bounded autonomy hosted by src/agentic (gv3_decide.c). */
int gv3_decide(const char *request, char *reply, u32 cap);
/* Bounded native language engine (gv3_lang.c). */
int gv3_lang(const wchar_t *store, const char *request, char *reply, u32 cap);
/* Canonical thinking ceilings shared by Genesis reasoning interfaces. */
u32 gv3_think_hops(u32 level);
u32 gv3_think_alts(u32 level);
u32 gv3_think_verify(u32 level);
u32 gv3_think_steps(u32 level);
const char *gv3_think_name(u32 level);
/* Native JPEG/PNG decode and PCM speech (gv3_media.c). */
int gv3_image_decode(const u8 *in, u32 n, u8 *rgb, u32 rgbcap, u32 *w, u32 *h);
int gv3_png_encode(const u8 *rgb, u32 w, u32 h, u8 *out, u32 cap, u32 *n);
int gv3_wav_measure(const u8 *in, u32 n, u32 feat[8]);
int gv3_wav_speak(const char *text, u8 *out, u32 cap, u32 *n);
u32 gv3_overlap_bytes(const void *a, const void *b, u64 n);
u32 gv3_crc32_masm(const void *p, u64 n);
void gv3_copy_bytes(void *d, const void *s, u64 n);
void gv3_zero_bytes(void *d, u64 n);
u32 gv3_len_cstr(const char *s);
int gv3_eq_cstr(const char *a, const char *b);
int gv3_ieq_cstr(const char *a, const char *b);
int gv3_starts_cstr(const char *s, const char *p);
int gv3_isspace_ch(int c);
int gv3_isid0_ch(int c);
int gv3_isid_ch(int c);
int gv3_u64_cstr(const char *s, u64 *out);
u64 gv3_gcd_u64(u64 a, u64 b);
u64 gv3_isqrt_u64(u64 n);
u32 gv3_popcnt_u64(u64 n);
i64 gv3_abs_i64(i64 n);
i64 gv3_min_i64(i64 a, i64 b);
i64 gv3_max_i64(i64 a, i64 b);
i64 gv3_sign_i64(i64 n);
i64 gv3_clamp_i64(i64 x, i64 lo, i64 hi);
u64 gv3_lcm_u64(u64 a, u64 b);
u32 gv3_digits_u64(u64 n);
u64 gv3_bitrev_u64(u64 n);
/* Shared reasoning, knowledge, reliability and session engine (gv3_mind.c). */
int gv3_mind(const wchar_t *root, const char *request, char *reply, u32 cap);
int gv3_qty_learn_sentence(const char *sent);
u32 gv3_qty_learn_text(const char *text);
int gv3_qty_query(const char *q, char *out, u32 cap);
int gv3_qty_bind_mind(const wchar_t *root);
int gv3_qty_save_mind(void);
int gv3_know_learn_sentence(const char *sent);
u32 gv3_know_learn_text(const char *text);
int gv3_know_query(const char *q, char *out, u32 cap);
int gv3_know_bind_mind(const wchar_t *root);
int gv3_know_save_mind(void);
int gv3_plan_learn_sentence(const char *sent);
u32 gv3_plan_learn_text(const char *text);
int gv3_plan_query(const char *q, char *out, u32 cap);
int gv3_plan_bind_mind(const wchar_t *root);
int gv3_plan_save_mind(void);
int gv3_plan_load_mind(void);
/* Extended bounded operations for GP21-GP120 (gv3_mindx.c). */
int gv3_mindx(const wchar_t *root, const char *request, char *reply, u32 cap);
int gv3_mindx_known(const char *head);
int gv3_mindx_run(const char *head, const char *args, char *reply, u32 cap, int *dirty);
#endif
