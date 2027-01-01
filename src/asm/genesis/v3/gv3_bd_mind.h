/* Mind-callable retrieve -> reason -> compose -> answer -> verify adapter.
   Kernel32 only, no CRT. Parent wires CMake and gv3_mind after independent
   receipt verification. Isolated PASS is not Mind completion.

   Missing knowledge abstains. Unverified answers are not accepted.
   Other BD modules are invoked only when this adapter is explicitly bound
   to a live implementation. Unbound BD01-BD10 stay NOT_WIRED.

   Teachers are optional and acquisition-only. Inference never calls a
   teacher, Ollama, or cloud fallback. gv3_bd_mind_ollama_used remains 0.
   Isolated teacher-sequence PASS is not product-path teacher independence.
*/
#ifndef GV3_BD_MIND_H
#define GV3_BD_MIND_H
#include "gv3.h"

enum {
    BD11_OK = 1,
    BD11_ABSTAIN = 0,
    BD11_INVALID = -1,
    BD11_CAPACITY = -2,
    BD11_MISSING = -3,
    BD11_UNVERIFIED = -4,
    BD11_CONFLICT = -5,
    BD11_NOT_WIRED = -6
};

enum {
    BD11_KEY = 48,
    BD11_VAL = 96,
    BD11_SRC = 48,
    BD11_Q = 384,
    BD11_ANS = 192,
    BD11_TRACE = 768,
    BD11_WHY = 128,
    BD11_FACT_N = 64,
    BD11_RULE_N = 16,
    BD11_TOK_N = 24,
    BD11_TOK_LEN = 32,
    BD11_DEP_N = 10
};

typedef struct {
    char s[BD11_KEY];
    char r[BD11_KEY];
    char o[BD11_VAL];
    char src[BD11_SRC];
    u32 conf;
    u32 live;
} Bd11Fact;

typedef struct {
    char s[BD11_KEY];
    char r[BD11_KEY];
    char o[BD11_VAL];
    char via[BD11_KEY];
    u32 hops;
    u32 support;
} Bd11Conclusion;

typedef struct {
    int retrieve_rc;
    int reason_rc;
    int compose_rc;
    int verify_rc;
    int accepted;
    char retrieved[BD11_TRACE];
    char reasoned[BD11_ANS];
    char composed[BD11_ANS];
    char answer[BD11_ANS];
    char why[BD11_WHY];
} Bd11Trace;

/* Optional parent/sibling binds. Null means unbound, never a silent stand-in. */
typedef u32 (*Bd11MindNfactFn)(void);
typedef int (*Bd11MindFactFn)(u32 i, char *s, u32 scap, char *r, u32 rcap,
                              char *o, u32 ocap, char *src, u32 srccap, u32 *conf);
typedef const char *(*Bd11MindFindFn)(const char *s, const char *r);
typedef int (*Bd11RetrieveFn)(const char *query, char *out, u32 cap);
typedef int (*Bd11KnowledgeAskFn)(const char *question, char *answer, u32 cap);
typedef int (*Bd11TeacherFn)(const char *prompt, char *s, u32 scap, char *r,
                             u32 rcap, char *o, u32 ocap);

int gv3_bd_mind_init(void);
int gv3_bd_mind_reset(void);
int gv3_bd_mind_ingest(const char *s, const char *r, const char *o,
                       const char *src, u32 conf);
int gv3_bd_mind_ingest_rule(const char *a, const char *b, const char *c);
u32 gv3_bd_mind_nfact(void);
int gv3_bd_mind_fact(u32 i, Bd11Fact *out);

int gv3_bd_mind_bind_mind(Bd11MindNfactFn nfact, Bd11MindFactFn fact,
                          Bd11MindFindFn find);
int gv3_bd_mind_bind_retrieve(Bd11RetrieveFn retrieve);
int gv3_bd_mind_bind_knowledge(Bd11KnowledgeAskFn ask);
int gv3_bd_mind_bind_teacher(Bd11TeacherFn teacher);
int gv3_bd_mind_unbind(void);
int gv3_bd_mind_acquire_begin(void);
int gv3_bd_mind_acquire_from_teacher(const char *prompt);
int gv3_bd_mind_acquire_end(void);
int gv3_bd_mind_teachers_disable(void);
int gv3_bd_mind_teachers_available(void);
u32 gv3_bd_mind_teacher_calls(void);
u32 gv3_bd_mind_teacher_calls_during_inference(void);
int gv3_bd_mind_save(const char *path);
int gv3_bd_mind_load(const char *path);
int gv3_bd_mind_restart(const char *path);

int gv3_bd_mind_retrieve(const char *query, char *out, u32 cap);
int gv3_bd_mind_reason(const char *query, const char *retrieved,
                       Bd11Conclusion *out);
int gv3_bd_mind_compose(const char *query, const Bd11Conclusion *reasoned,
                        char *answer, u32 cap);
int gv3_bd_mind_verify(const char *query, const char *answer);
int gv3_bd_mind_run(const char *query, Bd11Trace *tr);
int gv3_bd_mind_ask(const char *query, char *answer, u32 cap);

int gv3_bd_mind_wired(void);
int gv3_bd_mind_ollama_used(void);
int gv3_bd_mind_cloud_used(void);
u32 gv3_bd_mind_dep_report(char *out, u32 cap);
int gv3_bd_mind_header_present(u32 bd_id);

#endif
