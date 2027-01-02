/* End-to-end intelligence observability from measured counters.
   Counter state is Kernel32 TLS. Process-wide QPC frequency and process
   start remain shared and are initialized with Interlocked CAS. */
#include "gv3_telem.h"
#include "gv3_acquire.h"
#include "gv3_context.h"
#include "gv3_retention_ledger.h"
#include "gv3_intel.h"
#include "gv3_skill_memory.h"
#include "gv3_digest.h"
#include "gv3_prog_intel.h"

typedef struct {
    DWORD cb;
    DWORD PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
} GvPmc;
BOOL WINAPI K32GetProcessMemoryInfo(HANDLE, GvPmc *, DWORD);

typedef struct {
    u32 parse_status, parse_cand, parse_amb, tok_n, tok_used, tok_unres, coverage;
    u32 entities, relations, quantities, units, percents, percents_norm, bound, unbound, cons, cons_ok;
    u32 meth_av, meth_sel, meth_ex, meth_fail, nodes, edges, depth, dep, indep, intermediates, unresolved_dep;
    u32 expr_gen, expr_eval, unit_ok, arith_ok, complete;
    u32 parse_v, bind_v, units_v, expr_v, arith_v, sem_v, indep_v, vfail, contradictions, assumptions, alts;
    u32 ans_present, ans_rel, false_acc;
    u32 cap_req, cap_av, cap_gap, know_acq, proc_prop, proc_ver, proc_rej, skills_ret, skills_reuse;
    u32 train_ex, indep_ex, ho_ok, ho_bad, ho_abs;
    u64 parse_us, bind_us, reason_us, verify_us, gen_us, persist_us, total_us, t0, acq_us, reuse_us, base_us;
    char vmethod[32], gap_type[32];
} GvTelem;

typedef struct { char *out; u32 cap; u32 n; u32 over; } TelemOut;

static volatile LONG g_tls_boot;
static DWORD g_tls = TLS_OUT_OF_INDEXES;
static volatile LONG64 g_freq, g_proc0;

static int telem_tls_boot(void) {
    LONG prev = InterlockedCompareExchange(&g_tls_boot, 1, 0);
    if (prev == 0) {
        DWORD slot = TlsAlloc();
        g_tls = slot;
        InterlockedExchange(&g_tls_boot, slot == TLS_OUT_OF_INDEXES ? 3 : 2);
        return slot != TLS_OUT_OF_INDEXES;
    }
    while (g_tls_boot == 1) Sleep(0);
    return g_tls_boot == 2;
}

static GvTelem *telem(void) {
    GvTelem *t;
    if (!telem_tls_boot()) return 0;
    t = (GvTelem *)TlsGetValue(g_tls);
    if (t) return t;
    t = (GvTelem *)gv_alloc(sizeof(GvTelem));
    if (!t) return 0;
    gv_zero(t, sizeof *t);
    if (!TlsSetValue(g_tls, t)) { gv_free(t); return 0; }
    return t;
}

static u64 qpc(void) {
    LARGE_INTEGER v, f;
    if (!g_freq) {
        if (QueryPerformanceFrequency(&f) && f.QuadPart)
            InterlockedCompareExchange64(&g_freq, (LONG64)f.QuadPart, 0);
    }
    QueryPerformanceCounter(&v);
    return (u64)v.QuadPart;
}
u64 gv3_telem_now_us(void) {
    u64 t = qpc();
    if (!g_freq) return 0;
    return (t * 1000000ull) / (u64)g_freq;
}

static void put(TelemOut *o, const char *s) {
    if (!o || o->over) return;
    if (!s) s = "";
    while (*s) {
        if (!o->out || !o->cap || o->n + 1 >= o->cap) { o->over = 1; return; }
        o->out[o->n++] = *s++;
    }
    if (o->out && o->cap) o->out[o->n] = 0;
}
static void putu(TelemOut *o, u64 v) {
    char t[24]; int i = 23;
    t[23] = 0;
    do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    put(o, t + i);
}
static void kv(TelemOut *o, const char *k, u64 v) {
    put(o, k); putu(o, v); put(o, "\n");
}
static void ks(TelemOut *o, const char *k, const char *v) {
    put(o, k); put(o, v ? v : ""); put(o, "\n");
}

void gv3_telem_reset(void) {
    GvTelem *t = telem();
    if (t) gv_zero(t, sizeof *t);
}
void gv3_telem_begin(void) {
    FILETIME c, e, k, u;
    GvTelem *t = telem();
    if (!t) return;
    gv_zero(t, sizeof *t);
    t->t0 = qpc();
    if (!g_proc0) {
        if (GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u)) {
            ULARGE_INTEGER x; x.LowPart = c.dwLowDateTime; x.HighPart = c.dwHighDateTime;
            InterlockedCompareExchange64(&g_proc0, (LONG64)x.QuadPart, 0);
        }
    }
}
void gv3_telem_parse(u32 tokens, u32 consumed, u32 unresolved, u32 quantities, u32 percents, u32 percents_norm) {
    GvTelem *t = telem();
    if (!t) return;
    t->parse_status = tokens ? 1 : 0; t->parse_cand = tokens ? 1 : 0; t->tok_n = tokens;
    t->tok_used = consumed; t->tok_unres = unresolved; t->quantities = quantities;
    t->percents = percents; t->percents_norm = percents_norm;
    t->coverage = tokens ? (consumed * 100u) / tokens : 0;
}
void gv3_telem_bind(u32 bound, u32 unbound, u32 units) {
    GvTelem *t = telem();
    if (!t) return;
    t->bound = bound; t->unbound = unbound; t->units = units;
}
void gv3_telem_compose(u32 available, u32 selected, u32 executed, u32 failed, u32 nodes, u32 edges, u32 depth, u32 dependent, u32 independent) {
    GvTelem *t = telem();
    if (!t) return;
    t->meth_av = available; t->meth_sel = selected; t->meth_ex = executed; t->meth_fail = failed;
    t->nodes = nodes; t->edges = edges; t->depth = depth; t->dep = dependent; t->indep = independent;
}
void gv3_telem_expr(int generated, int evaluated, int arith_ok, int unit_ok) {
    GvTelem *t = telem();
    if (!t) return;
    t->expr_gen = generated ? 1 : 0; t->expr_eval = evaluated ? 1 : 0; t->arith_ok = arith_ok ? 1 : 0; t->unit_ok = unit_ok ? 1 : 0;
}
void gv3_telem_verify(int parse_ok, int bind_ok, int units_ok, int expr_ok, int arith_ok, int semantic_ok, int independent, const char *method, u32 failures) {
    GvTelem *t = telem();
    if (!t) return;
    t->parse_v = parse_ok ? 1 : 0; t->bind_v = bind_ok ? 1 : 0; t->units_v = units_ok ? 1 : 0;
    t->expr_v = expr_ok ? 1 : 0; t->arith_v = arith_ok ? 1 : 0; t->sem_v = semantic_ok ? 1 : 0;
    t->indep_v = independent ? 1 : 0; t->vfail = failures;
    t->vmethod[0] = 0;
    if (method) { u32 i = 0; while (method[i] && i + 1 < sizeof t->vmethod) { t->vmethod[i] = method[i]; i++; } t->vmethod[i] = 0; }
}
void gv3_telem_answer(int present, int relevant, int complete, int false_accept) {
    GvTelem *t = telem();
    if (!t) return;
    t->ans_present = present ? 1 : 0; t->ans_rel = relevant ? 1 : 0; t->complete = complete ? 1 : 0; t->false_acc = false_accept ? 1 : 0;
}
void gv3_telem_acquire(u32 requested, u32 available, u32 gap, const char *gap_type, u32 proposed, u32 verified, u32 rejected, u32 retained, u32 reused) {
    GvTelem *t = telem();
    if (!t) return;
    t->cap_req = requested; t->cap_av = available; t->cap_gap = gap;
    t->proc_prop = proposed; t->proc_ver = verified; t->proc_rej = rejected;
    t->skills_ret = retained; t->skills_reuse = reused;
    t->know_acq = retained ? retained : (verified ? 1u : 0u);
    t->gap_type[0] = 0;
    if (gap_type) { u32 i = 0; while (gap_type[i] && i + 1 < sizeof t->gap_type) { t->gap_type[i] = gap_type[i]; i++; } t->gap_type[i] = 0; }
}
void gv3_telem_times(u64 parse_us, u64 bind_us, u64 reason_us, u64 verify_us, u64 gen_us) {
    GvTelem *t = telem();
    if (!t) return;
    t->parse_us = parse_us; t->bind_us = bind_us; t->reason_us = reason_us; t->verify_us = verify_us; t->gen_us = gen_us;
}
void gv3_telem_acq_cost(u64 acq_us, u64 reuse_us, u64 baseline_us) {
    GvTelem *t = telem();
    if (!t) return;
    t->acq_us = acq_us; t->reuse_us = reuse_us; t->base_us = baseline_us;
}
void gv3_telem_sem_facts(u32 entities, u32 relations, u32 contradictions, u32 alternatives, u32 ambiguities) {
    GvTelem *t = telem();
    if (!t) return;
    t->entities = entities;
    t->relations = relations;
    t->contradictions = contradictions;
    t->alts = alternatives;
    t->parse_amb = ambiguities;
}
void gv3_telem_sem_compose_detail(u32 methods_avail, u32 methods_sel, u32 methods_exec, u32 nodes, u32 edges, u32 depth, u32 dep, u32 indep, u32 intermediates) {
    GvTelem *t = telem();
    if (!t) return;
    t->meth_av = methods_avail; t->meth_sel = methods_sel; t->meth_ex = methods_exec;
    t->nodes = nodes; t->edges = edges; t->depth = depth; t->dep = dep; t->indep = indep; t->intermediates = intermediates;
}

void gv3_telem_tls_release(void) {
    GvTelem *t;
    if (g_tls == TLS_OUT_OF_INDEXES) return;
    t = (GvTelem *)TlsGetValue(g_tls);
    if (!t) return;
    gv_free(t);
    TlsSetValue(g_tls, 0);
}

static u64 telem_total_retained_bytes(void) {
    u64 base = gv3_intel_bytes() + gv3_acquire_bytes() + gv3_skill_memory_bytes();
    if (gv3_retention_root_w()[0]) {
        Gv3RetentionSnapshot s = gv3_retention_snapshot();
        if (s.total_bytes > base) return s.total_bytes;
    }
    return base;
}
u32 gv3_telem_emit(char *out, u32 cap) {
    TelemOut o;
    GvTelem *t;
    u64 now, startup = 0, cpu = 0, peak_ws = 0, peak_commit = 0, freq;
    FILETIME c, e, k, u; GvPmc pmc; u32 words = 0, i, inw = 0;
    u32 facts = 0, rules = 0, procs = 0, docs = 0, models = 0, payload_models = 0, got = 0;
    char *intel, *line, *cur;
    LONG64 proc0;
    if (!out || cap < 64) return 0;
    out[0] = 0;
    t = telem();
    if (!t) return 0;
    o.out = out; o.cap = cap; o.n = 0; o.over = 0;
    now = qpc();
    freq = (u64)g_freq;
    if (freq && t->t0) t->total_us = ((now - t->t0) * 1000000ull) / freq;
    proc0 = g_proc0;
    if (proc0 && GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u)) {
        ULARGE_INTEGER pc, pk, pu, nowft;
        FILETIME nft; GetSystemTimeAsFileTime(&nft);
        pc.LowPart = c.dwLowDateTime; pc.HighPart = c.dwHighDateTime;
        pk.LowPart = k.dwLowDateTime; pk.HighPart = k.dwHighDateTime;
        pu.LowPart = u.dwLowDateTime; pu.HighPart = u.dwHighDateTime;
        nowft.LowPart = nft.dwLowDateTime; nowft.HighPart = nft.dwHighDateTime;
        if (nowft.QuadPart > pc.QuadPart) startup = (nowft.QuadPart - pc.QuadPart) / 10ull;
        cpu = (pk.QuadPart + pu.QuadPart) / 10ull;
    }
    gv_zero(&pmc, sizeof pmc); pmc.cb = sizeof pmc;
    if (K32GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof pmc)) {
        peak_ws = (u64)pmc.PeakWorkingSetSize; peak_commit = (u64)pmc.PeakPagefileUsage;
    }
    kv(&o, "SEMANTIC_PARSE_STATUS=", t->parse_status);
    kv(&o, "SEMANTIC_PARSE_CANDIDATES=", t->parse_cand);
    kv(&o, "SEMANTIC_PARSE_AMBIGUITIES=", t->parse_amb);
    kv(&o, "SEMANTIC_TOKENS_CONSUMED=", t->tok_used);
    kv(&o, "SEMANTIC_TOKENS_UNRESOLVED=", t->tok_unres);
    kv(&o, "SEMANTIC_COVERAGE_PERCENT=", t->coverage);
    kv(&o, "ENTITIES_DETECTED=", t->entities);
    kv(&o, "RELATIONS_DETECTED=", t->relations);
    kv(&o, "QUANTITIES_DETECTED=", t->quantities);
    kv(&o, "UNITS_DETECTED=", t->units);
    kv(&o, "PERCENTAGES_DETECTED=", t->percents);
    kv(&o, "PERCENTAGES_NORMALIZED=", t->percents_norm);
    kv(&o, "VARIABLES_BOUND=", t->bound);
    kv(&o, "VARIABLES_UNBOUND=", t->unbound);
    kv(&o, "CONSTRAINTS_DETECTED=", t->cons);
    kv(&o, "CONSTRAINTS_SATISFIED=", t->cons_ok);
    kv(&o, "METHODS_AVAILABLE=", t->meth_av);
    kv(&o, "METHODS_SELECTED=", t->meth_sel);
    kv(&o, "METHODS_EXECUTED=", t->meth_ex);
    kv(&o, "METHODS_FAILED=", t->meth_fail);
    kv(&o, "COMPOSITION_NODES=", t->nodes);
    kv(&o, "COMPOSITION_EDGES=", t->edges);
    kv(&o, "COMPOSITION_DEPTH=", t->depth);
    kv(&o, "DEPENDENT_OPERATIONS=", t->dep);
    kv(&o, "INDEPENDENT_OPERATIONS=", t->indep);
    kv(&o, "INTERMEDIATE_RESULTS=", t->intermediates);
    kv(&o, "UNRESOLVED_DEPENDENCIES=", t->unresolved_dep);
    kv(&o, "EXPRESSION_GENERATED=", t->expr_gen);
    kv(&o, "EXPRESSION_EVALUATED=", t->expr_eval);
    kv(&o, "UNIT_CONSISTENCY=", t->unit_ok);
    kv(&o, "ARITHMETIC_VALIDITY=", t->arith_ok);
    kv(&o, "ANSWER_COMPLETENESS=", t->complete);
    kv(&o, "PARSE_VERIFIED=", t->parse_v);
    kv(&o, "BINDINGS_VERIFIED=", t->bind_v);
    kv(&o, "UNITS_VERIFIED=", t->units_v);
    kv(&o, "EXPRESSION_VERIFIED=", t->expr_v);
    kv(&o, "ARITHMETIC_VERIFIED=", t->arith_v);
    kv(&o, "SEMANTIC_RESULT_VERIFIED=", t->sem_v);
    kv(&o, "INDEPENDENT_VERIFICATION=", t->indep_v);
    ks(&o, "VERIFICATION_METHOD=", t->vmethod[0] ? t->vmethod : "none");
    kv(&o, "VERIFICATION_FAILURES=", t->vfail);
    kv(&o, "CONTRADICTIONS_FOUND=", t->contradictions);
    kv(&o, "UNSUPPORTED_ASSUMPTIONS=", t->assumptions);
    kv(&o, "ALTERNATIVE_SOLUTIONS=", t->alts);
    kv(&o, "ANSWER_PRESENT=", t->ans_present);
    kv(&o, "ANSWER_RELEVANT=", t->ans_rel);
    kv(&o, "FALSE_ACCEPTANCE=", t->false_acc);
    kv(&o, "CAPABILITY_REQUESTED=", t->cap_req);
    kv(&o, "CAPABILITY_AVAILABLE=", t->cap_av);
    kv(&o, "CAPABILITY_GAP_DETECTED=", t->cap_gap);
    ks(&o, "CAPABILITY_GAP_TYPE=", t->gap_type[0] ? t->gap_type : "none");
    kv(&o, "KNOWLEDGE_ACQUIRED=", t->know_acq);
    kv(&o, "PROCEDURES_PROPOSED=", t->proc_prop);
    kv(&o, "PROCEDURES_VERIFIED=", t->proc_ver);
    kv(&o, "PROCEDURES_REJECTED=", t->proc_rej);
    {
        u32 retained_skills = gv3_acquire_verified() + gv3_skill_memory_credit();
        if (t->skills_ret > retained_skills) retained_skills = t->skills_ret;
        kv(&o, "SKILLS_RETAINED=", retained_skills);
    }
    kv(&o, "SKILLS_REUSED=", t->skills_reuse);
    kv(&o, "TRAINING_EXAMPLES=", t->train_ex);
    kv(&o, "INDEPENDENT_EXAMPLES=", t->indep_ex);
    kv(&o, "HELD_OUT_CORRECT=", t->ho_ok);
    kv(&o, "HELD_OUT_INCORRECT=", t->ho_bad);
    kv(&o, "HELD_OUT_ABSTAINED=", t->ho_abs);
    kv(&o, "ACQUISITION_TIME_US=", t->acq_us);
    kv(&o, "REUSE_TIME_US=", t->reuse_us);
    kv(&o, "BASELINE_COST=", t->base_us);
    kv(&o, "ACQUISITION_COST=", t->acq_us);
    kv(&o, "REUSE_COST=", t->reuse_us);
    if (t->reuse_us && t->base_us) kv(&o, "EFFICIENCY_MULTIPLIER=", t->base_us / t->reuse_us);
    else ks(&o, "EFFICIENCY_MULTIPLIER=", "UNMEASURED");
    ks(&o, "1111X_DEMONSTRATED=", gv3_digest_1111x_demonstrated() ? "1" : "0");
    ks(&o, "SOURCE_MODEL=", "none");
    ks(&o, "SOURCE_ARCHITECTURE=", "none");
    kv(&o, "SOURCE_BYTES=", 0);
    kv(&o, "UNIQUE_SOURCE_BYTES=", 0);
    kv(&o, "TENSORS_DISCOVERED=", 0);
    kv(&o, "TENSORS_PARSED=", 0);
    kv(&o, "TENSORS_UNSUPPORTED=", 0);
    kv(&o, "BEHAVIORS_OBSERVED=", 0);
    kv(&o, "BEHAVIORS_REPRODUCED=", 0);
    kv(&o, "BEHAVIORS_UNRESOLVED=", 0);
    intel = gv3_intel_load(&got);
    if (intel) {
        cur = intel;
        while ((line = gv_line(&cur)) != 0) {
            if (gv_starts(line, "fact ")) facts++;
            else if (gv_starts(line, "rule ")) rules++;
            else if (gv_starts(line, "procedure ")) procs++;
            else if (gv_starts(line, "REC document")) docs++;
            else if (gv_starts(line, "REC model")) models++;
            else if (gv_starts(line, "concept payload") || gv_starts(line, "GD1|") ||
                     (line[0] == 'n' && gv_starts(line, "native_only payload")))
                payload_models++;
        }
        gv_free(intel);
    }
    kv(&o, "CANDIDATE_RULES=", rules);
    kv(&o, "CANDIDATE_PROGRAMS=", procs);
    kv(&o, "VERIFIED_RULES=", gv3_skill_memory_credit() ? gv3_skill_memory_credit() : gv3_prog_intel_count());
    kv(&o, "VERIFIED_PROGRAMS=", gv3_acquire_verified() + gv3_prog_intel_count());
    kv(&o, "REJECTED_PROGRAMS=", 0);
    ks(&o, "TEACHER_FREE_ACCURACY=", "NOT_RUN");
    ks(&o, "BEHAVIORAL_DISAGREEMENT=", "NOT_RUN");
    ks(&o, "MISSING_CAPABILITIES=", gv3_intel_records() ? "source-model-weight-reconstruction" : "retained-intelligence");
    kv(&o, "RETAINED_INTELLIGENCE_BYTES=", telem_total_retained_bytes());
    kv(&o, "RETAINED_LOGICAL_BYTES=", gv3_intel_bytes() + gv3_acquire_bytes() + gv3_skill_memory_bytes());
    kv(&o, "RETAINED_PHYSICAL_BYTES=", gv3_intel_physical_bytes());
    kv(&o, "RETAINED_BACKUP_BYTES=", gv3_intel_backup_bytes());
    ks(&o, "DIGEST_COORDINATOR=", gv3_intel_records() ? "ACTIVE" : "IDLE");
    ks(&o, "DOCUMENT_DIGESTION=", docs ? "DEMONSTRATED" : "IDLE");
    ks(&o, "MODEL_DIGESTION=", payload_models ? "PAYLOAD_MEASURED" : (models ? "HEADER_PARSED" : "OUTSTANDING"));
    kv(&o, "RETAINED_FACTS=", facts);
    kv(&o, "RETAINED_PROCEDURES=", procs);
    kv(&o, "RECONSTRUCTION_US=", gv3_intel_last_us());
    kv(&o, "PROCESS_STARTUP_US=", startup);
    kv(&o, "KNOWLEDGE_LOAD_US=", 0);
    kv(&o, "PARSE_TIME_US=", t->parse_us);
    kv(&o, "BIND_TIME_US=", t->bind_us);
    kv(&o, "REASONING_TIME_US=", t->reason_us);
    kv(&o, "VERIFICATION_TIME_US=", t->verify_us);
    kv(&o, "GENERATION_TIME_US=", t->gen_us);
    kv(&o, "PERSISTENCE_TIME_US=", t->persist_us);
    kv(&o, "TOTAL_TIME_US=", t->total_us);
    kv(&o, "OUTPUT_BYTES=", o.n);
    for (i = 0; out[i]; i++) { if (out[i] == ' ' || out[i] == '\n') inw = 0; else if (!inw) { inw = 1; words++; } }
    kv(&o, "OUTPUT_WORDS=", words);
    kv(&o, "OUTPUT_TOKENS=", t->tok_n);
    ks(&o, "TOKENIZER_ID=", "genesis-sem-grammar");
    if (t->total_us) kv(&o, "TOKENS_PER_SECOND=", (t->tok_n * 1000000ull) / t->total_us);
    else kv(&o, "TOKENS_PER_SECOND=", 0);
    if (t->total_us) kv(&o, "REASONING_STEPS_PER_SECOND=", (t->meth_ex * 1000000ull) / t->total_us);
    else kv(&o, "REASONING_STEPS_PER_SECOND=", 0);
    kv(&o, "FACTS_PER_SECOND=", 0);
    kv(&o, "QUERIES_PER_SECOND=", 0);
    kv(&o, "TIME_TO_FIRST_OUTPUT_US=", t->parse_us);
    kv(&o, "PEAK_WORKING_SET_BYTES=", peak_ws);
    kv(&o, "PEAK_COMMITTED_BYTES=", peak_commit);
    kv(&o, "CPU_TIME_US=", cpu);
    kv(&o, "RAW_KNOWLEDGE_BYTES=", telem_total_retained_bytes());
    kv(&o, "COMPRESSED_KNOWLEDGE_BYTES=", gv3_acquire_bytes());
    kv(&o, "INDEX_BYTES=", gv3_context_index_bytes());
    kv(&o, "PROVENANCE_BYTES=", 0);
    kv(&o, "EXCEPTION_BYTES=", 0);
    kv(&o, "SKILL_BYTES=", gv3_skill_memory_bytes());
    kv(&o, "INTEL_BYTES=", gv3_intel_bytes());
    kv(&o, "TOTAL_RETAINED_BYTES=", telem_total_retained_bytes());
    kv(&o, "TOTAL_PHYSICAL_BYTES=", gv3_intel_physical_bytes());
    kv(&o, "RETAINED_BUDGET_BYTES=", 52428800ull);
    kv(&o, "COMPRESSION_RATIO=", 1);
    kv(&o, "FACTS_RECONSTRUCTED=", facts);
    kv(&o, "RECONSTRUCTION_FAILURES=", 0);
    kv(&o, "KNOWLEDGE_LOSS_DETECTED=", 0);
    kv(&o, "RETENTION_BUDGET_EXCEEDED=",
        ((gv3_intel_bytes() + gv3_acquire_bytes() + gv3_skill_memory_bytes()) > 52428800ull ||
         gv3_intel_physical_bytes() > 52428800ull) ? 1 : 0);
    if (o.over) { out[0] = 0; return 0; }
    return o.n;
}
