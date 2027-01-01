/* Observe, classify, propose, independently verify and retain corrections.
   Pending candidate state is owned by a named session so overlapping
   corrections cannot clobber each other. Kernel32 only. */
#include "gv3_correct.h"
#include "gv3_sem.h"

#define COR_NAME 96
#define COR_PEND 96

typedef struct {
    char name[COR_NAME];
    char pending[COR_PEND];
    u32 pending_on;
    u32 live;
    CRITICAL_SECTION cs;
} CorSess;

static CorSess g_tab[GV3_CORRECT_SESS_MAX];
static CRITICAL_SECTION g_map;
static volatile LONG g_boot;
static DWORD g_tls = TLS_OUT_OF_INDEXES;

static void put(char *out, u32 cap, u32 *n, const char *s) {
    while (s && *s && *n + 1 < cap) out[(*n)++] = *s++;
    if (out && cap) out[*n] = 0;
}

static void copy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}

static int same(const char *a, const char *b) {
    u32 i = 0;
    if (!a || !b) return 0;
    while (a[i] && b[i] && a[i] == b[i]) i++;
    return !a[i] && !b[i];
}

static void whyset(char *why, u32 cap, const char *s) {
    u32 i = 0;
    if (!why || !cap) return;
    while (s && s[i] && i + 1 < cap) { why[i] = s[i]; i++; }
    why[i] = 0;
}

static int name_ok(const char *session) {
    u32 i = 0;
    if (!session || !session[0]) return 0;
    while (session[i]) {
        unsigned char c = (unsigned char)session[i];
        if (c < 33 || c > 126) return 0;
        i++;
        if (i >= COR_NAME) return 0;
    }
    return 1;
}

static int cor_boot(void) {
    LONG prev;
    u32 i;
    prev = InterlockedCompareExchange(&g_boot, 1, 0);
    if (prev == 0) {
        InitializeCriticalSection(&g_map);
        g_tls = TlsAlloc();
        for (i = 0; i < GV3_CORRECT_SESS_MAX; i++) {
            g_tab[i].name[0] = 0;
            g_tab[i].pending[0] = 0;
            g_tab[i].pending_on = 0;
            g_tab[i].live = 0;
            InitializeCriticalSection(&g_tab[i].cs);
        }
        InterlockedExchange(&g_boot, 2);
    } else {
        while (InterlockedCompareExchange(&g_boot, 2, 2) != 2) SwitchToThread();
    }
    return g_tls != TLS_OUT_OF_INDEXES;
}

static CorSess *tls_cur(void) {
    if (!cor_boot()) return 0;
    return (CorSess *)TlsGetValue(g_tls);
}

static CorSess *find_live_locked(const char *session) {
    u32 i;
    if (!name_ok(session)) return 0;
    for (i = 0; i < GV3_CORRECT_SESS_MAX; i++)
        if (g_tab[i].live && same(g_tab[i].name, session)) return &g_tab[i];
    return 0;
}

static CorSess *lookup_live(const char *session) {
    CorSess *s;
    if (!name_ok(session) || !cor_boot()) return 0;
    EnterCriticalSection(&g_map);
    s = find_live_locked(session);
    LeaveCriticalSection(&g_map);
    return s;
}

static CorSess *open_slot(const char *session) {
    CorSess *s;
    u32 i;
    if (!name_ok(session) || !cor_boot()) return 0;
    EnterCriticalSection(&g_map);
    s = find_live_locked(session);
    if (s) { LeaveCriticalSection(&g_map); return s; }
    for (i = 0; i < GV3_CORRECT_SESS_MAX; i++) {
        if (!g_tab[i].live) {
            s = &g_tab[i];
            copy(s->name, COR_NAME, session);
            s->pending[0] = 0;
            s->pending_on = 0;
            s->live = 1;
            LeaveCriticalSection(&g_map);
            return s;
        }
    }
    LeaveCriticalSection(&g_map);
    return 0;
}

static void clear_pending(CorSess *s) {
    if (!s) return;
    s->pending_on = 0;
    s->pending[0] = 0;
}

static void store_pending(CorSess *s, const char *rule) {
    u32 i = 0;
    if (!s) return;
    while (rule && rule[i] && i + 1 < COR_PEND) { s->pending[i] = rule[i]; i++; }
    s->pending[i] = 0;
    s->pending_on = s->pending[0] ? 1u : 0u;
}

int gv3_correct_session_open(const char *session) {
    return open_slot(session) ? 1 : 0;
}

int gv3_correct_session_bind(const char *session) {
    CorSess *s = open_slot(session);
    if (!s) return 0;
    return TlsSetValue(g_tls, s) ? 1 : 0;
}

int gv3_correct_session_close(const char *session) {
    CorSess *s, *cur;
    if (!name_ok(session) || !cor_boot()) return 0;
    EnterCriticalSection(&g_map);
    s = find_live_locked(session);
    if (!s) { LeaveCriticalSection(&g_map); return 0; }
    EnterCriticalSection(&s->cs);
    clear_pending(s);
    s->name[0] = 0;
    s->live = 0;
    LeaveCriticalSection(&s->cs);
    cur = (CorSess *)TlsGetValue(g_tls);
    if (cur == s) TlsSetValue(g_tls, 0);
    LeaveCriticalSection(&g_map);
    return 1;
}

void gv3_correct_session_unbind(void) {
    if (cor_boot()) TlsSetValue(g_tls, 0);
}

const char *gv3_correct_session(void) {
    CorSess *s = tls_cur();
    return (s && s->live) ? s->name : "";
}

u32 gv3_correct_pending_session(const char *session, char *out, u32 cap) {
    CorSess *s;
    u32 on = 0;
    if (out && cap) out[0] = 0;
    if (!cor_boot()) return 0;
    s = lookup_live(session);
    if (!s) return 0;
    EnterCriticalSection(&s->cs);
    if (s->live && same(s->name, session) && s->pending_on) {
        if (out && cap) copy(out, cap, s->pending);
        on = 1;
    }
    LeaveCriticalSection(&s->cs);
    return on;
}

u32 gv3_correct_pending(char *out, u32 cap) {
    CorSess *s = tls_cur();
    if (!s || !s->live) { if (out && cap) out[0] = 0; return 0; }
    return gv3_correct_pending_session(s->name, out, cap);
}

static int observe_on(CorSess *s, const char *expect, const char *question, i64 expected, char *out, u32 cap) {
    i64 observed = 0;
    char trace[SEM_TRACE], cls[40], op[40], rule[80], cmp[96];
    u32 n = 0;
    int solved;
    if (!out || cap < 32) return 0;
    out[0] = 0;
    if (!s || !s->live) {
        put(out, cap, &n, "CORRECTION=NO_SESSION\n");
        return 0;
    }
    EnterCriticalSection(&s->cs);
    if (!s->live || (expect && !same(s->name, expect))) {
        LeaveCriticalSection(&s->cs);
        put(out, cap, &n, "CORRECTION=NO_SESSION\n");
        return 0;
    }
    clear_pending(s);
    solved = gv3_compose_question(question, &observed, trace, sizeof trace) == SEM_OK;
    if (!solved) observed = 0;
    gv3_trace_compare(expected, observed, cmp, sizeof cmp);
    gv3_error_classify(expected, observed, question, cls, sizeof cls);
    gv3_credit_localize(cls, question, op, sizeof op);
    put(out, cap, &n, cmp);
    put(out, cap, &n, "FAILURE_CLASS="); put(out, cap, &n, cls); put(out, cap, &n, "\n");
    put(out, cap, &n, "LOCALIZED_OP="); put(out, cap, &n, op); put(out, cap, &n, "\n");
    if (expected == observed && solved) {
        put(out, cap, &n, "CORRECTION=NOT_REQUIRED\n");
        LeaveCriticalSection(&s->cs);
        return 1;
    }
    if (!gv3_rule_propose(cls, rule, sizeof rule)) {
        put(out, cap, &n, "CORRECTION=ABSTAIN\n");
        LeaveCriticalSection(&s->cs);
        return 0;
    }
    store_pending(s, rule);
    put(out, cap, &n, "CANDIDATE_RULE="); put(out, cap, &n, rule); put(out, cap, &n, "\n");
    put(out, cap, &n, "CORRECTION=PROPOSED\nINDEPENDENT_VERIFICATION=REQUIRED\n");
    LeaveCriticalSection(&s->cs);
    return 1;
}

static int verify_on(CorSess *s, const char *expect, const char *examples, char *why, u32 cap) {
    u32 ok = 0, bad = 0;
    char pending[COR_PEND];
    if (why && cap) why[0] = 0;
    if (!s || !s->live) {
        whyset(why, cap, "correction session is missing");
        return 0;
    }
    EnterCriticalSection(&s->cs);
    if (!s->live || (expect && !same(s->name, expect))) {
        LeaveCriticalSection(&s->cs);
        whyset(why, cap, "correction session is missing");
        return 0;
    }
    if (!s->pending_on) {
        LeaveCriticalSection(&s->cs);
        whyset(why, cap, "no candidate correction is pending");
        return 0;
    }
    copy(pending, COR_PEND, s->pending);
    if (!gv3_transfer_verify(pending, examples, &ok, &bad)) {
        whyset(why, cap, "independent transfer examples did not verify the correction");
        clear_pending(s);
        LeaveCriticalSection(&s->cs);
        return 0;
    }
    if (!gv3_skill_memory_retain(pending, "independent-transfer", why, cap)) {
        LeaveCriticalSection(&s->cs);
        return 0;
    }
    clear_pending(s);
    LeaveCriticalSection(&s->cs);
    return 1;
}

int gv3_correct_observe_session(const char *session, const char *question, i64 expected, char *out, u32 cap) {
    CorSess *s;
    u32 n = 0;
    if (!out || cap < 32) return 0;
    out[0] = 0;
    s = open_slot(session);
    if (!s) {
        put(out, cap, &n, "CORRECTION=NO_SESSION\n");
        return 0;
    }
    return observe_on(s, session, question, expected, out, cap);
}

int gv3_correct_verify_session(const char *session, const char *examples, char *why, u32 cap) {
    CorSess *s;
    if (why && cap) why[0] = 0;
    s = lookup_live(session);
    return verify_on(s, session, examples, why, cap);
}

int gv3_correct_observe(const char *question, i64 expected, char *out, u32 cap) {
    CorSess *s = tls_cur();
    return observe_on(s, s && s->live ? s->name : 0, question, expected, out, cap);
}

int gv3_correct_verify(const char *examples, char *why, u32 cap) {
    CorSess *s = tls_cur();
    return verify_on(s, s && s->live ? s->name : 0, examples, why, cap);
}
