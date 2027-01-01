/* In-process full Mind runner. Each worker owns one named session request.
   Overlap is recorded from actual gv3_mind intervals. Concurrent flag stays
   0 unless two sessions ran overlapped and isolation held. Kernel32 only. */
#include "gv3_parallel_mind.h"
#include "gv3_session_state.h"
#include "gv3_shared_intelligence.h"

#define GV3_PM_STACK 8388608

typedef struct {
    const wchar_t *root;
    const char *request;
    char *reply;
    u32 cap;
    int rc;
    u32 index;
} PmJob;

static u32 g_measured_concurrent;

static u64 now_us(void) {
    LARGE_INTEGER f, c;
    if (!QueryPerformanceFrequency(&f) || !QueryPerformanceCounter(&c) || !f.QuadPart) return 0;
    return (u64)((c.QuadPart * 1000000ll) / f.QuadPart);
}

static void copy_cap(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    while (s && s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}

static int starts_session(const char *req, char *name, u32 cap) {
    u32 i = 0, n = 0;
    if (!req || !name || cap < 2) return 0;
    name[0] = 0;
    while (req[i] == ' ' || req[i] == '\t') i++;
    if (!(req[i] == 's' && req[i + 1] == 'e' && req[i + 2] == 's' && req[i + 3] == 's'
        && req[i + 4] == 'i' && req[i + 5] == 'o' && req[i + 6] == 'n'
        && (req[i + 7] == ' ' || req[i + 7] == '\t'))) return 0;
    i += 8;
    while (req[i] == ' ' || req[i] == '\t') i++;
    while (req[i] && req[i] != ' ' && req[i] != '\t' && req[i] != '\n' && n + 1 < cap) name[n++] = req[i++];
    name[n] = 0;
    return n != 0;
}

static DWORD WINAPI pm_worker(LPVOID p) {
    PmJob *job = (PmJob *)p;
    job->rc = gv3_mind(job->root, job->request, job->reply, job->cap);
    gv3_ss_tls_release();
    return 0;
}

int gv3_parallel_mind(const wchar_t *root, const char *const *requests, u32 n, GvPmResult *out) {
    HANDLE th[GV3_PM_MAX];
    PmJob job[GV3_PM_MAX];
    u32 i, isolated = 1;
    u64 t0, t1;
    if (!root || !requests || !out || n < 1 || n > GV3_PM_MAX) return 0;
    gv_zero(out, sizeof *out);
    if (!gv3_ss_init() || !gv3_si_bind(root)) return 0;
    gv3_ss_clear_intervals();
    t0 = now_us();
    for (i = 0; i < n; i++) {
        gv_zero(&job[i], sizeof job[i]);
        job[i].root = root;
        job[i].request = requests[i];
        job[i].reply = out->reply[i];
        job[i].cap = GV3_PM_REPLY;
        job[i].index = i;
        job[i].rc = GV3_FAIL;
        if (!starts_session(requests[i], out->session[i], 32)) copy_cap(out->session[i], 32, "default");
        th[i] = CreateThread(0, GV3_PM_STACK, pm_worker, &job[i], 0, 0);
        if (!th[i]) {
            u32 j;
            for (j = 0; j < i; j++) { WaitForSingleObject(th[j], INFINITE); CloseHandle(th[j]); }
            return 0;
        }
    }
    WaitForMultipleObjects(n, th, 1, INFINITE);
    t1 = now_us();
    for (i = 0; i < n; i++) {
        CloseHandle(th[i]);
        out->rc[i] = job[i].rc;
        if (job[i].rc == 0) out->completed++; else out->failed++;
    }
    out->sessions = n;
    out->wall_us = t1 > t0 ? t1 - t0 : 0;
    out->overlap = gv3_ss_last_overlap();
    for (i = 0; i < n; i++) {
        u32 j;
        for (j = i + 1; j < n; j++) {
            if (out->session[i][0] && gv_eq(out->session[i], out->session[j])) isolated = 0;
        }
    }
    out->isolated = isolated;
    out->concurrent = (out->overlap && out->failed == 0 && n >= 2) ? 1 : 0;
    g_measured_concurrent = out->concurrent;
    return out->failed != n;
}

u32 gv3_mind_inprocess_concurrent(void) { return g_measured_concurrent; }

void gv3_mind_cancel_session(const char *name) {
    int slot;
    if (!gv3_ss_init()) return;
    slot = gv3_ss_find_name(name);
    if (slot >= 0) gv3_ss_cancel_slot((u32)slot);
}

u32 gv3_parallel_mind_report(const GvPmResult *r, char *out, u32 cap) {
    u32 n = 0, i;
    if (!r || !out || !cap) return 0;
    out[0] = 0;
    #define PUT(s) do { const char *_p = (s); while (*_p && n + 1 < cap) out[n++] = *_p++; out[n] = 0; } while (0)
    #define PUTU(v) do { char t[24]; int k = 24; u64 x = (v); t[--k] = 0; do { t[--k] = (char)('0' + (x % 10)); x /= 10; } while (x); PUT(t + k); } while (0)
    PUT("MIND_INPROCESS_SESSIONS "); PUTU(r->sessions); PUT("\n");
    PUT("MIND_INPROCESS_COMPLETED "); PUTU(r->completed); PUT("\n");
    PUT("MIND_INPROCESS_FAILED "); PUTU(r->failed); PUT("\n");
    PUT("MIND_INPROCESS_OVERLAP "); PUTU(r->overlap); PUT("\n");
    PUT("MIND_INPROCESS_ISOLATED "); PUTU(r->isolated); PUT("\n");
    PUT("MIND_INPROCESS_CONCURRENT "); PUTU(r->concurrent); PUT("\n");
    PUT("MIND_INPROCESS_WALL_US "); PUTU(r->wall_us); PUT("\n");
    PUT("MIND_HELPER_SERIALIZE "); PUTU(gv3_ss_helper_serialize()); PUT("\n");
    PUT("MIND_SHARED_GENERATION "); PUTU(gv3_si_generation()); PUT("\n");
    for (i = 0; i < r->sessions; i++) {
        PUT("worker "); PUTU(i); PUT(" session "); PUT(r->session[i]); PUT(" rc "); PUTU((u64)(r->rc[i] < 0 ? 0 : (u32)r->rc[i])); PUT("\n");
    }
    #undef PUT
    #undef PUTU
    return n;
}
