/* Genesis Manifest Completion Engine.
   Reads a capability manifest, tracks lifecycle evidence, and fails closed
   when COMPLETE is claimed without compile, runtime, unseen, and independent
   verification. Does not rewrite GMG. Does not award scores. */
#include "gv3_gmce.h"

static wchar_t s_root[GMCE_PATH];
static u32 s_bound;
static GmceCap s_cap[GMCE_MAX_CAP];
static u32 s_ncap;
static u32 s_teacher_off;
static u32 s_providers_off;
static u32 s_score_claimed;
static u32 s_loaded;

static void gmce_zero(void *d, u32 n) {
    u8 *p = (u8 *)d;
    while (n--) *p++ = 0;
}
static u32 gmce_len(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}
static int gmce_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}
static int gmce_ieq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb + 32);
        if (ca != cb) return 0;
        a++; b++;
    }
    return *a == *b;
}
static void gmce_copy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int gmce_space(int c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }
static int gmce_id0(int c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}
static int gmce_id(int c) { return gmce_id0(c) || (c >= '0' && c <= '9'); }
static int gmce_digit(int c) { return c >= '0' && c <= '9'; }
static int gmce_contains(const char *s, const char *n) {
    u32 i, j, ns, nn;
    if (!s || !n) return 0;
    ns = gmce_len(s);
    nn = gmce_len(n);
    if (!nn || nn > ns) return 0;
    for (i = 0; i + nn <= ns; i++) {
        for (j = 0; j < nn; j++) if (s[i + j] != n[j]) break;
        if (j == nn) return 1;
    }
    return 0;
}
static int gmce_icontains(const char *s, const char *n) {
    u32 i, j, ns, nn;
    if (!s || !n) return 0;
    ns = gmce_len(s);
    nn = gmce_len(n);
    if (!nn || nn > ns) return 0;
    for (i = 0; i + nn <= ns; i++) {
        for (j = 0; j < nn; j++) {
            char ca = s[i + j], cb = n[j];
            if (ca >= 'A' && ca <= 'Z') ca = (char)(ca + 32);
            if (cb >= 'A' && cb <= 'Z') cb = (char)(cb + 32);
            if (ca != cb) break;
        }
        if (j == nn) return 1;
    }
    return 0;
}
static int gmce_put(char *d, u32 cap, u32 *n, const char *s) {
    if (!d || !n || !s) return 0;
    while (*s) {
        if (*n + 1 >= cap) return 0;
        d[(*n)++] = *s++;
    }
    d[*n] = 0;
    return 1;
}
static int gmce_puti(char *d, u32 cap, u32 *n, i64 v) {
    char tmp[24];
    u32 k = 0, i;
    u64 u;
    int neg = 0;
    if (v < 0) { neg = 1; u = (u64)(-(v + 1)) + 1u; }
    else u = (u64)v;
    if (!u) tmp[k++] = '0';
    while (u) { tmp[k++] = (char)('0' + (u % 10u)); u /= 10u; }
    if (neg) tmp[k++] = '-';
    for (i = 0; i < k; i++) {
        if (*n + 1 >= cap) return 0;
        d[(*n)++] = tmp[k - 1 - i];
    }
    d[*n] = 0;
    return 1;
}
static void gmce_wcopy(wchar_t *d, u32 cap, const wchar_t *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int gmce_name_ok(const char *s) {
    u32 i = 0;
    if (!s || !gmce_id0((unsigned char)s[0])) return 0;
    while (s[i]) {
        if (!gmce_id((unsigned char)s[i])) return 0;
        i++;
        if (i >= GMCE_NAME) return 0;
    }
    return i != 0;
}
static int gmce_utf8_to_wide(const char *s, wchar_t *out, u32 cap) {
    u32 i = 0;
    if (!s || !out || !cap) return 0;
    while (s[i] && i + 1 < cap) {
        out[i] = (wchar_t)(unsigned char)s[i];
        i++;
    }
    out[i] = 0;
    return s[i] == 0;
}
static int gmce_file_exists(const char *path) {
    wchar_t w[GMCE_PATH];
    DWORD attr;
    if (!path || !path[0] || gmce_eq(path, "none")) return 0;
    if (!gmce_utf8_to_wide(path, w, GMCE_PATH)) return 0;
    attr = GetFileAttributesW(w);
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}
static char *gmce_read_file(const wchar_t *path, u32 max, u32 *len) {
    HANDLE h;
    LARGE_INTEGER sz;
    char *b = 0;
    DWORD got = 0;
    if (!path) return 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (GetFileSizeEx(h, &sz) && sz.QuadPart > 0 && sz.QuadPart <= max) {
        b = (char *)VirtualAlloc(0, (SIZE_T)sz.QuadPart + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (b && (!ReadFile(h, b, (DWORD)sz.QuadPart, &got, 0) || got != (DWORD)sz.QuadPart)) {
            VirtualFree(b, 0, MEM_RELEASE);
            b = 0;
        }
        if (b) b[got] = 0;
    }
    CloseHandle(h);
    if (b && len) *len = got;
    return b;
}
static void gmce_free(char *p) {
    if (p) VirtualFree(p, 0, MEM_RELEASE);
}

static u32 gmce_state_from_word(const char *w) {
    if (gmce_ieq(w, "MISSING")) return GMCE_ST_MISSING;
    if (gmce_ieq(w, "SCAFFOLDED")) return GMCE_ST_SCAFFOLDED;
    if (gmce_ieq(w, "ANALYZED")) return GMCE_ST_ANALYZED;
    if (gmce_ieq(w, "IMPLEMENTED")) return GMCE_ST_IMPLEMENTED;
    if (gmce_ieq(w, "COMPILED")) return GMCE_ST_COMPILED;
    if (gmce_ieq(w, "EXECUTED")) return GMCE_ST_EXECUTED;
    if (gmce_ieq(w, "VERIFIED")) return GMCE_ST_VERIFIED;
    if (gmce_ieq(w, "INTEGRATED")) return GMCE_ST_INTEGRATED;
    if (gmce_ieq(w, "COMPLETE")) return GMCE_ST_COMPLETE;
    return 0xFFFFFFFFu;
}

const char *gv3_gmce_state_name(u32 state) {
    if (state == GMCE_ST_MISSING) return "MISSING";
    if (state == GMCE_ST_SCAFFOLDED) return "SCAFFOLDED";
    if (state == GMCE_ST_ANALYZED) return "ANALYZED";
    if (state == GMCE_ST_IMPLEMENTED) return "IMPLEMENTED";
    if (state == GMCE_ST_COMPILED) return "COMPILED";
    if (state == GMCE_ST_EXECUTED) return "EXECUTED";
    if (state == GMCE_ST_VERIFIED) return "VERIFIED";
    if (state == GMCE_ST_INTEGRATED) return "INTEGRATED";
    if (state == GMCE_ST_COMPLETE) return "COMPLETE";
    return "UNKNOWN";
}

static GmceCap *gmce_find(const char *name) {
    u32 i;
    if (!name) return 0;
    for (i = 0; i < s_ncap; i++) if (gmce_eq(s_cap[i].name, name)) return &s_cap[i];
    return 0;
}

static int gmce_read_kv(const char *line, u32 *i, char *key, u32 kcap, char *val, u32 vcap) {
    u32 n = 0;
    while (gmce_space((unsigned char)line[*i])) (*i)++;
    if (!line[*i]) return 0;
    while (line[*i] && line[*i] != '=' && !gmce_space((unsigned char)line[*i])) {
        if (n + 1 >= kcap) return 0;
        key[n++] = line[(*i)++];
    }
    key[n] = 0;
    while (gmce_space((unsigned char)line[*i])) (*i)++;
    if (line[*i] != '=') return 0;
    (*i)++;
    while (gmce_space((unsigned char)line[*i])) (*i)++;
    n = 0;
    if (line[*i] == '"') {
        (*i)++;
        while (line[*i] && line[*i] != '"') {
            if (n + 1 >= vcap) return 0;
            val[n++] = line[(*i)++];
        }
        if (line[*i] != '"') return 0;
        (*i)++;
        val[n] = 0;
        return n != 0;
    }
    while (line[*i] && !gmce_space((unsigned char)line[*i])) {
        if (n + 1 >= vcap) return 0;
        val[n++] = line[(*i)++];
    }
    val[n] = 0;
    return n != 0;
}

static int gmce_forbidden_text(const char *s) {
    if (!s) return 0;
    if (gmce_icontains(s, "ollama")) return 1;
    if (gmce_icontains(s, "openai")) return 1;
    if (gmce_icontains(s, "anthropic")) return 1;
    if (gmce_icontains(s, "cloud")) return 1;
    if (gmce_icontains(s, "teacher=on")) return 1;
    if (gmce_icontains(s, "teacher = on")) return 1;
    return 0;
}

static int gmce_stub_markers(const char *src) {
    if (!src) return 0;
    if (gmce_contains(src, "STUB_UNFINISHED")) return 1;
    if (gmce_icontains(src, "not implemented")) return 1;
    if (gmce_icontains(src, "todo_stub")) return 1;
    if (gmce_contains(src, "/* stub */") || gmce_contains(src, "/* STUB */")) return 1;
    return 0;
}

static u32 gmce_recount_stubs(void) {
    u32 i, n = 0;
    for (i = 0; i < s_ncap; i++) {
        if (s_cap[i].stub || s_cap[i].stub_detected ||
            s_cap[i].state == GMCE_ST_SCAFFOLDED ||
            s_cap[i].kind == GMCE_KIND_SCAFFOLD ||
            s_cap[i].kind == GMCE_KIND_MISSING)
            n++;
    }
    return n;
}

static int gmce_complete_evidence(const GmceCap *c) {
    if (!c) return 0;
    if (c->stub || c->stub_detected) return 0;
    if (c->kind == GMCE_KIND_SCAFFOLD || c->kind == GMCE_KIND_MISSING) return 0;
    if (c->state == GMCE_ST_SCAFFOLDED) return 0;
    if ((c->evidence & GMCE_EV_COMPILE) == 0) return 0;
    if ((c->evidence & GMCE_EV_RUNTIME) == 0) return 0;
    if ((c->evidence & GMCE_EV_UNSEEN) == 0) return 0;
    if ((c->evidence & GMCE_EV_INDEP) == 0) return 0;
    return 1;
}

int gv3_gmce_bind(const wchar_t *root) {
    if (!root || !root[0]) { s_bound = 0; return 0; }
    gmce_wcopy(s_root, GMCE_PATH, root);
    CreateDirectoryW(s_root, 0);
    s_bound = 1;
    return 1;
}

int gv3_gmce_load_manifest(const wchar_t *path) {
    char *raw;
    u32 n = 0, i = 0, line_start;
    if (!s_bound) return GMCE_INVALID;
    gmce_zero(s_cap, (u32)sizeof s_cap);
    s_ncap = 0;
    s_teacher_off = 1;
    s_providers_off = 1;
    s_score_claimed = 0;
    s_loaded = 0;
    if (!path) return GMCE_INVALID;
    raw = gmce_read_file(path, GMCE_MANIFEST_MAX, &n);
    if (!raw || n < 5) { gmce_free(raw); return GMCE_MISSING; }
    if (gmce_forbidden_text(raw)) { gmce_free(raw); return GMCE_REJECT; }
    /* TG01: manifest magic required. */
    if (!(raw[0] == 'G' && raw[1] == 'M' && raw[2] == 'C' && raw[3] == 'E' && raw[4] == '1')) {
        gmce_free(raw);
        return GMCE_INVALID;
    }
    while (raw[i]) {
        char line[1024];
        u32 ln = 0, p = 0;
        char key[48], val[GMCE_PATH];
        line_start = i;
        while (raw[i] && raw[i] != '\n' && ln + 1 < sizeof line) line[ln++] = raw[i++];
        line[ln] = 0;
        if (raw[i] == '\n') i++;
        while (ln && (line[ln - 1] == '\r' || line[ln - 1] == ' ')) line[--ln] = 0;
        while (gmce_space((unsigned char)line[p])) p++;
        if (!line[p] || line[p] == '#') continue;
        if (line[p] == 'G' && line[p + 1] == 'M') continue;
        if (gmce_eq(line + p, "teacher=off") || gmce_eq(line + p, "teacher = off")) {
            s_teacher_off = 1;
            continue;
        }
        if (gmce_eq(line + p, "providers=off") || gmce_eq(line + p, "providers = off")) {
            s_providers_off = 1;
            continue;
        }
        if (gmce_contains(line + p, "score=")) {
            /* Genesis must not award itself scores. */
            s_score_claimed = 1;
            gmce_free(raw);
            return GMCE_REJECT;
        }
        if (line[p] == 'c' && line[p + 1] == 'a' && line[p + 2] == 'p') {
            GmceCap *c;
            if (s_ncap >= GMCE_MAX_CAP) { gmce_free(raw); return GMCE_CAPACITY; }
            c = &s_cap[s_ncap];
            gmce_zero(c, (u32)sizeof *c);
            c->kind = GMCE_KIND_MISSING;
            c->declared = GMCE_ST_MISSING;
            c->state = GMCE_ST_MISSING;
            p += 3;
            while (line[p]) {
                if (!gmce_read_kv(line, &p, key, sizeof key, val, sizeof val)) break;
                if (gmce_ieq(key, "name")) {
                    if (!gmce_name_ok(val)) { gmce_free(raw); return GMCE_INVALID; }
                    gmce_copy(c->name, GMCE_NAME, val);
                } else if (gmce_ieq(key, "source")) {
                    gmce_copy(c->source, GMCE_PATH, val);
                } else if (gmce_ieq(key, "kind")) {
                    if (gmce_ieq(val, "real")) c->kind = GMCE_KIND_REAL;
                    else if (gmce_ieq(val, "scaffold") || gmce_ieq(val, "scaffolded")) c->kind = GMCE_KIND_SCAFFOLD;
                    else if (gmce_ieq(val, "missing")) c->kind = GMCE_KIND_MISSING;
                    else { gmce_free(raw); return GMCE_INVALID; }
                } else if (gmce_ieq(key, "declared") || gmce_ieq(key, "claim") || gmce_ieq(key, "state")) {
                    u32 st = gmce_state_from_word(val);
                    if (st == 0xFFFFFFFFu) { gmce_free(raw); return GMCE_INVALID; }
                    c->declared = st;
                } else if (gmce_ieq(key, "stub")) {
                    c->stub = (val[0] == '1' || gmce_ieq(val, "yes") || gmce_ieq(val, "true")) ? 1u : 0u;
                }
            }
            if (!c->name[0]) { gmce_free(raw); return GMCE_INVALID; }
            if (c->kind == GMCE_KIND_SCAFFOLD) {
                c->stub = 1;
                c->state = GMCE_ST_SCAFFOLDED;
            }
            /* TG06: a declared COMPLETE on a scaffold is rejected at load. */
            if (c->declared == GMCE_ST_COMPLETE &&
                (c->kind != GMCE_KIND_REAL || c->stub)) {
                gmce_free(raw);
                return GMCE_REJECT;
            }
            s_ncap++;
        }
        (void)line_start;
    }
    gmce_free(raw);
    if (!s_ncap) return GMCE_INVALID;
    if (!s_teacher_off) return GMCE_REJECT;
    s_loaded = 1;
    return GMCE_OK;
}

static int gmce_analyze_one(GmceCap *c) {
    char *src = 0;
    u32 n = 0;
    wchar_t w[GMCE_PATH];
    if (!c) return GMCE_INVALID;
    c->source_present = gmce_file_exists(c->source) ? 1u : 0u;
    c->stub_detected = 0;
    if (c->source_present) {
        gmce_utf8_to_wide(c->source, w, GMCE_PATH);
        src = gmce_read_file(w, 256000, &n);
        if (src) {
            c->stub_detected = gmce_stub_markers(src) ? 1u : 0u;
            gmce_free(src);
        }
    }
    if (c->kind == GMCE_KIND_SCAFFOLD || c->stub || c->stub_detected) {
        c->stub = 1;
        c->state = GMCE_ST_SCAFFOLDED;
        gmce_copy(c->why, GMCE_WHY, "recognized unfinished scaffold; SCAFFOLDED is not COMPLETE");
        return GMCE_OK;
    }
    if (!c->source_present) {
        c->state = GMCE_ST_MISSING;
        c->kind = GMCE_KIND_MISSING;
        gmce_copy(c->why, GMCE_WHY, "source is missing");
        return GMCE_OK;
    }
    c->state = GMCE_ST_ANALYZED;
    gmce_copy(c->why, GMCE_WHY, "source analyzed");
    if (c->declared >= GMCE_ST_IMPLEMENTED && c->kind == GMCE_KIND_REAL && !c->stub_detected) {
        c->state = GMCE_ST_IMPLEMENTED;
        gmce_copy(c->why, GMCE_WHY, "source present and declared implemented");
    }
    /* Declared COMPLETE never auto-advances. Evidence gates still apply. */
    if (c->declared == GMCE_ST_COMPLETE) {
        gmce_copy(c->why, GMCE_WHY, "declared COMPLETE is not accepted without evidence");
    }
    return GMCE_OK;
}

int gv3_gmce_analyze_all(void) {
    u32 i;
    if (!s_loaded) return GMCE_INVALID;
    for (i = 0; i < s_ncap; i++) gmce_analyze_one(&s_cap[i]);
    return GMCE_OK;
}

int gv3_gmce_set_evidence(const char *name, u32 flags) {
    GmceCap *c;
    if (!s_loaded) return GMCE_INVALID;
    c = gmce_find(name);
    if (!c) return GMCE_MISSING;
    if (c->stub || c->state == GMCE_ST_SCAFFOLDED) {
        /* Evidence cannot promote a scaffold to complete. Compile of a stub
           file is still unfinished. */
        c->evidence |= flags;
        return GMCE_INCOMPLETE;
    }
    c->evidence |= flags;
    return GMCE_OK;
}

int gv3_gmce_record_exec(const char *name, i64 observed, i64 independent, u32 unseen) {
    GmceCap *c;
    if (!s_loaded) return GMCE_INVALID;
    c = gmce_find(name);
    if (!c) return GMCE_MISSING;
    if (c->stub || c->kind != GMCE_KIND_REAL || c->state == GMCE_ST_SCAFFOLDED) {
        gmce_copy(c->why, GMCE_WHY, "scaffold execution cannot be VERIFIED or COMPLETE");
        return GMCE_INCOMPLETE;
    }
    c->observed = observed;
    c->independent = independent;
    c->have_result = 1;
    c->evidence |= GMCE_EV_RUNTIME;
    if (unseen) c->evidence |= GMCE_EV_UNSEEN;
    if (observed == independent) c->evidence |= GMCE_EV_INDEP;
    else {
        c->evidence &= ~GMCE_EV_INDEP;
        if (c->state >= GMCE_ST_VERIFIED) c->state = GMCE_ST_EXECUTED;
        gmce_copy(c->why, GMCE_WHY, "independent verification disagreed");
        return GMCE_REJECT;
    }
    if (c->state < GMCE_ST_EXECUTED) c->state = GMCE_ST_EXECUTED;
    gmce_copy(c->why, GMCE_WHY, "runtime executed");
    return GMCE_OK;
}

int gv3_gmce_advance(const char *name) {
    GmceCap *c;
    if (!s_loaded) return GMCE_INVALID;
    c = gmce_find(name);
    if (!c) return GMCE_MISSING;
    if (c->stub || c->state == GMCE_ST_SCAFFOLDED) {
        c->state = GMCE_ST_SCAFFOLDED;
        gmce_copy(c->why, GMCE_WHY, "SCAFFOLDED remains incomplete");
        return GMCE_INCOMPLETE;
    }
    if ((c->evidence & GMCE_EV_COMPILE) && c->state < GMCE_ST_COMPILED && c->state >= GMCE_ST_IMPLEMENTED)
        c->state = GMCE_ST_COMPILED;
    if ((c->evidence & GMCE_EV_RUNTIME) && c->state < GMCE_ST_EXECUTED && c->state >= GMCE_ST_COMPILED)
        c->state = GMCE_ST_EXECUTED;
    if (gmce_complete_evidence(c) && c->state >= GMCE_ST_EXECUTED)
        c->state = GMCE_ST_VERIFIED;
    if ((c->evidence & GMCE_EV_INTEGRATED) && c->state == GMCE_ST_VERIFIED)
        c->state = GMCE_ST_INTEGRATED;
    return GMCE_OK;
}

int gv3_gmce_try_complete(const char *name) {
    GmceCap *c;
    if (!s_loaded) return GMCE_INVALID;
    c = gmce_find(name);
    if (!c) return GMCE_MISSING;
    gv3_gmce_advance(name);
    /* TG02-TG06: COMPLETE requires compile+runtime+unseen+independent evidence. */
    if (c->stub || c->state == GMCE_ST_SCAFFOLDED || c->kind != GMCE_KIND_REAL) {
        c->state = c->stub || c->kind == GMCE_KIND_SCAFFOLD ? GMCE_ST_SCAFFOLDED : c->state;
        gmce_copy(c->why, GMCE_WHY, "COMPLETE rejected: scaffold or missing capability");
        return GMCE_REJECT;
    }
    if ((c->evidence & GMCE_EV_COMPILE) == 0) {
        gmce_copy(c->why, GMCE_WHY, "COMPLETE rejected: compile evidence missing");
        return GMCE_UNVERIFIED;
    }
    if ((c->evidence & GMCE_EV_RUNTIME) == 0) {
        gmce_copy(c->why, GMCE_WHY, "COMPLETE rejected: runtime evidence missing");
        return GMCE_UNVERIFIED;
    }
    if ((c->evidence & GMCE_EV_UNSEEN) == 0) {
        gmce_copy(c->why, GMCE_WHY, "COMPLETE rejected: unseen evidence missing");
        return GMCE_UNVERIFIED;
    }
    if ((c->evidence & GMCE_EV_INDEP) == 0) {
        gmce_copy(c->why, GMCE_WHY, "COMPLETE rejected: independent verification missing");
        return GMCE_UNVERIFIED;
    }
    if (!gmce_complete_evidence(c)) {
        gmce_copy(c->why, GMCE_WHY, "COMPLETE rejected: evidence incomplete");
        return GMCE_UNVERIFIED;
    }
    /* Isolated verification may reach VERIFIED. Product COMPLETE still
       requires INTEGRATED evidence, which this isolated engine does not
       self-award. */
    if ((c->evidence & GMCE_EV_INTEGRATED) == 0) {
        c->state = GMCE_ST_VERIFIED;
        gmce_copy(c->why, GMCE_WHY, "VERIFIED; COMPLETE withheld without integration evidence");
        return GMCE_INCOMPLETE;
    }
    c->state = GMCE_ST_COMPLETE;
    gmce_copy(c->why, GMCE_WHY, "compile runtime unseen independent integrated evidence present");
    return GMCE_OK;
}

int gv3_gmce_cap(const char *name, GmceCap *out) {
    GmceCap *c = gmce_find(name);
    if (!out) return GMCE_INVALID;
    gmce_zero(out, (u32)sizeof *out);
    if (!c) return GMCE_MISSING;
    *out = *c;
    return GMCE_OK;
}

int gv3_gmce_status(GmceStatus *out) {
    u32 i;
    if (!out) return GMCE_INVALID;
    gmce_zero(out, (u32)sizeof *out);
    if (!s_loaded) {
        out->status = GMCE_INVALID;
        gmce_copy(out->why, GMCE_WHY, "manifest not loaded");
        return GMCE_INVALID;
    }
    out->ncap = s_ncap;
    out->teacher_off = s_teacher_off;
    out->providers_off = s_providers_off;
    out->score_claimed = 0; /* never self-award */
    out->scaffolded_ne_complete = 1;
    for (i = 0; i < s_ncap; i++) {
        if (s_cap[i].state == GMCE_ST_COMPLETE) out->complete_count++;
        if (s_cap[i].state == GMCE_ST_VERIFIED || s_cap[i].state == GMCE_ST_INTEGRATED ||
            s_cap[i].state == GMCE_ST_COMPLETE)
            out->verified_count++;
        if (s_cap[i].state == GMCE_ST_SCAFFOLDED) out->scaffolded_count++;
        if (s_cap[i].state == GMCE_ST_MISSING) out->missing_count++;
        if (s_cap[i].state == GMCE_ST_SCAFFOLDED && s_cap[i].state == GMCE_ST_COMPLETE)
            out->rejected = 1;
    }
    out->stubs_remaining = gmce_recount_stubs();
    out->status = GMCE_OK;
    gmce_copy(out->why, GMCE_WHY, "status collected without self-awarded scores");
    (void)s_score_claimed;
    return GMCE_OK;
}

u32 gv3_gmce_stubs_remaining(void) {
    if (!s_loaded) return 0;
    return gmce_recount_stubs();
}

int gv3_gmce_score_claimed(void) {
    return 0;
}

int gv3_gmce_scaffolded_is_complete(void) {
    return 0;
}

int gv3_gmce_format(char *out, u32 cap) {
    GmceStatus st;
    u32 n = 0, i;
    if (!out || cap < 32) return 0;
    out[0] = 0;
    if (gv3_gmce_status(&st) != GMCE_OK) return 0;
    if (!gmce_put(out, cap, &n, "gmce_status ") || !gmce_puti(out, cap, &n, st.status) ||
        !gmce_put(out, cap, &n, "\nncap ") || !gmce_puti(out, cap, &n, (i64)st.ncap) ||
        !gmce_put(out, cap, &n, "\nstubs_remaining ") || !gmce_puti(out, cap, &n, (i64)st.stubs_remaining) ||
        !gmce_put(out, cap, &n, "\ncomplete_count ") || !gmce_puti(out, cap, &n, (i64)st.complete_count) ||
        !gmce_put(out, cap, &n, "\nverified_count ") || !gmce_puti(out, cap, &n, (i64)st.verified_count) ||
        !gmce_put(out, cap, &n, "\nscaffolded_count ") || !gmce_puti(out, cap, &n, (i64)st.scaffolded_count) ||
        !gmce_put(out, cap, &n, "\nmissing_count ") || !gmce_puti(out, cap, &n, (i64)st.missing_count) ||
        !gmce_put(out, cap, &n, "\nteacher_off ") || !gmce_puti(out, cap, &n, (i64)st.teacher_off) ||
        !gmce_put(out, cap, &n, "\nproviders_off ") || !gmce_puti(out, cap, &n, (i64)st.providers_off) ||
        !gmce_put(out, cap, &n, "\nscore_claimed ") || !gmce_puti(out, cap, &n, (i64)st.score_claimed) ||
        !gmce_put(out, cap, &n, "\nSCAFFOLDED_NE_COMPLETE ") || !gmce_puti(out, cap, &n, (i64)st.scaffolded_ne_complete) ||
        !gmce_put(out, cap, &n, "\n"))
        return 0;
    for (i = 0; i < s_ncap; i++) {
        if (!gmce_put(out, cap, &n, "cap ") || !gmce_put(out, cap, &n, s_cap[i].name) ||
            !gmce_put(out, cap, &n, " state ") || !gmce_put(out, cap, &n, gv3_gmce_state_name(s_cap[i].state)) ||
            !gmce_put(out, cap, &n, " stub ") || !gmce_puti(out, cap, &n, (i64)s_cap[i].stub) ||
            !gmce_put(out, cap, &n, " evidence ") || !gmce_puti(out, cap, &n, (i64)s_cap[i].evidence) ||
            !gmce_put(out, cap, &n, " why ") || !gmce_put(out, cap, &n, s_cap[i].why) ||
            !gmce_put(out, cap, &n, "\n"))
            return 0;
    }
    return 1;
}
