/* Mind-callable retrieve -> reason -> compose -> answer -> verify adapter.
   Kernel32 only, no CRT. Self-contained fixture fact store. Bound sibling
   retrievers are used only when the caller supplies a live function.
*/
#include "gv3_bd_mind.h"

static u32 s_ready;
static u32 s_nfact;
static u32 s_nrule;
static Bd11Fact s_fact[BD11_FACT_N];
static char s_rule_a[BD11_RULE_N][BD11_KEY];
static char s_rule_b[BD11_RULE_N][BD11_KEY];
static char s_rule_c[BD11_RULE_N][BD11_KEY];

static Bd11MindNfactFn s_mind_nfact;
static Bd11MindFactFn s_mind_fact;
static Bd11MindFindFn s_mind_find;
static Bd11RetrieveFn s_retrieve;
static Bd11KnowledgeAskFn s_knowledge;
static Bd11TeacherFn s_teacher;
static u32 s_mind_bound;
static u32 s_retrieve_bound;
static u32 s_knowledge_bound;
static u32 s_teacher_bound;
static u32 s_acquiring;
static u32 s_teachers_disabled;
static u32 s_teacher_calls;
static u32 s_teacher_infer_calls;
static char s_savebuf[8192];

static void bd_zero(void *d, u32 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 bd_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static char bd_low(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static int bd_ieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b) {
        if (bd_low(*a) != bd_low(*b))
            return 0;
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int bd_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return 0;
    if (!s) {
        d[0] = 0;
        return 1;
    }
    while (s[i] && i + 1u < cap) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
    return s[i] == 0;
}

static int bd_append(char *d, u32 cap, u32 *n, const char *s)
{
    if (!d || !n || !s)
        return 0;
    while (*s) {
        if (*n + 1u >= cap)
            return 0;
        d[(*n)++] = *s++;
    }
    d[*n] = 0;
    return 1;
}

static int bd_tokch(char c)
{
    c = bd_low(c);
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
}

static int bd_stop(const char *w)
{
    return bd_ieq(w, "the") || bd_ieq(w, "a") || bd_ieq(w, "an") ||
           bd_ieq(w, "is") || bd_ieq(w, "are") || bd_ieq(w, "of") ||
           bd_ieq(w, "to") || bd_ieq(w, "and") || bd_ieq(w, "what") ||
           bd_ieq(w, "who") || bd_ieq(w, "how") || bd_ieq(w, "does") ||
           bd_ieq(w, "do") || bd_ieq(w, "tell") || bd_ieq(w, "me") ||
           bd_ieq(w, "about") || bd_ieq(w, "please") || bd_ieq(w, "for") ||
           bd_ieq(w, "in") || bd_ieq(w, "on") || bd_ieq(w, "with");
}

static u32 bd_tokenize(const char *text, char tok[][BD11_TOK_LEN], u32 cap)
{
    u32 n = 0, i = 0, k;
    if (!text)
        return 0;
    while (text[i] && n < cap) {
        while (text[i] && !bd_tokch(text[i]))
            i++;
        if (!text[i])
            break;
        k = 0;
        while (text[i] && bd_tokch(text[i])) {
            if (k + 1u < BD11_TOK_LEN)
                tok[n][k++] = bd_low(text[i]);
            i++;
        }
        tok[n][k] = 0;
        if (k)
            n++;
    }
    return n;
}

static int bd_has_tok(char tok[][BD11_TOK_LEN], u32 n, const char *w)
{
    u32 i;
    if (!w || !w[0])
        return 0;
    for (i = 0; i < n; i++) {
        if (bd_ieq(tok[i], w))
            return 1;
    }
    return 0;
}

static u32 bd_content_overlap(char tok[][BD11_TOK_LEN], u32 n, const Bd11Fact *f)
{
    u32 i, score = 0;
    for (i = 0; i < n; i++) {
        if (bd_stop(tok[i]))
            continue;
        if (bd_ieq(tok[i], f->s) || bd_ieq(tok[i], f->r) || bd_ieq(tok[i], f->o))
            score++;
    }
    return score;
}

static int bd_ready(void)
{
    return s_ready ? 1 : 0;
}

static int bd_live_nfact(u32 *n)
{
    u32 i, live = 0;
    if (s_mind_bound && s_mind_nfact) {
        *n = s_mind_nfact();
        return 1;
    }
    for (i = 0; i < s_nfact; i++) {
        if (s_fact[i].live)
            live++;
    }
    *n = live;
    return 1;
}

static int bd_load_fact(u32 i, Bd11Fact *out)
{
    char s[BD11_KEY], r[BD11_KEY], o[BD11_VAL], src[BD11_SRC];
    u32 conf = 0;
    if (!out)
        return 0;
    bd_zero(out, (u32)sizeof(*out));
    if (s_mind_bound && s_mind_fact) {
        if (!s_mind_fact(i, s, BD11_KEY, r, BD11_KEY, o, BD11_VAL, src, BD11_SRC, &conf))
            return 0;
        if (!bd_copy(out->s, BD11_KEY, s) || !bd_copy(out->r, BD11_KEY, r) ||
            !bd_copy(out->o, BD11_VAL, o) || !bd_copy(out->src, BD11_SRC, src))
            return 0;
        out->conf = conf;
        out->live = 1;
        return 1;
    }
    if (i >= s_nfact || !s_fact[i].live)
        return 0;
    *out = s_fact[i];
    return 1;
}

static u32 bd_fact_span(void)
{
    if (s_mind_bound && s_mind_nfact)
        return s_mind_nfact();
    return s_nfact;
}

static int bd_file_exists_a(const char *path)
{
    DWORD attr;
    if (!path)
        return 0;
    attr = GetFileAttributesA(path);
    return attr != INVALID_FILE_ATTRIBUTES;
}

int gv3_bd_mind_header_present(u32 bd_id)
{
    switch (bd_id) {
    case 1:
        return bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_inventory.h");
    case 2:
        return bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_dedup.h");
    case 3:
        return bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_docs.h");
    case 4:
        return bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_source.h") ||
               bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_src.h");
    case 5:
        return bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_model.h");
    case 6:
        return bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_mm.h") ||
               bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_multi.h");
    case 7:
        return bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_retrieve.h");
    case 8:
        return bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_abstract.h");
    case 9:
        return bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_ramf.h");
    case 10:
        return bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_fabric.h");
    default:
        return 0;
    }
}

static int bd_source_present(u32 bd_id)
{
    switch (bd_id) {
    case 1:
        return bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_inventory.c");
    case 2:
        return bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_dedup.c");
    case 3:
        return bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_docs.c");
    case 4:
        return bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_source.c") ||
               bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_src.c");
    case 5:
        return bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_model.c");
    case 6:
        return bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_mm.c") ||
               bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_multi.c");
    case 7:
        return bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_retrieve.c");
    case 8:
        return bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_abstract.c");
    case 9:
        return bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_ramf.c");
    case 10:
        return bd_file_exists_a("F:\\rawrxd\\src\\asm\\genesis\\v3\\gv3_bd_fabric.c");
    default:
        return 0;
    }
}

int gv3_bd_mind_init(void)
{
    bd_zero(s_fact, (u32)sizeof(s_fact));
    bd_zero(s_rule_a, (u32)sizeof(s_rule_a));
    bd_zero(s_rule_b, (u32)sizeof(s_rule_b));
    bd_zero(s_rule_c, (u32)sizeof(s_rule_c));
    s_nfact = 0;
    s_nrule = 0;
    s_ready = 1;
    s_acquiring = 0;
    s_teachers_disabled = 1;
    s_teacher_calls = 0;
    s_teacher_infer_calls = 0;
    return BD11_OK;
}

int gv3_bd_mind_reset(void)
{
    return gv3_bd_mind_init();
}

int gv3_bd_mind_unbind(void)
{
    s_mind_nfact = 0;
    s_mind_fact = 0;
    s_mind_find = 0;
    s_retrieve = 0;
    s_knowledge = 0;
    s_teacher = 0;
    s_mind_bound = 0;
    s_retrieve_bound = 0;
    s_knowledge_bound = 0;
    s_teacher_bound = 0;
    s_teachers_disabled = 1;
    s_acquiring = 0;
    return BD11_OK;
}

int gv3_bd_mind_bind_mind(Bd11MindNfactFn nfact, Bd11MindFactFn fact,
                          Bd11MindFindFn find)
{
    if (!nfact || !fact)
        return BD11_INVALID;
    s_mind_nfact = nfact;
    s_mind_fact = fact;
    s_mind_find = find;
    s_mind_bound = 1;
    return BD11_OK;
}

int gv3_bd_mind_bind_retrieve(Bd11RetrieveFn retrieve)
{
    if (!retrieve)
        return BD11_INVALID;
    s_retrieve = retrieve;
    s_retrieve_bound = 1;
    return BD11_OK;
}

int gv3_bd_mind_bind_knowledge(Bd11KnowledgeAskFn ask)
{
    if (!ask)
        return BD11_INVALID;
    s_knowledge = ask;
    s_knowledge_bound = 1;
    return BD11_OK;
}

int gv3_bd_mind_bind_teacher(Bd11TeacherFn teacher)
{
    if (!teacher)
        return BD11_INVALID;
    s_teacher = teacher;
    s_teacher_bound = 1;
    return BD11_OK;
}

int gv3_bd_mind_teachers_disable(void)
{
    s_teacher = 0;
    s_teacher_bound = 0;
    s_knowledge = 0;
    s_knowledge_bound = 0;
    s_teachers_disabled = 1;
    s_acquiring = 0;
    return BD11_OK;
}

int gv3_bd_mind_teachers_available(void)
{
    if (s_teachers_disabled || !s_acquiring)
        return 0;
    return (s_teacher_bound && s_teacher) ? 1 : 0;
}

u32 gv3_bd_mind_teacher_calls(void)
{
    return s_teacher_calls;
}

u32 gv3_bd_mind_teacher_calls_during_inference(void)
{
    return s_teacher_infer_calls;
}

int gv3_bd_mind_acquire_begin(void)
{
    if (!bd_ready())
        return BD11_INVALID;
    s_acquiring = 1;
    s_teachers_disabled = 0;
    return BD11_OK;
}

int gv3_bd_mind_acquire_end(void)
{
    return gv3_bd_mind_teachers_disable();
}

int gv3_bd_mind_acquire_from_teacher(const char *prompt)
{
    char s[BD11_KEY], r[BD11_KEY], o[BD11_VAL];
    int rc;
    if (!bd_ready() || !prompt || !prompt[0])
        return BD11_INVALID;
    if (!s_acquiring || s_teachers_disabled || !s_teacher_bound || !s_teacher)
        return BD11_NOT_WIRED;
    s[0] = 0;
    r[0] = 0;
    o[0] = 0;
    s_teacher_calls++;
    rc = s_teacher(prompt, s, BD11_KEY, r, BD11_KEY, o, BD11_VAL);
    if (rc != BD11_OK || !s[0] || !r[0] || !o[0])
        return BD11_ABSTAIN;
    return gv3_bd_mind_ingest(s, r, o, "teacher-acquire", 70);
}

static int bd_path_allowed(const char *path)
{
    const char *p = "E:\\rawrxd_build_tmp\\bigdaddyg2\\bd11\\";
    u32 i = 0;
    if (!path)
        return 0;
    while (p[i]) {
        char a = path[i], b = p[i];
        if (a >= 'A' && a <= 'Z')
            a = (char)(a + 32);
        if (b >= 'A' && b <= 'Z')
            b = (char)(b + 32);
        if (a == '/')
            a = '\\';
        if (a != b)
            return 0;
        i++;
    }
    return path[i] != 0;
}

static int bd_put_u32(char *d, u32 cap, u32 *n, u32 v)
{
    char t[12];
    u32 i = 11;
    t[11] = 0;
    if (!v)
        t[--i] = '0';
    while (v) {
        t[--i] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    return bd_append(d, cap, n, t + i);
}

int gv3_bd_mind_save(const char *path)
{
    u32 n = 0, i;
    HANDLE h;
    DWORD wr = 0;
    if (!bd_ready() || !bd_path_allowed(path))
        return BD11_INVALID;
    s_savebuf[0] = 0;
    if (!bd_append(s_savebuf, (u32)sizeof s_savebuf, &n, "BD11STORE 1\n"))
        return BD11_CAPACITY;
    for (i = 0; i < s_nfact; i++) {
        if (!s_fact[i].live)
            continue;
        if (!bd_append(s_savebuf, (u32)sizeof s_savebuf, &n, "F ") ||
            !bd_append(s_savebuf, (u32)sizeof s_savebuf, &n, s_fact[i].s) ||
            !bd_append(s_savebuf, (u32)sizeof s_savebuf, &n, " ") ||
            !bd_append(s_savebuf, (u32)sizeof s_savebuf, &n, s_fact[i].r) ||
            !bd_append(s_savebuf, (u32)sizeof s_savebuf, &n, " ") ||
            !bd_append(s_savebuf, (u32)sizeof s_savebuf, &n, s_fact[i].o) ||
            !bd_append(s_savebuf, (u32)sizeof s_savebuf, &n, " ") ||
            !bd_append(s_savebuf, (u32)sizeof s_savebuf, &n, s_fact[i].src) ||
            !bd_append(s_savebuf, (u32)sizeof s_savebuf, &n, " ") ||
            !bd_put_u32(s_savebuf, (u32)sizeof s_savebuf, &n, s_fact[i].conf) ||
            !bd_append(s_savebuf, (u32)sizeof s_savebuf, &n, "\n"))
            return BD11_CAPACITY;
    }
    for (i = 0; i < s_nrule; i++) {
        if (!bd_append(s_savebuf, (u32)sizeof s_savebuf, &n, "R ") ||
            !bd_append(s_savebuf, (u32)sizeof s_savebuf, &n, s_rule_a[i]) ||
            !bd_append(s_savebuf, (u32)sizeof s_savebuf, &n, " ") ||
            !bd_append(s_savebuf, (u32)sizeof s_savebuf, &n, s_rule_b[i]) ||
            !bd_append(s_savebuf, (u32)sizeof s_savebuf, &n, " ") ||
            !bd_append(s_savebuf, (u32)sizeof s_savebuf, &n, s_rule_c[i]) ||
            !bd_append(s_savebuf, (u32)sizeof s_savebuf, &n, "\n"))
            return BD11_CAPACITY;
    }
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return BD11_INVALID;
    WriteFile(h, s_savebuf, n, &wr, 0);
    CloseHandle(h);
    return wr == n ? BD11_OK : BD11_INVALID;
}

static int bd_next_field(char **cur, char *out, u32 cap)
{
    u32 n = 0;
    char *p;
    if (!cur || !*cur || !out || !cap)
        return 0;
    p = *cur;
    while (*p == ' ')
        p++;
    if (!*p || *p == '\n' || *p == '\r')
        return 0;
    while (*p && *p != ' ' && *p != '\n' && *p != '\r') {
        if (n + 1u >= cap)
            return 0;
        out[n++] = *p++;
    }
    out[n] = 0;
    *cur = p;
    return n != 0;
}

int gv3_bd_mind_load(const char *path)
{
    HANDLE h;
    DWORD got = 0, size;
    char *buf, *line, *p;
    if (!bd_ready() || !bd_path_allowed(path))
        return BD11_INVALID;
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return BD11_MISSING;
    size = GetFileSize(h, 0);
    if (size == INVALID_FILE_SIZE || size == 0 || size > 8191) {
        CloseHandle(h);
        return BD11_INVALID;
    }
    buf = (char *)VirtualAlloc(0, size + 1u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) {
        CloseHandle(h);
        return BD11_CAPACITY;
    }
    if (!ReadFile(h, buf, size, &got, 0) || got != size) {
        VirtualFree(buf, 0, MEM_RELEASE);
        CloseHandle(h);
        return BD11_INVALID;
    }
    CloseHandle(h);
    buf[size] = 0;
    gv3_bd_mind_init();
    p = buf;
    if (!(p[0] == 'B' && p[1] == 'D' && p[2] == '1' && p[3] == '1')) {
        VirtualFree(buf, 0, MEM_RELEASE);
        return BD11_INVALID;
    }
    while (*p && *p != '\n')
        p++;
    if (*p == '\n')
        p++;
    while (*p) {
        char kind[4], a[BD11_VAL], b[BD11_KEY], c[BD11_VAL], src[BD11_SRC], confs[12];
        u32 conf = 1, ci = 0;
        line = p;
        while (*p && *p != '\n')
            p++;
        if (*p == '\n')
            *p++ = 0;
        if (line[0] == '\r' || !line[0])
            continue;
        kind[0] = line[0];
        kind[1] = 0;
        if (line[1] != ' ')
            continue;
        line += 2;
        if (kind[0] == 'F') {
            if (!bd_next_field(&line, a, BD11_KEY) || !bd_next_field(&line, b, BD11_KEY) ||
                !bd_next_field(&line, c, BD11_VAL) || !bd_next_field(&line, src, BD11_SRC) ||
                !bd_next_field(&line, confs, sizeof confs)) {
                VirtualFree(buf, 0, MEM_RELEASE);
                gv3_bd_mind_init();
                return BD11_INVALID;
            }
            conf = 0;
            while (confs[ci] >= '0' && confs[ci] <= '9') {
                conf = conf * 10u + (u32)(confs[ci] - '0');
                ci++;
            }
            if (!ci)
                conf = 1;
            if (gv3_bd_mind_ingest(a, b, c, src, conf) != BD11_OK) {
                VirtualFree(buf, 0, MEM_RELEASE);
                gv3_bd_mind_init();
                return BD11_CAPACITY;
            }
        } else if (kind[0] == 'R') {
            if (!bd_next_field(&line, a, BD11_KEY) || !bd_next_field(&line, b, BD11_KEY) ||
                !bd_next_field(&line, c, BD11_VAL)) {
                VirtualFree(buf, 0, MEM_RELEASE);
                gv3_bd_mind_init();
                return BD11_INVALID;
            }
            if (gv3_bd_mind_ingest_rule(a, b, c) != BD11_OK) {
                VirtualFree(buf, 0, MEM_RELEASE);
                gv3_bd_mind_init();
                return BD11_CAPACITY;
            }
        }
    }
    VirtualFree(buf, 0, MEM_RELEASE);
    gv3_bd_mind_teachers_disable();
    return s_nfact || s_nrule ? BD11_OK : BD11_MISSING;
}

int gv3_bd_mind_restart(const char *path)
{
    int rc;
    gv3_bd_mind_unbind();
    gv3_bd_mind_teachers_disable();
    rc = gv3_bd_mind_load(path);
    gv3_bd_mind_teachers_disable();
    return rc;
}

int gv3_bd_mind_ingest(const char *s, const char *r, const char *o,
                       const char *src, u32 conf)
{
    u32 i;
    if (!bd_ready())
        return BD11_INVALID;
    if (!s || !s[0] || !r || !r[0] || !o || !o[0])
        return BD11_INVALID;
    if (bd_len(s) >= BD11_KEY || bd_len(r) >= BD11_KEY || bd_len(o) >= BD11_VAL)
        return BD11_CAPACITY;
    if (src && bd_len(src) >= BD11_SRC)
        return BD11_CAPACITY;
    for (i = 0; i < s_nfact; i++) {
        if (s_fact[i].live && bd_ieq(s_fact[i].s, s) && bd_ieq(s_fact[i].r, r) &&
            bd_ieq(s_fact[i].o, o)) {
            if (conf > s_fact[i].conf)
                s_fact[i].conf = conf;
            if (src && src[0])
                bd_copy(s_fact[i].src, BD11_SRC, src);
            return BD11_OK;
        }
    }
    if (s_nfact >= BD11_FACT_N)
        return BD11_CAPACITY;
    if (!bd_copy(s_fact[s_nfact].s, BD11_KEY, s) ||
        !bd_copy(s_fact[s_nfact].r, BD11_KEY, r) ||
        !bd_copy(s_fact[s_nfact].o, BD11_VAL, o))
        return BD11_CAPACITY;
    bd_copy(s_fact[s_nfact].src, BD11_SRC, src && src[0] ? src : "fixture");
    s_fact[s_nfact].conf = conf ? conf : 1;
    s_fact[s_nfact].live = 1;
    s_nfact++;
    return BD11_OK;
}

int gv3_bd_mind_ingest_rule(const char *a, const char *b, const char *c)
{
    if (!bd_ready())
        return BD11_INVALID;
    if (!a || !a[0] || !b || !b[0] || !c || !c[0])
        return BD11_INVALID;
    if (s_nrule >= BD11_RULE_N)
        return BD11_CAPACITY;
    if (!bd_copy(s_rule_a[s_nrule], BD11_KEY, a) ||
        !bd_copy(s_rule_b[s_nrule], BD11_KEY, b) ||
        !bd_copy(s_rule_c[s_nrule], BD11_KEY, c))
        return BD11_CAPACITY;
    s_nrule++;
    return BD11_OK;
}

u32 gv3_bd_mind_nfact(void)
{
    u32 n = 0;
    if (!bd_ready())
        return 0;
    bd_live_nfact(&n);
    return n;
}

int gv3_bd_mind_fact(u32 i, Bd11Fact *out)
{
    if (!bd_ready() || !out)
        return BD11_INVALID;
    if (!bd_load_fact(i, out))
        return BD11_MISSING;
    return BD11_OK;
}

static int bd_emit_triple(char *out, u32 cap, u32 *n, const char *s, const char *r,
                         const char *o)
{
    if (*n && !bd_append(out, cap, n, "\n"))
        return 0;
    if (!bd_append(out, cap, n, s) || !bd_append(out, cap, n, " ") ||
        !bd_append(out, cap, n, r) || !bd_append(out, cap, n, " ") ||
        !bd_append(out, cap, n, o))
        return 0;
    return 1;
}

static int bd_contains_ieq_word(const char *hay, const char *needle)
{
    u32 i, j, nlen;
    char a, b;
    if (!hay || !needle || !needle[0])
        return 0;
    nlen = bd_len(needle);
    for (i = 0; hay[i]; i++) {
        for (j = 0; j < nlen && hay[i + j]; j++) {
            a = bd_low(hay[i + j]);
            b = bd_low(needle[j]);
            if (a != b)
                break;
        }
        if (j == nlen)
            return 1;
    }
    return 0;
}

int gv3_bd_mind_retrieve(const char *query, char *out, u32 cap)
{
    char tok[BD11_TOK_N][BD11_TOK_LEN];
    Bd11Fact f;
    u32 ntok, i, span, hits = 0, n = 0, live = 0;
    int rc;

    if (!out || cap < 8)
        return BD11_INVALID;
    out[0] = 0;
    if (!bd_ready() || !query || !query[0])
        return BD11_INVALID;
    if (s_acquiring)
        return BD11_INVALID;

    /* Bound retriever is authoritative. Abstain stays abstain. */
    if (s_retrieve_bound && s_retrieve) {
        rc = s_retrieve(query, out, cap);
        if (rc == BD11_OK && out[0])
            return BD11_OK;
        out[0] = 0;
        return rc == BD11_INVALID ? BD11_INVALID : BD11_ABSTAIN;
    }

    bd_live_nfact(&live);
    if (!live)
        return BD11_MISSING;

    ntok = bd_tokenize(query, tok, BD11_TOK_N);
    if (!ntok)
        return BD11_INVALID;

    span = bd_fact_span();
    for (i = 0; i < span; i++) {
        u32 directed, overlap, subject;
        if (!bd_load_fact(i, &f) || !f.live)
            continue;
        directed = bd_has_tok(tok, ntok, f.s) && bd_has_tok(tok, ntok, f.r);
        overlap = bd_content_overlap(tok, ntok, &f);
        subject = bd_has_tok(tok, ntok, f.s);
        if (!directed && overlap < 2 && !subject && !bd_has_tok(tok, ntok, f.r))
            continue;
        if (!bd_emit_triple(out, cap, &n, f.s, f.r, f.o)) {
            out[0] = 0;
            return BD11_CAPACITY;
        }
        hits++;
    }
    for (i = 0; i < s_nrule; i++) {
        if (!bd_has_tok(tok, ntok, s_rule_a[i]) || !bd_has_tok(tok, ntok, s_rule_b[i]))
            continue;
        if (!bd_emit_triple(out, cap, &n, s_rule_a[i], s_rule_b[i], s_rule_c[i])) {
            out[0] = 0;
            return BD11_CAPACITY;
        }
        hits++;
    }
    if (!hits) {
        out[0] = 0;
        return BD11_MISSING;
    }
    return BD11_OK;
}

static int bd_unique_object(const char *s, const char *r, char *o, u32 cap,
                            char *via, u32 viacap, u32 *support)
{
    Bd11Fact f;
    u32 i, span, hits = 0;
    char found[BD11_VAL];
    found[0] = 0;
    if (via && viacap)
        via[0] = 0;
    if (support)
        *support = 0;
    if (s_mind_bound && s_mind_find) {
        const char *hit = s_mind_find(s, r);
        if (!hit || !hit[0])
            return BD11_MISSING;
        if (!bd_copy(o, cap, hit))
            return BD11_CAPACITY;
        if (support)
            *support = 1;
        return BD11_OK;
    }
    span = bd_fact_span();
    for (i = 0; i < span; i++) {
        if (!bd_load_fact(i, &f) || !f.live)
            continue;
        if (!bd_ieq(f.s, s) || !bd_ieq(f.r, r))
            continue;
        if (!hits) {
            bd_copy(found, BD11_VAL, f.o);
            hits = 1;
        } else if (!bd_ieq(found, f.o)) {
            return BD11_CONFLICT;
        } else {
            hits++;
        }
    }
    if (!hits)
        return BD11_MISSING;
    if (!bd_copy(o, cap, found))
        return BD11_CAPACITY;
    if (support)
        *support = hits;
    return BD11_OK;
}

static int bd_chain_object(char tok[][BD11_TOK_LEN], u32 ntok, const char *rel,
                           Bd11Conclusion *out)
{
    Bd11Fact a, b;
    u32 i, j, span, hits = 0;
    char found_s[BD11_KEY], found_o[BD11_VAL], found_via[BD11_KEY];
    found_s[0] = 0;
    found_o[0] = 0;
    found_via[0] = 0;
    span = bd_fact_span();
    for (i = 0; i < span; i++) {
        if (!bd_load_fact(i, &a) || !a.live)
            continue;
        if (!bd_has_tok(tok, ntok, a.s))
            continue;
        for (j = 0; j < span; j++) {
            if (!bd_load_fact(j, &b) || !b.live)
                continue;
            if (!bd_ieq(b.s, a.o) || !bd_ieq(b.r, rel))
                continue;
            if (!hits) {
                bd_copy(found_s, BD11_KEY, a.s);
                bd_copy(found_o, BD11_VAL, b.o);
                bd_copy(found_via, BD11_KEY, a.o);
                hits = 1;
            } else if (!bd_ieq(found_o, b.o) || !bd_ieq(found_s, a.s)) {
                return BD11_CONFLICT;
            } else {
                hits++;
            }
        }
    }
    if (!hits)
        return BD11_MISSING;
    bd_copy(out->s, BD11_KEY, found_s);
    bd_copy(out->r, BD11_KEY, rel);
    bd_copy(out->o, BD11_VAL, found_o);
    bd_copy(out->via, BD11_KEY, found_via);
    out->hops = 2;
    out->support = hits;
    return BD11_OK;
}

static int bd_rule_object(char tok[][BD11_TOK_LEN], u32 ntok, Bd11Conclusion *out)
{
    u32 i, hits = 0;
    char found_o[BD11_VAL];
    found_o[0] = 0;
    for (i = 0; i < s_nrule; i++) {
        if (!bd_has_tok(tok, ntok, s_rule_a[i]) || !bd_has_tok(tok, ntok, s_rule_b[i]))
            continue;
        if (!hits) {
            bd_copy(found_o, BD11_VAL, s_rule_c[i]);
            bd_copy(out->s, BD11_KEY, s_rule_a[i]);
            bd_copy(out->r, BD11_KEY, s_rule_b[i]);
            hits = 1;
        } else if (!bd_ieq(found_o, s_rule_c[i])) {
            return BD11_CONFLICT;
        } else {
            hits++;
        }
    }
    if (!hits)
        return BD11_MISSING;
    bd_copy(out->o, BD11_VAL, found_o);
    out->via[0] = 0;
    out->hops = 1;
    out->support = hits;
    return BD11_OK;
}

int gv3_bd_mind_reason(const char *query, const char *retrieved,
                       Bd11Conclusion *out)
{
    char tok[BD11_TOK_N][BD11_TOK_LEN];
    Bd11Fact f;
    u32 ntok, i, span, directed = 0, best_score = 0, best_i = 0, ties = 0;
    char o[BD11_VAL];
    u32 support = 0;
    int rc;
    char ignore[8];

    if (!out)
        return BD11_INVALID;
    bd_zero(out, (u32)sizeof(*out));
    if (!bd_ready() || !query || !query[0])
        return BD11_INVALID;
    if (s_acquiring)
        return BD11_INVALID;
    if (!retrieved || !retrieved[0])
        return BD11_MISSING;

    ntok = bd_tokenize(query, tok, BD11_TOK_N);
    if (!ntok)
        return BD11_INVALID;

    span = bd_fact_span();
    for (i = 0; i < span; i++) {
        if (!bd_load_fact(i, &f) || !f.live)
            continue;
        if (!(bd_has_tok(tok, ntok, f.s) && bd_has_tok(tok, ntok, f.r)))
            continue;
        rc = bd_unique_object(f.s, f.r, o, BD11_VAL, ignore, sizeof ignore, &support);
        if (rc == BD11_CONFLICT)
            return BD11_CONFLICT;
        if (rc != BD11_OK)
            continue;
        directed++;
        bd_copy(out->s, BD11_KEY, f.s);
        bd_copy(out->r, BD11_KEY, f.r);
        bd_copy(out->o, BD11_VAL, o);
        out->via[0] = 0;
        out->hops = 1;
        out->support = support;
    }
    if (directed == 1) {
        if (!bd_contains_ieq_word(retrieved, out->o))
            return BD11_MISSING;
        return BD11_OK;
    }
    if (directed > 1) {
        /* Multiple distinct directed subjects/relations: require unique pair. */
        char s0[BD11_KEY], r0[BD11_KEY], o0[BD11_VAL];
        u32 same = 1;
        bd_copy(s0, BD11_KEY, out->s);
        bd_copy(r0, BD11_KEY, out->r);
        bd_copy(o0, BD11_VAL, out->o);
        for (i = 0; i < span; i++) {
            if (!bd_load_fact(i, &f) || !f.live)
                continue;
            if (!(bd_has_tok(tok, ntok, f.s) && bd_has_tok(tok, ntok, f.r)))
                continue;
            if (!bd_ieq(f.s, s0) || !bd_ieq(f.r, r0) || !bd_ieq(f.o, o0))
                same = 0;
        }
        if (!same)
            return BD11_CONFLICT;
        if (!bd_contains_ieq_word(retrieved, out->o))
            return BD11_MISSING;
        return BD11_OK;
    }

    /* One-hop chain: query names subject and target relation. */
    for (i = 0; i < ntok; i++) {
        if (bd_stop(tok[i]))
            continue;
        rc = bd_chain_object(tok, ntok, tok[i], out);
        if (rc == BD11_OK) {
            if (!bd_contains_ieq_word(retrieved, out->o))
                return BD11_MISSING;
            return BD11_OK;
        }
        if (rc == BD11_CONFLICT)
            return BD11_CONFLICT;
    }

    rc = bd_rule_object(tok, ntok, out);
    if (rc == BD11_CONFLICT)
        return rc;
    if (rc == BD11_OK) {
        if (!bd_contains_ieq_word(retrieved, out->o))
            return BD11_MISSING;
        return BD11_OK;
    }

    /* Overlap fallback: unique best fact with score >= 2. */
    for (i = 0; i < span; i++) {
        u32 score;
        if (!bd_load_fact(i, &f) || !f.live)
            continue;
        score = bd_content_overlap(tok, ntok, &f);
        if (score > best_score) {
            best_score = score;
            best_i = i;
            ties = 1;
        } else if (score && score == best_score) {
            ties++;
        }
    }
    if (best_score >= 2 && ties == 1 && bd_load_fact(best_i, &f)) {
        rc = bd_unique_object(f.s, f.r, o, BD11_VAL, ignore, sizeof ignore, &support);
        if (rc != BD11_OK)
            return rc;
        bd_copy(out->s, BD11_KEY, f.s);
        bd_copy(out->r, BD11_KEY, f.r);
        bd_copy(out->o, BD11_VAL, o);
        out->hops = 1;
        out->support = support;
        if (!bd_contains_ieq_word(retrieved, out->o))
            return BD11_MISSING;
        return BD11_OK;
    }
    if (ties > 1)
        return BD11_CONFLICT;
    return BD11_MISSING;
}

int gv3_bd_mind_compose(const char *query, const Bd11Conclusion *reasoned,
                        char *answer, u32 cap)
{
    if (!answer || cap < 2)
        return BD11_INVALID;
    answer[0] = 0;
    if (!query || !query[0] || !reasoned || !reasoned->o[0])
        return BD11_MISSING;
    if (!bd_copy(answer, cap, reasoned->o))
        return BD11_CAPACITY;
    return BD11_OK;
}

int gv3_bd_mind_verify(const char *query, const char *answer)
{
    char retrieved[BD11_TRACE];
    Bd11Conclusion again;
    char expect[BD11_ANS];
    int rc;

    if (!query || !query[0] || !answer || !answer[0])
        return BD11_UNVERIFIED;
    retrieved[0] = 0;
    rc = gv3_bd_mind_retrieve(query, retrieved, sizeof retrieved);
    if (rc != BD11_OK)
        return BD11_UNVERIFIED;
    rc = gv3_bd_mind_reason(query, retrieved, &again);
    if (rc != BD11_OK || !again.o[0])
        return BD11_UNVERIFIED;
    rc = gv3_bd_mind_compose(query, &again, expect, sizeof expect);
    if (rc != BD11_OK)
        return BD11_UNVERIFIED;
    if (!bd_ieq(expect, answer))
        return BD11_UNVERIFIED;
    /* Independent re-lookup of the reasoned triple. */
    {
        char o[BD11_VAL];
        char via[BD11_KEY];
        u32 support = 0;
        rc = bd_unique_object(again.s, again.r, o, BD11_VAL, via, sizeof via, &support);
        if (again.hops <= 1) {
            if (rc != BD11_OK || !bd_ieq(o, answer)) {
                u32 ri, rule_hit = 0;
                for (ri = 0; ri < s_nrule; ri++) {
                    if (bd_ieq(s_rule_a[ri], again.s) && bd_ieq(s_rule_b[ri], again.r) &&
                        bd_ieq(s_rule_c[ri], answer))
                        rule_hit = 1;
                }
                if (!rule_hit)
                    return BD11_UNVERIFIED;
            }
        } else {
            /* Chain: subject-via and via-relation-object must both exist. */
            char mid_o[BD11_VAL];
            rc = bd_unique_object(again.s, again.r, mid_o, BD11_VAL, via, sizeof via, &support);
            if (rc == BD11_OK) {
                if (!bd_ieq(mid_o, answer) && !bd_ieq(again.o, answer))
                    return BD11_UNVERIFIED;
            } else {
                Bd11Fact f;
                u32 i, span, saw_via = 0, saw_obj = 0;
                span = bd_fact_span();
                for (i = 0; i < span; i++) {
                    if (!bd_load_fact(i, &f) || !f.live)
                        continue;
                    if (bd_ieq(f.s, again.s) && bd_ieq(f.o, again.via))
                        saw_via = 1;
                    if (bd_ieq(f.s, again.via) && bd_ieq(f.r, again.r) && bd_ieq(f.o, answer))
                        saw_obj = 1;
                }
                if (!saw_via || !saw_obj)
                    return BD11_UNVERIFIED;
            }
        }
    }
    return BD11_OK;
}

int gv3_bd_mind_run(const char *query, Bd11Trace *tr)
{
    int rc;
    if (!tr)
        return BD11_INVALID;
    bd_zero(tr, (u32)sizeof(*tr));
    if (!query || !query[0]) {
        tr->retrieve_rc = BD11_INVALID;
        bd_copy(tr->why, BD11_WHY, "empty query");
        return BD11_INVALID;
    }

    tr->retrieve_rc = gv3_bd_mind_retrieve(query, tr->retrieved, BD11_TRACE);
    if (tr->retrieve_rc != BD11_OK) {
        tr->reason_rc = BD11_ABSTAIN;
        tr->compose_rc = BD11_ABSTAIN;
        tr->verify_rc = BD11_ABSTAIN;
        tr->accepted = 0;
        tr->answer[0] = 0;
        bd_copy(tr->why, BD11_WHY,
                tr->retrieve_rc == BD11_MISSING ? "missing knowledge" : "retrieve abstained");
        return tr->retrieve_rc == BD11_INVALID ? BD11_INVALID : BD11_ABSTAIN;
    }

    {
        Bd11Conclusion conc;
        tr->reason_rc = gv3_bd_mind_reason(query, tr->retrieved, &conc);
        if (tr->reason_rc != BD11_OK) {
            tr->compose_rc = BD11_ABSTAIN;
            tr->verify_rc = BD11_ABSTAIN;
            tr->accepted = 0;
            tr->answer[0] = 0;
            bd_copy(tr->why, BD11_WHY,
                    tr->reason_rc == BD11_CONFLICT ? "conflicting knowledge" : "reason abstained");
            return BD11_ABSTAIN;
        }
        bd_copy(tr->reasoned, BD11_ANS, conc.o);
        tr->compose_rc = gv3_bd_mind_compose(query, &conc, tr->composed, BD11_ANS);
        if (tr->compose_rc != BD11_OK) {
            tr->verify_rc = BD11_ABSTAIN;
            tr->accepted = 0;
            tr->answer[0] = 0;
            bd_copy(tr->why, BD11_WHY, "compose abstained");
            return BD11_ABSTAIN;
        }
    }

    tr->verify_rc = gv3_bd_mind_verify(query, tr->composed);
    if (tr->verify_rc != BD11_OK) {
        tr->accepted = 0;
        tr->answer[0] = 0;
        bd_copy(tr->why, BD11_WHY, "unverified answer rejected");
        return BD11_UNVERIFIED;
    }

    rc = bd_copy(tr->answer, BD11_ANS, tr->composed) ? BD11_OK : BD11_CAPACITY;
    if (rc != BD11_OK) {
        tr->accepted = 0;
        tr->answer[0] = 0;
        bd_copy(tr->why, BD11_WHY, "answer capacity");
        return BD11_CAPACITY;
    }
    tr->accepted = 1;
    bd_copy(tr->why, BD11_WHY, "verified");
    return BD11_OK;
}

int gv3_bd_mind_ask(const char *query, char *answer, u32 cap)
{
    Bd11Trace tr;
    int rc;
    if (!answer || cap < 2)
        return BD11_INVALID;
    answer[0] = 0;
    rc = gv3_bd_mind_run(query, &tr);
    if (rc != BD11_OK || !tr.accepted || tr.verify_rc != BD11_OK) {
        answer[0] = 0;
        return rc == BD11_OK ? BD11_UNVERIFIED : rc;
    }
    if (!bd_copy(answer, cap, tr.answer)) {
        answer[0] = 0;
        return BD11_CAPACITY;
    }
    return BD11_OK;
}

int gv3_bd_mind_wired(void)
{
    return 0;
}

int gv3_bd_mind_ollama_used(void)
{
    return 0;
}

int gv3_bd_mind_cloud_used(void)
{
    return 0;
}

u32 gv3_bd_mind_dep_report(char *out, u32 cap)
{
    static const char *k_name[BD11_DEP_N] = {
        "BD01", "BD02", "BD03", "BD04", "BD05",
        "BD06", "BD07", "BD08", "BD09", "BD10"
    };
    u32 i, n = 0;
    if (!out || cap < 16)
        return 0;
    out[0] = 0;
    for (i = 0; i < BD11_DEP_N; i++) {
        u32 id = i + 1u;
        int hdr = gv3_bd_mind_header_present(id);
        int src = bd_source_present(id);
        int wired = 0;
        if (id == 7 && s_retrieve_bound)
            wired = 1;
        if (i && !bd_append(out, cap, &n, "\n"))
            return 0;
        if (!bd_append(out, cap, &n, k_name[i]) || !bd_append(out, cap, &n, "="))
            return 0;
        if (wired) {
            if (!bd_append(out, cap, &n, "BOUND"))
                return 0;
        } else {
            if (!bd_append(out, cap, &n, "NOT_WIRED"))
                return 0;
        }
        if (!bd_append(out, cap, &n, hdr ? " HEADER_PRESENT" : " HEADER_ABSENT"))
            return 0;
        if (!bd_append(out, cap, &n, src ? " SOURCE_PRESENT" : " SOURCE_ABSENT"))
            return 0;
    }
    if (!bd_append(out, cap, &n, "\nMIND_API_READ=1 MIND_LINKED=0 MIND_WIRED=0"))
        return 0;
    if (!bd_append(out, cap, &n, "\nKNOWLEDGE_API_READ=1 KNOWLEDGE_LINKED=0"))
        return 0;
    if (!bd_append(out, cap, &n, "\nDIGEST_API_READ=1 DIGEST_LINKED=0"))
        return 0;
    if (!bd_append(out, cap, &n, s_mind_bound ? "\nMIND_BIND=1" : "\nMIND_BIND=0"))
        return 0;
    if (!bd_append(out, cap, &n, s_retrieve_bound ? "\nRETRIEVE_BIND=1" : "\nRETRIEVE_BIND=0"))
        return 0;
    if (!bd_append(out, cap, &n, s_knowledge_bound ? "\nKNOWLEDGE_BIND=1" : "\nKNOWLEDGE_BIND=0"))
        return 0;
    if (!bd_append(out, cap, &n, s_teacher_bound ? "\nTEACHER_BIND=1" : "\nTEACHER_BIND=0"))
        return 0;
    if (!bd_append(out, cap, &n, s_teachers_disabled ? "\nTEACHERS_DISABLED=1" : "\nTEACHERS_DISABLED=0"))
        return 0;
    if (!bd_append(out, cap, &n, "\nOLLAMA_USED=0 CLOUD_USED=0"))
        return 0;
    return n;
}
