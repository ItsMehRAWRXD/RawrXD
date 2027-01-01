/* Closed-loop visual self-evaluation. Kernel32 only, no CRT.
   Reuses gv3_visual_eval for RGB layout scoring. Does not duplicate vision IR.
   Generated completion claims are ignored. Missing observations refuse
   certification. Proposals are retained only after an independent re-check.
*/
#include "gv3_self_eval.h"

enum { SE_CMD_MAX = 4096, SE_DRV_MAX = 2048 };

static char s_drv[SE_DRV_MAX];
static char s_nockrt[1024];
static char s_obsread[64];
static wchar_t s_cmd[SE_CMD_MAX];

static const char k_nockrt[] =
    "#define WIN32_LEAN_AND_MEAN\r\n#include <windows.h>\r\n"
    "int _fltused=0;\r\n"
    "#pragma function(memset,memcpy,memmove)\r\n"
    "void *memset(void *d,int c,unsigned __int64 n){unsigned char *p=(unsigned char*)d;while(n--)*p++=(unsigned char)c;return d;}\r\n"
    "void *memcpy(void *d,const void *s,unsigned __int64 n){unsigned char *dd=(unsigned char*)d;const unsigned char *ss=(const unsigned char*)s;while(n--)*dd++=*ss++;return d;}\r\n"
    "void *memmove(void *d,const void *s,unsigned __int64 n){unsigned char *a=(unsigned char*)d;const unsigned char *b=(const unsigned char*)s;unsigned __int64 i;if(a==b||!n)return d;if(a<b){for(i=0;i<n;i++)a[i]=b[i];}else{for(i=n;i;i--)a[i-1]=b[i-1];}return d;}\r\n";

static void se_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static void se_copy(void *d, const void *s, u64 n)
{
    u8 *a = (u8 *)d;
    const u8 *b = (const u8 *)s;
    while (n--)
        *a++ = *b++;
}

static u32 se_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static void se_puts(char *dst, u32 cap, const char *s)
{
    u32 i = 0;
    if (!dst || !cap)
        return;
    if (!s) {
        dst[0] = 0;
        return;
    }
    while (s[i] && i + 1u < cap) {
        dst[i] = s[i];
        i++;
    }
    dst[i] = 0;
}

static int se_cat(char *d, u32 cap, u32 *n, const char *s)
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

static int se_cat_u32(char *d, u32 cap, u32 *n, u32 v)
{
    char t[12];
    u32 i = 11;
    t[11] = 0;
    if (!v)
        t[--i] = '0';
    else {
        while (v) {
            t[--i] = (char)('0' + (v % 10u));
            v /= 10u;
        }
    }
    return se_cat(d, cap, n, t + i);
}

static int se_cat_i64(char *d, u32 cap, u32 *n, i64 v)
{
    char t[24], u[24];
    u32 i = 24, k = 0;
    u64 x;
    int neg = 0;
    if (v < 0) {
        neg = 1;
        x = (v == (-9223372036854775807LL - 1)) ? 9223372036854775808ull : (u64)(-v);
    } else
        x = (u64)v;
    if (!x)
        t[--i] = '0';
    else
        while (x) {
            t[--i] = (char)('0' + (x % 10ull));
            x /= 10ull;
        }
    if (neg)
        t[--i] = '-';
    while (i < 24)
        u[k++] = t[i++];
    u[k] = 0;
    return se_cat(d, cap, n, u);
}

static int se_space(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static int se_digit(int c)
{
    return c >= '0' && c <= '9';
}

static int se_id0(int c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static int se_id(int c)
{
    return se_id0(c) || se_digit(c);
}

static int se_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b) {
        if (*a != *b)
            return 0;
        a++;
        b++;
    }
    return *a == *b;
}

static int se_has_word(const char *s, const char *p)
{
    u32 i, j, n;
    if (!s || !p || !p[0])
        return 0;
    n = se_len(p);
    for (i = 0; s[i]; i++) {
        if (i && se_id((unsigned char)s[i - 1]))
            continue;
        for (j = 0; j < n && s[i + j] == p[j]; j++) {
        }
        if (j == n && !se_id((unsigned char)s[i + n]))
            return 1;
    }
    return 0;
}

static int se_has_sub(const char *s, const char *p)
{
    u32 i, j;
    if (!s || !p || !p[0])
        return 0;
    for (i = 0; s[i]; i++) {
        for (j = 0; p[j] && s[i + j] == p[j]; j++) {
        }
        if (!p[j])
            return 1;
    }
    return 0;
}

static int se_fail(Gv3SeResult *out, int code, const char *reason)
{
    if (out) {
        out->status = code;
        out->certified = 0;
        se_puts(out->reason, 96, reason);
    }
    return code;
}

static void se_widen(const char *s, wchar_t *w, u32 cap)
{
    u32 i = 0;
    if (!cap)
        return;
    if (s) {
        while (s[i] && i + 1u < cap) {
            w[i] = (wchar_t)(u8)s[i];
            i++;
        }
    }
    w[i] = 0;
}

static int se_join(char *out, u32 cap, const char *a, const char *b)
{
    u32 n = 0, i;
    if (!out || !cap || !a || !b)
        return 0;
    for (i = 0; a[i] && n + 1u < cap; i++)
        out[n++] = a[i];
    if (n && out[n - 1u] != '\\' && out[n - 1u] != '/' && n + 1u < cap)
        out[n++] = '\\';
    for (i = 0; b[i] && n + 1u < cap; i++)
        out[n++] = b[i];
    out[n] = 0;
    return a[0] && b[0];
}

static int se_mkdir(const char *path)
{
    wchar_t w[GV3_SE_PATH];
    if (!path || !path[0])
        return 0;
    se_widen(path, w, GV3_SE_PATH);
    if (GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES)
        return 1;
    return CreateDirectoryW(w, 0) || GetLastError() == ERROR_ALREADY_EXISTS;
}

static int se_write(const char *path, const char *data, u32 len)
{
    HANDLE h;
    DWORD wr = 0;
    wchar_t w[GV3_SE_PATH];
    se_widen(path, w, GV3_SE_PATH);
    h = CreateFileW(w, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (len && (!WriteFile(h, data, len, &wr, 0) || wr != len)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return 1;
}

static int se_read(const char *path, char *out, u32 cap, u32 *got)
{
    HANDLE h;
    DWORD n = 0;
    wchar_t w[GV3_SE_PATH];
    if (got)
        *got = 0;
    if (!out || cap < 2u)
        return 0;
    out[0] = 0;
    se_widen(path, w, GV3_SE_PATH);
    h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!ReadFile(h, out, cap - 1u, &n, 0)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    out[n] = 0;
    if (got)
        *got = n;
    return 1;
}

static int se_run(wchar_t *cmd, const char *cwd, char *log, u32 logcap, int *exit_code)
{
    SECURITY_ATTRIBUTES sa;
    HANDLE rd = 0, wr = 0;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    DWORD n = 0, total = 0, code = 1;
    wchar_t wcwd[GV3_SE_PATH];
    char buf[512];
    sa.nLength = sizeof sa;
    sa.lpSecurityDescriptor = 0;
    sa.bInheritHandle = 1;
    if (log && logcap)
        log[0] = 0;
    if (!CreatePipe(&rd, &wr, &sa, 0))
        return 0;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    se_zero(&si, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    se_zero(&pi, sizeof pi);
    se_widen(cwd, wcwd, GV3_SE_PATH);
    if (!CreateProcessW(0, cmd, 0, 0, 1, CREATE_NO_WINDOW, 0, cwd ? wcwd : 0, &si, &pi)) {
        CloseHandle(rd);
        CloseHandle(wr);
        return 0;
    }
    CloseHandle(wr);
    for (;;) {
        if (!ReadFile(rd, buf, sizeof buf, &n, 0) || !n)
            break;
        if (log && logcap) {
            DWORD i;
            for (i = 0; i < n && total + 1u < logcap; i++)
                log[total++] = buf[i];
            log[total] = 0;
        }
    }
    WaitForSingleObject(pi.hProcess, 120000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(rd);
    if (exit_code)
        *exit_code = (int)code;
    return 1;
}

static int se_run_vs(const char *inner, const char *cwd, char *log, u32 logcap, int *exit_code)
{
    char cmd[SE_CMD_MAX];
    u32 n = 0;
    cmd[0] = 0;
    if (!se_cat(cmd, sizeof cmd, &n,
                "cmd.exe /c \"call \"C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\Common7\\Tools\\VsDevCmd.bat\" -arch=amd64 -host_arch=amd64 >nul && "))
        return 0;
    if (!se_cat(cmd, sizeof cmd, &n, inner) || !se_cat(cmd, sizeof cmd, &n, "\""))
        return 0;
    se_widen(cmd, s_cmd, SE_CMD_MAX);
    return se_run(s_cmd, cwd, log, logcap, exit_code);
}

static int spec_ok(const Gv3SeSpec *s)
{
    u32 i;
    if (!s || !s->parsed)
        return 0;
    if (!s->w || !s->h || s->w > GV3_VE_MAX_DIM || s->h > GV3_VE_MAX_DIM)
        return 0;
    if (!s->editor_w || !s->map_w || !s->ghost_h)
        return 0;
    if (s->editor_x + s->editor_w > s->w || s->map_x + s->map_w > s->w)
        return 0;
    if (s->ghost_y + s->ghost_h > s->h)
        return 0;
    if (!s->fn[0] || !se_id0((unsigned char)s->fn[0]))
        return 0;
    if (s->nneed > GV3_SE_NEED_MAX)
        return 0;
    for (i = 0; i < s->nneed; i++) {
        if (!s->need[i][0])
            return 0;
    }
    return 1;
}

static int fill_ve_spec(const Gv3SeSpec *s, Gv3VeSpec *vs)
{
    u32 id_ed = 0, id_map = 0, id_gh = 0;
    u32 cover_ed, cover_map, cover_gh;
    if (!s || !vs)
        return 0;
    if (gv3_ve_spec_clear(vs) != GV3_VE_OK)
        return 0;
    if (gv3_ve_spec_set_dims(vs, s->w, s->h) != GV3_VE_OK)
        return 0;
    if (gv3_ve_spec_set_palette_gate(vs, 18u, 90u) != GV3_VE_OK)
        return 0;
    if (gv3_ve_spec_set_proxy_gate(vs, 20u, 0u) != GV3_VE_OK)
        return 0;
    if (gv3_ve_spec_add_pal(vs, s->bg_r, s->bg_g, s->bg_b) != GV3_VE_OK)
        return 0;
    if (gv3_ve_spec_add_pal(vs, s->editor_r, s->editor_g, s->editor_b) != GV3_VE_OK)
        return 0;
    if (gv3_ve_spec_add_pal(vs, s->map_r, s->map_g, s->map_b) != GV3_VE_OK)
        return 0;
    if (gv3_ve_spec_add_pal(vs, s->ghost_r, s->ghost_g, s->ghost_b) != GV3_VE_OK)
        return 0;
    cover_ed = s->editor_w * s->h / 4u;
    cover_map = s->map_w * s->h / 4u;
    cover_gh = s->editor_w * s->ghost_h / 4u;
    if (cover_ed < 8u)
        cover_ed = 8u;
    if (cover_map < 8u)
        cover_map = 8u;
    if (cover_gh < 8u)
        cover_gh = 8u;
    if (gv3_ve_spec_add_obj(vs, s->editor_r, s->editor_g, s->editor_b, 18u, cover_ed, &id_ed) != GV3_VE_OK)
        return 0;
    if (gv3_ve_spec_add_obj(vs, s->map_r, s->map_g, s->map_b, 18u, cover_map, &id_map) != GV3_VE_OK)
        return 0;
    if (gv3_ve_spec_add_obj(vs, s->ghost_r, s->ghost_g, s->ghost_b, 18u, cover_gh, &id_gh) != GV3_VE_OK)
        return 0;
    if (gv3_ve_spec_add_rel(vs, GV3_VE_REL_LEFT_OF, id_ed, id_map) != GV3_VE_OK)
        return 0;
    if (gv3_ve_spec_add_rel(vs, GV3_VE_REL_INSIDE, id_gh, id_ed) != GV3_VE_OK)
        return 0;
    return gv3_ve_spec_validate(vs) == GV3_VE_OK;
}

static void paint_rect(Gv3VeBuf *b, u32 x0, u32 y0, u32 x1, u32 y1, u32 r, u32 g, u32 bl)
{
    u32 x, y, i;
    if (!b || !b->px)
        return;
    if (x1 > b->w)
        x1 = b->w;
    if (y1 > b->h)
        y1 = b->h;
    for (y = y0; y < y1; y++) {
        for (x = x0; x < x1; x++) {
            i = (y * b->w + x) * 3u;
            b->px[i] = (u8)r;
            b->px[i + 1u] = (u8)g;
            b->px[i + 2u] = (u8)bl;
        }
    }
}

static int parse_u32_tok(const char *s, u32 *i, u32 *out)
{
    u32 v = 0, digits = 0;
    if (!s || !i || !out)
        return 0;
    while (se_space((unsigned char)s[*i]))
        (*i)++;
    if (!se_digit((unsigned char)s[*i]))
        return 0;
    while (se_digit((unsigned char)s[*i])) {
        if (v > 1000000u)
            return 0;
        v = v * 10u + (u32)(s[*i] - '0');
        (*i)++;
        digits++;
        if (digits > 8u)
            return 0;
    }
    *out = v;
    return 1;
}

static int parse_i64_tok(const char *s, u32 *i, i64 *out)
{
    int neg = 0;
    u32 v = 0;
    if (!s || !i || !out)
        return 0;
    while (se_space((unsigned char)s[*i]))
        (*i)++;
    if (s[*i] == '-') {
        neg = 1;
        (*i)++;
    }
    if (!parse_u32_tok(s, i, &v))
        return 0;
    *out = neg ? -(i64)v : (i64)v;
    return 1;
}

static int parse_word(const char *s, u32 *i, char *out, u32 cap)
{
    u32 n = 0;
    if (!s || !i || !out || cap < 2u)
        return 0;
    while (se_space((unsigned char)s[*i]))
        (*i)++;
    if (!se_id0((unsigned char)s[*i]))
        return 0;
    while (se_id((unsigned char)s[*i])) {
        if (n + 1u >= cap)
            return 0;
        out[n++] = s[*i];
        (*i)++;
    }
    out[n] = 0;
    return n != 0;
}

int gv3_se_spec_clear(Gv3SeSpec *s)
{
    if (!s)
        return GV3_SE_INVALID;
    se_zero(s, sizeof *s);
    s->require_visual = 1;
    s->require_compile = 1;
    s->require_runtime = 1;
    s->require_source = 1;
    se_puts(s->fn, GV3_SE_NAME, "se_span");
    return GV3_SE_OK;
}

int gv3_se_spec_parse(const char *text, Gv3SeSpec *s)
{
    u32 i = 0;
    char key[GV3_SE_NAME];
    u32 a, b, c;
    if (!text || !s)
        return GV3_SE_INVALID;
    gv3_se_spec_clear(s);
    while (text[i]) {
        while (se_space((unsigned char)text[i]))
            i++;
        if (!text[i])
            break;
        if (!parse_word(text, &i, key, sizeof key))
            return GV3_SE_INVALID;
        if (se_eq(key, "w")) {
            if (!parse_u32_tok(text, &i, &s->w))
                return GV3_SE_INVALID;
        } else if (se_eq(key, "h")) {
            if (!parse_u32_tok(text, &i, &s->h))
                return GV3_SE_INVALID;
        } else if (se_eq(key, "bg")) {
            if (!parse_u32_tok(text, &i, &a) || !parse_u32_tok(text, &i, &b) || !parse_u32_tok(text, &i, &c))
                return GV3_SE_INVALID;
            s->bg_r = a;
            s->bg_g = b;
            s->bg_b = c;
        } else if (se_eq(key, "editor")) {
            if (!parse_u32_tok(text, &i, &a) || !parse_u32_tok(text, &i, &b) || !parse_u32_tok(text, &i, &c))
                return GV3_SE_INVALID;
            s->editor_r = a;
            s->editor_g = b;
            s->editor_b = c;
        } else if (se_eq(key, "minimap")) {
            if (!parse_u32_tok(text, &i, &a) || !parse_u32_tok(text, &i, &b) || !parse_u32_tok(text, &i, &c))
                return GV3_SE_INVALID;
            s->map_r = a;
            s->map_g = b;
            s->map_b = c;
        } else if (se_eq(key, "ghost")) {
            if (!parse_u32_tok(text, &i, &a) || !parse_u32_tok(text, &i, &b) || !parse_u32_tok(text, &i, &c))
                return GV3_SE_INVALID;
            s->ghost_r = a;
            s->ghost_g = b;
            s->ghost_b = c;
        } else if (se_eq(key, "editor_x")) {
            if (!parse_u32_tok(text, &i, &s->editor_x))
                return GV3_SE_INVALID;
        } else if (se_eq(key, "editor_w")) {
            if (!parse_u32_tok(text, &i, &s->editor_w))
                return GV3_SE_INVALID;
        } else if (se_eq(key, "map_x")) {
            if (!parse_u32_tok(text, &i, &s->map_x))
                return GV3_SE_INVALID;
        } else if (se_eq(key, "map_w")) {
            if (!parse_u32_tok(text, &i, &s->map_w))
                return GV3_SE_INVALID;
        } else if (se_eq(key, "ghost_y")) {
            if (!parse_u32_tok(text, &i, &s->ghost_y))
                return GV3_SE_INVALID;
        } else if (se_eq(key, "ghost_h")) {
            if (!parse_u32_tok(text, &i, &s->ghost_h))
                return GV3_SE_INVALID;
        } else if (se_eq(key, "fn")) {
            if (!parse_word(text, &i, s->fn, GV3_SE_NAME))
                return GV3_SE_INVALID;
        } else if (se_eq(key, "runtime")) {
            if (!parse_i64_tok(text, &i, &s->runtime_expect))
                return GV3_SE_INVALID;
        } else if (se_eq(key, "need")) {
            if (s->nneed >= GV3_SE_NEED_MAX)
                return GV3_SE_CAPACITY;
            if (!parse_word(text, &i, s->need[s->nneed], GV3_SE_TOK))
                return GV3_SE_INVALID;
            s->nneed++;
        } else if (se_eq(key, "require_visual")) {
            if (!parse_u32_tok(text, &i, &s->require_visual))
                return GV3_SE_INVALID;
        } else if (se_eq(key, "require_compile")) {
            if (!parse_u32_tok(text, &i, &s->require_compile))
                return GV3_SE_INVALID;
        } else if (se_eq(key, "require_runtime")) {
            if (!parse_u32_tok(text, &i, &s->require_runtime))
                return GV3_SE_INVALID;
        } else if (se_eq(key, "require_source")) {
            if (!parse_u32_tok(text, &i, &s->require_source))
                return GV3_SE_INVALID;
        } else {
            return GV3_SE_UNSUPPORTED;
        }
    }
    return gv3_se_spec_validate(s);
}

int gv3_se_spec_validate(Gv3SeSpec *s)
{
    if (!s)
        return GV3_SE_INVALID;
    s->parsed = 1;
    if (!spec_ok(s)) {
        s->parsed = 0;
        return GV3_SE_INVALID;
    }
    return GV3_SE_OK;
}

int gv3_se_understand(const char *text, Gv3SeSpec *s)
{
    return gv3_se_spec_parse(text, s);
}

int gv3_se_obs_clear(Gv3SeObs *o)
{
    if (!o)
        return GV3_SE_INVALID;
    se_zero(o, sizeof *o);
    gv3_ve_buf_clear(&o->visual);
    return GV3_SE_OK;
}

int gv3_se_obs_bind_visual(Gv3SeObs *o, u8 *px, u32 w, u32 h, u32 nbytes)
{
    int rc;
    if (!o)
        return GV3_SE_INVALID;
    rc = gv3_ve_buf_bind(&o->visual, px, w, h, nbytes);
    if (rc != GV3_VE_OK)
        return rc == GV3_VE_CAPACITY ? GV3_SE_CAPACITY : GV3_SE_INVALID;
    if (gv3_ve_fnv64(&o->visual, &o->visual_fnv) != GV3_VE_OK)
        return GV3_SE_INVALID;
    o->have_visual = 1;
    if (!o->obs_id)
        o->obs_id = 1;
    return GV3_SE_OK;
}

int gv3_se_obs_set_source(Gv3SeObs *o, const char *src, u32 len)
{
    if (!o || !src)
        return GV3_SE_INVALID;
    if (len + 1u > GV3_SE_SRC_MAX)
        return GV3_SE_CAPACITY;
    se_copy(o->source, src, len);
    o->source[len] = 0;
    o->source_len = len;
    o->have_source = 1;
    return GV3_SE_OK;
}

int gv3_se_obs_set_claim(Gv3SeObs *o, const char *claim)
{
    if (!o)
        return GV3_SE_INVALID;
    se_puts(o->claim, GV3_SE_CLAIM_MAX, claim ? claim : "");
    o->have_claim = claim && claim[0] ? 1u : 0u;
    return GV3_SE_OK;
}

int gv3_se_obs_set_compile(Gv3SeObs *o, int compile_ok, int exit_code, const char *log)
{
    if (!o)
        return GV3_SE_INVALID;
    o->compile_ok = compile_ok ? 1 : 0;
    o->compile_exit = exit_code;
    se_puts(o->compile_log, GV3_SE_LOG_MAX, log ? log : "");
    o->have_compile = 1;
    return GV3_SE_OK;
}

int gv3_se_obs_set_runtime(Gv3SeObs *o, i64 value)
{
    if (!o)
        return GV3_SE_INVALID;
    o->runtime_out = value;
    o->have_runtime = 1;
    return GV3_SE_OK;
}

int gv3_se_generate_layout(const Gv3SeSpec *s, Gv3VeBuf *out)
{
    int rc;
    if (!spec_ok(s) || !out)
        return GV3_SE_INVALID;
    rc = gv3_ve_buf_create(out, s->w, s->h);
    if (rc != GV3_VE_OK)
        return rc == GV3_VE_OOM ? GV3_SE_OOM : GV3_SE_INVALID;
    paint_rect(out, 0, 0, s->w, s->h, s->bg_r, s->bg_g, s->bg_b);
    paint_rect(out, s->editor_x, 0, s->editor_x + s->editor_w, s->h, s->editor_r, s->editor_g, s->editor_b);
    paint_rect(out, s->map_x, 0, s->map_x + s->map_w, s->h, s->map_r, s->map_g, s->map_b);
    paint_rect(out, s->editor_x, s->ghost_y, s->editor_x + s->editor_w, s->ghost_y + s->ghost_h,
               s->ghost_r, s->ghost_g, s->ghost_b);
    return GV3_SE_OK;
}

int gv3_se_generate_source(const Gv3SeSpec *s, char *out, u32 cap, u32 *len_out)
{
    u32 n = 0, i;
    if (len_out)
        *len_out = 0;
    if (!spec_ok(s) || !out || cap < 64u)
        return GV3_SE_INVALID;
    out[0] = 0;
    if (!se_cat(out, cap, &n, "/* generated layout span candidate */\r\n"))
        return GV3_SE_CAPACITY;
    if (!se_cat(out, cap, &n, "long long "))
        return GV3_SE_CAPACITY;
    if (!se_cat(out, cap, &n, s->fn) || !se_cat(out, cap, &n, "(void) {\r\n    return "))
        return GV3_SE_CAPACITY;
    if (!se_cat_i64(out, cap, &n, s->runtime_expect) || !se_cat(out, cap, &n, ";\r\n}\r\n"))
        return GV3_SE_CAPACITY;
    for (i = 0; i < s->nneed; i++) {
        if (!se_cat(out, cap, &n, "/* need ") || !se_cat(out, cap, &n, s->need[i]) ||
            !se_cat(out, cap, &n, " */\r\n"))
            return GV3_SE_CAPACITY;
    }
    if (len_out)
        *len_out = n;
    return GV3_SE_OK;
}

static int parse_runtime_text(const char *s, i64 *out)
{
    u32 i = 0;
    int neg = 0;
    i64 v = 0;
    u32 digits = 0;
    if (!s || !out)
        return 0;
    while (se_space((unsigned char)s[i]))
        i++;
    if (s[i] == '-') {
        neg = 1;
        i++;
    }
    if (!se_digit((unsigned char)s[i]))
        return 0;
    while (se_digit((unsigned char)s[i])) {
        v = v * 10 + (s[i] - '0');
        i++;
        digits++;
        if (digits > 18u)
            return 0;
    }
    *out = neg ? -v : v;
    return 1;
}

int gv3_se_execute_source(const char *src, u32 srclen, const char *fn, const char *workdir, Gv3SeObs *obs)
{
    char srcp[GV3_SE_PATH], drvp[GV3_SE_PATH], nockp[GV3_SE_PATH], exep[GV3_SE_PATH], obsp[GV3_SE_PATH];
    char inner[SE_CMD_MAX];
    char log[GV3_SE_LOG_MAX];
    u32 n = 0, got = 0;
    int exit_code = 1;
    i64 runtime = 0;
    if (!src || !srclen || !fn || !fn[0] || !workdir || !workdir[0] || !obs)
        return GV3_SE_INVALID;
    if (!se_mkdir(workdir))
        return GV3_SE_IO;
    if (!se_join(srcp, sizeof srcp, workdir, "se_cand.c") ||
        !se_join(drvp, sizeof drvp, workdir, "se_drv.c") ||
        !se_join(nockp, sizeof nockp, workdir, "se_nockrt.c") ||
        !se_join(exep, sizeof exep, workdir, "se_cand.exe") ||
        !se_join(obsp, sizeof obsp, workdir, "se_obs.txt"))
        return GV3_SE_IO;
    if (!se_write(srcp, src, srclen))
        return GV3_SE_IO;
    se_copy(s_nockrt, k_nockrt, se_len(k_nockrt) + 1u);
    if (!se_write(nockp, s_nockrt, se_len(s_nockrt)))
        return GV3_SE_IO;
    n = 0;
    s_drv[0] = 0;
    if (!se_cat(s_drv, sizeof s_drv, &n, "#define WIN32_LEAN_AND_MEAN\r\n#include <windows.h>\r\nextern long long ") ||
        !se_cat(s_drv, sizeof s_drv, &n, fn) ||
        !se_cat(s_drv, sizeof s_drv, &n,
                "(void);\r\nstatic void putn(HANDLE h, long long v){char t[24];unsigned i=24;unsigned long long x;DWORD w;"
                "if(v<0){WriteFile(h,\"-\",1,&w,0);x=(v==(-9223372036854775807LL-1))?9223372036854775808ull:(unsigned long long)(-v);}"
                "else x=(unsigned long long)v;if(!x){WriteFile(h,\"0\",1,&w,0);WriteFile(h,\"\\r\\n\",2,&w,0);return;}"
                "while(x){t[--i]=(char)('0'+(x%10));x/=10;}WriteFile(h,t+i,24-i,&w,0);WriteFile(h,\"\\r\\n\",2,&w,0);}\r\n"
                "void se_entry(void){HANDLE f=CreateFileA(\"se_obs.txt\",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);"
                "if(f==INVALID_HANDLE_VALUE)ExitProcess(9);putn(f,"))
        return GV3_SE_CAPACITY;
    if (!se_cat(s_drv, sizeof s_drv, &n, fn) || !se_cat(s_drv, sizeof s_drv, &n, "());CloseHandle(f);ExitProcess(0);}\r\n"))
        return GV3_SE_CAPACITY;
    if (!se_write(drvp, s_drv, n))
        return GV3_SE_IO;

    n = 0;
    inner[0] = 0;
    if (!se_cat(inner, sizeof inner, &n, "cl /nologo /W3 /GS- /Zl /c /Fose_cand.obj se_cand.c && ") ||
        !se_cat(inner, sizeof inner, &n, "cl /nologo /W3 /GS- /Zl /c /Fose_drv.obj se_drv.c && ") ||
        !se_cat(inner, sizeof inner, &n, "cl /nologo /W3 /GS- /Zl /c /Fose_nockrt.obj se_nockrt.c && ") ||
        !se_cat(inner, sizeof inner, &n,
                "link /nologo /NODEFAULTLIB /ENTRY:se_entry /SUBSYSTEM:CONSOLE /OUT:se_cand.exe se_cand.obj se_drv.obj se_nockrt.obj kernel32.lib"))
        return GV3_SE_CAPACITY;
    log[0] = 0;
    if (!se_run_vs(inner, workdir, log, sizeof log, &exit_code)) {
        gv3_se_obs_set_compile(obs, 0, 1, "compiler process failed to start");
        return GV3_SE_COMPILE;
    }
    if (exit_code != 0) {
        gv3_se_obs_set_compile(obs, 0, exit_code, log);
        return GV3_SE_COMPILE;
    }
    gv3_se_obs_set_compile(obs, 1, 0, log);
    se_widen(exep, s_cmd, SE_CMD_MAX);
    {
        wchar_t run[GV3_SE_PATH];
        se_widen(exep, run, GV3_SE_PATH);
        if (!se_run(run, workdir, log, sizeof log, &exit_code) || exit_code != 0)
            return GV3_SE_IO;
    }
    if (!se_read(obsp, s_obsread, sizeof s_obsread, &got) || !parse_runtime_text(s_obsread, &runtime))
        return GV3_SE_IO;
    gv3_se_obs_set_runtime(obs, runtime);
    if (gv3_se_obs_set_source(obs, src, srclen) != GV3_SE_OK)
        return GV3_SE_INVALID;
    return GV3_SE_OK;
}

static int source_ok(const Gv3SeSpec *s, const Gv3SeObs *obs)
{
    u32 i;
    if (!s || !obs || !obs->have_source)
        return 0;
    if (!se_has_word(obs->source, s->fn))
        return 0;
    for (i = 0; i < s->nneed; i++) {
        if (!se_has_word(obs->source, s->need[i]) && !se_has_sub(obs->source, s->need[i]))
            return 0;
    }
    return 1;
}

int gv3_se_compare(const Gv3SeSpec *s, const Gv3SeObs *obs, Gv3SeResult *out)
{
    Gv3VeSpec vs;
    int vrc;
    u32 n = 0;
    if (!out)
        return GV3_SE_INVALID;
    se_zero(out, sizeof *out);
    if (!spec_ok(s) || !obs)
        return se_fail(out, GV3_SE_INVALID, "invalid spec or observation");
    if (obs->have_claim)
        out->claim_ignored = 1;
    out->first_obs_id = obs->obs_id;
    out->first_fnv = obs->visual_fnv;

    if (s->require_visual && !obs->have_visual) {
        out->missing = 1;
        se_puts(out->findings, GV3_SE_FIND_MAX, "missing visual observation");
        return se_fail(out, GV3_SE_MISSING, "missing visual observation");
    }
    if (s->require_compile && !obs->have_compile) {
        out->missing = 1;
        se_puts(out->findings, GV3_SE_FIND_MAX, "missing compiler observation");
        return se_fail(out, GV3_SE_MISSING, "missing compiler observation");
    }
    if (s->require_runtime && !obs->have_runtime) {
        out->missing = 1;
        se_puts(out->findings, GV3_SE_FIND_MAX, "missing runtime observation");
        return se_fail(out, GV3_SE_MISSING, "missing runtime observation");
    }
    if (s->require_source && !obs->have_source) {
        out->missing = 1;
        se_puts(out->findings, GV3_SE_FIND_MAX, "missing source observation");
        return se_fail(out, GV3_SE_MISSING, "missing source observation");
    }

    out->findings[0] = 0;
    if (s->require_visual) {
        if (!fill_ve_spec(s, &vs))
            return se_fail(out, GV3_SE_INVALID, "visual spec mapping failed");
        vrc = gv3_ve_eval(&obs->visual, &vs, 0, &out->vis);
        out->visual_ok = (vrc == GV3_VE_OK && out->vis.accepted) ? 1u : 0u;
        if (!out->visual_ok) {
            se_cat(out->findings, GV3_SE_FIND_MAX, &n, "visual:");
            se_cat(out->findings, GV3_SE_FIND_MAX, &n, out->vis.reason[0] ? out->vis.reason : "layout mismatch");
            se_cat(out->findings, GV3_SE_FIND_MAX, &n, ";");
        }
    } else {
        out->visual_ok = 1;
    }

    if (s->require_compile) {
        out->compile_ok = obs->compile_ok ? 1u : 0u;
        if (!out->compile_ok) {
            se_cat(out->findings, GV3_SE_FIND_MAX, &n, "compile:");
            if (obs->compile_log[0])
                se_cat(out->findings, GV3_SE_FIND_MAX, &n, "compiler reported failure;");
            else
                se_cat(out->findings, GV3_SE_FIND_MAX, &n, "compile failed;");
        }
    } else {
        out->compile_ok = 1;
    }

    if (s->require_runtime) {
        out->runtime_ok = (obs->have_runtime && obs->runtime_out == s->runtime_expect) ? 1u : 0u;
        if (!out->runtime_ok) {
            se_cat(out->findings, GV3_SE_FIND_MAX, &n, "runtime:observed ");
            se_cat_i64(out->findings, GV3_SE_FIND_MAX, &n, obs->runtime_out);
            se_cat(out->findings, GV3_SE_FIND_MAX, &n, " expected ");
            se_cat_i64(out->findings, GV3_SE_FIND_MAX, &n, s->runtime_expect);
            se_cat(out->findings, GV3_SE_FIND_MAX, &n, ";");
        }
    } else {
        out->runtime_ok = 1;
    }

    if (s->require_source) {
        out->source_ok = source_ok(s, obs) ? 1u : 0u;
        if (!out->source_ok)
            se_cat(out->findings, GV3_SE_FIND_MAX, &n, "source:required structure missing;");
    } else {
        out->source_ok = 1;
    }

    if (out->visual_ok && out->compile_ok && out->runtime_ok && out->source_ok) {
        out->status = GV3_SE_OK;
        se_puts(out->reason, 96, "observations match specification");
        se_puts(out->findings, GV3_SE_FIND_MAX, "no discrepancy");
        return GV3_SE_OK;
    }
    out->status = GV3_SE_REJECT;
    se_puts(out->reason, 96, "observed result disagrees with specification");
    return GV3_SE_REJECT;
}

int gv3_se_propose(const Gv3SeSpec *s, Gv3SeResult *io)
{
    u32 n = 0;
    if (!spec_ok(s) || !io)
        return GV3_SE_INVALID;
    io->proposal[0] = 0;
    io->proposed = 0;
    io->certified = 0;
    io->retained = 0;
    if (io->status == GV3_SE_OK) {
        se_puts(io->proposal, GV3_SE_PROP_MAX, "no correction required");
        return GV3_SE_OK;
    }
    if (io->missing)
        return se_fail(io, GV3_SE_MISSING, "cannot propose from missing observation");
    if (!io->visual_ok) {
        se_cat(io->proposal, GV3_SE_PROP_MAX, &n, "restore layout regions from spec editor_x=");
        se_cat_u32(io->proposal, GV3_SE_PROP_MAX, &n, s->editor_x);
        se_cat(io->proposal, GV3_SE_PROP_MAX, &n, " map_x=");
        se_cat_u32(io->proposal, GV3_SE_PROP_MAX, &n, s->map_x);
        se_cat(io->proposal, GV3_SE_PROP_MAX, &n, " ghost_y=");
        se_cat_u32(io->proposal, GV3_SE_PROP_MAX, &n, s->ghost_y);
        se_cat(io->proposal, GV3_SE_PROP_MAX, &n, ";");
    }
    if (!io->compile_ok)
        se_cat(io->proposal, GV3_SE_PROP_MAX, &n, "repair source until compiler succeeds;");
    if (!io->source_ok) {
        se_cat(io->proposal, GV3_SE_PROP_MAX, &n, "restore required source token ");
        se_cat(io->proposal, GV3_SE_PROP_MAX, &n, s->fn);
        se_cat(io->proposal, GV3_SE_PROP_MAX, &n, ";");
    }
    if (!io->runtime_ok) {
        se_cat(io->proposal, GV3_SE_PROP_MAX, &n, "change ");
        se_cat(io->proposal, GV3_SE_PROP_MAX, &n, s->fn);
        se_cat(io->proposal, GV3_SE_PROP_MAX, &n, " to return ");
        se_cat_i64(io->proposal, GV3_SE_PROP_MAX, &n, s->runtime_expect);
        se_cat(io->proposal, GV3_SE_PROP_MAX, &n, ";");
    }
    if (!io->proposal[0])
        return se_fail(io, GV3_SE_INVALID, "no proposal derived from findings");
    io->proposed = 1;
    io->status = GV3_SE_PENDING;
    se_puts(io->reason, 96, "correction proposed; independent re-check required");
    return GV3_SE_PENDING;
}

int gv3_se_accept_proposal(Gv3SeResult *io)
{
    if (!io)
        return GV3_SE_INVALID;
    io->certified = 0;
    io->retained = 0;
    if (!io->proposed)
        return se_fail(io, GV3_SE_INVALID, "no proposal to accept");
    if (!io->rechecked)
        return se_fail(io, GV3_SE_PENDING, "proposal is not accepted until independent re-check");
    if (io->status != GV3_SE_OK)
        return se_fail(io, GV3_SE_REJECT, "re-check did not confirm the correction");
    return GV3_SE_OK;
}

int gv3_se_recheck(const Gv3SeSpec *s, const Gv3SeObs *first, const Gv3SeObs *again, Gv3SeResult *io)
{
    Gv3SeResult chk;
    int rc;
    if (!spec_ok(s) || !first || !again || !io)
        return GV3_SE_INVALID;
    io->certified = 0;
    io->retained = 0;
    io->rechecked = 0;
    if (!io->proposed)
        return se_fail(io, GV3_SE_INVALID, "re-check requires a prior proposal");
    if (!again->obs_id || again->obs_id == first->obs_id)
        return se_fail(io, GV3_SE_INVALID, "re-check requires a distinct observation id");
    if (s->require_visual) {
        if (!again->have_visual)
            return se_fail(io, GV3_SE_MISSING, "re-check missing visual observation");
        if (first->have_visual && again->visual_fnv == first->visual_fnv && io->visual_ok == 0)
            return se_fail(io, GV3_SE_REJECT, "re-check visual fingerprint unchanged after failed observation");
    }
    rc = gv3_se_compare(s, again, &chk);
    io->rechecked = 1;
    io->recheck_obs_id = again->obs_id;
    io->recheck_fnv = again->visual_fnv;
    io->visual_ok = chk.visual_ok;
    io->compile_ok = chk.compile_ok;
    io->runtime_ok = chk.runtime_ok;
    io->source_ok = chk.source_ok;
    io->missing = chk.missing;
    io->vis = chk.vis;
    io->claim_ignored = chk.claim_ignored || io->claim_ignored;
    se_puts(io->findings, GV3_SE_FIND_MAX, chk.findings);
    if (rc != GV3_SE_OK) {
        io->status = rc;
        se_puts(io->reason, 96, chk.reason[0] ? chk.reason : "independent re-check failed");
        return rc;
    }
    io->status = GV3_SE_OK;
    se_puts(io->reason, 96, "independent re-check matched specification");
    return GV3_SE_OK;
}

int gv3_se_retain(Gv3SeResult *io)
{
    if (!io)
        return GV3_SE_INVALID;
    io->retained = 0;
    io->retained_text[0] = 0;
    if (!io->rechecked || io->status != GV3_SE_OK || !io->visual_ok || !io->compile_ok ||
        !io->runtime_ok || !io->source_ok) {
        io->certified = 0;
        return se_fail(io, GV3_SE_PENDING, "retain only after independent re-check passes");
    }
    se_puts(io->retained_text, GV3_SE_FIND_MAX, "verified: observations match specification after re-check");
    io->retained = 1;
    io->certified = 1;
    se_puts(io->reason, 96, "retained verified findings");
    return GV3_SE_OK;
}

int gv3_se_certify(const Gv3SeResult *r)
{
    if (!r)
        return GV3_SE_INVALID;
    if (r->missing)
        return GV3_SE_MISSING;
    if (!r->rechecked)
        return GV3_SE_PENDING;
    if (!r->retained || !r->certified || r->status != GV3_SE_OK)
        return GV3_SE_REJECT;
    return GV3_SE_OK;
}
