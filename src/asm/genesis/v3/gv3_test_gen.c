/* Independent test generation for Genesis. Tests are derived from a
   behavioral spec or a reference program, then executed against a
   candidate. Compiler and runtime failures may drive a bounded
   correction. Kernel32 only: no CRT. */
#include "gv3_test_gen.h"

enum {
    TG_CMD_MAX = 4096,
    TG_DRV_MAX = 8192,
    TG_PATH = 260,
    TG_OBS_MAX = 1024,
    TG_POOL = 16
};

static char s_log[65536];
static char s_drv[TG_DRV_MAX];
static char s_obs[TG_OBS_MAX];
static char s_try[GV3_TG_SRC_MAX];
static char s_nockrt[2048];
static wchar_t s_cmd[TG_CMD_MAX];

static const char k_nockrt[] =
    "#define WIN32_LEAN_AND_MEAN\r\n#include <windows.h>\r\n"
    "int _fltused=0;\r\n"
    "#pragma function(memset,memcpy,memmove)\r\n"
    "void *memset(void *d,int c,unsigned __int64 n){unsigned char *p=(unsigned char*)d;while(n--)*p++=(unsigned char)c;return d;}\r\n"
    "void *memcpy(void *d,const void *s,unsigned __int64 n){unsigned char *dd=(unsigned char*)d;const unsigned char *ss=(const unsigned char*)s;while(n--)*dd++=*ss++;return d;}\r\n"
    "void *memmove(void *d,const void *s,unsigned __int64 n){unsigned char *a=(unsigned char*)d;const unsigned char *b=(const unsigned char*)s;unsigned __int64 i;if(a==b||!n)return d;if(a<b){for(i=0;i<n;i++)a[i]=b[i];}else{for(i=n;i;i--)a[i-1]=b[i-1];}return d;}\r\n";

static const i64 k_pool[TG_POOL] = {
    0, 1, -1, 2, -2, 3, -3, 5, -5, 8, -8, 13, -13, 21, -21, 34
};

static void tg_zero(void *d, u32 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 tg_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static void tg_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (!s) {
        d[0] = 0;
        return;
    }
    while (s[i] && i + 1 < cap) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
}

static char tg_low(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static int tg_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int tg_ieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && tg_low(*a) == tg_low(*b)) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int tg_space(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
}

static int tg_id0(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static int tg_id(char c)
{
    return tg_id0(c) || (c >= '0' && c <= '9');
}

static int tg_digit(char c)
{
    return c >= '0' && c <= '9';
}

static int tg_idok(const char *s)
{
    u32 i;
    if (!s || !s[0] || !tg_id0(s[0]))
        return 0;
    for (i = 1; s[i]; i++) {
        if (i + 1 >= GV3_TG_NAME)
            return 0;
        if (!tg_id(s[i]))
            return 0;
    }
    return 1;
}

static int tg_has_sub(const char *s, const char *p)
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

static int tg_has_word_i(const char *s, const char *w)
{
    u32 i, j, n;
    if (!s || !w || !w[0])
        return 0;
    n = tg_len(w);
    for (i = 0; s[i]; i++) {
        if (i && tg_id(s[i - 1]))
            continue;
        for (j = 0; j < n && s[i + j] && tg_low(s[i + j]) == tg_low(w[j]); j++) {
        }
        if (j == n && !tg_id(s[i + n]))
            return 1;
    }
    return 0;
}

static int tg_cat(char *d, u32 cap, u32 *n, const char *s)
{
    if (!d || !n || !s)
        return 0;
    while (*s) {
        if (*n + 1 >= cap)
            return 0;
        d[(*n)++] = *s++;
    }
    d[*n] = 0;
    return 1;
}

static int tg_cat_i64(char *d, u32 cap, u32 *n, i64 v)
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
            t[--i] = (char)('0' + (x % 10));
            x /= 10;
        }
    if (neg)
        t[--i] = '-';
    while (i < 24)
        u[k++] = t[i++];
    u[k] = 0;
    return tg_cat(d, cap, n, u);
}

static void tg_widen(const char *s, wchar_t *w, u32 cap)
{
    u32 i = 0;
    if (!cap)
        return;
    if (s) {
        while (s[i] && i + 1 < cap) {
            w[i] = (wchar_t)(u8)s[i];
            i++;
        }
    }
    w[i] = 0;
}

static int tg_join(char *out, u32 cap, const char *a, const char *b)
{
    u32 n = 0, i;
    if (!out || !cap || !a || !b)
        return 0;
    for (i = 0; a[i] && n + 1 < cap; i++)
        out[n++] = a[i];
    if (n && out[n - 1] != '\\' && out[n - 1] != '/' && n + 1 < cap)
        out[n++] = '\\';
    for (i = 0; b[i] && n + 1 < cap; i++)
        out[n++] = b[i];
    out[n] = 0;
    return a[0] && b[0];
}

static int tg_mkdir(const char *path)
{
    wchar_t w[TG_PATH];
    if (!path || !path[0])
        return 0;
    tg_widen(path, w, TG_PATH);
    if (GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES)
        return 1;
    return CreateDirectoryW(w, 0) || GetLastError() == ERROR_ALREADY_EXISTS;
}

static int tg_write(const char *path, const char *data, u32 len)
{
    HANDLE h;
    DWORD wr = 0;
    wchar_t w[TG_PATH];
    tg_widen(path, w, TG_PATH);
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

static int tg_read(const char *path, char *out, u32 cap, u32 *got)
{
    HANDLE h;
    DWORD n = 0;
    wchar_t w[TG_PATH];
    if (got)
        *got = 0;
    if (!out || cap < 2)
        return 0;
    out[0] = 0;
    tg_widen(path, w, TG_PATH);
    h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!ReadFile(h, out, cap - 1, &n, 0)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    out[n] = 0;
    if (got)
        *got = n;
    return 1;
}

static int tg_exists_w(const wchar_t *p)
{
    DWORD a = GetFileAttributesW(p);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static int tg_find_vsdev(wchar_t *out, u32 cap)
{
    static const wchar_t *cand[] = {
        L"C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\Common7\\Tools\\VsDevCmd.bat",
        L"C:\\Program Files\\Microsoft Visual Studio\\2022\\Community\\Common7\\Tools\\VsDevCmd.bat",
        L"C:\\Program Files\\Microsoft Visual Studio\\2022\\Professional\\Common7\\Tools\\VsDevCmd.bat",
        L"C:\\Program Files\\Microsoft Visual Studio\\2022\\Enterprise\\Common7\\Tools\\VsDevCmd.bat",
        L"C:\\Program Files\\Microsoft Visual Studio\\2022\\BuildTools\\Common7\\Tools\\VsDevCmd.bat",
        0
    };
    u32 i, n;
    for (i = 0; cand[i]; i++) {
        if (tg_exists_w(cand[i])) {
            n = 0;
            while (cand[i][n] && n + 1 < cap) {
                out[n] = cand[i][n];
                n++;
            }
            out[n] = 0;
            return 1;
        }
    }
    return 0;
}

static int tg_run(wchar_t *cmd, const char *cwd, int *exit_code)
{
    SECURITY_ATTRIBUTES sa;
    HANDLE rd = 0, wr = 0;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    DWORD n = 0, total = 0, code = 1, wait;
    wchar_t wcwd[TG_PATH];
    sa.nLength = sizeof sa;
    sa.lpSecurityDescriptor = 0;
    sa.bInheritHandle = 1;
    s_log[0] = 0;
    if (!CreatePipe(&rd, &wr, &sa, 0))
        return 0;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    tg_zero(&si, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    tg_zero(&pi, sizeof pi);
    tg_widen(cwd, wcwd, TG_PATH);
    if (!CreateProcessW(0, cmd, 0, 0, 1, CREATE_NO_WINDOW, 0, cwd ? wcwd : 0, &si, &pi)) {
        CloseHandle(rd);
        CloseHandle(wr);
        return 0;
    }
    CloseHandle(wr);
    while (ReadFile(rd, s_log + total, (DWORD)((sizeof s_log - 1) - total), &n, 0) && n) {
        total += n;
        if (total >= sizeof s_log - 1)
            break;
    }
    s_log[total] = 0;
    wait = WaitForSingleObject(pi.hProcess, 180000);
    if (wait != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 9);
        WaitForSingleObject(pi.hProcess, 5000);
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CloseHandle(rd);
        if (exit_code)
            *exit_code = 9;
        return 0;
    }
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(rd);
    if (exit_code)
        *exit_code = (int)code;
    return 1;
}

static int tg_run_vs(const char *inner, const char *cwd, int *exit_code)
{
    wchar_t vs[TG_PATH];
    u32 i = 0, k;
    if (!tg_find_vsdev(vs, TG_PATH))
        return 0;
    {
        const char *pre = "cmd.exe /d /s /c \"\"";
        k = 0;
        while (pre[k] && i + 1 < TG_CMD_MAX)
            s_cmd[i++] = (wchar_t)pre[k++];
        k = 0;
        while (vs[k] && i + 1 < TG_CMD_MAX)
            s_cmd[i++] = vs[k++];
        if (i + 1 < TG_CMD_MAX)
            s_cmd[i++] = L'"';
        {
            const char *mid = " -arch=amd64 -host_arch=amd64 >nul && ";
            k = 0;
            while (mid[k] && i + 1 < TG_CMD_MAX)
                s_cmd[i++] = (wchar_t)mid[k++];
        }
        k = 0;
        while (inner[k] && i + 1 < TG_CMD_MAX)
            s_cmd[i++] = (wchar_t)(u8)inner[k++];
        if (i + 1 < TG_CMD_MAX)
            s_cmd[i++] = L'"';
        s_cmd[i] = 0;
    }
    return tg_run(s_cmd, cwd, exit_code);
}

static int tg_parse_i64(const char **ps, i64 *out)
{
    const char *s = *ps;
    u64 v = 0;
    int neg = 0, saw = 0;
    while (*s && tg_space(*s))
        s++;
    if (*s == '-') {
        neg = 1;
        s++;
    } else if (*s == '+')
        s++;
    while (tg_digit(*s)) {
        v = v * 10ull + (u64)(*s - '0');
        s++;
        saw = 1;
    }
    if (!saw)
        return 0;
    if (neg) {
        if (v > 9223372036854775808ull)
            return 0;
        if (v == 9223372036854775808ull)
            *out = (-9223372036854775807LL - 1);
        else
            *out = -(i64)v;
    } else {
        if (v > 9223372036854775807ull)
            return 0;
        *out = (i64)v;
    }
    *ps = s;
    return 1;
}

static int tg_next_tok(const char **ps, char *tok, u32 cap)
{
    const char *s = *ps;
    u32 n = 0;
    while (*s && tg_space(*s))
        s++;
    if (!*s) {
        *ps = s;
        tok[0] = 0;
        return 0;
    }
    while (*s && !tg_space(*s)) {
        if (n + 1 >= cap)
            return 0;
        tok[n++] = *s++;
    }
    tok[n] = 0;
    *ps = s;
    return 1;
}

static u32 tg_rule_from_word(const char *w)
{
    if (tg_ieq(w, "id") || tg_ieq(w, "identity"))
        return GV3_TG_RULE_ID;
    if (tg_ieq(w, "abs") || tg_ieq(w, "absolute"))
        return GV3_TG_RULE_ABS;
    if (tg_ieq(w, "sign") || tg_ieq(w, "signum"))
        return GV3_TG_RULE_SIGN;
    if (tg_ieq(w, "square") || tg_ieq(w, "sqr"))
        return GV3_TG_RULE_SQUARE;
    if (tg_ieq(w, "add") || tg_ieq(w, "sum"))
        return GV3_TG_RULE_ADD;
    if (tg_ieq(w, "sub") || tg_ieq(w, "difference"))
        return GV3_TG_RULE_SUB;
    if (tg_ieq(w, "mul") || tg_ieq(w, "product"))
        return GV3_TG_RULE_MUL;
    if (tg_ieq(w, "min") || tg_ieq(w, "minimum") || tg_ieq(w, "smaller"))
        return GV3_TG_RULE_MIN;
    if (tg_ieq(w, "max") || tg_ieq(w, "maximum") || tg_ieq(w, "larger"))
        return GV3_TG_RULE_MAX;
    if (tg_ieq(w, "clamp") || tg_ieq(w, "clip"))
        return GV3_TG_RULE_CLAMP;
    return GV3_TG_RULE_NONE;
}

static u32 tg_rule_from_text(const char *s)
{
    if (!s)
        return GV3_TG_RULE_NONE;
    if (tg_has_word_i(s, "clamp") || tg_has_word_i(s, "clip"))
        return GV3_TG_RULE_CLAMP;
    if (tg_has_word_i(s, "absolute") || tg_has_word_i(s, "abs"))
        return GV3_TG_RULE_ABS;
    if (tg_has_word_i(s, "maximum") || tg_has_word_i(s, "larger") || tg_has_word_i(s, "max"))
        return GV3_TG_RULE_MAX;
    if (tg_has_word_i(s, "minimum") || tg_has_word_i(s, "smaller") || tg_has_word_i(s, "min"))
        return GV3_TG_RULE_MIN;
    if (tg_has_word_i(s, "signum") || tg_has_word_i(s, "sign"))
        return GV3_TG_RULE_SIGN;
    if (tg_has_word_i(s, "square"))
        return GV3_TG_RULE_SQUARE;
    if (tg_has_word_i(s, "product") || tg_has_word_i(s, "multiply"))
        return GV3_TG_RULE_MUL;
    if (tg_has_word_i(s, "difference") || tg_has_word_i(s, "subtract"))
        return GV3_TG_RULE_SUB;
    if (tg_has_word_i(s, "sum") || tg_has_word_i(s, "add"))
        return GV3_TG_RULE_ADD;
    if (tg_has_word_i(s, "identity"))
        return GV3_TG_RULE_ID;
    return GV3_TG_RULE_NONE;
}

static u32 tg_rule_arity(u32 rule)
{
    if (rule == GV3_TG_RULE_ID || rule == GV3_TG_RULE_ABS || rule == GV3_TG_RULE_SIGN ||
        rule == GV3_TG_RULE_SQUARE)
        return 1;
    if (rule == GV3_TG_RULE_ADD || rule == GV3_TG_RULE_SUB || rule == GV3_TG_RULE_MUL ||
        rule == GV3_TG_RULE_MIN || rule == GV3_TG_RULE_MAX)
        return 2;
    if (rule == GV3_TG_RULE_CLAMP)
        return 3;
    return 0;
}

const char *gv3_tg_rule_name(u32 rule)
{
    if (rule == GV3_TG_RULE_ID)
        return "id";
    if (rule == GV3_TG_RULE_ABS)
        return "abs";
    if (rule == GV3_TG_RULE_SIGN)
        return "sign";
    if (rule == GV3_TG_RULE_SQUARE)
        return "square";
    if (rule == GV3_TG_RULE_ADD)
        return "add";
    if (rule == GV3_TG_RULE_SUB)
        return "sub";
    if (rule == GV3_TG_RULE_MUL)
        return "mul";
    if (rule == GV3_TG_RULE_MIN)
        return "min";
    if (rule == GV3_TG_RULE_MAX)
        return "max";
    if (rule == GV3_TG_RULE_CLAMP)
        return "clamp";
    return "none";
}

int gv3_tg_spec_parse(const char *text, Gv3TgSpec *spec)
{
    const char *s;
    char key[GV3_TG_NAME], val[64];
    u32 ntext = 0, i;
    if (!text || !spec)
        return GV3_TG_ARGS;
    tg_zero(spec, sizeof *spec);
    spec->bits = 64;
    tg_copy(spec->lang, sizeof spec->lang, "c");
    s = text;
    while (*s) {
        while (*s && (*s == '\r' || *s == '\n' || *s == ' ' || *s == '\t'))
            s++;
        if (!*s)
            break;
        if (*s == '#') {
            while (*s && *s != '\n')
                s++;
            continue;
        }
        if (!tg_next_tok(&s, key, sizeof key))
            break;
        if (tg_ieq(key, "lang") || tg_ieq(key, "fn") || tg_ieq(key, "nargs") ||
            tg_ieq(key, "bits") || tg_ieq(key, "rule") || tg_ieq(key, "lo") ||
            tg_ieq(key, "hi") || tg_ieq(key, "params")) {
            if (tg_ieq(key, "params")) {
                u32 want = spec->nargs ? spec->nargs : GV3_TG_ARG_MAX;
                for (i = 0; i < want; i++) {
                    const char *save = s;
                    if (!tg_next_tok(&s, val, sizeof val))
                        break;
                    /* Stop at the next directive. Param names may be lo/hi. */
                    if (!spec->nargs &&
                        (tg_ieq(val, "lang") || tg_ieq(val, "fn") || tg_ieq(val, "nargs") ||
                         tg_ieq(val, "bits") || tg_ieq(val, "rule") || tg_ieq(val, "params") ||
                         tg_ieq(val, "lo") || tg_ieq(val, "hi"))) {
                        s = save;
                        break;
                    }
                    if (!tg_idok(val))
                        return GV3_TG_PARSE;
                    tg_copy(spec->param[i], GV3_TG_NAME, val);
                }
                continue;
            }
            if (!tg_next_tok(&s, val, sizeof val))
                return GV3_TG_PARSE;
            if (tg_ieq(key, "lang")) {
                if (!tg_ieq(val, "c"))
                    return GV3_TG_PARSE;
                tg_copy(spec->lang, sizeof spec->lang, "c");
            } else if (tg_ieq(key, "fn")) {
                if (!tg_idok(val))
                    return GV3_TG_PARSE;
                tg_copy(spec->fn, sizeof spec->fn, val);
            } else if (tg_ieq(key, "nargs")) {
                const char *p = val;
                i64 n = 0;
                if (!tg_parse_i64(&p, &n) || *p || n < 0 || n > GV3_TG_ARG_MAX)
                    return GV3_TG_PARSE;
                spec->nargs = (u32)n;
            } else if (tg_ieq(key, "bits")) {
                const char *p = val;
                i64 n = 0;
                if (!tg_parse_i64(&p, &n) || *p || (n != 32 && n != 64))
                    return GV3_TG_PARSE;
                spec->bits = (u32)n;
            } else if (tg_ieq(key, "rule")) {
                spec->rule = tg_rule_from_word(val);
                if (spec->rule == GV3_TG_RULE_NONE)
                    return GV3_TG_PARSE;
            } else if (tg_ieq(key, "lo")) {
                const char *p = val;
                if (!tg_parse_i64(&p, &spec->lo) || *p)
                    return GV3_TG_PARSE;
                spec->has_lo = 1;
            } else if (tg_ieq(key, "hi")) {
                const char *p = val;
                if (!tg_parse_i64(&p, &spec->hi) || *p)
                    return GV3_TG_PARSE;
                spec->has_hi = 1;
            }
            continue;
        }
        /* Remaining tokens form the English intent body. */
        if (ntext && ntext + 1 < GV3_TG_SPEC_MAX)
            spec->text[ntext++] = ' ';
        for (i = 0; key[i] && ntext + 1 < GV3_TG_SPEC_MAX; i++)
            spec->text[ntext++] = key[i];
        spec->text[ntext] = 0;
        while (*s && *s != '\n') {
            if (ntext + 1 < GV3_TG_SPEC_MAX)
                spec->text[ntext++] = *s;
            s++;
        }
        spec->text[ntext] = 0;
    }
    if (!spec->fn[0] || !tg_idok(spec->fn))
        return GV3_TG_PARSE;
    if (spec->rule == GV3_TG_RULE_NONE)
        spec->rule = tg_rule_from_text(spec->text);
    if (spec->rule != GV3_TG_RULE_NONE) {
        u32 need = tg_rule_arity(spec->rule);
        if (!spec->nargs)
            spec->nargs = need;
        if (need && spec->nargs != need)
            return GV3_TG_PARSE;
    }
    if (!spec->nargs || spec->nargs > GV3_TG_ARG_MAX)
        return GV3_TG_PARSE;
    return GV3_TG_OK;
}

int gv3_tg_oracle(const Gv3TgSpec *spec, const i64 *args, u32 nargs, i64 *out)
{
    i64 x, y, z, lo, hi;
    if (!spec || !out || !args || nargs != spec->nargs)
        return GV3_TG_ARGS;
    if (spec->rule == GV3_TG_RULE_NONE)
        return GV3_TG_PARSE;
    x = args[0];
    y = nargs > 1 ? args[1] : 0;
    z = nargs > 2 ? args[2] : 0;
    if (spec->rule == GV3_TG_RULE_ID)
        *out = x;
    else if (spec->rule == GV3_TG_RULE_ABS)
        *out = x < 0 ? -x : x;
    else if (spec->rule == GV3_TG_RULE_SIGN)
        *out = x > 0 ? 1 : (x < 0 ? -1 : 0);
    else if (spec->rule == GV3_TG_RULE_SQUARE)
        *out = x * x;
    else if (spec->rule == GV3_TG_RULE_ADD)
        *out = x + y;
    else if (spec->rule == GV3_TG_RULE_SUB)
        *out = x - y;
    else if (spec->rule == GV3_TG_RULE_MUL)
        *out = x * y;
    else if (spec->rule == GV3_TG_RULE_MIN)
        *out = x < y ? x : y;
    else if (spec->rule == GV3_TG_RULE_MAX)
        *out = x > y ? x : y;
    else if (spec->rule == GV3_TG_RULE_CLAMP) {
        lo = y;
        hi = z;
        if (lo > hi) {
            i64 t = lo;
            lo = hi;
            hi = t;
        }
        if (x < lo)
            *out = lo;
        else if (x > hi)
            *out = hi;
        else
            *out = x;
    } else
        return GV3_TG_PARSE;
    return GV3_TG_OK;
}

static int tg_add_case(Gv3TgSuite *suite, const i64 *args, u32 nargs, i64 expect)
{
    u32 i;
    if (!suite || suite->n >= GV3_TG_CASE_MAX)
        return 0;
    for (i = 0; i < nargs; i++)
        suite->item[suite->n].args[i] = args[i];
    suite->item[suite->n].expect = expect;
    suite->n++;
    return 1;
}

static int tg_format_suite(const Gv3TgSpec *spec, Gv3TgSuite *suite)
{
    u32 i, a, n = 0;
    suite->text[0] = 0;
    if (!tg_cat(suite->text, sizeof suite->text, &n, "fn ") ||
        !tg_cat(suite->text, sizeof suite->text, &n, spec->fn) ||
        !tg_cat(suite->text, sizeof suite->text, &n, " rule ") ||
        !tg_cat(suite->text, sizeof suite->text, &n, gv3_tg_rule_name(spec->rule)) ||
        !tg_cat(suite->text, sizeof suite->text, &n, " from ") ||
        !tg_cat(suite->text, sizeof suite->text, &n,
                suite->derived_from == GV3_TG_FROM_PROGRAM ? "program" : "spec") ||
        !tg_cat(suite->text, sizeof suite->text, &n, "\r\n"))
        return 0;
    for (i = 0; i < suite->n; i++) {
        if (!tg_cat(suite->text, sizeof suite->text, &n, "case"))
            return 0;
        for (a = 0; a < spec->nargs; a++) {
            if (!tg_cat(suite->text, sizeof suite->text, &n, " ") ||
                !tg_cat_i64(suite->text, sizeof suite->text, &n, suite->item[i].args[a]))
                return 0;
        }
        if (!tg_cat(suite->text, sizeof suite->text, &n, " -> ") ||
            !tg_cat_i64(suite->text, sizeof suite->text, &n, suite->item[i].expect) ||
            !tg_cat(suite->text, sizeof suite->text, &n, "\r\n"))
            return 0;
    }
    return 1;
}

static int tg_body_copied(const char *suite_text, const char *cand)
{
    u32 i, start = 0, end;
    if (!suite_text || !cand)
        return 0;
    for (i = 0; cand[i]; i++) {
        if (cand[i] == '{') {
            start = i;
            break;
        }
    }
    if (!cand[i])
        return 0;
    end = start;
    while (cand[end])
        end++;
    if (end - start < 12)
        return 0;
    /* A copied implementation body would appear verbatim in the suite text. */
    return tg_has_sub(suite_text, cand + start);
}

int gv3_tg_suite_independent(const Gv3TgSuite *suite, const char *cand_src)
{
    if (!suite || !suite->n || !suite->independent)
        return 0;
    if (cand_src && tg_body_copied(suite->text, cand_src))
        return 0;
    return 1;
}

static int tg_fill_inputs(const Gv3TgSpec *spec, Gv3TgSuite *suite)
{
    i64 args[GV3_TG_ARG_MAX];
    u32 i;
    tg_zero(suite, sizeof *suite);
    suite->independent = 1;
    if (spec->nargs == 1) {
        for (i = 0; i < TG_POOL && suite->n < GV3_TG_CASE_MAX; i++) {
            args[0] = k_pool[i];
            if (!tg_add_case(suite, args, 1, 0))
                return 0;
        }
        if (spec->has_lo && suite->n < GV3_TG_CASE_MAX) {
            args[0] = spec->lo;
            if (!tg_add_case(suite, args, 1, 0))
                return 0;
        }
        if (spec->has_hi && suite->n < GV3_TG_CASE_MAX) {
            args[0] = spec->hi;
            if (!tg_add_case(suite, args, 1, 0))
                return 0;
        }
    } else if (spec->nargs == 2) {
        for (i = 0; i < 8 && suite->n < GV3_TG_CASE_MAX; i++) {
            args[0] = k_pool[i];
            args[1] = k_pool[(i * 3u + 1u) % TG_POOL];
            if (!tg_add_case(suite, args, 2, 0))
                return 0;
            args[0] = k_pool[(i * 3u + 1u) % TG_POOL];
            args[1] = k_pool[i];
            if (suite->n < GV3_TG_CASE_MAX && !tg_add_case(suite, args, 2, 0))
                return 0;
        }
        args[0] = 0;
        args[1] = 0;
        if (suite->n < GV3_TG_CASE_MAX && !tg_add_case(suite, args, 2, 0))
            return 0;
    } else if (spec->nargs == 3) {
        for (i = 0; i < 6 && suite->n < GV3_TG_CASE_MAX; i++) {
            args[0] = k_pool[i + 2];
            args[1] = k_pool[i];
            args[2] = k_pool[i + 6];
            if (!tg_add_case(suite, args, 3, 0))
                return 0;
        }
        /* Boundary samples around generator pool, not candidate literals. */
        args[0] = -8;
        args[1] = -3;
        args[2] = 5;
        if (suite->n < GV3_TG_CASE_MAX && !tg_add_case(suite, args, 3, 0))
            return 0;
        args[0] = 9;
        args[1] = -3;
        args[2] = 5;
        if (suite->n < GV3_TG_CASE_MAX && !tg_add_case(suite, args, 3, 0))
            return 0;
        args[0] = 1;
        args[1] = -3;
        args[2] = 5;
        if (suite->n < GV3_TG_CASE_MAX && !tg_add_case(suite, args, 3, 0))
            return 0;
        args[0] = 5;
        args[1] = 5;
        args[2] = -3;
        if (suite->n < GV3_TG_CASE_MAX && !tg_add_case(suite, args, 3, 0))
            return 0;
        if (spec->has_lo && spec->has_hi) {
            args[0] = spec->lo;
            args[1] = spec->lo;
            args[2] = spec->hi;
            if (suite->n < GV3_TG_CASE_MAX && !tg_add_case(suite, args, 3, 0))
                return 0;
            args[0] = spec->hi;
            if (suite->n < GV3_TG_CASE_MAX && !tg_add_case(suite, args, 3, 0))
                return 0;
        }
    } else {
        for (i = 0; i < spec->nargs; i++)
            args[i] = k_pool[i];
        if (!tg_add_case(suite, args, spec->nargs, 0))
            return 0;
    }
    return suite->n > 0;
}

int gv3_tg_generate(const Gv3TgSpec *spec, const char *cand_src, Gv3TgSuite *suite)
{
    u32 i;
    i64 exp = 0;
    if (!spec || !suite)
        return GV3_TG_ARGS;
    tg_zero(suite, sizeof *suite);
    if (spec->rule == GV3_TG_RULE_NONE)
        return GV3_TG_PARSE;
    if (!tg_fill_inputs(spec, suite))
        return GV3_TG_CAPACITY;
    suite->derived_from = GV3_TG_FROM_SPEC;
    for (i = 0; i < suite->n; i++) {
        if (gv3_tg_oracle(spec, suite->item[i].args, spec->nargs, &exp) != GV3_TG_OK)
            return GV3_TG_PARSE;
        suite->item[i].expect = exp;
    }
    if (!tg_format_suite(spec, suite))
        return GV3_TG_CAPACITY;
    if (cand_src && !gv3_tg_suite_independent(suite, cand_src)) {
        suite->independent = 0;
        return GV3_TG_INDEPENDENT;
    }
    return GV3_TG_OK;
}

static const char *tg_cty(u32 bits)
{
    return bits == 32 ? "int" : "long long";
}

static int tg_make_driver(char *out, u32 cap, const Gv3TgSpec *spec, const Gv3TgSuite *suite)
{
    u32 n = 0, h, a;
    const char *ty = tg_cty(spec->bits);
    out[0] = 0;
    if (!tg_cat(out, cap, &n, "#define WIN32_LEAN_AND_MEAN\r\n#include <windows.h>\r\nextern "))
        return 0;
    if (!tg_cat(out, cap, &n, ty) || !tg_cat(out, cap, &n, " ") ||
        !tg_cat(out, cap, &n, spec->fn) || !tg_cat(out, cap, &n, "("))
        return 0;
    if (!spec->nargs) {
        if (!tg_cat(out, cap, &n, "void"))
            return 0;
    } else {
        for (a = 0; a < spec->nargs; a++) {
            if (a && !tg_cat(out, cap, &n, ", "))
                return 0;
            if (!tg_cat(out, cap, &n, ty))
                return 0;
        }
    }
    if (!tg_cat(out, cap, &n,
                ");\r\nstatic void putn(HANDLE h, long long v){char t[24];unsigned i=24;unsigned long long x;DWORD w;"
                "if(v<0){WriteFile(h,\"-\",1,&w,0);x=(v==(-9223372036854775807LL-1))?9223372036854775808ull:(unsigned long long)(-v);}"
                "else x=(unsigned long long)v;if(!x){WriteFile(h,\"0\",1,&w,0);WriteFile(h,\"\\r\\n\",2,&w,0);return;}"
                "while(x){t[--i]=(char)('0'+(x%10));x/=10;}WriteFile(h,t+i,24-i,&w,0);WriteFile(h,\"\\r\\n\",2,&w,0);}\r\n"
                "void tg_entry(void){HANDLE f=CreateFileA(\"tg_obs.txt\",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);"
                "if(f==INVALID_HANDLE_VALUE)ExitProcess(9);\r\n"))
        return 0;
    for (h = 0; h < suite->n; h++) {
        if (!tg_cat(out, cap, &n, "putn(f, (long long)") || !tg_cat(out, cap, &n, spec->fn) ||
            !tg_cat(out, cap, &n, "("))
            return 0;
        if (spec->nargs) {
            for (a = 0; a < spec->nargs; a++) {
                if (a && !tg_cat(out, cap, &n, ", "))
                    return 0;
                if (!tg_cat_i64(out, cap, &n, suite->item[h].args[a]))
                    return 0;
                if (spec->bits == 64 && !tg_cat(out, cap, &n, "LL"))
                    return 0;
            }
        }
        if (!tg_cat(out, cap, &n, "));\r\n"))
            return 0;
    }
    if (!tg_cat(out, cap, &n, "CloseHandle(f);ExitProcess(0);}\r\n"))
        return 0;
    return 1;
}

static int tg_parse_obs(const char *obs, u32 ncase, i64 *out)
{
    const char *s = obs;
    u32 i;
    for (i = 0; i < ncase; i++) {
        if (!tg_parse_i64(&s, &out[i]))
            return 0;
    }
    while (*s && tg_space(*s))
        s++;
    return *s == 0;
}

static int tg_compile_run(const char *src, const Gv3TgSpec *spec, const Gv3TgSuite *suite,
                          const char *workdir, i64 *observed, char *log, u32 logcap, int *compiled)
{
    char path[TG_PATH];
    char inner[1024];
    u32 got = 0, tn = 0, srclen;
    int exitc = 1;
    if (compiled)
        *compiled = 0;
    if (log && logcap)
        log[0] = 0;
    if (!src || !spec || !suite || !workdir || !observed || !suite->n)
        return GV3_TG_ARGS;
    srclen = tg_len(src);
    if (!srclen || srclen >= GV3_TG_SRC_MAX)
        return GV3_TG_CAPACITY;
    if (!tg_mkdir(workdir))
        return GV3_TG_IO;
    if (!tg_join(path, sizeof path, workdir, "tg_cand.c") || !tg_write(path, src, srclen))
        return GV3_TG_IO;
    if (!tg_make_driver(s_drv, sizeof s_drv, spec, suite))
        return GV3_TG_CAPACITY;
    if (!tg_join(path, sizeof path, workdir, "tg_drv.c") || !tg_write(path, s_drv, tg_len(s_drv)))
        return GV3_TG_IO;
    tg_copy(s_nockrt, sizeof s_nockrt, k_nockrt);
    if (!tg_join(path, sizeof path, workdir, "tg_nockrt.c") ||
        !tg_write(path, s_nockrt, tg_len(s_nockrt)))
        return GV3_TG_IO;
    if (!tg_join(path, sizeof path, workdir, "tg_obs.txt"))
        return GV3_TG_IO;
    {
        wchar_t wobs[TG_PATH];
        tg_widen(path, wobs, TG_PATH);
        DeleteFileW(wobs);
    }
    SetEnvironmentVariableA("TMP", "E:\\rawrxd_build_tmp");
    SetEnvironmentVariableA("TEMP", "E:\\rawrxd_build_tmp");
    inner[0] = 0;
    if (!tg_cat(inner, sizeof inner, &tn,
                "cl /nologo /c /W3 /WX /O2 /GS- /Gs1000000 /Zl /Fotg_cand.obj tg_cand.c && "
                "cl /nologo /c /W3 /WX /O2 /GS- /Gs1000000 /Zl /Fotg_drv.obj tg_drv.c && "
                "cl /nologo /c /W3 /WX /O2 /GS- /Gs1000000 /Zl /Fotg_nockrt.obj tg_nockrt.c && "
                "link /nologo /NODEFAULTLIB /ENTRY:tg_entry /SUBSYSTEM:CONSOLE /OUT:tg_run.exe "
                "tg_cand.obj tg_drv.obj tg_nockrt.obj kernel32.lib && tg_run.exe"))
        return GV3_TG_CAPACITY;
    {
        wchar_t vs[TG_PATH];
        if (!tg_find_vsdev(vs, TG_PATH))
            return GV3_TG_NO_COMPILER;
    }
    if (!tg_run_vs(inner, workdir, &exitc))
        return GV3_TG_IO;
    if (log && logcap)
        tg_copy(log, logcap, s_log);
    if (tg_join(path, sizeof path, workdir, "tg_compile.log"))
        tg_write(path, s_log, tg_len(s_log));
    if (exitc != 0)
        return GV3_TG_COMPILE;
    if (compiled)
        *compiled = 1;
    if (!tg_join(path, sizeof path, workdir, "tg_obs.txt") ||
        !tg_read(path, s_obs, sizeof s_obs, &got) || !got)
        return GV3_TG_TEST;
    if (!tg_parse_obs(s_obs, suite->n, observed))
        return GV3_TG_TEST;
    return GV3_TG_OK;
}

int gv3_tg_generate_from_program(const char *ref_src, const Gv3TgSpec *spec,
                                 const char *cand_src, const char *workdir,
                                 Gv3TgSuite *suite)
{
    i64 observed[GV3_TG_CASE_MAX];
    char log[GV3_TG_LOG_MAX];
    int compiled = 0, rc;
    u32 i;
    if (!ref_src || !spec || !suite || !workdir)
        return GV3_TG_ARGS;
    if (cand_src && tg_eq(ref_src, cand_src))
        return GV3_TG_INDEPENDENT;
    if (!tg_fill_inputs(spec, suite))
        return GV3_TG_CAPACITY;
    suite->derived_from = GV3_TG_FROM_PROGRAM;
    tg_zero(observed, sizeof observed);
    rc = tg_compile_run(ref_src, spec, suite, workdir, observed, log, sizeof log, &compiled);
    if (rc != GV3_TG_OK)
        return rc;
    for (i = 0; i < suite->n; i++)
        suite->item[i].expect = observed[i];
    if (!tg_format_suite(spec, suite))
        return GV3_TG_CAPACITY;
    if (cand_src && !gv3_tg_suite_independent(suite, cand_src)) {
        suite->independent = 0;
        return GV3_TG_INDEPENDENT;
    }
    return GV3_TG_OK;
}

static void tg_res_zero(Gv3TgResult *res)
{
    if (res)
        tg_zero(res, sizeof *res);
}

int gv3_tg_run(const char *cand_src, const Gv3TgSpec *spec, const Gv3TgSuite *suite,
               const char *workdir, Gv3TgResult *res)
{
    u32 i;
    int rc, compiled = 0;
    if (!cand_src || !spec || !suite || !workdir || !res)
        return GV3_TG_ARGS;
    tg_res_zero(res);
    tg_copy(res->before_src, sizeof res->before_src, cand_src);
    tg_copy(res->after_src, sizeof res->after_src, cand_src);
    if (!gv3_tg_suite_independent(suite, cand_src)) {
        tg_copy(res->reason, sizeof res->reason, "suite is not independent of the candidate");
        res->status = GV3_TG_INDEPENDENT;
        return GV3_TG_INDEPENDENT;
    }
    rc = tg_compile_run(cand_src, spec, suite, workdir, res->observed, res->clog_before,
                        sizeof res->clog_before, &compiled);
    res->compiled = compiled ? 1u : 0u;
    res->compile_attempts = 1;
    if (rc == GV3_TG_COMPILE || rc == GV3_TG_NO_COMPILER || rc == GV3_TG_IO) {
        res->status = rc;
        tg_copy(res->reason, sizeof res->reason,
                rc == GV3_TG_COMPILE ? "candidate failed to compile" : "compile/run infrastructure failed");
        return rc;
    }
    if (rc != GV3_TG_OK) {
        res->status = rc;
        res->tests_run = suite->n;
        res->tests_fail = suite->n;
        res->bug_caught = 1;
        tg_copy(res->reason, sizeof res->reason, "candidate compiled but runtime observation failed");
        return rc;
    }
    res->tests_run = suite->n;
    for (i = 0; i < suite->n; i++) {
        if (res->observed[i] == suite->item[i].expect)
            res->tests_pass++;
        else
            res->tests_fail++;
    }
    if (res->tests_fail) {
        res->bug_caught = 1;
        res->status = GV3_TG_TEST;
        tg_copy(res->reason, sizeof res->reason, "independent tests caught a candidate mismatch");
        return GV3_TG_TEST;
    }
    res->status = GV3_TG_OK;
    tg_copy(res->reason, sizeof res->reason, "candidate compiled and satisfied independent tests");
    return GV3_TG_OK;
}

static int tg_line_span(const char *src, u32 line, u32 *off, u32 *end)
{
    u32 i = 0, ln = 1;
    if (!src || !line)
        return 0;
    while (src[i] && ln < line) {
        if (src[i] == '\n')
            ln++;
        i++;
    }
    *off = i;
    while (src[i] && src[i] != '\n')
        i++;
    *end = i;
    return 1;
}

static int tg_parse_diag_line(const char *log, u32 *line, char *code, u32 ccap, char *ident, u32 icap)
{
    const char *s = log;
    if (line)
        *line = 0;
    if (code && ccap)
        code[0] = 0;
    if (ident && icap)
        ident[0] = 0;
    while (s && *s) {
        const char *p = s;
        while (*p && *p != '\n') {
            if (*p == '(' && tg_digit(p[1])) {
                u32 ln = 0;
                const char *q = p + 1;
                while (tg_digit(*q)) {
                    ln = ln * 10u + (u32)(*q - '0');
                    q++;
                }
                if (*q == ')' && ln) {
                    const char *e = q;
                    while (*e && *e != '\n') {
                        if (e[0] == 'C' && tg_digit(e[1]) && tg_digit(e[2]) && tg_digit(e[3]) &&
                            tg_digit(e[4])) {
                            if (line)
                                *line = ln;
                            if (code && ccap >= 6) {
                                code[0] = e[0];
                                code[1] = e[1];
                                code[2] = e[2];
                                code[3] = e[3];
                                code[4] = e[4];
                                code[5] = 0;
                            }
                            if (ident && icap) {
                                const char *r = e;
                                while (*r && *r != '\n' && *r != '\'')
                                    r++;
                                if (*r == '\'') {
                                    u32 n = 0;
                                    r++;
                                    while (*r && *r != '\'' && n + 1 < icap)
                                        ident[n++] = *r++;
                                    ident[n] = 0;
                                }
                            }
                            return 1;
                        }
                        e++;
                    }
                }
            }
            p++;
        }
        s = *p == '\n' ? p + 1 : p;
        if (!*p)
            break;
    }
    return 0;
}

static int tg_insert_semi(const char *src, u32 line, char *out, u32 cap)
{
    u32 off, end, i, n;
    if (!tg_line_span(src, line, &off, &end))
        return 0;
    i = end;
    while (i > off && (src[i - 1] == ' ' || src[i - 1] == '\t' || src[i - 1] == '\r'))
        i--;
    if (i && src[i - 1] == ';')
        return 0;
    if (i && src[i - 1] == '{')
        return 0;
    n = tg_len(src);
    if (n + 2 > cap)
        return 0;
    tg_zero(out, cap);
    {
        u32 k;
        for (k = 0; k < i; k++)
            out[k] = src[k];
        out[i] = ';';
        for (k = i; k < n; k++)
            out[k + 1] = src[k];
        out[n + 1] = 0;
    }
    return !tg_eq(out, src);
}

static u32 tg_edit1(const char *a, const char *b)
{
    u32 i, na = tg_len(a), nb = tg_len(b), d = 0;
    if (na == nb) {
        for (i = 0; i < na; i++) {
            if (tg_low(a[i]) != tg_low(b[i]))
                d++;
        }
        return d;
    }
    if (na + 1 == nb || nb + 1 == na) {
        const char *s = na < nb ? a : b;
        const char *l = na < nb ? b : a;
        u32 si = 0, li = 0, skip = 0;
        while (s[si] && l[li]) {
            if (tg_low(s[si]) == tg_low(l[li])) {
                si++;
                li++;
            } else if (!skip) {
                skip = 1;
                li++;
            } else
                return 99;
        }
        return 1;
    }
    return 99;
}

static int tg_fix_ident(const char *src, const char *bad, const Gv3TgSpec *spec, char *out, u32 cap)
{
    u32 i, best = 99, hit = 0;
    char good[GV3_TG_NAME];
    good[0] = 0;
    if (!bad || !bad[0] || !spec)
        return 0;
    for (i = 0; i < spec->nargs && i < GV3_TG_ARG_MAX; i++) {
        u32 d;
        if (!spec->param[i][0])
            continue;
        d = tg_edit1(bad, spec->param[i]);
        if (d < best) {
            best = d;
            tg_copy(good, sizeof good, spec->param[i]);
            hit = 1;
        }
    }
    if (!hit || best > 1)
        return 0;
    {
        u32 n = 0, p = 0;
        out[0] = 0;
        while (src[p]) {
            if (tg_id0(src[p])) {
                char w[64];
                u32 m = 0;
                while (tg_id(src[p]) && m + 1 < sizeof w)
                    w[m++] = src[p++];
                w[m] = 0;
                if (tg_eq(w, bad)) {
                    if (!tg_cat(out, cap, &n, good))
                        return 0;
                } else if (!tg_cat(out, cap, &n, w))
                    return 0;
            } else {
                char one[2];
                one[0] = src[p++];
                one[1] = 0;
                if (!tg_cat(out, cap, &n, one))
                    return 0;
            }
        }
    }
    return !tg_eq(out, src);
}

static int tg_emit_from_spec(const Gv3TgSpec *spec, char *out, u32 cap)
{
    u32 n = 0;
    const char *ty = tg_cty(spec->bits);
    const char *p0 = spec->param[0][0] ? spec->param[0] : "a0";
    const char *p1 = spec->param[1][0] ? spec->param[1] : "a1";
    const char *p2 = spec->param[2][0] ? spec->param[2] : "a2";
    out[0] = 0;
    if (!tg_cat(out, cap, &n, ty) || !tg_cat(out, cap, &n, " ") || !tg_cat(out, cap, &n, spec->fn) ||
        !tg_cat(out, cap, &n, "("))
        return 0;
    if (spec->nargs >= 1) {
        if (!tg_cat(out, cap, &n, ty) || !tg_cat(out, cap, &n, " ") || !tg_cat(out, cap, &n, p0))
            return 0;
    }
    if (spec->nargs >= 2) {
        if (!tg_cat(out, cap, &n, ", ") || !tg_cat(out, cap, &n, ty) || !tg_cat(out, cap, &n, " ") ||
            !tg_cat(out, cap, &n, p1))
            return 0;
    }
    if (spec->nargs >= 3) {
        if (!tg_cat(out, cap, &n, ", ") || !tg_cat(out, cap, &n, ty) || !tg_cat(out, cap, &n, " ") ||
            !tg_cat(out, cap, &n, p2))
            return 0;
    }
    if (!tg_cat(out, cap, &n, ") {\r\n"))
        return 0;
    if (spec->rule == GV3_TG_RULE_ID) {
        if (!tg_cat(out, cap, &n, "    return ") || !tg_cat(out, cap, &n, p0) ||
            !tg_cat(out, cap, &n, ";\r\n}\r\n"))
            return 0;
    } else if (spec->rule == GV3_TG_RULE_ABS) {
        if (!tg_cat(out, cap, &n, "    if (") || !tg_cat(out, cap, &n, p0) ||
            !tg_cat(out, cap, &n, " < 0) return -") || !tg_cat(out, cap, &n, p0) ||
            !tg_cat(out, cap, &n, ";\r\n    return ") || !tg_cat(out, cap, &n, p0) ||
            !tg_cat(out, cap, &n, ";\r\n}\r\n"))
            return 0;
    } else if (spec->rule == GV3_TG_RULE_SIGN) {
        if (!tg_cat(out, cap, &n, "    if (") || !tg_cat(out, cap, &n, p0) ||
            !tg_cat(out, cap, &n, " > 0) return 1;\r\n    if (") || !tg_cat(out, cap, &n, p0) ||
            !tg_cat(out, cap, &n, " < 0) return -1;\r\n    return 0;\r\n}\r\n"))
            return 0;
    } else if (spec->rule == GV3_TG_RULE_SQUARE) {
        if (!tg_cat(out, cap, &n, "    return ") || !tg_cat(out, cap, &n, p0) ||
            !tg_cat(out, cap, &n, " * ") || !tg_cat(out, cap, &n, p0) ||
            !tg_cat(out, cap, &n, ";\r\n}\r\n"))
            return 0;
    } else if (spec->rule == GV3_TG_RULE_ADD) {
        if (!tg_cat(out, cap, &n, "    return ") || !tg_cat(out, cap, &n, p0) ||
            !tg_cat(out, cap, &n, " + ") || !tg_cat(out, cap, &n, p1) ||
            !tg_cat(out, cap, &n, ";\r\n}\r\n"))
            return 0;
    } else if (spec->rule == GV3_TG_RULE_SUB) {
        if (!tg_cat(out, cap, &n, "    return ") || !tg_cat(out, cap, &n, p0) ||
            !tg_cat(out, cap, &n, " - ") || !tg_cat(out, cap, &n, p1) ||
            !tg_cat(out, cap, &n, ";\r\n}\r\n"))
            return 0;
    } else if (spec->rule == GV3_TG_RULE_MUL) {
        if (!tg_cat(out, cap, &n, "    return ") || !tg_cat(out, cap, &n, p0) ||
            !tg_cat(out, cap, &n, " * ") || !tg_cat(out, cap, &n, p1) ||
            !tg_cat(out, cap, &n, ";\r\n}\r\n"))
            return 0;
    } else if (spec->rule == GV3_TG_RULE_MIN) {
        if (!tg_cat(out, cap, &n, "    return ") || !tg_cat(out, cap, &n, p0) ||
            !tg_cat(out, cap, &n, " < ") || !tg_cat(out, cap, &n, p1) ||
            !tg_cat(out, cap, &n, " ? ") || !tg_cat(out, cap, &n, p0) ||
            !tg_cat(out, cap, &n, " : ") || !tg_cat(out, cap, &n, p1) ||
            !tg_cat(out, cap, &n, ";\r\n}\r\n"))
            return 0;
    } else if (spec->rule == GV3_TG_RULE_MAX) {
        if (!tg_cat(out, cap, &n, "    return ") || !tg_cat(out, cap, &n, p0) ||
            !tg_cat(out, cap, &n, " > ") || !tg_cat(out, cap, &n, p1) ||
            !tg_cat(out, cap, &n, " ? ") || !tg_cat(out, cap, &n, p0) ||
            !tg_cat(out, cap, &n, " : ") || !tg_cat(out, cap, &n, p1) ||
            !tg_cat(out, cap, &n, ";\r\n}\r\n"))
            return 0;
    } else if (spec->rule == GV3_TG_RULE_CLAMP) {
        if (!tg_cat(out, cap, &n, "    ") || !tg_cat(out, cap, &n, ty) ||
            !tg_cat(out, cap, &n, " lo = ") || !tg_cat(out, cap, &n, p1) ||
            !tg_cat(out, cap, &n, ";\r\n    ") || !tg_cat(out, cap, &n, ty) ||
            !tg_cat(out, cap, &n, " hi = ") || !tg_cat(out, cap, &n, p2) ||
            !tg_cat(out, cap, &n, ";\r\n    if (lo > hi) { ") || !tg_cat(out, cap, &n, ty) ||
            !tg_cat(out, cap, &n, " t = lo; lo = hi; hi = t; }\r\n    if (") ||
            !tg_cat(out, cap, &n, p0) || !tg_cat(out, cap, &n, " < lo) return lo;\r\n    if (") ||
            !tg_cat(out, cap, &n, p0) ||
            !tg_cat(out, cap, &n, " > hi) return hi;\r\n    return ") ||
            !tg_cat(out, cap, &n, p0) || !tg_cat(out, cap, &n, ";\r\n}\r\n"))
            return 0;
    } else
        return 0;
    return 1;
}

static void tg_keep_before(Gv3TgResult *res, const char *cand_src, const char *before_log,
                          const char *after_src)
{
    tg_copy(res->before_src, sizeof res->before_src, cand_src);
    if (after_src)
        tg_copy(res->after_src, sizeof res->after_src, after_src);
    if (before_log)
        tg_copy(res->clog_before, sizeof res->clog_before, before_log);
    res->correction_attempted = 1;
}

int gv3_tg_correct(const char *cand_src, const Gv3TgSpec *spec, const Gv3TgSuite *suite,
                   const char *workdir, Gv3TgResult *res)
{
    int rc;
    u32 line = 0;
    char code[8], ident[64];
    char before_log[GV3_TG_LOG_MAX];
    char after_log[GV3_TG_LOG_MAX];
    if (!cand_src || !spec || !suite || !workdir || !res)
        return GV3_TG_ARGS;
    rc = gv3_tg_run(cand_src, spec, suite, workdir, res);
    if (rc == GV3_TG_OK)
        return GV3_TG_OK;
    res->correction_attempted = 1;
    tg_copy(before_log, sizeof before_log, res->clog_before);
    tg_copy(s_try, sizeof s_try, cand_src);
    if (rc == GV3_TG_COMPILE) {
        int applied = 0;
        if (tg_parse_diag_line(before_log, &line, code, sizeof code, ident, sizeof ident)) {
            if (tg_eq(code, "C2143") || tg_eq(code, "C2146") || tg_has_sub(before_log, "missing ';'")) {
                applied = tg_insert_semi(cand_src, line ? line : 1, s_try, sizeof s_try);
                if (!applied && line > 1)
                    applied = tg_insert_semi(cand_src, line - 1, s_try, sizeof s_try);
            } else if (tg_eq(code, "C2065") && ident[0])
                applied = tg_fix_ident(cand_src, ident, spec, s_try, sizeof s_try);
        }
        if (!applied && tg_has_sub(before_log, "missing ';'")) {
            applied = tg_insert_semi(cand_src, line ? line : 1, s_try, sizeof s_try);
            if (!applied && line > 1)
                applied = tg_insert_semi(cand_src, line - 1, s_try, sizeof s_try);
        }
        if (!applied) {
            tg_copy(res->reason, sizeof res->reason, "compiler failure had no bounded correction");
            res->status = GV3_TG_UNRESOLVED;
            tg_copy(res->clog_before, sizeof res->clog_before, before_log);
            return GV3_TG_UNRESOLVED;
        }
        rc = gv3_tg_run(s_try, spec, suite, workdir, res);
        tg_copy(after_log, sizeof after_log, res->clog_before);
        tg_keep_before(res, cand_src, before_log, s_try);
        tg_copy(res->clog_after, sizeof res->clog_after, after_log);
        res->compile_attempts = 2;
        if (rc == GV3_TG_OK) {
            res->corrected = 1;
            res->compiled = 1;
            res->status = GV3_TG_CORRECTED;
            tg_copy(res->reason, sizeof res->reason, "compiler-guided correction recompiled and passed tests");
            return GV3_TG_CORRECTED;
        }
        if ((rc == GV3_TG_COMPILE || rc == GV3_TG_TEST) && line > 1 &&
            tg_insert_semi(cand_src, line - 1, s_try, sizeof s_try) && !tg_eq(s_try, res->after_src)) {
            rc = gv3_tg_run(s_try, spec, suite, workdir, res);
            tg_copy(after_log, sizeof after_log, res->clog_before);
            tg_keep_before(res, cand_src, before_log, s_try);
            tg_copy(res->clog_after, sizeof res->clog_after, after_log);
            res->compile_attempts = 3;
            if (rc == GV3_TG_OK) {
                res->corrected = 1;
                res->compiled = 1;
                res->status = GV3_TG_CORRECTED;
                tg_copy(res->reason, sizeof res->reason,
                        "compiler-guided correction recompiled and passed tests");
                return GV3_TG_CORRECTED;
            }
        }
        if (rc == GV3_TG_TEST && spec->rule != GV3_TG_RULE_NONE) {
            if (tg_emit_from_spec(spec, s_try, sizeof s_try)) {
                rc = gv3_tg_run(s_try, spec, suite, workdir, res);
                tg_copy(after_log, sizeof after_log, res->clog_before);
                tg_keep_before(res, cand_src, before_log, s_try);
                tg_copy(res->clog_after, sizeof res->clog_after, after_log);
                res->compile_attempts = 4;
                if (rc == GV3_TG_OK) {
                    res->corrected = 1;
                    res->compiled = 1;
                    res->status = GV3_TG_CORRECTED;
                    tg_copy(res->reason, sizeof res->reason,
                            "runtime rewrite from spec recompiled and passed tests");
                    return GV3_TG_CORRECTED;
                }
            }
        }
        res->corrected = 0;
        res->status = GV3_TG_UNRESOLVED;
        tg_copy(res->reason, sizeof res->reason, "correction attempted; original candidate preserved");
        return GV3_TG_UNRESOLVED;
    }
    if (rc == GV3_TG_TEST) {
        res->bug_caught = 1;
        if (spec->rule == GV3_TG_RULE_NONE || !tg_emit_from_spec(spec, s_try, sizeof s_try)) {
            tg_copy(res->reason, sizeof res->reason, "runtime failure caught; no spec rewrite available");
            res->status = GV3_TG_TEST;
            return GV3_TG_TEST;
        }
        rc = gv3_tg_run(s_try, spec, suite, workdir, res);
        tg_copy(after_log, sizeof after_log, res->clog_before);
        tg_keep_before(res, cand_src, before_log, s_try);
        tg_copy(res->clog_after, sizeof res->clog_after, after_log);
        res->bug_caught = 1;
        res->compile_attempts = 2;
        if (rc == GV3_TG_OK) {
            res->corrected = 1;
            res->compiled = 1;
            res->status = GV3_TG_CORRECTED;
            tg_copy(res->reason, sizeof res->reason, "runtime failure drove a spec rewrite that passed tests");
            return GV3_TG_CORRECTED;
        }
        res->corrected = 0;
        res->status = GV3_TG_TEST;
        tg_copy(res->reason, sizeof res->reason, "runtime correction attempted; mismatch remains");
        return GV3_TG_TEST;
    }
    return rc;
}

int gv3_tg_closed_loop(const char *spec_text, const char *cand_src, const char *workdir,
                       Gv3TgSuite *suite, Gv3TgResult *res)
{
    Gv3TgSpec spec;
    int rc;
    if (!spec_text || !cand_src || !workdir || !suite || !res)
        return GV3_TG_ARGS;
    rc = gv3_tg_spec_parse(spec_text, &spec);
    if (rc != GV3_TG_OK)
        return rc;
    rc = gv3_tg_generate(&spec, cand_src, suite);
    if (rc != GV3_TG_OK)
        return rc;
    return gv3_tg_correct(cand_src, &spec, suite, workdir, res);
}
