/* Independent held-out programming evaluator. Kernel32 only, no CRT.
   Compiles the supplied candidate, runs independent behavioral tests,
   checks instruction adherence, and abstains on unsupported languages.
   Expected generated sources are not stored in this module. */
#include "gv3_prog_eval.h"

enum { PE_LOG_MAX = 65536, PE_CMD_MAX = 4096, PE_PATH_MAX = 260, PE_DRV_MAX = 8192 };

static char s_src[GV3_PE_SRC_MAX];
static char s_strip[GV3_PE_SRC_MAX];
static char s_drv[PE_DRV_MAX];
static char s_nockrt[2048];
static char s_log[PE_LOG_MAX];
static char s_obs[1024];
static wchar_t s_cmd[PE_CMD_MAX];

static const char k_nockrt[] =
    "#define WIN32_LEAN_AND_MEAN\r\n#include <windows.h>\r\n"
    "int _fltused=0;\r\n"
    "#pragma function(memset,memcpy,memmove)\r\n"
    "void *memset(void *d,int c,unsigned __int64 n){unsigned char *p=(unsigned char*)d;while(n--)*p++=(unsigned char)c;return d;}\r\n"
    "void *memcpy(void *d,const void *s,unsigned __int64 n){unsigned char *dd=(unsigned char*)d;const unsigned char *ss=(const unsigned char*)s;while(n--)*dd++=*ss++;return d;}\r\n"
    "void *memmove(void *d,const void *s,unsigned __int64 n){unsigned char *a=(unsigned char*)d;const unsigned char *b=(const unsigned char*)s;unsigned __int64 i;if(a==b||!n)return d;if(a<b){for(i=0;i<n;i++)a[i]=b[i];}else{for(i=n;i;i--)a[i-1]=b[i-1];}return d;}\r\n";

static void pe_zero(void *d, u32 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 pe_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static void pe_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (s) {
        while (s[i] && i + 1 < cap) {
            d[i] = s[i];
            i++;
        }
    }
    d[i] = 0;
}

static char pe_low(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static int pe_ieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && pe_low(*a) == pe_low(*b)) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int pe_id0(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static int pe_id(char c)
{
    return pe_id0(c) || (c >= '0' && c <= '9');
}

static int pe_space(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
}

static int pe_digit(char c)
{
    return c >= '0' && c <= '9';
}

static int pe_idok(const char *s)
{
    u32 i;
    if (!s || !s[0] || !pe_id0(s[0]))
        return 0;
    for (i = 1; s[i]; i++) {
        if (i + 1 >= GV3_PE_NAME)
            return 0;
        if (!pe_id(s[i]))
            return 0;
    }
    return 1;
}

static int pe_cat(char *d, u32 cap, u32 *n, const char *s)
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

static int pe_cat_i64(char *d, u32 cap, u32 *n, i64 v)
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
    return pe_cat(d, cap, n, u);
}

static void pe_widen(const char *s, wchar_t *w, u32 cap)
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

static int pe_join(char *out, u32 cap, const char *a, const char *b)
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

static int pe_exists(const char *path)
{
    wchar_t w[PE_PATH_MAX];
    DWORD a;
    if (!path || !path[0])
        return 0;
    pe_widen(path, w, PE_PATH_MAX);
    a = GetFileAttributesW(w);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static int pe_mkdir(const char *path)
{
    wchar_t w[PE_PATH_MAX];
    if (!path || !path[0])
        return 0;
    pe_widen(path, w, PE_PATH_MAX);
    if (GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES)
        return 1;
    return CreateDirectoryW(w, 0) || GetLastError() == ERROR_ALREADY_EXISTS;
}

static int pe_write(const char *path, const char *data, u32 len)
{
    HANDLE h;
    DWORD wr = 0;
    wchar_t w[PE_PATH_MAX];
    pe_widen(path, w, PE_PATH_MAX);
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

static int pe_read(const char *path, char *out, u32 cap, u32 *got)
{
    HANDLE h;
    DWORD n = 0;
    wchar_t w[PE_PATH_MAX];
    if (got)
        *got = 0;
    if (!out || cap < 2)
        return 0;
    out[0] = 0;
    pe_widen(path, w, PE_PATH_MAX);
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

static const char *pe_ext(const char *path)
{
    u32 i, last = 0;
    int saw = 0;
    if (!path)
        return "";
    for (i = 0; path[i]; i++) {
        if (path[i] == '.' && path[i + 1] && path[i + 1] != '\\' && path[i + 1] != '/') {
            last = i + 1;
            saw = 1;
        }
        if (path[i] == '\\' || path[i] == '/')
            saw = 0;
    }
    return saw ? path + last : "";
}

static int pe_has_sub(const char *s, const char *p)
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

static int pe_has_word(const char *s, const char *p)
{
    u32 i, j, n;
    if (!s || !p || !p[0])
        return 0;
    n = pe_len(p);
    for (i = 0; s[i]; i++) {
        if (i && pe_id(s[i - 1]))
            continue;
        for (j = 0; j < n && s[i + j] == p[j]; j++) {
        }
        if (j == n && !pe_id(s[i + n]))
            return 1;
    }
    return 0;
}

static void pe_strip_comments(const char *src, char *out, u32 cap)
{
    u32 i = 0, n = 0;
    int line = 0, block = 0, str = 0, chr = 0;
    if (!out || !cap)
        return;
    out[0] = 0;
    if (!src)
        return;
    while (src[i] && n + 1 < cap) {
        char c = src[i];
        char d = src[i + 1];
        if (line) {
            if (c == '\n') {
                line = 0;
                out[n++] = c;
            }
            i++;
            continue;
        }
        if (block) {
            if (c == '*' && d == '/') {
                block = 0;
                i += 2;
                continue;
            }
            i++;
            continue;
        }
        if (!str && !chr && c == '/' && d == '/') {
            line = 1;
            i += 2;
            continue;
        }
        if (!str && !chr && c == '/' && d == '*') {
            block = 1;
            i += 2;
            continue;
        }
        if (!chr && c == '"' && (i == 0 || src[i - 1] != '\\'))
            str = !str;
        else if (!str && c == '\'' && (i == 0 || src[i - 1] != '\\'))
            chr = !chr;
        out[n++] = c;
        i++;
    }
    out[n] = 0;
}

static int pe_defines_fn(const char *src, const char *fn)
{
    u32 i, j, n;
    if (!src || !fn || !fn[0])
        return 0;
    n = pe_len(fn);
    for (i = 0; src[i]; i++) {
        if (i && pe_id(src[i - 1]))
            continue;
        for (j = 0; j < n && src[i + j] == fn[j]; j++) {
        }
        if (j != n || pe_id(src[i + n]))
            continue;
        j = i + n;
        while (src[j] && pe_space(src[j]))
            j++;
        if (src[j] == '(')
            return 1;
    }
    return 0;
}

static int pe_parse_u32(const char *s, u32 *out)
{
    u32 v = 0;
    if (!s || !s[0] || !out)
        return 0;
    while (*s) {
        if (!pe_digit(*s))
            return 0;
        if (v > 429496729u)
            return 0;
        v = v * 10u + (u32)(*s - '0');
        s++;
    }
    *out = v;
    return 1;
}

static int pe_parse_i64_tok(const char **ps, i64 *out)
{
    const char *s = *ps;
    int neg = 0;
    u64 v = 0;
    int any = 0;
    while (*s && pe_space(*s))
        s++;
    if (*s == '-') {
        neg = 1;
        s++;
    } else if (*s == '+')
        s++;
    while (pe_digit(*s)) {
        any = 1;
        if (v > 922337203685477580ull)
            return 0;
        v = v * 10ull + (u64)(*s - '0');
        s++;
    }
    if (!any)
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

static int pe_run(wchar_t *cmd, const char *cwd, int *exit_code)
{
    SECURITY_ATTRIBUTES sa;
    HANDLE rd = 0, wr = 0;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    DWORD n = 0, total = 0, code = 1, wait;
    wchar_t wcwd[PE_PATH_MAX];
    sa.nLength = sizeof sa;
    sa.lpSecurityDescriptor = 0;
    sa.bInheritHandle = 1;
    s_log[0] = 0;
    if (!CreatePipe(&rd, &wr, &sa, 0))
        return 0;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    pe_zero(&si, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    pe_zero(&pi, sizeof pi);
    pe_widen(cwd, wcwd, PE_PATH_MAX);
    if (!CreateProcessW(0, cmd, 0, 0, 1, CREATE_NO_WINDOW, 0, cwd ? wcwd : 0, &si, &pi)) {
        CloseHandle(rd);
        CloseHandle(wr);
        return 0;
    }
    CloseHandle(wr);
    while (ReadFile(rd, s_log + total, (DWORD)((PE_LOG_MAX - 1) - total), &n, 0) && n) {
        total += n;
        if (total >= PE_LOG_MAX - 1)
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

static int pe_run_vs(const char *inner, const char *cwd, int *exit_code)
{
    char cmd[PE_CMD_MAX];
    u32 n = 0;
    cmd[0] = 0;
    if (!pe_cat(cmd, sizeof cmd, &n,
                "cmd.exe /c \"call \"C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\Common7\\Tools\\VsDevCmd.bat\" -arch=amd64 -host_arch=amd64 >nul && "))
        return 0;
    if (!pe_cat(cmd, sizeof cmd, &n, inner) || !pe_cat(cmd, sizeof cmd, &n, "\""))
        return 0;
    pe_widen(cmd, s_cmd, PE_CMD_MAX);
    return pe_run(s_cmd, cwd, exit_code);
}

static const char *pe_cty(u32 bits)
{
    return bits == 32 ? "int" : "long long";
}

static int pe_make_driver(char *out, u32 cap, const Gv3PeTask *task,
                          const Gv3PeCase *cases, u32 ncase)
{
    u32 n = 0, h, a;
    const char *ty = pe_cty(task->bits);
    out[0] = 0;
    if (!pe_cat(out, cap, &n, "#define WIN32_LEAN_AND_MEAN\r\n#include <windows.h>\r\nextern "))
        return 0;
    if (!pe_cat(out, cap, &n, ty) || !pe_cat(out, cap, &n, " ") ||
        !pe_cat(out, cap, &n, task->fn) || !pe_cat(out, cap, &n, "("))
        return 0;
    if (!task->nargs) {
        if (!pe_cat(out, cap, &n, "void"))
            return 0;
    } else {
        for (a = 0; a < task->nargs; a++) {
            if (a && !pe_cat(out, cap, &n, ", "))
                return 0;
            if (!pe_cat(out, cap, &n, ty))
                return 0;
        }
    }
    if (!pe_cat(out, cap, &n,
                ");\r\nstatic void putn(HANDLE h, long long v){char t[24];unsigned i=24;unsigned long long x;DWORD w;"
                "if(v<0){WriteFile(h,\"-\",1,&w,0);x=(v==(-9223372036854775807LL-1))?9223372036854775808ull:(unsigned long long)(-v);}"
                "else x=(unsigned long long)v;if(!x){WriteFile(h,\"0\",1,&w,0);WriteFile(h,\"\\r\\n\",2,&w,0);return;}"
                "while(x){t[--i]=(char)('0'+(x%10));x/=10;}WriteFile(h,t+i,24-i,&w,0);WriteFile(h,\"\\r\\n\",2,&w,0);}\r\n"
                "void pe_entry(void){HANDLE f=CreateFileA(\"pe_obs.txt\",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);"
                "if(f==INVALID_HANDLE_VALUE)ExitProcess(9);\r\n"))
        return 0;
    for (h = 0; h < ncase; h++) {
        if (!pe_cat(out, cap, &n, "putn(f, (long long)") || !pe_cat(out, cap, &n, task->fn) ||
            !pe_cat(out, cap, &n, "("))
            return 0;
        if (task->nargs) {
            for (a = 0; a < task->nargs; a++) {
                if (a && !pe_cat(out, cap, &n, ", "))
                    return 0;
                if (!pe_cat_i64(out, cap, &n, cases[h].args[a]))
                    return 0;
                if (task->bits == 64 && !pe_cat(out, cap, &n, "LL"))
                    return 0;
            }
        }
        if (!pe_cat(out, cap, &n, "));\r\n"))
            return 0;
    }
    if (!pe_cat(out, cap, &n, "CloseHandle(f);ExitProcess(0);}\r\n"))
        return 0;
    return 1;
}

static int pe_parse_obs(const char *obs, u32 ncase, i64 *out)
{
    const char *s = obs;
    u32 i;
    for (i = 0; i < ncase; i++) {
        if (!pe_parse_i64_tok(&s, &out[i]))
            return 0;
    }
    while (*s && pe_space(*s))
        s++;
    return *s == 0;
}

static int pe_lang_c_ext(const char *path)
{
    const char *e = pe_ext(path);
    return pe_ieq(e, "c");
}

static int pe_score_zero(Gv3PeScore *score)
{
    if (!score)
        return 0;
    pe_zero(score, sizeof *score);
    score->status = GV3_PE_ARGS;
    return 1;
}

static int pe_next_tok(const char **ps, char *tok, u32 cap)
{
    const char *s = *ps;
    u32 n = 0;
    while (*s && pe_space(*s))
        s++;
    if (!*s) {
        *ps = s;
        tok[0] = 0;
        return 0;
    }
    while (*s && !pe_space(*s)) {
        if (n + 1 >= cap)
            return 0;
        tok[n++] = *s++;
    }
    tok[n] = 0;
    *ps = s;
    return 1;
}

int gv3_prog_eval_id(const char *name, u32 *lang)
{
    if (!name)
        return GV3_PE_ARGS;
    if (pe_ieq(name, "c")) {
        if (lang)
            *lang = GV3_PE_C;
        return GV3_PE_OK;
    }
    return GV3_PE_ABSTAIN;
}

int gv3_prog_eval_parse(const char *text, Gv3PeTask *task)
{
    const char *s;
    char key[GV3_PE_TOK], val[GV3_PE_TOK];
    u32 nins = 0;
    if (!text || !task)
        return GV3_PE_ARGS;
    pe_zero(task, sizeof *task);
    task->bits = 64;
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
        if (!pe_next_tok(&s, key, sizeof key))
            break;
        if (pe_ieq(key, "lang") || pe_ieq(key, "fn") || pe_ieq(key, "nargs") ||
            pe_ieq(key, "bits") || pe_ieq(key, "need") || pe_ieq(key, "forbid")) {
            if (!pe_next_tok(&s, val, sizeof val))
                return GV3_PE_PARSE;
            if (pe_ieq(key, "lang"))
                pe_copy(task->lang, sizeof task->lang, val);
            else if (pe_ieq(key, "fn")) {
                if (!pe_idok(val))
                    return GV3_PE_PARSE;
                pe_copy(task->fn, sizeof task->fn, val);
            } else if (pe_ieq(key, "nargs")) {
                if (!pe_parse_u32(val, &task->nargs) || task->nargs > GV3_PE_ARG_MAX)
                    return GV3_PE_PARSE;
            } else if (pe_ieq(key, "bits")) {
                if (!pe_parse_u32(val, &task->bits) || (task->bits != 32 && task->bits != 64))
                    return GV3_PE_PARSE;
            } else if (pe_ieq(key, "need")) {
                if (task->nneed >= GV3_PE_NEED_MAX)
                    return GV3_PE_CAPACITY;
                pe_copy(task->need[task->nneed], GV3_PE_TOK, val);
                task->nneed++;
            } else {
                if (task->nforbid >= GV3_PE_NEED_MAX)
                    return GV3_PE_CAPACITY;
                pe_copy(task->forbid[task->nforbid], GV3_PE_TOK, val);
                task->nforbid++;
            }
            while (*s && *s != '\n')
                s++;
        } else {
            const char *line = s;
            u32 klen = pe_len(key);
            u32 i;
            while (*line && *line != '\n')
                line++;
            if (nins && nins + 1 < GV3_PE_INS_MAX)
                task->instruct[nins++] = '\n';
            for (i = 0; i < klen && nins + 1 < GV3_PE_INS_MAX; i++)
                task->instruct[nins++] = key[i];
            {
                const char *p = s;
                while (*p && *p != '\n' && nins + 1 < GV3_PE_INS_MAX)
                    task->instruct[nins++] = *p++;
            }
            task->instruct[nins] = 0;
            s = line;
        }
    }
    if (!task->lang[0] || !task->fn[0])
        return GV3_PE_PARSE;
    return GV3_PE_OK;
}

int gv3_prog_eval_load_task(const char *path, Gv3PeTask *task)
{
    static char buf[GV3_PE_INS_MAX];
    u32 got = 0;
    if (!path || !task)
        return GV3_PE_ARGS;
    if (!pe_exists(path))
        return GV3_PE_MISSING;
    if (!pe_read(path, buf, sizeof buf, &got) || !got)
        return GV3_PE_MISSING;
    return gv3_prog_eval_parse(buf, task);
}

static int pe_adhere(const Gv3PeTask *task, const char *src, const char *path)
{
    u32 i;
    pe_strip_comments(src, s_strip, sizeof s_strip);
    if (!pe_lang_c_ext(path))
        return 0;
    if (!pe_defines_fn(s_strip, task->fn))
        return 0;
    if (task->instruct[0] && pe_has_word(task->instruct, task->fn) == 0) {
        /* Instruction body may omit the name; required function is task->fn. */
    }
    if (pe_has_word(task->instruct, "python") || pe_has_word(task->instruct, "rust") ||
        pe_has_word(task->instruct, "java"))
        return 0;
    for (i = 0; i < task->nneed; i++) {
        if (!pe_has_sub(s_strip, task->need[i]) && !pe_has_word(s_strip, task->need[i]))
            return 0;
    }
    for (i = 0; i < task->nforbid; i++) {
        if (pe_has_sub(s_strip, task->forbid[i]))
            return 0;
    }
    return 1;
}

int gv3_prog_eval(const Gv3PeTask *task,
                  const char *artifact_path,
                  const Gv3PeCase *cases, u32 ncase,
                  const char *workdir,
                  Gv3PeScore *score)
{
    u32 lang = 0, got = 0, i, tn = 0;
    int rc, exitc = 1;
    char path[PE_PATH_MAX];
    char inner[1024];
    if (!pe_score_zero(score))
        return GV3_PE_ARGS;
    if (!task || !artifact_path || !workdir || !score)
        return GV3_PE_ARGS;
    if (!ncase || ncase > GV3_PE_CASE_MAX || !cases)
        return GV3_PE_ARGS;
    if (!task->lang[0] || !task->fn[0] || !pe_idok(task->fn))
        return GV3_PE_ARGS;
    if (task->nargs > GV3_PE_ARG_MAX)
        return GV3_PE_ARGS;
    if (task->bits != 32 && task->bits != 64)
        return GV3_PE_ARGS;

    rc = gv3_prog_eval_id(task->lang, &lang);
    if (rc != GV3_PE_OK) {
        score->abstain = 1;
        score->status = GV3_PE_ABSTAIN;
        return GV3_PE_ABSTAIN;
    }
    (void)lang;

    if (!artifact_path[0] || !pe_exists(artifact_path)) {
        score->status = GV3_PE_MISSING;
        return GV3_PE_MISSING;
    }
    if (!pe_read(artifact_path, s_src, sizeof s_src, &got) || !got) {
        score->status = GV3_PE_MISSING;
        return GV3_PE_MISSING;
    }

    if (!pe_adhere(task, s_src, artifact_path)) {
        score->status = GV3_PE_ADHERE;
        return GV3_PE_ADHERE;
    }
    score->adhere = 1;

    if (!pe_mkdir(workdir)) {
        score->status = GV3_PE_IO;
        return GV3_PE_IO;
    }
    if (!pe_join(path, sizeof path, workdir, "pe_cand.c") || !pe_write(path, s_src, got)) {
        score->status = GV3_PE_IO;
        return GV3_PE_IO;
    }
    if (!pe_make_driver(s_drv, sizeof s_drv, task, cases, ncase)) {
        score->status = GV3_PE_CAPACITY;
        return GV3_PE_CAPACITY;
    }
    if (!pe_join(path, sizeof path, workdir, "pe_drv.c") || !pe_write(path, s_drv, pe_len(s_drv))) {
        score->status = GV3_PE_IO;
        return GV3_PE_IO;
    }
    pe_copy(s_nockrt, sizeof s_nockrt, k_nockrt);
    if (!pe_join(path, sizeof path, workdir, "pe_nockrt.c") ||
        !pe_write(path, s_nockrt, pe_len(s_nockrt))) {
        score->status = GV3_PE_IO;
        return GV3_PE_IO;
    }
    if (!pe_join(path, sizeof path, workdir, "pe_obs.txt")) {
        score->status = GV3_PE_IO;
        return GV3_PE_IO;
    }
    DeleteFileA(path);

    SetEnvironmentVariableA("TMP", "E:\\rawrxd_build_tmp");
    SetEnvironmentVariableA("TEMP", "E:\\rawrxd_build_tmp");

    inner[0] = 0;
    tn = 0;
    if (!pe_cat(inner, sizeof inner, &tn,
                "cl /nologo /c /W3 /WX /O2 /GS- /Gs1000000 /Zl /Fope_cand.obj pe_cand.c && "
                "cl /nologo /c /W3 /WX /O2 /GS- /Gs1000000 /Zl /Fope_drv.obj pe_drv.c && "
                "cl /nologo /c /W3 /WX /O2 /GS- /Gs1000000 /Zl /Fope_nockrt.obj pe_nockrt.c && "
                "link /nologo /NODEFAULTLIB /ENTRY:pe_entry /SUBSYSTEM:CONSOLE /OUT:pe_run.exe "
                "pe_cand.obj pe_drv.obj pe_nockrt.obj kernel32.lib && pe_run.exe")) {
        score->status = GV3_PE_CAPACITY;
        return GV3_PE_CAPACITY;
    }
    if (!pe_run_vs(inner, workdir, &exitc) || exitc != 0) {
        if (pe_join(path, sizeof path, workdir, "pe_compile.log"))
            pe_write(path, s_log, pe_len(s_log));
        score->status = GV3_PE_COMPILE;
        return GV3_PE_COMPILE;
    }
    if (pe_join(path, sizeof path, workdir, "pe_compile.log"))
        pe_write(path, s_log, pe_len(s_log));
    score->compiled = 1;

    if (!pe_join(path, sizeof path, workdir, "pe_obs.txt") ||
        !pe_read(path, s_obs, sizeof s_obs, &got) || !got) {
        score->status = GV3_PE_TEST;
        score->tests_run = ncase;
        score->tests_fail = ncase;
        return GV3_PE_TEST;
    }
    if (!pe_parse_obs(s_obs, ncase, score->observed)) {
        score->status = GV3_PE_TEST;
        score->tests_run = ncase;
        score->tests_fail = ncase;
        return GV3_PE_TEST;
    }
    score->tests_run = ncase;
    for (i = 0; i < ncase; i++) {
        if (score->observed[i] == cases[i].expect)
            score->tests_pass++;
        else
            score->tests_fail++;
    }
    if (score->tests_fail) {
        score->status = GV3_PE_TEST;
        return GV3_PE_TEST;
    }
    score->status = GV3_PE_OK;
    return GV3_PE_OK;
}
