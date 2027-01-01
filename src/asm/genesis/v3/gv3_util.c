#include "gv3.h"

int _fltused = 0;

void *gv_alloc(u64 n) { return VirtualAlloc(0, n ? n : 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); }
void gv_free(void *p) { if (p) VirtualFree(p, 0, MEM_RELEASE); }
void gv3_copy_bytes(void *d, const void *s, u64 n);
void gv3_zero_bytes(void *d, u64 n);
void gv_copy(void *d, const void *s, u64 n) { gv3_copy_bytes(d, s, n); }
void gv_zero(void *d, u64 n) { gv3_zero_bytes(d, n); }
u32 gv3_len_cstr(const char *s);
int gv3_eq_cstr(const char *a, const char *b);
int gv3_ieq_cstr(const char *a, const char *b);
int gv3_starts_cstr(const char *s, const char *p);
int gv3_isspace_ch(int c);
int gv3_isid0_ch(int c);
int gv3_isid_ch(int c);
u32 gv_len(const char *s) { return gv3_len_cstr(s); }
int gv_eq(const char *a, const char *b) { return gv3_eq_cstr(a, b); }
int gv_ieq(const char *a, const char *b) { return gv3_ieq_cstr(a, b); }
int gv_starts(const char *s, const char *p) { return gv3_starts_cstr(s, p); }
int gv_isid0(int c) { return gv3_isid0_ch(c); }
int gv_isid(int c) { return gv3_isid_ch(c); }
int gv_isspace(int c) { return gv3_isspace_ch(c); }

int gv3_u64_cstr(const char *s, u64 *out);
int gv_u64(const char *s, u64 *out) { return gv3_u64_cstr(s, out); }

static char obuf[16384];
static u32 olen;
void gv_flush(void) {
    DWORD w;
    if (olen) WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), obuf, olen, &w, 0);
    olen = 0;
}
static int muted;
void gv_mute(int on) { muted = on; }
void gv_putn(const char *s, u32 n) {
    if (muted) return;
    while (n--) { if (olen == sizeof obuf) gv_flush(); obuf[olen++] = *s++; }
}
void gv_puts(const char *s) { gv_putn(s, gv_len(s)); }
void gv_putu(u64 v) {
    char t[24]; int i = 24;
    do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    gv_putn(t + i, 24 - i);
}
void gv_puti(i64 v) {
    if (v < 0) { gv_puts("-"); gv_putu(0 - (u64)v); } else gv_putu((u64)v);
}
void gv_kv(const char *k, u64 v) { gv_puts(k); gv_puts("="); gv_putu(v); gv_puts("\r\n"); }
int gv_error(int code, const char *msg) {
    gv_puts("[FAIL] "); gv_puts(msg); gv_puts("\r\n"); gv_flush();
    return code;
}

char *gv_utf8(const wchar_t *w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, 0, 0, 0, 0);
    char *s;
    if (n <= 0) return 0;
    s = (char *)gv_alloc(n + 1);
    if (s) WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, 0, 0);
    return s;
}

/* Reads a whole file up to max bytes and NUL-terminates it. */
char *gv_read(const wchar_t *path, u32 max, u32 *len) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    LARGE_INTEGER sz; char *b = 0; DWORD got = 0;
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (GetFileSizeEx(h, &sz) && sz.QuadPart <= max) {
        b = (char *)gv_alloc(sz.QuadPart + 1);
        if (b && (!ReadFile(h, b, (DWORD)sz.QuadPart, &got, 0) || got != sz.QuadPart)) { gv_free(b); b = 0; }
    }
    CloseHandle(h);
    if (b && len) *len = got;
    return b;
}

int gv_write(const wchar_t *path, const void *data, u32 len) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    DWORD w = 0; int ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(h, data, len, &w, 0) && w == len;
    return CloseHandle(h) && ok;
}

/* Replaces a file through a flushed temporary copy, so readers see either the
   old content or the new. */
int gv_replace(const wchar_t *path, const wchar_t *tmp, const void *data, u32 len) {
    HANDLE h = CreateFileW(tmp, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    DWORD w = 0; int ok, i;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(h, data, len, &w, 0) && w == len && FlushFileBuffers(h);
    ok = CloseHandle(h) && ok;
    /* Scanners may briefly hold the old file open. */
    if (ok) for (i = 0; !(ok = MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) && i < 20; i++) Sleep(25);
    if (!ok) DeleteFileW(tmp);
    return ok;
}

wchar_t *gv_wide(const char *s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, 0, 0); wchar_t *w;
    if (n <= 0) return 0;
    w = (wchar_t *)gv_alloc((u64)n * 2 + 2);
    if (w) MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
    return w;
}

/* Splits on whitespace and the extra separators, in place. -1 if too many. */
int gv_split(char *s, char **t, int max, const char *extra) {
    int n = 0;
    for (;;) {
        const char *e;
        while (*s) {
            if (!gv_isspace(*s)) { for (e = extra; *e && *e != *s; e++) {} if (!*e) break; }
            s++;
        }
        if (!*s) return n;
        if (n == max) return -1;
        t[n++] = s;
        while (*s) {
            if (!gv_isspace(*s)) { for (e = extra; *e && *e != *s; e++) {} if (!*e) { s++; continue; } }
            break;
        }
        if (*s) *s++ = 0;
    }
}

char *gv_line(char **cur) {
    char *s = *cur, *e;
    if (!*s) return 0;
    for (e = s; *e && *e != '\n'; e++) {}
    if (*e) *e++ = 0;
    *cur = e;
    e = s + gv_len(s);
    while (e > s && gv_isspace(e[-1])) *--e = 0;
    while (gv_isspace(*s)) s++;
    return s;
}

int gv_u32(const char *s, u32 *out) { u64 v; if (!gv_u64(s, &v) || v > 0xFFFFFFFFu) return 0; *out = (u32)v; return 1; }
void gv_ks(const char *k, const char *v) { gv_puts(k); gv_puts("="); gv_puts(v); gv_puts("\r\n"); }
