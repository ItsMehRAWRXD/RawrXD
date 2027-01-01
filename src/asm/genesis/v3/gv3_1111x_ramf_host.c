/* CRT host for compiling existing gv3_ramf.c / gv3_sha.c beside the
   1111X measurement candidate. This is not a second RAMF store. */
#include "gv3.h"
#include <stdlib.h>
#include <string.h>

void *gv_alloc(u64 n) { return VirtualAlloc(0, n ? n : 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); }
void gv_free(void *p) { if (p) VirtualFree(p, 0, MEM_RELEASE); }
void gv_copy(void *d, const void *s, u64 n) { memcpy(d, s, (size_t)n); }
void gv_zero(void *d, u64 n) { memset(d, 0, (size_t)n); }

u32 gv_len(const char *s)
{
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

int gv_eq(const char *a, const char *b)
{
    if (!a || !b) return 0;
    while (*a && *b) {
        if (*a != *b) return 0;
        a++;
        b++;
    }
    return !*a && !*b;
}

int gv_isspace(int c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

int gv_u64(const char *s, u64 *out)
{
    u64 v = 0;
    if (!s || !*s || !out) return 0;
    while (*s) {
        if (*s < '0' || *s > '9') return 0;
        if (v > (~0ull - (u64)(*s - '0')) / 10ull) return 0;
        v = v * 10ull + (u64)(*s - '0');
        s++;
    }
    *out = v;
    return 1;
}

int gv_u32(const char *s, u32 *out)
{
    u64 v;
    if (!gv_u64(s, &v) || v > 0xFFFFFFFFu || !out) return 0;
    *out = (u32)v;
    return 1;
}

char *gv_read(const wchar_t *path, u32 max, u32 *len)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    LARGE_INTEGER sz;
    char *b = 0;
    DWORD got = 0;
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (GetFileSizeEx(h, &sz) && sz.QuadPart <= max) {
        b = (char *)gv_alloc((u64)sz.QuadPart + 1);
        if (b && (!ReadFile(h, b, (DWORD)sz.QuadPart, &got, 0) || got != sz.QuadPart)) {
            gv_free(b);
            b = 0;
        }
        if (b) b[got] = 0;
    }
    CloseHandle(h);
    if (b && len) *len = got;
    return b;
}

int gv_write(const wchar_t *path, const void *data, u32 len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    DWORD w = 0;
    int ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(h, data, len, &w, 0) && w == len;
    return CloseHandle(h) && ok;
}

int gv_replace(const wchar_t *path, const wchar_t *tmp, const void *data, u32 len)
{
    HANDLE h = CreateFileW(tmp, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    DWORD w = 0;
    int ok, i;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(h, data, len, &w, 0) && w == len && FlushFileBuffers(h);
    ok = CloseHandle(h) && ok;
    if (ok) {
        for (i = 0; !(ok = MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) && i < 20; i++)
            Sleep(25);
    }
    if (!ok) DeleteFileW(tmp);
    return ok;
}

wchar_t *gv_wide(const char *s)
{
    int n;
    wchar_t *w;
    if (!s) return 0;
    n = MultiByteToWideChar(CP_UTF8, 0, s, -1, 0, 0);
    if (n <= 0) return 0;
    w = (wchar_t *)gv_alloc((u64)n * 2 + 2);
    if (w) MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
    return w;
}

int gv_split(char *s, char **t, int max, const char *extra)
{
    int n = 0;
    if (!s || !t || max <= 0) return -1;
    for (;;) {
        const char *e;
        while (*s) {
            if (!gv_isspace(*s)) {
                for (e = extra ? extra : ""; *e && *e != *s; e++) {}
                if (!*e) break;
            }
            s++;
        }
        if (!*s) return n;
        if (n == max) return -1;
        t[n++] = s;
        while (*s) {
            if (!gv_isspace(*s)) {
                for (e = extra ? extra : ""; *e && *e != *s; e++) {}
                if (!*e) {
                    s++;
                    continue;
                }
            }
            break;
        }
        if (*s) *s++ = 0;
    }
}

static char obuf[4096];
static u32 olen;
void gv_flush(void)
{
    DWORD w;
    if (olen) WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), obuf, olen, &w, 0);
    olen = 0;
}
void gv_mute(int on) { (void)on; }
void gv_putn(const char *s, u32 n)
{
    while (n--) {
        if (olen == sizeof obuf) gv_flush();
        obuf[olen++] = *s++;
    }
}
void gv_puts(const char *s) { gv_putn(s, gv_len(s)); }
void gv_putu(u64 v)
{
    char t[24];
    int i = 24;
    do {
        t[--i] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    gv_putn(t + i, 24 - i);
}
void gv_kv(const char *k, u64 v)
{
    gv_puts(k);
    gv_puts("=");
    gv_putu(v);
    gv_puts("\r\n");
}
void gv_ks(const char *k, const char *v)
{
    gv_puts(k);
    gv_puts("=");
    gv_puts(v ? v : "");
    gv_puts("\r\n");
}
int gv_error(int code, const char *msg)
{
    gv_puts("[FAIL] ");
    gv_puts(msg ? msg : "");
    gv_puts("\r\n");
    gv_flush();
    return code;
}

/* gv3_ramf.c command/expert paths reference these; the measurement host
   retains capabilities through RAMF_Open/Write/Commit and does not load skills. */
u64 SkillHash(const void *p, u64 n) { (void)p; (void)n; return 0; }
int SkillRamfSave(GvReg *r, const wchar_t *path) { (void)r; (void)path; return 0; }
int SkillRamfLoad(GvReg *r, const wchar_t *path) { (void)r; (void)path; return 0; }
