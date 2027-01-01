/* Compact retained intelligence store. 50 MiB budget. Reconstruct on demand.
   Bind, path, byte/record counts and cost cache are TLS-owned so concurrent
   Mind sessions can reconstruct independent stores without cross-talk. */
#include "gv3_intel.h"
#include "gv3_skill_memory.h"
#include "gv3_acquire.h"

typedef struct {
    wchar_t root[MAX_PATH], path[MAX_PATH], cost[MAX_PATH];
    u64 bytes, last_us;
    u32 recs;
} IntelTls;

static DWORD t_slot = TLS_OUT_OF_INDEXES;
static volatile long t_state;

static int tls_boot(void) {
    long s = InterlockedCompareExchange(&t_state, 1, 0);
    if (s == 0) {
        t_slot = TlsAlloc();
        InterlockedExchange(&t_state, t_slot == TLS_OUT_OF_INDEXES ? 3 : 2);
        return t_state == 2;
    }
    while (t_state == 1) Sleep(0);
    return t_state == 2;
}

static IntelTls *intel(void) {
    IntelTls *s;
    if (!tls_boot()) return 0;
    s = (IntelTls *)TlsGetValue(t_slot);
    if (s) return s;
    s = (IntelTls *)gv_alloc(sizeof(IntelTls));
    if (!s) return 0;
    gv_zero(s, sizeof(IntelTls));
    if (!TlsSetValue(t_slot, s)) { gv_free(s); return 0; }
    return s;
}

static void path_of(IntelTls *s) {
    u32 i = 0;
    while (s->root[i] && i + 1 < MAX_PATH) { s->path[i] = s->root[i]; i++; }
    s->path[i] = 0;
    if (i + 12 < MAX_PATH) {
        s->path[i++] = L'\\'; s->path[i++] = L'i'; s->path[i++] = L'n'; s->path[i++] = L't';
        s->path[i++] = L'e'; s->path[i++] = L'l'; s->path[i++] = L'.'; s->path[i++] = L'a';
        s->path[i++] = L'c'; s->path[i++] = L'q'; s->path[i] = 0;
    }
    i = 0;
    while (s->root[i] && i + 1 < MAX_PATH) { s->cost[i] = s->root[i]; i++; }
    s->cost[i] = 0;
    if (i + 12 < MAX_PATH) {
        s->cost[i++] = L'\\'; s->cost[i++] = L'i'; s->cost[i++] = L'n'; s->cost[i++] = L't';
        s->cost[i++] = L'e'; s->cost[i++] = L'l'; s->cost[i++] = L'.'; s->cost[i++] = L'c';
        s->cost[i++] = L'o'; s->cost[i++] = L's'; s->cost[i++] = L't'; s->cost[i] = 0;
    }
}
void gv3_intel_note_us(u64 us) {
    IntelTls *s = intel();
    char t[24]; int i = 23; u64 v = us;
    if (!s) return;
    path_of(s);
    s->last_us = us;
    t[23] = 0;
    do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    gv_write(s->cost, t + i, (u32)(23 - i));
}
u64 gv3_intel_last_us(void) {
    IntelTls *s = intel();
    u32 n = 0; char *t; u64 v = 0;
    if (!s) return 0;
    path_of(s);
    if (s->last_us) return s->last_us;
    t = gv_read(s->cost, 32, &n);
    if (!t) return 0;
    t[n] = 0;
    gv_u64(t, &v);
    gv_free(t);
    s->last_us = v;
    return v;
}
static u64 file_bytes(IntelTls *s) {
    HANDLE h = CreateFileW(s->path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    LARGE_INTEGER sz;
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0) { CloseHandle(h); return 0; }
    CloseHandle(h);
    return (u64)sz.QuadPart;
}
static void recount(IntelTls *s, const char *text) {
    const char *p = text;
    s->recs = 0;
    if (!p) return;
    while (*p) {
        if (p[0] == 'R' && p[1] == 'E' && p[2] == 'C' && p[3] == ' ') s->recs++;
        while (*p && *p != '\n') p++;
        if (*p) p++;
    }
}

int gv3_intel_bind(const wchar_t *root) {
    IntelTls *s = intel();
    u32 i = 0, n = 0; char *text;
    if (!s || !root) return 0;
    while (root[i] && i + 1 < MAX_PATH) { s->root[i] = root[i]; i++; }
    s->root[i] = 0; path_of(s);
    s->bytes = file_bytes(s); s->recs = 0;
    text = gv3_intel_load(&n);
    if (text) { recount(s, text); gv_free(text); }
    return 1;
}
u64 gv3_intel_bytes(void) { IntelTls *s = intel(); return s ? s->bytes : 0; }
u32 gv3_intel_records(void) { IntelTls *s = intel(); return s ? s->recs : 0; }

static u64 leaf_bytes(const wchar_t *root, const wchar_t *leaf) {
    wchar_t path[MAX_PATH];
    u32 i = 0, k = 0;
    HANDLE h;
    LARGE_INTEGER sz;
    if (!root || !leaf) return 0;
    while (root[i] && i + 1 < MAX_PATH) { path[i] = root[i]; i++; }
    if (i && path[i - 1] != L'\\' && path[i - 1] != L'/' && i + 1 < MAX_PATH) path[i++] = L'\\';
    while (leaf[k] && i + 1 < MAX_PATH) path[i++] = leaf[k++];
    path[i] = 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0) { CloseHandle(h); return 0; }
    CloseHandle(h);
    return (u64)sz.QuadPart;
}

static int join_child(wchar_t *out, u32 cap, const wchar_t *dir, const wchar_t *name) {
    u32 i = 0, k = 0;
    if (!out || !cap || !dir || !name) return 0;
    while (dir[i] && i + 1 < cap) { out[i] = dir[i]; i++; }
    if (i && out[i - 1] != L'\\' && out[i - 1] != L'/' && i + 1 < cap) out[i++] = L'\\';
    while (name[k] && i + 1 < cap) out[i++] = name[k++];
    if (name[k]) return 0;
    out[i] = 0;
    return 1;
}

static u64 walk_bytes(const wchar_t *dir, u32 depth) {
    wchar_t pat[MAX_PATH], child[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    u64 n = 0;
    if (!dir || !dir[0] || depth > 16) return 0;
    if (!join_child(pat, MAX_PATH, dir, L"*")) return 0;
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (fd.cFileName[0] == L'.' && (!fd.cFileName[1] || (fd.cFileName[1] == L'.' && !fd.cFileName[2])))
            continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (!join_child(child, MAX_PATH, dir, fd.cFileName)) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) n += walk_bytes(child, depth + 1);
        else n += ((u64)fd.nFileSizeHigh << 32) | (u64)fd.nFileSizeLow;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

u64 gv3_intel_backup_bytes(void) {
    IntelTls *s = intel();
    if (!s || !s->root[0]) return 0;
    return leaf_bytes(s->root, L"skill.ramf.bak") + leaf_bytes(s->root, L"intel.acq.bak");
}

u64 gv3_intel_physical_bytes(void) {
    IntelTls *s = intel();
    if (!s || !s->root[0]) return gv3_intel_bytes() + gv3_acquire_bytes() + gv3_skill_memory_bytes();
    return walk_bytes(s->root, 0);
}

int gv3_intel_room(u64 extra) {
    u64 logical = gv3_intel_bytes() + gv3_acquire_bytes() + gv3_skill_memory_bytes();
    u64 physical = gv3_intel_physical_bytes();
    if (logical > INTEL_BUDGET || physical > INTEL_BUDGET) return 0;
    if (extra > INTEL_BUDGET - logical) return 0;
    if (extra > INTEL_BUDGET - physical) return 0;
    return 1;
}

char *gv3_intel_load(u32 *n) {
    IntelTls *s = intel();
    u32 got = 0; char *t;
    if (n) *n = 0;
    if (!s) return 0;
    path_of(s);
    if (s->bytes > INTEL_BUDGET) return 0;
    t = gv_read(s->path, (u32)INTEL_BUDGET, &got);
    if (t) t[got] = 0;
    if (t && n) *n = got;
    return t;
}

int gv3_intel_append(const char *text, u32 n) {
    IntelTls *s = intel();
    u32 oldn = 0; char *old, *all; int ok;
    if (!s || !text || !n) return 0;
    path_of(s);
    old = gv3_intel_load(&oldn);
    if (s->bytes + n + gv3_skill_memory_bytes() + gv3_acquire_bytes() > INTEL_BUDGET) { gv_free(old); return 0; }
    if (!gv3_intel_room((u64)n + 2ull)) { gv_free(old); return 0; }
    all = (char *)gv_alloc((u64)oldn + n + 2);
    if (!all) { gv_free(old); return 0; }
    if (old && oldn) gv_copy(all, old, oldn);
    gv_copy(all + oldn, text, n);
    if (!n || text[n - 1] != '\n') all[oldn + n++] = '\n';
    all[oldn + n] = 0;
    ok = gv_write(s->path, all, oldn + n);
    gv_free(all);
    if (ok) {
        s->bytes = file_bytes(s); s->recs++;
        if (gv3_intel_physical_bytes() > INTEL_BUDGET ||
            (gv3_intel_bytes() + gv3_acquire_bytes() + gv3_skill_memory_bytes()) > INTEL_BUDGET) {
            if (old && oldn) gv_write(s->path, old, oldn);
            else DeleteFileW(s->path);
            s->bytes = file_bytes(s);
            if (s->recs) s->recs--;
            ok = 0;
        }
    }
    gv_free(old);
    return ok;
}

u32 gv3_compress_store(char *out, u32 cap) {
    IntelTls *s = intel();
    u32 n = 0;
    if (!s || !out || cap < 32) return 0;
    out[0] = 0;
    {
        const char *p = "RETAINED_BYTES=";
        while (*p && n + 1 < cap) out[n++] = *p++;
    }
    {
        char t[24]; int i = 23; u64 v = s->bytes;
        t[23] = 0;
        do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v);
        while (t[i] && n + 1 < cap) out[n++] = t[i++];
    }
    {
        const char *p = "\nRETAINED_RECORDS=";
        while (*p && n + 1 < cap) out[n++] = *p++;
    }
    {
        char t[24]; int i = 23; u64 v = s->recs;
        t[23] = 0;
        do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v);
        while (t[i] && n + 1 < cap) out[n++] = t[i++];
    }
    {
        const char *p = "\nRETENTION_BUDGET_BYTES=52428800\nINTELLIGENCE_RECONSTRUCTION=UNPROVEN\n";
        while (*p && n + 1 < cap) out[n++] = *p++;
        out[n] = 0;
    }
    return n;
}
