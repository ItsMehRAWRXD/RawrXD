/* Shared intelligence view over retained knowledge. Sessions copy a
   snapshot at bind/select; mutations of shared.mind take the write lock.
   Kernel32 only. */
#include "gv3_shared_intelligence.h"

static SRWLOCK g_rw;
static int g_ok;
static wchar_t g_root[MAX_PATH], g_shared[MAX_PATH];
static u32 g_gen;
static u64 g_bytes;

static void path_join(wchar_t *d, const wchar_t *a, const wchar_t *b) {
    u32 n = 0;
    while (a && a[n] && n + 1 < MAX_PATH) { d[n] = a[n]; n++; }
    if (n && d[n - 1] != L'\\' && d[n - 1] != L'/' && n + 1 < MAX_PATH) d[n++] = L'\\';
    while (b && *b && n + 1 < MAX_PATH) d[n++] = *b++;
    d[n] = 0;
}

static u64 file_bytes(const wchar_t *path) {
    HANDLE h;
    LARGE_INTEGER sz;
    if (!path || !path[0]) return 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0) { CloseHandle(h); return 0; }
    CloseHandle(h);
    return (u64)sz.QuadPart;
}

int gv3_si_bind(const wchar_t *root) {
    u32 i = 0;
    if (!root) return 0;
    if (!g_ok) { InitializeSRWLock(&g_rw); g_ok = 1; }
    AcquireSRWLockExclusive(&g_rw);
    while (root[i] && i + 1 < MAX_PATH) { g_root[i] = root[i]; i++; }
    g_root[i] = 0;
    path_join(g_shared, g_root, L"shared.mind");
    g_bytes = file_bytes(g_shared);
    if (!g_gen) g_gen = 1;
    ReleaseSRWLockExclusive(&g_rw);
    return 1;
}

void gv3_si_read_lock(void) { if (g_ok) AcquireSRWLockShared(&g_rw); }
void gv3_si_read_unlock(void) { if (g_ok) ReleaseSRWLockShared(&g_rw); }
void gv3_si_write_lock(void) { if (g_ok) AcquireSRWLockExclusive(&g_rw); }
void gv3_si_write_unlock(void) { if (g_ok) ReleaseSRWLockExclusive(&g_rw); }

u32 gv3_si_generation(void) { return g_gen; }

u32 gv3_si_bump(void) {
    g_gen++;
    if (!g_gen) g_gen = 1;
    g_bytes = file_bytes(g_shared);
    return g_gen;
}

const wchar_t *gv3_si_root(void) { return g_root; }
const wchar_t *gv3_si_shared_path(void) { return g_shared; }
u64 gv3_si_shared_bytes(void) { return g_bytes; }
u32 gv3_si_readonly(void) { return 1; }
