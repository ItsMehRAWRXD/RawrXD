/* Cross-domain transfer is licensed only by a retained mapping. */
#include "gv3_sem.h"
#include "gv3_structure_ext.h"

#define MAP_MAX 32
#define MAP_NAME 32
#define MAP_SEQ 16

typedef struct {
    char src[MAP_NAME], dst[MAP_NAME];
    i64 a[MAP_SEQ], b[MAP_SEQ];
    u32 n;
    int sequenced;
} GvMap;

static GvMap g_map[MAP_MAX];
static u32 g_nmap;

static int name_ok(const char *s) {
    u32 n = 0;
    if (!s || !s[0]) return 0;
    while (s[n]) { if (n + 1 >= MAP_NAME) return 0; n++; }
    return 1;
}

int gv3_map_count(void) { return (int)g_nmap; }

int gv3_map_retain(const char *src, const char *dst, const i64 *a, const i64 *b, u32 n) {
    u32 i;
    if (!name_ok(src) || !name_ok(dst) || sem_eq(src, dst)) return SEM_INVALID;
    if (n && (!a || !b || n < 2 || n > MAP_SEQ)) return SEM_INVALID;
    for (i = 0; i < g_nmap; i++) {
        if (sem_ieq(g_map[i].src, src) && sem_ieq(g_map[i].dst, dst) && g_map[i].n == n) {
            u32 k, same = 1;
            if (n) {
                for (k = 0; k < n; k++) if (g_map[i].a[k] != a[k] || g_map[i].b[k] != b[k]) same = 0;
            }
            if (same) return SEM_OK;
        }
    }
    if (g_nmap >= MAP_MAX) return SEM_CAPACITY;
    sem_copy(g_map[g_nmap].src, MAP_NAME, src);
    sem_copy(g_map[g_nmap].dst, MAP_NAME, dst);
    g_map[g_nmap].n = n;
    g_map[g_nmap].sequenced = n ? 1 : 0;
    if (n) {
        for (i = 0; i < n; i++) { g_map[g_nmap].a[i] = a[i]; g_map[g_nmap].b[i] = b[i]; }
    }
    g_nmap++;
    return SEM_OK;
}

static int seq_eq(const i64 *x, const i64 *y, u32 n) {
    u32 i; for (i = 0; i < n; i++) if (x[i] != y[i]) return 0; return 1;
}

int gv3_transfer_analogy(const i64 *a, const i64 *b, u32 n) {
    u32 i, hit = 0;
    if (!a || !b || n < 2) return SEM_INVALID;
    if (!g_nmap) return SEM_UNKNOWN;
    if (gs_structural_analogy(a, b, n) != GS_OK) return SEM_UNKNOWN;
    for (i = 0; i < g_nmap; i++) {
        if (!g_map[i].sequenced) { hit = 1; continue; }
        if (g_map[i].n != n) continue;
        if (seq_eq(a, g_map[i].a, n) && seq_eq(b, g_map[i].b, n)) { hit = 1; continue; }
        if (gs_structural_analogy(a, g_map[i].a, n) == GS_OK &&
            gs_structural_analogy(b, g_map[i].b, n) == GS_OK) hit = 1;
    }
    return hit ? SEM_OK : SEM_UNKNOWN;
}
