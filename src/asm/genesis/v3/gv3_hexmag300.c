/* C ABI over additive HexMag 300 MASM. Does not replace HexMag swarm. */
#include "gv3_hexmag300.h"

int HexMag300_Init(void);
int HexMag300_IsInit(void);
int HexMag300_Submit(const char *req, u32 len);
int HexMag300_Run(void);
u32 HexMag300_RegisteredCount(void);
u32 HexMag300_BoundCount(void);
u32 HexMag300_UnboundCount(void);
u32 HexMag300_ProcessSpawns(void);
u32 HexMag300_ModelsLoaded(void);
u32 HexMag300_ActivatedCount(void);
u32 HexMag300_CopyCandidate(char *dst, u32 cap);
u32 HexMag300_CopyResult(char *dst, u32 cap);
u32 HexMag300_PoolMax(void);
u32 HexMag300_Verified(void);

static u32 h_len(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static int h_put(char *out, u32 cap, u32 *n, const char *s) {
    if (!out || !n || !cap) return 0;
    while (s && *s) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}

static int h_putu(char *out, u32 cap, u32 *n, u32 v) {
    char t[16];
    int i = 15;
    t[15] = 0;
    do { t[--i] = (char)('0' + (v % 10u)); v /= 10u; } while (v);
    return h_put(out, cap, n, t + i);
}

int gv3_hexmag300_ensure(void) {
    if (HexMag300_IsInit()) return 1;
    return HexMag300_Init() == 0;
}

u32 gv3_hexmag300_registered(void) {
    if (!gv3_hexmag300_ensure()) return 0;
    return HexMag300_RegisteredCount();
}

u32 gv3_hexmag300_bound(void) {
    if (!gv3_hexmag300_ensure()) return 0;
    return HexMag300_BoundCount();
}

u32 gv3_hexmag300_unbound(void) {
    if (!gv3_hexmag300_ensure()) return 0;
    return HexMag300_UnboundCount();
}

int gv3_hexmag300_status(char *out, u32 cap) {
    u32 n = 0;
    if (!out || cap < 32) return 0;
    out[0] = 0;
    if (!gv3_hexmag300_ensure()) return 0;
    if (!h_put(out, cap, &n, "registered ") || !h_putu(out, cap, &n, HexMag300_RegisteredCount()) ||
        !h_put(out, cap, &n, "\nbound ") || !h_putu(out, cap, &n, HexMag300_BoundCount()) ||
        !h_put(out, cap, &n, "\nunbound ") || !h_putu(out, cap, &n, HexMag300_UnboundCount()) ||
        !h_put(out, cap, &n, "\nprocess_spawns ") || !h_putu(out, cap, &n, HexMag300_ProcessSpawns()) ||
        !h_put(out, cap, &n, "\nmodels_loaded ") || !h_putu(out, cap, &n, HexMag300_ModelsLoaded()) ||
        !h_put(out, cap, &n, "\npool_max ") || !h_putu(out, cap, &n, HexMag300_PoolMax()) ||
        !h_put(out, cap, &n, "\nlegacy_hexmag_roles 3\nlegacy_handoff_depth 16\nlegacy_max_workers 8\n") ||
        !h_put(out, cap, &n, "registered_300_is_not_300_functional 1\n"))
        return 0;
    return 1;
}

int gv3_hexmag300_run(const char *req, char *out, u32 cap) {
    u32 len;
    if (!req || !out || cap < 2) return 0;
    out[0] = 0;
    if (!gv3_hexmag300_ensure()) return 0;
    len = h_len(req);
    if (!len) return 0;
    if (HexMag300_Submit(req, len) != 0) return 0;
    if (HexMag300_Run() != 0) return 0;
    if (!HexMag300_CopyCandidate(out, cap) && !HexMag300_CopyResult(out, cap)) return 0;
    return out[0] != 0;
}
