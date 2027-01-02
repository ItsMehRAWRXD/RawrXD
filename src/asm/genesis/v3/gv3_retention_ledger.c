#include "gv3_retention_ledger.h"
#include "gv3_intel.h"
#include "gv3_acquire.h"
#include "gv3_skill_memory.h"

static wchar_t g_lr_root[MAX_PATH];
static u64 g_lr_ceiling_override = 0;

static u32 lr_len(const char *s) { u32 n = 0; while (s && s[n]) n++; return n; }
static void lr_cat(char *d, u32 cap, const char *s) {
    u32 n = lr_len(d), i = 0;
    while (s && s[i] && n + 1 < cap) d[n++] = s[i++];
    if (cap) d[n] = 0;
}
static void lr_putu(char *d, u32 cap, u64 v) {
    char t[24]; int i = 23; t[23] = 0;
    do { t[--i] = (char)('0' + (int)(v % 10)); v /= 10; } while (v);
    lr_cat(d, cap, t + i);
}
static int lr_ieq(const wchar_t *a, const wchar_t *b) {
    u32 i = 0;
    while (a[i] && b[i]) {
        wchar_t ca = a[i], cb = b[i];
        if (ca >= L'A' && ca <= L'Z') ca = (wchar_t)(ca + 32);
        if (cb >= L'A' && cb <= L'Z') cb = (wchar_t)(cb + 32);
        if (ca != cb) return 0;
        i++;
    }
    return a[i] == b[i];
}

static wchar_t g_lr_cap_path[MAX_PATH];

void gv3_retention_bind(const wchar_t *mind_root) {
    u32 i = 0;
    if (!mind_root || !mind_root[0]) return;
    while (mind_root[i] && i + 1 < MAX_PATH) { g_lr_root[i] = mind_root[i]; i++; }
    while (i > 0 && g_lr_root[i - 1] == L'\\') i--;
    g_lr_root[i] = 0;
    /* Load persisted ceiling override from <mind>\retention_cap.cfg (persists across CLI processes) */
    u32 p = 0;
    while (g_lr_root[p] && p + 24 < MAX_PATH) { g_lr_cap_path[p] = g_lr_root[p]; p++; }
    const wchar_t *leaf = L"\\retention_cap.cfg";
    for (u32 j = 0; leaf[j] && p + 1 < MAX_PATH; j++) g_lr_cap_path[p++] = leaf[j];
    g_lr_cap_path[p] = 0;
    u32 n = 0;
    char *b = gv_read(g_lr_cap_path, 128, &n);
    u64 v = 0;
    if (b && n >= 1 && gv_u64(b, &v)) {
        g_lr_ceiling_override = (v > 0 && v < GV3_RETENTION_MAX_BYTES) ? v : 0;
    } else {
        g_lr_ceiling_override = 0;
    }
    if (b) gv_free(b);
}

static u64 join_w_lr(wchar_t *out, const wchar_t *dir, const wchar_t *leaf) {
    u32 i = 0;
    while (dir[i] && i + 1 < MAX_PATH) { out[i] = dir[i]; i++; }
    if (i && out[i - 1] != L'\\' && i + 1 < MAX_PATH) out[i++] = L'\\';
    for (u32 k = 0; leaf[k] && i + 1 < MAX_PATH; k++) out[i++] = leaf[k];
    out[i] = 0;
    return i;
}

static u64 file_sz_w(const wchar_t *p) {
    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (!GetFileAttributesExW(p, GetFileExInfoStandard, &fa)) return 0;
    if (fa.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) return 0;
    return ((u64)fa.nFileSizeHigh << 32) | (u64)fa.nFileSizeLow;
}

static int ends_w_ci(const wchar_t *name, const wchar_t *suffix) {
    u32 n = 0, s = 0;
    while (name[n]) n++;
    while (suffix[s]) s++;
    if (s > n) return 0;
    return lr_ieq(name + (n - s), suffix);
}

/* Walk all persistent and temporary files under mind root once so nothing is double-counted. */
static void walk_root(const wchar_t *dir, u32 depth, u64 *rag_b, u64 *prov_b, u64 *other_b) {
    if (depth > 10) return;
    wchar_t pat[MAX_PATH];
    if (join_w_lr(pat, dir, L"*") >= MAX_PATH - 1) return;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.cFileName[0] == L'.' && (!fd.cFileName[1] || (fd.cFileName[1] == L'.' && !fd.cFileName[2]))) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        wchar_t full[MAX_PATH];
        if (join_w_lr(full, dir, fd.cFileName) >= MAX_PATH) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            walk_root(full, depth + 1, rag_b, prov_b, other_b);
        } else {
            u64 sz = ((u64)fd.nFileSizeHigh << 32) | (u64)fd.nFileSizeLow;
            /* Classify by file name or parent \rag\ */
            int in_rag = 0;
            for (u32 q = 0; full[q]; q++) {
                if (full[q] == L'\\' && (full[q+1] == L'r' || full[q+1] == L'R') && (full[q+2] == L'a' || full[q+2] == L'A') &&
                    (full[q+3] == L'g' || full[q+3] == L'G') && full[q+4] == L'\\') { in_rag = 1; break; }
            }
            if (in_rag) {
                *rag_b += sz;
            } else if (lr_ieq(fd.cFileName, L"intel.acq") || lr_ieq(fd.cFileName, L"intel.acq.bak") ||
                       lr_ieq(fd.cFileName, L"skills.acq") || lr_ieq(fd.cFileName, L"skill.ramf") ||
                       lr_ieq(fd.cFileName, L"skill.ramf.bak")) {
                *other_b += sz; /* counted in on-disk physical total below via acq_mech_disk */
            } else if (ends_w_ci(fd.cFileName, L".tmp")) {
                *prov_b += sz; /* temporary persistence files count toward aggregate */
            } else {
                *prov_b += sz; /* all other persistent files (provenance, journals, etc.) under mind root */
            }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

Gv3RetentionSnapshot gv3_retention_snapshot(void) {
    Gv3RetentionSnapshot s;
    s.rag_bytes = 0; s.mech_bytes = 0; s.acq_bytes = 0; s.prov_bytes = 0; s.other_mind_bytes = 0; s.total_bytes = 0;
    s.ceiling_bytes = g_lr_ceiling_override ? (g_lr_ceiling_override < GV3_RETENTION_MAX_BYTES ? g_lr_ceiling_override : GV3_RETENTION_MAX_BYTES) : GV3_RETENTION_MAX_BYTES;
    if (!g_lr_root[0]) return s;

    walk_root(g_lr_root, 0, &s.rag_bytes, &s.prov_bytes, &s.other_mind_bytes);

    /* Physical total on disk under mind root = rag + prov + other (intel.acq, skills.acq, etc.) */
    u64 phys_total = s.rag_bytes + s.prov_bytes + s.other_mind_bytes;

    /* Logical runtime sub-counters (may be in memory or mirror on-disk intel.acq / skills.acq):
       report non-overlapping maxima against the on-disk mech/acq bytes so nothing is double-counted. */
    wchar_t leafp[MAX_PATH];
    u64 intel_disk = 0, skills_disk = 0;
    join_w_lr(leafp, g_lr_root, L"intel.acq"); intel_disk = file_sz_w(leafp);
    join_w_lr(leafp, g_lr_root, L"skills.acq"); skills_disk = file_sz_w(leafp);

    u64 mech_runtime = gv3_skill_memory_bytes();
    u64 acq_runtime = gv3_acquire_bytes();
    u64 intel_runtime = gv3_intel_bytes();
    u64 mech_acq_runtime = mech_runtime + acq_runtime;
    u64 mech_acq_disk = (s.other_mind_bytes > intel_disk + skills_disk) ? s.other_mind_bytes : (intel_disk + skills_disk);
    u64 mech_acq_total = mech_acq_runtime;
    if (mech_acq_disk > mech_acq_total) mech_acq_total = mech_acq_disk;
    if (intel_runtime > mech_acq_total) mech_acq_total = intel_runtime;

    /* Partition mech_acq_total non-overlappingly into mech_bytes and acq_bytes. */
    s.mech_bytes = mech_runtime;
    if (s.mech_bytes > mech_acq_total) s.mech_bytes = mech_acq_total;
    s.acq_bytes = mech_acq_total - s.mech_bytes;
    /* Any backup intel files in other_mind_bytes above intel_disk+skills_disk fold into provenance/reserve. */
    if (s.other_mind_bytes > intel_disk + skills_disk)
        s.prov_bytes += (s.other_mind_bytes - (intel_disk + skills_disk));
    s.other_mind_bytes = 0;
    (void)phys_total;
    s.total_bytes = s.rag_bytes + s.mech_bytes + s.acq_bytes + s.prov_bytes;
    return s;
}

u64 gv3_retention_total_bytes(void) { return gv3_retention_snapshot().total_bytes; }
u64 gv3_retention_ceiling(void) {
    return g_lr_ceiling_override && g_lr_ceiling_override < GV3_RETENTION_MAX_BYTES ? g_lr_ceiling_override : GV3_RETENTION_MAX_BYTES;
}

int gv3_retention_room(u64 extra) {
    Gv3RetentionSnapshot s = gv3_retention_snapshot();
    if (s.total_bytes > s.ceiling_bytes) return 0;
    if (extra > s.ceiling_bytes - s.total_bytes) return 0;
    return 1;
}

int gv3_retention_can_replace(u64 old_bytes, u64 new_bytes) {
    Gv3RetentionSnapshot s = gv3_retention_snapshot();
    u64 cur_after_removing_old = (s.total_bytes > old_bytes) ? (s.total_bytes - old_bytes) : 0;
    if (cur_after_removing_old > s.ceiling_bytes) return 0;
    if (new_bytes > s.ceiling_bytes - cur_after_removing_old) return 0;
    return 1;
}

void gv3_retention_set_ceiling_override(u64 ceiling_or_zero_for_default) {
    if (ceiling_or_zero_for_default == 0 || ceiling_or_zero_for_default > GV3_RETENTION_MAX_BYTES)
        g_lr_ceiling_override = 0;
    else
        g_lr_ceiling_override = ceiling_or_zero_for_default;
    if (g_lr_cap_path[0]) {
        if (g_lr_ceiling_override) {
            char nb[32]; u32 i = 0;
            u64 v = g_lr_ceiling_override;
            char tmp[24]; int k = 23; tmp[k] = 0;
            do { tmp[--k] = (char)('0' + (int)(v % 10)); v /= 10; } while (v);
            while (tmp[k]) nb[i++] = tmp[k++];
            nb[i++] = '\n'; nb[i] = 0;
            gv_write(g_lr_cap_path, nb, i);
        } else {
            DeleteFileW(g_lr_cap_path);
        }
    }
}

void gv3_retention_emit_kv(char *out, u32 cap) {
    Gv3RetentionSnapshot s = gv3_retention_snapshot();
    if (!out || cap < 64) return;
    if (out[0]) lr_cat(out, cap, "\n");
    lr_cat(out, cap, "AGGREGATE_RETENTION_ENFORCED=1\n");
    lr_cat(out, cap, "RETAINED_INTELLIGENCE_BYTES_MAX="); lr_putu(out, cap, GV3_RETENTION_MAX_BYTES);
    lr_cat(out, cap, "\nAGGREGATE_RETENTION_CEILING="); lr_putu(out, cap, s.ceiling_bytes);
    lr_cat(out, cap, "\nRAG_PERSISTED_BYTES="); lr_putu(out, cap, s.rag_bytes);
    lr_cat(out, cap, "\nMECHANISM_BYTES="); lr_putu(out, cap, s.mech_bytes);
    lr_cat(out, cap, "\nACQ_RECORD_BYTES="); lr_putu(out, cap, s.acq_bytes);
    lr_cat(out, cap, "\nPROVENANCE_RESERVE_BYTES="); lr_putu(out, cap, s.prov_bytes);
    lr_cat(out, cap, "\nRETAINED_INTELLIGENCE_TOTAL_BYTES="); lr_putu(out, cap, s.total_bytes);
    lr_cat(out, cap, "\nRETENTION_HEADROOM_BYTES="); lr_putu(out, cap, s.total_bytes < s.ceiling_bytes ? (s.ceiling_bytes - s.total_bytes) : 0);
}

const wchar_t *gv3_retention_root_w(void) { return g_lr_root; }
