/* Workspace media measurement adapter for later Mind ingest. Kernel32 only. */
#include "gv3_media_ask.h"

#define ASK_PATH 1024

static u32 wlen(const wchar_t *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static wchar_t wfold(wchar_t c) {
    if (c >= L'A' && c <= L'Z') return (wchar_t)(c + 32);
    if (c == L'/') return L'\\';
    return c;
}

static int wcopy(wchar_t *d, u32 cap, const wchar_t *s) {
    u32 i = 0;
    if (!d || !cap || !s) return 0;
    while (s[i]) {
        if (i + 1 >= cap) return 0;
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
    return 1;
}

static int slash_norm(wchar_t *s) {
    u32 i;
    if (!s) return 0;
    for (i = 0; s[i]; i++) if (s[i] == L'/') s[i] = L'\\';
    return 1;
}

static int canon(const wchar_t *in, wchar_t *out, u32 cap) {
    DWORD n;
    if (!in || !out || cap < 4) return 0;
    n = GetFullPathNameW(in, cap, out, 0);
    if (!n || n >= cap) return 0;
    return slash_norm(out);
}

static int is_dir(const wchar_t *path) {
    DWORD a = GetFileAttributesW(path);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

static int is_file(const wchar_t *path) {
    DWORD a = GetFileAttributesW(path);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static int inside_workspace(const wchar_t *root, const wchar_t *full) {
    u32 i, rn, fn;
    wchar_t prefix[ASK_PATH];
    if (!root || !full) return 0;
    rn = wlen(root); fn = wlen(full);
    if (!rn || fn <= rn || rn + 2 >= ASK_PATH) return 0;
    if (!wcopy(prefix, ASK_PATH, root)) return 0;
    if (prefix[rn - 1] != L'\\') {
        prefix[rn] = L'\\';
        prefix[rn + 1] = 0;
        rn++;
    }
    if (fn < rn) return 0;
    for (i = 0; i < rn; i++) if (wfold(prefix[i]) != wfold(full[i])) return 0;
    return 1;
}

static int join_rel(const wchar_t *root, const wchar_t *rel, wchar_t *out, u32 cap) {
    u32 i = 0, j = 0, rn;
    if (!root || !rel || !out || cap < 4) return 0;
    rn = wlen(root);
    if (!rn || rn + 2 >= cap) return 0;
    while (i < rn) { out[i] = root[i]; i++; }
    if (out[i - 1] != L'\\') out[i++] = L'\\';
    while (rel[j]) {
        if (i + 1 >= cap) return 0;
        out[i++] = rel[j++] == L'/' ? L'\\' : rel[j - 1];
    }
    out[i] = 0;
    return 1;
}

static int path_absolute(const wchar_t *p) {
    if (!p || !p[0]) return 0;
    if (p[0] == L'\\' && p[1] == L'\\') return 1;
    if (((p[0] >= L'A' && p[0] <= L'Z') || (p[0] >= L'a' && p[0] <= L'z')) && p[1] == L':') return 1;
    return 0;
}

static int resolve_workspace_file(const char *workspace, const char *path, wchar_t *full, u32 cap) {
    wchar_t *ww = 0, *wp = 0, root[ASK_PATH], joined[ASK_PATH];
    int ok = 0;
    if (!workspace || !workspace[0] || !path || !path[0] || !full || cap < 4) return 0;
    ww = gv_wide(workspace);
    wp = gv_wide(path);
    if (!ww || !wp) goto done;
    if (!canon(ww, root, ASK_PATH) || !is_dir(root)) goto done;
    if (path_absolute(wp)) {
        if (!canon(wp, full, cap)) goto done;
    } else {
        if (!join_rel(root, wp, joined, ASK_PATH) || !canon(joined, full, cap)) goto done;
    }
    if (!inside_workspace(root, full) || !is_file(full)) goto done;
    ok = 1;
done:
    gv_free(ww); gv_free(wp);
    return ok;
}

static char *read_workspace_file(const char *workspace, const char *path, u32 *n) {
    wchar_t full[ASK_PATH];
    if (n) *n = 0;
    if (!resolve_workspace_file(workspace, path, full, ASK_PATH)) return 0;
    return gv_read(full, GV3_MEDIA_ASK_MAX, n);
}

int gv3_media_ask_clear(Gv3MediaSem *sem) {
    if (!sem) return 0;
    gv_zero(sem, sizeof *sem);
    return 1;
}

int gv3_media_ask_mem(const u8 *in, u32 n, Gv3MediaSem *sem) {
    Gv3MediaSem tmp;
    if (!sem) return 0;
    gv3_media_ask_clear(sem);
    if (!in || !n) return 0;
    if (!gv3_media_interpret(in, n, &tmp) || !tmp.measured) return 0;
    if (tmp.kind != GV3_MK_PNG && tmp.kind != GV3_MK_JPEG && tmp.kind != GV3_MK_BMP &&
        tmp.kind != GV3_MK_PPM && tmp.kind != GV3_MK_WAV) return 0;
    *sem = tmp;
    return 1;
}

int gv3_media_ask_pcm_mem(const u8 *pcm, u32 n, u32 rate, u32 channels, u32 bits, Gv3MediaSem *sem) {
    Gv3MediaSem tmp;
    if (!sem) return 0;
    gv3_media_ask_clear(sem);
    if (!pcm || !n || !rate || !channels || (bits != 8 && bits != 16)) return 0;
    if (!gv3_pcm_stats(pcm, n, rate, channels, bits, &tmp) || !tmp.measured || tmp.kind != GV3_MK_PCM) return 0;
    *sem = tmp;
    return 1;
}

int gv3_media_ask(const char *workspace, const char *path, Gv3MediaSem *sem) {
    u32 n = 0; char *b; int ok;
    if (!sem) return 0;
    gv3_media_ask_clear(sem);
    b = read_workspace_file(workspace, path, &n);
    if (!b || !n) { gv_free(b); return 0; }
    ok = gv3_media_ask_mem((u8 *)b, n, sem);
    gv_free(b);
    return ok;
}

int gv3_media_ask_pcm(const char *workspace, const char *path, u32 rate, u32 channels, u32 bits, Gv3MediaSem *sem) {
    u32 n = 0; char *b; int ok;
    if (!sem) return 0;
    gv3_media_ask_clear(sem);
    b = read_workspace_file(workspace, path, &n);
    if (!b || !n) { gv_free(b); return 0; }
    ok = gv3_media_ask_pcm_mem((u8 *)b, n, rate, channels, bits, sem);
    gv_free(b);
    return ok;
}

static int putc_n(char *out, u32 cap, u32 *n, char c) {
    if (*n + 1 >= cap) return 0;
    out[(*n)++] = c;
    return 1;
}

static int puts_n(char *out, u32 cap, u32 *n, const char *s) {
    while (*s) if (!putc_n(out, cap, n, *s++)) return 0;
    return 1;
}

static int putu_n(char *out, u32 cap, u32 *n, u32 v) {
    char t[16]; int i = 16;
    if (!v) return putc_n(out, cap, n, '0');
    do { t[--i] = (char)('0' + (v % 10)); v /= 10; } while (v);
    while (i < 16) if (!putc_n(out, cap, n, t[i++])) return 0;
    return 1;
}

static int kv_n(char *out, u32 cap, u32 *n, const char *k, u32 v) {
    return puts_n(out, cap, n, k) && putc_n(out, cap, n, '=') && putu_n(out, cap, n, v) && puts_n(out, cap, n, "\r\n");
}

static int hex_n(char *out, u32 cap, u32 *n, const u8 *p, u32 nbytes) {
    static const char hex[] = "0123456789abcdef";
    u32 i;
    for (i = 0; i < nbytes; i++) {
        if (!putc_n(out, cap, n, hex[p[i] >> 4]) || !putc_n(out, cap, n, hex[p[i] & 15])) return 0;
    }
    return 1;
}

int gv3_media_ask_format(const Gv3MediaSem *sem, char *out, u32 cap, u32 *n) {
    u32 used = 0;
    if (n) *n = 0;
    if (!sem || !out || cap < 2 || !sem->measured) return 0;
    if (!kv_n(out, cap, &used, "kind", sem->kind)) return 0;
    if (sem->kind == GV3_MK_PNG || sem->kind == GV3_MK_JPEG || sem->kind == GV3_MK_BMP ||
        sem->kind == GV3_MK_PPM || sem->kind == GV3_MK_RGB) {
        if (!kv_n(out, cap, &used, "width", sem->width) || !kv_n(out, cap, &used, "height", sem->height) ||
            !kv_n(out, cap, &used, "samples", sem->samples) || !kv_n(out, cap, &used, "mean_r", sem->mean_r) ||
            !kv_n(out, cap, &used, "mean_g", sem->mean_g) || !kv_n(out, cap, &used, "mean_b", sem->mean_b) ||
            !kv_n(out, cap, &used, "min_luma", sem->min_luma) || !kv_n(out, cap, &used, "max_luma", sem->max_luma) ||
            !kv_n(out, cap, &used, "mean_luma", sem->mean_luma) || !kv_n(out, cap, &used, "unique", sem->unique) ||
            !kv_n(out, cap, &used, "edges", sem->edges) || !kv_n(out, cap, &used, "objects", sem->objects)) return 0;
    } else if (sem->kind == GV3_MK_WAV || sem->kind == GV3_MK_PCM) {
        if (!kv_n(out, cap, &used, "rate", sem->rate) || !kv_n(out, cap, &used, "channels", sem->channels) ||
            !kv_n(out, cap, &used, "bits", sem->bits) || !kv_n(out, cap, &used, "samples", sem->samples) ||
            !kv_n(out, cap, &used, "duration_ms", sem->duration_ms) || !kv_n(out, cap, &used, "rms", sem->rms) ||
            !kv_n(out, cap, &used, "peak", sem->peak) || !kv_n(out, cap, &used, "zc", sem->zc) ||
            !kv_n(out, cap, &used, "mean_abs", sem->mean_abs)) return 0;
    } else return 0;
    if (!kv_n(out, cap, &used, "measured", sem->measured)) return 0;
    if (!puts_n(out, cap, &used, "sha256=") || !hex_n(out, cap, &used, sem->sha256, 32) || !puts_n(out, cap, &used, "\r\n")) return 0;
    out[used] = 0;
    if (n) *n = used;
    return 1;
}
