/* GUURU discovers structure and category from source bytes.
   Extension is not the authority. Unsupported content remains unresolved. */
#include "gv3_guuru.h"
#include "gv3_digest.h"
#include "gv3_skill_memory.h"

#define GU_READ 65536u
#define GU_CAT 160
#define GU_KEY 95

static u32 slen(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}
static char lowc(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static int ieq(const char *a, const char *b) {
    u32 i = 0;
    if (!a || !b) return 0;
    while (a[i] && b[i] && lowc(a[i]) == lowc(b[i])) i++;
    return !a[i] && !b[i];
}
static void copy_cap(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int is_id0(char c) {
    c = lowc(c);
    return (c >= 'a' && c <= 'z') || c == '_';
}
static int is_id(char c) {
    c = lowc(c);
    return is_id0(c) || (c >= '0' && c <= '9');
}
static int c_type(const char *w) {
    return ieq(w, "int") || ieq(w, "long") || ieq(w, "short") || ieq(w, "void") ||
           ieq(w, "i64") || ieq(w, "u32") || ieq(w, "bool") || ieq(w, "unsigned");
}
static int printable_text(const char *b, u32 n) {
    u32 i, bad = 0;
    if (!b || !n) return 0;
    for (i = 0; i < n; i++) {
        u8 c = (u8)b[i];
        if (c == 0) return 0;
        if (c < 9 || (c > 13 && c < 32)) bad++;
    }
    return bad * 20u <= n;
}
static u32 skip_ws(const char *s, u32 n, u32 i) {
    while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
    return i;
}
static u32 read_id(const char *s, u32 n, u32 i, char *w, u32 cap) {
    u32 k = 0;
    i = skip_ws(s, n, i);
    if (i >= n || !is_id0(s[i])) { if (w && cap) w[0] = 0; return i; }
    while (i < n && is_id(s[i]) && k + 1 < cap) w[k++] = lowc(s[i++]);
    if (w && cap) w[k] = 0;
    return i;
}
static int has_c_fn(const char *s, u32 n) {
    u32 i = 0;
    while (i < n) {
        char w[32];
        u32 j;
        i = read_id(s, n, i, w, sizeof w);
        if (!w[0]) { i++; continue; }
        if (!c_type(w)) continue;
        j = read_id(s, n, i, w, sizeof w);
        while (c_type(w)) j = read_id(s, n, j, w, sizeof w);
        j = skip_ws(s, n, j);
        if (w[0] && j < n && s[j] == '(') {
            u32 k = j, r;
            while (k < n && s[k] != '{' && s[k] != ';') k++;
            if (k < n && s[k] == '{') {
                r = k;
                while (r + 5 < n) {
                    if (lowc(s[r]) == 'r' && lowc(s[r + 1]) == 'e' && lowc(s[r + 2]) == 't' &&
                        lowc(s[r + 3]) == 'u' && lowc(s[r + 4]) == 'r' && lowc(s[r + 5]) == 'n')
                        return 1;
                    r++;
                }
            }
        }
        i = j > i ? j : i + 1;
    }
    return 0;
}
static int has_formula(const char *s, u32 n) {
    u32 i = 0;
    while (i < n) {
        char w[32];
        u32 j = read_id(s, n, i, w, sizeof w);
        if (!w[0]) { i++; continue; }
        j = skip_ws(s, n, j);
        if (j < n && s[j] == '(') {
            while (j < n && s[j] != ')' && s[j] != '\n') j++;
            if (j < n && s[j] == ')') {
                j = skip_ws(s, n, j + 1);
                if (j < n && s[j] == '=') return 1;
            }
        }
        i = j > i ? j : i + 1;
    }
    return 0;
}
static int has_fact(const char *s, u32 n) {
    u32 i = 0;
    while (i + 4 < n) {
        if ((i == 0 || !is_id(s[i - 1])) &&
            lowc(s[i]) == 'i' && lowc(s[i + 1]) == 's' && !is_id(s[i + 2])) {
            u32 j = skip_ws(s, n, i + 2);
            if (j < n && ((s[j] >= '0' && s[j] <= '9') || is_id0(s[j]))) return 1;
        }
        i++;
    }
    return 0;
}
static int has_json(const char *s, u32 n) {
    u32 i = skip_ws(s, n, 0), q = 0, c = 0;
    if (i >= n || (s[i] != '{' && s[i] != '[')) return 0;
    for (; i < n; i++) {
        if (s[i] == '"') q++;
        if (s[i] == ':') c++;
    }
    return q >= 2 && c >= 1;
}
static int has_csv(const char *s, u32 n) {
    u32 i = 0, lines = 0, cols = 0, cur = 1, started = 0;
    while (i < n) {
        if (s[i] == ',') { cur++; started = 1; }
        if (s[i] == '\n' || i + 1 == n) {
            if (started) {
                if (!lines) cols = cur;
                else if (cur != cols) return 0;
                lines++;
            }
            cur = 1;
            started = 0;
        }
        i++;
    }
    return lines >= 2 && cols >= 2;
}
static int has_assign(const char *s, u32 n) {
    u32 i = 0;
    while (i < n) {
        char w[32];
        u32 j = read_id(s, n, i, w, sizeof w);
        if (!w[0]) { i++; continue; }
        j = skip_ws(s, n, j);
        if (j < n && s[j] == '=' && (j + 1 >= n || s[j + 1] != '=')) {
            j = skip_ws(s, n, j + 1);
            if (j < n && ((s[j] >= '0' && s[j] <= '9') || is_id0(s[j]) || s[j] == '-')) return 1;
        }
        i = j > i ? j : i + 1;
    }
    return 0;
}
static int has_markdown(const char *s, u32 n) {
    u32 i = 0;
    if (n && s[0] == '#') return 1;
    while (i + 1 < n) {
        if (s[i] == '\n' && s[i + 1] == '#') return 1;
        i++;
    }
    return 0;
}
static int safetensors_hdr(const char *b, u32 n) {
    u64 h = 0;
    u32 i;
    if (n < 10) return 0;
    for (i = 0; i < 8; i++) h |= ((u64)(u8)b[i]) << (8u * i);
    if (h < 2 || h > 100000000ull) return 0;
    return b[8] == '{';
}
static void add_cat(char *cats, u32 cap, const char *c) {
    u32 n = slen(cats);
    if (!c || !c[0]) return;
    if (n && n + 1 < cap) cats[n++] = ' ';
    while (*c && n + 1 < cap) cats[n++] = *c++;
    cats[n] = 0;
}
static char *read_prefix(const char *path, u32 max, u32 *len);

static int has_tok(const char *s, const char *w) {
    u32 i, n;
    if (!s || !w) return 0;
    n = slen(w);
    for (i = 0; s[i]; i++) {
        u32 j;
        if (i && s[i - 1] != ' ') continue;
        for (j = 0; j < n && s[i + j] && s[i + j] == w[j]; j++) {}
        if (j == n && (s[i + n] == 0 || s[i + n] == ' ')) return 1;
    }
    return 0;
}
static void classify_bytes(const char *bytes, u32 n, char *cats, u32 cap) {
    u32 supported = 0;
    cats[0] = 0;
    if (n >= 4 && bytes[0] == 'G' && bytes[1] == 'G' && bytes[2] == 'U' && bytes[3] == 'F') {
        add_cat(cats, cap, "gguf");
        add_cat(cats, cap, "tensor-structure");
        add_cat(cats, cap, "supported");
        return;
    }
    if (safetensors_hdr(bytes, n)) {
        add_cat(cats, cap, "safetensors");
        add_cat(cats, cap, "parameter-structure");
        add_cat(cats, cap, "supported");
        return;
    }
    if (n >= 2 && bytes[0] == 'M' && bytes[1] == 'Z') {
        add_cat(cats, cap, "pe-binary");
        add_cat(cats, cap, "unresolved");
        return;
    }
    if (n >= 8 && (u8)bytes[0] == 0x89 && bytes[1] == 'P' && bytes[2] == 'N' && bytes[3] == 'G') {
        add_cat(cats, cap, "png-image");
        add_cat(cats, cap, "unresolved");
        return;
    }
    if (n >= 12 && bytes[0] == 'R' && bytes[1] == 'I' && bytes[2] == 'F' && bytes[3] == 'F' &&
        bytes[8] == 'W' && bytes[9] == 'A' && bytes[10] == 'V' && bytes[11] == 'E') {
        add_cat(cats, cap, "wav-audio");
        add_cat(cats, cap, "unresolved");
        return;
    }
    if (n >= 8 && bytes[4] == 'f' && bytes[5] == 't' && bytes[6] == 'y' && bytes[7] == 'p') {
        add_cat(cats, cap, "video-container");
        add_cat(cats, cap, "unresolved");
        return;
    }
    if (printable_text(bytes, n)) {
        add_cat(cats, cap, "text");
        if (has_c_fn(bytes, n)) {
            add_cat(cats, cap, "c-source");
            add_cat(cats, cap, "computational");
            supported = 1;
        }
        if (has_formula(bytes, n)) {
            add_cat(cats, cap, "formula");
            add_cat(cats, cap, "mathematical");
            supported = 1;
        }
        if (has_fact(bytes, n)) {
            add_cat(cats, cap, "facts");
            add_cat(cats, cap, "semantic");
            supported = 1;
        }
        if (has_assign(bytes, n)) {
            add_cat(cats, cap, "assignment");
            add_cat(cats, cap, "semantic");
            supported = 1;
        }
        if (has_json(bytes, n)) {
            add_cat(cats, cap, "json");
            add_cat(cats, cap, "discovered");
        }
        if (has_csv(bytes, n)) {
            add_cat(cats, cap, "csv");
            add_cat(cats, cap, "discovered");
        }
        if (has_markdown(bytes, n)) {
            add_cat(cats, cap, "markdown");
            add_cat(cats, cap, "discovered");
        }
        if (!supported) add_cat(cats, cap, "text-unresolved");
        add_cat(cats, cap, supported ? "supported" : "unresolved");
        return;
    }
    add_cat(cats, cap, "binary-unknown");
    add_cat(cats, cap, "unresolved");
}

int gv3_guuru_classify_path(const char *path, char *out, u32 cap) {
    wchar_t *w;
    char *bytes, cats[GU_CAT], again[GU_CAT], hex[65], key[GU_KEY + 1], why[96];
    u32 n = 0, i;
    if (out && cap) out[0] = 0;
    if (!path || !path[0] || !out || cap < 16) return GUURU_FAIL;
    bytes = read_prefix(path, GU_READ, &n);
    if (!bytes) { copy_cap(out, cap, "FAIL_CLOSED the source could not be read."); return GUURU_FAIL; }
    classify_bytes(bytes, n, cats, sizeof cats);
    gv_free(bytes);

    bytes = read_prefix(path, GU_READ, &n);
    if (!bytes) {
        copy_cap(out, cap, "FAIL_CLOSED independent category verification could not reread the source.");
        return GUURU_FAIL;
    }
    classify_bytes(bytes, n, again, sizeof again);
    gv_free(bytes);
    if (!ieq(cats, again)) {
        copy_cap(out, cap, "FAIL_CLOSED independent category verification disagreed.");
        return GUURU_FAIL;
    }

    hex[0] = 0;
    w = gv_wide(path);
    if (w) { gd_hash_file(w, hex); gv_free(w); }
    key[0] = 'g'; key[1] = 'u'; key[2] = 'u'; key[3] = 'r'; key[4] = 'u'; key[5] = ':';
    i = 0;
    while (hex[i] && i < 16 && 6 + i < GU_KEY) { key[6 + i] = hex[i]; i++; }
    key[6 + i] = 0;
    why[0] = 0;
    if (key[6] && cats[0] && (!has_tok(cats, "unresolved") || has_tok(cats, "discovered")))
        gv3_skill_memory_retain_verified(GV3_SKILL_MECHANISM, key, cats, "guuru-discover", 1, why, sizeof why);

    copy_cap(out, cap, "guuru ");
    {
        u32 k = slen(out), z = 0;
        while (cats[z] && k + 1 < cap) out[k++] = cats[z++];
        out[k] = 0;
    }
    return GUURU_OK;
}

int gv3_guuru_categories(const char *path, char *cats, u32 cap) {
    char *bytes, again[GU_CAT];
    u32 n = 0;
    if (cats && cap) cats[0] = 0;
    if (!path || !path[0] || !cats || cap < 16) return 0;
    bytes = read_prefix(path, GU_READ, &n);
    if (!bytes) return 0;
    classify_bytes(bytes, n, cats, cap);
    gv_free(bytes);
    bytes = read_prefix(path, GU_READ, &n);
    if (!bytes) { cats[0] = 0; return 0; }
    classify_bytes(bytes, n, again, sizeof again);
    gv_free(bytes);
    if (!ieq(cats, again)) { cats[0] = 0; return 0; }
    return cats[0] != 0;
}

int gv3_guuru_supported_digest(const char *path) {
    char cats[GU_CAT];
    if (!gv3_guuru_categories(path, cats, sizeof cats)) return 0;
    return has_tok(cats, "supported") && !has_tok(cats, "unresolved");
}

static void route_key(const char *cats, char *key, u32 cap) {
    u64 h;
    u32 i, n = 0;
    const char *hex = "0123456789abcdef";
    if (!key || cap < 28) { if (key && cap) key[0] = 0; return; }
    h = SkillHash(cats ? cats : "", cats ? slen(cats) : 0);
    key[n++] = 'g'; key[n++] = 'u'; key[n++] = 'u'; key[n++] = 'r'; key[n++] = 'u';
    key[n++] = '-'; key[n++] = 'r'; key[n++] = 'o'; key[n++] = 'u'; key[n++] = 't';
    key[n++] = 'e'; key[n++] = ':';
    for (i = 0; i < 16 && n + 1 < cap; i++) key[n++] = hex[(h >> ((15u - i) * 4u)) & 15u];
    key[n] = 0;
}

int gv3_guuru_infer_route(const char *cats, char *route, u32 cap) {
    if (route && cap) route[0] = 0;
    if (!cats || !route || cap < 8) return 0;
    if (has_tok(cats, "gguf")) { copy_cap(route, cap, "extract gguf"); return 1; }
    if (has_tok(cats, "safetensors")) { copy_cap(route, cap, "extract safetensors"); return 1; }
    if (has_tok(cats, "supported") && (has_tok(cats, "c-source") || has_tok(cats, "formula") ||
        has_tok(cats, "facts") || has_tok(cats, "assignment"))) {
        copy_cap(route, cap, "extract document");
        return 1;
    }
    if (has_tok(cats, "discovered") && (has_tok(cats, "json") || has_tok(cats, "csv") || has_tok(cats, "markdown"))) {
        copy_cap(route, cap, "extract document");
        return 1;
    }
    copy_cap(route, cap, "queue unresolved");
    return 1;
}

int gv3_guuru_learned_route(const char *cats, char *route, u32 cap) {
    char key[GU_KEY + 1], spec[240], prov[64];
    if (route && cap) route[0] = 0;
    if (!cats || !cats[0] || !route || cap < 8) return 0;
    route_key(cats, key, sizeof key);
    spec[0] = 0;
    if (!gv3_skill_memory_lookup(GV3_SKILL_MECHANISM, key, spec, sizeof spec, prov, sizeof prov) || !spec[0])
        return 0;
    copy_cap(route, cap, spec);
    return 1;
}

int gv3_guuru_learn_route(const char *cats, const char *route) {
    char key[GU_KEY + 1], why[96];
    if (!cats || !cats[0] || !route || !route[0]) return 0;
    if (has_tok(cats, "unresolved") && !has_tok(cats, "supported")) return 0;
    route_key(cats, key, sizeof key);
    why[0] = 0;
    return gv3_skill_memory_retain_verified(GV3_SKILL_MECHANISM, key, route, "guuru-route", 1, why, sizeof why);
}

static void join_unresolved(wchar_t *out, u32 cap, const wchar_t *root) {
    u32 i = 0, k = 0;
    const wchar_t *leaf = L"unresolved.acq";
    if (!out || !cap) return;
    out[0] = 0;
    if (!root) return;
    while (root[i] && i + 1 < cap) { out[i] = root[i]; i++; }
    if (i && out[i - 1] != L'\\' && out[i - 1] != L'/' && i + 1 < cap) out[i++] = L'\\';
    while (leaf[k] && i + 1 < cap) out[i++] = leaf[k++];
    out[i] = 0;
}

int gv3_guuru_queue_unresolved(const wchar_t *mind_root, const char *path, const char *cats) {
    wchar_t upath[MAX_PATH], *w;
    char hex[65], block[768], *old;
    u32 n = 0, oldn = 0, i;
    HANDLE h;
    DWORD wr = 0;
    if (!mind_root || !path || !path[0]) return 0;
    hex[0] = 0;
    w = gv_wide(path);
    if (w) { gd_hash_file(w, hex); gv_free(w); }
    join_unresolved(upath, MAX_PATH, mind_root);
    old = gv_read(upath, 1u << 20, &oldn);
    if (old && hex[0]) {
        for (i = 0; i + 8 < oldn; i++) {
            u32 k = 0;
            while (hex[k] && old[i + k] == hex[k]) k++;
            if (!hex[k] && k == 64) { gv_free(old); return 1; }
        }
    }
    n = 0; block[0] = 0;
    {
        const char *p = "UNRESOLVED path ";
        while (*p && n + 1 < sizeof block) block[n++] = *p++;
        p = path;
        while (*p && n + 1 < sizeof block) block[n++] = *p++;
        p = "\nCATEGORIES ";
        while (*p && n + 1 < sizeof block) block[n++] = *p++;
        p = cats ? cats : "unknown";
        while (*p && n + 1 < sizeof block) block[n++] = *p++;
        p = "\nHASH ";
        while (*p && n + 1 < sizeof block) block[n++] = *p++;
        p = hex;
        while (*p && n + 1 < sizeof block) block[n++] = *p++;
        p = "\nCREDIT=0\nENDUNRESOLVED\n";
        while (*p && n + 1 < sizeof block) block[n++] = *p++;
        block[n] = 0;
    }
    h = CreateFileW(upath, FILE_APPEND_DATA, FILE_SHARE_READ, 0, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    gv_free(old);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!WriteFile(h, block, n, &wr, 0) || wr != n) { CloseHandle(h); return 0; }
    CloseHandle(h);
    return 1;
}

static char *read_prefix(const char *path, u32 max, u32 *len) {
    wchar_t *w;
    HANDLE h;
    LARGE_INTEGER sz;
    DWORD want, got = 0;
    char *b;
    if (len) *len = 0;
    w = gv_wide(path);
    if (!w) return 0;
    h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    gv_free(w);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0) { CloseHandle(h); return 0; }
    want = (sz.QuadPart > (LONGLONG)max) ? max : (DWORD)sz.QuadPart;
    b = (char *)gv_alloc((u64)want + 1);
    if (!b || !ReadFile(h, b, want, &got, 0) || got != want) {
        gv_free(b);
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    b[got] = 0;
    if (len) *len = got;
    return b;
}

static int starts_cmd(const char *q, const char *cmd, const char **rest) {
    u32 i = 0;
    if (!q || !cmd) return 0;
    while (cmd[i]) {
        if (lowc(q[i]) != lowc(cmd[i])) return 0;
        i++;
    }
    if (q[i] && q[i] != ' ' && q[i] != '\t') return 0;
    while (q[i] == ' ' || q[i] == '\t') i++;
    if (rest) *rest = q + i;
    return 1;
}

int gv3_guuru_query(const char *q, char *out, u32 cap) {
    const char *rest = 0;
    char spec[240], prov[64], key[GU_KEY + 1];
    if (!out || cap < 8) return GUURU_FAIL;
    out[0] = 0;
    if (!q || !q[0]) return GUURU_NONE;
    if (ieq(q, "guuru") || ieq(q, "guuru status")) {
        copy_cap(out, cap, "guuru content-first categorization; unresolved stays unresolved");
        return GUURU_OK;
    }
    if (starts_cmd(q, "guuru route", &rest)) {
        char cats[GU_CAT], route[64], learned[64];
        if (!rest[0]) {
            copy_cap(out, cap, "FAIL_CLOSED guuru route needs a source path.");
            return GUURU_FAIL;
        }
        if (!gv3_guuru_categories(rest, cats, sizeof cats)) {
            copy_cap(out, cap, "FAIL_CLOSED the source could not be categorized.");
            return GUURU_FAIL;
        }
        learned[0] = 0;
        if (gv3_guuru_learned_route(cats, learned, sizeof learned) && learned[0]) {
            copy_cap(out, cap, "guuru learned ");
            {
                u32 k = slen(out), z = 0;
                while (learned[z] && k + 1 < cap) out[k++] = learned[z++];
                out[k] = 0;
            }
            return GUURU_OK;
        }
        if (!gv3_guuru_infer_route(cats, route, sizeof route)) {
            copy_cap(out, cap, "FAIL_CLOSED no digestive route is available.");
            return GUURU_FAIL;
        }
        copy_cap(out, cap, "guuru inferred ");
        {
            u32 k = slen(out), z = 0;
            while (route[z] && k + 1 < cap) out[k++] = route[z++];
            out[k] = 0;
        }
        return GUURU_OK;
    }
    if (starts_cmd(q, "guuru classify", &rest)) {
        if (!rest[0]) {
            copy_cap(out, cap, "FAIL_CLOSED guuru classify needs a source path.");
            return GUURU_FAIL;
        }
        return gv3_guuru_classify_path(rest, out, cap);
    }
    if (starts_cmd(q, "guuru recall", &rest)) {
        u32 i = 0;
        if (!rest[0]) {
            copy_cap(out, cap, "FAIL_CLOSED guuru recall needs a retained category key.");
            return GUURU_FAIL;
        }
        key[0] = 0;
        if (!(rest[0] == 'g' && rest[1] == 'u' && rest[2] == 'u' && rest[3] == 'r' && rest[4] == 'u' && rest[5] == ':')) {
            key[0] = 'g'; key[1] = 'u'; key[2] = 'u'; key[3] = 'r'; key[4] = 'u'; key[5] = ':';
            i = 6;
        }
        while (*rest && i < GU_KEY) key[i++] = *rest++;
        key[i] = 0;
        spec[0] = 0;
        if (!gv3_skill_memory_lookup(GV3_SKILL_MECHANISM, key, spec, sizeof spec, prov, sizeof prov) || !spec[0]) {
            copy_cap(out, cap, "FAIL_CLOSED no retained GUURU category is available.");
            return GUURU_FAIL;
        }
        copy_cap(out, cap, spec);
        return GUURU_OK;
    }
    return GUURU_NONE;
}
