/* BigDaddyG2 authorized drive inventory. Kernel32 only, no CRT. */
#include "gv3_bd_inventory.h"

#define BD_MAGIC 0x31445649u
#define BD_CAT_HDR "BDINV1\r\n"

static void bd_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static void bd_copy(void *d, const void *s, u64 n)
{
    u8 *dd = (u8 *)d;
    const u8 *ss = (const u8 *)s;
    while (n--)
        *dd++ = *ss++;
}

static u32 bd_wlen(const wchar_t *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static wchar_t bd_wlow(wchar_t c)
{
    if (c >= L'A' && c <= L'Z')
        return (wchar_t)(c + 32);
    return c;
}

static int bd_weq_i(const wchar_t *a, const wchar_t *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b) {
        if (bd_wlow(*a) != bd_wlow(*b))
            return 0;
        a++;
        b++;
    }
    return !*a && !*b;
}

static int bd_wstarts_i(const wchar_t *s, const wchar_t *p)
{
    if (!s || !p)
        return 0;
    while (*p) {
        if (bd_wlow(*s) != bd_wlow(*p))
            return 0;
        s++;
        p++;
    }
    return 1;
}

static int bd_wcontains_i(const wchar_t *s, const wchar_t *p)
{
    u32 i, j;
    if (!s || !p || !p[0])
        return 0;
    for (i = 0; s[i]; i++) {
        for (j = 0; p[j]; j++) {
            if (!s[i + j] || bd_wlow(s[i + j]) != bd_wlow(p[j]))
                break;
        }
        if (!p[j])
            return 1;
    }
    return 0;
}

static int bd_wend_i(const wchar_t *s, const wchar_t *suf)
{
    u32 n = bd_wlen(s), m = bd_wlen(suf), i;
    if (n < m)
        return 0;
    for (i = 0; i < m; i++) {
        if (bd_wlow(s[n - m + i]) != bd_wlow(suf[i]))
            return 0;
    }
    return 1;
}

static const wchar_t *bd_wbase(const wchar_t *path)
{
    const wchar_t *b = path;
    if (!path)
        return L"";
    while (*path) {
        if (*path == L'\\' || *path == L'/')
            b = path + 1;
        path++;
    }
    return b;
}

static int bd_utf8(const wchar_t *w, char *out, u32 cap)
{
    int n;
    if (!w || !out || cap < 2)
        return 0;
    n = WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)cap, 0, 0);
    return n > 0;
}

static int bd_wide(const char *s, wchar_t *out, u32 cap)
{
    int n;
    if (!s || !out || cap < 2)
        return 0;
    n = MultiByteToWideChar(CP_UTF8, 0, s, -1, out, (int)cap);
    return n > 0;
}

static int bd_join(wchar_t *path, u32 cap, const wchar_t *name)
{
    u32 n = bd_wlen(path), m = bd_wlen(name), i;
    if (!path || !name)
        return 0;
    if (n && path[n - 1] != L'\\' && path[n - 1] != L'/') {
        if (n + 1 >= cap)
            return 0;
        path[n++] = L'\\';
        path[n] = 0;
    }
    if (n + m + 1 > cap)
        return 0;
    for (i = 0; i < m; i++)
        path[n + i] = name[i];
    path[n + m] = 0;
    return 1;
}

static int bd_mkdir_one(const wchar_t *path)
{
    if (CreateDirectoryW(path, 0))
        return 1;
    return GetLastError() == ERROR_ALREADY_EXISTS;
}

static int bd_mkdir_p(const wchar_t *path)
{
    wchar_t tmp[GV3_BD_PATH];
    u32 n, i;
    DWORD a;
    if (!path || !path[0])
        return 0;
    n = GetFullPathNameW(path, GV3_BD_PATH, tmp, 0);
    if (!n || n >= GV3_BD_PATH)
        return 0;
    a = GetFileAttributesW(tmp);
    if (a != INVALID_FILE_ATTRIBUTES)
        return (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
    for (i = 0; tmp[i]; i++) {
        if ((tmp[i] == L'\\' || tmp[i] == L'/') && i > 2) {
            wchar_t save = tmp[i];
            tmp[i] = 0;
            if (!bd_mkdir_one(tmp) && GetFileAttributesW(tmp) == INVALID_FILE_ATTRIBUTES)
                return 0;
            tmp[i] = save;
        }
    }
    return bd_mkdir_one(tmp);
}

static int bd_write_all(const wchar_t *path, const void *data, u32 len)
{
    HANDLE h;
    DWORD wr = 0;
    int ok;
    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    ok = (!len || (WriteFile(h, data, len, &wr, 0) && wr == len)) && FlushFileBuffers(h);
    return CloseHandle(h) && ok;
}

static int bd_replace(const wchar_t *path, const wchar_t *tmp, const void *data, u32 len)
{
    u32 i;
    if (!bd_write_all(tmp, data, len))
        return 0;
    for (i = 0; i < 20u; i++) {
        if (MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            return 1;
        Sleep(25);
    }
    DeleteFileW(tmp);
    return 0;
}

static u32 bd_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int bd_cat(char *d, u32 cap, u32 *n, const char *s)
{
    if (!d || !n || !s)
        return 0;
    while (*s) {
        if (*n + 1u >= cap)
            return 0;
        d[(*n)++] = *s++;
    }
    d[*n] = 0;
    return 1;
}

static int bd_cat_u64(char *d, u32 cap, u32 *n, u64 v)
{
    char t[24];
    u32 i = 23;
    t[23] = 0;
    if (!v)
        t[--i] = '0';
    else {
        while (v) {
            t[--i] = (char)('0' + (v % 10ull));
            v /= 10ull;
        }
    }
    return bd_cat(d, cap, n, t + i);
}

static int bd_cat_ch(char *d, u32 cap, u32 *n, char c)
{
    char t[2];
    t[0] = c;
    t[1] = 0;
    return bd_cat(d, cap, n, t);
}

static u64 bd_fnv(const char *s)
{
    u64 h = 14695981039346656037ull;
    if (!s)
        return h;
    while (*s) {
        h ^= (u8)*s++;
        h *= 1099511628211ull;
    }
    if (!h)
        h = 1;
    return h;
}

static void bd_hex32(const u8 *sha, char out[65])
{
    static const char *d = "0123456789abcdef";
    u32 i;
    for (i = 0; i < 32u; i++) {
        out[i * 2u] = d[(sha[i] >> 4) & 15u];
        out[i * 2u + 1u] = d[sha[i] & 15u];
    }
    out[64] = 0;
}

static int bd_ext_of(const wchar_t *name, wchar_t *ext, u32 cap)
{
    const wchar_t *b = bd_wbase(name);
    const wchar_t *e = 0;
    u32 i = 0;
    while (*b) {
        if (*b == L'.')
            e = b + 1;
        b++;
    }
    if (!e || !e[0]) {
        if (ext && cap)
            ext[0] = 0;
        return 0;
    }
    while (e[i] && i + 1u < cap) {
        ext[i] = bd_wlow(e[i]);
        i++;
    }
    ext[i] = 0;
    return 1;
}

static int bd_ext_is(const wchar_t *ext, const wchar_t *want)
{
    return bd_weq_i(ext, want);
}

const char *gv3_bd_kind_name(u32 kind)
{
    static const char *const names[GV3_BD_KIND_COUNT] = {
        "unknown", "source_c", "source_h", "source_cpp", "source_asm", "source_py",
        "source_ps", "source_js", "source_ts", "source_rust", "source_cs", "source_java",
        "source_go", "text", "markdown", "json", "xml", "yaml", "cmake", "image",
        "audio", "video", "gguf", "onnx", "safetensors", "archive", "pe", "object",
        "binary", "excluded"
    };
    if (kind >= GV3_BD_KIND_COUNT)
        return "unknown";
    return names[kind];
}

static int bd_name_secret(const wchar_t *name)
{
    const wchar_t *b = bd_wbase(name);
    wchar_t ext[32];
    if (!b[0])
        return 0;
    if (bd_weq_i(b, L".env") || bd_wstarts_i(b, L".env."))
        return 1;
    if (bd_weq_i(b, L"id_rsa") || bd_weq_i(b, L"id_dsa") || bd_weq_i(b, L"id_ecdsa") ||
        bd_weq_i(b, L"id_ed25519") || bd_weq_i(b, L"id_rsa.pub") || bd_weq_i(b, L"id_ed25519.pub"))
        return 1;
    if (bd_weq_i(b, L"credentials") || bd_weq_i(b, L"credentials.json") ||
        bd_weq_i(b, L"secrets.json") || bd_weq_i(b, L"secret.json") ||
        bd_weq_i(b, L"ntds.dit") || bd_weq_i(b, L"sam") || bd_weq_i(b, L"security"))
        return 1;
    if (bd_ext_of(b, ext, 32)) {
        if (bd_ext_is(ext, L"pem") || bd_ext_is(ext, L"pfx") || bd_ext_is(ext, L"p12") ||
            bd_ext_is(ext, L"key") || bd_ext_is(ext, L"kdbx"))
            return 1;
    }
    return 0;
}

int gv3_bd_path_denied(const wchar_t *path)
{
    const wchar_t *base;
    if (!path || !path[0])
        return 1;
    base = bd_wbase(path);
    if (bd_name_secret(base))
        return 1;
    if (bd_wcontains_i(path, L"\\windows\\") || bd_wend_i(path, L"\\windows"))
        return 1;
    if (bd_wcontains_i(path, L"\\system volume information") ||
        bd_wcontains_i(path, L"\\$recycle.bin"))
        return 1;
    if (bd_wcontains_i(path, L"\\appdata\\") || bd_wend_i(path, L"\\appdata"))
        return 1;
    if (bd_wcontains_i(path, L"\\microsoft\\credentials") ||
        bd_wcontains_i(path, L"\\microsoft\\protect") ||
        bd_wcontains_i(path, L"\\microsoft\\vault"))
        return 1;
    if (bd_wcontains_i(path, L"\\.ssh\\") || bd_wend_i(path, L"\\.ssh") ||
        bd_wcontains_i(path, L"\\.gnupg\\") || bd_wend_i(path, L"\\.gnupg"))
        return 1;
    if (bd_wcontains_i(path, L"\\frontier_parity\\datasets"))
        return 1;
    if (bd_wcontains_i(path, L"\\windows\\system32\\config"))
        return 1;
    return 0;
}

u32 gv3_bd_classify_name(const wchar_t *name)
{
    wchar_t ext[32];
    const wchar_t *b = bd_wbase(name);
    if (bd_name_secret(b))
        return GV3_BD_KIND_EXCLUDED;
    if (bd_weq_i(b, L"cmakelists.txt") || bd_weq_i(b, L"cmake"))
        return GV3_BD_KIND_CMAKE;
    if (!bd_ext_of(b, ext, 32))
        return GV3_BD_KIND_UNKNOWN;
    if (bd_ext_is(ext, L"c"))
        return GV3_BD_KIND_SOURCE_C;
    if (bd_ext_is(ext, L"h"))
        return GV3_BD_KIND_SOURCE_H;
    if (bd_ext_is(ext, L"cc") || bd_ext_is(ext, L"cpp") || bd_ext_is(ext, L"cxx") ||
        bd_ext_is(ext, L"hpp") || bd_ext_is(ext, L"hh") || bd_ext_is(ext, L"hxx") ||
        bd_ext_is(ext, L"inl"))
        return GV3_BD_KIND_SOURCE_CPP;
    if (bd_ext_is(ext, L"asm") || bd_ext_is(ext, L"inc") || bd_ext_is(ext, L"s") ||
        bd_ext_is(ext, L"nasm") || bd_ext_is(ext, L"masm"))
        return GV3_BD_KIND_SOURCE_ASM;
    if (bd_ext_is(ext, L"py") || bd_ext_is(ext, L"pyi"))
        return GV3_BD_KIND_SOURCE_PY;
    if (bd_ext_is(ext, L"ps1") || bd_ext_is(ext, L"psm1") || bd_ext_is(ext, L"psd1"))
        return GV3_BD_KIND_SOURCE_PS;
    if (bd_ext_is(ext, L"js") || bd_ext_is(ext, L"mjs") || bd_ext_is(ext, L"jsx"))
        return GV3_BD_KIND_SOURCE_JS;
    if (bd_ext_is(ext, L"ts") || bd_ext_is(ext, L"tsx"))
        return GV3_BD_KIND_SOURCE_TS;
    if (bd_ext_is(ext, L"rs"))
        return GV3_BD_KIND_SOURCE_RUST;
    if (bd_ext_is(ext, L"cs"))
        return GV3_BD_KIND_SOURCE_CS;
    if (bd_ext_is(ext, L"java") || bd_ext_is(ext, L"kt"))
        return GV3_BD_KIND_SOURCE_JAVA;
    if (bd_ext_is(ext, L"go"))
        return GV3_BD_KIND_SOURCE_GO;
    if (bd_ext_is(ext, L"txt") || bd_ext_is(ext, L"log") || bd_ext_is(ext, L"csv"))
        return GV3_BD_KIND_TEXT;
    if (bd_ext_is(ext, L"md") || bd_ext_is(ext, L"markdown"))
        return GV3_BD_KIND_MARKDOWN;
    if (bd_ext_is(ext, L"json"))
        return GV3_BD_KIND_JSON;
    if (bd_ext_is(ext, L"xml") || bd_ext_is(ext, L"html") || bd_ext_is(ext, L"htm"))
        return GV3_BD_KIND_XML;
    if (bd_ext_is(ext, L"yml") || bd_ext_is(ext, L"yaml"))
        return GV3_BD_KIND_YAML;
    if (bd_ext_is(ext, L"cmake"))
        return GV3_BD_KIND_CMAKE;
    if (bd_ext_is(ext, L"png") || bd_ext_is(ext, L"jpg") || bd_ext_is(ext, L"jpeg") ||
        bd_ext_is(ext, L"gif") || bd_ext_is(ext, L"bmp") || bd_ext_is(ext, L"webp") ||
        bd_ext_is(ext, L"ico") || bd_ext_is(ext, L"svg"))
        return GV3_BD_KIND_IMAGE;
    if (bd_ext_is(ext, L"wav") || bd_ext_is(ext, L"mp3") || bd_ext_is(ext, L"flac") ||
        bd_ext_is(ext, L"ogg") || bd_ext_is(ext, L"aac"))
        return GV3_BD_KIND_AUDIO;
    if (bd_ext_is(ext, L"mp4") || bd_ext_is(ext, L"mkv") || bd_ext_is(ext, L"avi") ||
        bd_ext_is(ext, L"webm") || bd_ext_is(ext, L"mov"))
        return GV3_BD_KIND_VIDEO;
    if (bd_ext_is(ext, L"gguf") || bd_ext_is(ext, L"ggml"))
        return GV3_BD_KIND_GGUF;
    if (bd_ext_is(ext, L"onnx"))
        return GV3_BD_KIND_ONNX;
    if (bd_ext_is(ext, L"safetensors"))
        return GV3_BD_KIND_SAFETENSORS;
    if (bd_ext_is(ext, L"zip") || bd_ext_is(ext, L"7z") || bd_ext_is(ext, L"rar") ||
        bd_ext_is(ext, L"tar") || bd_ext_is(ext, L"gz") || bd_ext_is(ext, L"tgz"))
        return GV3_BD_KIND_ARCHIVE;
    if (bd_ext_is(ext, L"exe") || bd_ext_is(ext, L"dll") || bd_ext_is(ext, L"sys"))
        return GV3_BD_KIND_PE;
    if (bd_ext_is(ext, L"obj") || bd_ext_is(ext, L"o") || bd_ext_is(ext, L"lib") ||
        bd_ext_is(ext, L"a") || bd_ext_is(ext, L"pdb"))
        return GV3_BD_KIND_OBJECT;
    if (bd_ext_is(ext, L"bin") || bd_ext_is(ext, L"dat") || bd_ext_is(ext, L"iso"))
        return GV3_BD_KIND_BINARY;
    return GV3_BD_KIND_UNKNOWN;
}

static int bd_read_magic(const wchar_t *path, u8 mag[8], u32 *got)
{
    HANDLE h;
    DWORD n = 0;
    if (got)
        *got = 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!ReadFile(h, mag, 8, &n, 0)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    if (got)
        *got = n;
    return 1;
}

u32 gv3_bd_classify_file(const wchar_t *path)
{
    u32 kind;
    u8 mag[8];
    u32 n = 0;
    if (!path)
        return GV3_BD_KIND_UNKNOWN;
    if (gv3_bd_path_denied(path))
        return GV3_BD_KIND_EXCLUDED;
    kind = gv3_bd_classify_name(path);
    if (kind != GV3_BD_KIND_UNKNOWN && kind != GV3_BD_KIND_BINARY)
        return kind;
    bd_zero(mag, 8);
    if (!bd_read_magic(path, mag, &n) || n < 4)
        return kind;
    if (mag[0] == 'G' && mag[1] == 'G' && mag[2] == 'U' && mag[3] == 'F')
        return GV3_BD_KIND_GGUF;
    if (mag[0] == 'M' && mag[1] == 'Z')
        return GV3_BD_KIND_PE;
    if (mag[0] == 'P' && mag[1] == 'K')
        return GV3_BD_KIND_ARCHIVE;
    if (n >= 4 && mag[0] == 0x7f && mag[1] == 'E' && mag[2] == 'L' && mag[3] == 'F')
        return GV3_BD_KIND_BINARY;
    return kind;
}

int gv3_bd_drive_authorized(const Gv3BdDrive *d)
{
    if (!d)
        return 0;
    return d->type == DRIVE_FIXED && d->authorized;
}

int gv3_bd_enum_drives(Gv3BdDrive *out, u32 cap, u32 *n)
{
    DWORD mask, i;
    u32 count = 0;
    if (n)
        *n = 0;
    if (!out || !cap)
        return GV3_BD_ARGS;
    mask = GetLogicalDrives();
    if (!mask)
        return GV3_BD_IO;
    for (i = 0; i < 26u; i++) {
        wchar_t root[8];
        UINT type;
        ULARGE_INTEGER avail, total, freeb;
        wchar_t label[64], fs[16];
        Gv3BdDrive d;
        if (!(mask & (1u << i)))
            continue;
        root[0] = (wchar_t)(L'A' + i);
        root[1] = L':';
        root[2] = L'\\';
        root[3] = 0;
        type = GetDriveTypeW(root);
        if (type == DRIVE_NO_ROOT_DIR || type == DRIVE_UNKNOWN)
            continue;
        bd_zero(&d, sizeof d);
        d.root[0] = root[0];
        d.root[1] = L':';
        d.root[2] = L'\\';
        d.root[3] = 0;
        d.type = type;
        d.authorized = (type == DRIVE_FIXED) ? 1u : 0u;
        avail.QuadPart = 0;
        total.QuadPart = 0;
        freeb.QuadPart = 0;
        if (GetDiskFreeSpaceExW(root, &avail, &total, &freeb)) {
            d.total_bytes = (u64)total.QuadPart;
            d.free_bytes = (u64)freeb.QuadPart;
        }
        label[0] = 0;
        fs[0] = 0;
        GetVolumeInformationW(root, label, 64, 0, 0, 0, fs, 16);
        bd_utf8(label, d.label, 64);
        bd_utf8(fs, d.fs_name, 16);
        if (count < cap)
            out[count] = d;
        count++;
    }
    if (n)
        *n = count > cap ? cap : count;
    if (count > cap)
        return GV3_BD_CAPACITY;
    return GV3_BD_OK;
}

static int bd_seen_has(Gv3BdInv *inv, u64 h)
{
    u32 i, slot;
    if (!inv->seen)
        return 0;
    slot = (u32)(h & (GV3_BD_SEEN - 1u));
    for (i = 0; i < GV3_BD_SEEN; i++) {
        u32 s = (slot + i) & (GV3_BD_SEEN - 1u);
        if (!inv->seen[s])
            return 0;
        if (inv->seen[s] == h)
            return 1;
    }
    return 0;
}

static int bd_seen_add(Gv3BdInv *inv, u64 h)
{
    u32 i, slot;
    if (!inv->seen)
        return 0;
    if (bd_seen_has(inv, h))
        return 1;
    slot = (u32)(h & (GV3_BD_SEEN - 1u));
    for (i = 0; i < GV3_BD_SEEN; i++) {
        u32 s = (slot + i) & (GV3_BD_SEEN - 1u);
        if (!inv->seen[s]) {
            inv->seen[s] = h;
            inv->seen_n++;
            return 1;
        }
    }
    return 0;
}

static int bd_store_child(Gv3BdInv *inv, const wchar_t *name, wchar_t *out)
{
    u32 n;
    n = bd_wlen(inv->store);
    if (n + 2u + bd_wlen(name) >= GV3_BD_PATH)
        return 0;
    bd_copy(out, inv->store, (n + 1u) * 2u);
    return bd_join(out, GV3_BD_PATH, name);
}

static void bd_catalog_close(Gv3BdInv *inv)
{
    if (inv->catalog && inv->catalog != INVALID_HANDLE_VALUE) {
        FlushFileBuffers(inv->catalog);
        CloseHandle(inv->catalog);
        inv->catalog = 0;
    }
}

static int bd_hash_catalog(Gv3BdInv *inv, char hex[65])
{
    HANDLE h;
    GvSha sha;
    u8 buf[4096];
    u8 dig[32];
    DWORD n = 0;
    hex[0] = 0;
    bd_catalog_close(inv);
    h = CreateFileW(inv->catalog_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    gv_sha_init(&sha);
    for (;;) {
        if (!ReadFile(h, buf, sizeof buf, &n, 0)) {
            CloseHandle(h);
            return 0;
        }
        if (!n)
            break;
        gv_sha_add(&sha, buf, n);
    }
    CloseHandle(h);
    gv_sha_end(&sha, dig);
    bd_hex32(dig, hex);
    return 1;
}

static int bd_checkpoint_write(Gv3BdInv *inv)
{
    char buf[4096];
    char tmp[GV3_BD_PATH];
    wchar_t wtmp[GV3_BD_PATH];
    u32 n = 0, i;
    const char *state = "IDLE";
    bd_zero(buf, sizeof buf);
    if (inv->ckpt.state == GV3_BD_STATE_RUN)
        state = "RUN";
    else if (inv->ckpt.state == GV3_BD_STATE_INTERRUPTED)
        state = "INTERRUPTED";
    else if (inv->ckpt.state == GV3_BD_STATE_DONE)
        state = "DONE";
    if (inv->ckpt.state == GV3_BD_STATE_DONE || inv->ckpt.state == GV3_BD_STATE_INTERRUPTED) {
        if (!bd_hash_catalog(inv, inv->ckpt.catalog_sha))
            return 0;
    }
    if (!bd_cat(buf, sizeof buf, &n, "BDINV1\r\nSTATE=") ||
        !bd_cat(buf, sizeof buf, &n, state) ||
        !bd_cat(buf, sizeof buf, &n, "\r\nROOT=") ||
        !bd_cat(buf, sizeof buf, &n, inv->ckpt.root) ||
        !bd_cat(buf, sizeof buf, &n, "\r\nFILES=") ||
        !bd_cat_u64(buf, sizeof buf, &n, inv->ckpt.files) ||
        !bd_cat(buf, sizeof buf, &n, "\r\nDIRS=") ||
        !bd_cat_u64(buf, sizeof buf, &n, inv->ckpt.dirs) ||
        !bd_cat(buf, sizeof buf, &n, "\r\nSKIP_DENIED=") ||
        !bd_cat_u64(buf, sizeof buf, &n, inv->ckpt.skip_denied) ||
        !bd_cat(buf, sizeof buf, &n, "\r\nSKIP_REPARSE=") ||
        !bd_cat_u64(buf, sizeof buf, &n, inv->ckpt.skip_reparse) ||
        !bd_cat(buf, sizeof buf, &n, "\r\nSKIP_IO=") ||
        !bd_cat_u64(buf, sizeof buf, &n, inv->ckpt.skip_io) ||
        !bd_cat(buf, sizeof buf, &n, "\r\nSKIP_DEPTH=") ||
        !bd_cat_u64(buf, sizeof buf, &n, inv->ckpt.skip_depth) ||
        !bd_cat(buf, sizeof buf, &n, "\r\nSKIP_SEEN=") ||
        !bd_cat_u64(buf, sizeof buf, &n, inv->ckpt.skip_seen) ||
        !bd_cat(buf, sizeof buf, &n, "\r\nBYTES=") ||
        !bd_cat_u64(buf, sizeof buf, &n, inv->ckpt.bytes) ||
        !bd_cat(buf, sizeof buf, &n, "\r\nCATALOG_SHA=") ||
        !bd_cat(buf, sizeof buf, &n, inv->ckpt.catalog_sha[0] ? inv->ckpt.catalog_sha : "none"))
        return 0;
    for (i = 0; i < GV3_BD_KIND_COUNT; i++) {
        if (!bd_cat(buf, sizeof buf, &n, "\r\nKIND_") ||
            !bd_cat(buf, sizeof buf, &n, gv3_bd_kind_name(i)) ||
            !bd_cat_ch(buf, sizeof buf, &n, '=') ||
            !bd_cat_u64(buf, sizeof buf, &n, inv->ckpt.kinds[i]))
            return 0;
    }
    if (!bd_cat(buf, sizeof buf, &n, "\r\n"))
        return 0;
    if (!bd_utf8(inv->checkpoint_path, tmp, GV3_BD_PATH))
        return 0;
    {
        u32 t = bd_len(tmp);
        if (t + 5u >= GV3_BD_PATH)
            return 0;
        tmp[t] = '.';
        tmp[t + 1] = 't';
        tmp[t + 2] = 'm';
        tmp[t + 3] = 'p';
        tmp[t + 4] = 0;
    }
    if (!bd_wide(tmp, wtmp, GV3_BD_PATH))
        return 0;
    return bd_replace(inv->checkpoint_path, wtmp, buf, n);
}

static const char *bd_line_val(const char *line, const char *key)
{
    u32 i = 0;
    if (!line || !key)
        return 0;
    while (key[i]) {
        if (line[i] != key[i])
            return 0;
        i++;
    }
    if (line[i] != '=')
        return 0;
    return line + i + 1;
}

static int bd_parse_u32(const char *s, u32 *out)
{
    u64 v = 0;
    if (!s || !out || !*s)
        return 0;
    while (*s && *s != '\r' && *s != '\n') {
        if (*s < '0' || *s > '9')
            return 0;
        v = v * 10ull + (u64)(*s - '0');
        if (v > 0xFFFFFFFFull)
            return 0;
        s++;
    }
    *out = (u32)v;
    return 1;
}

static int bd_parse_u64(const char *s, u64 *out)
{
    u64 v = 0;
    if (!s || !out || !*s)
        return 0;
    while (*s && *s != '\r' && *s != '\n') {
        if (*s < '0' || *s > '9')
            return 0;
        if (v > (~0ull - (u64)(*s - '0')) / 10ull)
            return 0;
        v = v * 10ull + (u64)(*s - '0');
        s++;
    }
    *out = v;
    return 1;
}

int gv3_bd_checkpoint_load(const wchar_t *store, Gv3BdCheckpoint *out)
{
    wchar_t path[GV3_BD_PATH];
    HANDLE h;
    char buf[4096];
    DWORD got = 0;
    u32 i, n;
    char *line, *next;
    if (!store || !out)
        return GV3_BD_ARGS;
    bd_zero(out, sizeof *out);
    n = GetFullPathNameW(store, GV3_BD_PATH, path, 0);
    if (!n || n >= GV3_BD_PATH)
        return GV3_BD_ARGS;
    if (!bd_join(path, GV3_BD_PATH, L"checkpoint.txt"))
        return GV3_BD_ARGS;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return GV3_BD_IO;
    if (!ReadFile(h, buf, sizeof buf - 1u, &got, 0)) {
        CloseHandle(h);
        return GV3_BD_IO;
    }
    CloseHandle(h);
    buf[got] = 0;
    if (!(buf[0] == 'B' && buf[1] == 'D' && buf[2] == 'I' && buf[3] == 'N' && buf[4] == 'V'))
        return GV3_BD_IO;
    line = buf;
    while (line && *line) {
        const char *v;
        next = line;
        while (*next && *next != '\n')
            next++;
        if (*next == '\n')
            *next++ = 0;
        if (line[0] && line[bd_len(line) - 1u] == '\r')
            line[bd_len(line) - 1u] = 0;
        if ((v = bd_line_val(line, "STATE")) != 0) {
            if (v[0] == 'R' && v[1] == 'U' && v[2] == 'N')
                out->state = GV3_BD_STATE_RUN;
            else if (v[0] == 'I')
                out->state = GV3_BD_STATE_INTERRUPTED;
            else if (v[0] == 'D')
                out->state = GV3_BD_STATE_DONE;
        } else if ((v = bd_line_val(line, "ROOT")) != 0) {
            i = 0;
            while (v[i] && i + 1u < GV3_BD_PATH) {
                out->root[i] = v[i];
                i++;
            }
            out->root[i] = 0;
        } else if ((v = bd_line_val(line, "FILES")) != 0)
            bd_parse_u32(v, &out->files);
        else if ((v = bd_line_val(line, "DIRS")) != 0)
            bd_parse_u32(v, &out->dirs);
        else if ((v = bd_line_val(line, "SKIP_DENIED")) != 0)
            bd_parse_u32(v, &out->skip_denied);
        else if ((v = bd_line_val(line, "SKIP_REPARSE")) != 0)
            bd_parse_u32(v, &out->skip_reparse);
        else if ((v = bd_line_val(line, "SKIP_IO")) != 0)
            bd_parse_u32(v, &out->skip_io);
        else if ((v = bd_line_val(line, "SKIP_DEPTH")) != 0)
            bd_parse_u32(v, &out->skip_depth);
        else if ((v = bd_line_val(line, "SKIP_SEEN")) != 0)
            bd_parse_u32(v, &out->skip_seen);
        else if ((v = bd_line_val(line, "BYTES")) != 0)
            bd_parse_u64(v, &out->bytes);
        else if ((v = bd_line_val(line, "CATALOG_SHA")) != 0) {
            i = 0;
            while (v[i] && i < 64u) {
                out->catalog_sha[i] = v[i];
                i++;
            }
            out->catalog_sha[i] = 0;
        } else {
            for (i = 0; i < GV3_BD_KIND_COUNT; i++) {
                char key[40];
                u32 k = 0;
                const char *nm = gv3_bd_kind_name(i);
                key[k++] = 'K';
                key[k++] = 'I';
                key[k++] = 'N';
                key[k++] = 'D';
                key[k++] = '_';
                while (*nm && k + 1u < 40u)
                    key[k++] = *nm++;
                key[k] = 0;
                if ((v = bd_line_val(line, key)) != 0)
                    bd_parse_u32(v, &out->kinds[i]);
            }
        }
        line = next;
    }
    out->magic = BD_MAGIC;
    return GV3_BD_OK;
}

static int bd_catalog_load_seen(Gv3BdInv *inv)
{
    HANDLE h;
    char chunk[4096];
    char line[GV3_BD_PATH + 64];
    u32 ln = 0;
    DWORD got = 0;
    h = CreateFileW(inv->catalog_path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return GetLastError() == ERROR_FILE_NOT_FOUND;
    for (;;) {
        u32 i;
        if (!ReadFile(h, chunk, sizeof chunk, &got, 0)) {
            CloseHandle(h);
            return 0;
        }
        if (!got)
            break;
        for (i = 0; i < got; i++) {
            char c = chunk[i];
            if (c == '\n') {
                char *path;
                u32 tabs = 0, p;
                line[ln] = 0;
                if (ln && line[ln - 1u] == '\r')
                    line[ln - 1u] = 0;
                path = line;
                for (p = 0; line[p]; p++) {
                    if (line[p] == '\t') {
                        tabs++;
                        if (tabs == 3u) {
                            path = line + p + 1u;
                            break;
                        }
                    }
                }
                if (tabs == 3u && path[0] && !(path[0] == 'B' && path[1] == 'D')) {
                    if (!bd_seen_add(inv, bd_fnv(path))) {
                        CloseHandle(h);
                        return 0;
                    }
                }
                ln = 0;
            } else if (ln + 1u < sizeof line) {
                line[ln++] = c;
            } else {
                ln = 0;
            }
        }
    }
    CloseHandle(h);
    return 1;
}

static int bd_ramf_commit(Gv3BdInv *inv)
{
    RamfStore *s;
    int err = 0, rc;
    char summary[1024];
    char files[24], bytes[24];
    u32 n = 0, fn = 0, bn = 0;
    u64 ver = 0;
    s = RAMF_Open(inv->ramf_path, 8, 1u << 20, &err);
    if (!s)
        return GV3_BD_IO;
    if (RAMF_SetActor(s, "bd01", "inventory")) {
        RAMF_Close(s);
        return GV3_BD_IO;
    }
    bd_zero(summary, sizeof summary);
    bd_zero(files, sizeof files);
    bd_zero(bytes, sizeof bytes);
    bd_cat_u64(files, sizeof files, &fn, inv->ckpt.files);
    bd_cat_u64(bytes, sizeof bytes, &bn, inv->ckpt.bytes);
    if (!bd_cat(summary, sizeof summary, &n, "STATE=") ||
        !bd_cat(summary, sizeof summary, &n,
                inv->ckpt.state == GV3_BD_STATE_DONE ? "DONE" :
                inv->ckpt.state == GV3_BD_STATE_INTERRUPTED ? "INTERRUPTED" : "RUN") ||
        !bd_cat(summary, sizeof summary, &n, ";FILES=") ||
        !bd_cat(summary, sizeof summary, &n, files) ||
        !bd_cat(summary, sizeof summary, &n, ";BYTES=") ||
        !bd_cat(summary, sizeof summary, &n, bytes) ||
        !bd_cat(summary, sizeof summary, &n, ";SHA=") ||
        !bd_cat(summary, sizeof summary, &n, inv->ckpt.catalog_sha[0] ? inv->ckpt.catalog_sha : "none")) {
        RAMF_Close(s);
        return GV3_BD_CAPACITY;
    }
    rc = RAMF_Begin(s);
    if (!rc)
        rc = RAMF_Write(s, "summary", summary, n);
    if (!rc)
        rc = RAMF_Write(s, "root", inv->ckpt.root, bd_len(inv->ckpt.root));
    if (!rc)
        rc = RAMF_Write(s, "files", files, fn);
    if (!rc)
        rc = RAMF_Write(s, "bytes", bytes, bn);
    if (!rc)
        rc = RAMF_Write(s, "catalog_sha",
                        inv->ckpt.catalog_sha[0] ? inv->ckpt.catalog_sha : "none",
                        inv->ckpt.catalog_sha[0] ? 64u : 4u);
    if (!rc)
        rc = RAMF_Commit(s, &ver);
    else
        RAMF_Abort(s);
    RAMF_Close(s);
    return rc ? GV3_BD_IO : GV3_BD_OK;
}

int gv3_bd_ramf_read_summary(const wchar_t *store, char *out, u32 cap, u32 *n)
{
    wchar_t path[GV3_BD_PATH], full[GV3_BD_PATH];
    RamfStore *s;
    int err = 0, rc;
    u32 got = 0;
    if (n)
        *n = 0;
    if (out && cap)
        out[0] = 0;
    if (!store || !out || cap < 2)
        return GV3_BD_ARGS;
    if (!GetFullPathNameW(store, GV3_BD_PATH, full, 0))
        return GV3_BD_ARGS;
    bd_copy(path, full, (bd_wlen(full) + 1u) * 2u);
    if (!bd_join(path, GV3_BD_PATH, L"inventory.ramf"))
        return GV3_BD_ARGS;
    s = RAMF_Open(path, 8, 1u << 20, &err);
    if (!s)
        return GV3_BD_IO;
    rc = RAMF_Read(s, 0, "summary", out, cap - 1u, &got);
    RAMF_Close(s);
    if (rc)
        return GV3_BD_IO;
    if (got >= cap)
        got = cap - 1u;
    out[got] = 0;
    if (n)
        *n = got;
    return GV3_BD_OK;
}

static int bd_same_path_i(const wchar_t *a, const wchar_t *b)
{
    if (!a || !b)
        return 0;
    return CompareStringOrdinal(a, -1, b, -1, TRUE) == CSTR_EQUAL;
}

static int bd_is_store_path(Gv3BdInv *inv, const wchar_t *path)
{
    u32 n = bd_wlen(inv->store);
    if (bd_same_path_i(path, inv->store))
        return 1;
    if (bd_wlen(path) > n && bd_wstarts_i(path, inv->store) &&
        (path[n] == L'\\' || path[n] == L'/'))
        return 1;
    return 0;
}

static int bd_open_level(Gv3BdInv *inv, int d)
{
    u32 n = bd_wlen(inv->path);
    if (n + 3u >= GV3_BD_PATH)
        return 0;
    inv->path_len[d] = n;
    inv->path[n] = L'\\';
    inv->path[n + 1u] = L'*';
    inv->path[n + 2u] = 0;
    inv->find[d] = FindFirstFileExW(inv->path, FindExInfoBasic, &inv->fd[d],
                                    FindExSearchNameMatch, 0, FIND_FIRST_EX_LARGE_FETCH);
    inv->path[n] = 0;
    return inv->find[d] != INVALID_HANDLE_VALUE;
}

static void bd_close_walk(Gv3BdInv *inv)
{
    int d;
    for (d = inv->depth; d >= 0; d--) {
        if (inv->find[d] != INVALID_HANDLE_VALUE) {
            FindClose(inv->find[d]);
            inv->find[d] = INVALID_HANDLE_VALUE;
        }
    }
    inv->depth = -1;
    inv->walking = 0;
}

static int bd_append_record(Gv3BdInv *inv, u32 kind, u64 size, u64 mtime, const char *utf8)
{
    char line[GV3_BD_PATH + 96];
    u32 n = 0;
    DWORD wr = 0;
    bd_zero(line, sizeof line);
    if (!bd_cat_u64(line, sizeof line, &n, kind) ||
        !bd_cat_ch(line, sizeof line, &n, '\t') ||
        !bd_cat_u64(line, sizeof line, &n, size) ||
        !bd_cat_ch(line, sizeof line, &n, '\t') ||
        !bd_cat_u64(line, sizeof line, &n, mtime) ||
        !bd_cat_ch(line, sizeof line, &n, '\t') ||
        !bd_cat(line, sizeof line, &n, utf8) ||
        !bd_cat(line, sizeof line, &n, "\r\n"))
        return 0;
    if (!WriteFile(inv->catalog, line, n, &wr, 0) || wr != n)
        return 0;
    return 1;
}

static int bd_record_file(Gv3BdInv *inv, const WIN32_FIND_DATAW *fd)
{
    char utf8[GV3_BD_PATH];
    u32 kind;
    u64 size, mtime, h;
    if (!bd_utf8(inv->path, utf8, GV3_BD_PATH)) {
        inv->ckpt.skip_io++;
        return 1;
    }
    h = bd_fnv(utf8);
    if (bd_seen_has(inv, h)) {
        inv->ckpt.skip_seen++;
        return 1;
    }
    kind = gv3_bd_classify_file(inv->path);
    if (kind == GV3_BD_KIND_EXCLUDED) {
        inv->ckpt.skip_denied++;
        return 1;
    }
    size = ((u64)fd->nFileSizeHigh << 32) | fd->nFileSizeLow;
    mtime = ((u64)fd->ftLastWriteTime.dwHighDateTime << 32) | fd->ftLastWriteTime.dwLowDateTime;
    if (!bd_append_record(inv, kind, size, mtime, utf8))
        return 0;
    if (!bd_seen_add(inv, h))
        return 0;
    inv->ckpt.files++;
    inv->ckpt.bytes += size;
    if (kind < GV3_BD_KIND_COUNT)
        inv->ckpt.kinds[kind]++;
    inv->produced++;
    return 1;
}

int gv3_bd_inventory_open(Gv3BdInv *inv, const wchar_t *root, const wchar_t *store, int resume)
{
    DWORD n, a, disp;
    int i;
    if (!inv || !root || !store)
        return GV3_BD_ARGS;
    bd_zero(inv, sizeof *inv);
    for (i = 0; i < GV3_BD_DEPTH; i++)
        inv->find[i] = INVALID_HANDLE_VALUE;
    inv->depth = -1;
    n = GetFullPathNameW(root, GV3_BD_PATH, inv->root, 0);
    if (!n || n >= GV3_BD_PATH)
        return GV3_BD_ARGS;
    n = GetFullPathNameW(store, GV3_BD_PATH, inv->store, 0);
    if (!n || n >= GV3_BD_PATH)
        return GV3_BD_ARGS;
    while (n > 3u && (inv->store[n - 1u] == L'\\' || inv->store[n - 1u] == L'/'))
        inv->store[--n] = 0;
    n = bd_wlen(inv->root);
    while (n > 3u && (inv->root[n - 1u] == L'\\' || inv->root[n - 1u] == L'/'))
        inv->root[--n] = 0;
    a = GetFileAttributesW(inv->root);
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY))
        return GV3_BD_IO;
    if (bd_same_path_i(inv->root, inv->store))
        return GV3_BD_ARGS;
    if (!bd_mkdir_p(inv->store))
        return GV3_BD_IO;
    if (!bd_store_child(inv, L"catalog.txt", inv->catalog_path) ||
        !bd_store_child(inv, L"checkpoint.txt", inv->checkpoint_path) ||
        !bd_store_child(inv, L"inventory.ramf", inv->ramf_path))
        return GV3_BD_ARGS;
    inv->seen = (u64 *)VirtualAlloc(0, (u64)GV3_BD_SEEN * 8ull, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!inv->seen)
        return GV3_BD_IO;
    bd_zero(&inv->ckpt, sizeof inv->ckpt);
    inv->ckpt.magic = BD_MAGIC;
    if (!bd_utf8(inv->root, inv->ckpt.root, GV3_BD_PATH))
        return GV3_BD_IO;
    if (resume) {
        Gv3BdCheckpoint old;
        if (gv3_bd_checkpoint_load(inv->store, &old) != GV3_BD_OK)
            return GV3_BD_IO;
        if (old.state != GV3_BD_STATE_INTERRUPTED && old.state != GV3_BD_STATE_RUN &&
            old.state != GV3_BD_STATE_DONE)
            return GV3_BD_IO;
        inv->ckpt = old;
        inv->ckpt.state = GV3_BD_STATE_RUN;
        inv->ckpt.dirs = 0;
        inv->ckpt.skip_denied = 0;
        inv->ckpt.skip_reparse = 0;
        inv->ckpt.skip_io = 0;
        inv->ckpt.skip_depth = 0;
        inv->ckpt.skip_seen = 0;
        if (!bd_catalog_load_seen(inv))
            return GV3_BD_IO;
        disp = OPEN_ALWAYS;
    } else {
        DeleteFileW(inv->catalog_path);
        DeleteFileW(inv->checkpoint_path);
        disp = CREATE_ALWAYS;
        inv->ckpt.state = GV3_BD_STATE_RUN;
    }
    inv->catalog = CreateFileW(inv->catalog_path, FILE_APPEND_DATA, FILE_SHARE_READ, 0, disp,
                               FILE_ATTRIBUTE_NORMAL, 0);
    if (inv->catalog == INVALID_HANDLE_VALUE)
        return GV3_BD_IO;
    if (!resume) {
        DWORD wr = 0;
        if (!WriteFile(inv->catalog, BD_CAT_HDR, 8, &wr, 0) || wr != 8)
            return GV3_BD_IO;
    }
    bd_copy(inv->path, inv->root, (bd_wlen(inv->root) + 1u) * 2u);
    if (!bd_open_level(inv, 0))
        return GV3_BD_IO;
    inv->depth = 0;
    inv->walking = 1;
    inv->ckpt.dirs++;
    if (!bd_checkpoint_write(inv))
        return GV3_BD_IO;
    return GV3_BD_OK;
}

int gv3_bd_inventory_pump(Gv3BdInv *inv, u32 file_budget)
{
    if (!inv || !inv->walking)
        return GV3_BD_ARGS;
    inv->budget = file_budget;
    inv->produced = 0;
    inv->ckpt.state = GV3_BD_STATE_RUN;
    while (inv->depth >= 0) {
        WIN32_FIND_DATAW *fd = &inv->fd[inv->depth];
        const wchar_t *w = fd->cFileName;
        DWORD attr = fd->dwFileAttributes;
        int skip_entry = (w[0] == L'.' && (!w[1] || (w[1] == L'.' && !w[2])));
        if (!skip_entry) {
            inv->path[inv->path_len[inv->depth]] = 0;
            if (!bd_join(inv->path, GV3_BD_PATH, w)) {
                inv->ckpt.skip_depth++;
            } else if (bd_is_store_path(inv, inv->path)) {
                inv->ckpt.skip_denied++;
            } else if (gv3_bd_path_denied(inv->path)) {
                inv->ckpt.skip_denied++;
            } else if (attr & FILE_ATTRIBUTE_REPARSE_POINT) {
                inv->ckpt.skip_reparse++;
            } else if (attr & FILE_ATTRIBUTE_DIRECTORY) {
                if (inv->depth + 1 >= GV3_BD_DEPTH) {
                    inv->ckpt.skip_depth++;
                } else if (bd_open_level(inv, inv->depth + 1)) {
                    inv->depth++;
                    inv->ckpt.dirs++;
                    continue;
                } else {
                    inv->ckpt.skip_io++;
                }
            } else {
                if (!bd_record_file(inv, fd)) {
                    bd_close_walk(inv);
                    return GV3_BD_IO;
                }
                if (inv->budget && inv->produced >= inv->budget) {
                    inv->ckpt.state = GV3_BD_STATE_INTERRUPTED;
                    bd_catalog_close(inv);
                    if (!bd_checkpoint_write(inv))
                        return GV3_BD_IO;
                    bd_ramf_commit(inv);
                    bd_close_walk(inv);
                    return GV3_BD_INTERRUPTED;
                }
            }
        }
        while (inv->depth >= 0 && !FindNextFileW(inv->find[inv->depth], &inv->fd[inv->depth])) {
            FindClose(inv->find[inv->depth]);
            inv->find[inv->depth] = INVALID_HANDLE_VALUE;
            inv->path[inv->path_len[inv->depth]] = 0;
            inv->depth--;
        }
    }
    inv->walking = 0;
    inv->ckpt.state = GV3_BD_STATE_DONE;
    bd_catalog_close(inv);
    if (!bd_checkpoint_write(inv))
        return GV3_BD_IO;
    if (bd_ramf_commit(inv) != GV3_BD_OK)
        return GV3_BD_IO;
    return GV3_BD_OK;
}

int gv3_bd_inventory_run(Gv3BdInv *inv)
{
    return gv3_bd_inventory_pump(inv, 0);
}

int gv3_bd_inventory_close(Gv3BdInv *inv)
{
    if (!inv)
        return GV3_BD_ARGS;
    bd_close_walk(inv);
    bd_catalog_close(inv);
    if (inv->seen) {
        VirtualFree(inv->seen, 0, MEM_RELEASE);
        inv->seen = 0;
    }
    return GV3_BD_OK;
}
