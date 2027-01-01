/* Content hashes, duplicate detection, and hash/size/mtime change tracking.
   Reuses gv_sha / gv_same from gv3_sha.c. Kernel32 I/O only.
*/
#include "gv3_bd_dedup.h"

static void bd_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static void bd_copy(void *d, const void *s, u64 n)
{
    u8 *a = (u8 *)d;
    const u8 *b = (const u8 *)s;
    while (n--)
        *a++ = *b++;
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

static int bd_wcopy(wchar_t *d, u32 cap, const wchar_t *s)
{
    u32 i = 0;
    if (!d || !cap || !s)
        return 0;
    while (s[i] && i + 1u < cap) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
    return s[i] == 0;
}

static wchar_t bd_fold(wchar_t c)
{
    if (c >= L'A' && c <= L'Z')
        return (wchar_t)(c + 32);
    if (c == L'/')
        return L'\\';
    return c;
}

static int bd_wpath_eq(const wchar_t *a, const wchar_t *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b) {
        if (bd_fold(*a) != bd_fold(*b))
            return 0;
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static u64 bd_mtime(const FILETIME *ft)
{
    return ((u64)ft->dwHighDateTime << 32) | (u64)ft->dwLowDateTime;
}

static int bd_join(wchar_t *out, u32 cap, const wchar_t *dir, const wchar_t *name)
{
    u32 n, i, slash;
    if (!out || !cap || !dir || !name)
        return 0;
    n = bd_wlen(dir);
    if (!n || n + 1u >= cap)
        return 0;
    if (!bd_wcopy(out, cap, dir))
        return 0;
    slash = (out[n - 1u] != L'\\' && out[n - 1u] != L'/');
    if (slash) {
        if (n + 2u >= cap)
            return 0;
        out[n++] = L'\\';
        out[n] = 0;
    }
    i = 0;
    while (name[i]) {
        if (n + 1u >= cap)
            return 0;
        out[n++] = name[i++];
    }
    out[n] = 0;
    return 1;
}

static int bd_find_path(const Gv3BdIndex *ix, const wchar_t *path)
{
    u32 i;
    if (!ix || !path)
        return -1;
    for (i = 0; i < ix->n; i++) {
        if (bd_wpath_eq(ix->files[i].path, path))
            return (int)i;
    }
    return -1;
}

void gv3_bd_index_clear(Gv3BdIndex *ix)
{
    if (!ix)
        return;
    bd_zero(ix, sizeof *ix);
}

int gv3_bd_hash_bytes(const void *data, u64 n, u8 out[32])
{
    if (!out)
        return GV3_BD_ARGS;
    if (n && !data)
        return GV3_BD_ARGS;
    gv_sha(data ? data : "", n, out);
    return GV3_BD_OK;
}

int gv3_bd_hash_file(const wchar_t *path, u8 out[32], u64 *size, u64 *mtime)
{
    HANDLE h;
    BY_HANDLE_FILE_INFORMATION info;
    GvSha sha;
    static u8 buf[4096];
    DWORD got;
    u64 total;

    if (!path || !path[0] || !out)
        return GV3_BD_ARGS;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return GV3_BD_IO;
    if (!GetFileInformationByHandle(h, &info)) {
        CloseHandle(h);
        return GV3_BD_IO;
    }
    total = ((u64)info.nFileSizeHigh << 32) | (u64)info.nFileSizeLow;
    gv_sha_init(&sha);
    for (;;) {
        got = 0;
        if (!ReadFile(h, buf, sizeof buf, &got, 0)) {
            CloseHandle(h);
            return GV3_BD_IO;
        }
        if (!got)
            break;
        gv_sha_add(&sha, buf, got);
    }
    CloseHandle(h);
    gv_sha_end(&sha, out);
    if (size)
        *size = total;
    if (mtime)
        *mtime = bd_mtime(&info.ftLastWriteTime);
    return GV3_BD_OK;
}

int gv3_bd_index_add(Gv3BdIndex *ix, const wchar_t *path)
{
    int at;
    Gv3BdFile rec;
    int rc;

    if (!ix || !path || !path[0])
        return GV3_BD_ARGS;
    bd_zero(&rec, sizeof rec);
    if (!bd_wcopy(rec.path, GV3_BD_PATH_CCH, path))
        return GV3_BD_CAPACITY;
    rc = gv3_bd_hash_file(path, rec.hash, &rec.size, &rec.mtime);
    if (rc != GV3_BD_OK)
        return rc;
    at = bd_find_path(ix, rec.path);
    if (at >= 0) {
        ix->files[at] = rec;
        return GV3_BD_OK;
    }
    if (ix->n >= GV3_BD_MAX_FILES)
        return GV3_BD_CAPACITY;
    ix->files[ix->n++] = rec;
    return GV3_BD_OK;
}

int gv3_bd_index_dir(Gv3BdIndex *ix, const wchar_t *dir)
{
    WIN32_FIND_DATAW fd;
    HANDLE find;
    wchar_t pat[GV3_BD_PATH_CCH];
    wchar_t full[GV3_BD_PATH_CCH];
    int rc;

    if (!ix || !dir || !dir[0])
        return GV3_BD_ARGS;
    if (!bd_join(pat, GV3_BD_PATH_CCH, dir, L"*"))
        return GV3_BD_CAPACITY;
    find = FindFirstFileW(pat, &fd);
    if (find == INVALID_HANDLE_VALUE)
        return GV3_BD_IO;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            continue;
        if (!bd_join(full, GV3_BD_PATH_CCH, dir, fd.cFileName)) {
            FindClose(find);
            return GV3_BD_CAPACITY;
        }
        rc = gv3_bd_index_add(ix, full);
        if (rc != GV3_BD_OK) {
            FindClose(find);
            return rc;
        }
    } while (FindNextFileW(find, &fd));
    FindClose(find);
    return GV3_BD_OK;
}

int gv3_bd_same_hash(const u8 a[32], const u8 b[32])
{
    if (!a || !b)
        return 0;
    return gv_same(a, b, 32);
}

void gv3_bd_hash_hex(const u8 in[32], char out[65])
{
    static const char d[] = "0123456789abcdef";
    u32 i;
    if (!out)
        return;
    if (!in) {
        out[0] = 0;
        return;
    }
    for (i = 0; i < 32; i++) {
        out[i * 2u] = d[in[i] >> 4];
        out[i * 2u + 1u] = d[in[i] & 15];
    }
    out[64] = 0;
}

int gv3_bd_files_equal(const wchar_t *a, const wchar_t *b, int *equal)
{
    HANDLE ha, hb;
    static u8 ba[4096], bb[4096];
    DWORD na, nb;
    u64 sa = 0, sb = 0;

    if (!a || !b || !equal)
        return GV3_BD_ARGS;
    *equal = 0;
    ha = CreateFileW(a, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (ha == INVALID_HANDLE_VALUE)
        return GV3_BD_IO;
    hb = CreateFileW(b, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (hb == INVALID_HANDLE_VALUE) {
        CloseHandle(ha);
        return GV3_BD_IO;
    }
    {
        BY_HANDLE_FILE_INFORMATION ia, ib;
        if (!GetFileInformationByHandle(ha, &ia) || !GetFileInformationByHandle(hb, &ib)) {
            CloseHandle(ha);
            CloseHandle(hb);
            return GV3_BD_IO;
        }
        sa = ((u64)ia.nFileSizeHigh << 32) | (u64)ia.nFileSizeLow;
        sb = ((u64)ib.nFileSizeHigh << 32) | (u64)ib.nFileSizeLow;
    }
    if (sa != sb) {
        CloseHandle(ha);
        CloseHandle(hb);
        return GV3_BD_OK;
    }
    for (;;) {
        na = 0;
        nb = 0;
        if (!ReadFile(ha, ba, sizeof ba, &na, 0) || !ReadFile(hb, bb, sizeof bb, &nb, 0)) {
            CloseHandle(ha);
            CloseHandle(hb);
            return GV3_BD_IO;
        }
        if (na != nb || (na && !gv_same(ba, bb, na))) {
            CloseHandle(ha);
            CloseHandle(hb);
            return GV3_BD_OK;
        }
        if (!na)
            break;
    }
    CloseHandle(ha);
    CloseHandle(hb);
    *equal = 1;
    return GV3_BD_OK;
}

int gv3_bd_find_dups(const Gv3BdIndex *ix, Gv3BdGroup *groups, u32 cap, u32 *ngroups, u32 *ndup_files)
{
    u8 used[GV3_BD_MAX_FILES];
    u32 i, j, g, dups;
    int eq, rc;

    if (!ix || !ngroups || !ndup_files)
        return GV3_BD_ARGS;
    *ngroups = 0;
    *ndup_files = 0;
    if (ix->n && !groups)
        return GV3_BD_ARGS;
    bd_zero(used, sizeof used);
    g = 0;
    dups = 0;
    for (i = 0; i < ix->n; i++) {
        u32 count;
        u32 members[GV3_BD_MAX_FILES];
        if (used[i])
            continue;
        count = 1;
        members[0] = i;
        for (j = i + 1u; j < ix->n; j++) {
            if (used[j])
                continue;
            if (ix->files[i].size != ix->files[j].size)
                continue;
            if (!gv3_bd_same_hash(ix->files[i].hash, ix->files[j].hash))
                continue;
            eq = 0;
            rc = gv3_bd_files_equal(ix->files[i].path, ix->files[j].path, &eq);
            if (rc != GV3_BD_OK)
                return rc;
            if (!eq)
                continue;
            used[j] = 1;
            if (count < GV3_BD_MAX_FILES)
                members[count] = j;
            count++;
        }
        if (count < 2u)
            continue;
        if (g >= cap)
            return GV3_BD_CAPACITY;
        groups[g].canonical = i;
        groups[g].count = count;
        for (j = 0; j < count && j < GV3_BD_MAX_FILES; j++)
            groups[g].member[j] = members[j];
        dups += count - 1u;
        g++;
    }
    *ngroups = g;
    *ndup_files = dups;
    return GV3_BD_OK;
}

int gv3_bd_dedup(Gv3BdIndex *ix, u32 *removed)
{
    static Gv3BdGroup groups[GV3_BD_MAX_FILES];
    static wchar_t keep[GV3_BD_MAX_FILES][GV3_BD_PATH_CCH];
    u8 drop[GV3_BD_MAX_FILES];
    u32 ngroups = 0, ndups = 0, i, k, nkeep;
    int rc;

    if (!ix || !removed)
        return GV3_BD_ARGS;
    *removed = 0;
    rc = gv3_bd_find_dups(ix, groups, GV3_BD_MAX_FILES, &ngroups, &ndups);
    if (rc != GV3_BD_OK)
        return rc;
    bd_zero(drop, sizeof drop);
    for (i = 0; i < ngroups; i++) {
        for (k = 1; k < groups[i].count; k++)
            drop[groups[i].member[k]] = 1;
    }
    for (i = 0; i < ix->n; i++) {
        if (!drop[i])
            continue;
        if (!DeleteFileW(ix->files[i].path))
            return GV3_BD_IO;
        (*removed)++;
    }
    nkeep = 0;
    for (i = 0; i < ix->n; i++) {
        if (drop[i])
            continue;
        if (!bd_wcopy(keep[nkeep], GV3_BD_PATH_CCH, ix->files[i].path))
            return GV3_BD_CAPACITY;
        nkeep++;
    }
    gv3_bd_index_clear(ix);
    for (i = 0; i < nkeep; i++) {
        rc = gv3_bd_index_add(ix, keep[i]);
        if (rc != GV3_BD_OK)
            return rc;
    }
    return GV3_BD_OK;
}

int gv3_bd_track(const Gv3BdIndex *prev, const Gv3BdIndex *cur, Gv3BdChange *out, u32 cap, u32 *n)
{
    u8 seen[GV3_BD_MAX_FILES];
    u32 i, j, w;
    int at;

    if (!prev || !cur || !n)
        return GV3_BD_ARGS;
    *n = 0;
    if ((prev->n || cur->n) && !out)
        return GV3_BD_ARGS;
    bd_zero(seen, sizeof seen);
    w = 0;
    for (i = 0; i < prev->n; i++) {
        Gv3BdChange ch;
        at = bd_find_path(cur, prev->files[i].path);
        bd_zero(&ch, sizeof ch);
        if (!bd_wcopy(ch.path, GV3_BD_PATH_CCH, prev->files[i].path))
            return GV3_BD_CAPACITY;
        ch.prev_i = i;
        bd_copy(ch.old_hash, prev->files[i].hash, 32);
        ch.old_size = prev->files[i].size;
        ch.old_mtime = prev->files[i].mtime;
        if (at < 0) {
            ch.kind = GV3_BD_CHG_REMOVED;
            ch.cur_i = 0xffffffffu;
        } else {
            seen[at] = 1;
            ch.cur_i = (u32)at;
            bd_copy(ch.new_hash, cur->files[at].hash, 32);
            ch.new_size = cur->files[at].size;
            ch.new_mtime = cur->files[at].mtime;
            if (!gv3_bd_same_hash(prev->files[i].hash, cur->files[at].hash) ||
                prev->files[i].size != cur->files[at].size)
                ch.kind = GV3_BD_CHG_CONTENT;
            else if (prev->files[i].mtime != cur->files[at].mtime)
                ch.kind = GV3_BD_CHG_META;
            else
                ch.kind = GV3_BD_CHG_UNCHANGED;
        }
        if (w >= cap)
            return GV3_BD_CAPACITY;
        out[w++] = ch;
    }
    for (j = 0; j < cur->n; j++) {
        Gv3BdChange ch;
        if (seen[j])
            continue;
        bd_zero(&ch, sizeof ch);
        if (!bd_wcopy(ch.path, GV3_BD_PATH_CCH, cur->files[j].path))
            return GV3_BD_CAPACITY;
        ch.kind = GV3_BD_CHG_ADDED;
        ch.prev_i = 0xffffffffu;
        ch.cur_i = j;
        bd_copy(ch.new_hash, cur->files[j].hash, 32);
        ch.new_size = cur->files[j].size;
        ch.new_mtime = cur->files[j].mtime;
        if (w >= cap)
            return GV3_BD_CAPACITY;
        out[w++] = ch;
    }
    *n = w;
    return GV3_BD_OK;
}
