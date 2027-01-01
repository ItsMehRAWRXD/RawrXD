/* Genesis Predictive World Rendering. Kernel32 only, no CRT.
   Visual reconstruction is driven by Dungeon Master world state.
   Sunshine is not loaded. Unrestricted 3D movement is not claimed. */
#include "gv3_gpwr.h"

static u32 s_ready;
static char s_dir[GPWR_PATH];
static GpwrCache s_cache;

static void gp_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static void gp_copyb(void *d, const void *s, u64 n)
{
    u8 *a = (u8 *)d;
    const u8 *b = (const u8 *)s;
    while (n--)
        *a++ = *b++;
}

static u32 gp_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static char gp_low(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static int gp_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b) {
        if (*a != *b)
            return 0;
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int gp_ieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b) {
        if (gp_low(*a) != gp_low(*b))
            return 0;
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static void gp_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (!s) {
        d[0] = 0;
        return;
    }
    while (s[i] && i + 1u < cap) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
}

static int gp_append(char *d, u32 cap, u32 *n, const char *s)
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

static int gp_append_u(char *d, u32 cap, u32 *n, u32 v)
{
    char tmp[12];
    u32 i = 0;
    if (!v) {
        tmp[i++] = '0';
    } else {
        char rev[12];
        u32 r = 0;
        while (v && r < 11u) {
            rev[r++] = (char)('0' + (v % 10u));
            v /= 10u;
        }
        while (r)
            tmp[i++] = rev[--r];
    }
    tmp[i] = 0;
    return gp_append(d, cap, n, tmp);
}

static u32 gp_mix(u32 a, u32 b)
{
    u32 x = a * 1664525u + 1013904223u + b * 22695477u;
    x ^= x >> 16;
    return x;
}

u64 gv3_gpwr_hash(const char *s)
{
    u64 h = 14695981039346656037ull;
    if (!s)
        return 0;
    while (*s) {
        h ^= (u8)*s++;
        h *= 1099511628211ull;
    }
    return h;
}

static int gp_world_ok(const DmWorld *w)
{
    return w && w->magic == DM_MAGIC && w->version == DM_VER && w->nplace && w->nplace <= DM_PLACE_N;
}

static int gp_join(char *out, u32 cap, const char *a, const char *b)
{
    u32 n = 0;
    if (!out || !cap)
        return 0;
    out[0] = 0;
    if (!gp_append(out, cap, &n, a ? a : ""))
        return 0;
    if (n && out[n - 1u] != '\\' && out[n - 1u] != '/') {
        if (!gp_append(out, cap, &n, "\\"))
            return 0;
    }
    return gp_append(out, cap, &n, b ? b : "");
}

static int gp_write(const char *path, const char *data)
{
    HANDLE h;
    DWORD wr = 0;
    u32 n;
    if (!path || !data)
        return 0;
    n = gp_len(data);
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!WriteFile(h, data, n, &wr, 0) || wr != n) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return 1;
}

static int gp_read(const char *path, char *out, u32 cap)
{
    HANDLE h;
    DWORD rd = 0, sz;
    if (!path || !out || cap < 2)
        return 0;
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    sz = GetFileSize(h, 0);
    if (sz == INVALID_FILE_SIZE || sz + 1u > cap) {
        CloseHandle(h);
        return 0;
    }
    if (!ReadFile(h, out, sz, &rd, 0) || rd != sz) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    out[rd] = 0;
    return 1;
}

static int gp_write_bin(const char *path, const void *data, u32 n)
{
    HANDLE h;
    DWORD wr = 0;
    if (!path || !data)
        return 0;
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!WriteFile(h, data, n, &wr, 0) || wr != n) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return 1;
}

static int gp_read_bin(const char *path, void *data, u32 n)
{
    HANDLE h;
    DWORD rd = 0, sz;
    if (!path || !data)
        return 0;
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    sz = GetFileSize(h, 0);
    if (sz != n) {
        CloseHandle(h);
        return 0;
    }
    if (!ReadFile(h, data, n, &rd, 0) || rd != n) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return 1;
}

int gv3_gpwr_init(void)
{
    if (s_ready)
        return GPWR_OK;
    gp_zero(&s_cache, sizeof s_cache);
    s_cache.magic = GPWR_MAGIC;
    s_cache.version = GPWR_VER;
    s_cache.sunshine_required = 0;
    s_cache.unrestricted_3d = 0;
    s_ready = 1;
    return GPWR_OK;
}

int gv3_gpwr_bind(const char *cache_dir)
{
    if (!s_ready && gv3_gpwr_init() != GPWR_OK)
        return GPWR_INVALID;
    if (!cache_dir || !cache_dir[0])
        return GPWR_INVALID;
    gp_copy(s_dir, GPWR_PATH, cache_dir);
    CreateDirectoryA(s_dir, 0);
    s_cache.seed = 0;
    return s_dir[0] ? GPWR_OK : GPWR_CAPACITY;
}

int gv3_gpwr_env_for_place(const char *place, u32 seed, u32 *env)
{
    if (!place || !env)
        return GPWR_INVALID;
    if (gp_ieq(place, "mill"))
        *env = GPWR_ENV_VILLAGE;
    else if (gp_ieq(place, "ford"))
        *env = GPWR_ENV_FORD;
    else if (gp_ieq(place, "ridge"))
        *env = GPWR_ENV_CAVE;
    else if (gp_ieq(place, "hollow"))
        *env = GPWR_ENV_DUNGEON;
    else if (gp_ieq(place, "forest"))
        *env = GPWR_ENV_FOREST;
    else if (gp_ieq(place, "castle"))
        *env = GPWR_ENV_CASTLE;
    else {
        u32 k = gp_mix(seed, (u32)place[0] + (u32)gp_len(place));
        *env = (k & 1u) ? GPWR_ENV_FOREST : GPWR_ENV_CASTLE;
    }
    return GPWR_OK;
}

const char *gv3_gpwr_env_name(u32 env)
{
    switch (env) {
    case GPWR_ENV_VILLAGE:
        return "village";
    case GPWR_ENV_FORD:
        return "ford";
    case GPWR_ENV_CAVE:
        return "cave";
    case GPWR_ENV_DUNGEON:
        return "dungeon";
    case GPWR_ENV_FOREST:
        return "forest";
    case GPWR_ENV_CASTLE:
        return "castle";
    default:
        return "none";
    }
}

int gv3_gpwr_fingerprint(const DmWorld *w, u32 place, u32 env, u32 view, u32 weather, u32 season,
                         u64 *out)
{
    u64 h;
    if (!gp_world_ok(w) || !out || place >= w->nplace)
        return GPWR_INVALID;
    h = 14695981039346656037ull;
    h ^= w->seed;
    h *= 1099511628211ull;
    h ^= place;
    h *= 1099511628211ull;
    h ^= env;
    h *= 1099511628211ull;
    h ^= view;
    h *= 1099511628211ull;
    h ^= weather;
    h *= 1099511628211ull;
    h ^= season;
    h *= 1099511628211ull;
    h ^= w->place[place].threat;
    h *= 1099511628211ull;
    h ^= w->place[place].revealed;
    h *= 1099511628211ull;
    h ^= (u64)w->place[place].name[0] + ((u64)w->place[place].name[1] << 8);
    *out = h;
    return GPWR_OK;
}

static const char *gp_sky(u32 weather, u32 season)
{
    if (weather == GPWR_WX_NIGHT)
        return "#101428";
    if (weather == GPWR_WX_FOG)
        return "#9aa3ad";
    if (season & 1u)
        return "#87b7e0";
    return "#6ea0d4";
}

static int gp_svg_header(char *svg, u32 cap, u32 *n, u32 w, u32 h, const char *title)
{
    if (!gp_append(svg, cap, n, "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\""))
        return 0;
    if (!gp_append_u(svg, cap, n, w) || !gp_append(svg, cap, n, "\" height=\""))
        return 0;
    if (!gp_append_u(svg, cap, n, h) || !gp_append(svg, cap, n, "\" viewBox=\"0 0 "))
        return 0;
    if (!gp_append_u(svg, cap, n, w) || !gp_append(svg, cap, n, " "))
        return 0;
    if (!gp_append_u(svg, cap, n, h) || !gp_append(svg, cap, n, "\">\n<title>"))
        return 0;
    if (!gp_append(svg, cap, n, title) || !gp_append(svg, cap, n, "</title>\n"))
        return 0;
    return 1;
}

static int gp_draw_env(char *svg, u32 cap, u32 *n, u32 env, u32 view, u32 weather, u32 season,
                       u32 threat, u32 seed)
{
    u32 ox = (view == GPWR_VIEW_LEFT) ? 18u : (view == GPWR_VIEW_RIGHT) ? 0u : 8u;
    u32 i;
    if (!gp_append(svg, cap, n, "  <rect id=\"sky\" x=\"0\" y=\"0\" width=\"256\" height=\"160\" fill=\""))
        return 0;
    if (!gp_append(svg, cap, n, gp_sky(weather, season)) || !gp_append(svg, cap, n, "\"/>\n"))
        return 0;
    if (env == GPWR_ENV_VILLAGE) {
        if (!gp_append(svg, cap, n, "  <rect id=\"ground\" x=\"0\" y=\"112\" width=\"256\" height=\"48\" fill=\"#6b8f4e\"/>\n"))
            return 0;
        if (!gp_append(svg, cap, n, "  <polygon id=\"mill_house\" points=\""))
            return 0;
        if (!gp_append_u(svg, cap, n, 70u + ox) || !gp_append(svg, cap, n, ",118 "))
            return 0;
        if (!gp_append_u(svg, cap, n, 118u + ox) || !gp_append(svg, cap, n, ",118 "))
            return 0;
        if (!gp_append_u(svg, cap, n, 118u + ox) || !gp_append(svg, cap, n, ",78 "))
            return 0;
        if (!gp_append_u(svg, cap, n, 94u + ox) || !gp_append(svg, cap, n, ",58 "))
            return 0;
        if (!gp_append_u(svg, cap, n, 70u + ox) || !gp_append(svg, cap, n, ",78\" fill=\"#c4a574\"/>\n"))
            return 0;
        if (!gp_append(svg, cap, n, "  <circle id=\"mill_wheel\" cx=\""))
            return 0;
        if (!gp_append_u(svg, cap, n, 146u + ox) ||
            !gp_append(svg, cap, n, "\" cy=\"96\" r=\"16\" fill=\"none\" stroke=\"#5a4632\" stroke-width=\"3\">\n"))
            return 0;
        if (!gp_append(svg, cap, n, "    <animateTransform attributeName=\"transform\" type=\"rotate\" from=\"0 "))
            return 0;
        if (!gp_append_u(svg, cap, n, 146u + ox) || !gp_append(svg, cap, n, " 96\" to=\"360 "))
            return 0;
        if (!gp_append_u(svg, cap, n, 146u + ox) ||
            !gp_append(svg, cap, n, " 96\" dur=\"6s\" repeatCount=\"indefinite\"/>\n  </circle>\n"))
            return 0;
        if (!gp_append(svg, cap, n, "  <rect id=\"hut\" x=\""))
            return 0;
        if (!gp_append_u(svg, cap, n, 28u + ox) ||
            !gp_append(svg, cap, n, "\" y=\"96\" width=\"28\" height=\"22\" fill=\"#b08968\"/>\n"))
            return 0;
    } else if (env == GPWR_ENV_FORD) {
        if (!gp_append(svg, cap, n, "  <rect id=\"bank\" x=\"0\" y=\"100\" width=\"256\" height=\"60\" fill=\"#7d9a57\"/>\n"))
            return 0;
        if (!gp_append(svg, cap, n,
                       "  <path id=\"river\" d=\"M0 118 C 40 108, 80 128, 128 118 S 200 108, 256 120 L 256 150 L 0 "
                       "150 Z\" fill=\"#3a7ca5\">\n"))
            return 0;
        if (!gp_append(svg, cap, n,
                       "    <animate attributeName=\"d\" dur=\"3s\" repeatCount=\"indefinite\" values=\""
                       "M0 118 C 40 108, 80 128, 128 118 S 200 108, 256 120 L 256 150 L 0 150 Z;"
                       "M0 120 C 40 128, 80 108, 128 120 S 200 128, 256 116 L 256 150 L 0 150 Z;"
                       "M0 118 C 40 108, 80 128, 128 118 S 200 108, 256 120 L 256 150 L 0 150 Z\"/>\n  </path>\n"))
            return 0;
        if (!gp_append(svg, cap, n, "  <rect id=\"ford_stones\" x=\"96\" y=\"124\" width=\"64\" height=\"8\" fill=\"#b7b1a4\"/>\n"))
            return 0;
    } else if (env == GPWR_ENV_CAVE) {
        if (!gp_append(svg, cap, n, "  <rect id=\"rock\" x=\"0\" y=\"0\" width=\"256\" height=\"160\" fill=\"#3d3a36\"/>\n"))
            return 0;
        if (!gp_append(svg, cap, n, "  <ellipse id=\"cave_mouth\" cx=\""))
            return 0;
        if (!gp_append_u(svg, cap, n, 128u + (view == GPWR_VIEW_LEFT ? 12u : 0u)) ||
            !gp_append(svg, cap, n, "\" cy=\"96\" rx=\"54\" ry=\"40\" fill=\"#1b1916\"/>\n"))
            return 0;
        if (!gp_append(svg, cap, n, "  <polygon id=\"stalactite\" points=\"110,56 118,88 126,56\" fill=\"#6d675e\"/>\n"))
            return 0;
    } else if (env == GPWR_ENV_DUNGEON) {
        if (!gp_append(svg, cap, n, "  <rect id=\"hall\" x=\"0\" y=\"0\" width=\"256\" height=\"160\" fill=\"#2a2420\"/>\n"))
            return 0;
        if (!gp_append(svg, cap, n, "  <polygon id=\"floor\" points=\"40,160 216,160 180,96 76,96\" fill=\"#3f342c\"/>\n"))
            return 0;
        if (!gp_append(svg, cap, n, "  <rect id=\"arch\" x=\"104\" y=\"52\" width=\"48\" height=\"52\" fill=\"#1a1614\"/>\n"))
            return 0;
        if (!gp_append(svg, cap, n, "  <circle id=\"torch_l\" cx=\"72\" cy=\"78\" r=\"6\" fill=\"#f0a030\">\n"))
            return 0;
        if (!gp_append(svg, cap, n,
                       "    <animate attributeName=\"r\" values=\"5;7;5\" dur=\"0.8s\" repeatCount=\"indefinite\"/>\n"
                       "  </circle>\n"))
            return 0;
        if (!gp_append(svg, cap, n, "  <circle id=\"torch_r\" cx=\"184\" cy=\"78\" r=\"6\" fill=\"#f0a030\">\n"))
            return 0;
        if (!gp_append(svg, cap, n,
                       "    <animate attributeName=\"opacity\" values=\"1;0.55;1\" dur=\"0.7s\" "
                       "repeatCount=\"indefinite\"/>\n  </circle>\n"))
            return 0;
    } else if (env == GPWR_ENV_FOREST) {
        if (!gp_append(svg, cap, n, "  <rect id=\"ground\" x=\"0\" y=\"118\" width=\"256\" height=\"42\" fill=\"#3f6b38\"/>\n"))
            return 0;
        for (i = 0; i < 5u; i++) {
            u32 x = 24u + i * 44u + (gp_mix(seed, i) & 7u);
            if (!gp_append(svg, cap, n, "  <polygon id=\"tree_") || !gp_append_u(svg, cap, n, i) ||
                !gp_append(svg, cap, n, "\" points=\""))
                return 0;
            if (!gp_append_u(svg, cap, n, x) || !gp_append(svg, cap, n, ",118 "))
                return 0;
            if (!gp_append_u(svg, cap, n, x + 18u) || !gp_append(svg, cap, n, ",118 "))
                return 0;
            if (!gp_append_u(svg, cap, n, x + 9u) || !gp_append(svg, cap, n, ",62\" fill=\"#2f5a32\"/>\n"))
                return 0;
        }
        if (!gp_append(svg, cap, n, "  <ellipse id=\"creature\" cx=\"60\" cy=\"128\" rx=\"10\" ry=\"6\" fill=\"#8a5a32\">\n"))
            return 0;
        if (!gp_append(svg, cap, n,
                       "    <animate attributeName=\"cx\" values=\"60;190;60\" dur=\"8s\" "
                       "repeatCount=\"indefinite\"/>\n  </ellipse>\n"))
            return 0;
    } else if (env == GPWR_ENV_CASTLE) {
        if (!gp_append(svg, cap, n, "  <rect id=\"ground\" x=\"0\" y=\"120\" width=\"256\" height=\"40\" fill=\"#6d7b55\"/>\n"))
            return 0;
        if (!gp_append(svg, cap, n, "  <rect id=\"keep\" x=\""))
            return 0;
        if (!gp_append_u(svg, cap, n, 78u + ox) ||
            !gp_append(svg, cap, n, "\" y=\"58\" width=\"100\" height=\"64\" fill=\"#8d8a84\"/>\n"))
            return 0;
        if (!gp_append(svg, cap, n, "  <rect id=\"tower_l\" x=\""))
            return 0;
        if (!gp_append_u(svg, cap, n, 62u + ox) ||
            !gp_append(svg, cap, n, "\" y=\"42\" width=\"24\" height=\"80\" fill=\"#7a7772\"/>\n"))
            return 0;
        if (!gp_append(svg, cap, n, "  <rect id=\"tower_r\" x=\""))
            return 0;
        if (!gp_append_u(svg, cap, n, 170u + ox) ||
            !gp_append(svg, cap, n, "\" y=\"42\" width=\"24\" height=\"80\" fill=\"#7a7772\"/>\n"))
            return 0;
        if (!gp_append(svg, cap, n, "  <rect id=\"gate\" x=\"116\" y=\"90\" width=\"24\" height=\"32\" fill=\"#3b2a22\"/>\n"))
            return 0;
    } else
        return 0;

    if (weather == GPWR_WX_RAIN) {
        for (i = 0; i < 8u; i++) {
            if (!gp_append(svg, cap, n, "  <line id=\"rain_") || !gp_append_u(svg, cap, n, i) ||
                !gp_append(svg, cap, n, "\" x1=\""))
                return 0;
            if (!gp_append_u(svg, cap, n, 16u + i * 30u) || !gp_append(svg, cap, n, "\" y1=\"8\" x2=\""))
                return 0;
            if (!gp_append_u(svg, cap, n, 10u + i * 30u) ||
                !gp_append(svg, cap, n, "\" y2=\"28\" stroke=\"#d7e6f5\" stroke-width=\"1\">\n"))
                return 0;
            if (!gp_append(svg, cap, n,
                           "    <animate attributeName=\"y1\" values=\"8;40;8\" dur=\"0.9s\" "
                           "repeatCount=\"indefinite\"/>\n  </line>\n"))
                return 0;
        }
    } else if (weather == GPWR_WX_FOG) {
        if (!gp_append(svg, cap, n,
                       "  <rect id=\"fog\" x=\"0\" y=\"70\" width=\"256\" height=\"50\" fill=\"#d9dee4\" opacity=\"0.35\">\n"
                       "    <animate attributeName=\"opacity\" values=\"0.25;0.45;0.25\" dur=\"4s\" "
                       "repeatCount=\"indefinite\"/>\n  </rect>\n"))
            return 0;
    } else if (weather == GPWR_WX_NIGHT) {
        if (!gp_append(svg, cap, n, "  <circle id=\"moon\" cx=\"210\" cy=\"28\" r=\"10\" fill=\"#e6e1c5\"/>\n"))
            return 0;
    }

    if (threat) {
        if (!gp_append(svg, cap, n,
                       "  <polygon id=\"damage\" points=\"30,130 48,118 62,134 44,142\" fill=\"#5a4030\"/>\n"))
            return 0;
        if (!gp_append(svg, cap, n, "  <circle id=\"magic\" cx=\"200\" cy=\"48\" r=\"7\" fill=\"#b388ff\">\n"))
            return 0;
        if (!gp_append(svg, cap, n,
                       "    <animate attributeName=\"r\" values=\"5;10;5\" dur=\"1.4s\" "
                       "repeatCount=\"indefinite\"/>\n  </circle>\n"))
            return 0;
    }
    return 1;
}

static GpwrAsset *gp_find(const char *key, u32 view, u32 weather, u32 season)
{
    u32 i;
    for (i = 0; i < s_cache.nasset; i++) {
        if (s_cache.asset[i].used && gp_eq(s_cache.asset[i].key, key) && s_cache.asset[i].view == view &&
            s_cache.asset[i].weather == weather && s_cache.asset[i].season == season)
            return &s_cache.asset[i];
    }
    return 0;
}

static GpwrAsset *gp_slot(void)
{
    if (s_cache.nasset >= GPWR_ASSET_N)
        return 0;
    return &s_cache.asset[s_cache.nasset++];
}

static int gp_store_svg(const char *key, u32 view, u32 weather, u32 threat, const char *svg, char *path_out)
{
    char name[GPWR_PATH];
    u32 n = 0;
    name[0] = 0;
    if (!gp_append(name, sizeof name, &n, key) || !gp_append(name, sizeof name, &n, "_v") ||
        !gp_append_u(name, sizeof name, &n, view) || !gp_append(name, sizeof name, &n, "_w") ||
        !gp_append_u(name, sizeof name, &n, weather) || !gp_append(name, sizeof name, &n, "_t") ||
        !gp_append_u(name, sizeof name, &n, threat) || !gp_append(name, sizeof name, &n, ".svg"))
        return 0;
    if (!gp_join(path_out, GPWR_PATH, s_dir, name))
        return 0;
    return gp_write(path_out, svg);
}

int gv3_gpwr_generate(const DmWorld *w, u32 place, u32 view, u32 weather, u32 season, char *svg,
                      u32 cap, GpwrAsset *asset)
{
    u32 env = 0, n = 0;
    u64 fp = 0;
    GpwrAsset *slot;
    char title[64];
    u32 tn = 0;
    if (!s_ready && gv3_gpwr_init() != GPWR_OK)
        return GPWR_INVALID;
    if (!gp_world_ok(w) || !svg || cap < 64 || place >= w->nplace)
        return GPWR_INVALID;
    if (view > GPWR_VIEW_PANO || weather > GPWR_WX_NIGHT)
        return GPWR_INVALID;
    if (gv3_gpwr_env_for_place(w->place[place].name, w->seed, &env) != GPWR_OK)
        return GPWR_INVALID;
    if (gv3_gpwr_fingerprint(w, place, env, view, weather, season, &fp) != GPWR_OK)
        return GPWR_INVALID;
    svg[0] = 0;
    title[0] = 0;
    if (!gp_append(title, sizeof title, &tn, w->place[place].name) ||
        !gp_append(title, sizeof title, &tn, " ") ||
        !gp_append(title, sizeof title, &tn, gv3_gpwr_env_name(env)))
        return GPWR_CAPACITY;
    if (!gp_svg_header(svg, cap, &n, view == GPWR_VIEW_PANO ? 512u : GPWR_W, GPWR_H, title))
        return GPWR_CAPACITY;
    if (view == GPWR_VIEW_PANO) {
        if (!gp_draw_env(svg, cap, &n, env, GPWR_VIEW_LEFT, weather, season, w->place[place].threat,
                         w->seed))
            return GPWR_CAPACITY;
        if (!gp_append(svg, cap, &n, "  <g id=\"pano_shift\" transform=\"translate(256,0)\">\n"))
            return GPWR_CAPACITY;
        if (!gp_draw_env(svg, cap, &n, env, GPWR_VIEW_RIGHT, weather, season, w->place[place].threat,
                         w->seed ^ 9u))
            return GPWR_CAPACITY;
        if (!gp_append(svg, cap, &n, "  </g>\n"))
            return GPWR_CAPACITY;
    } else if (!gp_draw_env(svg, cap, &n, env, view, weather, season, w->place[place].threat, w->seed))
        return GPWR_CAPACITY;
    if (!gp_append(svg, cap, &n, "</svg>\n"))
        return GPWR_CAPACITY;

    slot = gp_find(w->place[place].name, view, weather, season);
    if (!slot)
        slot = gp_slot();
    if (!slot)
        return GPWR_CAPACITY;
    gp_zero(slot, sizeof *slot);
    slot->used = 1;
    slot->env = env;
    slot->view = view;
    slot->weather = weather;
    slot->season = season;
    slot->threat = w->place[place].threat;
    slot->revealed = w->place[place].revealed;
    slot->predicted = 0;
    slot->fingerprint = fp;
    slot->svg_hash = gv3_gpwr_hash(svg);
    gp_copy(slot->key, GPWR_NAME, w->place[place].name);
    if (s_dir[0]) {
        if (!gp_store_svg(slot->key, view, weather, slot->threat, svg, slot->svg_path))
            return GPWR_IO;
    }
    s_cache.seed = w->seed;
    if (asset)
        gp_copyb(asset, slot, sizeof *slot);
    return GPWR_OK;
}

int gv3_gpwr_revisit(const DmWorld *w, u32 place, u32 view, u32 weather, u32 season, char *svg,
                     u32 cap, GpwrAsset *asset)
{
    u32 env = 0;
    u64 fp = 0;
    GpwrAsset *slot;
    if (!gp_world_ok(w) || !svg || place >= w->nplace)
        return GPWR_INVALID;
    if (gv3_gpwr_env_for_place(w->place[place].name, w->seed, &env) != GPWR_OK)
        return GPWR_INVALID;
    if (gv3_gpwr_fingerprint(w, place, env, view, weather, season, &fp) != GPWR_OK)
        return GPWR_INVALID;
    slot = gp_find(w->place[place].name, view, weather, season);
    if (slot && slot->fingerprint == fp && slot->svg_path[0] && gp_read(slot->svg_path, svg, cap)) {
        if (gv3_gpwr_hash(svg) != slot->svg_hash)
            return GPWR_MISMATCH;
        if (asset)
            gp_copyb(asset, slot, sizeof *slot);
        return GPWR_OK;
    }
    return gv3_gpwr_generate(w, place, view, weather, season, svg, cap, asset);
}

int gv3_gpwr_predict(const DmWorld *w, u32 current_place, u32 weather, u32 season, u32 *n_out)
{
    u32 i, n = 0;
    char svg[GPWR_SVG_MAX];
    GpwrAsset a;
    static const char *k_extra[2] = { "forest", "castle" };
    if (!gp_world_ok(w) || current_place >= w->nplace)
        return GPWR_INVALID;
    for (i = 0; i < w->nplace; i++) {
        if (i == current_place)
            continue;
        if (gv3_gpwr_generate(w, i, GPWR_VIEW_FRONT, weather, season, svg, sizeof svg, &a) != GPWR_OK)
            return GPWR_IO;
        a.predicted = 1;
        n++;
    }
    for (i = 0; i < 2u; i++) {
        DmWorld tmp;
        gp_copyb(&tmp, w, sizeof tmp);
        gp_copy(tmp.place[0].name, DM_NAME, k_extra[i]);
        tmp.place[0].threat = 0;
        tmp.place[0].revealed = 0;
        if (gv3_gpwr_generate(&tmp, 0, GPWR_VIEW_FRONT, weather, season, svg, sizeof svg, &a) != GPWR_OK)
            return GPWR_IO;
        n++;
    }
    if (n_out)
        *n_out = n;
    return n ? GPWR_OK : GPWR_ABSTAIN;
}

int gv3_gpwr_map(const DmWorld *w, char *svg, u32 cap)
{
    u32 n = 0, i, env = 0;
    if (!gp_world_ok(w) || !svg || cap < 64)
        return GPWR_INVALID;
    svg[0] = 0;
    if (!gp_svg_header(svg, cap, &n, GPWR_W, GPWR_H, "exploration map"))
        return GPWR_CAPACITY;
    if (!gp_append(svg, cap, &n, "  <rect id=\"terrain\" x=\"0\" y=\"0\" width=\"256\" height=\"160\" fill=\"#cbb98a\"/>\n"))
        return GPWR_CAPACITY;
    for (i = 0; i < w->nplace; i++) {
        u32 x = 36u + (i % 2u) * 110u;
        u32 y = 36u + (i / 2u) * 60u;
        if (gv3_gpwr_env_for_place(w->place[i].name, w->seed, &env) != GPWR_OK)
            return GPWR_INVALID;
        if (!gp_append(svg, cap, &n, "  <circle id=\"place_") || !gp_append(svg, cap, &n, w->place[i].name) ||
            !gp_append(svg, cap, &n, "\" cx=\""))
            return GPWR_CAPACITY;
        if (!gp_append_u(svg, cap, &n, x) || !gp_append(svg, cap, &n, "\" cy=\""))
            return GPWR_CAPACITY;
        if (!gp_append_u(svg, cap, &n, y) || !gp_append(svg, cap, &n, "\" r=\"12\" fill=\""))
            return GPWR_CAPACITY;
        if (!gp_append(svg, cap, &n, w->place[i].revealed ? "#3d6b3a" : "#7a7468") ||
            !gp_append(svg, cap, &n, "\"/>\n"))
            return GPWR_CAPACITY;
        if (!gp_append(svg, cap, &n, "  <text x=\""))
            return GPWR_CAPACITY;
        if (!gp_append_u(svg, cap, &n, x - 10u) || !gp_append(svg, cap, &n, "\" y=\""))
            return GPWR_CAPACITY;
        if (!gp_append_u(svg, cap, &n, y + 24u) || !gp_append(svg, cap, &n, "\" font-size=\"10\">"))
            return GPWR_CAPACITY;
        if (!gp_append(svg, cap, &n, w->place[i].revealed ? w->place[i].name : "unknown") ||
            !gp_append(svg, cap, &n, "</text>\n"))
            return GPWR_CAPACITY;
        (void)env;
    }
    if (!gp_append(svg, cap, &n, "  <circle id=\"pred_forest\" cx=\"200\" cy=\"40\" r=\"8\" fill=\"#2f5a32\"/>\n"))
        return GPWR_CAPACITY;
    if (!gp_append(svg, cap, &n, "  <circle id=\"pred_castle\" cx=\"200\" cy=\"120\" r=\"8\" fill=\"#8d8a84\"/>\n"))
        return GPWR_CAPACITY;
    if (!gp_append(svg, cap, &n, "</svg>\n"))
        return GPWR_CAPACITY;
    return GPWR_OK;
}

int gv3_gpwr_portrait(const DmWorld *w, u32 npc, char *svg, u32 cap)
{
    u32 n = 0;
    u32 hue;
    if (!gp_world_ok(w) || !svg || npc >= w->nnpc)
        return GPWR_INVALID;
    hue = gp_mix(w->seed, npc + 3u);
    svg[0] = 0;
    if (!gp_svg_header(svg, cap, &n, 96, 96, w->npc[npc].name))
        return GPWR_CAPACITY;
    if (!gp_append(svg, cap, &n, "  <rect width=\"96\" height=\"96\" fill=\"#2b2430\"/>\n"))
        return GPWR_CAPACITY;
    if (!gp_append(svg, cap, &n, "  <circle id=\"head\" cx=\"48\" cy=\"40\" r=\"18\" fill=\"#d7b08a\"/>\n"))
        return GPWR_CAPACITY;
    if (!gp_append(svg, cap, &n, "  <ellipse id=\"body\" cx=\"48\" cy=\"78\" rx=\"22\" ry=\"16\" fill=\"#"))
        return GPWR_CAPACITY;
    {
        char hex[8];
        static const char *dig = "0123456789abcdef";
        hex[0] = dig[(hue >> 20) & 15u];
        hex[1] = dig[(hue >> 16) & 15u];
        hex[2] = dig[(hue >> 12) & 15u];
        hex[3] = dig[(hue >> 8) & 15u];
        hex[4] = dig[(hue >> 4) & 15u];
        hex[5] = dig[hue & 15u];
        hex[6] = 0;
        if (!gp_append(svg, cap, &n, hex) || !gp_append(svg, cap, &n, "\"/>\n"))
            return GPWR_CAPACITY;
    }
    if (!gp_append(svg, cap, &n, "  <text x=\"8\" y=\"92\" font-size=\"10\" fill=\"#eee\">") ||
        !gp_append(svg, cap, &n, w->npc[npc].name) || !gp_append(svg, cap, &n, "</text>\n</svg>\n"))
        return GPWR_CAPACITY;
    return GPWR_OK;
}

int gv3_gpwr_depth(const DmWorld *w, u32 place, u8 *gray, u32 cap, u32 *w_out, u32 *h_out)
{
    u32 x, y, env = 0;
    if (!gp_world_ok(w) || !gray || cap < GPWR_W * GPWR_H || place >= w->nplace)
        return GPWR_INVALID;
    if (gv3_gpwr_env_for_place(w->place[place].name, w->seed, &env) != GPWR_OK)
        return GPWR_INVALID;
    for (y = 0; y < GPWR_H; y++) {
        for (x = 0; x < GPWR_W; x++) {
            u32 d = (y * 255u) / (GPWR_H - 1u);
            u32 nse = gp_mix(w->seed ^ env, x * 17u + y * 31u) & 15u;
            if (env == GPWR_ENV_CAVE || env == GPWR_ENV_DUNGEON) {
                i64 dx = (i64)x - 128;
                i64 dy = (i64)y - 96;
                if (dx * dx + dy * dy < 40 * 40)
                    d = 40;
            }
            gray[y * GPWR_W + x] = (u8)((d + nse) > 255u ? 255u : (d + nse));
        }
    }
    if (w_out)
        *w_out = GPWR_W;
    if (h_out)
        *h_out = GPWR_H;
    return GPWR_OK;
}

int gv3_gpwr_mesh(const DmWorld *w, u32 place, char *obj, u32 cap)
{
    u32 n = 0, env = 0;
    if (!gp_world_ok(w) || !obj || cap < 64 || place >= w->nplace)
        return GPWR_INVALID;
    if (gv3_gpwr_env_for_place(w->place[place].name, w->seed, &env) != GPWR_OK)
        return GPWR_INVALID;
    obj[0] = 0;
    if (!gp_append(obj, cap, &n, "# bounded gpwr mesh env=") ||
        !gp_append(obj, cap, &n, gv3_gpwr_env_name(env)) || !gp_append(obj, cap, &n, "\n"))
        return GPWR_CAPACITY;
    if (!gp_append(obj, cap, &n, "v -1 0 -1\nv 1 0 -1\nv 1 0 1\nv -1 0 1\n"))
        return GPWR_CAPACITY;
    if (!gp_append(obj, cap, &n, "v -1 1 -1\nv 1 1 -1\nv 1 1 1\nv -1 1 1\n"))
        return GPWR_CAPACITY;
    if (!gp_append(obj, cap, &n, "f 1 2 3 4\nf 5 6 7 8\nf 1 2 6 5\nf 2 3 7 6\nf 3 4 8 7\nf 4 1 5 8\n"))
        return GPWR_CAPACITY;
    if (w->place[place].threat) {
        if (!gp_append(obj, cap, &n, "v 0 0.2 0\n"))
            return GPWR_CAPACITY;
    }
    return GPWR_OK;
}

int gv3_gpwr_save(const GpwrCache *c)
{
    char path[GPWR_PATH];
    const GpwrCache *src = c ? c : &s_cache;
    if (!s_dir[0] || !src || src->magic != GPWR_MAGIC)
        return GPWR_INVALID;
    if (!gp_join(path, sizeof path, s_dir, "gpwr.cache"))
        return GPWR_CAPACITY;
    return gp_write_bin(path, src, (u32)sizeof *src) ? GPWR_OK : GPWR_IO;
}

int gv3_gpwr_load(GpwrCache *c)
{
    char path[GPWR_PATH];
    GpwrCache tmp;
    if (!s_dir[0])
        return GPWR_INVALID;
    if (!gp_join(path, sizeof path, s_dir, "gpwr.cache"))
        return GPWR_CAPACITY;
    if (!gp_read_bin(path, &tmp, (u32)sizeof tmp))
        return GPWR_IO;
    if (tmp.magic != GPWR_MAGIC || tmp.version != GPWR_VER)
        return GPWR_MISMATCH;
    s_cache = tmp;
    if (c)
        gp_copyb(c, &tmp, sizeof tmp);
    return GPWR_OK;
}

int gv3_gpwr_cache(GpwrCache *out)
{
    if (!out)
        return GPWR_INVALID;
    gp_copyb(out, &s_cache, sizeof s_cache);
    return GPWR_OK;
}

int gv3_gpwr_sunshine_required(void)
{
    return 0;
}

int gv3_gpwr_unrestricted_3d_claimed(void)
{
    return 0;
}
