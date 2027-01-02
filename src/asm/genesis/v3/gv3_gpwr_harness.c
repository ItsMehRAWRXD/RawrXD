/* Isolated GPWR harness. CRT is allowed here; the core remains Kernel32. */
#include <stdio.h>
#include <string.h>
#include "gv3_gpwr.h"
#include "gv3_dm.h"

u64 SkillHash(const void *p, u64 n)
{
    const unsigned char *b = (const unsigned char *)p;
    u64 h = 0xCBF29CE484222325ull;
    if (!p && n)
        return 0;
    while (n--) {
        h ^= *b++;
        h *= 0x100000001B3ull;
    }
    return h;
}

int SkillRamfSave(GvReg *r, const wchar_t *path)
{
    (void)r;
    (void)path;
    return 0;
}

int SkillRamfLoad(GvReg *r, const wchar_t *path)
{
    (void)r;
    (void)path;
    return 0;
}

static int g_fail;
static int g_checks;

static void check(int ok, const char *name)
{
    g_checks++;
    if (ok)
        printf("PASS %s\n", name);
    else {
        g_fail++;
        printf("FAIL %s\n", name);
    }
}

int main(void)
{
    DmWorld w;
    GpwrAsset a, b;
    GpwrCache cache;
    char svg1[GPWR_SVG_MAX];
    char svg2[GPWR_SVG_MAX];
    char map[GPWR_SVG_MAX];
    char port[GPWR_SVG_MAX];
    char mesh[GPWR_MESH_MAX];
    u8 depth[GPWR_W * GPWR_H];
    u32 env = 0, npred = 0, dw = 0, dh = 0;
    u64 h1, h2, h3;
    const char *dir = "E:\\rawrxd_build_tmp\\wave1\\w1f_gpwr\\cache";

    printf("W1F GPWR HARNESS\n");
    printf("SUNSHINE_REQUIRED=%d\n", gv3_gpwr_sunshine_required());
    printf("UNRESTRICTED_3D_CLAIMED=%d\n", gv3_gpwr_unrestricted_3d_claimed());

    check(gv3_gpwr_init() == GPWR_OK, "init");
    check(gv3_gpwr_bind(dir) == GPWR_OK, "bind");
    check(gv3_dm_world_seed(&w, 29) == DM_OK, "dm_seed");
    check(gv3_gpwr_env_for_place("mill", w.seed, &env) == GPWR_OK && env == GPWR_ENV_VILLAGE, "env_mill_village");
    check(gv3_gpwr_env_for_place("ford", w.seed, &env) == GPWR_OK && env == GPWR_ENV_FORD, "env_ford");
    check(gv3_gpwr_env_for_place("ridge", w.seed, &env) == GPWR_OK && env == GPWR_ENV_CAVE, "env_ridge_cave");
    check(gv3_gpwr_env_for_place("hollow", w.seed, &env) == GPWR_OK && env == GPWR_ENV_DUNGEON, "env_hollow_dungeon");

    check(gv3_gpwr_generate(&w, 0, GPWR_VIEW_FRONT, GPWR_WX_CLEAR, 0, svg1, sizeof svg1, &a) == GPWR_OK, "gen_mill");
    check(strstr(svg1, "<svg") && strstr(svg1, "mill_wheel") && strstr(svg1, "animateTransform"), "mill_svg_animated");
    h1 = a.svg_hash;

    check(gv3_gpwr_generate(&w, 1, GPWR_VIEW_FRONT, GPWR_WX_RAIN, 0, svg2, sizeof svg2, &b) == GPWR_OK, "gen_ford_rain");
    check(strstr(svg2, "id=\"river\"") && strstr(svg2, "id=\"rain_0\""), "ford_river_rain");

    check(gv3_gpwr_generate(&w, 2, GPWR_VIEW_LEFT, GPWR_WX_FOG, 1, svg2, sizeof svg2, &b) == GPWR_OK, "gen_ridge_fog");
    check(strstr(svg2, "cave_mouth") && strstr(svg2, "id=\"fog\""), "cave_fog");

    check(gv3_gpwr_generate(&w, 3, GPWR_VIEW_FRONT, GPWR_WX_NIGHT, 0, svg2, sizeof svg2, &b) == GPWR_OK, "gen_hollow_night");
    check(strstr(svg2, "torch_l") && strstr(svg2, "id=\"moon\""), "dungeon_night_torch");

    check(gv3_gpwr_predict(&w, 0, GPWR_WX_CLEAR, 0, &npred) == GPWR_OK && npred >= 5, "predict_neighbors");
    check(gv3_gpwr_cache(&cache) == GPWR_OK && cache.nasset >= 5, "cache_filled");

    check(gv3_gpwr_save(&cache) == GPWR_OK, "cache_save");
    check(gv3_gpwr_revisit(&w, 0, GPWR_VIEW_FRONT, GPWR_WX_CLEAR, 0, svg2, sizeof svg2, &b) == GPWR_OK, "revisit_mill");
    h2 = gv3_gpwr_hash(svg2);
    check(h1 == h2 && h1 == b.svg_hash, "revisit_same_hash");

    w.place[0].threat = 3;
    check(gv3_gpwr_generate(&w, 0, GPWR_VIEW_FRONT, GPWR_WX_CLEAR, 0, svg2, sizeof svg2, &b) == GPWR_OK, "regen_after_threat");
    h3 = b.svg_hash;
    check(h3 != h1 && strstr(svg2, "id=\"damage\"") && strstr(svg2, "id=\"magic\""), "threat_changes_visual");

    w.place[1].revealed = 1;
    check(gv3_gpwr_map(&w, map, sizeof map) == GPWR_OK && strstr(map, "place_ford") && strstr(map, "unknown"),
          "map_revealed_and_unknown");
    check(gv3_gpwr_portrait(&w, 1, port, sizeof port) == GPWR_OK && strstr(port, "owen"), "portrait_owen");
    check(gv3_gpwr_depth(&w, 3, depth, sizeof depth, &dw, &dh) == GPWR_OK && dw == GPWR_W && dh == GPWR_H &&
              depth[0] != depth[GPWR_W * GPWR_H - 1],
          "depth_map");
    check(gv3_gpwr_mesh(&w, 3, mesh, sizeof mesh) == GPWR_OK && strstr(mesh, "\nf ") && strstr(mesh, "dungeon"),
          "bounded_mesh");
    check(gv3_gpwr_generate(&w, 0, GPWR_VIEW_PANO, GPWR_WX_CLEAR, 0, svg2, sizeof svg2, &b) == GPWR_OK &&
              strstr(svg2, "pano_shift") && strstr(svg2, "width=\"512\""),
          "panorama");
    check(gv3_gpwr_generate(&w, 1, GPWR_VIEW_RIGHT, GPWR_WX_CLEAR, 0, svg2, sizeof svg2, &b) == GPWR_OK, "view_right");
    check(gv3_gpwr_sunshine_required() == 0, "sunshine_optional");
    check(gv3_gpwr_unrestricted_3d_claimed() == 0, "no_unrestricted_3d_claim");
    check(gv3_gpwr_generate(0, 0, 0, 0, 0, svg1, sizeof svg1, &a) == GPWR_INVALID, "fail_closed_null_world");

    printf("CHECKS=%d\nFAILS=%d\n", g_checks, g_fail);
    printf("SUNSHINE_INTEGRATION=NOT_RUN\n");
    printf("LIVE_RPG_COMPOSITOR=NOT_RUN\n");
    printf("MIND_IDE_WIRING=NOT_RUN\n");
    printf("PROMOTE=0\nCERTIFIED=0\nRELEASE=HELD\n");
    return g_fail ? 1 : 0;
}
