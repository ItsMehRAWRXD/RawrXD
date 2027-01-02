/* Isolated Kernel32 Dungeon Master acceptance harness. No CRT. */
#include "gv3_dm.h"

static HANDLE g_out;
static HANDLE g_rep;
static u32 g_fail;
static u32 g_pass;

static u32 h_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static void h_write(HANDLE h, const char *s)
{
    DWORD w;
    if (!h || h == INVALID_HANDLE_VALUE || !s)
        return;
    WriteFile(h, s, h_len(s), &w, 0);
}

static void h_puts(const char *s)
{
    h_write(g_out, s);
    h_write(g_rep, s);
}

static void h_putn(i64 v)
{
    char t[24];
    u32 i = 24;
    u64 x;
    DWORD w;
    if (v < 0) {
        h_puts("-");
        x = (u64)(-v);
    } else
        x = (u64)v;
    if (!x) {
        h_puts("0");
        return;
    }
    while (x) {
        t[--i] = (char)('0' + (x % 10));
        x /= 10;
    }
    if (g_out)
        WriteFile(g_out, t + i, 24 - i, &w, 0);
    if (g_rep && g_rep != INVALID_HANDLE_VALUE)
        WriteFile(g_rep, t + i, 24 - i, &w, 0);
}

static int h_eq(const char *a, const char *b)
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

static int h_contains(const char *s, const char *n)
{
    u32 i, j, ns, nn;
    if (!s || !n)
        return 0;
    ns = h_len(s);
    nn = h_len(n);
    if (!nn || nn > ns)
        return 0;
    for (i = 0; i + nn <= ns; i++) {
        for (j = 0; j < nn; j++) {
            if (s[i + j] != n[j])
                break;
        }
        if (j == nn)
            return 1;
    }
    return 0;
}

static void h_check(const char *name, int ok)
{
    h_puts(ok ? "PASS " : "FAIL ");
    h_puts(name);
    h_puts("\r\n");
    if (ok)
        g_pass++;
    else
        g_fail++;
}

static void h_wipe(DmWorld *w)
{
    u8 *p = (u8 *)w;
    u32 n = (u32)sizeof *w;
    while (n--)
        *p++ = 0;
}

void w1f_dm_start(void)
{
    DmWorld world;
    DmWorld loaded;
    DmQuest q1, q2, q3;
    char buf[DM_TEXT];
    char cons[DM_TEXT];
    char mem[DM_TEXT];
    char status[DM_TEXT];
    char reply[DM_TEXT];
    int rc;
    u32 npc;

    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    g_rep = CreateFileW(L"E:\\rawrxd_build_tmp\\wave1\\w1f_dm\\harness_out.txt",
                        GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    g_fail = 0;
    g_pass = 0;

    h_puts("W1F_DM_HARNESS begin\r\n");

    rc = gv3_dm_init();
    h_check("init", rc == DM_OK && gv3_dm_ready());
    h_check("unlimited_rpg_claimed_0", gv3_dm_unlimited_rpg_claimed() == 0);
    h_check("catalog_generation_claimed_0", gv3_dm_catalog_generation_claimed() == 0);
    rc = gv3_dm_status(status, DM_TEXT);
    h_puts("STATUS ");
    h_puts(status);
    h_puts("\r\n");
    h_check("status_ok", rc == DM_OK && h_contains(status, "UNLIMITED_RPG=0") &&
            h_contains(status, "CATALOG_USED=0") && h_contains(status, "GSR_OK=1"));

    rc = gv3_dm_bind(L"E:\\rawrxd_build_tmp\\wave1\\w1f_dm\\dm.ramf");
    h_check("bind_ramf", rc == DM_OK);

    rc = gv3_dm_world_seed(&world, 11);
    h_check("world_seed", rc == DM_OK && world.catalog_used == 0 && world.unlimited_rpg == 0);

    /* World A: faction 0 stock below need threshold, standing intact. */
    gv3_dm_set_stock(&world, 0, 1);
    gv3_dm_set_standing(&world, 0, 2);
    gv3_dm_set_standing(&world, 1, 2);
    gv3_dm_set_standing(&world, 2, 2);
    gv3_dm_set_standing(&world, 3, 2);
    gv3_dm_set_threat(&world, 0, 0);
    gv3_dm_set_threat(&world, 1, 0);
    gv3_dm_set_threat(&world, 2, 0);
    gv3_dm_set_threat(&world, 3, 0);
    rc = gv3_dm_generate(&world, &q1);
    h_puts("QUEST1 principle=");
    h_puts(gv3_dm_principle_name(q1.principle));
    h_puts(" title=");
    h_puts(q1.title);
    h_puts("\r\n");
    h_puts("QUEST1 objective=");
    h_puts(q1.objective);
    h_puts("\r\n");
    h_check("quest1_generated", rc == DM_OK && q1.reconstructed == 1 && q1.catalog_used == 0);
    h_check("quest1_from_need", q1.principle == DM_P_NEED);
    h_check("quest1_not_catalog", h_contains(q1.objective, "reconstructed=1") &&
            h_contains(q1.objective, "catalog_used=0") && h_contains(q1.title, "recover"));

    /* World A mutated: need satisfied, pact broken. Next quest must change. */
    gv3_dm_set_stock(&world, 0, 12);
    gv3_dm_set_stock(&world, 1, 12);
    gv3_dm_set_stock(&world, 2, 12);
    gv3_dm_set_stock(&world, 3, 12);
    gv3_dm_set_standing(&world, 0, -3);
    rc = gv3_dm_generate(&world, &q2);
    h_puts("QUEST2 principle=");
    h_puts(gv3_dm_principle_name(q2.principle));
    h_puts(" title=");
    h_puts(q2.title);
    h_puts("\r\n");
    h_puts("QUEST2 objective=");
    h_puts(q2.objective);
    h_puts("\r\n");
    h_check("quest2_generated", rc == DM_OK && q2.reconstructed == 1 && q2.catalog_used == 0);
    h_check("quest2_from_pact", q2.principle == DM_P_PACT);
    h_check("quests_distinct_principle", q1.principle != q2.principle);
    h_check("quests_distinct_title", !h_eq(q1.title, q2.title));
    h_check("quests_distinct_id", q1.id != q2.id);
    h_check("quest2_restore_verb", h_contains(q2.title, "restore"));

    /* Third state: threat principle, still reconstructed from world facts. */
    gv3_dm_set_standing(&world, 0, 2);
    gv3_dm_set_threat(&world, 2, 3);
    rc = gv3_dm_generate(&world, &q3);
    h_puts("QUEST3 principle=");
    h_puts(gv3_dm_principle_name(q3.principle));
    h_puts(" title=");
    h_puts(q3.title);
    h_puts("\r\n");
    h_check("quest3_from_threat", rc == DM_OK && q3.principle == DM_P_THREAT &&
            !h_eq(q3.title, q1.title) && !h_eq(q3.title, q2.title));

    npc = 0;
    rc = gv3_dm_meet(&world, npc, buf, DM_TEXT);
    h_puts("MEET1 ");
    h_puts(buf);
    h_puts("\r\n");
    h_check("first_meet", rc == DM_OK && world.npc[npc].nmeet == 1);

    rc = gv3_dm_decide(&world, DM_ACT_REFUSE);
    h_check("persist_decision", rc == DM_OK && world.ndec == 1 &&
            world.npc[npc].last_act == DM_ACT_REFUSE);

    rc = gv3_dm_save(&world);
    h_check("save_ramf", rc == DM_OK);

    h_wipe(&world);
    h_wipe(&loaded);
    rc = gv3_dm_load(&loaded);
    h_check("reload_ramf", rc == DM_OK && loaded.ndec == 1 &&
            loaded.npc[npc].last_act == DM_ACT_REFUSE && loaded.npc[npc].nmeet == 1);

    rc = gv3_dm_advance(&loaded, cons, DM_TEXT);
    h_puts("CONSEQUENCE ");
    h_puts(cons);
    h_puts("\r\n");
    h_check("later_consequence_after_reload", rc == DM_OK &&
            h_contains(cons, "later consequence") && h_contains(cons, "refused"));

    rc = gv3_dm_meet(&loaded, npc, mem, DM_TEXT);
    h_puts("MEET2 ");
    h_puts(mem);
    h_puts("\r\n");
    h_check("npc_memory_after_reload", rc == DM_OK && loaded.npc[npc].nmeet == 2 &&
            h_contains(mem, "remembers") && h_contains(mem, "refused"));

    rc = gv3_dm_ask(&loaded,
                    "write a coherent unrestricted long-running novel about anything",
                    reply, DM_TEXT);
    h_puts("ABSTAIN_REPLY ");
    h_puts(reply);
    h_puts("\r\n");
    h_check("abstain_unrestricted_novel", rc == DM_ABSTAIN && h_contains(reply, "ABSTAIN") &&
            h_contains(reply, "UNLIMITED_RPG=0"));

    rc = gv3_dm_ask(&loaded, "generate an unlimited RPG campaign of infinite length",
                    reply, DM_TEXT);
    h_check("abstain_unlimited_rpg", rc == DM_ABSTAIN);

    h_puts("PASS_COUNT=");
    h_putn((i64)g_pass);
    h_puts(" FAIL_COUNT=");
    h_putn((i64)g_fail);
    h_puts("\r\n");
    h_puts(g_fail ? "W1F_DM_HARNESS FAIL\r\n" : "W1F_DM_HARNESS PASS\r\n");

    if (g_rep && g_rep != INVALID_HANDLE_VALUE)
        CloseHandle(g_rep);
    ExitProcess(g_fail ? 1 : 0);
}
