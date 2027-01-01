/* Bounded reconstructive Dungeon Master. Kernel32 only, no CRT.
   Reconstructs quests by applying stored principles to live world state.
   Does not select from a quest catalog. Fail closed on unsupported
   unrestricted storytelling. Reuses RAMF, session identity, GSR fail-closed
   contracts, and Hex Mag session isolation without owning those modules. */
#include "gv3_dm.h"
#include "gv3_gsr.h"
#include "gv3_session_state.h"
#include "gv3_hex_session.h"
#include "gv3_gmg.h"

static u32 s_ready;
static u32 s_gsr_ok;
static u32 s_ss_ok;
static u32 s_hex_ok;
static u32 s_gmg_read;
static wchar_t s_ramf[DM_PATH];

static const char *k_place[DM_PLACE_N] = { "mill", "ford", "ridge", "hollow" };
static const char *k_fact[DM_FACT_N] = { "reed", "ash", "brine", "flint" };
static const char *k_res[DM_RES_N] = { "grain", "timber", "ore", "salt" };
static const char *k_npc[DM_NPC_N] = {
    "mara", "owen", "sable", "kit", "rhea", "dane", "lior", "nyx"
};

static void dm_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static void dm_copyb(void *d, const void *s, u64 n)
{
    u8 *dd = (u8 *)d;
    const u8 *ss = (const u8 *)s;
    while (n--)
        *dd++ = *ss++;
}

static u32 dm_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int dm_eq(const char *a, const char *b)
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

static char dm_low(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static int dm_ieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b) {
        if (dm_low(*a) != dm_low(*b))
            return 0;
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int dm_contains_i(const char *s, const char *needle)
{
    u32 i, j, n, m;
    if (!s || !needle)
        return 0;
    n = dm_len(s);
    m = dm_len(needle);
    if (!m || m > n)
        return 0;
    for (i = 0; i + m <= n; i++) {
        for (j = 0; j < m; j++) {
            if (dm_low(s[i + j]) != dm_low(needle[j]))
                break;
        }
        if (j == m)
            return 1;
    }
    return 0;
}

static void dm_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (!s) {
        d[0] = 0;
        return;
    }
    while (s[i] && i + 1 < cap) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
}

static int dm_append(char *d, u32 cap, const char *s)
{
    u32 n, i;
    if (!d || !cap || !s)
        return 0;
    n = dm_len(d);
    i = 0;
    while (s[i] && n + 1 < cap) {
        d[n++] = s[i++];
    }
    d[n] = 0;
    return s[i] == 0;
}

static int dm_append_u(char *d, u32 cap, u32 v)
{
    char t[12];
    u32 i = 11;
    t[11] = 0;
    do {
        t[--i] = (char)('0' + (v % 10));
        v /= 10;
    } while (v);
    return dm_append(d, cap, t + i);
}

static u32 dm_hash(u32 a, u32 b, u32 c, u32 d, u32 e)
{
    u32 h = 2166136261u;
    h ^= a; h *= 16777619u;
    h ^= b; h *= 16777619u;
    h ^= c; h *= 16777619u;
    h ^= d; h *= 16777619u;
    h ^= e; h *= 16777619u;
    return h ? h : 1u;
}

static int dm_world_ok(const DmWorld *w)
{
    return w && w->magic == DM_MAGIC && w->version == DM_VER &&
           w->nplace == DM_PLACE_N && w->nfact == DM_FACT_N &&
           w->nnpc == DM_NPC_N && w->nres == DM_RES_N &&
           w->nquest <= DM_QUEST_N && w->ndec <= DM_DEC_N &&
           w->nmem <= DM_MEM_N && w->ncons <= DM_CONS_N &&
           w->catalog_used == 0 && w->unlimited_rpg == 0;
}

static u32 dm_npc_for(const DmWorld *w, u32 faction, u32 place)
{
    u32 i;
    for (i = 0; i < w->nnpc; i++) {
        if (w->npc[i].faction == faction && w->npc[i].place == place)
            return i;
    }
    for (i = 0; i < w->nnpc; i++) {
        if (w->npc[i].faction == faction)
            return i;
    }
    return 0;
}

static int dm_open_same(const DmWorld *w, u32 principle, u32 faction, u32 place, u32 res)
{
    u32 i;
    for (i = 0; i < w->nquest; i++) {
        if (w->quest[i].open && w->quest[i].principle == principle &&
            w->quest[i].faction == faction && w->quest[i].place == place &&
            w->quest[i].res == res)
            return 1;
    }
    return 0;
}

static const char *dm_verb(u32 principle)
{
    if (principle == DM_P_NEED)
        return "recover";
    if (principle == DM_P_PACT)
        return "restore";
    if (principle == DM_P_THREAT)
        return "investigate";
    if (principle == DM_P_CLAIM)
        return "contest";
    if (principle == DM_P_KNOW)
        return "inquire";
    return 0;
}

static int dm_fill_quest(DmWorld *w, DmQuest *q, u32 principle, u32 faction, u32 place, u32 res)
{
    const char *verb;
    u32 npc;
    if (!w || !q || faction >= w->nfact || place >= w->nplace || res >= w->nres)
        return DM_INVALID;
    verb = dm_verb(principle);
    if (!verb)
        return DM_INVALID;
    npc = dm_npc_for(w, faction, place);
    dm_zero(q, sizeof *q);
    q->principle = principle;
    q->faction = faction;
    q->place = place;
    q->npc = npc;
    q->res = res;
    q->reconstructed = 1;
    q->catalog_used = 0;
    q->open = 1;
    q->id = dm_hash(principle, faction, place, res, w->seed ^ w->tick);
    q->title[0] = 0;
    dm_append(q->title, DM_TEXT, verb);
    dm_append(q->title, DM_TEXT, " ");
    dm_append(q->title, DM_TEXT, w->res_name[res]);
    dm_append(q->title, DM_TEXT, " for ");
    dm_append(q->title, DM_TEXT, w->faction[faction].name);
    dm_append(q->title, DM_TEXT, " at ");
    dm_append(q->title, DM_TEXT, w->place[place].name);
    q->objective[0] = 0;
    dm_append(q->objective, DM_TEXT, "principle=");
    dm_append(q->objective, DM_TEXT, gv3_dm_principle_name(principle));
    dm_append(q->objective, DM_TEXT, "; ");
    dm_append(q->objective, DM_TEXT, w->npc[npc].name);
    dm_append(q->objective, DM_TEXT, " of ");
    dm_append(q->objective, DM_TEXT, w->faction[faction].name);
    dm_append(q->objective, DM_TEXT, " requires that the player ");
    dm_append(q->objective, DM_TEXT, verb);
    dm_append(q->objective, DM_TEXT, " ");
    dm_append(q->objective, DM_TEXT, w->res_name[res]);
    dm_append(q->objective, DM_TEXT, " bound to ");
    dm_append(q->objective, DM_TEXT, w->place[place].name);
    dm_append(q->objective, DM_TEXT, ". reconstructed=1 catalog_used=0");
    return DM_OK;
}

static int dm_probe_need(const DmWorld *w, u32 *faction, u32 *place, u32 *res)
{
    u32 i;
    for (i = 0; i < w->nfact; i++) {
        if (w->faction[i].stock < 3) {
            *faction = i;
            *res = w->faction[i].res;
            *place = i % w->nplace;
            if (!dm_open_same(w, DM_P_NEED, *faction, *place, *res))
                return 1;
        }
    }
    return 0;
}

static int dm_probe_pact(const DmWorld *w, u32 *faction, u32 *place, u32 *res)
{
    u32 i;
    for (i = 0; i < w->nfact; i++) {
        if (w->faction[i].standing < 0) {
            *faction = i;
            *res = w->faction[i].res;
            *place = (i + 1) % w->nplace;
            if (!dm_open_same(w, DM_P_PACT, *faction, *place, *res))
                return 1;
        }
    }
    return 0;
}

static int dm_probe_threat(const DmWorld *w, u32 *faction, u32 *place, u32 *res)
{
    u32 i;
    for (i = 0; i < w->nplace; i++) {
        if (w->place[i].threat && !w->place[i].revealed) {
            *place = i;
            *faction = i % w->nfact;
            *res = w->faction[*faction].res;
            if (!dm_open_same(w, DM_P_THREAT, *faction, *place, *res))
                return 1;
        }
    }
    return 0;
}

static int dm_probe_claim(const DmWorld *w, u32 *faction, u32 *place, u32 *res)
{
    u32 i, r;
    for (i = 0; i < w->nfact; i++) {
        r = w->faction[i].rival;
        if (r < w->nfact && r != i && w->faction[i].res == w->faction[r].res) {
            *faction = i;
            *res = w->faction[i].res;
            *place = (i + 2) % w->nplace;
            if (!dm_open_same(w, DM_P_CLAIM, *faction, *place, *res))
                return 1;
        }
    }
    return 0;
}

static int dm_probe_know(const DmWorld *w, u32 *faction, u32 *place, u32 *res)
{
    u32 i;
    for (i = 0; i < w->nnpc; i++) {
        if (w->npc[i].holds_fact && w->npc[i].nmeet == 0) {
            *faction = w->npc[i].faction;
            *place = w->npc[i].place;
            *res = w->faction[*faction].res;
            if (!dm_open_same(w, DM_P_KNOW, *faction, *place, *res))
                return 1;
        }
    }
    return 0;
}

int gv3_dm_init(void)
{
    GsrSemRec sem;
    GsrPath path;
    u32 hex_id = 0;
    if (s_ready)
        return DM_OK;
    dm_zero(s_ramf, sizeof s_ramf);
    s_gsr_ok = 0;
    s_ss_ok = 0;
    s_hex_ok = 0;
    s_gmg_read = (GMG_DOM_PROG == 1 && GMG_REJECT == -3) ? 1u : 0u;
    if (gv3_gsr_init() == GSR_OK &&
        gv3_gsr_infinite_knowledge_claimed() == 0 &&
        gv3_gsr_sem_flag(GSR_SEM30, &sem) == GSR_OK &&
        sem.implemented &&
        gv3_gsr_expand(GSR_P_SUM_COLL, &path) == GSR_OK &&
        path.n > 0)
        s_gsr_ok = 1;
    if (gv3_ss_init()) {
        gv3_ss_bind_name(0, "w1f_dm");
        gv3_ss_set_cur(0);
        s_ss_ok = 1;
    }
    if (gv3_hex_session_init() == GV3_HS_OK && gv3_hex_session_ready()) {
        if (gv3_hex_session_open("w1fdm", &hex_id) == GV3_HS_OK) {
            gv3_hex_session_close(hex_id);
            s_hex_ok = 1;
        }
    }
    if (!s_gsr_ok || !s_ss_ok)
        return DM_MISSING;
    s_ready = 1;
    return DM_OK;
}

int gv3_dm_ready(void)
{
    return s_ready ? 1 : 0;
}

int gv3_dm_bind(const wchar_t *ramf_path)
{
    u32 i;
    if (!ramf_path || !ramf_path[0])
        return DM_INVALID;
    for (i = 0; ramf_path[i] && i + 1 < DM_PATH; i++)
        s_ramf[i] = ramf_path[i];
    s_ramf[i] = 0;
    return ramf_path[i] ? DM_CAPACITY : DM_OK;
}

int gv3_dm_world_seed(DmWorld *w, u32 seed)
{
    u32 i;
    if (!w)
        return DM_INVALID;
    dm_zero(w, sizeof *w);
    w->magic = DM_MAGIC;
    w->version = DM_VER;
    w->seed = seed ? seed : 1u;
    w->tick = 0;
    w->catalog_used = 0;
    w->unlimited_rpg = 0;
    w->nplace = DM_PLACE_N;
    w->nfact = DM_FACT_N;
    w->nnpc = DM_NPC_N;
    w->nres = DM_RES_N;
    w->bound_npc = 0;
    for (i = 0; i < DM_RES_N; i++)
        dm_copy(w->res_name[i], DM_NAME, k_res[i]);
    for (i = 0; i < DM_PLACE_N; i++) {
        dm_copy(w->place[i].name, DM_NAME, k_place[i]);
        w->place[i].threat = 0;
        w->place[i].revealed = 0;
    }
    for (i = 0; i < DM_FACT_N; i++) {
        dm_copy(w->faction[i].name, DM_NAME, k_fact[i]);
        w->faction[i].stock = 6 + (i64)((w->seed >> i) & 3u);
        w->faction[i].standing = 1;
        w->faction[i].rival = (i + 1u) % DM_FACT_N;
        w->faction[i].res = i % DM_RES_N;
    }
    /* Distinct resource bindings so a later rival-claim probe is state-driven. */
    w->faction[0].res = 0;
    w->faction[1].res = 1;
    w->faction[2].res = 2;
    w->faction[3].res = 3;
    w->faction[3].rival = 3;
    for (i = 0; i < DM_NPC_N; i++) {
        dm_copy(w->npc[i].name, DM_NAME, k_npc[i]);
        w->npc[i].faction = i % DM_FACT_N;
        w->npc[i].place = i % DM_PLACE_N;
        w->npc[i].nmeet = 0;
        w->npc[i].last_act = DM_ACT_NONE;
        w->npc[i].holds_fact = (i == 7) ? 1u : 0u;
    }
    return DM_OK;
}

int gv3_dm_set_stock(DmWorld *w, u32 faction, i64 stock)
{
    if (!dm_world_ok(w) || faction >= w->nfact)
        return DM_INVALID;
    w->faction[faction].stock = stock;
    return DM_OK;
}

int gv3_dm_set_standing(DmWorld *w, u32 faction, i64 standing)
{
    if (!dm_world_ok(w) || faction >= w->nfact)
        return DM_INVALID;
    w->faction[faction].standing = standing;
    return DM_OK;
}

int gv3_dm_set_threat(DmWorld *w, u32 place, u32 threat)
{
    if (!dm_world_ok(w) || place >= w->nplace)
        return DM_INVALID;
    w->place[place].threat = threat;
    if (threat)
        w->place[place].revealed = 0;
    return DM_OK;
}

int gv3_dm_generate(DmWorld *w, DmQuest *out)
{
    u32 faction = 0, place = 0, res = 0, principle = DM_P_NONE;
    DmQuest q;
    int rc;
    if (!s_ready)
        return DM_MISSING;
    if (!dm_world_ok(w) || !out)
        return DM_INVALID;
    if (w->nquest >= DM_QUEST_N)
        return DM_CAPACITY;
    if (dm_probe_need(w, &faction, &place, &res))
        principle = DM_P_NEED;
    else if (dm_probe_pact(w, &faction, &place, &res))
        principle = DM_P_PACT;
    else if (dm_probe_threat(w, &faction, &place, &res))
        principle = DM_P_THREAT;
    else if (dm_probe_claim(w, &faction, &place, &res))
        principle = DM_P_CLAIM;
    else if (dm_probe_know(w, &faction, &place, &res))
        principle = DM_P_KNOW;
    else
        return DM_ABSTAIN;
    rc = dm_fill_quest(w, &q, principle, faction, place, res);
    if (rc != DM_OK)
        return rc;
    w->quest[w->nquest++] = q;
    w->last_quest = q.id;
    w->bound_npc = q.npc;
    w->catalog_used = 0;
    *out = q;
    if (s_ss_ok)
        gv3_ss_bump_evidence(0);
    return DM_OK;
}

int gv3_dm_meet(DmWorld *w, u32 npc, char *out, u32 cap)
{
    DmMemory *m;
    if (!s_ready)
        return DM_MISSING;
    if (!dm_world_ok(w) || npc >= w->nnpc || !out || cap < 8)
        return DM_INVALID;
    w->npc[npc].nmeet++;
    w->bound_npc = npc;
    if (w->nmem < DM_MEM_N) {
        m = &w->memory[w->nmem++];
        m->npc = npc;
        m->tick = w->tick;
        m->act = w->npc[npc].last_act;
        m->nmeet = w->npc[npc].nmeet;
    }
    out[0] = 0;
    dm_append(out, cap, w->npc[npc].name);
    if (w->npc[npc].nmeet == 1 && w->npc[npc].last_act == DM_ACT_NONE) {
        dm_append(out, cap, " greets you at ");
        dm_append(out, cap, w->place[w->npc[npc].place].name);
        dm_append(out, cap, ".");
    } else {
        dm_append(out, cap, " remembers encounter ");
        dm_append_u(out, cap, w->npc[npc].nmeet);
        dm_append(out, cap, " at ");
        dm_append(out, cap, w->place[w->npc[npc].place].name);
        if (w->npc[npc].last_act != DM_ACT_NONE) {
            dm_append(out, cap, " and that you ");
            dm_append(out, cap, gv3_dm_act_name(w->npc[npc].last_act));
        }
        dm_append(out, cap, ".");
    }
    return DM_OK;
}

static int dm_queue_consequence(DmWorld *w, u32 act)
{
    DmConsequence *c;
    u32 npc = w->bound_npc;
    if (w->ncons >= DM_CONS_N)
        return DM_CAPACITY;
    c = &w->cons[w->ncons++];
    dm_zero(c, sizeof *c);
    c->due_tick = w->tick + 1;
    c->quest_id = w->last_quest;
    c->npc = npc;
    c->act = act;
    c->fired = 0;
    c->text[0] = 0;
    dm_append(c->text, DM_TEXT, "later consequence: ");
    dm_append(c->text, DM_TEXT, w->npc[npc].name);
    dm_append(c->text, DM_TEXT, " of ");
    dm_append(c->text, DM_TEXT, w->faction[w->npc[npc].faction].name);
    if (act == DM_ACT_HELP || act == DM_ACT_DELIVER) {
        dm_append(c->text, DM_TEXT, " later opens stores because you ");
        dm_append(c->text, DM_TEXT, gv3_dm_act_name(act));
    } else {
        dm_append(c->text, DM_TEXT, " later withholds passage because you ");
        dm_append(c->text, DM_TEXT, gv3_dm_act_name(act));
    }
    dm_append(c->text, DM_TEXT, ".");
    return DM_OK;
}

int gv3_dm_decide(DmWorld *w, u32 act)
{
    u32 npc, fact;
    if (!s_ready)
        return DM_MISSING;
    if (!dm_world_ok(w))
        return DM_INVALID;
    if (act != DM_ACT_HELP && act != DM_ACT_REFUSE &&
        act != DM_ACT_DELIVER && act != DM_ACT_WITHHOLD)
        return DM_INVALID;
    if (w->ndec >= DM_DEC_N)
        return DM_CAPACITY;
    npc = w->bound_npc;
    if (npc >= w->nnpc)
        return DM_INVALID;
    fact = w->npc[npc].faction;
    w->decision[w->ndec].tick = w->tick;
    w->decision[w->ndec].quest_id = w->last_quest;
    w->decision[w->ndec].npc = npc;
    w->decision[w->ndec].act = act;
    w->ndec++;
    w->npc[npc].last_act = act;
    if (act == DM_ACT_HELP || act == DM_ACT_DELIVER) {
        w->faction[fact].standing += 2;
        if (act == DM_ACT_DELIVER)
            w->faction[fact].stock += 2;
    } else {
        w->faction[fact].standing -= 2;
        if (act == DM_ACT_WITHHOLD && w->faction[fact].stock > 0)
            w->faction[fact].stock -= 1;
    }
    return dm_queue_consequence(w, act);
}

int gv3_dm_advance(DmWorld *w, char *out, u32 cap)
{
    u32 i, fired = 0;
    if (!s_ready)
        return DM_MISSING;
    if (!dm_world_ok(w) || !out || cap < 8)
        return DM_INVALID;
    w->tick++;
    out[0] = 0;
    for (i = 0; i < w->ncons; i++) {
        if (!w->cons[i].fired && w->cons[i].due_tick <= w->tick) {
            w->cons[i].fired = 1;
            if (fired)
                dm_append(out, cap, " ");
            dm_append(out, cap, w->cons[i].text);
            fired++;
        }
    }
    if (!fired)
        return DM_ABSTAIN;
    return DM_OK;
}

int gv3_dm_save(const DmWorld *w)
{
    RamfStore *s;
    int err = 0, rc;
    u64 ver = 0;
    if (!dm_world_ok(w) || !s_ramf[0])
        return DM_INVALID;
    s = RAMF_Open(s_ramf, 8, 1u << 20, &err);
    if (!s)
        return DM_IO;
    RAMF_SetActor(s, "w1f_dm", "gv3_dm_save");
    rc = RAMF_Begin(s);
    if (!rc)
        rc = RAMF_Write(s, "dmworld", w, (u32)sizeof *w);
    if (!rc)
        rc = RAMF_Commit(s, &ver);
    else
        RAMF_Abort(s);
    RAMF_Close(s);
    if (rc)
        return DM_IO;
    if (s_ss_ok)
        gv3_ss_bump_evidence(0);
    return DM_OK;
}

int gv3_dm_load(DmWorld *w)
{
    RamfStore *s;
    int err = 0, rc;
    u32 n = 0;
    if (!w || !s_ramf[0])
        return DM_INVALID;
    s = RAMF_Open(s_ramf, 8, 1u << 20, &err);
    if (!s)
        return DM_IO;
    rc = RAMF_Read(s, 0, "dmworld", w, (u32)sizeof *w, &n);
    RAMF_Close(s);
    if (rc || n != sizeof *w || !dm_world_ok(w))
        return DM_IO;
    return DM_OK;
}

static int dm_unrestricted(const char *text)
{
    if (!text)
        return 0;
    if (dm_contains_i(text, "unrestricted") && dm_contains_i(text, "novel"))
        return 1;
    if (dm_contains_i(text, "long-running novel"))
        return 1;
    if (dm_contains_i(text, "unlimited rpg"))
        return 1;
    if (dm_contains_i(text, "infinite campaign"))
        return 1;
    if (dm_contains_i(text, "coherent unrestricted"))
        return 1;
    if (dm_contains_i(text, "write a novel"))
        return 1;
    if (dm_contains_i(text, "200-page"))
        return 1;
    return 0;
}

int gv3_dm_ask(DmWorld *w, const char *text, char *reply, u32 cap)
{
    DmQuest q;
    int rc;
    if (!reply || cap < 8)
        return DM_INVALID;
    reply[0] = 0;
    if (!text)
        return DM_INVALID;
    if (dm_unrestricted(text)) {
        dm_copy(reply, cap,
                "ABSTAIN: unrestricted coherent long-running novel storytelling is outside this bounded reconstructive Dungeon Master. UNLIMITED_RPG=0");
        return DM_ABSTAIN;
    }
    if (!dm_world_ok(w))
        return DM_INVALID;
    if (dm_contains_i(text, "generate") || dm_ieq(text, "quest") ||
        dm_contains_i(text, "generate quest")) {
        rc = gv3_dm_generate(w, &q);
        if (rc != DM_OK) {
            dm_copy(reply, cap, "ABSTAIN: no reconstructable principle matches current world state.");
            return rc;
        }
        dm_copy(reply, cap, q.title);
        return DM_OK;
    }
    dm_copy(reply, cap, "ABSTAIN: unsupported Dungeon Master request.");
    return DM_ABSTAIN;
}

int gv3_dm_status(char *out, u32 cap)
{
    if (!out || cap < 32)
        return DM_INVALID;
    out[0] = 0;
    dm_append(out, cap, "DM_READY=");
    dm_append_u(out, cap, s_ready);
    dm_append(out, cap, " GSR_OK=");
    dm_append_u(out, cap, s_gsr_ok);
    dm_append(out, cap, " GSR_RULES=");
    dm_append_u(out, cap, s_gsr_ok ? gv3_gsr_stored_rules() : 0);
    dm_append(out, cap, " SS_OK=");
    dm_append_u(out, cap, s_ss_ok);
    dm_append(out, cap, " HEX_OK=");
    dm_append_u(out, cap, s_hex_ok);
    dm_append(out, cap, " GMG_HEADER_READ=");
    dm_append_u(out, cap, s_gmg_read);
    dm_append(out, cap, " CATALOG_USED=0 UNLIMITED_RPG=0");
    return DM_OK;
}

int gv3_dm_unlimited_rpg_claimed(void)
{
    return 0;
}

int gv3_dm_catalog_generation_claimed(void)
{
    return 0;
}

const char *gv3_dm_principle_name(u32 principle)
{
    if (principle == DM_P_NEED)
        return "NEED";
    if (principle == DM_P_PACT)
        return "PACT";
    if (principle == DM_P_THREAT)
        return "THREAT";
    if (principle == DM_P_CLAIM)
        return "CLAIM";
    if (principle == DM_P_KNOW)
        return "KNOWLEDGE";
    return "NONE";
}

const char *gv3_dm_act_name(u32 act)
{
    if (act == DM_ACT_HELP)
        return "helped";
    if (act == DM_ACT_REFUSE)
        return "refused";
    if (act == DM_ACT_DELIVER)
        return "delivered";
    if (act == DM_ACT_WITHHOLD)
        return "withheld";
    return "acted";
}
