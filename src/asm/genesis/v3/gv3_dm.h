/* Bounded reconstructive Dungeon Master core. Kernel32 only, no CRT.
   Quests are reconstructed from narrative principles applied to world
   state. Player decisions, later consequences, and NPC encounters persist
   through RAMF. This is not a fixed quest catalog, not unlimited RPG
   equivalence, and not unrestricted novel storytelling. Isolated PASS is
   not Mind completion. */
#ifndef GV3_DM_H
#define GV3_DM_H
#include "gv3.h"

enum {
    DM_OK = 1,
    DM_ABSTAIN = 0,
    DM_INVALID = -1,
    DM_CAPACITY = -2,
    DM_MISSING = -3,
    DM_IO = -4,
    DM_CONFLICT = -5
};

enum {
    DM_NAME = 32,
    DM_TEXT = 256,
    DM_PATH = 260,
    DM_PLACE_N = 4,
    DM_FACT_N = 4,
    DM_NPC_N = 8,
    DM_RES_N = 4,
    DM_QUEST_N = 8,
    DM_DEC_N = 16,
    DM_MEM_N = 16,
    DM_CONS_N = 16
};

enum {
    DM_P_NONE = 0,
    DM_P_NEED = 1,
    DM_P_PACT = 2,
    DM_P_THREAT = 3,
    DM_P_CLAIM = 4,
    DM_P_KNOW = 5
};

enum {
    DM_ACT_NONE = 0,
    DM_ACT_HELP = 1,
    DM_ACT_REFUSE = 2,
    DM_ACT_DELIVER = 3,
    DM_ACT_WITHHOLD = 4
};

enum {
    DM_MAGIC = 0x314D4447u,
    DM_VER = 1
};

typedef struct {
    char name[DM_NAME];
    u32 threat;
    u32 revealed;
} DmPlace;

typedef struct {
    char name[DM_NAME];
    i64 stock;
    i64 standing;
    u32 rival;
    u32 res;
} DmFaction;

typedef struct {
    char name[DM_NAME];
    u32 faction;
    u32 place;
    u32 nmeet;
    u32 last_act;
    u32 holds_fact;
} DmNpc;

typedef struct {
    u32 id;
    u32 principle;
    u32 faction;
    u32 place;
    u32 npc;
    u32 res;
    u32 reconstructed;
    u32 catalog_used;
    u32 open;
    char title[DM_TEXT];
    char objective[DM_TEXT];
} DmQuest;

typedef struct {
    u32 tick;
    u32 quest_id;
    u32 npc;
    u32 act;
} DmDecision;

typedef struct {
    u32 npc;
    u32 tick;
    u32 act;
    u32 nmeet;
} DmMemory;

typedef struct {
    u32 due_tick;
    u32 quest_id;
    u32 npc;
    u32 act;
    u32 fired;
    char text[DM_TEXT];
} DmConsequence;

#pragma pack(push, 4)
typedef struct {
    u32 magic;
    u32 version;
    u32 seed;
    u32 tick;
    u32 catalog_used;
    u32 unlimited_rpg;
    u32 nplace;
    u32 nfact;
    u32 nnpc;
    u32 nres;
    u32 nquest;
    u32 ndec;
    u32 nmem;
    u32 ncons;
    u32 bound_npc;
    u32 last_quest;
    char res_name[DM_RES_N][DM_NAME];
    DmPlace place[DM_PLACE_N];
    DmFaction faction[DM_FACT_N];
    DmNpc npc[DM_NPC_N];
    DmQuest quest[DM_QUEST_N];
    DmDecision decision[DM_DEC_N];
    DmMemory memory[DM_MEM_N];
    DmConsequence cons[DM_CONS_N];
} DmWorld;
#pragma pack(pop)

int gv3_dm_init(void);
int gv3_dm_ready(void);
int gv3_dm_bind(const wchar_t *ramf_path);
int gv3_dm_world_seed(DmWorld *w, u32 seed);
int gv3_dm_set_stock(DmWorld *w, u32 faction, i64 stock);
int gv3_dm_set_standing(DmWorld *w, u32 faction, i64 standing);
int gv3_dm_set_threat(DmWorld *w, u32 place, u32 threat);
int gv3_dm_generate(DmWorld *w, DmQuest *out);
int gv3_dm_meet(DmWorld *w, u32 npc, char *out, u32 cap);
int gv3_dm_decide(DmWorld *w, u32 act);
int gv3_dm_advance(DmWorld *w, char *out, u32 cap);
int gv3_dm_save(const DmWorld *w);
int gv3_dm_load(DmWorld *w);
int gv3_dm_ask(DmWorld *w, const char *text, char *reply, u32 cap);
int gv3_dm_status(char *out, u32 cap);
int gv3_dm_unlimited_rpg_claimed(void);
int gv3_dm_catalog_generation_claimed(void);
const char *gv3_dm_principle_name(u32 principle);
const char *gv3_dm_act_name(u32 act);

#endif
