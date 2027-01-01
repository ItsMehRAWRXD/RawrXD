/* G18 typed bounded mechanism IR. Kernel32 only. No CRT. */
#ifndef GV3_MECHANISM_IR_H
#define GV3_MECHANISM_IR_H
#include "gv3.h"

#ifndef GV3_U16_DEFINED
#define GV3_U16_DEFINED
typedef unsigned short u16;
#endif

#define MECH_MAGIC 0x47313831u
#define MECH_VER 1u
#define MECH_MAX_INS 48u
#define MECH_MAX_REG 12u
#define MECH_MAX_IN 4u
#define MECH_MAX_SKILL 8u
#define MECH_NAME 32u
#define MECH_MAX_FUEL 4096u
#define MECH_DEF_FUEL 512u
#define MECH_INS_BYTES 24u
#define MECH_MAX_OBS 16u
#define MECH_MAX_BLOB 4096u

enum { MT_NONE = 0, MT_I64 = 1, MT_BOOL = 2 };

enum {
    MO_NOP = 1,
    MO_LDI = 2,
    MO_IN = 3,
    MO_MOV = 4,
    MO_ADD = 5,
    MO_SUB = 6,
    MO_MUL = 7,
    MO_DIV = 8,
    MO_EQ = 9,
    MO_NE = 10,
    MO_LT = 11,
    MO_LE = 12,
    MO_GT = 13,
    MO_GE = 14,
    MO_AND = 15,
    MO_OR = 16,
    MO_NOT = 17,
    MO_JMP = 18,
    MO_JZ = 19,
    MO_JNZ = 20,
    MO_CALL = 21,
    MO_RET = 22
};

enum {
    MS_OK = 0,
    MS_BAD_OP = 1,
    MS_TYPE = 2,
    MS_UNINIT = 3,
    MS_BOUNDS = 4,
    MS_DIV0 = 5,
    MS_OVERFLOW = 6,
    MS_FUEL = 7,
    MS_SKILL = 8,
    MS_NORET = 9,
    MS_INVALID = 10,
    MS_ARGS = 11,
    MS_PERSIST = 12
};

typedef struct {
    u8 op, a, b, c;
    u8 skill, nargs;
    u8 arg0, arg1, arg2, arg3;
    u16 tgt;
    u16 reserved;
    i64 imm;
} Gv3MechIns;

typedef struct {
    u32 magic, ver;
    u32 nins, nreg, ninputs, nskills, fuel;
    char name[MECH_NAME];
    char skill[MECH_MAX_SKILL][MECH_NAME];
    u32 skill_arity[MECH_MAX_SKILL];
    Gv3MechIns ins[MECH_MAX_INS];
} Gv3Mech;

int gv3_mechanism_validate(const Gv3Mech *m, char *why, u32 wcap);
int gv3_mechanism_bind_skills(Gv3Mech *m, char *why, u32 wcap);
int gv3_mechanism_exec(const Gv3Mech *m, const i64 *in, u32 nin, i64 *out, u32 *status, char *why, u32 wcap);
int gv3_mechanism_pack(const Gv3Mech *m, u8 *blob, u32 cap, u32 *n);
int gv3_mechanism_unpack(const u8 *blob, u32 n, Gv3Mech *m, char *why, u32 wcap);
int gv3_mechanism_save(const wchar_t *root, const Gv3Mech *m, char *why, u32 wcap);
int gv3_mechanism_load(const wchar_t *root, const char *name, Gv3Mech *m, char *why, u32 wcap);
int gv3_mechanism_check(const wchar_t *root, char *report, u32 cap, char *why, u32 wcap);
int gv3_mechanism_obs(const wchar_t *root, const char *spec, char *report, u32 cap, char *why, u32 wcap);
int gv3_mechanism_run_named(const wchar_t *root, const char *name, i64 x, char *report, u32 cap, char *why, u32 wcap);
int gv3_mechanism_cmd(const wchar_t *root, const char *args, char *report, u32 cap, char *why, u32 wcap);
const char *gv3_mechanism_status_name(u32 status);

#endif
