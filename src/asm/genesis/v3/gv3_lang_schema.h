/* Language-definition schema for the Genesis universal generator.
   Kernel32 only, no CRT. Adding a language means filling this record:
   grammar style, types, operators, and semantics. The intelligence engine
   does not switch on language names. Isolated PASS is not Mind completion. */
#ifndef GV3_LANG_SCHEMA_H
#define GV3_LANG_SCHEMA_H
#include "gv3_aixd_ir.h"

#define UL_TOK 48
#define UL_NAME 48
#define UL_PROD 192
#define UL_ALIAS 8
#define UL_LANG_MAX 128
#define UL_OP_N 16
#define UL_KEY_MAX 96
#define UL_SRC_SCAN 1048576

enum {
    UL_BLOCK_BRACE = 0,
    UL_BLOCK_END = 1
};

enum {
    UL_PARAM_NAME_TYPE = 0,
    UL_PARAM_TYPE_NAME = 1,
    UL_PARAM_NAME = 2
};

enum {
    UL_RET_NONE = 0,
    UL_RET_AFTER = 1,
    UL_RET_BEFORE = 2
};

enum {
    UL_ARR_SLICE = 0,
    UL_ARR_SUFFIX = 1,
    UL_ARR_PLAIN = 2
};

enum {
    UL_LEN_CALL = 0,
    UL_LEN_HASH = 1,
    UL_LEN_FIELD = 2
};

enum {
    UL_FN_CSTYLE = 0,
    UL_FN_END = 1,
    UL_FN_PS = 2
};

typedef struct {
    char name[UL_NAME];
    char alias[UL_ALIAS][UL_NAME];
    u32 nalias;

    char ty_i64[UL_TOK];
    char ty_u32[UL_TOK];
    char ty_f64[UL_TOK];
    char ty_bool[UL_TOK];
    char ty_void[UL_TOK];
    char ty_array[UL_TOK];

    char op[UL_OP_N][UL_TOK];
    char op_div_f64[UL_TOK];

    char kw_fn[UL_TOK];
    char kw_if[UL_TOK];
    char kw_else[UL_TOK];
    char kw_while[UL_TOK];
    char kw_do[UL_TOK];
    char kw_then[UL_TOK];
    char kw_return[UL_TOK];
    char kw_decl[UL_TOK];
    char kw_true[UL_TOK];
    char kw_false[UL_TOK];
    char kw_param[UL_TOK];
    char kw_and_word[UL_TOK];
    char kw_or_word[UL_TOK];
    char kw_not_word[UL_TOK];

    char ident_prefix[UL_TOK];
    char stmt_end[UL_TOK];
    char len_field[UL_TOK];
    char comment[UL_TOK];
    char file_ext[UL_TOK];
    char toolchain[UL_TOK];
    char module_head[UL_PROD];

    u32 block;
    u32 param_form;
    u32 ret_form;
    u32 arr_form;
    u32 len_form;
    u32 fn_form;
    u32 index_base;
    u32 cond_paren;
    u32 typed_decl;
    u32 dynamic_ty;
    u32 bool_as_int;
    u32 stmt_semi;

    u32 allow_ty;
    u32 allow_kind;
    u32 allow_op;
} UlLangDef;

u32 gv3_ul_len(const char *s);
int gv3_ul_eq(const char *a, const char *b);
int gv3_ul_ieq(const char *a, const char *b);
void gv3_ul_copy(char *d, u32 cap, const char *s);
void gv3_ul_zero(void *d, u32 n);
int gv3_ul_starts(const char *s, const char *p);
int gv3_ul_isid0(int c);
int gv3_ul_isid(int c);
int gv3_ul_space(int c);
int gv3_ul_digit(int c);
int gv3_ul_parse_i64(const char *s, i64 *out);
void gv3_ul_i64(i64 v, char *out, u32 cap);
int gv3_ul_contains(const char *s, const char *p);

int gv3_lang_schema_init(UlLangDef *d, const char *name);
int gv3_lang_schema_alias(UlLangDef *d, const char *alias);
int gv3_lang_schema_validate(const UlLangDef *d);
int gv3_lang_schema_allows_ty(const UlLangDef *d, u32 ty);
int gv3_lang_schema_allows_kind(const UlLangDef *d, u32 kind);
int gv3_lang_schema_allows_op(const UlLangDef *d, u32 op);
const char *gv3_lang_schema_ty(const UlLangDef *d, u32 ty);
const char *gv3_lang_schema_op(const UlLangDef *d, u32 op);
int gv3_lang_schema_name_match(const UlLangDef *d, const char *name);
int gv3_lang_schema_copy(UlLangDef *dst, const UlLangDef *src);

/* Built-in definition fillers. These only populate schema fields. */
int gv3_lang_schema_fill_go(UlLangDef *d);
int gv3_lang_schema_fill_lua(UlLangDef *d);
int gv3_lang_schema_fill_powershell(UlLangDef *d);
int gv3_lang_schema_fill_ruby(UlLangDef *d);
int gv3_lang_schema_fill_php(UlLangDef *d);
int gv3_lang_schema_fill_ulc(UlLangDef *d);

#endif
