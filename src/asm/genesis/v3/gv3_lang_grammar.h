/* Definition-driven tokenizer and grammar tokens. Kernel32 only, no CRT. */
#ifndef GV3_LANG_GRAMMAR_H
#define GV3_LANG_GRAMMAR_H
#include "gv3_lang_schema.h"

#define UL_TOK_MAX 2048

enum {
    UL_TK_EOF = 0,
    UL_TK_ID,
    UL_TK_NUM,
    UL_TK_OP,
    UL_TK_PUNCT,
    UL_TK_KW
};

typedef struct {
    u32 kind;
    char text[UL_TOK];
    i64 num;
} UlTok;

typedef struct {
    const UlLangDef *def;
    const char *src;
    u32 i;
    UlTok tok[UL_TOK_MAX];
    u32 n;
    u32 p;
    int err;
} UlLex;

int gv3_lang_grammar_lex(const UlLangDef *d, const char *src, UlLex *lx);
int gv3_lang_grammar_peek(UlLex *lx, UlTok *out);
int gv3_lang_grammar_take(UlLex *lx, UlTok *out);
int gv3_lang_grammar_accept(UlLex *lx, const char *text);
int gv3_lang_grammar_expect(UlLex *lx, const char *text);
int gv3_lang_grammar_is_kw(const UlLangDef *d, const char *s);
int gv3_lang_grammar_op_id(const UlLangDef *d, const char *s, u32 *op);

#endif
