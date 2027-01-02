#include "gv3_native_bundle.h"
#include "gv3_lang_senses.h"
#include "gv3_context_tokens.h"

int gv3_bundle_turn(Gv3BundleState *state, const GlSyn *syn, u32 nsy,
                    const GlSense *senses, u32 ns, const char *text,
                    u64 token_cap, GlResult *result) {
    GlFocus next;
    u64 len=0, added=0;
    int rc;
    if (!result) return GL_INVALID;
    result->index=-1; result->cues=0; result->changed=0;
    if (!state || !text || !senses || ns>GL_SENSES || nsy>GL_SYNS ||
        (nsy && !syn)) return GL_INVALID;
    if (state->turns==(u64)-1) return GV3_BUNDLE_REJECTED;
    /* Explicit volatile byte reads avoid a hosted compiler substituting
       a CRT strlen call in the native bridge. */
    { const volatile char *scan=text; while (scan[len]) ++len; }
    if (!cx_lex_admit(text,len,state->tokens,0,token_cap,&added))
        return GV3_BUNDLE_REJECTED;
    next=state->focus;
    rc=gl_select(syn,nsy,senses,ns,text,&next,result);
    if (rc==GL_INVALID) return rc;
    state->focus=next;
    state->tokens+=added;
    ++state->turns;
    return rc;
}

int gv3_bundle_restore(Gv3BundleState *state, const GlSense *senses, u32 ns,
                      const char *subject, const char *label,
                      u64 turns, u64 tokens, u64 token_cap) {
    GlFocus next={{0},{0}};
    if (!state || !subject || !label || tokens>token_cap) return 0;
    if (*subject || *label) {
        if (!*subject || !gl_focus_restore(&next,senses,ns,subject,label)) return 0;
    }
    state->focus=next;
    state->turns=turns;
    state->tokens=tokens;
    return 1;
}

int gv3_bundle_page(const char *s, u64 len, u64 from, u64 cap, u64 *end, u64 *count) {
    return cx_lex_page(s,len,from,cap,end,count);
}

int gv3_bundle_synth(const char *spec, const char *lang, char *out, u32 cap) {
    return gv3_lang_synth(spec,lang,out,cap);
}

int gv3_bundle_synth_nl(const char *query, char *out, u32 cap, char *why, u32 wcap) {
    return gv3_py_synth_nl(query,out,cap,why,wcap);
}
