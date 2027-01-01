/* On-demand domain specifications over shared primitives and evidence. */
#include "gv3_domain.h"

static const GvDomain g_dom[] = {
    { "XD01", "arithmetic", "add,sub,mul,div,pow", "none" },
    { "XD02", "algebra", "equation-bind,pow,mul", "symbolic-cas" },
    { "XD03", "geometry", "transform,measure", "continuous-solver" },
    { "XD04", "calculus", "derive,integrate", "symbolic-limit" },
    { "XD05", "statistics", "mean,median,variance", "distribution-fit" },
    { "XD06", "probability", "ratio,bayes", "full-inference" },
    { "XD07", "structural-induction", "observe,induce,predict", "none" },
    { "XD08", "abstract-reasoning", "pattern,invariant", "open-ended-search" },
    { "XD09", "deductive-reasoning", "prove,chain", "none" },
    { "XD10", "inductive-reasoning", "induce,exception", "none" },
    { "XD11", "causal-reasoning", "cause,intervene", "none" },
    { "XD12", "counterfactual", "overlay,worlds", "none" },
    { "XD13", "language", "grammar,bind,compose", "unrestricted-parser" },
    { "XD14", "multilingual", "translate,lexicon", "full-morphology" },
    { "XD15", "knowledge-reconstruction", "pack,unpack,retain", "none" },
    { "XD16", "scientific-reasoning", "hypothesize,verify", "lab-execution" },
    { "XD17", "programming", "repo,synth,eval", "general-compiler" },
    { "XD18", "algorithm-discovery", "fit,verify", "unbounded-search" },
    { "XD19", "repository", "index,lookup,callgraph", "none" },
    { "XD20", "visual", "grid,count", "general-vision" },
    { "XD21", "audio", "wav,speech", "general-asr" },
    { "XD22", "temporal", "before,after,order", "none" },
    { "XD23", "decision", "constrain,compare", "none" },
    { "XD24", "cross-domain-transfer", "analogy,compose-skill", "none" },
    { "XD25", "metareasoning", "route,think,1111x", "none" }
};

static const char *const g_kw[][6] = {
    { "percent", "factory", "how many", "product", "plus", "times" },
    { "compound", "interest", "equation", "formula", "algebra", 0 },
    { "triangle", "angle", "rotate", "geometry", "polygon", 0 },
    { "derivative", "integral", "differentiate", "calculus", 0, 0 },
    { "mean", "median", "variance", "average", 0, 0 },
    { "probability", "bayes", "chance", "odds", 0, 0 },
    { "sequence", "next of", "induce", "series", 0, 0 },
    { "pattern", "puzzle", "invariant", 0, 0, 0 },
    { "therefore", "prove", "deduce", "syllogism", 0, 0 },
    { "usually", "general rule", "induction", 0, 0, 0 },
    { "cause", "because", "intervention", "causal", 0, 0 },
    { "counterfactual", "would have", "had not", 0, 0, 0 },
    { "sentence", "what", "who", "where", "grammar", 0 },
    { "translate", "french", "spanish", "lexicon", 0, 0 },
    { "reconstruct", "compress", "unpack", "digest", 0, 0 },
    { "hypothesis", "experiment", "science", "lab", 0, 0 },
    { "function", "compile", "program", "source", 0, 0 },
    { "algorithm", "synthesize", "search", 0, 0, 0 },
    { "repository", "symbol", "caller", "callee", 0, 0 },
    { "grid", "image", "pixel", "bitmap", 0, 0 },
    { "audio", "wav", "speech", "pcm", 0, 0 },
    { "before", "after", "when", "during", 0, 0 },
    { "decide", "constraint", "choose", "must", 0, 0 },
    { "analog", "transfer", "maps", "mapping", 0, 0 },
    { "strategy", "method", "think", "route", 0, 0 }
};

static char lowc(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static int hasi(const char *s, const char *p) {
    u32 i, j;
    if (!s || !p) return 0;
    for (i = 0; s[i]; i++) {
        for (j = 0; p[j] && lowc(s[i + j]) == lowc(p[j]); j++) {}
        if (!p[j]) return 1;
    }
    return 0;
}
static void put(char *out, u32 cap, u32 *n, const char *s) {
    while (s && *s && *n + 1 < cap) out[(*n)++] = *s++;
    if (out && cap) out[*n] = 0;
}

u32 gv3_domain_count(void) { return (u32)(sizeof g_dom / sizeof g_dom[0]); }
const GvDomain *gv3_domain_at(u32 i) { return i < gv3_domain_count() ? &g_dom[i] : 0; }

int gv3_domain_identify(const char *text, GvDomain *out) {
    u32 i, j, best = 0, bests = 0, ties = 0, nd = gv3_domain_count();
    if (!text || !out || !text[0]) return 0;
    for (i = 0; i < nd; i++) {
        u32 s = 0;
        if (i == 12) continue;
        for (j = 0; j < 6; j++) if (g_kw[i][j] && hasi(text, g_kw[i][j])) s++;
        if (s > bests) { bests = s; best = i; ties = 1; }
        else if (s && s == bests) ties++;
    }
    if (!bests) {
        u32 s = 0;
        for (j = 0; j < 6; j++) if (g_kw[12][j] && hasi(text, g_kw[12][j])) s++;
        if (!s) return 0;
        best = 12; bests = s; ties = 1;
    }
    if (ties != 1) return 0;
    if (best == 23 && gv3_map_count() <= 0) return 0;
    *out = g_dom[best];
    return 1;
}

u32 gv3_domain_spec(const char *text, char *out, u32 cap) {
    GvDomain d; u32 n = 0;
    if (!out || cap < 32) return 0;
    out[0] = 0;
    if (!gv3_domain_identify(text, &d)) return 0;
    put(out, cap, &n, "DOMAIN="); put(out, cap, &n, d.id); put(out, cap, &n, "\n");
    put(out, cap, &n, "DOMAIN_NAME="); put(out, cap, &n, d.name); put(out, cap, &n, "\n");
    put(out, cap, &n, "REQUIRED_KNOWLEDGE=supplied-or-retained\n");
    put(out, cap, &n, "PRIMITIVES="); put(out, cap, &n, d.primitives); put(out, cap, &n, "\n");
    put(out, cap, &n, "MISSING_FOUNDATIONS="); put(out, cap, &n, d.missing); put(out, cap, &n, "\n");
    put(out, cap, &n, "CANDIDATE_PROCEDURE=UNACQUIRED\n");
    put(out, cap, &n, "INDEPENDENT_VERIFICATION=REQUIRED\n");
    put(out, cap, &n, "HELD_OUT_EVALUATION=SEPARATE\n");
    put(out, cap, &n, "BASELINE_COST=UNMEASURED\n");
    put(out, cap, &n, "ACQUISITION_COST=UNMEASURED\n");
    put(out, cap, &n, "REUSE_COST=UNMEASURED\n");
    put(out, cap, &n, "RETAINED_BYTES=UNMEASURED\n");
    put(out, cap, &n, "EFFICIENCY_MULTIPLIER=UNMEASURED\n");
    put(out, cap, &n, "1111X=NOT_DEMONSTRATED\n");
    return n;
}

u32 gv3_domain_list(char *out, u32 cap) {
    u32 n = 0, i;
    if (!out || cap < 8) return 0;
    out[0] = 0;
    for (i = 0; i < gv3_domain_count(); i++) {
        put(out, cap, &n, g_dom[i].id); put(out, cap, &n, " ");
        put(out, cap, &n, g_dom[i].name); put(out, cap, &n, " primitives ");
        put(out, cap, &n, g_dom[i].primitives); put(out, cap, &n, " missing ");
        put(out, cap, &n, g_dom[i].missing); put(out, cap, &n, "\n");
    }
    return n;
}
