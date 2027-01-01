/* Retain a reconstructed or taught procedure back into Genesis. */
#include "gv3_intel.h"
#include "gv3_acquire.h"

static char lowc(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static void copy(char *d, u32 cap, const char *s) {
    u32 i = 0; if (!d || !cap) return;
    while (s && s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}

int gv3_learn_retain(const char *spec, char *why, u32 cap) {
    char name[32], formula[160], block[256]; const char *p, *eq; u32 n = 0, k = 0;
    if (why && cap) why[0] = 0;
    if (!spec || !spec[0]) { copy(why, cap, "learn needs a named formula"); return 0; }
    p = spec; while (*p == ' ') p++;
    while (*p && *p != ' ' && *p != '(' && *p != '=' && k + 1 < sizeof name) name[k++] = lowc(*p++);
    name[k] = 0;
    eq = spec; while (*eq && *eq != '=') eq++;
    if (*eq != '=' || !name[0]) { copy(why, cap, "learn needs name=formula or name(args)=formula"); return 0; }
    copy(formula, sizeof formula, eq + 1);
    block[0] = 0;
    {
        const char *s = "REC learned\nrule ";
        while (*s && n + 1 < sizeof block) block[n++] = *s++;
        s = spec;
        while (*s == ' ') s++;
        while (*s && n + 1 < sizeof block) block[n++] = *s++;
        if (n + 1 < sizeof block) block[n++] = '\n';
        s = "procedure "; while (*s && n + 1 < sizeof block) block[n++] = *s++;
        s = name; while (*s && n + 1 < sizeof block) block[n++] = *s++;
        if (n + 1 < sizeof block) block[n++] = '\n';
        s = "ENDREC\n"; while (*s && n + 1 < sizeof block) block[n++] = *s++;
        block[n] = 0;
    }
    if (gv3_acquire_learn(name, formula, why, cap) != ACQ_OK)
        return 0;
    if (!gv3_acquire_skill_verified(name)) {
        copy(why, cap, "independent verification is required before retain");
        return 0;
    }
    if (!gv3_intel_append(block, n)) { copy(why, cap, "cannot retain the learned procedure"); return 0; }
    if (why && cap) why[0] = 0;
    return 1;
}
