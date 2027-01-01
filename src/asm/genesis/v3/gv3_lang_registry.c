/* Dynamic language-definition registry. Kernel32 only. */
#include "gv3_lang_registry.h"

static UlLangDef s_lang[UL_LANG_MAX];
static u32 s_n;

int gv3_lang_registry_reset(void) {
    gv3_ul_zero(s_lang, (u32)sizeof s_lang);
    s_n = 0;
    return SEM_OK;
}

static int ul_reg_conflict(const UlLangDef *d, u32 skip) {
    u32 i, a;
    for (i = 0; i < s_n; i++) {
        if (i == skip) continue;
        if (gv3_lang_schema_name_match(&s_lang[i], d->name)) return 1;
        for (a = 0; a < d->nalias; a++)
            if (gv3_lang_schema_name_match(&s_lang[i], d->alias[a])) return 1;
        if (gv3_lang_schema_name_match(d, s_lang[i].name)) return 1;
        for (a = 0; a < s_lang[i].nalias; a++)
            if (gv3_lang_schema_name_match(d, s_lang[i].alias[a])) return 1;
    }
    return 0;
}

int gv3_lang_registry_add(const UlLangDef *d) {
    int rc;
    if (!d) return SEM_INVALID;
    rc = gv3_lang_schema_validate(d);
    if (rc != SEM_OK) return rc;
    if (ul_reg_conflict(d, 0xFFFFFFFFu)) return SEM_CONFLICT;
    if (s_n >= UL_LANG_MAX) return SEM_CAPACITY;
    rc = gv3_lang_schema_copy(&s_lang[s_n], d);
    if (rc != SEM_OK) return rc;
    s_n++;
    return SEM_OK;
}

int gv3_lang_registry_replace(const UlLangDef *d) {
    u32 i;
    int rc;
    if (!d) return SEM_INVALID;
    rc = gv3_lang_schema_validate(d);
    if (rc != SEM_OK) return rc;
    for (i = 0; i < s_n; i++) {
        if (gv3_ul_ieq(s_lang[i].name, d->name)) {
            if (ul_reg_conflict(d, i)) return SEM_CONFLICT;
            return gv3_lang_schema_copy(&s_lang[i], d);
        }
    }
    return gv3_lang_registry_add(d);
}

const UlLangDef *gv3_lang_registry_find(const char *name) {
    u32 i;
    if (!name || !name[0]) return 0;
    for (i = 0; i < s_n; i++)
        if (gv3_lang_schema_name_match(&s_lang[i], name)) return &s_lang[i];
    return 0;
}

u32 gv3_lang_registry_count(void) {
    return s_n;
}

int gv3_lang_registry_name(u32 index, char *name, u32 cap) {
    if (!name || cap < 2) return SEM_INVALID;
    if (index >= s_n) return SEM_UNKNOWN;
    gv3_ul_copy(name, cap, s_lang[index].name);
    return SEM_OK;
}
