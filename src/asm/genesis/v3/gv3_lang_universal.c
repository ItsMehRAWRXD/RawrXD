/* Universal generator: register definitions, reconstruct from shared IR. */
#include "gv3_lang_universal.h"
#include "gv3_lang_registry.h"
#include "gv3_lang_emit.h"
#include "gv3_lang_lower.h"
#include "gv3_lang_infer.h"

int gv3_lang_universal_init(void) {
    UlLangDef d;
    int rc;
    rc = gv3_lang_registry_reset();
    if (rc != SEM_OK) return rc;
    rc = gv3_lang_schema_fill_go(&d);
    if (rc != SEM_OK) return rc;
    rc = gv3_lang_registry_add(&d);
    if (rc != SEM_OK) return rc;
    rc = gv3_lang_schema_fill_lua(&d);
    if (rc != SEM_OK) return rc;
    rc = gv3_lang_registry_add(&d);
    if (rc != SEM_OK) return rc;
    rc = gv3_lang_schema_fill_powershell(&d);
    if (rc != SEM_OK) return rc;
    rc = gv3_lang_registry_add(&d);
    if (rc != SEM_OK) return rc;
    rc = gv3_lang_schema_fill_ruby(&d);
    if (rc != SEM_OK) return rc;
    rc = gv3_lang_registry_add(&d);
    if (rc != SEM_OK) return rc;
    rc = gv3_lang_schema_fill_php(&d);
    if (rc != SEM_OK) return rc;
    rc = gv3_lang_registry_add(&d);
    if (rc != SEM_OK) return rc;
    rc = gv3_lang_schema_fill_ulc(&d);
    if (rc != SEM_OK) return rc;
    return gv3_lang_registry_add(&d);
}

int gv3_lang_universal_register(const UlLangDef *d) {
    return gv3_lang_registry_add(d);
}

const UlLangDef *gv3_lang_universal_find(const char *lang) {
    return gv3_lang_registry_find(lang);
}

u32 gv3_lang_universal_count(void) {
    return gv3_lang_registry_count();
}

int gv3_lang_universal_generate(const char *lang, const AixdIr *ir, char *out, u32 cap) {
    const UlLangDef *d;
    AixdIr tmp;
    int rc;
    if (out && cap) out[0] = 0;
    d = gv3_lang_registry_find(lang);
    if (!d) return SEM_UNKNOWN;
    if (!ir) return SEM_INVALID;
    tmp = *ir;
    rc = gv3_lang_infer_ir(d, &tmp);
    if (rc != SEM_OK) {
        if (out && cap) out[0] = 0;
        return rc;
    }
    return gv3_lang_emit_ir(d, &tmp, out, cap);
}

int gv3_lang_universal_lower(const char *lang, const char *src, AixdIr *ir) {
    const UlLangDef *d = gv3_lang_registry_find(lang);
    if (!d) return SEM_UNKNOWN;
    return gv3_lang_lower_src(d, src, ir);
}
