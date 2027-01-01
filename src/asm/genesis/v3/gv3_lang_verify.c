/* Independent roundtrip and optional toolchain verification. Kernel32 only. */
#include "gv3_lang_verify.h"
#include "gv3_lang_emit.h"
#include "gv3_lang_lower.h"

static int ul_eval_match_i64(const AixdIr *ir, const i64 *args, u32 nargs, i64 expect) {
    i64 got = 0;
    int rc = gv3_aixd_eval_i64(ir, 0, args, nargs, &got);
    if (rc != SEM_OK) return rc;
    return got == expect ? SEM_OK : SEM_CONFLICT;
}

int gv3_lang_verify_roundtrip(const UlLangDef *d, const AixdIr *ir,
                              const i64 *args, u32 nargs, i64 expect) {
    static char src[32768];
    static AixdIr back;
    i64 orig = 0, recon = 0;
    int rc;
    if (!d || !ir) return SEM_INVALID;
    rc = gv3_aixd_eval_i64(ir, 0, args, nargs, &orig);
    if (rc != SEM_OK) return rc;
    if (orig != expect) return SEM_CONFLICT;
    rc = gv3_lang_emit_ir(d, ir, src, sizeof src);
    if (rc != SEM_OK) return rc;
    rc = gv3_lang_lower_src(d, src, &back);
    if (rc != SEM_OK) return rc;
    rc = gv3_aixd_eval_i64(&back, 0, args, nargs, &recon);
    if (rc != SEM_OK) return rc;
    if (recon != expect) return SEM_CONFLICT;
    return SEM_OK;
}

int gv3_lang_verify_roundtrip_sum(const UlLangDef *d, const AixdIr *ir,
                                  const i64 *vals, u32 n, i64 expect) {
    static char src[32768];
    static AixdIr back;
    i64 orig = 0, recon = 0;
    int rc;
    if (!d || !ir) return SEM_INVALID;
    rc = gv3_aixd_eval_sum(ir, vals, n, &orig);
    if (rc != SEM_OK) return rc;
    if (orig != expect) return SEM_CONFLICT;
    rc = gv3_lang_emit_ir(d, ir, src, sizeof src);
    if (rc != SEM_OK) return rc;
    rc = gv3_lang_lower_src(d, src, &back);
    if (rc != SEM_OK) return rc;
    rc = gv3_aixd_eval_sum(&back, vals, n, &recon);
    if (rc != SEM_OK) return rc;
    if (recon != expect) return SEM_CONFLICT;
    return SEM_OK;
}

static u32 ul_cat(char *d, u32 cap, u32 n, const char *s) {
    u32 i = 0;
    if (!d || !cap) return n;
    if (!s) return n;
    while (s[i] && n + 1 < cap) d[n++] = s[i++];
    d[n] = 0;
    return n;
}

static int ul_write(const char *path, const char *data) {
    HANDLE h;
    DWORD w = 0;
    u32 n = gv3_ul_len(data);
    h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (n && !WriteFile(h, data, n, &w, 0)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return w == n;
}

int gv3_lang_verify_toolchain_present(const UlLangDef *d) {
    char found[MAX_PATH];
    DWORD n;
    if (!d || !d->toolchain[0]) return 0;
    n = SearchPathA(0, d->toolchain, ".exe", MAX_PATH, found, 0);
    if (n > 0 && n < MAX_PATH) return 1;
    n = SearchPathA(0, d->toolchain, 0, MAX_PATH, found, 0);
    return n > 0 && n < MAX_PATH;
}

static int ul_run(const char *cmd, const char *cwd, DWORD *code) {
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    char buf[1024];
    DWORD n = 0;
    gv3_ul_zero(&si, (u32)sizeof si);
    gv3_ul_zero(&pi, (u32)sizeof pi);
    si.cb = sizeof si;
    while (cmd[n] && n + 1 < sizeof buf) {
        buf[n] = cmd[n];
        n++;
    }
    buf[n] = 0;
    if (!CreateProcessA(0, buf, 0, 0, 0, CREATE_NO_WINDOW, 0, cwd, &si, &pi))
        return 0;
    WaitForSingleObject(pi.hProcess, 60000);
    if (code) GetExitCodeProcess(pi.hProcess, code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 1;
}

static int ul_read_i64_file(const char *path, i64 *out) {
    HANDLE h;
    char buf[128];
    DWORD got = 0;
    u32 i = 0;
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!ReadFile(h, buf, sizeof buf - 1, &got, 0)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    buf[got] = 0;
    while (buf[i] && (buf[i] == ' ' || buf[i] == '\r' || buf[i] == '\n' || buf[i] == '\t')) i++;
    {
        u32 j = i;
        while (buf[j] && buf[j] != ' ' && buf[j] != '\r' && buf[j] != '\n' && buf[j] != '\t') j++;
        buf[j] = 0;
    }
    return gv3_ul_parse_i64(buf + i, out);
}

int gv3_lang_verify_compile_run(const UlLangDef *d, const char *src,
                                const char *workdir, const char *driver,
                                i64 expect, u32 *compile_state) {
    char path[MAX_PATH], cmd[1024], outp[MAX_PATH];
    u32 n;
    DWORD code = 1;
    i64 got = 0;
    if (compile_state) *compile_state = UL_COMPILE_NOT_RUN;
    if (!d || !src || !workdir || !driver) return SEM_INVALID;
    n = 0;
    n = ul_cat(path, sizeof path, n, workdir);
    n = ul_cat(path, sizeof path, n, "\\gen.");
    n = ul_cat(path, sizeof path, n, d->file_ext[0] ? d->file_ext : "txt");
    if (!ul_write(path, src)) return SEM_INVALID;
    n = 0;
    n = ul_cat(outp, sizeof outp, n, workdir);
    n = ul_cat(outp, sizeof outp, n, "\\run_out.txt");
    DeleteFileA(outp);
    if (!gv3_lang_verify_toolchain_present(d)) {
        if (compile_state) *compile_state = UL_COMPILE_NOT_RUN;
        return SEM_OK;
    }
    n = 0;
    if (gv3_ul_ieq(d->toolchain, "powershell") || gv3_ul_ieq(d->name, "powershell")) {
        n = ul_cat(cmd, sizeof cmd, n, "powershell.exe -NoProfile -ExecutionPolicy Bypass -File ");
        n = ul_cat(cmd, sizeof cmd, n, driver);
    } else if (gv3_ul_ieq(d->toolchain, "go")) {
        n = ul_cat(cmd, sizeof cmd, n, "go run ");
        n = ul_cat(cmd, sizeof cmd, n, path);
    } else if (gv3_ul_ieq(d->toolchain, "lua")) {
        n = ul_cat(cmd, sizeof cmd, n, "lua ");
        n = ul_cat(cmd, sizeof cmd, n, driver);
    } else {
        if (compile_state) *compile_state = UL_COMPILE_NOT_RUN;
        return SEM_OK;
    }
    (void)n;
    if (!ul_run(cmd, workdir, &code)) {
        if (compile_state) *compile_state = UL_COMPILE_FAIL;
        return SEM_INVALID;
    }
    if (code != 0) {
        if (compile_state) *compile_state = UL_COMPILE_FAIL;
        return SEM_CONFLICT;
    }
    if (!ul_read_i64_file(outp, &got) || got != expect) {
        if (compile_state) *compile_state = UL_COMPILE_FAIL;
        return SEM_CONFLICT;
    }
    if (compile_state) *compile_state = UL_COMPILE_PASS;
    return gv3_lang_verify_compile_honest(d, UL_COMPILE_PASS);
}

int gv3_lang_verify_compile_honest(const UlLangDef *d, u32 compile_state) {
    int present;
    if (!d) return SEM_INVALID;
    present = gv3_lang_verify_toolchain_present(d);
    if (compile_state == UL_COMPILE_PASS && !present) return SEM_CONFLICT;
    if (compile_state == UL_COMPILE_NOT_RUN && present && d->toolchain[0] &&
        (gv3_ul_ieq(d->toolchain, "powershell") || gv3_ul_ieq(d->name, "powershell")))
        return SEM_OK;
    if (compile_state != UL_COMPILE_PASS && compile_state != UL_COMPILE_FAIL &&
        compile_state != UL_COMPILE_NOT_RUN)
        return SEM_INVALID;
    return SEM_OK;
}

int gv3_lang_verify_closed(const UlLangDef *d, const char *src) {
    static AixdIr back;
    int rc;
    if (!d || !src) return SEM_INVALID;
    if (!src[0]) return SEM_UNKNOWN;
    if (gv3_ul_contains(src, "sum_values")) return SEM_CONFLICT;
    rc = gv3_lang_schema_validate(d);
    if (rc != SEM_OK) return rc;
    rc = gv3_lang_lower_src(d, src, &back);
    if (rc != SEM_OK) return rc;
    return gv3_aixd_validate(&back);
}
