/* Reconstruct programming mechanisms from retained rules and emit independently
   executable C, headers, Python or MASM. Original source is not required at
   emit time. Kernel32 only. No CRT. */
#include "gv3_prog_intel.h"
#include "gv3_intel.h"
#include "gv3_skill_memory.h"

#define PI_NAME 48
#define PI_FORM 160
#define PI_MAXR 32

typedef struct {
    char name[PI_NAME];
    char args[48];
    char formula[PI_FORM];
    u32 nargs;
} PiRule;

static PiRule g_rule[PI_MAXR];
static u32 g_nr;
static const char *g_fp;
static int g_ok;
static i64 g_xv[4];
static u32 g_xn;

static char lowc(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static int put(char *out, u32 cap, u32 *n, const char *s) {
    while (s && *s) {
        if (!out || !n || *n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    if (out && cap && n) out[*n] = 0;
    return 1;
}
static int puti(char *out, u32 cap, u32 *n, i64 v) {
    char t[24]; int i = 23; u64 x;
    t[23] = 0;
    if (v < 0) {
        if (!put(out, cap, n, "-")) return 0;
        x = (u64)(-v);
    } else x = (u64)v;
    do { t[--i] = (char)('0' + x % 10); x /= 10; } while (x);
    return put(out, cap, n, t + i);
}
static int ieq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b && lowc(*a) == lowc(*b)) { a++; b++; }
    return !*a && !*b;
}
static int ident_ok(const char *s) {
    u32 i = 0;
    if (!s || !s[0]) return 0;
    if (!((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z') || s[0] == '_')) return 0;
    while (s[i]) {
        char c = s[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return 0;
        if (++i >= PI_NAME) return 0;
    }
    return 1;
}
static int iadd(i64 a, i64 b, i64 *o) {
    if ((b > 0 && a > 9223372036854775807LL - b) || (b < 0 && a < (-9223372036854775807LL - 1) - b)) return 0;
    *o = a + b; return 1;
}
static int isub(i64 a, i64 b, i64 *o) {
    if ((b < 0 && a > 9223372036854775807LL + b) || (b > 0 && a < (-9223372036854775807LL - 1) + b)) return 0;
    *o = a - b; return 1;
}
static int imul(i64 a, i64 b, i64 *o) {
    u64 ua = a < 0 ? 0 - (u64)a : (u64)a, ub = b < 0 ? 0 - (u64)b : (u64)b;
    int neg = (a < 0) != (b < 0);
    u64 lim = neg ? 9223372036854775808ull : 9223372036854775807ull;
    if (ub && ua > lim / ub) return 0;
    *o = (i64)(neg ? 0 - ua * ub : ua * ub);
    return 1;
}

static void skipsp(void) { while (g_fp && (*g_fp == ' ' || *g_fp == '\t')) g_fp++; }
static i64 parse_expr(u32 depth);

static i64 parse_factor(u32 depth) {
    i64 v = 0; int neg = 0;
    if (!g_ok || depth > 8) { g_ok = 0; return 0; }
    skipsp();
    if (*g_fp == '-') { neg = 1; g_fp++; skipsp(); }
    if (*g_fp == '(') {
        g_fp++;
        v = parse_expr(depth + 1);
        skipsp();
        if (*g_fp != ')') g_ok = 0;
        else g_fp++;
        return neg ? -v : v;
    }
    if (*g_fp >= '0' && *g_fp <= '9') {
        u64 x = 0;
        while (*g_fp >= '0' && *g_fp <= '9') {
            int d = *g_fp - '0';
            if (x > (9223372036854775807ull - (u64)d) / 10ull) { g_ok = 0; return 0; }
            x = x * 10ull + (u64)d;
            g_fp++;
        }
        v = (i64)x;
        return neg ? -v : v;
    }
    if ((*g_fp >= 'A' && *g_fp <= 'Z') || (*g_fp >= 'a' && *g_fp <= 'z') || *g_fp == '_') {
        char id[PI_NAME]; u32 n = 0, i;
        while (((*g_fp >= 'A' && *g_fp <= 'Z') || (*g_fp >= 'a' && *g_fp <= 'z') ||
            (*g_fp >= '0' && *g_fp <= '9') || *g_fp == '_') && n + 1 < sizeof id)
            id[n++] = lowc(*g_fp++);
        id[n] = 0;
        skipsp();
        if (*g_fp == '(') {
            i64 arg;
            u32 r;
            g_fp++;
            arg = parse_expr(depth + 1);
            skipsp();
            if (*g_fp != ')') { g_ok = 0; return 0; }
            g_fp++;
            if (ieq(id, "abs")) {
                if (arg == (-9223372036854775807LL - 1)) { g_ok = 0; return 0; }
                v = arg < 0 ? -arg : arg;
                return neg ? -v : v;
            }
            if (ieq(id, "relu")) {
                v = arg < 0 ? 0 : arg;
                return neg ? -v : v;
            }
            if (ieq(id, "sq")) {
                if (!imul(arg, arg, &v)) { g_ok = 0; return 0; }
                return neg ? -v : v;
            }
            for (r = 0; r < g_nr; r++) if (ieq(g_rule[r].name, id)) {
                i64 save[4]; u32 sn = g_xn, k;
                for (k = 0; k < 4; k++) save[k] = g_xv[k];
                g_xv[0] = arg; g_xn = 1;
                {
                    const char *savefp = g_fp;
                    int saveok = g_ok;
                    g_fp = g_rule[r].formula; g_ok = 1;
                    v = parse_expr(depth + 1);
                    if (g_fp && *g_fp) g_ok = 0;
                    g_fp = savefp;
                    if (!g_ok) saveok = 0;
                    g_ok = saveok;
                }
                for (k = 0; k < 4; k++) g_xv[k] = save[k];
                g_xn = sn;
                return g_ok ? (neg ? -v : v) : 0;
            }
            g_ok = 0;
            return 0;
        }
        for (i = 0; i < g_xn; i++) {
            if ((i == 0 && (ieq(id, "x") || ieq(id, "a"))) ||
                (i == 1 && (ieq(id, "y") || ieq(id, "b"))) ||
                (i == 2 && ieq(id, "z")) || (i == 3 && ieq(id, "w")))
                return neg ? -g_xv[i] : g_xv[i];
        }
        g_ok = 0;
        return 0;
    }
    g_ok = 0;
    return 0;
}

static i64 parse_term(u32 depth) {
    i64 v = parse_factor(depth);
    for (;;) {
        skipsp();
        if (*g_fp == '*') {
            i64 r;
            g_fp++;
            r = parse_factor(depth);
            if (!g_ok || !imul(v, r, &v)) { g_ok = 0; return 0; }
        } else break;
    }
    return v;
}

static i64 parse_expr(u32 depth) {
    i64 v = parse_term(depth);
    for (;;) {
        skipsp();
        if (*g_fp == '+') {
            i64 r;
            g_fp++;
            r = parse_term(depth);
            if (!g_ok || !iadd(v, r, &v)) { g_ok = 0; return 0; }
        } else if (*g_fp == '-') {
            i64 r;
            g_fp++;
            r = parse_term(depth);
            if (!g_ok || !isub(v, r, &v)) { g_ok = 0; return 0; }
        } else break;
    }
    return v;
}

static int eval_formula(const char *formula, const i64 *xs, u32 n, i64 *out) {
    u32 i;
    if (!formula || !out || n > 4) return 0;
    g_fp = formula; g_ok = 1; g_xn = n;
    for (i = 0; i < 4; i++) g_xv[i] = (xs && i < n) ? xs[i] : 0;
    *out = parse_expr(0);
    skipsp();
    return g_ok && g_fp && !*g_fp;
}

static int load_rules(void) {
    u32 got = 0; char *text, *line, *cur;
    g_nr = 0;
    text = gv3_intel_load(&got);
    if (!text) return 0;
    cur = text;
    while ((line = gv_line(&cur)) != 0 && g_nr < PI_MAXR) {
        const char *p;
        u32 n = 0, a = 0, f = 0, nargs = 0;
        if (!gv_starts(line, "rule ")) continue;
        p = line + 5;
        while (*p && *p != '(' && n + 1 < PI_NAME) g_rule[g_nr].name[n++] = lowc(*p++);
        g_rule[g_nr].name[n] = 0;
        if (*p != '(' || !ident_ok(g_rule[g_nr].name)) continue;
        p++;
        while (*p && *p != ')' && a + 1 < sizeof g_rule[g_nr].args) {
            if (*p != ' ' && *p != '\t') {
                if (*p == ',') nargs++;
                g_rule[g_nr].args[a++] = lowc(*p);
            }
            p++;
        }
        g_rule[g_nr].args[a] = 0;
        if (*p != ')') continue;
        p++;
        while (*p == ' ') p++;
        if (*p != '=') continue;
        p++;
        while (*p && f + 1 < PI_FORM) g_rule[g_nr].formula[f++] = *p++;
        g_rule[g_nr].formula[f] = 0;
        if (!g_rule[g_nr].formula[0]) continue;
        g_rule[g_nr].nargs = g_rule[g_nr].args[0] ? nargs + 1 : 0;
        g_nr++;
    }
    gv_free(text);
    return g_nr != 0;
}

static int find_rule(const char *name) {
    u32 i;
    if (!name) return -1;
    for (i = 0; i < g_nr; i++) if (ieq(g_rule[i].name, name)) return (int)i;
    return -1;
}

static int model_behavior_rule(const char *name);

static int formula_calls_rule(const char *formula) {
    u32 i, j, n;
    if (!formula) return 0;
    for (i = 0; i < g_nr; i++) {
        n = 0;
        while (g_rule[i].name[n]) n++;
        if (!n) continue;
        for (j = 0; formula[j]; j++) {
            u32 k = 0;
            while (k < n && formula[j + k] && lowc(formula[j + k]) == g_rule[i].name[k]) k++;
            if (k == n && formula[j + n] == '(') return 1;
        }
    }
    return 0;
}

int gv3_prog_intel_retain_rules(void) {
    static const i64 probes[] = { -7, -3, -1, 0, 1, 2, 7, 11 };
    u32 i;
    char spec[240], why[96];
    if (!load_rules()) return 0;
    for (i = 0; i < g_nr; i++) {
        i64 y0 = 0, y1 = 0, mul = 0, add = 0, pred = 0, got = 0, chk = 0;
        i64 x0 = 0, x1 = 1;
        u32 n = 0, p;
        int affine = 1;
        if (g_rule[i].nargs != 1) continue;
        if (model_behavior_rule(g_rule[i].name)) continue;
        if (formula_calls_rule(g_rule[i].formula)) continue;
        spec[0] = 0; n = 0; why[0] = 0;
        if (ieq(g_rule[i].formula, "abs(x)")) {
            put(spec, sizeof spec, &n, "absaff mul 1 add 0");
            gv3_skill_memory_retain_verified(GV3_SKILL_MECHANISM, g_rule[i].name, spec, "prog-intel", 1, why, sizeof why);
            continue;
        }
        if (ieq(g_rule[i].formula, "relu(x)")) {
            put(spec, sizeof spec, &n, "relu mul 1 add 0");
            gv3_skill_memory_retain_verified(GV3_SKILL_MECHANISM, g_rule[i].name, spec, "prog-intel", 1, why, sizeof why);
            continue;
        }
        if (ieq(g_rule[i].formula, "sq(x)")) {
            put(spec, sizeof spec, &n, "square");
            gv3_skill_memory_retain_verified(GV3_SKILL_MECHANISM, g_rule[i].name, spec, "prog-intel", 1, why, sizeof why);
            continue;
        }
        if (!eval_formula(g_rule[i].formula, &x0, 1, &y0) || !eval_formula(g_rule[i].formula, &x1, 1, &y1)) continue;
        if (!isub(y1, y0, &mul)) continue;
        add = y0;
        for (p = 0; p < 8; p++) {
            if (!eval_formula(g_rule[i].formula, &probes[p], 1, &got)) { affine = 0; break; }
            if (!eval_formula(g_rule[i].formula, &probes[p], 1, &chk) || chk != got) { affine = 0; break; }
            if (!imul(mul, probes[p], &pred) || !iadd(pred, add, &pred) || pred != got) { affine = 0; break; }
        }
        spec[0] = 0; n = 0;
        if (affine) {
            put(spec, sizeof spec, &n, "mul "); puti(spec, sizeof spec, &n, mul);
            put(spec, sizeof spec, &n, " add "); puti(spec, sizeof spec, &n, add);
        } else {
            put(spec, sizeof spec, &n, "formula ");
            put(spec, sizeof spec, &n, g_rule[i].formula);
        }
        if (spec[0])
            gv3_skill_memory_retain_verified(GV3_SKILL_MECHANISM, g_rule[i].name, spec, "prog-intel", 1, why, sizeof why);
    }
    return 1;
}

static int formula_is(const char *formula, const char *want) {
    return ieq(formula, want);
}

static int masm_factor(char *out, u32 cap, u32 *n, u32 depth);
static int masm_term(char *out, u32 cap, u32 *n, u32 depth);
static int masm_expr(char *out, u32 cap, u32 *n, u32 depth);

static int masm_factor(char *out, u32 cap, u32 *n, u32 depth) {
    int neg = 0;
    if (depth > 10) return 0;
    skipsp();
    if (*g_fp == '-') { neg = 1; g_fp++; skipsp(); }
    if (*g_fp == '(') {
        g_fp++;
        if (!masm_expr(out, cap, n, depth + 1)) return 0;
        skipsp();
        if (*g_fp != ')') return 0;
        g_fp++;
    } else if (*g_fp >= '0' && *g_fp <= '9') {
        i64 v = 0;
        if (!put(out, cap, n, "    mov rax, ")) return 0;
        while (*g_fp >= '0' && *g_fp <= '9') {
            v = v * 10 + (*g_fp - '0');
            g_fp++;
        }
        if (!puti(out, cap, n, v) || !put(out, cap, n, "\n")) return 0;
    } else if ((*g_fp >= 'A' && *g_fp <= 'Z') || (*g_fp >= 'a' && *g_fp <= 'z') || *g_fp == '_') {
        char id[PI_NAME];
        u32 k = 0;
        while (((*g_fp >= 'A' && *g_fp <= 'Z') || (*g_fp >= 'a' && *g_fp <= 'z') ||
            (*g_fp >= '0' && *g_fp <= '9') || *g_fp == '_') && k + 1 < sizeof id)
            id[k++] = lowc(*g_fp++);
        id[k] = 0;
        skipsp();
        if (*g_fp == '(') {
            g_fp++;
            if (!masm_expr(out, cap, n, depth + 1)) return 0;
            skipsp();
            if (*g_fp != ')') return 0;
            g_fp++;
            if (ieq(id, "sq")) {
                if (!put(out, cap, n, "    imul rax, rax\n")) return 0;
            } else if (ieq(id, "abs")) {
                if (!put(out, cap, n, "    cmp rax, 0\n    jge Labsdyn\n    neg rax\nLabsdyn:\n")) return 0;
            } else if (ieq(id, "relu")) {
                if (!put(out, cap, n, "    cmp rax, 0\n    jge Lreludyn\n    xor eax, eax\nLreludyn:\n")) return 0;
            } else {
                i64 y0 = 0, y1 = 0, y2 = 0, yh = 0, x0 = 0, x1 = 1, x2 = 2, xh = 7, mul, add;
                const char *savefp = g_fp;
                int ev;
                if (!put(out, cap, n, "    mov rcx, rax\n")) return 0;
                ev = gv3_prog_intel_eval(id, &x0, 1, &y0) && gv3_prog_intel_eval(id, &x1, 1, &y1) &&
                     gv3_prog_intel_eval(id, &x2, 1, &y2) && gv3_prog_intel_eval(id, &xh, 1, &yh);
                g_fp = savefp;
                if (ev) {
                    mul = y1 - y0; add = y0;
                    if (mul * x2 + add == y2 && mul * xh + add == yh) {
                        if (mul != 1 && (!put(out, cap, n, "    imul rax, ") || !puti(out, cap, n, mul) || !put(out, cap, n, "\n"))) return 0;
                        if (add > 0 && (!put(out, cap, n, "    add rax, ") || !puti(out, cap, n, add) || !put(out, cap, n, "\n"))) return 0;
                        else if (add < 0 && (!put(out, cap, n, "    sub rax, ") || !puti(out, cap, n, -add) || !put(out, cap, n, "\n"))) return 0;
                    } else if (!put(out, cap, n, "    call ") || !put(out, cap, n, id) || !put(out, cap, n, "\n")) return 0;
                } else if (!put(out, cap, n, "    call ") || !put(out, cap, n, id) || !put(out, cap, n, "\n")) return 0;
            }
        } else if (ieq(id, "x") || ieq(id, "a")) {
            if (!put(out, cap, n, "    mov rax, rbx\n")) return 0;
        } else return 0;
    } else return 0;
    if (neg && !put(out, cap, n, "    neg rax\n")) return 0;
    return 1;
}

static int masm_term(char *out, u32 cap, u32 *n, u32 depth) {
    if (!masm_factor(out, cap, n, depth)) return 0;
    for (;;) {
        skipsp();
        if (*g_fp != '*') break;
        g_fp++;
        if (!put(out, cap, n, "    push rax\n") || !masm_factor(out, cap, n, depth) ||
            !put(out, cap, n, "    pop r8\n    imul rax, r8\n")) return 0;
    }
    return 1;
}

static int masm_expr(char *out, u32 cap, u32 *n, u32 depth) {
    if (!masm_term(out, cap, n, depth)) return 0;
    for (;;) {
        skipsp();
        if (*g_fp == '+') {
            g_fp++;
            if (!put(out, cap, n, "    push rax\n") || !masm_term(out, cap, n, depth) ||
                !put(out, cap, n, "    pop r8\n    add rax, r8\n")) return 0;
        } else if (*g_fp == '-') {
            g_fp++;
            if (!put(out, cap, n, "    push rax\n") || !masm_term(out, cap, n, depth) ||
                !put(out, cap, n, "    pop r8\n    sub r8, rax\n    mov rax, r8\n")) return 0;
        } else break;
    }
    return 1;
}

static int masm_compile_formula(const char *formula, char *out, u32 cap, u32 *n) {
    if (!formula || !formula[0]) return 0;
    g_fp = formula;
    g_ok = 1;
    if (!masm_expr(out, cap, n, 0)) return 0;
    skipsp();
    return g_fp && !*g_fp;
}

static int put_formula_lang(int rid, const char *lang, char *out, u32 cap, u32 *n) {
    const char *f = g_rule[rid].formula;
    if (formula_is(f, "abs(x)")) {
        if (ieq(lang, "py") || ieq(lang, "python")) return put(out, cap, n, "abs(x)");
        if (ieq(lang, "js") || ieq(lang, "javascript")) return put(out, cap, n, "Math.abs(x)");
        if (ieq(lang, "java")) return put(out, cap, n, "(x<0?0-x:x)");
        if (ieq(lang, "rust") || ieq(lang, "rs")) return put(out, cap, n, "(if x < 0 { 0 - x } else { x })");
        return put(out, cap, n, "(x<0?0-x:x)");
    }
    if (formula_is(f, "relu(x)")) {
        if (ieq(lang, "py") || ieq(lang, "python")) return put(out, cap, n, "(x if x > 0 else 0)");
        if (ieq(lang, "js") || ieq(lang, "javascript")) return put(out, cap, n, "(x>0?x:0)");
        if (ieq(lang, "rust") || ieq(lang, "rs")) return put(out, cap, n, "(if x > 0 { x } else { 0 })");
        return put(out, cap, n, "(x>0?x:0)");
    }
    if (formula_is(f, "sq(x)")) return put(out, cap, n, "x*x");
    return put(out, cap, n, f);
}

static int emit_c_like(int rid, const char *lang, char *out, u32 cap) {
    u32 n = 0;
    const char *args = g_rule[rid].args;
    if (ieq(lang, "h") || ieq(lang, "header")) {
        if (!put(out, cap, &n, "long ")) return 0;
        if (!put(out, cap, &n, g_rule[rid].name) || !put(out, cap, &n, "(")) return 0;
        if (!args[0]) { if (!put(out, cap, &n, "void")) return 0; }
        else {
            const char *p = args; u32 k = 0;
            while (*p) {
                if (k) { if (!put(out, cap, &n, ", ")) return 0; }
                if (!put(out, cap, &n, "long ")) return 0;
                while (*p && *p != ',') { char one[2]; one[0] = *p++; one[1] = 0; if (!put(out, cap, &n, one)) return 0; }
                if (*p == ',') p++;
                k++;
            }
        }
        return put(out, cap, &n, ");\n");
    }
    if (ieq(lang, "py") || ieq(lang, "python")) {
        if (!put(out, cap, &n, "def ") || !put(out, cap, &n, g_rule[rid].name) || !put(out, cap, &n, "(")) return 0;
        if (!put(out, cap, &n, args[0] ? args : "") || !put(out, cap, &n, "):\n    return ")) return 0;
        if (!put_formula_lang(rid, lang, out, cap, &n) || !put(out, cap, &n, "\n")) return 0;
        return 1;
    }
    if (ieq(lang, "js") || ieq(lang, "javascript")) {
        if (!put(out, cap, &n, "function ") || !put(out, cap, &n, g_rule[rid].name) || !put(out, cap, &n, "(")) return 0;
        if (!put(out, cap, &n, args[0] ? args : "") || !put(out, cap, &n, ") {\n    return ")) return 0;
        if (!put_formula_lang(rid, lang, out, cap, &n) || !put(out, cap, &n, ";\n}\n")) return 0;
        return 1;
    }
    if (ieq(lang, "java")) {
        if (!put(out, cap, &n, "static long ") || !put(out, cap, &n, g_rule[rid].name) || !put(out, cap, &n, "(")) return 0;
        if (!args[0]) { if (!put(out, cap, &n, ") {\n    return ")) return 0; }
        else {
            const char *p = args; u32 k = 0;
            while (*p) {
                if (k) { if (!put(out, cap, &n, ", ")) return 0; }
                if (!put(out, cap, &n, "long ")) return 0;
                while (*p && *p != ',') { char one[2]; one[0] = *p++; one[1] = 0; if (!put(out, cap, &n, one)) return 0; }
                if (*p == ',') p++;
                k++;
            }
            if (!put(out, cap, &n, ") {\n    return ")) return 0;
        }
        if (!put_formula_lang(rid, lang, out, cap, &n) || !put(out, cap, &n, ";\n}\n")) return 0;
        return 1;
    }
    if (ieq(lang, "rust") || ieq(lang, "rs")) {
        if (!put(out, cap, &n, "fn ") || !put(out, cap, &n, g_rule[rid].name) || !put(out, cap, &n, "(")) return 0;
        if (!args[0]) { if (!put(out, cap, &n, ") -> i64 {\n    ")) return 0; }
        else {
            const char *p = args; u32 k = 0;
            while (*p) {
                if (k) { if (!put(out, cap, &n, ", ")) return 0; }
                while (*p && *p != ',') { char one[2]; one[0] = *p++; one[1] = 0; if (!put(out, cap, &n, one)) return 0; }
                if (!put(out, cap, &n, ": i64")) return 0;
                if (*p == ',') p++;
                k++;
            }
            if (!put(out, cap, &n, ") -> i64 {\n    ")) return 0;
        }
        if (!put_formula_lang(rid, lang, out, cap, &n) || !put(out, cap, &n, "\n}\n")) return 0;
        return 1;
    }
    if (ieq(lang, "masm")) {
        i64 y0 = 0, y1 = 0, y2 = 0, yh = 0, x0 = 0, x1 = 1, x2 = 2, xh = 7, mul, add;
        if (g_rule[rid].nargs != 1) return 0;
        if (!put(out, cap, &n, "; reconstructed ") || !put(out, cap, &n, g_rule[rid].name) || !put(out, cap, &n, "\n")) return 0;
        if (!put(out, cap, &n, ".code\nPUBLIC ") || !put(out, cap, &n, g_rule[rid].name) || !put(out, cap, &n, "\n")) return 0;
        if (!put(out, cap, &n, g_rule[rid].name) || !put(out, cap, &n, " PROC\n")) return 0;
        if (!put(out, cap, &n, "    mov rbx, rcx\n")) return 0;
        if (formula_is(g_rule[rid].formula, "abs(x)")) {
            if (!put(out, cap, &n, "    mov rax, rbx\n    cmp rax, 0\n    jge Labs\n    neg rax\nLabs:\n")) return 0;
        } else if (formula_is(g_rule[rid].formula, "relu(x)")) {
            if (!put(out, cap, &n, "    mov rax, rbx\n    cmp rax, 0\n    jge Lrelu\n    xor eax, eax\nLrelu:\n")) return 0;
        } else if (formula_is(g_rule[rid].formula, "sq(x)")) {
            if (!put(out, cap, &n, "    mov rax, rbx\n    imul rax, rbx\n")) return 0;
        } else {
            if (!eval_formula(g_rule[rid].formula, &x0, 1, &y0) || !eval_formula(g_rule[rid].formula, &x1, 1, &y1)) return 0;
            if (!eval_formula(g_rule[rid].formula, &x2, 1, &y2) || !eval_formula(g_rule[rid].formula, &xh, 1, &yh)) return 0;
            mul = y1 - y0; add = y0;
            if (mul * x2 + add == y2 && mul * xh + add == yh) {
                if (!put(out, cap, &n, "    mov rax, rbx\n")) return 0;
                if (mul != 1) {
                    if (!put(out, cap, &n, "    imul rax, ") || !puti(out, cap, &n, mul) || !put(out, cap, &n, "\n")) return 0;
                }
                if (add > 0) { if (!put(out, cap, &n, "    add rax, ") || !puti(out, cap, &n, add) || !put(out, cap, &n, "\n")) return 0; }
                else if (add < 0) { if (!put(out, cap, &n, "    sub rax, ") || !puti(out, cap, &n, -add) || !put(out, cap, &n, "\n")) return 0; }
            } else if (!masm_compile_formula(g_rule[rid].formula, out, cap, &n)) return 0;
        }
        if (!put(out, cap, &n, "    ret\n") || !put(out, cap, &n, g_rule[rid].name) || !put(out, cap, &n, " ENDP\nEND\n")) return 0;
        return 1;
    }
    if (!put(out, cap, &n, "long ") || !put(out, cap, &n, g_rule[rid].name) || !put(out, cap, &n, "(")) return 0;
    if (!args[0]) { if (!put(out, cap, &n, "void")) return 0; }
    else {
        const char *p = args; u32 k = 0;
        while (*p) {
            if (k) { if (!put(out, cap, &n, ", ")) return 0; }
            if (!put(out, cap, &n, "long ")) return 0;
            while (*p && *p != ',') { char one[2]; one[0] = *p++; one[1] = 0; if (!put(out, cap, &n, one)) return 0; }
            if (*p == ',') p++;
            k++;
        }
    }
    if (!put(out, cap, &n, ") {\n    return ")) return 0;
    if (!put_formula_lang(rid, "c", out, cap, &n)) return 0;
    return put(out, cap, &n, ";\n}\n");
}

int gv3_prog_intel_emit(const char *name, const char *lang, char *out, u32 cap) {
    int rid;
    i64 y = 0, z = 0, x = 5;
    if (out && cap) out[0] = 0;
    if (!name || !name[0] || !lang || !lang[0] || !out || cap < 16) return 0;
    if (!load_rules()) return 0;
    rid = find_rule(name);
    if (rid < 0) return 0;
    if (g_rule[rid].nargs == 1) {
        if (!eval_formula(g_rule[rid].formula, &x, 1, &y) || !eval_formula(g_rule[rid].formula, &x, 1, &z) || y != z)
            return 0;
    }
    return emit_c_like(rid, lang, out, cap);
}

static int starts_with(const char *s, const char *pre) {
    if (!s || !pre) return 0;
    while (*pre) {
        if (lowc(*s) != lowc(*pre)) return 0;
        s++; pre++;
    }
    return 1;
}

static int last_ident(const char *in, char *id, u32 cap) {
    u32 n = 0, i = 0, start = 0, lastn = 0, laststart = 0;
    if (!in || !id || cap < 2) return 0;
    id[0] = 0;
    while (in[i]) {
        char c = in[i];
        int idc = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' ||
            (n && c >= '0' && c <= '9');
        if (idc) {
            if (!n) start = i;
            n++;
        } else if (n) {
            lastn = n; laststart = start; n = 0;
        }
        i++;
    }
    if (n) { lastn = n; laststart = start; }
    if (!lastn || lastn + 1 > cap) return 0;
    for (i = 0; i < lastn; i++) id[i] = lowc(in[laststart + i]);
    id[lastn] = 0;
    return ident_ok(id);
}

static int emit_call(int rid, char *out, u32 cap) {
    u32 n = 0;
    const char *args = g_rule[rid].args;
    if (!put(out, cap, &n, g_rule[rid].name) || !put(out, cap, &n, "(")) return 0;
    if (args[0] && !put(out, cap, &n, args)) return 0;
    return put(out, cap, &n, ")");
}

int gv3_prog_intel_complete(const char *prefix, char *out, u32 cap) {
    static const char *kw[] = {
        "break", "case", "char", "const", "continue", "default", "do", "double",
        "else", "enum", "extern", "float", "for", "goto", "if", "int", "long",
        "return", "short", "signed", "sizeof", "static", "struct", "switch",
        "typedef", "union", "unsigned", "void", "volatile", "while", 0
    };
    char id[PI_NAME];
    u32 i, hits = 0, khits = 0;
    int rid = -1, kid = -1;
    if (out && cap) out[0] = 0;
    if (!prefix || !out || cap < 8) return 0;
    if (!last_ident(prefix, id, sizeof id)) return 0;
    load_rules();
    for (i = 0; i < g_nr; i++) {
        if (ieq(g_rule[i].name, id)) {
            rid = (int)i; hits = 1; break;
        }
        if (starts_with(g_rule[i].name, id)) {
            rid = (int)i; hits++;
        }
    }
    if (hits == 1 && rid >= 0) {
        if (ieq(g_rule[rid].name, id)) return emit_call(rid, out, cap);
        {
            u32 n = 0;
            return put(out, cap, &n, g_rule[rid].name);
        }
    }
    if (hits > 1) return 0;
    for (i = 0; kw[i]; i++) {
        if (ieq(kw[i], id) || starts_with(kw[i], id)) {
            kid = (int)i; khits++;
            if (ieq(kw[i], id)) { khits = 1; break; }
        }
    }
    if (khits == 1 && kid >= 0) {
        u32 n = 0;
        return put(out, cap, &n, kw[kid]);
    }
    return 0;
}

int gv3_prog_intel_complete_src(const char *src, const char *prefix, char *out, u32 cap) {
    char id[PI_NAME], hit[PI_NAME];
    u32 i = 0, n = 0, hits = 0, start;
    if (out && cap) out[0] = 0;
    if (!src || !prefix || !out || cap < 8) return 0;
    if (gv3_prog_intel_complete(prefix, out, cap) && out[0]) return 1;
    if (!last_ident(prefix, id, sizeof id)) return 0;
    hit[0] = 0;
    while (src[i]) {
        char c = src[i];
        int idc = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' ||
            (n && c >= '0' && c <= '9');
        if (idc) {
            if (!n) start = i;
            n++;
            i++;
            continue;
        }
        if (n) {
            char cand[PI_NAME];
            u32 k, same = 1;
            if (n < PI_NAME) {
                for (k = 0; k < n; k++) cand[k] = lowc(src[start + k]);
                cand[n] = 0;
                if (ident_ok(cand) && starts_with(cand, id)) {
                    if (!hits) {
                        for (k = 0; k <= n; k++) hit[k] = cand[k];
                        hits = 1;
                    } else {
                        for (k = 0; hit[k] || cand[k]; k++) if (hit[k] != cand[k]) { same = 0; break; }
                        if (!same) hits++;
                    }
                }
            }
            n = 0;
        }
        i++;
    }
    if (n && n < PI_NAME) {
        char cand[PI_NAME];
        u32 k, same = 1;
        for (k = 0; k < n; k++) cand[k] = lowc(src[start + k]);
        cand[n] = 0;
        if (ident_ok(cand) && starts_with(cand, id)) {
            if (!hits) {
                for (k = 0; k <= n; k++) hit[k] = cand[k];
                hits = 1;
            } else {
                for (k = 0; hit[k] || cand[k]; k++) if (hit[k] != cand[k]) { same = 0; break; }
                if (!same) hits++;
            }
        }
    }
    if (hits == 1 && hit[0]) {
        n = 0;
        return put(out, cap, &n, hit);
    }
    return 0;
}

int gv3_prog_intel_known(const char *name) {
    if (!name || !name[0]) return 0;
    if (!load_rules()) return 0;
    return find_rule(name) >= 0;
}

u32 gv3_prog_intel_count(void) {
    if (!load_rules()) return 0;
    return g_nr;
}

int gv3_prog_intel_nth(u32 i, char *name, u32 cap) {
    u32 n = 0;
    if (!name || cap < 2) return 0;
    name[0] = 0;
    if (!load_rules() || i >= g_nr) return 0;
    while (g_rule[i].name[n] && n + 1 < cap) {
        name[n] = g_rule[i].name[n];
        n++;
    }
    name[n] = 0;
    return name[0] != 0;
}

u32 gv3_prog_intel_arity(const char *name) {
    int rid;
    if (!name || !name[0] || !load_rules()) return 0;
    rid = find_rule(name);
    if (rid < 0) return 0;
    return g_rule[rid].nargs;
}

int gv3_prog_intel_eval(const char *name, const i64 *args, u32 nargs, i64 *out) {
    int rid;
    i64 y = 0, z = 0;
    if (!name || !name[0] || !out || !load_rules()) return 0;
    rid = find_rule(name);
    if (rid < 0 || g_rule[rid].nargs != nargs) return 0;
    if (!eval_formula(g_rule[rid].formula, args, nargs, &y)) return 0;
    if (!eval_formula(g_rule[rid].formula, args, nargs, &z) || z != y) return 0;
    *out = y;
    return 1;
}

static int skip_word(const char **ps, char *w, u32 cap) {
    u32 n = 0;
    const char *s;
    if (!ps || !*ps || !w || cap < 2) return 0;
    s = *ps;
    while (*s == ' ' || *s == '\t') s++;
    if (!*s) { *ps = s; w[0] = 0; return 0; }
    while (*s && *s != ' ' && *s != '\t' && n + 1 < cap) w[n++] = *s++;
    w[n] = 0;
    *ps = s;
    return n != 0;
}

static int parse_i64_tok(const char *s, i64 *out) {
    u64 v = 0; int neg = 0, digits = 0;
    if (!s || !out || !s[0]) return 0;
    if (*s == '-') { neg = 1; s++; }
    while (*s >= '0' && *s <= '9') {
        int d = *s - '0';
        if (v > (9223372036854775807ull - (u64)d) / 10ull) return 0;
        v = v * 10ull + (u64)d;
        s++; digits++;
    }
    if (*s || !digits) return 0;
    if (neg) {
        if (v > 9223372036854775808ull) return 0;
        *out = (i64)(0 - v);
    } else *out = (i64)v;
    return 1;
}

static int persist_rule(const char *name, const char *formula) {
    char block[320];
    u32 n = 0;
    if (!ident_ok(name) || !formula || !formula[0]) return 0;
    if (!put(block, sizeof block, &n, "REC latent ") || !put(block, sizeof block, &n, name) || !put(block, sizeof block, &n, "\n")) return 0;
    if (!put(block, sizeof block, &n, "rule ") || !put(block, sizeof block, &n, name) || !put(block, sizeof block, &n, "(x)=") ||
        !put(block, sizeof block, &n, formula) || !put(block, sizeof block, &n, "\n")) return 0;
    if (!put(block, sizeof block, &n, "procedure ") || !put(block, sizeof block, &n, name) || !put(block, sizeof block, &n, "\nENDREC\n")) return 0;
    if (gv3_intel_bytes() + n > 52428800ull) return 0;
    return gv3_intel_append(block, n);
}

static int put_coef_term(char *f, u32 cap, u32 *n, i64 coef, const char *var, int *first) {
    i64 mag;
    if (!coef) return 1;
    mag = coef < 0 ? -coef : coef;
    if (!*first) {
        if (coef > 0) { if (!put(f, cap, n, "+")) return 0; }
        else if (!put(f, cap, n, "-")) return 0;
    } else if (coef < 0) {
        if (!put(f, cap, n, "-")) return 0;
    }
    *first = 0;
    if (!var || mag != 1) {
        if (!puti(f, cap, n, mag)) return 0;
        if (var && !put(f, cap, n, "*")) return 0;
    }
    if (var && !put(f, cap, n, var)) return 0;
    return 1;
}

static int build_poly(i64 a, i64 b, i64 c, char *f, u32 cap) {
    u32 n = 0; int first = 1;
    if (!f || cap < 8) return 0;
    f[0] = 0;
    if (!a && !b && !c) return put(f, cap, &n, "0");
    if (a && !put_coef_term(f, cap, &n, a, "x*x", &first)) return 0;
    if (b && !put_coef_term(f, cap, &n, b, "x", &first)) return 0;
    if (c && !put_coef_term(f, cap, &n, c, 0, &first)) return 0;
    return f[0] != 0;
}

static int fit_obs(const i64 *xs, const i64 *ys, u32 n, const char *formula) {
    u32 i;
    i64 got = 0;
    if (!xs || !ys || !formula || n < 2) return 0;
    for (i = 0; i < n; i++) {
        if (!eval_formula(formula, &xs[i], 1, &got) || got != ys[i]) return 0;
    }
    return 1;
}

static int copy_form(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || cap < 2 || !s) return 0;
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
    return s[i] == 0;
}

static int seen_x(const i64 *xs, u32 n, i64 x) {
    u32 i;
    for (i = 0; i < n; i++) if (xs[i] == x) return 1;
    return 0;
}

static int cand_add(char cands[][PI_FORM], u32 *nc, const char *f) {
    u32 i;
    if (!cands || !nc || !f || !f[0] || *nc >= 8) return 0;
    for (i = 0; i < *nc; i++) if (ieq(cands[i], f)) return 1;
    if (!copy_form(cands[*nc], PI_FORM, f)) return 0;
    (*nc)++;
    return 1;
}

static int cand_unique(char cands[][PI_FORM], u32 nc, const i64 *xs, u32 nobs, char *formula, u32 fcap) {
    static const i64 probes[] = { -7, -5, -3, -1, 0, 4, 6, 8, 9, 11, 13, 19 };
    u32 i, j, p;
    i64 ya = 0, yb = 0;
    if (!nc || !formula) return 0;
    for (i = 0; i < nc; i++) {
        for (j = i + 1; j < nc; j++) {
            for (p = 0; p < 12; p++) {
                if (seen_x(xs, nobs, probes[p])) continue;
                if (!eval_formula(cands[i], &probes[p], 1, &ya) || !eval_formula(cands[j], &probes[p], 1, &yb))
                    continue;
                if (ya != yb) return 0;
            }
        }
    }
    return copy_form(formula, fcap, cands[0]);
}

static int idiv_exact(i64 num, i64 den, i64 *out) {
    if (!den || !out) return 0;
    if (num % den) return 0;
    if (den == -1 && num == (-9223372036854775807LL - 1)) return 0;
    *out = num / den;
    return 1;
}

static int det3(i64 a00, i64 a01, i64 a02, i64 a10, i64 a11, i64 a12, i64 a20, i64 a21, i64 a22, i64 *out) {
    i64 m00, m01, m02, t0, t1, t2, s;
    if (!out) return 0;
    if (!imul(a11, a22, &m00) || !imul(a12, a21, &t0) || !isub(m00, t0, &m00)) return 0;
    if (!imul(a10, a22, &m01) || !imul(a12, a20, &t1) || !isub(m01, t1, &m01)) return 0;
    if (!imul(a10, a21, &m02) || !imul(a11, a20, &t2) || !isub(m02, t2, &m02)) return 0;
    if (!imul(a00, m00, &t0) || !imul(a01, m01, &t1) || !imul(a02, m02, &t2)) return 0;
    if (!isub(t0, t1, &s) || !iadd(s, t2, out)) return 0;
    return 1;
}

static int solve_quad(i64 x0, i64 y0, i64 x1, i64 y1, i64 x2, i64 y2, i64 *a, i64 *b, i64 *c) {
    i64 x0s, x1s, x2s, det, da, db, dc, ax, bx;
    if (!a || !b || !c) return 0;
    if (x0 == x1 || x0 == x2 || x1 == x2) return 0;
    if (!imul(x0, x0, &x0s) || !imul(x1, x1, &x1s) || !imul(x2, x2, &x2s)) return 0;
    if (!det3(x0s, x0, 1, x1s, x1, 1, x2s, x2, 1, &det) || !det) return 0;
    if (!det3(y0, x0, 1, y1, x1, 1, y2, x2, 1, &da) || !idiv_exact(da, det, a)) return 0;
    if (!det3(x0s, y0, 1, x1s, y1, 1, x2s, y2, 1, &db) || !idiv_exact(db, det, b)) return 0;
    if (!det3(x0s, x0, y0, x1s, x1, y1, x2s, x2, y2, &dc) || !idiv_exact(dc, det, c)) return 0;
    if (!imul(*a, x0s, &ax) || !imul(*b, x0, &bx) || !iadd(ax, bx, &ax) || !iadd(ax, *c, &ax) || ax != y0) return 0;
    return 1;
}

int gv3_prog_intel_latent(const char *args, char *prog, u32 cap, char *formula, u32 fcap) {
    char name[PI_NAME], w[24];
    const char *p = args;
    i64 xs[8], ys[8];
    u32 n = 0, i, j;
    i64 a = 0, b = 0, c = 0, dx, dy;
    int fitted = 0;
    if (prog && cap) prog[0] = 0;
    if (formula && fcap) formula[0] = 0;
    if (!args || !prog || !formula || cap < 16 || fcap < 8) return 0;
    if (!skip_word(&p, name, sizeof name) || !ident_ok(name)) return 0;
    while (skip_word(&p, w, sizeof w)) {
        i64 x, y;
        if (!ieq(w, "obs")) return 0;
        if (!skip_word(&p, w, sizeof w) || !parse_i64_tok(w, &x)) return 0;
        if (!skip_word(&p, w, sizeof w) || !parse_i64_tok(w, &y)) return 0;
        if (n >= 8) return 0;
        for (i = 0; i < n; i++) if (xs[i] == x && ys[i] != y) return 0;
        xs[n] = x; ys[n] = y; n++;
    }
    if (n < 3) return 0;
    for (i = 0; i < n; i++) for (j = i + 1; j < n; j++) if (xs[i] == xs[j] && ys[i] != ys[j]) return 0;
    load_rules();
    if (find_rule(name) >= 0) return 0;
    {
        char cands[8][PI_FORM];
        u32 nc = 0;
        c = ys[0];
        fitted = 1;
        for (i = 1; i < n; i++) if (ys[i] != c) { fitted = 0; break; }
        if (fitted && build_poly(0, 0, c, formula, fcap) && fit_obs(xs, ys, n, formula)) cand_add(cands, &nc, formula);
        fitted = 1;
        for (i = 0; i < n; i++) if (ys[i] != xs[i]) { fitted = 0; break; }
        if (fitted && build_poly(0, 1, 0, formula, fcap) && fit_obs(xs, ys, n, formula)) cand_add(cands, &nc, formula);
        fitted = 0;
        for (i = 0; i < n && !fitted; i++) {
            if (!xs[i]) { if (ys[i]) { fitted = -1; break; } continue; }
            if (!idiv_exact(ys[i], xs[i], &b)) { fitted = -1; break; }
            fitted = 1;
        }
        if (fitted == 1) {
            for (i = 0; i < n; i++) {
                i64 got = 0;
                if (!imul(b, xs[i], &got) || got != ys[i]) { fitted = 0; break; }
            }
            if (fitted && build_poly(0, b, 0, formula, fcap) && fit_obs(xs, ys, n, formula)) cand_add(cands, &nc, formula);
        }
        fitted = 0;
        for (i = 0; i < n && !fitted; i++) {
            for (j = i + 1; j < n; j++) {
                if (xs[i] == xs[j]) continue;
                if (!isub(xs[j], xs[i], &dx) || !isub(ys[j], ys[i], &dy) || !idiv_exact(dy, dx, &b)) { fitted = -1; break; }
                if (!imul(b, xs[i], &c) || !isub(ys[i], c, &c)) { fitted = -1; break; }
                fitted = 1;
                break;
            }
        }
        if (fitted == 1 && build_poly(0, b, c, formula, fcap) && fit_obs(xs, ys, n, formula)) cand_add(cands, &nc, formula);
        fitted = 1;
        for (i = 0; i < n; i++) {
            i64 ax;
            if (xs[i] == (-9223372036854775807LL - 1)) { fitted = 0; break; }
            ax = xs[i] < 0 ? -xs[i] : xs[i];
            if (ys[i] != ax) { fitted = 0; break; }
        }
        if (fitted && copy_form(formula, fcap, "abs(x)") && fit_obs(xs, ys, n, formula)) cand_add(cands, &nc, formula);
        fitted = 1;
        for (i = 0; i < n; i++) {
            i64 rx = xs[i] < 0 ? 0 : xs[i];
            if (ys[i] != rx) { fitted = 0; break; }
        }
        if (fitted && copy_form(formula, fcap, "relu(x)") && fit_obs(xs, ys, n, formula)) cand_add(cands, &nc, formula);
        fitted = 1;
        for (i = 0; i < n; i++) {
            i64 sx = 0;
            if (!imul(xs[i], xs[i], &sx) || ys[i] != sx) { fitted = 0; break; }
        }
        if (fitted && copy_form(formula, fcap, "sq(x)") && fit_obs(xs, ys, n, formula)) cand_add(cands, &nc, formula);
        if (n >= 4) {
            fitted = 0;
            for (i = 0; i < n && !fitted; i++) {
                for (j = i + 1; j < n && !fitted; j++) {
                    u32 k;
                    if (xs[i] == xs[j]) continue;
                    for (k = j + 1; k < n; k++) {
                        if (xs[k] == xs[i] || xs[k] == xs[j]) continue;
                        if (solve_quad(xs[i], ys[i], xs[j], ys[j], xs[k], ys[k], &a, &b, &c) &&
                            build_poly(a, b, c, formula, fcap) && fit_obs(xs, ys, n, formula)) {
                            cand_add(cands, &nc, formula);
                            fitted = 1; break;
                        }
                    }
                }
            }
        }
        if (!cand_unique(cands, nc, xs, n, formula, fcap)) return 0;
    }
    if (!persist_rule(name, formula)) return 0;
    if (!load_rules()) return 0;
    {
        int rid = find_rule(name);
        if (rid < 0) return 0;
        return emit_c_like(rid, "c", prog, cap);
    }
}

static int emit_c_rule(int rid, char *out, u32 cap, u32 *n) {
    const char *args = g_rule[rid].args;
    if (!put(out, cap, n, "long ") || !put(out, cap, n, g_rule[rid].name) || !put(out, cap, n, "(")) return 0;
    if (!args[0]) { if (!put(out, cap, n, "void")) return 0; }
    else {
        const char *p = args; u32 k = 0;
        while (*p) {
            if (k) { if (!put(out, cap, n, ", ")) return 0; }
            if (!put(out, cap, n, "long ")) return 0;
            while (*p && *p != ',') { char one[2]; one[0] = *p++; one[1] = 0; if (!put(out, cap, n, one)) return 0; }
            if (*p == ',') p++;
            k++;
        }
    }
    if (!put(out, cap, n, ") {\n    return ")) return 0;
    if (!put_formula_lang(rid, "c", out, cap, n)) return 0;
    return put(out, cap, n, ";\n}\n");
}

int gv3_prog_intel_compose(const char *args, char *prog, u32 cap, char *formula, u32 fcap) {
    char neu[PI_NAME], inner[PI_NAME], outer[PI_NAME];
    const char *p = args;
    int ri, ro, rn;
    u32 n = 0;
    i64 x, y, z, chk;
    if (prog && cap) prog[0] = 0;
    if (formula && fcap) formula[0] = 0;
    if (!args || !prog || !formula || cap < 32 || fcap < 16) return 0;
    if (!skip_word(&p, neu, sizeof neu) || !skip_word(&p, inner, sizeof inner) || !skip_word(&p, outer, sizeof outer)) return 0;
    if (!ident_ok(neu) || !ident_ok(inner) || !ident_ok(outer)) return 0;
    if (ieq(neu, inner) || ieq(neu, outer)) return 0;
    if (!load_rules()) return 0;
    if (find_rule(neu) >= 0) return 0;
    ri = find_rule(inner); ro = find_rule(outer);
    if (ri < 0 || ro < 0) return 0;
    if (g_rule[ri].nargs != 1 || g_rule[ro].nargs != 1) return 0;
    if (!put(formula, fcap, &n, outer) || !put(formula, fcap, &n, "(") || !put(formula, fcap, &n, inner) ||
        !put(formula, fcap, &n, "(x))")) return 0;
    x = 2; y = 0; z = 0; chk = 0;
    if (!eval_formula(g_rule[ri].formula, &x, 1, &y) || !eval_formula(g_rule[ro].formula, &y, 1, &z)) return 0;
    if (!persist_rule(neu, formula)) return 0;
    if (!load_rules()) return 0;
    rn = find_rule(neu);
    ri = find_rule(inner); ro = find_rule(outer);
    if (rn < 0 || ri < 0 || ro < 0) return 0;
    if (!eval_formula(g_rule[rn].formula, &x, 1, &chk) || chk != z) return 0;
    x = 5; y = 0; z = 0; chk = 0;
    if (!eval_formula(g_rule[ri].formula, &x, 1, &y) || !eval_formula(g_rule[ro].formula, &y, 1, &z)) return 0;
    if (!eval_formula(g_rule[rn].formula, &x, 1, &chk) || chk != z) return 0;
    n = 0;
    if (!emit_c_rule(ri, prog, cap, &n) || !put(prog, cap, &n, "\n") || !emit_c_rule(ro, prog, cap, &n) ||
        !put(prog, cap, &n, "\n") || !emit_c_rule(rn, prog, cap, &n)) return 0;
    return 1;
}

int gv3_prog_intel_gap_ready(const char *name) {
    return gv3_prog_intel_known(name);
}

static int model_behavior_rule(const char *name) {
    u32 got = 0;
    char *text, *line, *cur;
    char needle[64];
    u32 n = 0;
    if (!name || !name[0]) return 0;
    if (!put(needle, sizeof needle, &n, "REC behavior ") || !put(needle, sizeof needle, &n, name)) return 0;
    text = gv3_intel_load(&got);
    if (!text) return 0;
    cur = text;
    while ((line = gv_line(&cur)) != 0) {
        if (ieq(line, needle) || (gv_starts(line, needle) && (line[gv_len(needle)] == 0 || line[gv_len(needle)] == ' '))) {
            gv_free(text);
            return 1;
        }
    }
    gv_free(text);
    return 0;
}

int gv3_prog_intel_ask(const char *query, char *answer, u32 cap) {
    char name[PI_NAME], w[24], spec[80], prov[64];
    const char *p = query;
    i64 x = 0, y = 0, z = 0;
    u32 n = 0;
    int rid;
    if (answer && cap) answer[0] = 0;
    if (!query || !answer || cap < 4) return 0;
    if (!skip_word(&p, w, sizeof w)) return 0;
    if (ieq(w, "ask") && !skip_word(&p, w, sizeof w)) return 0;
    if (!ident_ok(w)) return 0;
    {
        u32 i = 0;
        while (w[i] && i + 1 < sizeof name) { name[i] = lowc(w[i]); i++; }
        name[i] = 0;
    }
    if (skip_word(&p, w, sizeof w) && ieq(w, "of")) {
        if (!skip_word(&p, w, sizeof w)) return 0;
    }
    if (!parse_i64_tok(w, &x)) return 0;
    if (skip_word(&p, w, sizeof w)) return 0;
    if (model_behavior_rule(name)) return 0;
    spec[0] = 0; prov[0] = 0;
    if (gv3_skill_memory_lookup(GV3_SKILL_MECHANISM, name, spec, sizeof spec, prov, sizeof prov) &&
        (ieq(prov, "model-behavior") || gv_starts(spec, "relu ") || gv_starts(spec, "sqaff ") ||
         gv_starts(spec, "absaff ") || gv_starts(spec, "linear ") || gv_starts(spec, "matvec ")))
        return 0;
    if (!load_rules()) return 0;
    rid = find_rule(name);
    if (rid < 0 || g_rule[rid].nargs != 1) return 0;
    if (!eval_formula(g_rule[rid].formula, &x, 1, &y)) return 0;
    if (!eval_formula(g_rule[rid].formula, &x, 1, &z) || z != y) return 0;
    if (!puti(answer, cap, &n, y) || !put(answer, cap, &n, ".")) return 0;
    return 1;
}
