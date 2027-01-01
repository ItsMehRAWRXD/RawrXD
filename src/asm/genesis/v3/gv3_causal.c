/* Bounded causal rules, forward queries, and simple counterfactuals.
   Answers are computed from the supplied model. No held-out answers are
   stored. Kernel32 only. No CRT. Cycles, unknown names, conflicts, and
   underdetermined queries fail closed.
*/
#include "gv3_causal.h"

enum { VAL_FALSE = 0, VAL_TRUE = 1, VAL_UNK = 2 };

static void cz_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static int cz_eq(const char *a, const char *b)
{
    u32 i = 0;
    if (!a || !b)
        return 0;
    while (a[i] && b[i] && a[i] == b[i])
        i++;
    return a[i] == 0 && b[i] == 0;
}

static int cz_name_ok(const char *s)
{
    u32 n = 0;
    int c;
    if (!s || !s[0])
        return 0;
    c = (unsigned char)s[0];
    if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'))
        return 0;
    while (s[n]) {
        c = (unsigned char)s[n];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '_'))
            return 0;
        n++;
        if (n >= GV3_CAUSAL_NAME)
            return 0;
    }
    return 1;
}

static void cz_copy_name(char *d, const char *s)
{
    u32 i = 0;
    while (s[i] && i + 1 < GV3_CAUSAL_NAME) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
}

static int cz_find(const Gv3Causal *m, const char *name)
{
    u32 i;
    if (!m || !name)
        return -1;
    for (i = 0; i < m->nvar; i++) {
        if (cz_eq(m->name[i], name))
            return (int)i;
    }
    return -1;
}

static int cz_intern(Gv3Causal *m, const char *name)
{
    int id;
    if (!m)
        return GV3_CAUSAL_INVALID;
    if (!cz_name_ok(name))
        return GV3_CAUSAL_INVALID;
    id = cz_find(m, name);
    if (id >= 0)
        return id;
    if (m->nvar >= GV3_CAUSAL_MAX_VAR)
        return GV3_CAUSAL_CAPACITY;
    cz_copy_name(m->name[m->nvar], name);
    m->obs[m->nvar] = GV3_CAUSAL_UNOBS;
    id = (int)m->nvar;
    m->nvar++;
    return id;
}

static int cz_rule_exists(const Gv3Causal *m, u32 cause, u32 effect)
{
    u32 i;
    for (i = 0; i < m->nrule; i++) {
        if (m->cause[i] == cause && m->effect[i] == effect)
            return 1;
    }
    return 0;
}

static int cz_has_cycle(const Gv3Causal *m)
{
    u8 color[GV3_CAUSAL_MAX_VAR];
    u32 stack[GV3_CAUSAL_MAX_VAR];
    u32 next[GV3_CAUSAL_MAX_VAR];
    u32 sp, v, i, w;
    if (!m)
        return GV3_CAUSAL_INVALID;
    cz_zero(color, sizeof color);
    for (v = 0; v < m->nvar; v++) {
        if (color[v])
            continue;
        sp = 0;
        stack[sp] = v;
        next[sp] = 0;
        color[v] = 1;
        while (sp < GV3_CAUSAL_MAX_VAR) {
            u32 found = 0;
            v = stack[sp];
            for (i = next[sp]; i < m->nrule; i++) {
                if (m->cause[i] != v)
                    continue;
                w = m->effect[i];
                if (w >= m->nvar)
                    return GV3_CAUSAL_INVALID;
                next[sp] = i + 1;
                if (color[w] == 1)
                    return 1;
                if (color[w] == 0) {
                    color[w] = 1;
                    sp++;
                    if (sp >= GV3_CAUSAL_MAX_VAR)
                        return GV3_CAUSAL_INVALID;
                    stack[sp] = w;
                    next[sp] = 0;
                    found = 1;
                    break;
                }
            }
            if (found)
                continue;
            if (i >= m->nrule) {
                color[v] = 2;
                if (sp == 0)
                    break;
                sp--;
            }
        }
    }
    return 0;
}

static int cz_ready(const Gv3Causal *m)
{
    int cyc;
    if (!m)
        return GV3_CAUSAL_INVALID;
    cyc = cz_has_cycle(m);
    if (cyc < 0)
        return cyc;
    if (cyc)
        return GV3_CAUSAL_CYCLE;
    return GV3_CAUSAL_OK;
}

static int cz_need(const Gv3Causal *m, const char *name, int *id)
{
    int rc;
    rc = cz_ready(m);
    if (rc != GV3_CAUSAL_OK)
        return rc;
    if (!cz_name_ok(name))
        return GV3_CAUSAL_INVALID;
    *id = cz_find(m, name);
    if (*id < 0)
        return GV3_CAUSAL_UNKNOWN;
    return GV3_CAUSAL_OK;
}

static int cz_eval(const Gv3Causal *m, const u8 *obs, u8 *val)
{
    u32 indeg[GV3_CAUSAL_MAX_VAR];
    u32 queue[GV3_CAUSAL_MAX_VAR];
    u32 qh = 0, qt = 0, seen = 0, i, v, p;
    int any1, anyu, npar, rc;

    rc = cz_ready(m);
    if (rc != GV3_CAUSAL_OK)
        return rc;
    cz_zero(indeg, sizeof indeg);
    for (i = 0; i < m->nrule; i++) {
        if (m->effect[i] >= m->nvar || m->cause[i] >= m->nvar)
            return GV3_CAUSAL_INVALID;
        indeg[m->effect[i]]++;
    }
    for (v = 0; v < m->nvar; v++) {
        if (indeg[v] == 0)
            queue[qt++] = v;
    }
    while (qh < qt) {
        v = queue[qh++];
        seen++;
        any1 = 0;
        anyu = 0;
        npar = 0;
        for (i = 0; i < m->nrule; i++) {
            if (m->effect[i] != v)
                continue;
            npar++;
            p = m->cause[i];
            if (val[p] == VAL_TRUE)
                any1 = 1;
            else if (val[p] == VAL_UNK)
                anyu = 1;
        }
        if (obs[v] == GV3_CAUSAL_OBS1) {
            val[v] = VAL_TRUE;
        } else if (obs[v] == GV3_CAUSAL_OBS0) {
            if (any1)
                return GV3_CAUSAL_CONFLICT;
            val[v] = VAL_FALSE;
        } else if (any1) {
            val[v] = VAL_TRUE;
        } else if (anyu) {
            val[v] = VAL_UNK;
        } else if (npar == 0) {
            val[v] = VAL_UNK;
        } else {
            val[v] = VAL_FALSE;
        }
        for (i = 0; i < m->nrule; i++) {
            if (m->cause[i] != v)
                continue;
            if (indeg[m->effect[i]] == 0)
                return GV3_CAUSAL_INVALID;
            indeg[m->effect[i]]--;
            if (indeg[m->effect[i]] == 0)
                queue[qt++] = m->effect[i];
        }
    }
    if (seen != m->nvar)
        return GV3_CAUSAL_CYCLE;
    return GV3_CAUSAL_OK;
}

static int cz_path(const Gv3Causal *m, u32 from, u32 to)
{
    u8 seen[GV3_CAUSAL_MAX_VAR];
    u32 stack[GV3_CAUSAL_MAX_VAR];
    u32 sp = 0, v, i, w;
    cz_zero(seen, sizeof seen);
    stack[sp++] = from;
    seen[from] = 1;
    while (sp) {
        v = stack[--sp];
        for (i = 0; i < m->nrule; i++) {
            if (m->cause[i] != v)
                continue;
            w = m->effect[i];
            if (w == to)
                return 1;
            if (!seen[w]) {
                seen[w] = 1;
                stack[sp++] = w;
            }
        }
    }
    return 0;
}

static void cz_descendants(const Gv3Causal *m, u32 root, u8 *mark)
{
    u32 stack[GV3_CAUSAL_MAX_VAR];
    u32 sp = 0, v, i, w;
    cz_zero(mark, GV3_CAUSAL_MAX_VAR);
    stack[sp++] = root;
    mark[root] = 1;
    while (sp) {
        v = stack[--sp];
        for (i = 0; i < m->nrule; i++) {
            if (m->cause[i] != v)
                continue;
            w = m->effect[i];
            if (!mark[w]) {
                mark[w] = 1;
                stack[sp++] = w;
            }
        }
    }
    mark[root] = 0;
}

void gv3_causal_init(Gv3Causal *m)
{
    if (!m)
        return;
    cz_zero(m, sizeof *m);
}

int gv3_causal_name_ok(const char *name)
{
    return cz_name_ok(name);
}

int gv3_causal_find(const Gv3Causal *m, const char *name)
{
    if (!cz_name_ok(name))
        return -1;
    return cz_find(m, name);
}

int gv3_causal_add_var(Gv3Causal *m, const char *name)
{
    int id = cz_intern(m, name);
    return id < 0 ? id : GV3_CAUSAL_OK;
}

int gv3_causal_add_rule(Gv3Causal *m, const char *cause, const char *effect)
{
    int a, b;
    if (!m)
        return GV3_CAUSAL_INVALID;
    a = cz_intern(m, cause);
    if (a < 0)
        return a;
    b = cz_intern(m, effect);
    if (b < 0)
        return b;
    if (cz_rule_exists(m, (u32)a, (u32)b))
        return GV3_CAUSAL_OK;
    if (m->nrule >= GV3_CAUSAL_MAX_RULE)
        return GV3_CAUSAL_CAPACITY;
    m->cause[m->nrule] = (u32)a;
    m->effect[m->nrule] = (u32)b;
    m->nrule++;
    return GV3_CAUSAL_OK;
}

int gv3_causal_observe(Gv3Causal *m, const char *var, int value)
{
    int id;
    u8 want;
    if (!m)
        return GV3_CAUSAL_INVALID;
    if (value != 0 && value != 1)
        return GV3_CAUSAL_INVALID;
    if (!cz_name_ok(var))
        return GV3_CAUSAL_INVALID;
    id = cz_find(m, var);
    if (id < 0)
        return GV3_CAUSAL_UNKNOWN;
    want = value ? (u8)GV3_CAUSAL_OBS1 : (u8)GV3_CAUSAL_OBS0;
    if (m->obs[id] != GV3_CAUSAL_UNOBS && m->obs[id] != want)
        return GV3_CAUSAL_CONFLICT;
    m->obs[id] = want;
    return GV3_CAUSAL_OK;
}

int gv3_causal_cyclic(const Gv3Causal *m)
{
    return cz_has_cycle(m);
}

int gv3_causal_causes(const Gv3Causal *m, const char *from, const char *to)
{
    int a, b, rc;
    rc = cz_need(m, from, &a);
    if (rc != GV3_CAUSAL_OK)
        return rc;
    rc = cz_need(m, to, &b);
    if (rc != GV3_CAUSAL_OK)
        return rc;
    return cz_path(m, (u32)a, (u32)b) ? GV3_CAUSAL_OK : GV3_CAUSAL_NO;
}

int gv3_causal_holds(const Gv3Causal *m, const char *var, int *value)
{
    u8 val[GV3_CAUSAL_MAX_VAR];
    int id, rc;
    if (!value)
        return GV3_CAUSAL_INVALID;
    rc = cz_need(m, var, &id);
    if (rc != GV3_CAUSAL_OK)
        return rc;
    cz_zero(val, sizeof val);
    rc = cz_eval(m, m->obs, val);
    if (rc != GV3_CAUSAL_OK)
        return rc;
    if (val[id] == VAL_UNK)
        return GV3_CAUSAL_UNDERDET;
    *value = val[id] == VAL_TRUE ? 1 : 0;
    return GV3_CAUSAL_OK;
}

int gv3_causal_counterfactual(const Gv3Causal *m, const char *absent, const char *query, int *still_holds)
{
    u8 fact[GV3_CAUSAL_MAX_VAR];
    u8 obs[GV3_CAUSAL_MAX_VAR];
    u8 desc[GV3_CAUSAL_MAX_VAR];
    u8 val[GV3_CAUSAL_MAX_VAR];
    int ia, iq, rc;
    u32 i;
    if (!still_holds)
        return GV3_CAUSAL_INVALID;
    rc = cz_need(m, absent, &ia);
    if (rc != GV3_CAUSAL_OK)
        return rc;
    rc = cz_need(m, query, &iq);
    if (rc != GV3_CAUSAL_OK)
        return rc;
    cz_zero(fact, sizeof fact);
    rc = cz_eval(m, m->obs, fact);
    if (rc != GV3_CAUSAL_OK)
        return rc;
    if (fact[ia] == VAL_UNK)
        return GV3_CAUSAL_UNDERDET;
    if (fact[ia] != VAL_TRUE)
        return GV3_CAUSAL_INVALID;
    for (i = 0; i < m->nvar; i++)
        obs[i] = m->obs[i];
    cz_descendants(m, (u32)ia, desc);
    for (i = 0; i < m->nvar; i++) {
        if (desc[i])
            obs[i] = GV3_CAUSAL_UNOBS;
    }
    obs[ia] = GV3_CAUSAL_OBS0;
    cz_zero(val, sizeof val);
    rc = cz_eval(m, obs, val);
    if (rc != GV3_CAUSAL_OK)
        return rc;
    if (val[iq] == VAL_UNK)
        return GV3_CAUSAL_UNDERDET;
    *still_holds = val[iq] == VAL_TRUE ? 1 : 0;
    return GV3_CAUSAL_OK;
}

u32 gv3_causal_var_count(const Gv3Causal *m)
{
    return m ? m->nvar : 0;
}

u32 gv3_causal_rule_count(const Gv3Causal *m)
{
    return m ? m->nrule : 0;
}

const char *gv3_causal_var_name(const Gv3Causal *m, u32 i)
{
    if (!m || i >= m->nvar)
        return 0;
    return m->name[i];
}

int gv3_causal_rule_at(const Gv3Causal *m, u32 i, u32 *cause, u32 *effect)
{
    if (!m || !cause || !effect || i >= m->nrule)
        return GV3_CAUSAL_INVALID;
    *cause = m->cause[i];
    *effect = m->effect[i];
    return GV3_CAUSAL_OK;
}

const char *gv3_causal_error(int code)
{
    if (code == GV3_CAUSAL_OK)
        return "ok";
    if (code == GV3_CAUSAL_NO)
        return "no";
    if (code == GV3_CAUSAL_INVALID)
        return "invalid";
    if (code == GV3_CAUSAL_CAPACITY)
        return "capacity";
    if (code == GV3_CAUSAL_CONFLICT)
        return "conflict";
    if (code == GV3_CAUSAL_CYCLE)
        return "cycle";
    if (code == GV3_CAUSAL_UNDERDET)
        return "underdetermined";
    if (code == GV3_CAUSAL_UNKNOWN)
        return "unknown";
    return "error";
}

static char cz_low(int c)
{
    if (c >= 'A' && c <= 'Z')
        return (char)(c + 32);
    return (char)c;
}

static int cz_ieq(const char *a, const char *b)
{
    u32 i = 0;
    if (!a || !b)
        return 0;
    while (a[i] && b[i] && cz_low(a[i]) == cz_low(b[i]))
        i++;
    return a[i] == 0 && b[i] == 0;
}

static int cz_space(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' || c == '.' || c == ';' ||
           c == '?' || c == ':' || c == '"' || c == '\'';
}

typedef struct {
    char t[96][GV3_CAUSAL_NAME];
    u32 n;
} CzToks;

static int cz_tokenize(const char *text, CzToks *tok)
{
    u32 i = 0, k;
    cz_zero(tok, sizeof *tok);
    if (!text || !text[0])
        return GV3_CAUSAL_INVALID;
    while (text[i]) {
        while (text[i] && cz_space(text[i]))
            i++;
        if (!text[i])
            break;
        if (tok->n >= 96)
            return GV3_CAUSAL_CAPACITY;
        k = 0;
        while (text[i] && !cz_space(text[i])) {
            if (k + 1 >= GV3_CAUSAL_NAME)
                return GV3_CAUSAL_INVALID;
            tok->t[tok->n][k++] = cz_low(text[i++]);
        }
        tok->t[tok->n][k] = 0;
        if (k)
            tok->n++;
    }
    return tok->n ? GV3_CAUSAL_OK : GV3_CAUSAL_INVALID;
}

static int cz_skip_fillers(const CzToks *tok, u32 *i)
{
    while (*i < tok->n) {
        const char *w = tok->t[*i];
        if (cz_ieq(w, "the") || cz_ieq(w, "a") || cz_ieq(w, "an") || cz_ieq(w, "then") ||
            cz_ieq(w, "and") || cz_ieq(w, "if") || cz_ieq(w, "does") || cz_ieq(w, "did") ||
            cz_ieq(w, "would") || cz_ieq(w, "will") || cz_ieq(w, "still") || cz_ieq(w, "please"))
            (*i)++;
        else
            break;
    }
    return *i < tok->n;
}

int gv3_causal_build_nl(const char *text, Gv3Causal *m, u32 *qkind, char *qa, u32 acap, char *qb,
                        u32 bcap)
{
    CzToks tok;
    u32 i;
    int rc;
    if (!m || !qkind || !qa || !qb || acap < 2 || bcap < 2)
        return GV3_CAUSAL_INVALID;
    gv3_causal_init(m);
    *qkind = GV3_CAUSAL_Q_NONE;
    qa[0] = 0;
    qb[0] = 0;
    rc = cz_tokenize(text, &tok);
    if (rc != GV3_CAUSAL_OK)
        return rc;
    for (i = 0; i < tok.n; i++) {
        if (cz_ieq(tok.t[i], "causes") || cz_ieq(tok.t[i], "cause")) {
            if (i == 0 || i + 1 >= tok.n)
                return GV3_CAUSAL_INVALID;
            if (!cz_name_ok(tok.t[i - 1]) || !cz_name_ok(tok.t[i + 1]))
                return GV3_CAUSAL_INVALID;
            rc = gv3_causal_add_rule(m, tok.t[i - 1], tok.t[i + 1]);
            if (rc != GV3_CAUSAL_OK)
                return rc;
        }
        if (cz_ieq(tok.t[i], "is") && i && i + 1 < tok.n) {
            int val = -1;
            if (cz_ieq(tok.t[i + 1], "true") || cz_ieq(tok.t[i + 1], "yes") || cz_ieq(tok.t[i + 1], "1"))
                val = 1;
            if (cz_ieq(tok.t[i + 1], "false") || cz_ieq(tok.t[i + 1], "no") || cz_ieq(tok.t[i + 1], "0"))
                val = 0;
            if (val >= 0) {
                if (gv3_causal_find(m, tok.t[i - 1]) < 0) {
                    rc = gv3_causal_add_var(m, tok.t[i - 1]);
                    if (rc != GV3_CAUSAL_OK)
                        return rc;
                }
                rc = gv3_causal_observe(m, tok.t[i - 1], val);
                if (rc != GV3_CAUSAL_OK)
                    return rc;
            }
        }
        if (cz_ieq(tok.t[i], "observe") && i + 2 < tok.n) {
            int val = -1;
            if (cz_ieq(tok.t[i + 2], "1") || cz_ieq(tok.t[i + 2], "true"))
                val = 1;
            if (cz_ieq(tok.t[i + 2], "0") || cz_ieq(tok.t[i + 2], "false"))
                val = 0;
            if (val < 0)
                return GV3_CAUSAL_INVALID;
            if (gv3_causal_find(m, tok.t[i + 1]) < 0) {
                rc = gv3_causal_add_var(m, tok.t[i + 1]);
                if (rc != GV3_CAUSAL_OK)
                    return rc;
            }
            rc = gv3_causal_observe(m, tok.t[i + 1], val);
            if (rc != GV3_CAUSAL_OK)
                return rc;
        }
    }
    for (i = 0; i < tok.n; i++) {
        if (cz_ieq(tok.t[i], "had") && i && i + 1 < tok.n && cz_ieq(tok.t[i + 1], "not")) {
            u32 j;
            u32 na = 0, nb = 0;
            const char *absent = tok.t[i - 1];
            const char *query = 0;
            for (j = i + 2; j < tok.n; j++) {
                if (cz_ieq(tok.t[j], "would") || cz_ieq(tok.t[j], "does")) {
                    u32 k = j + 1;
                    cz_skip_fillers(&tok, &k);
                    if (k < tok.n && cz_name_ok(tok.t[k]))
                        query = tok.t[k];
                }
                if (cz_ieq(tok.t[j], "hold") && j && cz_name_ok(tok.t[j - 1]) &&
                    !cz_ieq(tok.t[j - 1], "still"))
                    query = tok.t[j - 1];
            }
            if (!query) {
                for (j = tok.n; j > 0; j--) {
                    if (cz_name_ok(tok.t[j - 1]) && !cz_ieq(tok.t[j - 1], absent) &&
                        !cz_ieq(tok.t[j - 1], "hold") && !cz_ieq(tok.t[j - 1], "occurred") &&
                        !cz_ieq(tok.t[j - 1], "not") && !cz_ieq(tok.t[j - 1], "had") &&
                        gv3_causal_find(m, tok.t[j - 1]) >= 0) {
                        query = tok.t[j - 1];
                        break;
                    }
                }
            }
            if (!cz_name_ok(absent) || !query)
                return GV3_CAUSAL_INVALID;
            while (absent[na] && na + 1 < acap) {
                qa[na] = absent[na];
                na++;
            }
            qa[na] = 0;
            while (query[nb] && nb + 1 < bcap) {
                qb[nb] = query[nb];
                nb++;
            }
            qb[nb] = 0;
            *qkind = GV3_CAUSAL_Q_CF;
            return m->nvar ? GV3_CAUSAL_OK : GV3_CAUSAL_UNKNOWN;
        }
    }
    for (i = 0; i < tok.n; i++) {
        if ((cz_ieq(tok.t[i], "cause") || cz_ieq(tok.t[i], "causes")) && i && i + 1 < tok.n &&
            *qkind == GV3_CAUSAL_Q_NONE) {
            /* already stored as rule; a trailing question "does A cause B" */
        }
        if (cz_ieq(tok.t[i], "hold") || cz_ieq(tok.t[i], "holds")) {
            u32 k = 0;
            const char *v = 0;
            if (i && cz_name_ok(tok.t[i - 1]) && !cz_ieq(tok.t[i - 1], "still"))
                v = tok.t[i - 1];
            if (!v) {
                u32 j = 0;
                cz_skip_fillers(&tok, &j);
                for (; j < i; j++) {
                    if (cz_name_ok(tok.t[j]) && gv3_causal_find(m, tok.t[j]) >= 0)
                        v = tok.t[j];
                }
            }
            if (!v)
                return GV3_CAUSAL_UNKNOWN;
            while (v[k] && k + 1 < acap) {
                qa[k] = v[k];
                k++;
            }
            qa[k] = 0;
            *qkind = GV3_CAUSAL_Q_HOLDS;
            return GV3_CAUSAL_OK;
        }
    }
    if (m->nvar && *qkind == GV3_CAUSAL_Q_NONE) {
        /* default query: last named variable holds? */
        u32 k = 0;
        const char *v = m->name[m->nvar - 1];
        while (v[k] && k + 1 < acap) {
            qa[k] = v[k];
            k++;
        }
        qa[k] = 0;
        *qkind = GV3_CAUSAL_Q_HOLDS;
        return GV3_CAUSAL_OK;
    }
    return GV3_CAUSAL_UNKNOWN;
}

int gv3_causal_query_nl(const char *text, int *value, u32 *conf)
{
    Gv3Causal m;
    u32 qkind = 0;
    char qa[GV3_CAUSAL_NAME];
    char qb[GV3_CAUSAL_NAME];
    int rc, v = 0;
    if (!value)
        return GV3_CAUSAL_INVALID;
    if (conf)
        *conf = 0;
    rc = gv3_causal_build_nl(text, &m, &qkind, qa, sizeof qa, qb, sizeof qb);
    if (rc != GV3_CAUSAL_OK)
        return rc;
    if (qkind == GV3_CAUSAL_Q_CF)
        rc = gv3_causal_counterfactual(&m, qa, qb, &v);
    else if (qkind == GV3_CAUSAL_Q_CAUSES)
        rc = gv3_causal_causes(&m, qa, qb);
    else
        rc = gv3_causal_holds(&m, qa, &v);
    if (rc == GV3_CAUSAL_UNDERDET || rc == GV3_CAUSAL_UNKNOWN) {
        if (conf)
            *conf = 0;
        return rc;
    }
    if (rc != GV3_CAUSAL_OK && rc != GV3_CAUSAL_NO)
        return rc;
    if (qkind == GV3_CAUSAL_Q_CAUSES)
        v = (rc == GV3_CAUSAL_OK) ? 1 : 0;
    *value = v;
    if (conf)
        *conf = 1000;
    return GV3_CAUSAL_OK;
}
