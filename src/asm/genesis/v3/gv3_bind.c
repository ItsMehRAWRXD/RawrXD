/* Bind quantities, rates, durations and percents from tokens.
   Percent scratch is heap-local. Retained rule names come from the TLS intel bind. */
#include "gv3_sem.h"
#include "gv3_intel.h"

static int name_eq_span(const char *q, const char *name, u32 n) {
    u32 i;
    if (!q || !name || !n) return 0;
    for (i = 0; i < n; i++) {
        char a = q[i], b = name[i];
        if (!a) return 0;
        if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
        if (a != b) return 0;
    }
    return q[n] == 0;
}
static int retained_rule_name(const char *tok) {
    u32 got = 0; char *text; int hit = 0;
    if (!tok || !tok[0]) return 0;
    text = gv3_intel_load(&got);
    if (!text) return 0;
    {
        const char *s = text;
        while (*s && !hit) {
            const char *line = s;
            const char *ns, *ne;
            while (*s && *s != '\n') s++;
            if (line[0] == 'r' && line[1] == 'u' && line[2] == 'l' && line[3] == 'e' && line[4] == ' ') {
                ns = line + 5; ne = ns;
                while (*ne && *ne != '(' && *ne != '=' && *ne != ' ' && ne < s) ne++;
                if (ne > ns && name_eq_span(tok, ns, (u32)(ne - ns))) hit = 1;
            }
            if (*s) s++;
        }
    }
    gv_free(text);
    return hit;
}

static int bind_hour_unit(const char *s) {
    return sem_ieq(s, "hour") || sem_ieq(s, "hours") || sem_ieq(s, "hr");
}
static int bind_shift(const char *s) { return sem_ieq(s, "shift") || sem_ieq(s, "shifts"); }
static int bind_hyphen_hour(const char *s, i64 *hours) {
    u32 n = sem_len(s);
    if (n > 5 && s[n - 5] == '-' && s[n - 4] == 'h' && s[n - 3] == 'o' && s[n - 2] == 'u' && s[n - 1] == 'r')
        return sem_word_num(s, hours);
    if (n > 6 && s[n - 6] == '-' && s[n - 5] == 'h' && s[n - 4] == 'o' && s[n - 3] == 'u' && s[n - 2] == 'r' && s[n - 1] == 's')
        return sem_word_num(s, hours);
    return 0;
}

int gv3_bind_quantities(const SemTok *tok, u32 n, SemGraph *g) {
    u32 i, np = 0, pcap = 0; i64 hours = 0, shifts = 0, hour_each = 0, rate = 0, *pct = 0, hv;
    int have_from_to = 0;
    if (!tok || !g) return SEM_INVALID;
    sem_graph_init(g);
    for (i = 0; i < n; i++) {
        if (tok[i].kind == SEM_VALUE) {
            if (tok[i].flags == 2 || tok[i].flags == 6) {
                if (np == pcap) {
                    u32 ncap = pcap ? pcap * 2u : 8u; i64 *npct; u32 k;
                    if (ncap < pcap) { gv_free(pct); return SEM_CAPACITY; }
                    npct = (i64 *)gv_alloc((u64)ncap * sizeof(i64));
                    if (!npct) { gv_free(pct); return SEM_CAPACITY; }
                    for (k = 0; k < np; k++) npct[k] = pct[k];
                    gv_free(pct); pct = npct; pcap = ncap;
                }
                pct[np++] = (tok[i].flags == 6) ? tok[i].num : tok[i].num * SEM_SCALE;
            }
            if (i + 2 < n && sem_ieq(tok[i + 1].text, "per") && bind_hour_unit(tok[i + 2].text)) rate = tok[i].num;
            if (!rate && i + 3 < n && sem_ieq(tok[i + 2].text, "per") && bind_hour_unit(tok[i + 3].text)) rate = tok[i].num;
            if (i + 1 < n && bind_hour_unit(tok[i + 1].text)) hour_each = tok[i].num;
            if (bind_hyphen_hour(tok[i].text, &hv)) hour_each = hv;
            else if (i + 1 < n && bind_shift(tok[i + 1].text)) shifts = tok[i].num;
            if (i + 2 < n && bind_hyphen_hour(tok[i + 1].text, &hv) && bind_shift(tok[i + 2].text)) {
                shifts = tok[i].num; hour_each = hv;
            }
            if (!rate && i && (sem_ieq(tok[i - 1].text, "produces") || sem_ieq(tok[i - 1].text, "produced") ||
                               sem_ieq(tok[i - 1].text, "produce") || sem_ieq(tok[i - 1].text, "makes") ||
                               sem_ieq(tok[i - 1].text, "builds")))
                rate = tok[i].num;
            sem_graph_add(g, SEM_VALUE, SEM_OP_NONE, tok[i].num, 1, -1, -1, tok[i].text);
        } else if (tok[i].kind != SEM_VALUE && retained_rule_name(tok[i].text)) {
            sem_graph_add(g, SEM_PROCEDURE, SEM_OP_NONE, 0, 1, -1, -1, tok[i].text);
        }
    }
    for (i = 0; i + 3 < n; i++) {
        if (sem_ieq(tok[i].text, "from") && (tok[i + 1].flags == 2 || tok[i + 1].flags == 6) &&
            sem_ieq(tok[i + 2].text, "to") && (tok[i + 3].flags == 2 || tok[i + 3].flags == 6))
            have_from_to = 1;
    }
    if (shifts && hour_each) hours = shifts * hour_each;
    else if (hour_each && !shifts) hours = hour_each;
    if (rate) sem_graph_add(g, SEM_VARIABLE, SEM_OP_NONE, rate, 1, -1, -1, "rate");
    if (hours) sem_graph_add(g, SEM_VARIABLE, SEM_OP_NONE, hours, 1, -1, -1, "duration");
    if (np) sem_graph_add(g, SEM_VARIABLE, SEM_OP_NONE, pct[0], 1, -1, -1, "percent0");
    if (np > 1) sem_graph_add(g, SEM_VARIABLE, SEM_OP_NONE, pct[1], 1, -1, -1, "percent1");
    if (have_from_to && np >= 2) {
        i64 delta = pct[0] > pct[1] ? pct[0] - pct[1] : pct[1] - pct[0];
        sem_graph_add(g, SEM_VARIABLE, SEM_OP_NONE, delta, 1, -1, -1, "percent_delta");
    } else if (np && !have_from_to) {
        int deltaish = 0;
        for (i = 0; i < n; i++) {
            if (sem_ieq(tok[i].text, "improves") || sem_ieq(tok[i].text, "improve") ||
                sem_ieq(tok[i].text, "increase") || sem_ieq(tok[i].text, "increases") ||
                sem_ieq(tok[i].text, "decrease") || sem_ieq(tok[i].text, "decreases") ||
                sem_ieq(tok[i].text, "additional") || sem_ieq(tok[i].text, "extra") ||
                sem_ieq(tok[i].text, "more") || sem_ieq(tok[i].text, "by"))
                deltaish = 1;
        }
        if (deltaish) sem_graph_add(g, SEM_VARIABLE, SEM_OP_NONE, pct[0], 1, -1, -1, "percent_delta");
    }
    gv_free(pct);
    return g->count ? SEM_OK : SEM_UNKNOWN;
}
