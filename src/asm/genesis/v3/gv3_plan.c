/* Product weighted-route planning. Kernel32 only. No CRT. */
#include "gv3_plan.h"

#define P_NAME 32
#define P_MAX 128
#define P_NODE 64
#define P_TOK 24
#define P_WORD 40
#define P_TEXT (1u << 20)
#define P_ANS 192
#define P_DEPTH 8
#define P_INF 0x3fffffff
#define P_SAVE (32u * 1024u)
#define PLAN_COST_FLAG 0x4000u

typedef struct {
    char from[P_NAME];
    char to[P_NAME];
    i64 cost;
} PlanEdge;

static PlanEdge g_edge[P_MAX];
static u32 g_nedge;
static u32 g_conflict;
static wchar_t g_mind_plan[MAX_PATH];

static u32 slen(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static char lowc(char c) {
    if (c >= 'A' && c <= 'Z') return (char)(c + 32);
    return c;
}

static int ieq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (lowc(*a) != lowc(*b)) return 0;
        a++; b++;
    }
    return *a == 0 && *b == 0;
}

static int ieqn(const char *a, u32 an, const char *b) {
    u32 i;
    if (!a || !b) return 0;
    for (i = 0; i < an; i++) {
        if (!b[i] || lowc(a[i]) != lowc(b[i])) return 0;
    }
    return b[an] == 0;
}

static void scpy(char *d, u32 cap, const char *s) {
    u32 n = 0;
    if (!d || cap == 0) return;
    if (!s) { d[0] = 0; return; }
    while (s[n] && n + 1 < cap) { d[n] = s[n]; n++; }
    d[n] = 0;
}

static void slower(char *d, u32 cap, const char *s) {
    u32 n = 0;
    if (!d || cap == 0) return;
    if (!s) { d[0] = 0; return; }
    while (s[n] && n + 1 < cap) { d[n] = lowc(s[n]); n++; }
    d[n] = 0;
}

static int is_alnum(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

static int parse_i64(const char *s, i64 *out) {
    u64 v = 0;
    int any = 0;
    if (!s || !out || !s[0]) return 0;
    while (*s) {
        if (*s < '0' || *s > '9') return 0;
        if (v > 922337203685477580ull) return 0;
        v = v * 10ull + (u64)(*s - '0');
        any = 1;
        s++;
    }
    if (!any) return 0;
    *out = (i64)v;
    return 1;
}

static int tokenize(const char *s, char tok[][P_WORD], int max) {
    int n = 0;
    if (!s) return 0;
    while (*s && n < max) {
        u32 k = 0;
        while (*s && !is_alnum(*s)) s++;
        if (!*s) break;
        while (*s && is_alnum(*s) && k + 1 < P_WORD) tok[n][k++] = lowc(*s++);
        tok[n][k] = 0;
        while (*s && is_alnum(*s)) s++;
        if (tok[n][0]) n++;
    }
    return n;
}

static int find_edge(const char *from, const char *to) {
    u32 i;
    for (i = 0; i < g_nedge; i++) {
        if (ieq(g_edge[i].from, from) && ieq(g_edge[i].to, to)) return (int)i;
    }
    return -1;
}

static int add_edge(const char *from, const char *to, i64 cost) {
    int idx;
    char f[P_NAME], t[P_NAME];
    if (!from || !to || !from[0] || !to[0] || cost < 0) return 0;
    slower(f, P_NAME, from);
    slower(t, P_NAME, to);
    if (ieq(f, t)) return 0;
    idx = find_edge(f, t);
    if (idx >= 0) {
        if (g_edge[idx].cost != cost) g_conflict = 1;
        return 1;
    }
    if (g_nedge >= P_MAX) return 0;
    scpy(g_edge[g_nedge].from, P_NAME, f);
    scpy(g_edge[g_nedge].to, P_NAME, t);
    g_edge[g_nedge].cost = cost;
    g_nedge++;
    return 1;
}

int gv3_plan_learn_sentence(const char *sent) {
    char tok[P_TOK][P_WORD];
    int n, i;
    i64 cost;
    if (!sent) return 0;
    n = tokenize(sent, tok, P_TOK);
    if (n < 4) return 0;
    for (i = 0; i + 4 < n; i++) {
        if (ieq(tok[i], "from") && ieq(tok[i + 2], "to") &&
            (ieq(tok[i + 4], "costs") || ieq(tok[i + 4], "cost")) &&
            i + 5 < n && parse_i64(tok[i + 5], &cost))
            return add_edge(tok[i + 1], tok[i + 3], cost);
    }
    for (i = 0; i + 3 < n; i++) {
        if (ieq(tok[i + 1], "to") &&
            (ieq(tok[i + 3], "costs") || ieq(tok[i + 3], "cost")) &&
            i + 4 < n && parse_i64(tok[i + 4], &cost))
            return add_edge(tok[i], tok[i + 2], cost);
    }
    return 0;
}

u32 gv3_plan_learn_text(const char *text) {
    char sent[256];
    u32 n = 0, learned = 0;
    if (!text) return 0;
    while (*text) {
        n = 0;
        while (*text && *text != '.' && *text != '\n' && *text != ';' && n + 1 < sizeof sent) sent[n++] = *text++;
        sent[n] = 0;
        if (*text) text++;
        if (n && gv3_plan_learn_sentence(sent)) learned++;
    }
    return learned;
}

static int node_id(char nodes[][P_NAME], u32 *nn, const char *name) {
    u32 i;
    for (i = 0; i < *nn; i++) if (ieq(nodes[i], name)) return (int)i;
    if (*nn >= P_NODE) return -1;
    scpy(nodes[*nn], P_NAME, name);
    (*nn)++;
    return (int)(*nn - 1);
}

static int find_node(char nodes[][P_NAME], u32 nn, const char *name) {
    u32 i;
    for (i = 0; i < nn; i++) if (ieq(nodes[i], name)) return (int)i;
    return -1;
}

static int dijkstra(const char *src, const char *dst, i64 *cost_out, char *route, u32 cap) {
    char nodes[P_NODE][P_NAME];
    i64 dist[P_NODE];
    int prev[P_NODE];
    u8 used[P_NODE];
    u32 nn = 0, i, j, nroute;
    int s, t, u, v;
    i64 best, nd;
    char stack[P_NODE][P_NAME];
    if (!src || !dst || !cost_out) return 0;
    for (i = 0; i < g_nedge; i++) {
        if (node_id(nodes, &nn, g_edge[i].from) < 0) return 0;
        if (node_id(nodes, &nn, g_edge[i].to) < 0) return 0;
    }
    s = -1; t = -1;
    for (i = 0; i < nn; i++) {
        if (ieq(nodes[i], src)) s = (int)i;
        if (ieq(nodes[i], dst)) t = (int)i;
        dist[i] = (i64)P_INF;
        prev[i] = -1;
        used[i] = 0;
    }
    if (s < 0 || t < 0) return 0;
    dist[s] = 0;
    for (i = 0; i < nn; i++) {
        best = (i64)P_INF;
        u = -1;
        for (j = 0; j < nn; j++) {
            if (!used[j] && dist[j] < best) { best = dist[j]; u = (int)j; }
        }
        if (u < 0) break;
        used[u] = 1;
        if (u == t) break;
        for (j = 0; j < g_nedge; j++) {
            if (!ieq(g_edge[j].from, nodes[u])) continue;
            v = find_node(nodes, nn, g_edge[j].to);
            if (v < 0 || used[v]) continue;
            if (dist[u] > (i64)P_INF - g_edge[j].cost) continue;
            nd = dist[u] + g_edge[j].cost;
            if (nd < dist[v]) { dist[v] = nd; prev[v] = u; }
        }
    }
    if (dist[t] >= (i64)P_INF) return 0;
    *cost_out = dist[t];
    if (route && cap) {
        nroute = 0;
        u = t;
        while (u >= 0 && nroute < P_NODE) {
            scpy(stack[nroute], P_NAME, nodes[u]);
            nroute++;
            if (u == s) break;
            u = prev[u];
        }
        route[0] = 0;
        {
            u32 n = 0;
            while (nroute) {
                const char *p;
                nroute--;
                p = stack[nroute];
                while (*p && n + 1u < cap) route[n++] = *p++;
                if (nroute && n + 1u < cap) route[n++] = ' ';
                route[n] = 0;
            }
        }
    }
    return 1;
}

static int append_out(char *out, u32 cap, u32 *n, const char *s) {
    if (!out || !n || !s || cap == 0) return 0;
    while (*s) {
        if (*n + 1u >= cap) { out[*n] = 0; return 0; }
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}

static void i64_dec(i64 v, char *num, u32 cap) {
    u64 x;
    char tmp[24];
    u32 t = 0, k;
    if (!num || cap < 2) return;
    if (v < 0) { num[0] = 0; return; }
    x = (u64)v;
    if (x == 0) tmp[t++] = '0';
    while (x && t < 24) { tmp[t++] = (char)('0' + (x % 10ull)); x /= 10ull; }
    if (t + 1u > cap) { num[0] = 0; return; }
    for (k = 0; k < t; k++) num[k] = tmp[t - 1u - k];
    num[t] = 0;
}

static int edges_admissible(void) {
    u32 i;
    for (i = 0; i < g_nedge; i++) {
        if (g_edge[i].cost < 0 || g_edge[i].cost > (i64)P_INF) return 0;
    }
    return 1;
}

static int collect_graph(char nodes[][P_NAME], u32 *nn) {
    u32 i;
    if (!nn) return 0;
    *nn = 0;
    for (i = 0; i < g_nedge; i++) {
        if (node_id(nodes, nn, g_edge[i].from) < 0) return 0;
        if (node_id(nodes, nn, g_edge[i].to) < 0) return 0;
    }
    return *nn > 0;
}

static int add_ok(i64 a, i64 b, i64 *out) {
    if (!out) return 0;
    if (a < 0 || b < 0) return 0;
    if (a > 9223372036854775807LL - b) return 0;
    *out = a + b;
    return 1;
}

/* Independent shortest distances from src. Does not read Dijkstra state. */
static int bellman_ford_from(const char *src, char nodes[][P_NAME], u32 *nn_out, i64 dist[]) {
    u32 nn = 0, i, iter;
    int s, u, v, changed;
    i64 nd;
    if (!src || !nn_out || !dist) return 0;
    if (!collect_graph(nodes, &nn)) return 0;
    s = find_node(nodes, nn, src);
    if (s < 0) return 0;
    for (i = 0; i < nn; i++) dist[i] = (i64)P_INF;
    dist[s] = 0;
    for (iter = 0; iter < nn; iter++) {
        changed = 0;
        for (i = 0; i < g_nedge; i++) {
            u = find_node(nodes, nn, g_edge[i].from);
            v = find_node(nodes, nn, g_edge[i].to);
            if (u < 0 || v < 0) return 0;
            if (dist[u] >= (i64)P_INF) continue;
            if (!add_ok(dist[u], g_edge[i].cost, &nd)) return 0;
            if (nd < dist[v]) {
                if (iter + 1u == nn) return 0;
                dist[v] = nd;
                changed = 1;
            }
        }
        if (!changed) break;
    }
    *nn_out = nn;
    return 1;
}

/* Independent distances to dst along reversed learned edges. */
static int bellman_ford_to(const char *dst, char nodes[][P_NAME], u32 *nn_out, i64 dist[]) {
    u32 nn = 0, i, iter;
    int t, u, v, changed;
    i64 nd;
    if (!dst || !nn_out || !dist) return 0;
    if (!collect_graph(nodes, &nn)) return 0;
    t = find_node(nodes, nn, dst);
    if (t < 0) return 0;
    for (i = 0; i < nn; i++) dist[i] = (i64)P_INF;
    dist[t] = 0;
    for (iter = 0; iter < nn; iter++) {
        changed = 0;
        for (i = 0; i < g_nedge; i++) {
            u = find_node(nodes, nn, g_edge[i].from);
            v = find_node(nodes, nn, g_edge[i].to);
            if (u < 0 || v < 0) return 0;
            if (dist[v] >= (i64)P_INF) continue;
            if (!add_ok(g_edge[i].cost, dist[v], &nd)) return 0;
            if (nd < dist[u]) {
                if (iter + 1u == nn) return 0;
                dist[u] = nd;
                changed = 1;
            }
        }
        if (!changed) break;
    }
    *nn_out = nn;
    return 1;
}

static int relax_stable_from(char nodes[][P_NAME], u32 nn, const i64 dist[]) {
    u32 i;
    int u, v;
    i64 nd;
    if (!nodes || !dist) return 0;
    for (i = 0; i < g_nedge; i++) {
        u = find_node(nodes, nn, g_edge[i].from);
        v = find_node(nodes, nn, g_edge[i].to);
        if (u < 0 || v < 0) return 0;
        if (dist[u] >= (i64)P_INF) continue;
        if (!add_ok(dist[u], g_edge[i].cost, &nd)) return 0;
        if (nd < dist[v]) return 0;
    }
    return 1;
}

static int relax_stable_to(char nodes[][P_NAME], u32 nn, const i64 dist[]) {
    u32 i;
    int u, v;
    i64 nd;
    if (!nodes || !dist) return 0;
    for (i = 0; i < g_nedge; i++) {
        u = find_node(nodes, nn, g_edge[i].from);
        v = find_node(nodes, nn, g_edge[i].to);
        if (u < 0 || v < 0) return 0;
        if (dist[v] >= (i64)P_INF) continue;
        if (!add_ok(g_edge[i].cost, dist[v], &nd)) return 0;
        if (nd < dist[u]) return 0;
    }
    return 1;
}

static int certify_forward(const char *src, const char *dst, i64 claimed) {
    char nodes[P_NODE][P_NAME];
    i64 dist[P_NODE];
    u32 nn = 0;
    int t;
    if (!bellman_ford_from(src, nodes, &nn, dist)) return 0;
    t = find_node(nodes, nn, dst);
    if (t < 0) return 0;
    if (dist[t] >= (i64)P_INF) return 0;
    if (dist[t] != claimed) return 0;
    if (!relax_stable_from(nodes, nn, dist)) return 0;
    return 1;
}

static int reverse_search(const char *dst, char nodes[][P_NAME], u32 *nn_out, i64 dist[], int next_hop[]) {
    u8 used[P_NODE];
    u32 nn = 0, i, j;
    int t, u, v;
    i64 best, nd;
    if (!dst || !nn_out || !dist || !next_hop) return 0;
    if (!collect_graph(nodes, &nn)) return 0;
    t = find_node(nodes, nn, dst);
    if (t < 0) return 0;
    for (i = 0; i < nn; i++) {
        dist[i] = (i64)P_INF;
        next_hop[i] = -1;
        used[i] = 0;
    }
    dist[t] = 0;
    for (i = 0; i < nn; i++) {
        best = (i64)P_INF;
        u = -1;
        for (j = 0; j < nn; j++) {
            if (!used[j] && dist[j] < best) { best = dist[j]; u = (int)j; }
        }
        if (u < 0) break;
        used[u] = 1;
        for (j = 0; j < g_nedge; j++) {
            if (!ieq(g_edge[j].to, nodes[u])) continue;
            v = find_node(nodes, nn, g_edge[j].from);
            if (v < 0 || used[v]) continue;
            if (!add_ok(g_edge[j].cost, dist[u], &nd)) return 0;
            if (nd < dist[v]) { dist[v] = nd; next_hop[v] = u; }
        }
    }
    *nn_out = nn;
    return 1;
}

static int certify_reverse_table(const char *dst, char nodes[][P_NAME], u32 nn, const i64 dist[]) {
    char bf_nodes[P_NODE][P_NAME];
    i64 bf[P_NODE];
    u32 bf_nn = 0, i;
    int a, b;
    if (!bellman_ford_to(dst, bf_nodes, &bf_nn, bf)) return 0;
    if (bf_nn != nn) return 0;
    for (i = 0; i < nn; i++) {
        a = find_node(bf_nodes, bf_nn, nodes[i]);
        if (a < 0) return 0;
        if (bf[a] != dist[i]) return 0;
    }
    for (i = 0; i < bf_nn; i++) {
        b = find_node(nodes, nn, bf_nodes[i]);
        if (b < 0) return 0;
        if (dist[b] != bf[i]) return 0;
    }
    if (!relax_stable_to(bf_nodes, bf_nn, bf)) return 0;
    return 1;
}

static int rebuild_rev_route(char nodes[][P_NAME], u32 nn, const int next_hop[], int origin, int dest, char *route, u32 cap) {
    u32 n = 0, hops = 0;
    int u;
    const char *p;
    if (!nodes || !next_hop || !route || cap < 2) return 0;
    if (origin < 0 || dest < 0 || (u32)origin >= nn || (u32)dest >= nn) return 0;
    route[0] = 0;
    u = origin;
    while (hops < nn) {
        p = nodes[u];
        if (n && n + 1u < cap) route[n++] = ' ';
        while (*p && n + 1u < cap) route[n++] = *p++;
        route[n] = 0;
        if (u == dest) return n > 0;
        if (next_hop[u] < 0) return 0;
        u = next_hop[u];
        hops++;
    }
    return 0;
}

static int count_shortest_succ(char nodes[][P_NAME], u32 nn, const i64 dist_s[], const i64 dist_t[], int u, i64 total, int *only_v) {
    u32 i;
    int v, n = 0;
    i64 nd;
    if (only_v) *only_v = -1;
    if (!nodes || !dist_s || !dist_t) return -1;
    if (u < 0 || (u32)u >= nn) return -1;
    if (dist_s[u] >= (i64)P_INF || dist_t[u] >= (i64)P_INF) return 0;
    if (!add_ok(dist_s[u], dist_t[u], &nd) || nd != total) return 0;
    for (i = 0; i < g_nedge; i++) {
        if (!ieq(g_edge[i].from, nodes[u])) continue;
        v = find_node(nodes, nn, g_edge[i].to);
        if (v < 0) return -1;
        if (dist_s[v] >= (i64)P_INF || dist_t[v] >= (i64)P_INF) continue;
        if (!add_ok(dist_s[u], g_edge[i].cost, &nd)) return -1;
        if (nd != dist_s[v]) continue;
        if (!add_ok(g_edge[i].cost, dist_t[v], &nd)) return -1;
        if (nd != dist_t[u]) continue;
        n++;
        if (only_v) *only_v = v;
    }
    return n;
}

/* 1 unique shortest route, 0 multiple equally cheap routes, -1 certificate failure. */
static int unique_shortest_route(const char *src, const char *dst) {
    char nodes_s[P_NODE][P_NAME], nodes_t[P_NODE][P_NAME];
    i64 dist_s[P_NODE], dist_t[P_NODE], dist_to[P_NODE];
    u32 nn_s = 0, nn_t = 0, i;
    int s, t, u, mapped, succ, only_v, guard;
    i64 total, nd;
    if (!bellman_ford_from(src, nodes_s, &nn_s, dist_s)) return -1;
    if (!bellman_ford_to(dst, nodes_t, &nn_t, dist_t)) return -1;
    if (nn_s != nn_t) return -1;
    s = find_node(nodes_s, nn_s, src);
    t = find_node(nodes_s, nn_s, dst);
    if (s < 0 || t < 0) return -1;
    if (dist_s[t] >= (i64)P_INF) return -1;
    total = dist_s[t];
    mapped = find_node(nodes_t, nn_t, src);
    if (mapped < 0 || dist_t[mapped] != total) return -1;
    for (i = 0; i < nn_s; i++) {
        mapped = find_node(nodes_t, nn_t, nodes_s[i]);
        if (mapped < 0) return -1;
        dist_to[i] = dist_t[mapped];
        if (dist_s[i] >= (i64)P_INF || dist_to[i] >= (i64)P_INF) continue;
        if (!add_ok(dist_s[i], dist_to[i], &nd)) return -1;
        if (nd < total) return -1;
    }
    u = s;
    guard = 0;
    while (u != t && guard < (int)nn_s) {
        succ = count_shortest_succ(nodes_s, nn_s, dist_s, dist_to, u, total, &only_v);
        if (succ < 0) return -1;
        if (succ == 0) return -1;
        if (succ > 1) return 0;
        u = only_v;
        guard++;
    }
    if (u != t) return -1;
    return 1;
}

static int ressum_route(const char *route, i64 claimed) {
    char nodes[P_NODE][P_WORD];
    int nn = 0, i, a;
    i64 recon = 0, edge;
    const char *p;
    if (!route) return 0;
    p = route;
    while (*p && nn < P_NODE) {
        u32 k2 = 0;
        while (*p == ' ') p++;
        if (!*p) break;
        while (*p && *p != ' ' && k2 + 1 < P_WORD) nodes[nn][k2++] = *p++;
        nodes[nn][k2] = 0;
        if (nodes[nn][0]) nn++;
        while (*p && *p != ' ') p++;
    }
    if (nn < 2) return 0;
    for (i = 0; i + 1 < nn; i++) {
        edge = -1;
        for (a = 0; a < (int)g_nedge; a++) {
            if (ieq(g_edge[a].from, nodes[i]) && ieq(g_edge[a].to, nodes[i + 1])) {
                edge = g_edge[a].cost;
                break;
            }
        }
        if (edge < 0) return 0;
        if (!add_ok(recon, edge, &recon)) return 0;
    }
    return recon == claimed;
}

static int tok_has(char tok[][P_WORD], int n, const char *w) {
    int i;
    for (i = 0; i < n; i++) if (ieq(tok[i], w)) return 1;
    return 0;
}

static int has_cost_word(char tok[][P_WORD], int n) {
    return tok_has(tok, n, "cheapest") || tok_has(tok, n, "minimum") ||
           tok_has(tok, n, "lowest") || tok_has(tok, n, "shortest") ||
           tok_has(tok, n, "cost") || tok_has(tok, n, "costs");
}

static int from_where(char tok[][P_WORD], int n) {
    int i;
    for (i = 0; i + 1 < n; i++) {
        if (ieq(tok[i], "from") && ieq(tok[i + 1], "where")) return 1;
    }
    return 0;
}

static int looks_prereq_query(char tok[][P_WORD], int n) {
    int mark, has_dest;
    mark = tok_has(tok, n, "prerequisite") || tok_has(tok, n, "prerequisites") ||
           tok_has(tok, n, "missing") || tok_has(tok, n, "needed");
    if (!mark) return 0;
    has_dest = tok_has(tok, n, "to") || tok_has(tok, n, "reach") ||
               tok_has(tok, n, "reaches") || tok_has(tok, n, "destination");
    if (has_dest) return 1;
    if (tok_has(tok, n, "from") && tok_has(tok, n, "to")) return 1;
    return 0;
}

static int looks_reverse_origin_query(char tok[][P_WORD], int n) {
    int has_dest;
    has_dest = tok_has(tok, n, "to") || tok_has(tok, n, "reach") ||
               tok_has(tok, n, "reaches") || tok_has(tok, n, "destination");
    if (!has_dest) return 0;
    if (from_where(tok, n)) return 1;
    if (tok_has(tok, n, "origin") || tok_has(tok, n, "origins") ||
        tok_has(tok, n, "start") || tok_has(tok, n, "starts") ||
        tok_has(tok, n, "predecessor") || tok_has(tok, n, "predecessors") ||
        tok_has(tok, n, "inbound") || tok_has(tok, n, "incoming"))
        return 1;
    if (has_cost_word(tok, n) && tok_has(tok, n, "to") && !tok_has(tok, n, "from")) return 1;
    return 0;
}

static int looks_plan_query(char tok[][P_WORD], int n) {
    int i, has_cost = 0, has_from = 0, has_to = 0;
    if (looks_prereq_query(tok, n) || looks_reverse_origin_query(tok, n)) return 1;
    for (i = 0; i < n; i++) {
        if (ieq(tok[i], "cheapest") || ieq(tok[i], "minimum") || ieq(tok[i], "lowest") || ieq(tok[i], "shortest")) has_cost = 1;
        if (ieq(tok[i], "cost") || ieq(tok[i], "costs")) has_cost = 1;
        if (ieq(tok[i], "from")) has_from = 1;
        if (ieq(tok[i], "to")) has_to = 1;
    }
    return has_cost && has_from && has_to;
}

static int token_after(char tok[][P_WORD], int n, const char *key) {
    int i;
    for (i = 0; i + 1 < n; i++) {
        if (ieq(tok[i], key) && tok[i + 1][0]) return i + 1;
    }
    return -1;
}

static int parse_dest_index(char tok[][P_WORD], int n) {
    int i;
    i = token_after(tok, n, "to");
    if (i >= 0) return i;
    i = token_after(tok, n, "reach");
    if (i >= 0) return i;
    i = token_after(tok, n, "reaches");
    if (i >= 0) return i;
    i = token_after(tok, n, "destination");
    if (i >= 0) return i;
    return -1;
}

static int parse_origin_constraint(char tok[][P_WORD], int n) {
    int i;
    if (from_where(tok, n)) return -1;
    i = token_after(tok, n, "from");
    if (i >= 0 && !ieq(tok[i], "where")) return i;
    i = token_after(tok, n, "origin");
    if (i >= 0 && !ieq(tok[i], "to") && !ieq(tok[i], "cost") && !ieq(tok[i], "costs")) return i;
    i = token_after(tok, n, "start");
    if (i >= 0 && !ieq(tok[i], "to") && !ieq(tok[i], "cost") && !ieq(tok[i], "costs")) return i;
    return -1;
}

static int parse_cost_constraint(char tok[][P_WORD], int n, i64 *want, int *have) {
    int i, seen = 0;
    i64 v;
    if (!want || !have) return 0;
    *have = 0;
    *want = 0;
    for (i = 0; i < n; i++) {
        if (!parse_i64(tok[i], &v)) continue;
        if (seen) return 0;
        seen = 1;
        *want = v;
        *have = 1;
    }
    return 1;
}

static int fail_msg(char *out, u32 cap, const char *msg) {
    scpy(out, cap, msg);
    return -1;
}

static int graph_ready(char *out, u32 cap) {
    if (!g_nedge) return fail_msg(out, cap, "FAIL_CLOSED no learned route costs.");
    if (g_conflict) return fail_msg(out, cap, "FAIL_CLOSED conflicting route costs.");
    if (!edges_admissible()) return fail_msg(out, cap, "FAIL_CLOSED route cost overflowed.");
    return 1;
}

static int emit_forward_answer(i64 cost, const char *route, char *out, u32 cap) {
    char num[24];
    u32 k = 0;
    i64_dec(cost, num, sizeof num);
    if (!num[0]) return fail_msg(out, cap, "FAIL_CLOSED route cost overflowed.");
    if (!append_out(out, cap, &k, num)) return fail_msg(out, cap, "FAIL_CLOSED route answer overflowed.");
    if (route && route[0]) {
        if (!append_out(out, cap, &k, " route ")) return fail_msg(out, cap, "FAIL_CLOSED route answer overflowed.");
        if (!append_out(out, cap, &k, route)) return fail_msg(out, cap, "FAIL_CLOSED route answer overflowed.");
    }
    return 1;
}

static int answer_forward(char tok[][P_WORD], int n, char *out, u32 cap) {
    int i, from_i = -1, to_i = -1;
    i64 cost = 0;
    char route[P_ANS];
    for (i = 0; i < n; i++) {
        if (ieq(tok[i], "from") && i + 1 < n) from_i = i + 1;
        if (ieq(tok[i], "to") && i + 1 < n) to_i = i + 1;
    }
    if (from_i < 0 || to_i < 0)
        return fail_msg(out, cap, "FAIL_CLOSED cheapest-cost query needs from and to.");
    if (!dijkstra(tok[from_i], tok[to_i], &cost, route, sizeof route))
        return fail_msg(out, cap, "FAIL_CLOSED no route.");
    if (!ressum_route(route, cost))
        return fail_msg(out, cap, "FAIL_CLOSED route cost certificate disagreed.");
    if (!certify_forward(tok[from_i], tok[to_i], cost))
        return fail_msg(out, cap, "FAIL_CLOSED optimality certificate failed.");
    return emit_forward_answer(cost, route, out, cap);
}

static int cheapest_flag(char tok[][P_WORD], int n) {
    return tok_has(tok, n, "cheapest") || tok_has(tok, n, "minimum") ||
           tok_has(tok, n, "lowest") || tok_has(tok, n, "shortest");
}

static int answer_reverse_origins(char tok[][P_WORD], int n, char *out, u32 cap) {
    char nodes[P_NODE][P_NAME];
    i64 dist[P_NODE];
    int next_hop[P_NODE];
    u32 nn = 0, i, nkeep = 0, k = 0;
    int dest_i, orig_i, dest, orig, have_cost = 0;
    i64 want = 0, best = (i64)P_INF, cost;
    int keep[P_NODE];
    char route[P_ANS], num[24];
    dest_i = parse_dest_index(tok, n);
    if (dest_i < 0) return fail_msg(out, cap, "FAIL_CLOSED reverse query needs a destination.");
    if (!parse_cost_constraint(tok, n, &want, &have_cost))
        return fail_msg(out, cap, "FAIL_CLOSED conflicting cost constraints.");
    orig_i = parse_origin_constraint(tok, n);
    if (!reverse_search(tok[dest_i], nodes, &nn, dist, next_hop))
        return fail_msg(out, cap, "FAIL_CLOSED destination is unreachable.");
    if (!certify_reverse_table(tok[dest_i], nodes, nn, dist))
        return fail_msg(out, cap, "FAIL_CLOSED optimality certificate failed.");
    dest = find_node(nodes, nn, tok[dest_i]);
    if (dest < 0) return fail_msg(out, cap, "FAIL_CLOSED destination is unreachable.");
    orig = -1;
    if (orig_i >= 0) {
        orig = find_node(nodes, nn, tok[orig_i]);
        if (orig < 0 || orig == dest || dist[orig] >= (i64)P_INF)
            return fail_msg(out, cap, "FAIL_CLOSED origin cannot reach destination.");
    }
    for (i = 0; i < nn; i++) {
        if ((int)i == dest) continue;
        if (dist[i] >= (i64)P_INF) continue;
        if (orig >= 0 && (int)i != orig) continue;
        if (have_cost && dist[i] != want) continue;
        if (nkeep >= P_NODE) return fail_msg(out, cap, "FAIL_CLOSED reverse candidate overflowed.");
        keep[nkeep++] = (int)i;
        if (dist[i] < best) best = dist[i];
    }
    if (!nkeep) return fail_msg(out, cap, "FAIL_CLOSED no feasible origin.");
    if (!have_cost && cheapest_flag(tok, n) && nkeep > 1) {
        u32 w = 0;
        for (i = 0; i < nkeep; i++) {
            if (dist[keep[i]] == best) keep[w++] = keep[i];
        }
        nkeep = w;
    }
    if (nkeep > 1) {
        if (!append_out(out, cap, &k, "AMBIGUOUS origins"))
            return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
        for (i = 0; i < nkeep; i++) {
            if (!append_out(out, cap, &k, " "))
                return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
            if (!append_out(out, cap, &k, nodes[keep[i]]))
                return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
            if (!append_out(out, cap, &k, ":"))
                return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
            i64_dec(dist[keep[i]], num, sizeof num);
            if (!num[0] || !append_out(out, cap, &k, num))
                return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
        }
        return 1;
    }
    cost = dist[keep[0]];
    if (!certify_forward(nodes[keep[0]], tok[dest_i], cost))
        return fail_msg(out, cap, "FAIL_CLOSED optimality certificate failed.");
    if (!rebuild_rev_route(nodes, nn, next_hop, keep[0], dest, route, sizeof route))
        return fail_msg(out, cap, "FAIL_CLOSED reverse route reconstruction failed.");
    if (!ressum_route(route, cost))
        return fail_msg(out, cap, "FAIL_CLOSED route cost certificate disagreed.");
    {
        int uniq = unique_shortest_route(nodes[keep[0]], tok[dest_i]);
        if (uniq < 0) return fail_msg(out, cap, "FAIL_CLOSED optimality certificate failed.");
        if (uniq == 0) {
            if (!append_out(out, cap, &k, "AMBIGUOUS routes "))
                return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
            if (!append_out(out, cap, &k, nodes[keep[0]]))
                return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
            if (!append_out(out, cap, &k, " to "))
                return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
            if (!append_out(out, cap, &k, tok[dest_i]))
                return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
            return 1;
        }
    }
    if (!append_out(out, cap, &k, "origin "))
        return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
    if (!append_out(out, cap, &k, nodes[keep[0]]))
        return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
    if (!append_out(out, cap, &k, " cost "))
        return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
    i64_dec(cost, num, sizeof num);
    if (!num[0] || !append_out(out, cap, &k, num))
        return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
    if (!append_out(out, cap, &k, " route "))
        return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
    if (!append_out(out, cap, &k, route))
        return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
    return 1;
}

static int answer_prerequisites(char tok[][P_WORD], int n, char *out, u32 cap) {
    char nodes[P_NODE][P_NAME];
    i64 dist_to[P_NODE];
    int next_hop[P_NODE];
    u32 nn = 0, i, npred = 0, k = 0;
    int dest_i, from_i, dest, src, have_cost = 0;
    i64 want = 0, cost, edge_cost;
    int pred[P_NODE];
    char route[P_ANS], num[24];
    dest_i = parse_dest_index(tok, n);
    from_i = token_after(tok, n, "from");
    if (from_i >= 0 && ieq(tok[from_i], "where")) from_i = -1;
    if (dest_i < 0) return fail_msg(out, cap, "FAIL_CLOSED prerequisite query needs a destination.");
    if (!parse_cost_constraint(tok, n, &want, &have_cost))
        return fail_msg(out, cap, "FAIL_CLOSED conflicting cost constraints.");
    if (!reverse_search(tok[dest_i], nodes, &nn, dist_to, next_hop))
        return fail_msg(out, cap, "FAIL_CLOSED destination is unreachable.");
    if (!certify_reverse_table(tok[dest_i], nodes, nn, dist_to))
        return fail_msg(out, cap, "FAIL_CLOSED optimality certificate failed.");
    dest = find_node(nodes, nn, tok[dest_i]);
    if (dest < 0) return fail_msg(out, cap, "FAIL_CLOSED destination is unreachable.");
    if (from_i >= 0) {
        src = find_node(nodes, nn, tok[from_i]);
        if (src < 0 || src == dest || dist_to[src] >= (i64)P_INF)
            return fail_msg(out, cap, "FAIL_CLOSED missing edges cannot be invented.");
        cost = dist_to[src];
        if (have_cost && cost != want)
            return fail_msg(out, cap, "FAIL_CLOSED prerequisite cost does not match.");
        if (!certify_forward(tok[from_i], tok[dest_i], cost))
            return fail_msg(out, cap, "FAIL_CLOSED optimality certificate failed.");
        if (!rebuild_rev_route(nodes, nn, next_hop, src, dest, route, sizeof route))
            return fail_msg(out, cap, "FAIL_CLOSED prerequisite reconstruction failed.");
        if (!ressum_route(route, cost))
            return fail_msg(out, cap, "FAIL_CLOSED route cost certificate disagreed.");
        {
            int uniq = unique_shortest_route(tok[from_i], tok[dest_i]);
            if (uniq < 0) return fail_msg(out, cap, "FAIL_CLOSED optimality certificate failed.");
            if (uniq == 0) {
                if (!append_out(out, cap, &k, "AMBIGUOUS prerequisites "))
                    return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
                if (!append_out(out, cap, &k, tok[from_i]))
                    return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
                if (!append_out(out, cap, &k, " to "))
                    return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
                if (!append_out(out, cap, &k, tok[dest_i]))
                    return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
                return 1;
            }
        }
        if (!append_out(out, cap, &k, "prerequisites "))
            return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
        if (!append_out(out, cap, &k, route))
            return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
        if (!append_out(out, cap, &k, " cost "))
            return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
        i64_dec(cost, num, sizeof num);
        if (!num[0] || !append_out(out, cap, &k, num))
            return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
        return 1;
    }
    for (i = 0; i < g_nedge; i++) {
        if (!ieq(g_edge[i].to, tok[dest_i])) continue;
        src = find_node(nodes, nn, g_edge[i].from);
        if (src < 0) return fail_msg(out, cap, "FAIL_CLOSED missing edges cannot be invented.");
        edge_cost = g_edge[i].cost;
        if (have_cost && edge_cost != want) continue;
        if (npred >= P_NODE) return fail_msg(out, cap, "FAIL_CLOSED reverse candidate overflowed.");
        pred[npred++] = (int)i;
    }
    if (!npred) return fail_msg(out, cap, "FAIL_CLOSED no learned prerequisite edge.");
    if (npred > 1) {
        if (!append_out(out, cap, &k, "AMBIGUOUS prerequisites"))
            return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
        for (i = 0; i < npred; i++) {
            if (!append_out(out, cap, &k, " "))
                return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
            if (!append_out(out, cap, &k, g_edge[pred[i]].from))
                return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
            if (!append_out(out, cap, &k, " "))
                return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
            if (!append_out(out, cap, &k, g_edge[pred[i]].to))
                return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
            if (!append_out(out, cap, &k, ":"))
                return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
            i64_dec(g_edge[pred[i]].cost, num, sizeof num);
            if (!num[0] || !append_out(out, cap, &k, num))
                return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
        }
        return 1;
    }
    if (!append_out(out, cap, &k, "prerequisite "))
        return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
    if (!append_out(out, cap, &k, g_edge[pred[0]].from))
        return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
    if (!append_out(out, cap, &k, " "))
        return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
    if (!append_out(out, cap, &k, g_edge[pred[0]].to))
        return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
    if (!append_out(out, cap, &k, " cost "))
        return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
    i64_dec(g_edge[pred[0]].cost, num, sizeof num);
    if (!num[0] || !append_out(out, cap, &k, num))
        return fail_msg(out, cap, "FAIL_CLOSED reverse answer overflowed.");
    return 1;
}

int gv3_plan_query(const char *q, char *out, u32 cap) {
    char tok[P_TOK][P_WORD];
    int n, ready;
    if (!q || !out || cap < 8) return 0;
    out[0] = 0;
    n = tokenize(q, tok, P_TOK);
    if (!looks_plan_query(tok, n)) return 0;
    ready = graph_ready(out, cap);
    if (ready < 0) return ready;
    if (looks_prereq_query(tok, n)) return answer_prerequisites(tok, n, out, cap);
    if (looks_reverse_origin_query(tok, n) &&
        !(has_cost_word(tok, n) && tok_has(tok, n, "from") && tok_has(tok, n, "to") && !from_where(tok, n) &&
          !tok_has(tok, n, "origin") && !tok_has(tok, n, "origins") &&
          !tok_has(tok, n, "start") && !tok_has(tok, n, "starts")))
        return answer_reverse_origins(tok, n, out, cap);
    if (has_cost_word(tok, n) && tok_has(tok, n, "from") && tok_has(tok, n, "to") && !from_where(tok, n))
        return answer_forward(tok, n, out, cap);
    if (looks_reverse_origin_query(tok, n)) return answer_reverse_origins(tok, n, out, cap);
    return fail_msg(out, cap, "FAIL_CLOSED planning query is incomplete.");
}

u32 gv3_plan_weight_q16(const char *src, u32 sn, const char *dst, u32 dn) {
    u32 i;
    if (!src || !dst || !sn || !dn) return 0;
    for (i = 0; i < g_nedge; i++) {
        if (ieqn(src, sn, g_edge[i].from) && ieqn(dst, dn, g_edge[i].to)) {
            if (g_edge[i].cost <= 0 || g_edge[i].cost > 65535) return 0;
            return ((u32)g_edge[i].cost) << 16;
        }
    }
    return 0;
}

void gv3_plan_hydrate_edge(const char *src, u32 sn, const char *dst, u32 dn, u32 weight_q16, u32 flags) {
    char f[P_NAME], t[P_NAME];
    u32 i, n;
    i64 cost;
    if (!(flags & PLAN_COST_FLAG)) return;
    if (!src || !dst || !sn || !dn || sn >= (u32)P_NAME || dn >= (u32)P_NAME) return;
    n = 0;
    for (i = 0; i < sn && n + 1 < P_NAME; i++) f[n++] = lowc(src[i]);
    f[n] = 0;
    n = 0;
    for (i = 0; i < dn && n + 1 < P_NAME; i++) t[n++] = lowc(dst[i]);
    t[n] = 0;
    cost = (i64)(weight_q16 >> 16);
    add_edge(f, t, cost);
}

u32 gv3_plan_edge_count(void) {
    return g_nedge;
}

static void plan_path_from_ramf(const wchar_t *ramf, wchar_t *out) {
    u32 n = 0;
    out[0] = 0;
    if (!ramf) return;
    while (ramf[n] && n + 6 < MAX_PATH) { out[n] = ramf[n]; n++; }
    if (n + 5 < MAX_PATH) {
        out[n++] = L'.'; out[n++] = L'p'; out[n++] = L'l'; out[n++] = L'a'; out[n++] = L'n';
    }
    out[n] = 0;
}

static void mind_plan_path(const wchar_t *root, wchar_t *out) {
    u32 n = 0;
    const wchar_t *leaf = L"plan.fact";
    out[0] = 0;
    if (!root) return;
    while (root[n] && n + 1 < MAX_PATH) { out[n] = root[n]; n++; }
    if (n && out[n - 1] != L'\\' && out[n - 1] != L'/' && n + 1 < MAX_PATH) out[n++] = L'\\';
    while (*leaf && n + 1 < MAX_PATH) out[n++] = *leaf++;
    out[n] = 0;
}

static int save_path(const wchar_t *path) {
    char buf[P_SAVE];
    u32 n = 0, i, t;
    const char *hdr = "GV3PLAN 1\n";
    if (!path || !path[0]) return 0;
    while (hdr[n]) { buf[n] = hdr[n]; n++; }
    for (i = 0; i < g_nedge; i++) {
        char line[96], cs[24];
        u32 k = 0;
        const char *p;
        u64 v = (u64)g_edge[i].cost;
        t = 0;
        if (v == 0) cs[t++] = '0';
        while (v) { cs[t++] = (char)('0' + (v % 10ull)); v /= 10ull; }
        cs[t] = 0;
        /* reverse */
        {
            u32 a = 0, b = t ? t - 1 : 0;
            while (a < b) { char c = cs[a]; cs[a] = cs[b]; cs[b] = c; a++; b--; }
        }
        p = "edge ";
        while (*p && k + 1 < sizeof line) line[k++] = *p++;
        p = g_edge[i].from; while (*p && k + 1 < sizeof line) line[k++] = *p++;
        if (k + 1 < sizeof line) line[k++] = ' ';
        p = g_edge[i].to; while (*p && k + 1 < sizeof line) line[k++] = *p++;
        if (k + 1 < sizeof line) line[k++] = ' ';
        p = cs; while (*p && k + 1 < sizeof line) line[k++] = *p++;
        if (k + 1 < sizeof line) line[k++] = '\n';
        line[k] = 0;
        for (t = 0; line[t]; t++) {
            if (n + 1u >= (u32)sizeof buf) return 0;
            buf[n++] = line[t];
        }
    }
    return gv_write(path, buf, n);
}

static int load_path(const wchar_t *path, int replace) {
    u32 len = 0;
    char *b;
    char *cur;
    if (!path || !path[0]) return 0;
    b = gv_read(path, 1u << 20, &len);
    if (!b) return 0;
    b[len] = 0;
    if (replace) { g_nedge = 0; g_conflict = 0; }
    cur = b;
    while (cur && *cur) {
        char *line = gv_line(&cur);
        char copy[128], *tok[8];
        int k;
        i64 cost;
        if (!line) break;
        scpy(copy, sizeof copy, line);
        k = gv_split(copy, tok, 8, "");
        if (k >= 4 && ieq(tok[0], "edge") && parse_i64(tok[3], &cost))
            add_edge(tok[1], tok[2], cost);
    }
    gv_free(b);
    return 1;
}

int gv3_plan_bind_mind(const wchar_t *root) {
    mind_plan_path(root, g_mind_plan);
    return gv3_plan_load_mind();
}

int gv3_plan_save_mind(void) {
    if (!g_mind_plan[0]) return 1;
    return save_path(g_mind_plan);
}

int gv3_plan_load_mind(void) {
    DWORD a;
    if (!g_mind_plan[0]) return 1;
    a = GetFileAttributesW(g_mind_plan);
    if (a == INVALID_FILE_ATTRIBUTES) return 1;
    return load_path(g_mind_plan, 0);
}

static int learn_file(const wchar_t *path) {
    u32 n = 0;
    char *b = gv_read(path, P_TEXT, &n);
    if (!b) return 0;
    b[n] = 0;
    gv3_plan_learn_text(b);
    gv_free(b);
    return 1;
}

static int ends_txt(const wchar_t *name) {
    u32 n = 0;
    wchar_t a, b, c, d;
    if (!name) return 0;
    while (name[n]) n++;
    if (n < 4) return 0;
    a = name[n - 4]; b = name[n - 3]; c = name[n - 2]; d = name[n - 1];
    if (a == L'.' && (b == L't' || b == L'T') && (c == L'x' || c == L'X') && (d == L't' || d == L'T')) return 1;
    return 0;
}

static int learn_dir(const wchar_t *dir, u32 depth) {
    WIN32_FIND_DATAW fd;
    HANDLE h;
    wchar_t pat[MAX_PATH], child[MAX_PATH];
    u32 n = 0, i;
    if (!dir || depth > P_DEPTH) return 1;
    while (dir[n] && n + 3 < MAX_PATH) { pat[n] = dir[n]; n++; }
    if (n && pat[n - 1] != L'\\' && pat[n - 1] != L'/') pat[n++] = L'\\';
    pat[n++] = L'*';
    pat[n] = 0;
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (fd.cFileName[0] == L'.' && (!fd.cFileName[1] || (fd.cFileName[1] == L'.' && !fd.cFileName[2])))
            continue;
        n = 0;
        while (dir[n] && n + 1 < MAX_PATH) { child[n] = dir[n]; n++; }
        if (n && child[n - 1] != L'\\' && child[n - 1] != L'/' && n + 1 < MAX_PATH) child[n++] = L'\\';
        i = 0;
        while (fd.cFileName[i] && n + 1 < MAX_PATH) child[n++] = fd.cFileName[i++];
        child[n] = 0;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) learn_dir(child, depth + 1);
        else if (ends_txt(fd.cFileName)) learn_file(child);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return 1;
}

int Gv3_PlanLearnW(const wchar_t *path) {
    if (!path) return 1;
    return learn_file(path) ? 0 : 1;
}

int Gv3_PlanLearnSourceW(const wchar_t *path) {
    DWORD a;
    if (!path) return 1;
    a = GetFileAttributesW(path);
    if (a == INVALID_FILE_ATTRIBUTES) return 1;
    if (a & FILE_ATTRIBUTE_DIRECTORY) return learn_dir(path, 0) ? 0 : 1;
    return learn_file(path) ? 0 : 1;
}

int Gv3_PlanSaveW(const wchar_t *ramf) {
    wchar_t path[MAX_PATH];
    if (!ramf) return 1;
    plan_path_from_ramf(ramf, path);
    if (g_mind_plan[0]) save_path(g_mind_plan);
    return save_path(path) ? 0 : 1;
}

int Gv3_PlanLoadW(const wchar_t *ramf) {
    wchar_t path[MAX_PATH];
    DWORD a;
    if (!ramf) return 0;
    plan_path_from_ramf(ramf, path);
    a = GetFileAttributesW(path);
    if (a == INVALID_FILE_ATTRIBUTES) return 0;
    return load_path(path, 1) ? 0 : 1;
}

int Gv3_PlanAskW(const wchar_t *query) {
    char *q, ans[P_ANS];
    int r;
    if (!query) return 0;
    q = gv_utf8(query);
    if (!q) return 0;
    r = gv3_plan_query(q, ans, sizeof ans);
    gv_free(q);
    if (r == 0) return 0;
    gv_puts(ans);
    gv_puts("\r\n");
    gv_flush();
    return r > 0 ? 1 : 2;
}
