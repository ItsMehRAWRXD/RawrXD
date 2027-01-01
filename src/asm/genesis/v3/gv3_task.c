/* Native task interpretation. Bounded lexical planner; findings come from observed source. */
#include "gv3_task.h"

static u32 gt_len(const char *s) { u32 n = 0; if (!s) return 0; while (s[n]) ++n; return n; }
static char gt_lower(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c; }
static int gt_equal(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (gt_lower(*a) != gt_lower(*b)) return 0; ++a; ++b; }
    return *a == *b;
}
static int gt_exact(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (*a != *b) return 0; ++a; ++b; }
    return *a == *b;
}
static int gt_copy(char *out, u32 capacity, const char *in) {
    u32 i = 0;
    if (!out || !capacity || !in) return GT_INVALID;
    while (in[i] && i + 1 < capacity) { out[i] = in[i]; ++i; }
    out[i] = 0;
    return in[i] ? GT_CAPACITY : GT_OK;
}
static int gt_space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
static int gt_delimiter(char c) { return gt_space(c) || c == ',' || c == ';' || c == '?' || c == '!'; }
static int gt_tokenize(const char *text, GT_Word *words, u32 capacity, u32 *written) {
    u32 i = 0, n = 0, k; char quote;
    if (!text || !words || !written) return GT_INVALID;
    *written = 0;
    while (text[i]) {
        while (gt_delimiter(text[i])) ++i;
        if (!text[i]) break;
        if (n >= capacity) return GT_CAPACITY;
        words[n].start = i; k = 0; quote = 0;
        if (text[i] == '"' || text[i] == '\'') quote = text[i++];
        while (text[i]) {
            if (quote) { if (text[i] == quote) break; }
            else if (gt_delimiter(text[i])) break;
            if (k + 1 >= GT_WORD_MAX) return GT_CAPACITY;
            words[n].text[k++] = text[i++];
        }
        if (quote) { if (text[i] != quote) return GT_INVALID; ++i; }
        words[n].text[k] = 0; words[n].end = i; ++n;
    }
    *written = n;
    return GT_OK;
}
static u32 gt_intent(const char *word) {
    if (gt_equal(word, "audit") || gt_equal(word, "review") || gt_equal(word, "inspect") ||
        gt_equal(word, "analyze") || gt_equal(word, "analyse")) return GT_REVIEW_ARCHITECTURE;
    if (gt_equal(word, "inventory") || gt_equal(word, "list") || gt_equal(word, "enumerate")) return GT_INVENTORY;
    if (gt_equal(word, "find") || gt_equal(word, "locate") || gt_equal(word, "search")) return GT_FIND_SYMBOL;
    if (gt_equal(word, "references") || gt_equal(word, "callers") || gt_equal(word, "callees")) return GT_FIND_REFERENCE;
    if (gt_equal(word, "explain") || gt_equal(word, "describe") || gt_equal(word, "understand")) return GT_EXPLAIN;
    if (gt_equal(word, "implement") || gt_equal(word, "add") || gt_equal(word, "create") ||
        gt_equal(word, "extend") || gt_equal(word, "refactor")) return GT_SPECIFY_IMPLEMENTATION;
    if (gt_equal(word, "test") || gt_equal(word, "validate") || gt_equal(word, "verify")) return GT_SPECIFY_TESTS;
    if (gt_equal(word, "document")) return GT_REVIEW_DOCUMENTATION;
    if (gt_equal(word, "summarize") || gt_equal(word, "summarise")) return GT_SUMMARIZE;
    return GT_UNKNOWN;
}
static int gt_filler(const char *word) {
    return gt_equal(word, "please") || gt_equal(word, "the") || gt_equal(word, "a") || gt_equal(word, "an") ||
           gt_equal(word, "could") || gt_equal(word, "would") || gt_equal(word, "you") || gt_equal(word, "can");
}
static int gt_join(char *out, u32 capacity, const GT_Word *words, u32 first, u32 last) {
    u32 i, j, n = 0;
    if (!out || !capacity || first > last) return GT_INVALID;
    for (i = first; i < last; ++i) {
        if (n) { if (n + 1 >= capacity) return GT_CAPACITY; out[n++] = ' '; }
        for (j = 0; words[i].text[j]; ++j) { if (n + 1 >= capacity) return GT_CAPACITY; out[n++] = words[i].text[j]; }
    }
    out[n] = 0;
    return GT_OK;
}
static int gt_append_task(GT_Plan *plan, u32 kind, const char *subject, const char *scope, const char *objective, u32 dependency) {
    GT_Task *t;
    if (!plan || !subject || !scope || !objective) return GT_INVALID;
    if (plan->count >= GT_TASKS_MAX) return GT_CAPACITY;
    t = &plan->tasks[plan->count];
    gv_zero(t, sizeof *t);
    if (gt_copy(t->subject, GT_WORD_MAX, subject) != GT_OK ||
        gt_copy(t->scope, GT_EVIDENCE_MAX, scope) != GT_OK ||
        gt_copy(t->objective, GT_EVIDENCE_MAX, objective) != GT_OK) return GT_CAPACITY;
    t->kind = kind; t->dependency = dependency; t->evidence_required = 1; t->status = GT_UNVERIFIED;
    ++plan->count;
    return GT_OK;
}
static int gt_expand_review(GT_Plan *plan, const char *subject, const char *scope) {
    u32 base = plan->count; int rc;
    rc = gt_append_task(plan, GT_INVENTORY, subject, scope, "Enumerate source modules and declared interfaces.", 0);
    if (rc != GT_OK) return rc;
    rc = gt_append_task(plan, GT_REVIEW_ARCHITECTURE, subject, scope, "Describe module responsibilities and relationships.", base + 1);
    if (rc != GT_OK) return rc;
    rc = gt_append_task(plan, GT_REVIEW_DOCUMENTATION, subject, scope, "Compare documented behavior with observed source.", base + 1);
    if (rc != GT_OK) return rc;
    return gt_append_task(plan, GT_SUMMARIZE, subject, scope, "Report observed findings, evidence and limitations.", base + 3);
}
static int gt_expand_implementation(GT_Plan *plan, const char *subject, const char *scope, const char *objective) {
    u32 base = plan->count; int rc;
    rc = gt_append_task(plan, GT_EXPLAIN, subject, scope, "Identify relevant existing functionality.", 0);
    if (rc != GT_OK) return rc;
    rc = gt_append_task(plan, GT_SPECIFY_IMPLEMENTATION, subject, scope, objective, base + 1);
    if (rc != GT_OK) return rc;
    return gt_append_task(plan, GT_SPECIFY_TESTS, subject, scope, "Define expected behavior and acceptance examples.", base + 2);
}
int gt_plan_request(const char *request, const char *workspace, GT_Plan *plan) {
    GT_Word words[GT_WORDS_MAX]; char objective[GT_EVIDENCE_MAX], subject[GT_WORD_MAX];
    u32 n, i, j, first, kind; int rc;
    if (!request || !workspace || !plan) return GT_INVALID;
    gv_zero(plan, sizeof *plan);
    rc = gt_copy(plan->request, GT_TEXT_MAX, request); if (rc != GT_OK) return rc;
    rc = gt_tokenize(request, words, GT_WORDS_MAX, &n); if (rc != GT_OK) return rc;
    i = 0;
    while (i < n) {
        while (i < n && gt_filler(words[i].text)) ++i;
        if (i == n) break;
        kind = gt_intent(words[i].text);
        if (kind == GT_UNKNOWN) { plan->ambiguous = 1; return GT_AMBIGUOUS; }
        first = ++i;
        while (first < n && gt_filler(words[first].text)) ++first;
        j = first;
        while (j < n) {
            if (gt_equal(words[j].text, "and") && j + 1 < n && gt_intent(words[j + 1].text) != GT_UNKNOWN) break;
            ++j;
        }
        if (first == j) { plan->ambiguous = 1; return GT_AMBIGUOUS; }
        rc = gt_join(objective, GT_EVIDENCE_MAX, words, first, j); if (rc != GT_OK) return rc;
        rc = gt_copy(subject, GT_WORD_MAX, words[first].text); if (rc != GT_OK) return rc;
        if (kind == GT_REVIEW_ARCHITECTURE) rc = gt_expand_review(plan, subject, workspace);
        else if (kind == GT_SPECIFY_IMPLEMENTATION) rc = gt_expand_implementation(plan, subject, workspace, objective);
        else rc = gt_append_task(plan, kind, subject, workspace, objective, 0);
        if (rc != GT_OK) { plan->truncated = 1; return rc; }
        i = j;
        if (i < n && gt_equal(words[i].text, "and")) ++i;
    }
    return plan->count ? GT_OK : GT_INCOMPLETE;
}
int gt_audit_initialize(GT_Audit *audit, const char *scope, const char *revision) {
    if (!audit || !scope || !revision) return GT_INVALID;
    gv_zero(audit, sizeof *audit);
    if (gt_copy(audit->scope, GT_EVIDENCE_MAX, scope) != GT_OK || gt_copy(audit->revision, GT_WORD_MAX, revision) != GT_OK) return GT_CAPACITY;
    return GT_OK;
}
static int gt_valid_finding(const GT_Finding *f) {
    if (!f || f->severity > GT_HIGH || f->certainty > GT_VERIFIED || !f->title[0] || !f->explanation[0]) return 0;
    if (f->certainty >= GT_OBSERVED) {
        if (!f->file[0] || !f->evidence[0] || !f->line_first || f->line_last < f->line_first) return 0;
    }
    return 1;
}
int gt_audit_add(GT_Audit *audit, const GT_Finding *finding) {
    u32 i; GT_Finding *f;
    if (!audit || !gt_valid_finding(finding)) return GT_INVALID;
    for (i = 0; i < audit->count; ++i) {
        f = &audit->findings[i];
        if (gt_exact(f->file, finding->file) && f->line_first == finding->line_first &&
            f->line_last == finding->line_last && gt_exact(f->title, finding->title)) return GT_OK;
    }
    if (audit->count >= GT_FINDINGS_MAX) { ++audit->limitations; return GT_CAPACITY; }
    audit->findings[audit->count++] = *finding;
    return GT_OK;
}
typedef struct { char *data; u32 capacity, length, failed; } GT_Buffer;
static void gt_buffer_init(GT_Buffer *b, char *out, u32 capacity) {
    b->data = out; b->capacity = capacity; b->length = 0; b->failed = 0;
    if (out && capacity) out[0] = 0;
}
static void gt_putc(GT_Buffer *b, char c) {
    if (b->failed) return;
    if (!b->data || b->length + 1 >= b->capacity) { b->failed = 1; return; }
    b->data[b->length++] = c; b->data[b->length] = 0;
}
static void gt_puts(GT_Buffer *b, const char *s) { if (!s) return; while (*s) gt_putc(b, *s++); }
static void gt_putu(GT_Buffer *b, u32 value) {
    char digits[16]; u32 n = 0;
    do { digits[n++] = (char)('0' + value % 10); value /= 10; } while (value);
    while (n) gt_putc(b, digits[--n]);
}
static void gt_put_literal(GT_Buffer *b, const char *s) {
    if (!s) return;
    while (*s) {
        if (*s == '\\' || *s == '*' || *s == '_' || *s == '[' || *s == ']' || *s == '<' || *s == '>' || *s == '`' || *s == '#') gt_putc(b, '\\');
        if (*s == '\r' || *s == '\n') gt_putc(b, ' '); else gt_putc(b, *s);
        ++s;
    }
}
static const char *gt_certainty_name(u32 n) {
    switch (n) { case GT_OBSERVED: return "Observed"; case GT_INFERRED: return "Inferred"; case GT_VERIFIED: return "Verified"; default: return "Unverified"; }
}
static const char *gt_severity_name(u32 n) {
    switch (n) { case GT_HIGH: return "High"; case GT_MEDIUM: return "Medium"; case GT_LOW: return "Low"; default: return "Informational"; }
}
int gt_render_audit(const GT_Audit *audit, char *output, u32 capacity, u32 *written) {
    GT_Buffer b; const GT_Finding *f; u32 i, severity;
    if (!audit || !output || !written || audit->count > GT_FINDINGS_MAX) return GT_INVALID;
    *written = 0; gt_buffer_init(&b, output, capacity);
    gt_puts(&b, "# Source and Architecture Audit\n\n");
    gt_puts(&b, "**Scope:** "); gt_put_literal(&b, audit->scope);
    gt_puts(&b, "\n\n**Revision:** "); gt_put_literal(&b, audit->revision);
    gt_puts(&b, "\n\n## Coverage\n\n");
    gt_puts(&b, "- Files examined: "); gt_putu(&b, audit->files_examined);
    gt_puts(&b, "\n- Files in declared scope: "); gt_putu(&b, audit->files_total);
    gt_puts(&b, "\n- Symbols examined: "); gt_putu(&b, audit->symbols_examined);
    gt_puts(&b, "\n- Findings: "); gt_putu(&b, audit->count);
    gt_puts(&b, "\n- Recorded limitations: "); gt_putu(&b, audit->limitations);
    gt_puts(&b, "\n\n## Findings\n\n");
    for (severity = GT_HIGH + 1; severity; --severity) {
        for (i = 0; i < audit->count; ++i) {
            f = &audit->findings[i];
            if (f->severity != severity - 1) continue;
            if (!gt_valid_finding(f)) return GT_INVALID;
            gt_puts(&b, "### Finding "); gt_putu(&b, i + 1); gt_puts(&b, ": "); gt_put_literal(&b, f->title);
            gt_puts(&b, "\n\n**Severity:** "); gt_puts(&b, gt_severity_name(f->severity));
            gt_puts(&b, "\n\n**Evidence status:** "); gt_puts(&b, gt_certainty_name(f->certainty));
            if (f->file[0]) {
                gt_puts(&b, "\n\n**Location:** "); gt_put_literal(&b, f->file);
                if (f->line_first) { gt_putc(&b, ':'); gt_putu(&b, f->line_first); gt_putc(&b, '-'); gt_putu(&b, f->line_last); }
            }
            if (f->evidence[0]) { gt_puts(&b, "\n\n**Evidence:** "); gt_put_literal(&b, f->evidence); }
            gt_puts(&b, "\n\n**Explanation:** "); gt_put_literal(&b, f->explanation);
            if (f->recommendation[0]) { gt_puts(&b, "\n\n**Recommendation:** "); gt_put_literal(&b, f->recommendation); }
            gt_puts(&b, "\n\n");
        }
    }
    if (!audit->count) gt_puts(&b, "No findings were supplied by the analysis engine. This does not establish correctness.\n\n");
    gt_puts(&b, "## Limitations\n\n");
    if (!audit->files_total || audit->files_examined != audit->files_total)
        gt_puts(&b, "- Complete source coverage has not been established.\n");
    gt_puts(&b, "- Findings apply only to the identified revision.\n- Source inspection does not establish runtime correctness.\n- Unverified conclusions must not be represented as facts.\n- This report does not independently certify the product.\n");
    if (b.failed) return GT_CAPACITY;
    *written = b.length;
    return GT_OK;
}
const char *gt_kind_name(u32 kind) {
    switch (kind) {
    case GT_INVENTORY: return "inventory";
    case GT_EXPLAIN: return "explain";
    case GT_FIND_SYMBOL: return "find-symbol";
    case GT_FIND_REFERENCE: return "find-reference";
    case GT_REVIEW_DOCUMENTATION: return "review-documentation";
    case GT_REVIEW_ARCHITECTURE: return "review-architecture";
    case GT_SPECIFY_IMPLEMENTATION: return "specify-implementation";
    case GT_SPECIFY_TESTS: return "specify-tests";
    case GT_SUMMARIZE: return "summarize";
    default: return "unknown";
    }
}
u32 gt_plan_bytes(void) { return (u32)sizeof(GT_Plan); }
u32 gt_audit_bytes(void) { return (u32)sizeof(GT_Audit); }
