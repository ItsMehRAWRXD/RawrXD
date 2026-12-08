#define _GNU_SOURCE
/* rgie_genesis_regress.c - P77..P82, P87, P88 regression for the staged RGIE core.
 * Calls the REAL exported procs from rgie_core.asm / rgie_utf8.asm / rgie_syntax.asm.
 * Windows: cl /nologo /W3 /O1 /GS- rgie_genesis_regress.c rgie_core.obj rgie_utf8.obj rgie_syntax.obj
 * Linux pre-check only (UASM -elf64 objects, ms_abi): gcc -O1 rgie_genesis_regress.c *.o
 * Usage:  rgie_genesis_regress            -> runs every test in its own child process
 *         rgie_genesis_regress --one ID   -> runs one test in-process (child mode)
 * Exit: child 0 = pass, 1 = assertion failure, other = crash code (from rgie_crashdiag.h).
 *       parent = number of non-passing tests. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "rgie_crashdiag.h"
#ifdef _WIN32
#define API
#else
#define API __attribute__((ms_abi))
#include <sys/mman.h>
#include <sys/wait.h>
#endif
typedef uint64_t u64; typedef int64_t i64; typedef uint32_t u32;

API u64 RgieCore_Size(void);
API u64 RgieCore_Init(void* s);
API i64 RgieCore_Intern(void* s, const void* p, u64 len);
API i64 RgieCore_Learn(void* s, const void* p, u64 len);
API u64 RgieCore_EspScore(void* s, u32 a, u32 b);
API u64 RgieCore_Aim(void* s, const u32* ctx, u32 n, u64* out256);
API i64 RgieCore_Generate(void* s, const u32* seed, u32 n, u32* out, u32 maxLen);
API u64 RgieCore_Arithmetic(void* s, u32 op, u64 a, u64 b, u64* out128);
API u64 RgieCore_Ping(void* s, u32 ms);
API u64 RgieCore_SetTscPerMs(void* s, u64 ticks);
API i64 RgieCore_Plan(void* s, const u32* goals, u32 n, u32* out64);
API i64 RgieCore_Verify(void* s, const u32* plan, u32 n);
API i64 RgieCore_Tick(void* s);
API i64 RgieCore_Execute(void* s, u32 maxSteps);
API i64 RgieCore_LastError(void* s);
API i64 RgieCore_EdgeUpsert(void* s, u32 from, u32 to, u32 weight);
/* rgie_abi_probe.asm: loads canaries into RBX,RBP,RSI,RDI,R12-R15,XMM6-15, calls fn, reports clobbers */
API u64 AbiProbeCall(void* fn, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6);
API u64 AbiProbeLastMask(void);
API i64 rgie_utf8_validate(const void* p, u64 len);
API i64 rgie_utf8_decode_one(const void* p, u32* cp);
API i64 rgie_syntax_check_balanced(const void* p, u64 len);

/* Layout from rgie_core.asm EQU chain (verified against the assembler listing). */
#define GS_VOCAB_CNT 0x18u
#define GS_FLAGS     0x1Cu
#define GS_VOCAB     0x20u
#define GS_WCOUNT    0x2020u
#define GS_TRANS     0x2820u
#define GS_PLAN      0x4316Cu
#define GS_PLAN_CNT  0x4326Cu
#define GS_PING_EWMA 0x43274u
#define GS_TOTAL     0x43324u
#define VOCAB_MAX 256
#define FL_BUDGET 1
#define FL_DRY 2
#define FL_VERIFY_FAIL 4
#define FL_CORRECTED 8
#define FL_DONE 16
#define FL_CANCEL 32   /* host-set cancellation bit (PROPOSED), GS_FLAGS bit 5 */

static int g_fail = 0;
#define EXPECT(cond, ...) do { int ok_ = !!(cond); printf("  [%s] ", ok_ ? "ok" : "FAIL"); printf(__VA_ARGS__); \
    printf("   (%s)\n", #cond); fflush(stdout); if (!ok_) g_fail++; } while (0)

/* Guarded state: GUARD bytes of 0xA5 before and after the caller-owned block. */
#define GUARD 4096
static uint8_t* g_raw; static u64 g_sz;
static uint8_t* new_state(void) {
    g_sz = RgieCore_Size();
    EXPECT(g_sz == GS_TOTAL, "RgieCore_Size()=0x%llX (layout 0x%X)", (unsigned long long)g_sz, GS_TOTAL);
    g_raw = (uint8_t*)malloc(g_sz + 2 * GUARD); if (!g_raw) { puts("malloc failed"); exit(3); }
    memset(g_raw, 0xA5, g_sz + 2 * GUARD);
    uint8_t* s = g_raw + GUARD;
    EXPECT(RgieCore_Init(s) == 0, "RgieCore_Init rc==0");
    return s;
}
static int guards_ok(void) {
    for (u64 i = 0; i < GUARD; i++) if (g_raw[i] != 0xA5 || g_raw[GUARD + g_sz + i] != 0xA5) return 0;
    return 1;
}
static u32 rd32(uint8_t* s, u32 off) { u32 v; memcpy(&v, s + off, 4); return v; }
static u64 rd64(uint8_t* s, u32 off) { u64 v; memcpy(&v, s + off, 8); return v; }
static void wr32(uint8_t* s, u32 off, u32 v) { memcpy(s + off, &v, 4); }
static u32 trans(uint8_t* s, u32 a, u32 b) { return rd32(s, GS_TRANS + (a * 256 + b) * 4); }
static i64 I(uint8_t* s, const char* w) { return RgieCore_Intern(s, w, strlen(w)); }

/* ---------------- P77: GenesisIntern / vocabulary ---------------- */
static void T_INTERN(void) {
    uint8_t* s = new_state();
    i64 a1 = I(s, "alpha"), a2 = I(s, "alpha"), b1 = I(s, "beta"), g1 = I(s, "gamma"), b2 = I(s, "beta"), a3 = I(s, "alpha");
    EXPECT(a1 == 0, "insert alpha -> %lld (expect 0)", (long long)a1);
    EXPECT(a2 == 0, "insert alpha again -> %lld (expect 0)", (long long)a2);
    EXPECT(b1 == 1, "insert beta -> %lld (expect 1)", (long long)b1);
    EXPECT(g1 == 2, "insert gamma -> %lld (expect 2)", (long long)g1);
    EXPECT(b2 == 1, "insert beta again -> %lld (expect 1)", (long long)b2);
    EXPECT(a3 == 0, "insert alpha again -> %lld (expect 0)", (long long)a3);
    EXPECT(rd32(s, GS_VOCAB_CNT) == 3, "vocab count %u (expect 3)", rd32(s, GS_VOCAB_CNT));
    const char* w[3] = { "alpha", "beta", "gamma" };
    for (int i = 0; i < 3; i++) {
        uint8_t* slot = s + GS_VOCAB + i * 32;
        EXPECT(slot[0] == strlen(w[i]) && memcmp(slot + 1, w[i], strlen(w[i])) == 0, "slot %d = len %u bytes '%.*s' (expect '%s')", i, slot[0], slot[0], slot + 1, w[i]);
    }
    /* Contract: rax = id or -1, LastError in GS_LAST_ERR (ERR_BAD_TOKEN=2, ERR_VOCAB_FULL=1). */
    i64 r = RgieCore_Intern(s, "x", 0);
    EXPECT(r == -1 && RgieCore_LastError(s) == 2, "empty token -> %lld, LastError %lld (expect -1, 2)", (long long)r, (long long)RgieCore_LastError(s));
    char big[40]; memset(big, 'z', sizeof big);
    r = RgieCore_Intern(s, big, 32);
    EXPECT(r == -1 && RgieCore_LastError(s) == 2, "32-byte token -> %lld, LastError %lld (expect -1, 2; WORD_LEN_MAX=31)", (long long)r, (long long)RgieCore_LastError(s));
    r = RgieCore_Intern(s, big, 31);
    EXPECT(r == 3, "31-byte token (max) -> %lld (expect 3)", (long long)r);
    EXPECT(rd32(s, GS_VOCAB_CNT) == 4, "count after rejected inputs %u (expect 4)", rd32(s, GS_VOCAB_CNT));
    EXPECT(guards_ok(), "guard bytes intact");
}
static void T_CAPACITY(void) {
    uint8_t* s = new_state(); char w[40]; int seq = 1;
    for (int i = 0; i < VOCAB_MAX; i++) {          /* 31-byte words: every slot written to its last byte */
        memset(w, 'a' + (i % 26), 31); snprintf(w, sizeof w, "%03d", i); w[3] = '_'; memset(w + 4, 'q', 27); w[31] = 0;
        if (RgieCore_Intern(s, w, 31) != i) seq = 0;
    }
    EXPECT(seq, "256 unique 31-byte words -> sequential ids 0..255");
    EXPECT(rd32(s, GS_VOCAB_CNT) == 256, "count %u (expect 256)", rd32(s, GS_VOCAB_CNT));
    i64 over = I(s, "overflow"); i64 le = RgieCore_LastError(s);
    EXPECT(over == -1 && le == 1, "257th -> %lld LastError %lld (expect -1, ERR_VOCAB_FULL=1)", (long long)over, (long long)le);
    EXPECT(rd32(s, GS_VOCAB_CNT) == 256, "count unchanged after full %u", rd32(s, GS_VOCAB_CNT));
    snprintf(w, sizeof w, "%03d", 255); w[3] = '_'; memset(w + 4, 'q', 27); w[31] = 0;
    EXPECT(RgieCore_Intern(s, w, 31) == 255, "re-intern slot 255 word when full -> 255");
    int wz = 1; for (u32 i = 0; i < VOCAB_MAX * 8; i++) if (s[GS_WCOUNT + i]) wz = 0;
    EXPECT(wz, "GS_WCOUNT (directly after slot 255) untouched: no slot overflow");
    EXPECT(guards_ok(), "guard bytes intact");
}
/* ---------------- P78: Learn ---------------- */
static void T_LEARN(void) {
    uint8_t* s = new_state();
    i64 n = RgieCore_Learn(s, "a b c a b c a b c", 17);
    EXPECT(n == 9, "Learn('a b c a b c a b c') -> %lld tokens (expect 9)", (long long)n);
    i64 a = I(s, "a"), b = I(s, "b"), c = I(s, "c");
    EXPECT(a == 0 && b == 1 && c == 2 && rd32(s, GS_VOCAB_CNT) == 3, "ids a=%lld b=%lld c=%lld count=%u", (long long)a, (long long)b, (long long)c, rd32(s, GS_VOCAB_CNT));
    EXPECT(rd64(s, GS_WCOUNT + 0) == 3 && rd64(s, GS_WCOUNT + 8) == 3 && rd64(s, GS_WCOUNT + 16) == 3, "word counts 3/3/3");
    EXPECT(trans(s, 0, 1) == 3 && trans(s, 1, 2) == 3 && trans(s, 2, 0) == 2 && trans(s, 0, 2) == 0, "trans a>b=%u b>c=%u c>a=%u a>c=%u (expect 3,3,2,0)", trans(s, 0, 1), trans(s, 1, 2), trans(s, 2, 0), trans(s, 0, 2));
    n = RgieCore_Learn(s, "hello, world. (x)", 17);
    EXPECT(n == 3, "punctuation delimits: 'hello, world. (x)' -> %lld (expect 3)", (long long)n);
    char t[64]; memset(t, 'k', 40); memcpy(t + 40, " ok", 3);
    n = RgieCore_Learn(s, t, 43);
    EXPECT(n == 1 && RgieCore_LastError(s) == 2, "40-byte token skipped with ERR_BAD_TOKEN, 'ok' learned -> %lld", (long long)n);
    EXPECT(RgieCore_Learn(s, "", 0) == 0, "empty text -> 0");
    EXPECT(RgieCore_Learn(s, " \t\n.,;", 6) == 0, "only delimiters -> 0");
    uint8_t hi[4] = { 0xE2, 0x9C, 0x93, 0 };   /* bytes >= 0xE0 index the (now 256-entry) table */
    n = RgieCore_Learn(s, hi, 3);
    EXPECT(n == 1, "UTF-8 bytes E2 9C 93 form one token -> %lld", (long long)n);
    EXPECT(guards_ok(), "guard bytes intact");
}
/* ---------------- P79: Generate ---------------- */
static uint8_t* learned_abc(void) { uint8_t* s = new_state(); RgieCore_Learn(s, "a b c a b c a b c a b c", 23); return s; }
static void T_GENERATE(void) {
    u32 out[16];
    uint8_t* s = learned_abc(); RgieCore_SetTscPerMs(s, 3000000); RgieCore_Ping(s, 1000); /* 125 ms EWMA budget */
    u32 seed0[1] = { 0 }; memset(out, 0xEE, sizeof out);                                  /* seed id 0 = 'a' */
    i64 n = RgieCore_Generate(s, seed0, 1, out, 6);
    int valid = 1; for (int i = 0; i < 6; i++) if (out[i] > 2) valid = 0;
    EXPECT(n == 6 && out[0] == 1 && out[1] == 2 && out[2] == 0 && valid,
           "seed [0] -> len %lld [%u %u %u %u %u %u] (expect 6, starts b c a = 1 2 0, all ids < 3)", (long long)n, out[0], out[1], out[2], out[3], out[4], out[5]);
    EXPECT(out[6] == 0xEEEEEEEEu, "no write past maxLen");
    u32 flags = rd32(s, GS_FLAGS);
    EXPECT((flags & (FL_BUDGET | FL_DRY)) == 0, "flags 0x%X: no budget/dry stop", flags);

    s = learned_abc(); u32 bad[1] = { 97 }; memset(out, 0xEE, sizeof out);
    n = RgieCore_Generate(s, bad, 1, out, 6);
    EXPECT(n == 0 && (rd32(s, GS_FLAGS) & FL_DRY), "invalid seed id 97 (old intern bug value) -> len %lld, FL_DRY (flags 0x%X)", (long long)n, rd32(s, GS_FLAGS));
    s = learned_abc(); memset(out, 0xEE, sizeof out);
    n = RgieCore_Generate(s, seed0, 0, out, 6);
    EXPECT(n == 0 && (rd32(s, GS_FLAGS) & FL_DRY), "zero seeds -> len %lld, FL_DRY", (long long)n);
    s = learned_abc(); RgieCore_Ping(s, 1000);
    u32 seed2[1] = { 2 }; n = RgieCore_Generate(s, seed2, 1, out, 0);
    EXPECT(n == 0, "maxLen 0 -> %lld", (long long)n);
    EXPECT(guards_ok(), "guard bytes intact");
}
/* Owner decision 2026-12-08: GS_PING_EWMA == 0 means NO budget limit until the first Ping; after a Ping the budget applies. */
static void T_BUDGET(void) {
    u32 out[16]; u32 seed0[1] = { 0 };
    /* (a) tsc calibrated, no Ping yet (EWMA 0): full normal length, no FL_BUDGET */
    uint8_t* s = learned_abc(); RgieCore_SetTscPerMs(s, 3000000); memset(out, 0xEE, sizeof out);
    EXPECT(rd64(s, GS_PING_EWMA) == 0, "precondition: EWMA == 0");
    i64 n = RgieCore_Generate(s, seed0, 1, out, 6);
    EXPECT(n == 6 && out[0] == 1 && out[1] == 2 && out[2] == 0, "EWMA 0 + tsc set: len %lld [%u %u %u] (expect 6, 1 2 0)", (long long)n, out[0], out[1], out[2]);
    EXPECT((rd32(s, GS_FLAGS) & FL_BUDGET) == 0, "EWMA 0: FL_BUDGET not set (flags 0x%X)", rd32(s, GS_FLAGS));
    EXPECT(out[6] == 0xEEEEEEEEu, "no write past maxLen");
    /* (b) EWMA 0 also does not limit a longer run (max 16): stops only at maxLen */
    s = learned_abc(); RgieCore_SetTscPerMs(s, 3000000); memset(out, 0xEE, sizeof out);
    n = RgieCore_Generate(s, seed0, 1, out, 16);
    EXPECT(n == 16 && (rd32(s, GS_FLAGS) & (FL_BUDGET | FL_DRY)) == 0, "EWMA 0, maxLen 16 -> len %lld flags 0x%X", (long long)n, rd32(s, GS_FLAGS));
    /* (c) after a Ping the budget applies: Ping(1ms) -> EWMA 0x2000 (0.125ms); tsc_per_ms=1 -> 0-tick budget, so the
       first token's measured RDTSC latency exceeds it and Generate stops with FL_BUDGET after 1 token */
    s = learned_abc(); RgieCore_Ping(s, 1); RgieCore_SetTscPerMs(s, 1); memset(out, 0xEE, sizeof out);
    EXPECT(rd64(s, GS_PING_EWMA) == 0x2000, "EWMA after Ping(1) = 0x%llX", (unsigned long long)rd64(s, GS_PING_EWMA));
    n = RgieCore_Generate(s, seed0, 1, out, 6);
    EXPECT(n == 1 && out[0] == 1 && (rd32(s, GS_FLAGS) & FL_BUDGET), "after Ping budget applies: len %lld flags 0x%X (expect 1, FL_BUDGET)", (long long)n, rd32(s, GS_FLAGS));
    /* (d) after a Ping with a generous budget the full length is generated */
    s = learned_abc(); RgieCore_Ping(s, 1000); RgieCore_SetTscPerMs(s, 3000000); memset(out, 0xEE, sizeof out);
    n = RgieCore_Generate(s, seed0, 1, out, 6);
    EXPECT(n == 6 && (rd32(s, GS_FLAGS) & FL_BUDGET) == 0, "after Ping, generous budget: len %lld flags 0x%X", (long long)n, rd32(s, GS_FLAGS));
    EXPECT(guards_ok(), "guard bytes intact");
}
static void T_DETERMINISM(void) {
    u32 o1[16], o2[16]; memset(o1, 0, sizeof o1); memset(o2, 0, sizeof o2);
    uint8_t* s1 = new_state(); RgieCore_Learn(s1, "red green blue red green blue red green", 39); RgieCore_Ping(s1, 1000);
    u32 seed[1] = { (u32)I(s1, "red") }; i64 n1 = RgieCore_Generate(s1, seed, 1, o1, 8);
    uint8_t* s2 = new_state(); RgieCore_Learn(s2, "red green blue red green blue red green", 39); RgieCore_Ping(s2, 1000);
    i64 n2 = RgieCore_Generate(s2, seed, 1, o2, 8);
    EXPECT(n1 == 8 && n1 == n2 && memcmp(o1, o2, sizeof o1) == 0, "deterministic: len %lld/%lld, first %u %u %u", (long long)n1, (long long)n2, o1[0], o1[1], o1[2]);
    EXPECT(o1[0] == 1 && o1[1] == 2 && o1[2] == 0, "red->green->blue->red (1 2 0)");
}
/* Generate stops at: caller output capacity (maxLen), explicit step limit (Execute maxSteps), cancellation (FL_CANCEL). */
static void T_LIMITS(void) {
    u32 out[40]; u32 seed0[1] = { 0 };
    /* 1. output capacity: EWMA 0 (no budget) -> exactly maxLen tokens, never a write past it */
    uint8_t* s = learned_abc(); RgieCore_SetTscPerMs(s, 3000000); memset(out, 0xEE, sizeof out);
    i64 n = RgieCore_Generate(s, seed0, 1, out, 9);
    EXPECT(n == 9 && out[8] != 0xEEEEEEEEu && out[9] == 0xEEEEEEEEu, "capacity 9 -> %lld tokens, out[9] untouched", (long long)n);
    n = RgieCore_Generate(s, seed0, 1, out, 1); EXPECT(n == 1, "capacity 1 -> %lld", (long long)n);
    n = RgieCore_Generate(s, seed0, 1, NULL, 5); EXPECT(n == 0, "NULL out buffer -> %lld, no access", (long long)n);
    n = RgieCore_Generate(NULL, seed0, 1, out, 5); EXPECT(n == 0, "NULL state -> %lld", (long long)n);
    n = RgieCore_Generate(s, NULL, 1, out, 5); EXPECT(n == 0, "NULL seeds with count 1 -> %lld", (long long)n);
    /* 2. cancellation: FL_CANCEL set by the host stops Generate before the first token */
    s = learned_abc(); RgieCore_SetTscPerMs(s, 3000000); memset(out, 0xEE, sizeof out);
    wr32(s, GS_FLAGS, rd32(s, GS_FLAGS) | FL_CANCEL);
    n = RgieCore_Generate(s, seed0, 1, out, 6);
    EXPECT(n == 0 && out[0] == 0xEEEEEEEEu, "cancelled Generate -> %lld tokens", (long long)n);
    wr32(s, GS_FLAGS, rd32(s, GS_FLAGS) & ~(u32)FL_CANCEL); n = RgieCore_Generate(s, seed0, 1, out, 6);
    EXPECT(n == 6, "after clearing FL_CANCEL -> %lld tokens", (long long)n);
    /* 3. explicit step limit: Execute(maxSteps) with no Ping (no budget) */
    s = learned_abc(); u32 g[1] = { 0 }; u32 plan[64]; RgieCore_SetTscPerMs(s, 3000000);
    RgieCore_Plan(s, g, 1, plan);
    i64 x = RgieCore_Execute(s, 1);
    EXPECT(x == 0 && !(rd32(s, GS_FLAGS) & FL_DONE), "Execute(maxSteps=1) -> %lld, plan not finished (flags 0x%X)", (long long)x, rd32(s, GS_FLAGS));
    x = RgieCore_Execute(s, 64); EXPECT(x == 1 && (rd32(s, GS_FLAGS) & FL_DONE), "Execute(64) completes -> %lld", (long long)x);
    s = learned_abc(); RgieCore_Plan(s, g, 1, plan); wr32(s, GS_FLAGS, rd32(s, GS_FLAGS) | FL_CANCEL);
    x = RgieCore_Execute(s, 64); EXPECT(x == 5 && !(rd32(s, GS_FLAGS) & FL_DONE), "cancelled Execute -> %lld", (long long)x);
    EXPECT(guards_ok(), "guard bytes intact");
}
/* RgieCore_EdgeUpsert (PROPOSED core entry behind rgie_graph_upsert_edge) + EspScore bounds */
static void T_EDGE(void) {
    uint8_t* s = new_state(); i64 a = RgieCore_Intern(s, "alpha", 5), b = RgieCore_Intern(s, "beta", 4);
    u64 es0 = RgieCore_EspScore(s, (u32)a, (u32)b); u64 aim[256];
    i64 r = RgieCore_EdgeUpsert(s, (u32)a, (u32)b, 5);
    EXPECT(r == 5 && rd32(s, GS_TRANS + ((u32)a * 256 + (u32)b) * 4) == 5, "upsert alpha->beta w5 -> %lld, trans=%u", (long long)r, rd32(s, GS_TRANS + ((u32)a * 256 + (u32)b) * 4));
    r = RgieCore_EdgeUpsert(s, (u32)a, (u32)b, 3); EXPECT(r == 8, "second upsert accumulates -> %lld", (long long)r);
    u32 ctx[1] = { (u32)a }; RgieCore_Aim(s, ctx, 1, aim);
    EXPECT(aim[b] >= 8, "edge visible to AIM from alpha: score(beta)=%llu", (unsigned long long)aim[b]);
    printf("  [info] EspScore(alpha,beta) before=%llu after=%llu (direct-edge term, Oh G decision 2026-12-08; asserted in P84-ESP)\n", (unsigned long long)es0, (unsigned long long)RgieCore_EspScore(s, (u32)a, (u32)b));
    wr32(s, GS_TRANS + ((u32)a * 256 + (u32)b) * 4, 0xFFFFFFF0u);
    r = RgieCore_EdgeUpsert(s, (u32)a, (u32)b, 100); EXPECT((u32)r == 0xFFFFFFFFu && rd32(s, GS_TRANS + ((u32)a * 256 + (u32)b) * 4) == 0xFFFFFFFFu, "saturates at 0xFFFFFFFF (%llX)", (unsigned long long)r);
    r = RgieCore_EdgeUpsert(s, 2, 0, 1); EXPECT(r == -1 && RgieCore_LastError(s) == 6, "from id 2 >= vocab(2) -> %lld LastError %lld (ERR_BADID 6)", (long long)r, (long long)RgieCore_LastError(s));
    r = RgieCore_EdgeUpsert(s, 0, 255, 1); EXPECT(r == -1, "to id 255 >= vocab -> %lld", (long long)r);
    r = RgieCore_EdgeUpsert(s, 0x10000, 0, 1); EXPECT(r == -1, "huge from id -> %lld", (long long)r);
    r = RgieCore_EdgeUpsert(NULL, 0, 1, 1); EXPECT(r == -1, "NULL state -> %lld", (long long)r);
    u64 e = RgieCore_EspScore(s, 1000, 2); EXPECT(e == 0 && RgieCore_LastError(s) == 6, "EspScore id 1000 -> %llu (bounds), LastError %lld", (unsigned long long)e, (long long)RgieCore_LastError(s));
    e = RgieCore_EspScore(s, 0x7FFFFFFF, 0x7FFFFFFF); EXPECT(e == 0, "EspScore huge identical ids -> %llu", (unsigned long long)e);
    EXPECT(guards_ok(), "guard bytes intact (no OOB read/write)");
}
/* ESP similarity (Oh G decision 2026-12-08 02:46 ET): score(a,b) = sum_p min(trans[p][a],trans[p][b])
 * + trans[a][b] + trans[b][a], 64-bit accumulate, saturated at 0xFFFF; a==b -> 0x10000; ids >= 256 -> 0 + ERR_BADID. */
static void T_ESP(void) {
    uint8_t* s = new_state(); u32 a = (u32)I(s, "alpha"), b = (u32)I(s, "beta"), g = (u32)I(s, "gamma"), d = (u32)I(s, "delta");
    EXPECT(a == 0 && b == 1 && g == 2 && d == 3, "ids %u %u %u %u", a, b, g, d);
    EXPECT(RgieCore_EspScore(s, a, b) == 0, "fresh state score(a,b) == 0 (got %llu)", (unsigned long long)RgieCore_EspScore(s, a, b));
    RgieCore_EdgeUpsert(s, a, b, 5);
    EXPECT(RgieCore_EspScore(s, a, b) == 5, "direct edge a->b (w5) -> score(a,b) == 5 (got %llu)", (unsigned long long)RgieCore_EspScore(s, a, b));
    EXPECT(RgieCore_EspScore(s, b, a) == 5, "reverse query score(b,a) == 5, symmetric (got %llu)", (unsigned long long)RgieCore_EspScore(s, b, a));
    RgieCore_EdgeUpsert(s, b, a, 2);
    EXPECT(RgieCore_EspScore(s, a, b) == 7, "reverse edge b->a (w2) adds -> 7 (got %llu)", (unsigned long long)RgieCore_EspScore(s, a, b));
    RgieCore_EdgeUpsert(s, g, a, 3); RgieCore_EdgeUpsert(s, g, b, 4);
    EXPECT(RgieCore_EspScore(s, a, b) == 10, "shared predecessor gamma adds min(3,4)=3 -> 10 (got %llu)", (unsigned long long)RgieCore_EspScore(s, a, b));
    RgieCore_EdgeUpsert(s, a, a, 9);
    EXPECT(RgieCore_EspScore(s, a, a) == 0x10000, "self pair score(a,a) == 0x10000 unchanged by self-edge (got %llX)", (unsigned long long)RgieCore_EspScore(s, a, a));
    EXPECT(RgieCore_EspScore(s, a, b) == 15, "self-edge a->a counts once via predecessor a: min(9,5)=5 -> 15 (got %llu)", (unsigned long long)RgieCore_EspScore(s, a, b));
    EXPECT(RgieCore_EspScore(s, g, d) == 0 && RgieCore_EspScore(s, d, g) == 0, "unrelated pair stays 0");
    /* saturation: two shared predecessors with min 0x80000000 each sum to 2^32 (a 32-bit accumulator wraps to 0) */
    uint8_t* t = new_state(); I(t, "alpha"); I(t, "beta"); I(t, "gamma"); I(t, "delta");
    wr32(t, GS_TRANS + (2 * 256 + 0) * 4, 0x80000000u); wr32(t, GS_TRANS + (2 * 256 + 1) * 4, 0x80000000u);
    wr32(t, GS_TRANS + (3 * 256 + 0) * 4, 0x80000000u); wr32(t, GS_TRANS + (3 * 256 + 1) * 4, 0x80000000u);
    EXPECT(RgieCore_EspScore(t, 0, 1) == 0xFFFF, "shared sum 2^32 saturates to 0xFFFF, no 32-bit wrap (got %llX)", (unsigned long long)RgieCore_EspScore(t, 0, 1));
    uint8_t* u = new_state(); I(u, "alpha"); I(u, "beta");
    RgieCore_EdgeUpsert(u, 0, 1, 0xFFFFFFFFu); RgieCore_EdgeUpsert(u, 1, 0, 0xFFFFFFFFu);
    EXPECT(RgieCore_EspScore(u, 0, 1) == 0xFFFF, "saturated direct edges both ways -> 0xFFFF (got %llX)", (unsigned long long)RgieCore_EspScore(u, 0, 1));
    /* invalid ids */
    u64 e = RgieCore_EspScore(s, 256, 0); EXPECT(e == 0 && RgieCore_LastError(s) == 6, "id 256 -> %llu, LastError %lld (ERR_BADID)", (unsigned long long)e, (long long)RgieCore_LastError(s));
    e = RgieCore_EspScore(s, 0, 0xFFFFFFFFu); EXPECT(e == 0, "id 0xFFFFFFFF -> %llu", (unsigned long long)e);
    e = RgieCore_EspScore(s, 200, 0); EXPECT(e == 0, "id 200 (< 256, >= vocab count) -> %llu, in-bounds zero row", (unsigned long long)e);
    /* ABI: the loop path (distinct ids) writes ESI; the exported wrapper must restore RSI and all non-volatiles */
    u64 r = AbiProbeCall((void*)RgieCore_EspScore, (u64)(uintptr_t)s, a, b, 0, 0, 0); u64 m = AbiProbeLastMask();
    EXPECT(r == 15 && m == 0, "AbiProbe EspScore(a,b) loop path -> %llu, clobber mask 0x%llX (bit2 = RSI)", (unsigned long long)r, (unsigned long long)m);
    u64 aim[256]; u32 ctx[1] = { a };
    AbiProbeCall((void*)RgieCore_Aim, (u64)(uintptr_t)s, (u64)(uintptr_t)ctx, 1, (u64)(uintptr_t)aim, 0, 0); m = AbiProbeLastMask();
    EXPECT(m == 0, "AbiProbe Aim (calls gEspShared internally) clobber mask 0x%llX", (unsigned long long)m);
    u32 outg[4];
    AbiProbeCall((void*)RgieCore_Generate, (u64)(uintptr_t)s, (u64)(uintptr_t)ctx, 1, (u64)(uintptr_t)outg, 4, 0); m = AbiProbeLastMask();
    EXPECT(m == 0, "AbiProbe Generate clobber mask 0x%llX", (unsigned long long)m);
    EXPECT(guards_ok(), "guard bytes intact");
}
/* ---------------- P80: Arithmetic ---------------- */
static void T_ARITH(void) {
    uint8_t* s = new_state(); u64 o[2];
    u64 rc = RgieCore_Arithmetic(s, 0, 40, 2, o); EXPECT(rc == 0 && o[0] == 42 && o[1] == 0, "ADD 40+2 rc=%llu -> %llu carry %llu", (unsigned long long)rc, (unsigned long long)o[0], (unsigned long long)o[1]);
    rc = RgieCore_Arithmetic(s, 0, UINT64_MAX, 1, o); EXPECT(rc == 1 && o[0] == 0 && o[1] == 1, "ADD max+1 wraps, carry -> rc=%llu", (unsigned long long)rc);
    rc = RgieCore_Arithmetic(s, 1, 0, 1, o); EXPECT(rc == 1 && o[0] == UINT64_MAX && o[1] == 1, "SUB 0-1 borrow rc=%llu", (unsigned long long)rc);
    rc = RgieCore_Arithmetic(s, 1, 10, 3, o); EXPECT(rc == 0 && o[0] == 7, "SUB 10-3=7");
    rc = RgieCore_Arithmetic(s, 2, 1ull << 32, 1ull << 32, o); EXPECT(rc == 1 && o[0] == 0 && o[1] == 1, "MUL 2^32*2^32 = 2^64 (hi=1) overflow rc=%llu", (unsigned long long)rc);
    rc = RgieCore_Arithmetic(s, 2, UINT64_MAX, UINT64_MAX, o); EXPECT(rc == 1 && o[0] == 1 && o[1] == UINT64_MAX - 1, "MUL max*max exact 128-bit");
    rc = RgieCore_Arithmetic(s, 2, 3, 4, o); EXPECT(rc == 0 && o[0] == 12 && o[1] == 0, "MUL 3*4=12");
    rc = RgieCore_Arithmetic(s, 3, 7, 2, o); EXPECT(rc == 0 && o[0] == 3, "DIV 7/2=3");
    rc = RgieCore_Arithmetic(s, 3, UINT64_MAX, 1, o); EXPECT(rc == 0 && o[0] == UINT64_MAX, "DIV max/1");
    rc = RgieCore_Arithmetic(s, 3, 1, 0, o); EXPECT(rc == 3 && RgieCore_LastError(s) == 3, "DIV /0 -> rc %llu LastError %lld (ERR_DIVZERO=3)", (unsigned long long)rc, (long long)RgieCore_LastError(s));
    rc = RgieCore_Arithmetic(s, 4, 17, 5, o); EXPECT(rc == 0 && o[0] == 2, "MOD 17%%5=2");
    rc = RgieCore_Arithmetic(s, 4, 17, 0, o); EXPECT(rc == 3, "MOD %%0 -> 3");
    rc = RgieCore_Arithmetic(s, 9, 1, 1, o); EXPECT(rc == 4 && RgieCore_LastError(s) == 4, "bad op -> 4 LastError 4");
    rc = RgieCore_Arithmetic(s, 0, 1, 1, NULL); EXPECT(rc == 5, "null out -> ERR_NULLPTR 5 (rc %llu)", (unsigned long long)rc);
    EXPECT(guards_ok(), "guard bytes intact");
}
/* ---------------- P81/P82: Plan, Verify, Execute ---------------- */
static uint8_t* learned_file(void) {
    uint8_t* s = new_state();
    RgieCore_Learn(s, "open file read data close file open file read data close file", 61);
    return s;
}
static void T_PLAN(void) {
    uint8_t* s = learned_file(); u32 plan[64]; memset(plan, 0xEE, sizeof plan);
    EXPECT(I(s, "open") == 0 && I(s, "file") == 1 && I(s, "read") == 2 && I(s, "data") == 3 && I(s, "close") == 4, "ids open..close = 0..4");
    u32 g1[1] = { 0 }; i64 n = RgieCore_Plan(s, g1, 1, plan);
    EXPECT(n == 2 && plan[0] == 0 && plan[1] == 1, "Plan([open]) -> len %lld [%u %u] (expect 2: open file)", (long long)n, plan[0], plan[1]);
    EXPECT(rd32(s, GS_PLAN_CNT) == 2 && rd32(s, GS_PLAN) == 0 && rd32(s, GS_PLAN + 4) == 1, "plan stored in state GS_PLAN (cnt %u: %u %u)", rd32(s, GS_PLAN_CNT), rd32(s, GS_PLAN), rd32(s, GS_PLAN + 4));
    EXPECT(rd32(s, GS_FLAGS) == 0, "Plan resets flags");
    u32 g2[2] = { 0, 2 }; n = RgieCore_Plan(s, g2, 2, plan);
    EXPECT(n == 4 && plan[0] == 0 && plan[1] == 2 && plan[2] == 1 && plan[3] == 3, "Plan([open,read]) -> [%u %u %u %u] (expect goals then top continuations: 0 2 1 3)", plan[0], plan[1], plan[2], plan[3]);
    u32 g3[1] = { 1 }; n = RgieCore_Plan(s, g3, 1, plan);
    EXPECT(n == 3 && plan[1] == 2 && plan[2] == 0, "Plan([file]) -> best1 read(2) best2 open(1) [%u %u %u]", plan[0], plan[1], plan[2]);
    u32 g20[20]; for (int i = 0; i < 20; i++) g20[i] = 4; n = RgieCore_Plan(s, g20, 20, plan);
    EXPECT(n <= 64 && n >= 16, "20 goals clamp to GOAL_MAX 16 -> len %lld", (long long)n);
    EXPECT(guards_ok(), "guard bytes intact");
}
static void T_VERIFY(void) {
    uint8_t* s = learned_file();
    u32 p1[2] = { 0, 1 }; EXPECT(RgieCore_Verify(s, p1, 2) == 0, "verify [open file] -> 0 pass");
    u32 p2[2] = { 0, 2 }; i64 v = RgieCore_Verify(s, p2, 2);
    EXPECT(v == 2 && RgieCore_LastError(s) == 101 && (rd32(s, GS_FLAGS) & FL_VERIFY_FAIL), "verify [open read] -> %lld LastError %lld FL_VERIFY_FAIL (expect 2, 101)", (long long)v, (long long)RgieCore_LastError(s));
    u32 p3[2] = { 3, 3 }; EXPECT(RgieCore_Verify(s, p3, 2) == 0, "identical pair passes");
    u32 p4[2] = { 0, 99 }; v = RgieCore_Verify(s, p4, 2);
    EXPECT(v == 2 && RgieCore_LastError(s) == 6, "out-of-vocab id at step 1 -> %lld LastError %lld (expect 2, ERR_BADID 6)", (long long)v, (long long)RgieCore_LastError(s));
    EXPECT(RgieCore_Verify(s, p1, 0) == 0, "empty plan -> 0 (vacuous)");
}
static void T_EXECUTE(void) {
    uint8_t* s = learned_file(); u32 plan[64];
    u32 g1[1] = { 0 }; i64 n = RgieCore_Plan(s, g1, 1, plan);
    i64 v = RgieCore_Verify(s, plan, (u32)n); i64 x = RgieCore_Execute(s, 64); i64 le = RgieCore_LastError(s);
    EXPECT(n == 2 && v == 0 && x == 1 && le == 0 && (rd32(s, GS_FLAGS) & FL_DONE), "plan->verify->execute: len %lld verify %lld execute %lld lastErr %lld FL_DONE", (long long)n, (long long)v, (long long)x, (long long)le);
    /* self-correction: plan [open read file data] fails at step 1; Execute repairs via gAim + Verify. */
    s = learned_file(); u32 g2[2] = { 0, 2 }; n = RgieCore_Plan(s, g2, 2, plan);
    v = RgieCore_Verify(s, plan, (u32)n);
    EXPECT(v == 2 && RgieCore_LastError(s) == 101, "pre-verify fails at step 1 (%lld)", (long long)v);
    x = RgieCore_Execute(s, 64);
    u32 f = rd32(s, GS_FLAGS);
    EXPECT(x == 1 && (f & FL_CORRECTED) && (f & FL_DONE), "Execute corrects and completes -> %lld flags 0x%X", (long long)x, f);
    EXPECT(rd32(s, GS_PLAN + 4) == 1 && rd32(s, GS_PLAN + 12) == 2, "repaired plan [%u %u %u %u] (expect 0 1 1 2)", rd32(s, GS_PLAN), rd32(s, GS_PLAN + 4), rd32(s, GS_PLAN + 8), rd32(s, GS_PLAN + 12));
    /* out-of-vocab plan step must not write outside the state */
    s = learned_file(); u32 g3[1] = { 200 }; n = RgieCore_Plan(s, g3, 1, plan);
    i64 t = RgieCore_Tick(s);
    EXPECT(t == 3 && RgieCore_LastError(s) == 6, "Tick on id 200 (vocab 5) -> %lld LastError %lld (expect 3, ERR_BADID)", (long long)t, (long long)RgieCore_LastError(s));
    EXPECT(guards_ok(), "guard bytes intact");
}
/* ---------------- P87: Ping / TSC ---------------- */
static void T_PING(void) {
    uint8_t* s = new_state();
    EXPECT(rd64(s, GS_PING_EWMA) == 0, "EWMA starts 0");
    RgieCore_Ping(s, 8); EXPECT(rd64(s, GS_PING_EWMA) == 0x10000, "Ping 8ms from 0 -> 0x%llX (expect 1.0ms = 0x10000, alpha 1/8)", (unsigned long long)rd64(s, GS_PING_EWMA));
    RgieCore_Ping(s, 8); EXPECT(rd64(s, GS_PING_EWMA) == 0x1E000, "Ping 8ms again -> 0x%llX (expect 0x1E000)", (unsigned long long)rd64(s, GS_PING_EWMA));
    for (int i = 0; i < 200; i++) RgieCore_Ping(s, 8);
    EXPECT(rd64(s, GS_PING_EWMA) > 0x7F000 && rd64(s, GS_PING_EWMA) <= 0x80000, "converges to 8ms (0x%llX)", (unsigned long long)rd64(s, GS_PING_EWMA));
    for (int i = 0; i < 200; i++) RgieCore_Ping(s, 0);
    EXPECT(rd64(s, GS_PING_EWMA) < 0x1000, "decays toward 0 on 0ms pings (0x%llX; signed sar)", (unsigned long long)rd64(s, GS_PING_EWMA));
    RgieCore_SetTscPerMs(s, 2500000); EXPECT(rd64(s, 0x4327C) == 2500000, "SetTscPerMs stores ticks");
}
/* ---------------- P88: UTF-8 + syntax ---------------- */
static void T_UTF8(void) {
    const char* t = "h\xC3\xA9llo \xE2\x9C\x93";
    EXPECT(rgie_utf8_validate(t, strlen(t)) == 7, "mixed text -> 7 codepoints");
    EXPECT(rgie_utf8_validate("", 0) == 0, "empty -> 0");
    struct { const char* b; int n; const char* what; } bad[] = {
        {"\xC0\xAF",2,"overlong C0 AF"}, {"\xC1\xBF",2,"overlong C1 BF"}, {"\xE0\x80\xAF",3,"overlong E0 80 AF"},
        {"\xF0\x80\x80\xAF",4,"overlong F0 80 80 AF"}, {"\xED\xA0\x80",3,"surrogate ED A0 80"}, {"\xED\xBF\xBF",3,"surrogate ED BF BF"},
        {"\xF4\x90\x80\x80",4,"> U+10FFFF F4 90"}, {"\xF5\x80\x80\x80",4,"lead F5"}, {"\xE2\x82",2,"truncated E2 82"},
        {"\x80",1,"lone continuation"}, {"\xF8\x88\x80\x80\x80",5,"5-byte lead"}, {"\xC3\x28",2,"bad continuation"} };
    for (unsigned i = 0; i < sizeof bad / sizeof bad[0]; i++) EXPECT(rgie_utf8_validate(bad[i].b, bad[i].n) == -1, "reject %s", bad[i].what);
    struct { const char* b; int n; } good[] = { {"\xC2\x80",2}, {"\xDF\xBF",2}, {"\xE0\xA0\x80",3}, {"\xED\x9F\xBF",3}, {"\xEE\x80\x80",3}, {"\xEF\xBF\xBF",3}, {"\xF0\x90\x80\x80",4}, {"\xF4\x8F\xBF\xBF",4} };
    for (unsigned i = 0; i < sizeof good / sizeof good[0]; i++) EXPECT(rgie_utf8_validate(good[i].b, good[i].n) == 1, "accept boundary case %u", i);
    u32 cp = 0xDEAD; i64 k;
    k = rgie_utf8_decode_one("A", &cp); EXPECT(k == 1 && cp == 'A', "decode 'A'");
    k = rgie_utf8_decode_one("\xC3\xA9", &cp); EXPECT(k == 2 && cp == 0xE9, "decode U+00E9");
    k = rgie_utf8_decode_one("\xE2\x9C\x93", &cp); EXPECT(k == 3 && cp == 0x2713, "decode U+2713 -> %lld 0x%X", (long long)k, cp);
    k = rgie_utf8_decode_one("\xF0\x9F\x98\x80", &cp); EXPECT(k == 4 && cp == 0x1F600, "decode U+1F600 (4-byte) -> %lld 0x%X", (long long)k, cp);
    k = rgie_utf8_decode_one("\xF4\x8F\xBF\xBF", &cp); EXPECT(k == 4 && cp == 0x10FFFF, "decode U+10FFFF");
    cp = 0x1234;
    EXPECT(rgie_utf8_decode_one("\xC0\xAF", &cp) == 0 && cp == 0x1234, "decode overlong C0 AF -> 0, out untouched");
    EXPECT(rgie_utf8_decode_one("\xE0\x80\xAF", &cp) == 0, "decode overlong E0 80 AF -> 0");
    EXPECT(rgie_utf8_decode_one("\xED\xA0\x80", &cp) == 0, "decode surrogate -> 0");
    EXPECT(rgie_utf8_decode_one("\xF4\x90\x80\x80", &cp) == 0, "decode > U+10FFFF -> 0");
    EXPECT(rgie_utf8_decode_one("\x80", &cp) == 0, "decode lone continuation -> 0");
    EXPECT(rgie_utf8_decode_one("\xC3\x28", &cp) == 0, "decode bad continuation -> 0");
}
static void T_SYNTAX(void) {
    char b[64];
    strcpy(b, "f(a[1]{x})"); EXPECT(rgie_syntax_check_balanced(b, strlen(b)) == 1, "'f(a[1]{x})' balanced");
    strcpy(b, "({[})"); EXPECT(rgie_syntax_check_balanced(b, 5) == 0, "'({[})' rejected");
    strcpy(b, ")("); EXPECT(rgie_syntax_check_balanced(b, 2) == 0, "')(' rejected");
    EXPECT(rgie_syntax_check_balanced(b, 0) == 1, "empty input balanced");
    strcpy(b, "((("); EXPECT(rgie_syntax_check_balanced(b, 3) == 0, "unclosed rejected");
    strcpy(b, "abc"); EXPECT(rgie_syntax_check_balanced(b, 3) == 1, "no delimiters balanced");
    strcpy(b, "(]"); EXPECT(rgie_syntax_check_balanced(b, 2) == 0, "'(]' rejected");
    strcpy(b, "()x"); EXPECT(rgie_syntax_check_balanced(b, 2) == 1, "length bound respected ('()' of '()x')");
    strcpy(b, "([)]"); i64 r = rgie_syntax_check_balanced(b, 4);
    printf("  [info] interleaved '([)]' -> %lld (per-type counters; see report)\n", (long long)r);
}

typedef void (*tfn)(void);
static struct { const char* id; const char* what; tfn f; } TESTS[] = {
    {"P77-INTERN",  "GenesisIntern dedup/retrieve/error contract", T_INTERN},
    {"P77-CAPACITY","Vocabulary capacity boundary, no OOB",       T_CAPACITY},
    {"P78-LEARN",   "GenesisLearn tokens/counts/transitions",     T_LEARN},
    {"P79-GENERATE","GenesisGenerate valid ids incl. seed 0",     T_GENERATE},
    {"P79-DETERMINISM","Generate determinism",                    T_DETERMINISM},
    {"P79-BUDGET",  "Generate budget: EWMA 0 = no limit, Ping applies", T_BUDGET},
    {"P79-LIMITS",  "Generate/Execute: capacity, cancel, step limit, null args", T_LIMITS},
    {"P84-EDGE",    "EdgeUpsert + EspScore bounds (memory safety)", T_EDGE},
    {"P76-ESP",     "ESP: shared predecessors + direct edges, saturation, ids, ABI", T_ESP},
    {"P80-ARITH",   "GenesisArithmetic overflow/div boundaries",  T_ARITH},
    {"P81-PLAN",    "GenesisPlan decomposition + state",          T_PLAN},
    {"P82-VERIFY",  "GenesisVerify pass/fail paths",              T_VERIFY},
    {"P82-EXECUTE", "Execute incl. self-correction + bad id",     T_EXECUTE},
    {"P87-PING",    "Ping EWMA + SetTscPerMs state updates",      T_PING},
    {"P88-UTF8",    "UTF-8 validate/decode malformed+boundary",   T_UTF8},
    {"P88-SYNTAX",  "Syntax balance incl. empty input",           T_SYNTAX},
};
#define NT (int)(sizeof TESTS / sizeof TESTS[0])

int main(int argc, char** argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc == 3 && !strcmp(argv[1], "--one")) {
        for (int i = 0; i < NT; i++) if (!strcmp(argv[2], TESTS[i].id)) {
            rgie_crashdiag_install(TESTS[i].id);
#ifndef _WIN32
            alarm(60);                       /* hang -> SIGALRM, reported as CRASH/timeout */
#endif
            printf("== %s: %s\n", TESTS[i].id, TESTS[i].what); fflush(stdout);
            TESTS[i].f();
            return g_fail ? 1 : 0;
        }
        printf("unknown test %s\n", argv[2]); return 99;
    }
    int pass = 0;
    for (int i = 0; i < NT; i++) {
        printf(">> START %s\n", TESTS[i].id); fflush(stdout);
        unsigned long code = 0xFFFFFFFFul;
#ifdef _WIN32
        char self[MAX_PATH], cmd[MAX_PATH + 64]; GetModuleFileNameA(NULL, self, MAX_PATH);
        snprintf(cmd, sizeof cmd, "\"%s\" --one %s", self, TESTS[i].id);
        STARTUPINFOA si; PROCESS_INFORMATION pi; memset(&si, 0, sizeof si); si.cb = sizeof si; memset(&pi, 0, sizeof pi);
        if (CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
            if (WaitForSingleObject(pi.hProcess, 60000) == WAIT_TIMEOUT) TerminateProcess(pi.hProcess, 0xDEAD);
            DWORD c; GetExitCodeProcess(pi.hProcess, &c); code = c; CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        } else printf("CreateProcess failed %lu\n", GetLastError());
#else
        pid_t pid = fork();
        if (pid == 0) { execl("/proc/self/exe", argv[0], "--one", TESTS[i].id, (char*)0); _exit(98); }
        int st = 0; waitpid(pid, &st, 0); code = WIFEXITED(st) ? (unsigned long)WEXITSTATUS(st) : 0xC0DEul;
#endif
        const char* verdict = code == 0 ? "PASS" : code == 1 ? "FAIL" : code == 0xDEAD ? "TIMEOUT" : "CRASH";
        if (code == 0) pass++;
        printf(">> END   %s %s exit=0x%08lX\n", TESTS[i].id, verdict, code); fflush(stdout);
    }
    printf("\n=== rgie_genesis_regress: %d/%d passed ===\n", pass, NT);
    return NT - pass;
}
