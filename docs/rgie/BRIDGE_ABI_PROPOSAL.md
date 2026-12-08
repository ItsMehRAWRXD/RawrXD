# RGIE bridge / intent / confidence ABI — PROPOSED, NOT RECOVERED

**Status: PROPOSED.** No authoritative contract document for the RGIE bridge modules, `rgie_classify_intent` or
`rgie_calibrate_confidence` was found anywhere (see section 5). Everything below is derived from (a) the C prototypes and
expectations in `rgie_full_cert.cpp` / `rgie_p3_cert.c`, (b) the header comments of the phase3_verified bridge sources, and
(c) the real behaviour of the core procedures. It must be reviewed by the owner before being treated as a contract.
Written 2026-12-08 (America/New_York). Nothing here was invented to make a gate pass: where a gate's own expectation looks
wrong it is reported (section 4), not changed.

## 1. Core procedure ABIs (existing, Win64)

All are `RGIE_ABI_WRAP` wrappers over `RgieCoreImpl_*`: they save RBX/RBP/RSI/RDI/R12–R15 and XMM6–15 and forward the
5th argument. State is a caller-allocated block of `RgieCore_Size()` = 0x43324 bytes.

| proc | args | returns |
|---|---|---|
| `RgieCore_Init(state)` | RCX | 0, or 5 (ERR_NULLPTR) for NULL |
| `RgieCore_Intern(state, text, len)` | RCX,RDX,R8 | id, or -1 (LastError 2 empty / >31 bytes, 1 vocab full) |
| `RgieCore_Learn(state, text, len)` | RCX,RDX,R8 | tokens learned |
| `RgieCore_EspScore(state, a, b)` | RCX,RDX,R8 | sum over predecessors p of min(trans[p][a], trans[p][b]) + trans[a][b] + trans[b][a], saturated at 0xFFFF (section 6, Oh G decision) |
| `RgieCore_Aim(state, ctxIds*, n, outScores*)` | RCX,RDX,R8,R9 | count (256) |
| `RgieCore_Generate(state, seedIds*, n, outIds*, maxLen)` | RCX,RDX,R8,R9,[rsp+28h] | tokens written |
| `RgieCore_Arithmetic(state, op, a, b, out128*)` | RCX,EDX,R8,R9,[rsp+28h] | 0 ok, 1 overflow/carry, 3 div0, 4 bad op, 5 null out |
| `RgieCore_Plan(state, goalIds*, n, outPlan*)` | RCX,RDX,R8,R9 | plan length |
| `RgieCore_Verify(state, plan*, n)` | RCX,RDX,R8 | 0 ok, 2 failed (LastError 100+step) |
| `RgieCore_Execute(state, maxSteps)` | RCX,RDX | final Tick status: 1 plan complete, 0 step limit reached, 2 budget, 3 uncorrectable verify failure, 4 dry run, 5 cancelled (FL_CANCEL, PROPOSED) |
| `RgieCore_Ping`, `RgieCore_SetTscPerMs`, `RgieCore_Tick`, `RgieCore_LastError` | — | current returns kept (owner decision) |

## 2. New core entry (PROPOSED): `RgieCore_EdgeUpsert`

`RgieCore_EdgeUpsert(state RCX, from EDX, to R8D, weight R9D) -> RAX`
Adds `weight` observations of edge `from -> to` to the 256x256 transition matrix, i.e. exactly what `Learn` does for each
adjacent token pair, but addressed by id. Saturates at 0xFFFFFFFF. Returns the new weight, or -1 (LastError `ERR_BADID`=6
if either id >= vocab count; NULL state -> -1 without LastError). It is needed because no existing core proc can write one
edge by id (the old `rgie_graph` bridge called `GenesisLearn(state, text, len)` with ids in the text/len registers).

## 3. Bridge translations (C ABI callers -> core procs)

| bridge | C prototype (from `rgie_full_cert.cpp`) | translation |
|---|---|---|
| `rgie_graph_upsert_edge` | `int64 (void*, u32 from, u32 to, u32 weight)` | tail jump to `RgieCore_EdgeUpsert` (same register shape) |
| `rgie_math_eval` | `int (void*, int op, i64 a, i64 b, i64* out)` | tail jump to `RgieCore_Arithmetic` (same shape; caller's 5th arg stays valid) |
| `rgie_plan_path` | `int64 (void*, u32 start, u32 goal, u32* path_out)` | `RgieCore_Plan` with goal set {start, goal}; **goal decomposition, not shortest path** (the core has no path search). -1 on NULL state/path_out |
| `rgie_search_esp_aim` | `int64 (void*, u32 node, u64 goal_hash)` | `RgieCore_Aim` with context {node}; returns the best-scoring id (lowest id on ties), -1 if none. `goal_hash` ignored (core AIM has no goal-hash input) |
| `rgie_generate_next` | `int64 (void*, u32 seed, u64 goal_hash)` | `RgieCore_Generate` with seed {seed}, maxLen 1; returns next id or -1. `goal_hash` ignored |
| `rgie_infer_step` | `int64 (void*, u32 node, u64 goal_hash)` | tail jump to `rgie_generate_next` |
| `rgie_classify_intent` | `int32 (const char*, size_t)` | words = ASCII-letter runs; first word *beginning with* a table verb decides: fix/format/patch/prove -> 2 PATCH; verify/validate/test -> 3 VERIFY; generate/write -> 4 GENERATE; else/empty/NULL -> 1 QUERY |
| `rgie_calibrate_confidence` | `int32 (i32 score, i32 contradiction_mask, i32 grammar_valid)` | clamp score to 0..10000 (basis points); 0 if any contradiction bit set or grammar invalid |

Expectations used by the gates: INT-01 "fix this bug" = 2, INT-02 "verify the code" = 3, INT-03 "generate report" = 4,
CONF-01 (8500,0,1) = 8500, CONF-02 (8500,1,1) = 0, CONF-03 (8500,0,0) = 0; RGIE-05 also "what is this" = 1,
"can you verify this" = 3; RGIE-15 (20000,0,1) = 10000.
The intent verb table and the 0..10000 range come from the modules' own header comments; the old bodies did not match them
(intent looked only at the first character; confidence masked the score with 3FFFh so 20000 became 3616).

## 4. Open items for the owner

* **RGIE-07 — resolved by Oh G decision (2026-12-08 02:46 ET), test unchanged.** Originally FAILED (ESP 0 -> 0) because
  `EspScore` counted shared predecessors only. Oh G decided to change the ESP definition to count direct edges and keep RGIE-07
  as is; see section 6. RGIE-07 now passes on the PC (esp before=0 after=5).
* **`rgie_verify_state`/verify bridge is vacuous** against the core (no contract for what it should check).
* **Cancellation (`FL_CANCEL` = 32) is PROPOSED:** a host-set flag in `GS_FLAGS`; `Generate` stops at the next token boundary
  and `Execute` returns 5. No existing contract defines cancellation.
* Generate budget: `GS_PING_EWMA == 0` means no time limit until the first valid Ping (owner decision); after a Ping the
  budget applies. Output is always bounded by `maxLen` (output capacity), `FL_CANCEL` and the explicit token limit.
* `goal_hash` in the search/generate/infer bridges is ignored; syntax per-bracket-type counters (interleaved `([)]` is balanced);
  Houdini has no Vulkan context creation, see the staging report.

## 5. Contract search record (read-only)

* GitHub code search of the default branch for the export names (`rgie_graph_upsert_edge`, `rgie_math_eval`, ...): 0 hits.
* Path search of full history, 865 refs: no tracked RGIE sources before commit A of this branch.
* Box `/workspace/rgie_alt` (new, src, p2, scripts, out): only the generator output and `rgie_full_cert.cpp`
  (SHA-256 `6919B26F59CAEBD5607051DEE13CE1F14B8B9E4E25CABB0BA6440E3B4E326A6B`) which holds the prototypes/expectations above.
* PC `F:\rawrxd` and the `F:\rawrxd_*` backup roots: `rg` over `F:\rawrxd` and all 40 `F:\rawrxd_*` / `RawrXD_*` roots (text files < 3 MB, `.git`/`node_modules`/binaries and `rgie_full_cert.cpp` excluded; 2026-12-08 PC run, 96 files hit). Every hit is one of: a bridge/intent/confidence `.asm` body (the phase3_verified generator output or an older copy of it), `emit_rgie_34.ps1` (SHA-256 `6A4349758FA114F44A6A0CBB3238F4BF3A163767C6D095BA7EBE6ED0CF98B817`, the generator that wrote those bodies), `rgie_p3_cert.c`, a run log/receipt, a symbol table (`symbols_rgie.csv`, `symbol_owners.csv`: names only) or `rgie_recovery_vs_repo_175947.patch` (SHA-256 `FFA491477E0AED669FFCCC0A6ED1C9BBA8CF79E9F3E374A0900BC8E077E0C848`: the removed old bodies). **No `.md`, `.h`, `.hpp`, `.inc` or `.cpp` header/contract document defines these functions.** (A first PowerShell-only scan was abandoned because it was too slow; the `rg` scan is the record.)
* `rgie.inc` (SHA-256 `A14C1CFBAD80CC2F16E6CF6874AB29BC6EA1941D26DE6602D7BE7DF780ADE20D`) defines no intent/confidence constants; no `rgie_types.inc` exists anywhere found.

## 6. ESP similarity definition — **Oh G decision, 2026-12-08 02:46 ET** (not recovered, not proposed by the agent)

Decision text: "Change the ESP score definition to count direct edges, keep RGIE-07 as is."

    RgieCore_EspScore(a, b) = min( 0xFFFF,  sum over p < vocab_count of min(trans[p][a], trans[p][b])   (shared predecessors)
                                          + trans[a][b] + trans[b][a] )                                (direct edges)
    a == b          -> 0x10000 (unchanged)
    a or b >= 256   -> 0, LastError ERR_BADID (6); ids < 256 but >= vocab_count read zero rows (in bounds)

* **Symmetric direct term (both a->b and b->a):** chosen so the score stays a similarity (`score(a,b) == score(b,a)`, as the
  shared-predecessor part already is). First written in commit 3b83c02a (other assistant); kept here. If Oh G wants only a->b
  to count, that is a one-line change plus the P76-ESP "reverse" cases.
* **64-bit accumulation:** every term is a u32 (EdgeUpsert saturates cells at 0xFFFFFFFF), so the shared sum can reach 2^32.
  The 32-bit `add r9d, esi` in 3b83c02a wrapped to 0 in that case (regress P76-ESP saturation case FAILED on the PC against
  3b83c02a: got 0, expected 0xFFFF); the sum is now 64-bit and only then saturated.
* **Scope: exported score only, not AIM.** gAim adds `8 * ESP(ctx, candidate)` to each candidate. Applying the direct-edge
  term there (as 3b83c02a did, through the shared gEspScore) re-added the ctx->candidate transition AIM already counts and,
  through the reverse term, rewarded stepping back along an edge: on the PC, regress P79-GENERATE ("a b c" cycle produced
  1 2 1 2 0 1 instead of 1 2 0 ...), P79-BUDGET and P82-EXECUTE failed with expected values unchanged. gAim therefore uses
  `gEspShared` (shared-predecessor part, the previous behaviour); `RgieCore_EspScore` uses the full definition.
  **This split is the agent's call to keep existing generation behaviour and needs Oh G's confirmation.**
* Regression: `rgie_genesis_regress.c` P76-ESP covers direct, reverse, both directions, shared predecessor, self pair,
  self-edge, unrelated pair, shared-sum saturation (2^32), direct saturation, ids 256 / 0xFFFFFFFF / 200, and an ABI probe of
  `RgieCore_EspScore` (loop path writes ESI), `RgieCore_Aim` and `RgieCore_Generate` (all non-volatile GPR + XMM6-15).
