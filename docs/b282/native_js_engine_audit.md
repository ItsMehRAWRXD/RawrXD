# P88 — Native JS runtime audit (audit only, no implementation)

Audited 2026-12-08 (EST) on the Linux box. B282 head at audit time: `97ecab944`.
Nothing here is implemented or integrated. QuickJS (`3rdparty/quickjs_ng`, vendored
third-party) stays the extension-host engine and is **not** the native engine; no result
below comes from QuickJS.

## 1. Where the three named files live

None of the three files is on the B282 head or on `rawrxd/consolidation`. They exist only
in preserved snapshot branches of the history mirror (`/workspace/rawrxd-preserve/rawrxd.git`).

| File | Snapshot commit (branch) | Blob | Size | On B282 head |
|---|---|---|---|---|
| `masm_node/js_engine.asm` | `d6ce3d8c8d` (`codex/source-sync-583de580/pr37/ci-hygiene`) | `7b7e091211` | 9,568 B / 385 lines | no |
| `src/masm/rawrxd_script_vm.asm` | `345ba71a88` (`codex/source-sync-3b67c48d/worktree/feat/hexmag-polymorphic-repeat-tuner-masm`); variant blob `76e9e63445` in `d6ce3d8c8d` | `c5ccb4dad7` | 12,079 B / 370 lines | no |
| `native_toolchain/js_lexer.c` | `d6ce3d8c8d` | `dfdba7fe58` | 43,725 B / 1,108 lines | no |

## 2. Findings per file

### 2.1 `masm_node/js_engine.asm` — demo skeleton, not an engine

The header claims "Pure x64 MASM JavaScript Engine". The code is a driver around empty helpers.

| Stage | What exists | Verdict |
|---|---|---|
| Tokenizer | `tokenize_js PROC` = `xor rax, rax; ret` | missing |
| Parser | `parse_ast`, `optimize_ast` = `xor rax, rax; ret`; `js_parse` calls them and returns 1 | missing |
| Compiler/JIT | `jit_init`, `generate_x64_code`, `emit_machine_code`, `patch_relocations` = `xor rax, rax; ret`; `js_compile` returns 1 | missing |
| Execution | `js_execute` returns 1 without calling anything ("simulated") | missing |
| Loader | `load_js_file` = `xor rax, rax; ret` | missing |
| GC / heap | `gc_init` empty; `heap_alloc` calls `HeapAlloc` but reads its size from `[rbp+48]` (caller's frame, not an argument) | broken / missing |
| Host bindings | `print_string` (WriteConsoleA) is real; `console_log` forwards to it; `array_push` is empty | console only |
| Self-test | `main` prints "[OK] JavaScript parsed/JIT/execution successful" and "MASM Node.js Engine: OPERATIONAL" because every stage returns 1 unconditionally | synthetic success; must not be cited as evidence |

### 2.2 `src/masm/rawrxd_script_vm.asm` — "Phase 0" bytecode dispatch, does not assemble as written

| Stage | What exists | Verdict |
|---|---|---|
| Tokenizer / parser | none (expects bytecode input) | missing |
| Bytecode | opcodes `OP_LOAD_INT 0x01`, `OP_LOAD_CONST 0x02`, `OP_ADD 0x03`, `OP_SUB 0x04` (stub), `OP_RETURN 0x07`; 256-entry dispatch table | partial |
| Execution | direct-threaded `dispatch_loop`; `JsInterpreter_Run(rcx=bytecode, rdx=size)`; 4 virtual registers addressed by x64 encodings 0x08–0x0B | partial, defective |
| Host bindings | none | missing |

Defects found by reading (not assembled: no MASM/ml64 on the box):

1. **Undefined register aliases.** `CODE_BASE`, `PC`, `GLOBAL_CTX`, `ARENA_BASE`, `ARENA_BUMP`, `IC_TABLE`, `V0`–`V3` are used as operands (`mov CODE_BASE, rcx`, `xor PC, PC`, `xor V0, V0`…) but never defined with `EQU`/`TEXTEQU`; the comment even says "no EQU redefinition allowed for register names". MASM would reject these.
2. **`op_add` destroys virtual registers.** It loads the `src_b` register *index* into `r8d`, which is V0, before saving anything. It then pushes r8–r11 and pops them before returning to the loop, so the saved V0 is already the clobbered index; it also uses `r9` (V1) to hold the `src_a` value. Any operand in V0/V1 is corrupted.
3. **No bounds check on the bytecode.** `rdx` (size) is never used. A stream without `OP_RETURN` runs past the end of the buffer.
4. **Unimplemented opcodes are skipped silently.** `op_unimplemented` does `inc rbx` and continues, so unknown opcodes and operand bytes are executed as opcodes.
5. **`op_load_const` skips 5 bytes** after the opcode byte was already consumed ("OP(1) + REG(1) + IDX(2) + PAD(1)"), which does not match a 4-byte fixed instruction format.
6. Dispatch entry 0x00 is labelled "OP_LOAD_CONST (stub)" but points to `op_unimplemented`, while 0x02 is also `OP_LOAD_CONST`.

### 2.3 `native_toolchain/js_lexer.c` — real tokenizer with defects; no parser

Build and run on the box (GCC 14.2, Linux):

- As committed, it does **not compile**: `js_lexer.c:157: error: unknown type name 'va_list'` (missing `#include <stdarg.h>`).
- With `-include stdarg.h -DJS_LEXER_TEST` (main is behind `JS_LEXER_TEST`) it builds with 3 warnings (two unused `hex` buffers at 351/360, unused `js_lexer_skip_whitespace`) and its built-in sample reports `SUCCESS: Tokenized 184 tokens with 0 errors`.

Edge-case input (`t1.js`):
```
const a = 10 / 2;
const b = (x) / 2;
const c = x /= 2;
const d = `a${ {k: 1}.k }b`;
const e = 'unterminated
const f = /* unterminated
```
Result: `RESULT=-1`, errors "Unterminated regex at line 1/2/3" and "Unterminated template literal at line 4". Observed defects:

| # | Defect | Evidence |
|---|---|---|
| L1 | Missing `<stdarg.h>` | compile error above |
| L2 | Every `/` outside a comment is read as a regex start; division and `/=` are lost and reported as "Unterminated regex". The code comment admits "context-sensitive, simplified" | `10 / 2` → no DIVIDE token, error 1 |
| L3 | `??` (nullish coalescing) is emitted as two `QUESTION` tokens | built-in sample tokens 169–170 |
| L4 | Template `${…}` containing an object literal is mis-tokenized: the `}` of `{k: 1}` ends the substitution, the closing `` ` `` is consumed, and the rest of the file (lines 5–6) is dropped. Only `)` decrements `template_depth` (line 620) | tokens 17–28, no STRING/TEMPLATE for `'unterminated` |
| L5 | Unterminated string and unterminated block comment are not reported because of L4 | only 4 errors listed |
| L6 | Literal values are not computed: `JSToken.value` (`int_val`, `float_val`, `string_val`) is never written | `grep "value\."` → none |
| L7 | Token text is capped at `MAX_TOKEN_TEXT` (256) / `MAX_STRING_LENGTH` (4096) without an error when truncated | buffer bounds in readers |

Parser: none in this file. Execution: none. Host bindings: none.

## 3. Related in-house engine in history (not one of the three files, not audited in depth)

`src/script/` ("RawrXD-Script", described in its README as a "JavaScript Subset Engine") has
a C++ lexer (`src/script/lexer/lexer.cpp`, 491 lines), parser (`src/script/parser/parser.cpp`,
778), compiler to bytecode (`src/script/compiler/compiler.cpp`, 880), bytecode, and MASM
interpreters (`src/script/masm/interpreter.asm`, 3,183 lines, ~80 distinct `OP_*`;
`interpreter_full.asm`, 823 lines, NaN-boxed values). These are also only in snapshot
`d6ce3d8c8d` / `345ba71a88`, not on the B282 head. The compiler contains "Placeholder for jump
offset" comments (back-patch sites), and `interpreter.asm` has `op_unimplemented` that "skip[s]
and continue[s]". Its README's "72/72 passing" claim was not verified here. This is the most
substantial in-house candidate and should be assessed before anyone writes new code.

## 4. Summary matrix

| Capability | js_engine.asm | rawrxd_script_vm.asm | js_lexer.c | src/script (history) |
|---|---|---|---|---|
| Tokenizer | empty stub | n/a | real, defects L1–L7 | present (unverified) |
| Parser / AST | empty stubs | n/a | none | present (unverified) |
| Bytecode compiler | empty stubs | n/a | none | present, back-patch placeholders |
| Execution | returns 1 | Phase 0, 3 opcodes, does not assemble | none | MASM interpreter, large |
| Host bindings (console, vscode.*) | console print only | none | none | native bridge files exist (unverified) |
| Builds on box | not assembled | not assembled; undefined aliases | fails without stdarg.h | not attempted |

## 5. Completion plan (proposal only; wait for approval before implementing)

1. **Decide the base.** Assess `src/script/` (RawrXD-Script) for completeness before extending the
   three Phase 0 files; if it is viable, restore it from the snapshot as exact blobs with provenance.
2. **Tokenizer.** Fix L1–L7 in `js_lexer.c` or adopt `src/script/lexer`; add a regression corpus:
   division vs regex, `??`, nested template expressions, unterminated string/comment, long tokens.
3. **Parser.** Pratt/recursive-descent parser producing an AST for the JS subset (literals,
   expressions, declarations, control flow, functions).
4. **Bytecode.** Define one instruction format shared by compiler and VM; back-patch jumps.
5. **VM.** Replace Phase 0: define or remove register aliases; fix `op_add` clobbers; bounds-check
   PC against size; make unimplemented opcodes fail closed (trap) instead of skipping.
6. **Host bindings.** console, and the vscode.* surface through the existing extension host
   contract; QuickJS compatibility is kept by leaving `JSExtensionHost` unchanged.
7. **Verification.** Per-stage tests with recorded exit codes; no stage is reported PASS from
   printed "[OK]" messages (see 2.1 self-test).
