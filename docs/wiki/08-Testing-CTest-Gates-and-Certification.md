# 08 — Testing, CTest, Gates & Certification (Pass Rates, Receipts, SHA-256 Binding)

This page explains why a test suite can show **98.10% total pass rate**, **99.04% executed pass rate**, **100% result collection** — and **0 gates certified** at the same time without any of those numbers contradicting each other!

---

## 1. The Pass-Rate Math (Exact Formulas)

Suppose a test suite has:
- `M` mapped tests total (e.g. **105**)
- `P` passed (e.g. **103**)
- `F` failed (e.g. **1**)
- `S` skipped (e.g. **1**)
- `R` not run / missing result records (ideally **0**; `P + F + S + R = M` if every test is recorded).

Then four **different** percentages are computed from the same numbers:

| Metric | Formula | With P=103, F=1, S=1, M=105 |
|---|---|---|
| **Executed pass rate** | `P / (P + F) × 100` (only tests that actually ran and produced pass/fail) | `103 / 104 = 99.0385%` (**99.04%**) |
| **Total pass rate** | `P / M × 100` (skipped tests count against passing rate because they did not pass!) | `103 / 105 = 98.0952%` (**98.10%**) |
| **Result collection rate** | `(P + F + S) / M × 100` (fraction of tests with an official recorded disposition, not missing) | `105 / 105 = 100%` |
| **Executed coverage** | `(P + F) / M × 100` (fraction of tests that executed rather than skipping) | `104 / 105 = 99.05%` |

Now look what happens when the 1 failed test and the 1 skipped test both get fixed so `P = 105, F = 0, S = 0`:
- **Executed pass rate** = `105 / 105 = 100%`.
- **Total pass rate** = `105 / 105 = 100%`.
- **Result collection rate** = `105 / 105 = 100%`.

---

## 2. Why Passing 105 Mapped Tests ≠ Certifying All 180 Gates

This is the single most important idea in the RawrXD acceptance roadmap.

- There are **180 acceptance gates** (`FG001`–`FG180`) in `acceptance/FG_180_ACCEPTANCE_GATES.md` — the authoritative specification (never edit its definitions!).
- There are **105 unique test names** listed in `GATE_TESTS` in `acceptance/build_fg180_ledger.py`. Those 105 test names map to only **part** of the 180 gates:
  - Some tests map to **many** gates at once (`ide_features` is mapped to ~20 gates: FG011, FG015, FG021, FG024, FG028, FG031, FG041, FG042, FG068, FG112, FG117, FG118, FG120, FG123...). Passing `ide_features` does **not** automatically prove all 20 of those gates meet their full positive + negative acceptance criteria — it only provides partial runtime evidence.
  - Some gates have **zero mapped CTests** in `GATE_TESTS` (for example FG003 single-instance enforcement, FG020 print/PDF, FG036 high DPI, FG102 git commit UI, FG161–166 image/video gates, etc.). Those gates are "unmapped" in `GATE_TESTS` — they require direct probes or additional tests.
  - One test can even fail due to **environment prerequisites** rather than broken code (missing `.spv` shader file, missing model env var `RAWRXD_PERSISTENT_KV_MODEL`), or a gate's required negative test might not be inside the CTest binary at all.

The certification law at the top of `FG_180_ACCEPTANCE_GATES.md` spells this out:
```
HANDOFF_TO_AGENT != DONE
SOURCE_WIRED != RUNTIME_REACHED != TOKEN_SURVIVED != PERFORMANCE_PASS
NOT_RUN != PASS
COMPILE_PASS != LINK_PASS
RUNTIME_REACHED != FUNCTIONALLY_VERIFIED
COMMIT_PUSHED != CERTIFIED
```

---

## 3. CTest Specific Terms (`ctest.exe`)

CTest is CMake's test runner. Tests are registered in CMakeLists via `add_test(NAME my_test COMMAND my_exe arg1 arg2)`.

| Term / Flag | Plain meaning |
|---|---|
| `ctest --test-dir <build_dir>` | Run tests defined in that CMake build directory (`CTestTestfile.cmake` files tell CTest the exact command lines to run — CTest does **not** scan folders looking for `.exe`s!) |
| `-C Release` | For Visual Studio multi-config builds, pick `Release` configuration executables (`build/Release/foo.exe`, `build/bin/Release/...`). Without `-C Release`, CTest looks at `Debug` paths and prints `***Not Run` or `NOT_AVAILABLE` if Debug wasn't built! |
| `-N` | **List** tests only (do not run them). `ctest -N` prints `"Test #12: foo"` (note multiple spaces in real CTest output: `Test   #12: foo` — parse regex must be `Test\s+#\d+:\s+(\S+)`, **not** `Test #\d+:`!). |
| `-N -V` | Verbose listing showing each test's exact `Test command: ...` line. Shows **`NOT_AVAILABLE`** in place of the command line when the referenced executable or script file **does not exist at that path** on disk. |
| `-R "^(name1\|name2)$"` | **Regex filter** selecting which test names to run (`-R` = regex; anchoring with `^(` and `)$` prevents `ide` matching `ide_lifecycle_extra`). |
| `--parallel 4` | Run up to **4 test processes at once** — faster, **but** tests that write to the same fixed temp directory or fight over GPU/Ollama ports can interfere with each other! Serial re-runs (`--parallel 1`) isolate whether a failure is real or parallel-interference flakiness. |
| `--timeout <seconds>` | Kill any individual test exceeding N seconds (kills that test's process, continues other tests). |
| `--output-on-failure` | Only print detailed stdout/stderr for tests that fail (keeps passing output quiet). |
| `--output-junit <file.xml>` | Write machine-readable **JUnit XML** results file — each `<testcase>` has `name`, `time`, `status`, and optional `<failure>` or `<skipped>` child elements. Audits parse this XML to build ledgers! |
| **Skip return code `77`** | By convention in CTest (`SKIP_RETURN_CODE` property, default 77 when configured), a test executable that exits with code `77` tells CTest *"I didn't run my checks because a prerequisite wasn't provided"* — CTest marks it `SKIPPED` (not failed, not passed!). Setting `SKIP_RETURN_CODE=77` or enabling the property in `CTestTestfile.cmake` makes exit `77` skip instead of fail. |
| `NOT_AVAILABLE` | Not a test verdict! It appears in `ctest -N -V` output when CTest cannot find the executable at the registered path (e.g., unbuilt `Debug` path when only `Release` was built). Running with the right `-C` or building the missing target resolves it. |
| `Not Run` vs `Failed` vs `Skipped` vs `Passed` | CTest statuses: **Passed** = exit 0; **Failed** = nonzero exit (other than skip code) or timeout or signal/crash; **Skipped** = test skipped (exit `77` if skip code configured, or gtest skip status in newer CTest); **Not Run** = test executable missing (`***Not Run` — counted as failed/notrun, never pass!). |

### Real example from our measured run
1. Initial mapped run (`-C Release`, `--parallel 4`): **103 PASSED, 1 FAILED, 1 SKIPPED** out of 105.
   - The **1 failed** test was `deep2_argmax_fixtures`. Why? Not bad code — `F:\rawrxd\tools\shaders\quant_dot.spv` (compiled shader bytecode) had never been generated on this machine, so the GPU argmax kernel couldn't load its SPIR-V module and all 23 fixtures failed with `dispatch reported success`. Compiling `.comp` → `.spv` with `glslc.exe` made it pass on the R9700 GPU.
   - The **1 skipped** test was `deep2_persistent_kv_smoke`, which exited `77` with message `SKIP: explicit persistent KV model required`. It needs an explicit GGUF model path via `argv[1]` or environment variable `RAWRXD_PERSISTENT_KV_MODEL`. Pointing it at a real local GGUF (`F:\rawrxd\models\tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf`) removes the skip so its real KV checks run.

---

## 4. The 7 Gate Dispositions (and What Each One Means)

In a reverse-engineering gate audit (going **FG180 → FG001** through the chain: `certified requirement → independent acceptance criteria → required observable runtime behavior → product interface reachability → compiled/linked implementation → source → current evidence → smallest remaining functional difference`), each gate gets **exactly one** disposition from this fixed list of 7:

| Disposition | Plain-English meaning | When to assign it |
|---|---|---|
| `COMPLETE` | Already built, reachable, and proven by executable evidence meeting all positive + negative criteria | Gate's full criteria are verified with real runtime receipts on this build |
| `VERIFY_ONLY` | Implementation is complete and wired, just needs verification runs to produce the missing acceptance evidence | Source is implemented, interface reaches it, no code changes needed — run and record tests |
| `WIRE_ONLY` | The capability **already exists** in source and compiles, but the **product interface** (menu, CLI flag, dispatcher, Mind head) doesn't route to it | Connect existing function to reachable entry point; do NOT rewrite the engine logic |
| `REPAIR_ONLY` | Implementation is present and reachable, but has a specific **bug** causing failure (crash, wrong output, edge-case overflow) | Fix the identified defect and re-verify — do not write a duplicate replacement |
| `RECOVER_ONLY` | Implementation **exists somewhere** in repo (another file/branch/folder, untracked file, stale citation) and just needs to be located/restored/re-linked into canonical build | Replace stale `src/foo.c` citation with real existing `src/win32app/Win32IDE_*.cpp` file and link |
| `IMPLEMENT` | The required capability genuinely does not exist anywhere in source | Write it from scratch (smallest missing implementation) |
| `BLOCKED` | Cannot be completed/certified in the current environment due to an **external constraint** (hardware not physically present, deferred future scope, external service unreachable) — backed by concrete hardware/scope evidence | E.g. FG110 explicitly marked `"future feature; not in scope"` by authoritative `.md`; hardware genuinely absent |

### Related audit counters in the reconciliation block
- `GATES_TOTAL=180` and `GATES_REVERSE_AUDITED=180`: all 180 gates must be audited; the sum of the 7 disposition counts must equal **180** (`COMPLETE + VERIFY_ONLY + WIRE_ONLY + REPAIR_ONLY + RECOVER_ONLY + IMPLEMENT + BLOCKED = 180`).
- `DUPLICATE_IMPLEMENTATIONS`: multiple overlapping implementations of the same gate's capability (e.g., two editors — `agentic_ide.cpp` Qt vs `Win32IDE_*.cpp` native Win32; two RAMF formats!). Count **extra duplicate modules/implementations**, and list which they are.
- `UNREACHABLE_IMPLEMENTATIONS`: real source implementations exist (and maybe compile) but **no product entry point** calls them (e.g., `gv3_context_note_turn` existed in `gv3_context.c` for a while with zero call sites until we wired it into `gv3_mind`!). Count and name them.
- `MISSING_IMPLEMENTATIONS`: gates whose capability genuinely has no source implementation — equals `IMPLEMENT` count when counted consistently.
- `IMPLEMENTATION_COMPLETION_PERCENT`: percent of 180 gates for which an existing source implementation is present on disk (not `IMPLEMENT`-only/missing).
- `RUNTIME_COMPLETION_PERCENT`: percent of 180 gates with verified functional runtime evidence meeting their required positive runtime behavior.
- `CERTIFICATION_COMPLETION_PERCENT`: percent of 180 gates whose full acceptance law (positive + negative tests + required evidence + reachability) is satisfied and certified.

---

## Structured entries

### Smoke Test vs Regression Test vs Unit Test vs Soak Test vs E2E Test
- **Aliases**: smoke test, smoke, regression, regression test, unit test, integration test, soak test, E2E (end-to-end), acceptance test
- **Casual**:
  - Smoke = smoke coming from an engine or fire!
  - Regression = going backwards to a worse state.
  - Soak = soaking dishes in the sink or a sponge in water.
  - E2E = end-to-end.
- **Programming**:
  - **Smoke test** ("build verification test"): a fast, shallow check that the program launches and its most fundamental paths don't immediately explode. Name comes from electronics engineering: plug a new circuit board in for the first time and check whether smoke comes out! Passing a smoke test does **not** prove deep features work — passing GTI's 64-case smoke is not the same as passing all 600 GTI-1000 cases.
  - **Unit test**: tests one small isolated function/class in isolation (fast, no external services).
  - **Integration test**: tests multiple components working together across module boundaries.
  - **End-to-end (E2E) test**: tests a complete user workflow from UI input all the way through engine/storage/output.
  - **Regression test**: a test added after fixing a bug (or checking old features) to make sure bugs that were previously fixed **do not come back** ("don't regress"). **Regression** itself = a previously working feature breaking because of a new change.
  - **Soak test**: running a program continuously under load for a long time (hours, thousands of cycles) to catch slow **memory leaks**, handle leaks, or resource exhaustion (FG009's 100-cycle workday simulation and `soak` references).
  - **Acceptance test**: checks whether software meets formal agreed requirements (`FG...` gates) — binary pass/fail against defined positive and negative criteria.
- **Example**: IDE `--chat-smoke` writes a receipt with `OVERALL=PASS` for basic chat smoke; `--hotpatch-selftest` tests hotpatching; GTI-1000 is a full 600-case regression/intelligence exam.

### Positive Test vs Negative Test
- **Aliases**: positive test, negative test, happy path, sad path
- **Casual**: Positive = optimistic/happy; Negative = pessimistic/bad.
- **Programming**: Has **nothing** to do with optimism! 
  - **Positive test**: feed **valid, expected** input and verify it **succeeds** with the right result ("known-bad file with `#error` → diagnostic shown"; "`2+3*4` → `14`").
  - **Negative test**: feed **invalid, malformed, hostile, missing, or boundary** input and verify the program **fails safely** — returns an error/abstention, **does not crash**, does not corrupt memory, does not hallucinate ("truncated GGUF → parse error, no AV"; "divide by zero → error, no crash"; "invalid theme file → fallback to default").
- **Why both are required**: A program that blindly says `"yes"` passes **every positive test** and **zero negative tests**! A program that always crashes when given broken input fails negative tests. `FG_180_ACCEPTANCE_GATES.md` lists `Positive test` and `Negative test` fields for nearly every gate for this exact reason.

### Receipt vs Log vs Evidence vs Artifact
- **Aliases**: receipt, `.json` receipt, evidence, provenance receipt, log file
- **Casual**: Receipt = the paper slip a cashier hands you after you buy groceries proving what you paid!
- **Programming**: A **receipt** is a structured (usually JSON) file recording a **specific measured run** with machine-checkable fields: timestamp, commit hash, exact **binary SHA-256**, command arguments, test counts, pass/fail flags, and integrity assertions. A **log** is often free-form text lines that may be hard to parse reliably. **Evidence** is the umbrella term for anything proving a claim — receipts, logs, screenshots, dump files, binary hashes, and source inspections.
- **Fail-closed receipt rule**: Receipts must be **bound to the exact binary hash** they measured. If you edit code and rebuild `genesis.exe`, its SHA-256 changes — an old `1000/1000` receipt for `B014C043...` **cannot** be claimed for the new binary without running the exam again on the new hash!

### SHA-256 Binding, Hash-Verified & Same-Hash Evidence
- **Aliases**: SHA-256 binding, same-hash evidence, hash-verified
- **Casual**: Binding = tying something together with rope; hash = breakfast potatoes.
- **Programming**: Computing `SHA256(exe_bytes)` and storing that 64-hex-character digest next to every test result in a receipt. That proves **which exact file on disk** produced the result, preventing two classic honesty errors:
  1. *Mix-and-match* (running test A on binary X and test B on binary Y, then claiming both on one "release binary").
  2. *Silent drift* (running tests on `genesis.exe`, later rebuilding `genesis.exe` with new changes, and quoting the old test score for the new build).
- **Example**: Our `MAPPED_105_HASH_BOUND_RECEIPT.json` binds each of the 105 mapped CTest results to `binaries_sha256` entries (SHA-256 + byte size + mtime of each `.exe` and `genesis_target_exe`) and `scripts_sha256` entries (`.py` and `.ps1` test scripts), plus the `ctest_build_source_commit` from `E:\rawrxd_phase3_clean`.

### L0–L10 Acceptance Levels vs Gate Status Strings
- **Aliases**: L0, L1, L2, L10, PARTIAL_RUNTIME_EVIDENCE, SOURCE_PRESENT, SOURCE_IN_ROOT_BUILD, NO_SOURCE_FOUND, UNSUPPORTED, TEST_FAILED
- **Casual**: L1, L2 sound like levels in a video game or parking garage levels (Level P1 parking!).
- **Programming (FG180 context)**:
  - The roadmap's scale runs `L0` (documented only) up through `L1` (source implemented), `L2` (compiles/links or partial tests), up to `L10` (**production-certified** — full acceptance law satisfied with executable evidence).
  - **Ledger status strings** from `build_fg180_ledger.py` are **automated inventory labels**, not certifications:
    - `NO_SOURCE_FOUND` = none of the cited source file paths exist at those exact paths on disk (very often because Markdown cited an *old* path like `src/agentic_ide.cpp` when the native implementation is actually in `src/win32app/Win32IDE*.cpp` — **recoverable source**, not missing capability!).
    - `SOURCE_PRESENT` = cited file(s) exist on disk, not found in root CMake build sources.
    - `SOURCE_IN_ROOT_BUILD` = cited source file exists and its name appears in root `CMakeLists.txt` build inputs.
    - `PARTIAL_RUNTIME_EVIDENCE` = at least one mapped test passed (or listed in `RUNTIME` dict) — explicitly **not** full gate certification!
    - `TEST_FAILED` = a mapped CTest ran and failed (like `deep2_argmax_fixtures` before `.spv` compilation).
    - `UNSUPPORTED` = hardcoded in `UNSUPPORTED` dict inside `build_fg180_ledger.py` — e.g. old strings claiming code synthesis or arithmetic is "outside the Genesis capability boundary." Those strings can become **stale** once source implements the capability (`gv3_py_synth.c`, `gv3_eval.c`), which is why an audit must re-check source and tests rather than trusting the `UNSUPPORTED` dict blindly!
  - `certified: false` and `release: {PROMOTE: 0, CERTIFIED: 0, RELEASE: "HELD"}` in the ledger are deliberate fail-closed fields — they stay held until the full acceptance criteria are genuinely met.

### Certification Authority, `PROMOTE=0` & `RELEASE=HELD`
- **Aliases**: `PROMOTE`, `RELEASE: "HELD"`, `CERTIFIED`, R27 / R28
- **Casual**: Promote = getting a promotion at your job (moving up in rank!). Release = releasing a bird from a cage.
- **Programming / Governance**: Internal release-gate flags that prevent accidentally treating a milestone or high benchmark score as permission to ship or overwrite production binaries:
  - `PROMOTE=0`: do not promote candidate binaries into the production product locations.
  - `RELEASE=HELD`: release status is **held back** (withheld pending gates).
  - `CERTIFIED=0`: overall release certification is **not** granted (certification only granted when **every** required gate is certified — not when 99% pass!).
  - `R27` / `R28` mentioned in FG180 are internal release-authority checkpoint codenames (`R27=LIVE_E2E_PASS`, `R28=APPLY_HELD`) from the project's release protocol.

### Unexplained Failure & Failure Classification
- **Aliases**: unexplained failure, `UNEXPLAINED`, failure classification matrix
- **Casual**: Unexplained = mystery! ("The disappearance remains unexplained.")
- **Programming**: A failing test whose cause has not yet been diagnosed and documented. `FG171 — Full CTest campaign: zero unexplained failures` says:
  - Passing tests are fine.
  - Skipped tests are acceptable **if documented with a real reason** (hardware absent, external model endpoint not configured, opt-in test).
  - Failed tests are acceptable **only if individually classified and explained** (environment missing X, obsolete test, known limitation Y) — `"0 unexplained failures"` does not mean hiding failures; it means **zero failures without a verified cause recorded**.
- **Example**: `build_fg180_ledger.py` has a `NOTES` dict mapping known skip/fail reasons like `'no RAWRXD_PERSISTENT_KV_MODEL configured'` and `'Ollama was not reachable'` — every test not matching `PASSED` gets either a note from `NOTES` or `'UNEXPLAINED'`.

### Candidate vs Baseline vs Historical vs Frozen Binary
- **Aliases**: candidate binary, baseline binary, frozen binary, historical run
- **Casual**: Candidate = person running for political office ("presidential candidate"); Baseline = the back line on a tennis court or basketball court.
- **Programming**:
  - **Baseline** (`BE688C45` for original 550/1000 Genesis, `B014C043` for the 1000/1000 checkpoint): reference binary against which improvements/regressions are compared.
  - **Candidate**: a newly built `genesis.exe` being evaluated — must be tested in isolation (`run_genesis_candidate.py` writing to its own `runs/<MODEL_ID>` directory) without overwriting baseline results.
  - **Historical run**: saved results from a past run (`runs/genesis` = 550 score, `runs/GENESIS-CTX-B014C043` = 1000 score). Must never be overwritten or deleted to make a new run look good.
  - **Frozen binary**: exact byte-for-byte copy preserved so its hash never changes (e.g. `F:\rawrxd\bin\genesis\genesis.exe` at 49,152 bytes `782D6800...` or frozen copy `E:\rawrxd_build_tmp\genesis_BE_B014C043_frozen.exe`). "Freeze" here = **do not modify this file**, which is a *good thing* (protects integrity).

### Abstention in Tests vs Skip in Tests vs XFAIL
- **Aliases**: skip, xfail, expected failure, abort test
- **Casual**: Skip = hop while walking; XFAIL = X marks the spot on fail!
- **Programming**:
  - **Skip**: test did not run because prerequisite is missing (`SKIP_RETURN_CODE=77`). Not a pass and not a failure.
  - **Expected failure (XFAIL)**: a test that is *expected* to fail right now because of a known bug — in pytest/xUnit, an XFAIL that **unexpectedly passes** (`XPASS`) often triggers a warning or failure to force updating the expectation once fixed.
  - **Abstention (AI answer)**: the program's *answer* was "I don't know." For an `abstain` benchmark item, abstaining is a **PASS**! For a math question with a known answer, abstaining is a **wrong answer / fail**. Context matters!

### Oracle & Rescore (Independent Scoring)
- **Aliases**: rescore, independent scorer, oracle, `score_lib.py`
- **Casual**: Oracle = mystical fortune-teller; Score = points in a football match.
- **Programming**: **Rescoring** means taking the raw text answers already saved on disk from a run and grading them again with a clean, separate scorer script (not trusting the number printed by the runner during execution).
- **Why do it**: If the runner has a scoring bug (or accidentally rewards the wrong format), an independent re-grade using `score_lib.py` catches it and proves the true score. In GTI, `int` cases extract integers via regex, `yesno` checks yes/no, `contains` does case-insensitive substring match, `prog` executes generated Python code against test cases via `exec`, and `abstain` checks fail-closed markers.

### Holdout / Held-Out Set vs Training Examples
- **Aliases**: holdout, held-out test set, train/test split, leakage
- **Casual**: Hold out = hold something back in your pocket; Leakage = water leaking through a roof!
- **Programming**: Training/fitting examples (`train`) are examples a program is allowed to learn patterns from. A **holdout set** (`test`) is a separate set of problems **never** shown during learning — used to test whether the program **generalized** (learned the real rule) rather than **memorized** the answers.
- **Data leakage**: accidentally letting answers from the holdout set leak into training (or hardcoding test cases into source!) — destroys the validity of benchmark scores. That's why `GENESIS_RECEIPTS.json` lists `"SG002 held-out inference"` and `"held_out_correct"` in telemetry, and why we test synthesis on fresh generated problems, never fixtures memorized from the repo.
