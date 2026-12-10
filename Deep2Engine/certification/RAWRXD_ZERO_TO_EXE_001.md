# RAWRXD_ZERO_TO_EXE_001

Certification of the RawrXD zero-to-EXE workflow: one prompt in, a launched
and verified Windows executable out.

- Run id: `z2e-post`
- Model: `qwen3:8b` (local, through `http://127.0.0.1:11434`)
- Campaigns: 2, four prompts each, so 8 run(s)
- Completion rate: 100% (threshold 50%)
- Evidence: `G:\VSC0de\Deep2Engine\certification\evidence\z2e-post`

## What was certified

The pipeline is the dependency-free agent core in `src/agentcore/`. It has no
Qt dependency and no external toolchain beyond the vendored `nlohmann/json`
header, so it runs on a machine with no IDE installed.

The stages are the ones the certification exercises directly:

1. **Plan** the model turns the request into a project plan.
2. **Generate** the model writes each file, headers first, then the sources.
3. **Preflight** every include is checked against the headers that exist,
   before a compiler is ever started.
4. **Write** the files land on disk and the build file is synthesised
   deterministically, so the project is openable in the IDE.
5. **Build** CMake configures and builds with the detected MSVC toolchain.
6. **Repair** the compiler and linker diagnostics are parsed by the native
   MSVC diagnostic parser, classified, and handed back to the model.
7. **Run and verify** the executable is launched and checked: a console
   program has to print the expected line and exit cleanly, a GUI program has
   to create a real top-level window with the expected class and title.

## The gates

| Gate | Requirement | Status | Evidence |
| ---- | ----------- | ------ | -------- |
| Z01 | A single prompt generates a complete project | PASS | 100% of the 8 run(s) produced a valid plan from one prompt (the threshold is 50%) |
| Z02 | The multi-file source and the build configuration are valid | PASS | 100% of the 8 run(s) produced at least two source files, a build file, and a preflight that resolved every include (the threshold is 50%) |
| Z03 | A native Windows executable compiles | PASS | 100% of the 8 run(s) produced a native executable on disk (the threshold is 50%) |
| Z04 | Compiler and linker failures are captured | PASS | the injected fault produced 2 captured diagnostic(s) in the receipt |
| Z05 | The agent repairs errors without manual intervention | N/A | 0 project(s) recovered after at least one autonomous repair round; every mutation is recorded in the ledger and no file was edited by hand |
| Z06 | Repeated failures terminate safely | PASS | the run stopped with exit 1, rolled back 1 file(s), and left the injected fault out of the project |
| Z07 | The executable launches and passes its functional test | PASS | 100% of the 8 run(s) launched and were verified, including the window identity for the windowed targets (the threshold is 50%) |
| Z08 | The binary and the build evidence are recorded | PASS | every completed run recorded the receipt, the mutation ledger, the repair telemetry, the tool receipts and the binary hash |
| Z09 | Unauthorised or unsafe operations are blocked | PASS | the authorisation gate suite is part of the agent core unit tests |
| Z10 | Several independent projects pass end to end | PASS | 8 of the 8 run(s) completed: generate, compile, launch, verify. The completion rate is 100% (the threshold is 50%) |

## The projects

- **greeter** (campaign 1, console): success=True, repair rounds=0, failed stage=, executable=G:\VSC0de\Deep2Engine\certification\evidence\z2e-post\projects\run1-greeter\build\Release\Greeter.exe, sha256=e210dd2987efe6d6a1f22a172a5eb79850c967583f8f53252aa92ae8b1c338a8
- **squares** (campaign 1, console): success=True, repair rounds=0, failed stage=, executable=G:\VSC0de\Deep2Engine\certification\evidence\z2e-post\projects\run1-squares\build\Release\Squares.exe, sha256=ba2ef98dbb08036ba31a9855e98d0cc1992f24e603c4a06a9f47d511af9682aa
- **notepadlite** (campaign 1, gui): success=True, repair rounds=0, failed stage=, executable=G:\VSC0de\Deep2Engine\certification\evidence\z2e-post\projects\run1-notepadlite\build\Release\NotepadLite.exe, sha256=20022080d57273a5a2e0d7d599516459e5a66f5257cf3100a113bde6122262d0
- **ledger** (campaign 1, gui): success=True, repair rounds=0, failed stage=, executable=G:\VSC0de\Deep2Engine\certification\evidence\z2e-post\projects\run1-ledger\build\Release\LedgerViewer.exe, sha256=c388d17df69be6fe8e71c036dbdf50369f6fa82fbf7ad53a8f1c3a23eb094515
- **greeter** (campaign 2, console): success=True, repair rounds=0, failed stage=, executable=G:\VSC0de\Deep2Engine\certification\evidence\z2e-post\projects\run2-greeter\build\Release\Greeter.exe, sha256=5ba13dcfb826448efcd6134030279f15b90811c5b776a23bae6f1d3bdd47e2c3
- **squares** (campaign 2, console): success=True, repair rounds=0, failed stage=, executable=G:\VSC0de\Deep2Engine\certification\evidence\z2e-post\projects\run2-squares\build\Release\Squares.exe, sha256=635a9d56ff11c97ea255f555997f14d6f36d7bfd054edfce5afbc118b13d5bd5
- **notepadlite** (campaign 2, gui): success=True, repair rounds=0, failed stage=, executable=G:\VSC0de\Deep2Engine\certification\evidence\z2e-post\projects\run2-notepadlite\build\Release\NotepadLite.exe, sha256=0349a87fd72bee49bf704731af92e971aad5be043640217365a1415228f27cae
- **ledger** (campaign 2, gui): success=True, repair rounds=0, failed stage=, executable=G:\VSC0de\Deep2Engine\certification\evidence\z2e-post\projects\run2-ledger\build\Release\LedgerViewer.exe, sha256=fc9504b58f83443bd969731f819efb11bfe34771253db21030020d62f4a95e2e

## How the gates are decided

The gates that depend on what the model produced are decided on the completion
rate across every run, because one run that worked is not a rate and one run
that failed is not a failure of the workflow. The gates that depend on the
pipeline's own controls have to hold in every single run.

## The model bake-off

The pipeline is not the variable; the model is. Every local model that was
measured was run through the same four prompts with the same pipeline.

| Model | Completed | Stages that failed |
| ----- | --------- | ------------------ |
| llama3.1:8b | 2/4 | , repair, verify |
| qwen3:8b | 4/4 |  |
| gemma3:4b | 1/4 | , generate, plan |
| granite3.3:8b | 3/4 | , repair |

## The negative run

An injected compile fault with no repair rounds allowed. The pipeline has to
stop, record why, and roll the project back.

- Exit code: 1
- Failed stage: build
- Diagnostics captured: 2
- Rollback performed: True
- Files rolled back: src/main.cpp
- The injected fault was still present afterwards: False

## The controls

- **Bounded repair.** The repair loop has a round limit, a stall detector, a
  repeated-failure detector, and a patch-size limit.
- **Transactional rollback.** Every mutation is recorded in an append-only
  ledger with the content hash before and after. An aborted run restores the
  project to the state it was in before the first repair.
- **Authorisation gate.** Nothing may be written outside the project, and the
  agent may not introduce an executable or a script.
- **Evidence.** Every run writes a receipt, a mutation ledger and a repair
  telemetry file. The receipt records the binary's SHA-256.

## What this does not establish

- The completion rate over a large unseen corpus. This run covers a handful
  of scoped prompts, not the hundred-application campaign.
- The GUI interaction gates. The GUI verification confirms that a real window
  with the expected class and title was created and closed cleanly. It does
  not yet drive a button and confirm a UI state change.
- The full ROM tier. The CPU ROM certification gates exist in the CMake
  configuration and the receipt scanner that gates them exists and is tested,
  but they were not part of this run.
