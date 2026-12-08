# HexMag CI Workflow

`.github/workflows/ci.yml` ("HexMag Swarm & IDE Build Test") is the single canonical
HexMag workflow. `main.yml` was an exact duplicate (same name, same jobs, a subset of
the triggers) and was removed.

## Triggers
- Push to `main`, `dev`, `feature/**`, `feat/**`, `bugfix/**`, `hotfix/**`
- Every pull request, and manual `workflow_dispatch`
- `permissions: contents: read`; superseded PR runs are cancelled (a cancelled run is not a failure).

## Jobs (independent; neither waits for the other)
### `build-and-test` - native IDE build
Checkout, MSBuild, NASM, clean build folder, `scripts/build.ps1 -Config Release -A x64 ...`.
This is the product build; its result says nothing about the swarm.

### `hexmag-swarm` - Python swarm, CPU only, 20 min fail-closed job timeout
1. `python -m unittest discover -s tests -t .` in `services/hexmag`: workers, registry,
   per-request answer correlation, no-bot / no-answer errors, bot failure and hung-bot
   propagation, back-pressure, cancellation, stop/drain, in-process server shutdown,
   interrupt of the real engine process, and a 10,000-request multi-worker run.
2. `test_codegen_direct.py small|large`: codegen bot through the engine, no HTTP.
3. `cert_sustained.py`: 3,000 requests at 32-way concurrency against the real server
   and bot. Fails on any dropped or cross-wired response, any wrong status, a server
   counter that disagrees with the client, p99 latency above 10 s, a load phase above
   240 s, or an engine that does not exit on interrupt. Writes `hexmag_cert_receipt.json`.
4. `test_smoke.py` against `hexmag_engine.py --port 8001`: bounded 120 s readiness wait on
   `/health` (200 only with all workers alive), `/ask`, an unanswerable question must be
   HTTP 422, `/agent` must emit `goal.satisfied`; `taskkill /T /F` cleanup.
5. Engine stdout/stderr (`hexmag.stdout.log`, `hexmag.stderr.log`) and the certification
   receipt are uploaded as the `hexmag-engine-logs` artifact (always).

## Native regression (separate workflow)
`.github/workflows/hexmag-native-regression.yml` builds and runs
`tests/delegation_manager_regression.cpp` and `tests/hexmag_subtask_scheduler_regression.cpp`
with g++ and clang++, under ThreadSanitizer and AddressSanitizer+UBSan, five runs each.

## Reading a run
A green `hexmag-swarm` job means the swarm starts, answers each request with its own
answer, rejects what it cannot answer, survives sustained load and shuts down.
It does not say the native IDE builds, and it does not exercise the IDE's HexMag path.
