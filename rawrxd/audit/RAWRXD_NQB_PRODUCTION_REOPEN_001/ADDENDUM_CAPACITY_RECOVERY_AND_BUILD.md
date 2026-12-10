# Capacity recovery and single-lane build — 2026-10-05

Machine-level capacity deadlock, resolved under an explicit PID-scoped
authorization, followed by one controlled build lane.

## 1. Termination receipt

```ini
PRE_TERMINATION_TOTAL_GB       = 63.08
PRE_TERMINATION_FREE_GB        = 1.05     (had fallen from 5.9 during triage)
PRE_TERMINATION_USED_GB        = 62.03
TERMINATION_REASON             = CAPACITY_RECOVERY
PEER_WORK_TERMINATED           = 1
SOURCE_FAILURE_EVIDENCE        = 0
TERMINATION_SCOPE              = 20376,27460
WILDCARD_PROCESS_KILL          = 0
BUILD_ADMISSION_MIN_FREE_GB    = 30
BUILD_LANES                   = 1
```

### Provenance captured before termination

```ini
PID 20376  ctest.exe
  PARENT      18824 (cmd.exe)
  COMMAND     ctest --test-dir F:\~dev\rawrxd\build -C Release
  STARTED     2026-10-04 23:49:03      ELAPSED 56.8 min
  WORKING_SET 9,284,669,440   ( 8.65 GB)
  PRIVATE     115,109,064,704 (107.20 GB)   <-- on a 63 GB machine
  THREADS     4     CPU 3076.6 s            <-- still active, not idle

PID 27460  powershell.exe
  PARENT      12548 (kilo.exe)
  COMMAND     runs nqb_exec_defect_regression.exe against
              rawrxd_iso\bin\Release\llama3.2-3b-Q2_K.nqb
  STARTED     2026-10-05 00:22:00      ELAPSED 23.8 min
  WORKING_SET 39,400,521,728 (36.69 GB)
  PRIVATE     40,863,281,152 (38.06 GB)
```

Two details worth recording:

* `ctest` held **107.2 GB of private commit** while resident at 8.65 GB. Private
  commit, not working set, is the number that predicts host death — the resident
  figure understated it by an order of magnitude.
* The `powershell` job targeted `llama3.2-3b-Q2_K.nqb` in `rawrxd_iso`, an
  artifact reclaimed in the earlier 35 GB cleanup. **That run could not have
  succeeded**; it was consuming 38 GB against a file that no longer existed.

### Post-termination

```ini
POST_TERMINATION_TOTAL_GB      = 63.08
POST_TERMINATION_FREE_GB       = 48.48
POST_TERMINATION_USED_GB       = 14.60
RECLAIMED_GB                   = 47.43
CAPACITY_FLOOR_MET             = 1   (48.48 >= 30)
processes >500MB               = 4, holding 3.93 GB  (Code, kilo, Code, obs64)
```

No wildcard kill was performed. PID 27828 was left alone as instructed.

## 2. Single controlled lane — the CL -1 did not recur

```ini
CMAKE_CONFIGURE  -DRAWRXD_BUILD_TESTS=ON -DRAWRXD_ALLOW_EMPTY_TU_TARGETS=ON
                 CFG_EXIT=0   Configuring done (17.4s)   Generating done (3.0s)
                 projects=192
BUILD            cmake --build --config Release -j 3     (ONE lane)
```

Observed during the lane:

```ini
FreeGB      43.47 -> 44.31   (stable)
toolchain   4 cl.exe, 7 MSBuild, 1 mspdbsrv
top consumer 1.44 GB
objs        935 -> 1098
exes        67 -> 70
CL_MINUS1   0 occurrences
```

```ini
CL_MINUS1_PREVIOUS_CLASS = RESOURCE_CONTAMINATED
CL_MINUS1_SOURCE_DEFECT  = NOT_ESTABLISHED
```

With 43–44 GB free the same toolchain produced no silent failure at all. That
closes the question the very first build raised: the exit code with no diagnostic
was never a compiler defect.

## 3. Build halted — an external agent re-entered the machine

At `objs=1098 exes=70` free memory collapsed 44.31 → 1.32 GB during the lane.

```ini
llama-server  PID 26992  WS 22.25 GB  age 1.3 min
llama-server  PID 15148  WS  8.49 GB  age 1.6 min
llama-server  PID  6200  WS  0.87 GB  started 01:09:49
                              started 01:10:00
                              started 01:10:15
```

Provenance:

```ini
PARENT  16660 (ollama.exe)
CMD     Ollama\lib\ollama\llama-server.exe --model
        F:\OllamaModels\blobs\sha256-948255a1... --port 65134
        --host 127.0.0.1 --no-webui --offline -c 2048 -np 1 ...
```

**This is Ollama cycling model servers, outside this repository entirely.** Three
instances launched 26 seconds apart, each pulling a model into RAM, while a build
was running. My own build was stopped rather than allowed to starve it or to die
on a contaminated result:

```ini
BUILD_STOPPED_BY            = OPERATOR (voluntary)
llama-server_left_running   = 1   (unauthorized to terminate)
BUILD_PROGRESS_PRESERVED    = 1098 objs, 70 exes (incremental, resumable)
```

The build cannot complete while an external tool cycles 20–40 GB model servers.
That is an environmental constraint, not a source defect, and it is not something
a repository-side guard can prevent.

## 4. The governance gap this exposes

`RAWRXD_NQB_HARNESS_MEMORY_GUARD_001` protects exactly one harness. It did not
help here, because the consumers were `ctest`, `powershell` and `ollama.exe` —
none of which the repo controls.

What is missing is admission control in the orchestrator:

```text
before launching a heavyweight build/test job:
    census RawrXD-owned jobs AND external heavyweight processes
    read available RAM
    if the machine cannot admit the job: QUEUE or REFUSE
    never add a 20-40 GB workload to a machine already at capacity
```

A repo-local guard cannot enforce that. It has to live above the repo.

## 5. CMake policy held separate — not settled by the override

```ini
RAWRXD_CRYPTO_UACBYPASS_POLICY = UNDECIDED
DEFAULT_CONFIGURE              = INTENTIONAL_FAIL_CLOSED
TEST_REACHABILITY_OVERRIDE     = ALLOWED_FOR_TEST_EXECUTION
```

`RAWRXD_ALLOW_EMPTY_TU_TARGETS=ON` was used **only** to reach the 324-test suite
for this run. It is the documented "downgrade to a warning while working" switch
and is acknowledged, not decided. It does not answer the
`RawrXD-Crypto`/`UACBypass` contradiction, where the comment documents an
intentional stub and the code declares stubs unacceptable:

```ini
# CMakeLists.txt ~9345
# NOTE: UACBypass is a safe stub unless the project owners wire in their own impl.
rawrxd_require_implemented_sources(RawrXD-Crypto STRICT
    src/security/uac_bypass_impl_stub.cpp)   # FATAL_ERROR
```

Default behaviour stays fail-closed on purpose. That contradiction needs an owner
decision: implement it, retire the target, or accept the stub with a written
reason.

`RAWRXD_PRODUCTION_STRIP_STUB_SOURCES=ON` refusing under the Visual Studio
multi-config generator remains **expected behaviour**, not a blocker.

## 6. Retired test — unchanged position

`test_ceo_agent` stays retired. Retirement exposes that `rawrxd_ceo` has no
automated coverage; writing the file to satisfy CMake would manufacture a green
test rather than a real one. The declaration is now conditional on the source
existing and names the gap in the configure log.

## 7. State

```ini
CONFIGURE_TESTS_ENABLED   PASS (with documented override)
PROJECTION                192
BUILD_SINGLE_LANE         1098 objs / 70 exes, no CL -1, resumable
CAPACITY_FLOOR            48.48 GB free achieved after authorized termination
CL_MINUS1_SOURCE_DEFECT   NOT_ESTABLISHED (reproduces only under capacity pressure)
EXTERNAL_CONSUMER         ollama.exe 16660 cycling llama-server, outside repo control
BUILD_COMPLETION          BLOCKED_ON_EXTERNAL_CONSUMER, not on source
```