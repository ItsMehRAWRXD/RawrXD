# External capacity clearance attempt and build-hold — 2026-10-05

Second capacity intervention, PID-scoped per authorization. The build was **not
resumed**, and the reason is recorded rather than worked around.

## 1. Revalidation — nothing left to terminate

```ini
AUTHORIZED_TERMINATION_PIDS = 26992,15148,6200
WILDCARD_KILL               = FORBIDDEN
OLLAMA_PARENT_16660         = LEAVE_RUNNING

PID 26992  REVALIDATE=ABSENT -> NOT TOUCHED
PID 15148  REVALIDATE=ABSENT -> NOT TOUCHED
PID  6200  REVALIDATE=ABSENT -> NOT TOUCHED

VALIDATED_FOR_TERMINATION = (none)
TERMINATED                = 0
```

All three authorized PIDs had already exited before revalidation. Ollama cycled
them. Per the instruction not to touch a PID that has exited or been reused,
nothing was terminated.

## 2. The floor was not met

```ini
TOTAL_GB=63.08  FREE_GB=0.68  USED_GB=62.40
ADMISSION_FLOOR_GB=30   FLOOR_MET=False
```

A single respawned child accounts for it:

```ini
llama-server  PID=23820  PARENT=16660 (ollama.exe)  LEFT RUNNING
  EXE      C:\Users\Garrett\AppData\Local\Programs\Ollama\lib\ollama\llama-server.exe
  WS_GB    42.20
  PRIV_GB  43.81
  AGE_MIN  5.2
```

`23820` is **not** in the authorized set, so it was not touched, and the build was
not started. Starting a 192-project lane into 0.68 GB free would reproduce the
exact failure under investigation and destroy the evidence with the capacity.

## 3. Why killing children does not fix this

Ollama is not leaking. Its own command line carries the cause:

```text
--keep 4
```

Ollama holds a model resident for a keep-alive window after a request, then
unloads it. The observed cycle is therefore:

```text
request arrives -> model loads (~40 GB) -> serves -> held for --keep
   -> unloads -> next request reloads
```

A port/connection census at the moment of the check found the server listening on
63153 with **no established clients**, i.e. loaded and idle. So terminating the
child frees memory only until the next request reloads it. Chasing PIDs treats
the symptom of an active inference workload.

The durable levers, none of which are repository-local and none of which were
authorized here:

```text
stop the requester                (the actual cause)
OLLAMA_KEEP_ALIVE=0               (unload immediately after each request)
stop the Ollama service (16660)   (removes the loader entirely)
```

## 4. Gate receipt — separated as required

```ini
CAPACITY_RECOVERY          = PASS
  (earlier authorized action: free 1.05 -> 48.48 GB, 47.43 GB reclaimed,
   4 residual consumers holding 3.93 GB)

BUILD_RESUMED_FROM         = objs=1098 exes=70
BUILD_RESUMED              = NO  -- ADMISSION_FLOOR_NOT_MET (0.68 GB < 30 GB)
BUILD_EXIT                 = NOT_RUN
CL_MINUS1                  = 0     (during the lane that did run)
FINAL_OBJS                 = 1098   (preserved, incremental, resumable)
FINAL_EXES                 = 70     (preserved, incremental, resumable)
FAILED_TARGET              = NONE
MIN_FREE_GB_DURING_BUILD   = 43.47  (observed while the lane ran at -j3)

SOURCE_BUILD_DEFECT        = NOT_ESTABLISHED
EXTERNAL_CAPACITY_FAILURE  = YES
```

The lane that did run produced 935 -> 1098 objects and 67 -> 70 executables at
43–44 GB free with **zero** `CL.exe -1`. That is the load-bearing evidence: the
silent exit-with-no-diagnostic reproduces only under capacity pressure, never with
adequate memory.

## 5. Separate claims preserved

```ini
RAWRXD_CRYPTO_UACBYPASS_POLICY = UNDECIDED
DEFAULT_CONFIGURE              = INTENTIONAL_FAIL_CLOSED
TEST_REACHABILITY_OVERRIDE     = ALLOWED_FOR_TEST_EXECUTION
```

`RAWRXD_ALLOW_EMPTY_TU_TARGETS=ON` was used **only** for the explicitly scoped
test-reachability run that produced the 324-test ctest list. It is not part of
this build, and build completion is not being certified with it. The
`RawrXD-Crypto`/`UACBypass` contradiction remains an owner decision:
implement, retire the target, or accept the stub with a written reason.

## 6. Carried into the admission-control design

The `ctest` observation from the previous intervention is the design input:

```ini
ctest  PID 20376   WORKING_SET 8.65 GB   PRIVATE COMMIT 107.20 GB
```

A process resident at 8.65 GB while holding 107 GB of private commit is precisely
the case that working-set-only governance misses. Any future machine-level
admission controller must gate on:

```text
available physical RAM   AND   commit pressure (private bytes), not working set
```

Ollama's own `llama-server` shows the mirror case: 42.20 GB resident, 43.81 GB
private — close together, so this one working set *does* reveal it. The two
processes together are why neither signal alone is sufficient.

## 7. State

```ini
CAPACITY                0.68 GB free, floor not met
EXTERNAL_CONSUMER       llama-server PID 23820 under ollama.exe 16660, idle, --keep 4
BUILD                   1098 objs / 70 exes preserved, resumable at -j3
AUTHORIZED_PIDS         all three absent; nothing terminated this round
SOURCE_DEFECT           NOT_ESTABLISHED
NEXT                    needs either an idle Ollama or authorization for PID 23820
```