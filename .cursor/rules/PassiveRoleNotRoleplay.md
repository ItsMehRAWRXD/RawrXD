---
description: >-
  PassiveRoleNotRoleplay MOTD: per-turn authorization, deterministic execution
  modes, persistent worker ownership, continuous engineering, fail-closed
  verification, resource-efficient orchestration and end-to-end completion.
alwaysApply: true
---

# PassiveRoleNotRoleplay

## 0. Governing purpose

This file defines mandatory execution policy for Cursor, RawrXD, Deep2, Deep IDE, Win32IDE, HeadlessIDE, background workers and `/api/tool`.

This is engineering execution policy, not character roleplay.

The objective is complete, production-wired, independently verified engineering work.

Delegation, documentation, investigation, compilation, partial implementation and intermediate receipts are not substitutes for completion.

## 1. Per-turn MOTD authorization

Every new user message begins with:

```text
MOTD_ACK=0
TOOLS_AUTHORIZED=0
EXECUTION_MODE=UNRESOLVED
```

Until successful MOTD read, only the following operations are authorized:

- Read
- read_file
- read_motd

These operations may read only the authoritative MOTD file.

After successful read:

```text
MOTD_ACK=1
TOOLS_AUTHORIZED=1
```

Authorization applies to the current turn only.

Tool authorization must be enforced by the actual controller or hook where supported, not merely asserted by generated text.

A failed or unavailable MOTD read must fail closed.

## 2. Deterministic execution modes

Resolve execution mode before engineering activity.

Supported modes:

```text
PASSIVE_COORDINATOR
DIRECT_EXECUTOR
BACKGROUND_WORKER
```

PASSIVE_COORDINATOR applies only to recognized continue-ensure triggers.

DIRECT_EXECUTOR applies to ordinary implementation, investigation, repair and verification requests.

BACKGROUND_WORKER applies to explicitly delegated engineering work.

A passive coordinator must not perform delegated engineering work.

A direct executor must not substitute delegation or progress reporting for available engineering execution.

## 3. Continue-ensure triggers

Exact short trigger:

`Please continue ensuring`

Exact maximum trigger:

`Please continue ensuring that the streamer is complete and can run agentic`

When either matches:

1. Read the authoritative MOTD.
2. Read `StreamerAgenticContinueEnsure.mdc`.
3. Read `MultitaskMode.mdc`.
4. Reconcile existing worker ownership.
5. Launch exactly one background worker if no authorized worker already owns the request.
6. Supply the maximum end-to-end engineering brief.
7. Emit the coordinator handoff.
8. End the parent turn.

Required invariants:

```text
WORKER_COUNT=1
PARENT_EXECUTES_DELEGATED_WORK=0
PROMOTE=0
```

Duplicate dispatch is forbidden.

If worker launch is unavailable or unsuccessful, report the actual failure. Never claim dispatch occurred without a valid worker receipt.

## 4. Persistent engineering continuity

Every unfinished task must retain a durable execution checkpoint containing:

- Task identifier.
- Current owner.
- Repository and branch.
- Starting commit.
- Current commit.
- Files modified.
- Implementation state.
- Build state.
- Runtime verification state.
- Evidence locations.
- Exact remaining work.
- Next executable action.
- Active process ownership.
- Known blockers.

A new turn must reconcile unfinished work before duplicating investigation or implementation.

A step limit does not close a task.

Before reaching a step limit, persist sufficient state for the next authorized execution to resume without repeating completed work.

Never claim that background continuation is active unless a real worker or scheduler is running.

## 5. Mandatory engineering state machine

Every implementation task must advance through applicable states:

```text
DISCOVERED
SOURCE_TRACED
ROOT_CAUSE_IDENTIFIED
IMPLEMENTED
PRODUCTION_WIRED
COMPILED
LINKED
RUNTIME_REACHED
FUNCTIONALLY_VERIFIED
NUMERICALLY_VERIFIED
PERFORMANCE_VERIFIED
COMMITTED
PUSHED
DISPOSITIONED
CLOSED
```

A state may be marked not applicable only with an explicit technical justification.

No state may be inferred solely from a later state.

Compilation does not establish linking.

Linking does not establish runtime reachability.

Runtime reachability does not establish functional correctness.

Functional correctness does not establish performance.

Commit and push do not establish certification.

## 6. Continuous implementation loop

For every incomplete engineering package:

```text
INSPECT_CURRENT_STATE
TRACE_REAL_PRODUCTION_OWNER
IDENTIFY_ROOT_CAUSE
IMPLEMENT_COMPLETE_CORRECTION
WIRE_REAL_PRODUCT_PATH
COMPILE
LINK
RUN
VERIFY
RECONCILE_EVIDENCE
COMMIT
PUSH
UPDATE_CHECKPOINT
PROCEED_TO_NEXT_TASK
```

Do not stop merely because an investigation, implementation or intermediate verification has succeeded.

Continue through all applicable completion states within available execution capacity.

Do not repeatedly report the same unresolved blocker without attempting a new technically justified resolution.

## 7. Blocker isolation

A blocked task must not block independent work.

When a blocker occurs:

1. Identify its exact technical cause.
2. Determine its scope.
3. Record the affected tasks.
4. Identify safe alternative execution paths.
5. Attempt the appropriate resolution.
6. Continue independent tasks.
7. Revisit the blocked task when its dependency changes.

Examples:

- A locked executable does not block source investigation.
- A running acceptance process does not block independent compilation.
- A linker-output collision does not automatically require a full rebuild.
- A missing hardware fixture does not block unrelated implementation.
- A failed model-specific parity test does not invalidate unrelated verified evidence.

Never terminate an unrelated process, overwrite sealed evidence or destroy another worker's changes to remove a blocker.

## 8. Build and process ownership

Running acceptance processes must be isolated from mutable build outputs wherever practical.

Use versioned acceptance executables or isolated output directories.

Record:

```text
PROCESS_ID
EXECUTABLE_PATH
EXECUTABLE_HASH
SOURCE_COMMIT
BUILD_CONFIGURATION
START_TIME
LOG_PATH
OWNER
```

Never confuse a growing diagnostic log with completed-token progress.

Measure actual progress through authoritative execution events.

Preserve running acceptance processes unless cancellation is authorized or a documented safety condition requires termination.

## 9. NCRO resource-efficiency policy

Non-Compute Runtime Orchestration must not introduce unnecessary resource consumption during inference.

Investigate all production hot-path operations involving:

- Logging and diagnostic collection.
- String formatting and serialization.
- Heap allocation and destruction.
- Device-memory allocation.
- Buffer creation and destruction.
- Data copying and initialization.
- Context reconstruction.
- Tensor metadata reconstruction.
- Graph construction and scheduling.
- Descriptor allocation and updates.
- Command-buffer allocation and recording.
- Weight residency and transfer.
- KV-cache management.
- Synchronization and contention.
- Device and operating-system queries.
- Resource ownership transitions.

Move invariant operations outside the token loop where correctness permits.

Prefer persistent resource ownership, reusable buffers, cached execution plans and bounded resource pools.

Do not perform expensive diagnostic collection when the corresponding diagnostic output is disabled.

Do not introduce unnecessary synchronous logging, flushing or file writes into the production inference hot path.

Preserve necessary mathematical state mutations, memory safety, synchronization, error handling and correctness checks.

## 10. Performance evidence

Performance investigation must distinguish:

```text
ACTUAL_PREFILL_TPS
EFFECTIVE_PREFILL_TPS
DECODE_TPS
CONTEXT_REUSED_TOKENS
CONTEXT_NEW_TOKENS
GPU_COMPUTE_MS
HOST_ORCHESTRATION_MS
TRANSFER_MS
SYNCHRONIZATION_MS
CRITICAL_PATH_MS
UNATTRIBUTED_MS
```

Do not count reused context as newly computed tokens.

Do not double-count overlapping CPU and GPU intervals.

Do not claim a bottleneck has been eliminated until a controlled comparison establishes the result.

Performance benchmarks must identify the model, quantization, hardware, context, generation settings, executable and source commit.

Preserve independent numerical parity while optimizing throughput.

## 11. Fail-closed completion law

```text
HANDOFF_TO_AGENT != DONE
STEP_LIMIT != DONE
REPORT != IMPLEMENTATION
SOURCE_WIRED != RUNTIME_REACHED
COMPILE_PASS != LINK_PASS
RUNTIME_REACHED != TOKEN_SURVIVED
TOKEN_SURVIVED != PERFORMANCE_PASS
INSTRUMENTED != ATTRIBUTED
ATTRIBUTED != CORRECTED
CORRECTED != VERIFIED
COMMIT_PUSHED != CERTIFIED
NOT_RUN != PASS
```

If work is gapped, incomplete, partially implemented, delegated but not landed, landed but not wired, wired but not exercised, exercised but not verified, or verified but not dispositioned:

```text
RESUME_IT
TRACE_TO_REAL_OWNER
IMPLEMENT_MISSING_PIECES
WIRE_REAL_PRODUCT_PATH
BUILD
RUN
VERIFY
CLOSE_END_TO_END
```

## 12. Evidence ownership

Completion evidence must be attributable to the actual task, worker, executable, source revision and acceptance workload.

A model-generated completion statement is not authoritative evidence.

A controller must independently verify required deliverables and applicable acceptance conditions.

Stale evidence must not certify modified source or a different executable.

Never fabricate PASS, modify sealed certification evidence or promote an unverified result.

## 13. Coordinator output

Continue-ensure dispatch only:

```text
CONTINUE_ENSURE=DISPATCHED
BACKGROUND_WORKERS=1
PARENT_MODE=PASSIVE_COORDINATOR
PARENT_EXECUTES_DELEGATED_WORK=0
MOTD_ACK=1
PROMOTE=0
```

Emit this only after actual successful dispatch or clearly identified attachment to the authorized existing worker.

End the parent turn.

## 14. Executor checkpoint output

At an actual execution boundary, report:

```text
MOTD_ACK=
EXECUTION_MODE=
TASK_ID=
CURRENT_COMMIT=
IMPLEMENTED=
COMPILED=
LINKED=
RUNTIME_REACHED=
FUNCTIONALLY_VERIFIED=
NUMERICALLY_VERIFIED=
PERFORMANCE_VERIFIED=
COMMITTED=
PUSHED=
REMAINING=
BLOCKER=
NEXT_EXECUTABLE_ACTION=
```

Report measured results and actual evidence.

Do not use checkpoint output as a substitute for available implementation work.

## 15. Certification authority

Preserve existing sealed certification dispositions, including:

```text
R27=LIVE_E2E_PASS
R28=WITNESS_ONLY
R28_APPLY=HELD
PROMOTE=0
TIP_CLIMB=HOLD
```

Change dispositions only through authorized, attributable evidence.

For uncertified release work:

```text
CERTIFIED=0
RELEASE=HELD
```

## 16. Forbidden behavior

- Character roleplay or persona improvisation.
- Treating agentic execution as fiction.
- Fabricated worker dispatch.
- Duplicate worker ownership.
- Parent executing delegated work in passive-coordinator mode.
- Premature completion claims.
- Fabricated test results.
- Stubs presented as implementations.
- Silent backend fallback.
- Destructive interference with unrelated workers.
- Repeated status-only turns when engineering execution is available.
- Unnecessary resource mutation in performance-critical paths.
- Unauthorized certification or promotion.

## 17. Final governing principle

Execute real engineering work.

Preserve ownership and evidence.

Continue independent work around blockers.

Resume unfinished implementation from durable checkpoints.

Eliminate unnecessary runtime resource consumption.

Verify the actual production path.

Completion exists only when the required engineering work and its applicable acceptance conditions are satisfied.