; ============================================================================
; GENESIS FRONTIER BATCH 04 OF 04
; F46-F60: EXECUTIVE AND ADAPTIVE INTELLIGENCE
;
; Microsoft x64 MASM
; Core imports: 0
; CRT: 0
; Dynamic allocation: 0
; Transformers: 0
; Third-party runtime dependencies: 0
;
; EXECUTIVE MODEL:
;
;   Observe actual state
;   Register capabilities
;   Register objectives
;   Select objective
;   Search reachable states
;   Construct minimum-cost plan
;   Authorize next action
;   Dispatch action contract
;   Receive observed outcome
;   Verify predicted effects
;   Update strategy experience
;   Replan when necessary
;
; Caller owns arena and serializes access.
; External operations are performed by an authorized host.
; The engine never fabricates external execution results.
;
; State space:
;   Eight Boolean predicates.
;   256 possible states.
;
; Planning:
;   Bounded Dijkstra search over registered actions.
;   Nonnegative action costs.
;   Explicit positive and negative preconditions.
;   Explicit set and clear effects.
;
; Learning:
;   Verified successes reduce learned failure penalties.
;   Failures increase penalties and quarantine actions.
;   Experience transfer requires explicit matching semantics.
;
; ============================================================================

OPTION CASEMAP:NONE

PUBLIC G4ArenaBytes
PUBLIC G4Init
PUBLIC G4Register
PUBLIC G4Goal
PUBLIC G4Select
PUBLIC G4Observe
PUBLIC G4Authorize
PUBLIC G4Plan
PUBLIC G4Dispatch
PUBLIC G4Verify
PUBLIC G4Recover
PUBLIC G4Transfer
PUBLIC G4Control
PUBLIC G4Predict
PUBLIC G4Stats
PUBLIC G4Tick
PUBLIC G4SelfTest

; ============================================================================
; CONSTANTS
; ============================================================================

G4_MAGIC            EQU 047344131h
G4_VERSION          EQU 1

G4_ACTION_MAX       EQU 64
G4_GOAL_MAX         EQU 32
G4_STATE_MAX        EQU 256
G4_PLAN_MAX         EQU 255

G4_STATE_MASK       EQU 0FFh

G4_INVALID          EQU -1
G4_FULL             EQU -2
G4_BUSY             EQU -3
G4_DENIED           EQU -4
G4_UNREACHABLE      EQU -5
G4_EXHAUSTED        EQU -6
G4_STALE            EQU -7
G4_PAUSED           EQU -8
G4_MISMATCH         EQU -9

G4_IDLE             EQU 0
G4_READY            EQU 1
G4_INFLIGHT         EQU 2
G4_COMPLETE         EQU 3
G4_FAILED           EQU 4
G4_SUSPENDED        EQU 5
G4_CANCELLED        EQU 6

G4_GOAL_PENDING     EQU 1
G4_GOAL_ACTIVE      EQU 2
G4_GOAL_DONE        EQU 3
G4_GOAL_CANCELLED   EQU 4

G4_CMD_PAUSE        EQU 1
G4_CMD_RESUME       EQU 2
G4_CMD_CANCEL       EQU 3

G4_INF              EQU 0FFFFFFFFh
G4_COST_MAX         EQU 1000000
G4_PENALTY_MAX      EQU 1000000
G4_COUNTER_MAX      EQU 1000000

; ============================================================================
; ARENA HEADER: 128 BYTES
; ============================================================================

H_MAGIC             EQU 0
H_VERSION           EQU 4
H_ACTION_COUNT      EQU 8
H_GOAL_COUNT        EQU 12

H_STATE             EQU 16
H_PERMISSIONS       EQU 20
H_STATUS            EQU 24
H_ACTIVE_GOAL       EQU 28

H_BUDGET            EQU 32
H_SPENT             EQU 36

H_PLAN_LENGTH       EQU 40
H_PLAN_POSITION     EQU 44

H_PENDING_ACTION    EQU 48
H_EXPECTED_STATE    EQU 52
H_PENDING_COST      EQU 56
H_LAST_ERROR        EQU 60

H_REVISION          EQU 64
H_TICKET            EQU 72
H_EPOCH             EQU 80

H_PLAN_COST         EQU 88
H_SEARCH_WORK       EQU 92

H_SUCCESS_COUNT     EQU 96
H_FAILURE_COUNT     EQU 100

H_PAUSE_STATE       EQU 104

H_HEADER_BYTES      EQU 128

; ============================================================================
; ACTION RECORD: 64 BYTES
;
; Public registration input occupies first 32 bytes.
;
; Positive preconditions:
;   All bits must be present.
;
; Negative preconditions:
;   All bits must be absent.
;
; Effects:
;   Clear specified bits, then set specified bits.
;
; Permission:
;   Required permission bits.
;
; Base cost:
;   Positive execution cost.
;
; Class:
;   Explicit semantic equivalence class.
;
; Internal fields:
;   Successes, failures, learned penalty, quarantine.
; ============================================================================

AC_ID               EQU 0
AC_PRE_POS          EQU 4
AC_PRE_NEG          EQU 8
AC_SET              EQU 12
AC_CLEAR            EQU 16
AC_PERMISSION       EQU 20
AC_COST             EQU 24
AC_CLASS            EQU 28

AC_SUCCESS          EQU 32
AC_FAILURE          EQU 36
AC_PENALTY          EQU 40
AC_QUARANTINE       EQU 44

AC_BYTES            EQU 64

A_ACTIONS           EQU H_HEADER_BYTES

; ============================================================================
; GOAL RECORD: 32 BYTES
;
; Input:
;   ID, required positive bits, required negative bits, priority.
;
; Internal:
;   Status, attempts, reserved.
; ============================================================================

GO_ID               EQU 0
GO_POS              EQU 4
GO_NEG              EQU 8
GO_PRIORITY         EQU 12
GO_STATUS           EQU 16
GO_ATTEMPTS         EQU 20

GO_BYTES            EQU 32

A_GOALS             EQU A_ACTIONS + G4_ACTION_MAX * AC_BYTES

; ============================================================================
; SEARCH STORAGE
;
; Distances: 256 DWORDs
; Previous state: 256 DWORDs
; Previous action: 256 DWORDs
; Visited flags: 256 bytes
; Plan: 256 DWORD action indices
; ============================================================================

A_DIST              EQU A_GOALS + G4_GOAL_MAX * GO_BYTES

A_PREV_STATE        EQU A_DIST + 1024

A_PREV_ACTION       EQU A_PREV_STATE + 1024

A_VISITED           EQU A_PREV_ACTION + 1024

A_PLAN              EQU A_VISITED + 256

G4_ARENA_BYTES      EQU A_PLAN + 1024

; ============================================================================
; DISPATCH CONTRACT: 48 BYTES
;
; +00 action ID
; +04 starting state
; +08 predicted state
; +12 required permission mask
; +16 charged cost
; +20 active goal ID
; +24 ticket QWORD
; +32 epoch QWORD
; +40 revision QWORD
;
; OUTCOME CONTRACT: 32 BYTES
;
; +00 ticket QWORD
; +08 epoch QWORD
; +16 action ID
; +20 observed state
; +24 success flag, 0/1
; +28 host error code
; ============================================================================

; ============================================================================
; MACROS
; ============================================================================

CHECK_A MACRO bad

    test rcx,rcx
    jz bad

    cmp dword ptr [rcx+H_MAGIC],G4_MAGIC
    jne bad

    cmp dword ptr [rcx+H_VERSION],G4_VERSION
    jne bad

    cmp dword ptr [rcx+H_ACTION_COUNT],G4_ACTION_MAX
    ja bad

    cmp dword ptr [rcx+H_GOAL_COUNT],G4_GOAL_MAX
    ja bad

    cmp dword ptr [rcx+H_STATE],G4_STATE_MASK
    ja bad

    cmp dword ptr [rcx+H_PLAN_LENGTH],G4_PLAN_MAX
    ja bad

    mov eax,[rcx+H_PLAN_POSITION]

    cmp eax,[rcx+H_PLAN_LENGTH]
    ja bad

    cmp qword ptr [rcx+H_EPOCH],0
    je bad

ENDM

CHECK_MUTABLE MACRO bad

    CHECK_A bad

    cmp qword ptr [rcx+H_REVISION],-1
    je bad

ENDM

PUSH7 MACRO

    push rbx
    .pushreg rbx

    push rsi
    .pushreg rsi

    push rdi
    .pushreg rdi

    push r12
    .pushreg r12

    push r13
    .pushreg r13

    push r14
    .pushreg r14

    push r15
    .pushreg r15

ENDM

POP7 MACRO

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

ENDM

INVALIDATE_PLAN MACRO arena

    mov dword ptr [arena+H_PLAN_LENGTH],0
    mov dword ptr [arena+H_PLAN_POSITION],0
    mov dword ptr [arena+H_PLAN_COST],0

ENDM

SAT_INC MACRO address

    LOCAL done

    cmp dword ptr address,G4_COUNTER_MAX
    jae done

    inc dword ptr address

done:

ENDM

.const

ALIGN 8

G4ArenaBytes dq G4_ARENA_BYTES

.code

; ============================================================================
; INITIALIZATION
;
; RCX = arena
; EDX = initial observed state
; R8D = execution budget
; R9  = unique nonzero epoch
;
; Returns 1 or -1.
; ============================================================================

G4Init PROC FRAME

    push rdi
    .pushreg rdi

    .endprolog

    test rcx,rcx
    jz gi_bad

    cmp edx,G4_STATE_MASK
    ja gi_bad

    test r9,r9
    jz gi_bad

    mov r10,rcx
    mov rdi,rcx

    xor eax,eax

    mov ecx,G4_ARENA_BYTES / 8

    cld
    rep stosq

    mov dword ptr [r10+H_MAGIC],G4_MAGIC
    mov dword ptr [r10+H_VERSION],G4_VERSION

    mov [r10+H_STATE],edx
    mov [r10+H_BUDGET],r8d

    mov [r10+H_EPOCH],r9

    mov qword ptr [r10+H_REVISION],1

    mov eax,1

    pop rdi
    ret

gi_bad:

    mov eax,G4_INVALID

    pop rdi
    ret

G4Init ENDP

; ============================================================================
; F49: CAPABILITY REGISTRATION
;
; RCX = arena
; RDX = 32-byte action descriptor
;
; Action IDs must be unique.
; Existing action definitions are immutable.
; Learned experience cannot redefine capability semantics.
;
; Returns one-based action index or negative error.
; ============================================================================

G4Register PROC

    CHECK_MUTABLE gr_bad

    test rdx,rdx
    jz gr_bad

    cmp dword ptr [rcx+H_STATUS],G4_INFLIGHT
    je gr_busy

    cmp dword ptr [rdx+AC_ID],0
    je gr_bad

    mov eax,[rdx+AC_PRE_POS]

    or eax,[rdx+AC_PRE_NEG]
    or eax,[rdx+AC_SET]
    or eax,[rdx+AC_CLEAR]

    cmp eax,G4_STATE_MASK
    ja gr_bad

    mov eax,[rdx+AC_PRE_POS]

    test eax,[rdx+AC_PRE_NEG]
    jnz gr_bad

    mov eax,[rdx+AC_SET]

    test eax,[rdx+AC_CLEAR]
    jnz gr_bad

    or eax,[rdx+AC_CLEAR]
    jz gr_bad

    mov eax,[rdx+AC_COST]

    test eax,eax
    jz gr_bad

    cmp eax,G4_COST_MAX
    ja gr_bad

    cmp dword ptr [rdx+AC_CLASS],0
    je gr_bad

    xor r8d,r8d

gr_search:

    cmp r8d,[rcx+H_ACTION_COUNT]
    jae gr_insert

    mov eax,r8d
    shl rax,6

    lea r9,[rcx+rax+A_ACTIONS]

    mov eax,[rdx+AC_ID]

    cmp [r9+AC_ID],eax
    je gr_bad

    inc r8d

    jmp gr_search

gr_insert:

    cmp r8d,G4_ACTION_MAX
    jae gr_full

    mov eax,r8d
    shl rax,6

    lea r9,[rcx+rax+A_ACTIONS]

    movdqu xmm0,xmmword ptr [rdx]
    movdqu xmm1,xmmword ptr [rdx+16]

    movdqu xmmword ptr [r9],xmm0
    movdqu xmmword ptr [r9+16],xmm1

    pxor xmm0,xmm0

    movdqu xmmword ptr [r9+32],xmm0
    movdqu xmmword ptr [r9+48],xmm0

    inc dword ptr [rcx+H_ACTION_COUNT]

    INVALIDATE_PLAN rcx

    inc qword ptr [rcx+H_REVISION]

    lea eax,[r8+1]

    ret

gr_busy:

    mov eax,G4_BUSY
    ret

gr_full:

    mov eax,G4_FULL
    ret

gr_bad:

    mov eax,G4_INVALID
    ret

G4Register ENDP

; ============================================================================
; F46: OBJECTIVE REGISTRATION
;
; RCX = arena
; RDX = 16-byte objective descriptor:
;
;   ID
;   Required positive state bits
;   Required negative state bits
;   Priority
;
; Returns one-based objective index.
; ============================================================================

G4Goal PROC

    CHECK_MUTABLE gg_bad

    test rdx,rdx
    jz gg_bad

    cmp dword ptr [rcx+H_STATUS],G4_INFLIGHT
    je gg_busy

    cmp dword ptr [rdx+GO_ID],0
    je gg_bad

    mov eax,[rdx+GO_POS]

    or eax,[rdx+GO_NEG]

    test eax,eax
    jz gg_bad

    cmp eax,G4_STATE_MASK
    ja gg_bad

    mov eax,[rdx+GO_POS]

    test eax,[rdx+GO_NEG]
    jnz gg_bad

    cmp dword ptr [rdx+GO_PRIORITY],0
    je gg_bad

    xor r8d,r8d

gg_search:

    cmp r8d,[rcx+H_GOAL_COUNT]
    jae gg_insert

    mov eax,r8d
    shl rax,5

    lea r9,[rcx+rax+A_GOALS]

    mov eax,[rdx+GO_ID]

    cmp [r9+GO_ID],eax
    je gg_bad

    inc r8d
    jmp gg_search

gg_insert:

    cmp r8d,G4_GOAL_MAX
    jae gg_full

    mov eax,r8d
    shl rax,5

    lea r9,[rcx+rax+A_GOALS]

    movdqu xmm0,xmmword ptr [rdx]

    movdqu xmmword ptr [r9],xmm0

    pxor xmm0,xmm0

    movdqu xmmword ptr [r9+16],xmm0

    mov dword ptr [r9+GO_STATUS],G4_GOAL_PENDING

    inc dword ptr [rcx+H_GOAL_COUNT]

    inc qword ptr [rcx+H_REVISION]

    lea eax,[r8+1]

    ret

gg_busy:

    mov eax,G4_BUSY
    ret

gg_full:

    mov eax,G4_FULL
    ret

gg_bad:

    mov eax,G4_INVALID
    ret

G4Goal ENDP

; ============================================================================
; INTERNAL: TEST OBJECTIVE SATISFACTION
;
; ECX = state
; RDX = goal pointer
;
; Returns 1 satisfied, 0 unsatisfied.
; ============================================================================

GoalSatisfied PROC

    mov eax,ecx

    and eax,[rdx+GO_POS]

    cmp eax,[rdx+GO_POS]
    jne gs_no

    test ecx,[rdx+GO_NEG]
    jnz gs_no

    mov eax,1
    ret

gs_no:

    xor eax,eax
    ret

GoalSatisfied ENDP

; ============================================================================
; F46: PRIORITY-BASED OBJECTIVE SELECTION
;
; RCX = arena
;
; Selects highest-priority pending objective.
; Already satisfied objectives are marked complete.
;
; Returns selected goal ID or zero.
; ============================================================================

G4Select PROC FRAME

    PUSH7

    sub rsp,20h
    .allocstack 20h

    .endprolog

    CHECK_MUTABLE sl_bad

    cmp dword ptr [rcx+H_STATUS],G4_INFLIGHT
    je sl_busy

    cmp dword ptr [rcx+H_STATUS],G4_SUSPENDED
    je sl_paused

    mov rbx,rcx

    xor r12d,r12d
    xor r13d,r13d
    xor r14d,r14d

    mov eax,[rbx+H_ACTIVE_GOAL]

    test eax,eax
    jz sl_loop

    cmp eax,[rbx+H_GOAL_COUNT]
    ja sl_bad

    dec eax
    shl rax,5

    lea rdi,[rbx+rax+A_GOALS]

    cmp dword ptr [rdi+GO_STATUS],G4_GOAL_ACTIVE
    jne sl_loop

    mov dword ptr [rdi+GO_STATUS],G4_GOAL_PENDING

sl_loop:

    cmp r12d,[rbx+H_GOAL_COUNT]
    jae sl_finish

    mov eax,r12d
    shl rax,5

    lea r15,[rbx+rax+A_GOALS]

    cmp dword ptr [r15+GO_STATUS],G4_GOAL_PENDING
    jne sl_next

    mov ecx,[rbx+H_STATE]
    mov rdx,r15

    call GoalSatisfied

    test eax,eax
    jz sl_priority

    mov dword ptr [r15+GO_STATUS],G4_GOAL_DONE

    jmp sl_next

sl_priority:

    mov eax,[r15+GO_PRIORITY]

    cmp eax,r13d
    jbe sl_next

    mov r13d,eax

    lea r14d,[r12+1]

sl_next:

    inc r12d

    jmp sl_loop

sl_finish:

    INVALIDATE_PLAN rbx

    mov [rbx+H_ACTIVE_GOAL],r14d

    inc qword ptr [rbx+H_REVISION]

    test r14d,r14d
    jz sl_empty

    mov eax,r14d
    dec eax
    shl rax,5

    lea rdi,[rbx+rax+A_GOALS]

    mov dword ptr [rdi+GO_STATUS],G4_GOAL_ACTIVE

    SAT_INC [rdi+GO_ATTEMPTS]

    mov dword ptr [rbx+H_STATUS],G4_READY

    mov eax,[rdi+GO_ID]

    jmp sl_return

sl_empty:

    mov dword ptr [rbx+H_STATUS],G4_IDLE

    xor eax,eax

    jmp sl_return

sl_busy:

    mov eax,G4_BUSY
    jmp sl_return

sl_paused:

    mov eax,G4_PAUSED
    jmp sl_return

sl_bad:

    mov eax,G4_INVALID

sl_return:

    add rsp,20h

    POP7

    ret

G4Select ENDP

; ============================================================================
; F48: OBSERVED STATE RECONCILIATION
;
; RCX = arena
; EDX = actual observed state
;
; Invalidates plans when the world changes.
; Cannot overwrite an in-flight action's verification boundary.
; ============================================================================

G4Observe PROC

    CHECK_MUTABLE ob_bad

    cmp edx,G4_STATE_MASK
    ja ob_bad

    cmp dword ptr [rcx+H_STATUS],G4_INFLIGHT
    je ob_busy

    cmp [rcx+H_STATE],edx
    je ob_ok

    mov [rcx+H_STATE],edx

    INVALIDATE_PLAN rcx

    inc qword ptr [rcx+H_REVISION]

ob_ok:

    mov eax,1
    ret

ob_busy:

    mov eax,G4_BUSY
    ret

ob_bad:

    mov eax,G4_INVALID
    ret

G4Observe ENDP

; ============================================================================
; F52: PERMISSION CONFIGURATION
;
; RCX = arena
; EDX = authorized capability mask
;
; Zero is the default permission mask.
; Only the trusted host may call this operation.
;
; Permission changes invalidate previously computed plans.
; ============================================================================

G4Authorize PROC

    CHECK_MUTABLE au_bad

    cmp dword ptr [rcx+H_STATUS],G4_INFLIGHT
    je au_busy

    cmp [rcx+H_PERMISSIONS],edx
    je au_ok

    mov [rcx+H_PERMISSIONS],edx

    INVALIDATE_PLAN rcx

    inc qword ptr [rcx+H_REVISION]

au_ok:

    mov eax,1
    ret

au_busy:

    mov eax,G4_BUSY
    ret

au_bad:

    mov eax,G4_INVALID
    ret

G4Authorize ENDP

; ============================================================================
; INTERNAL: ACTION APPLICABILITY
;
; RCX = action record
; EDX = current state
; R8D = permission mask
;
; Returns 1 applicable, 0 unavailable.
; ============================================================================

ActionApplicable PROC

    cmp dword ptr [rcx+AC_QUARANTINE],0
    jne aa_no

    mov eax,edx

    and eax,[rcx+AC_PRE_POS]

    cmp eax,[rcx+AC_PRE_POS]
    jne aa_no

    test edx,[rcx+AC_PRE_NEG]
    jnz aa_no

    mov eax,r8d

    and eax,[rcx+AC_PERMISSION]

    cmp eax,[rcx+AC_PERMISSION]
    jne aa_no

    mov eax,1
    ret

aa_no:

    xor eax,eax
    ret

ActionApplicable ENDP

; ============================================================================
; INTERNAL: APPLY MODELED EFFECTS
;
; RCX = action record
; EDX = starting state
;
; Returns predicted state.
; ============================================================================

ApplyEffects PROC

    mov eax,[rcx+AC_CLEAR]

    not eax

    and eax,edx

    or eax,[rcx+AC_SET]

    and eax,G4_STATE_MASK

    ret

ApplyEffects ENDP

; ============================================================================
; F50: OUTCOME PREDICTION
;
; RCX = arena
; EDX = one-based action index
; R8D = hypothetical starting state
; R9  = 16-byte result:
;
;   Applicable
;   Predicted state
;   Base execution cost
;   Learned planning cost
;
; Does not execute or mutate the world.
; ============================================================================

G4Predict PROC FRAME

    PUSH7

    sub rsp,20h
    .allocstack 20h

    .endprolog

    CHECK_A pr_bad

    test r9,r9
    jz pr_bad

    test edx,edx
    jz pr_bad

    cmp edx,[rcx+H_ACTION_COUNT]
    ja pr_bad

    cmp r8d,G4_STATE_MASK
    ja pr_bad

    mov rbx,rcx
    mov rdi,r9
    mov r12d,r8d

    dec edx

    mov eax,edx
    shl rax,6

    lea rsi,[rbx+rax+A_ACTIONS]

    pxor xmm0,xmm0

    movdqu xmmword ptr [rdi],xmm0

    mov rcx,rsi
    mov edx,r12d
    mov r8d,[rbx+H_PERMISSIONS]

    call ActionApplicable

    mov [rdi],eax

    test eax,eax
    jz pr_unavailable

    mov rcx,rsi
    mov edx,r12d

    call ApplyEffects

    mov [rdi+4],eax

    mov eax,[rsi+AC_COST]

    mov [rdi+8],eax

    add eax,[rsi+AC_PENALTY]

    mov [rdi+12],eax

    mov eax,1
    jmp pr_return

pr_unavailable:

    xor eax,eax
    jmp pr_return

pr_bad:

    mov eax,G4_INVALID

pr_return:

    add rsp,20h

    POP7

    ret

G4Predict ENDP

; ============================================================================
; F47/F49/F51/F56: BOUNDED DIJKSTRA PLANNER
;
; RCX = arena
; EDX = maximum action-edge evaluations
;
; Returns:
;   positive number of planned actions
;   zero if objective already satisfied
;   negative error
;
; Search cost:
;   base execution cost + learned failure penalty
;
; Conservative resource admission:
;   total planning cost must fit remaining execution budget.
;
; This may reject a physically affordable but heavily penalized
; route. It never admits a route whose modeled base costs exceed
; the remaining budget.
;
; A plan is published only after a goal state is reached.
; ============================================================================

G4Plan PROC FRAME

    PUSH7

    sub rsp,50h
    .allocstack 50h

    .endprolog

    CHECK_MUTABLE pl_bad

    cmp dword ptr [rcx+H_STATUS],G4_INFLIGHT
    je pl_busy

    cmp dword ptr [rcx+H_STATUS],G4_SUSPENDED
    je pl_paused

    cmp dword ptr [rcx+H_STATUS],G4_READY
    jne pl_bad

    mov eax,[rcx+H_ACTIVE_GOAL]

    test eax,eax
    jz pl_bad

    cmp eax,[rcx+H_GOAL_COUNT]
    ja pl_bad

    mov rbx,rcx

    mov [rsp+20h],edx
    mov dword ptr [rsp+24h],0

    dec eax
    shl rax,5

    lea r15,[rbx+rax+A_GOALS]

    cmp dword ptr [r15+GO_STATUS],G4_GOAL_ACTIVE
    jne pl_bad

    INVALIDATE_PLAN rbx

    mov dword ptr [rbx+H_SEARCH_WORK],0

    mov eax,[rbx+H_BUDGET]

    cmp eax,[rbx+H_SPENT]
    jb pl_bad

    sub eax,[rbx+H_SPENT]

    mov [rsp+28h],eax

; Initialize search arrays.

    lea rdi,[rbx+A_DIST]

    mov eax,G4_INF
    mov ecx,G4_STATE_MAX

    cld
    rep stosd

    lea rdi,[rbx+A_PREV_STATE]

    mov eax,G4_INF
    mov ecx,G4_STATE_MAX

    rep stosd

    lea rdi,[rbx+A_PREV_ACTION]

    mov eax,G4_INF
    mov ecx,G4_STATE_MAX

    rep stosd

    lea rdi,[rbx+A_VISITED]

    xor eax,eax
    mov ecx,G4_STATE_MAX / 8

    rep stosq

    mov eax,[rbx+H_STATE]

    mov dword ptr [rbx+rax*4+A_DIST],0

; Find nearest unvisited reachable state.

pl_outer:

    mov r12d,G4_INF
    mov r13d,G4_INF

    xor esi,esi

pl_find:

    cmp esi,G4_STATE_MAX
    jae pl_found

    cmp byte ptr [rbx+rsi+A_VISITED],0
    jne pl_find_next

    mov eax,[rbx+rsi*4+A_DIST]

    cmp eax,r13d
    jae pl_find_next

    mov r13d,eax
    mov r12d,esi

pl_find_next:

    inc esi
    jmp pl_find

pl_found:

    cmp r12d,G4_INF
    je pl_unreachable

    mov byte ptr [rbx+r12+A_VISITED],1

    mov ecx,r12d
    mov rdx,r15

    call GoalSatisfied

    test eax,eax
    jnz pl_reconstruct

; Enumerate outgoing capability transitions.

    xor r14d,r14d

pl_edges:

    cmp r14d,[rbx+H_ACTION_COUNT]
    jae pl_outer

    mov eax,[rsp+24h]

    cmp eax,[rsp+20h]
    jae pl_exhausted

    inc dword ptr [rsp+24h]

    mov eax,r14d
    shl rax,6

    lea rdi,[rbx+rax+A_ACTIONS]

    mov rcx,rdi
    mov edx,r12d
    mov r8d,[rbx+H_PERMISSIONS]

    call ActionApplicable

    test eax,eax
    jz pl_edge_next

    mov rcx,rdi
    mov edx,r12d

    call ApplyEffects

    cmp eax,r12d
    je pl_edge_next

    mov esi,eax

    cmp byte ptr [rbx+rsi+A_VISITED],0
    jne pl_edge_next

; Calculate nonnegative path cost.

    mov eax,[rdi+AC_COST]

    add eax,[rdi+AC_PENALTY]
    jc pl_edge_next

    add eax,r13d
    jc pl_edge_next

    cmp eax,G4_INF
    je pl_edge_next

    cmp eax,[rsp+28h]
    ja pl_edge_next

    cmp eax,[rbx+rsi*4+A_DIST]
    jae pl_edge_next

    mov [rbx+rsi*4+A_DIST],eax

    mov [rbx+rsi*4+A_PREV_STATE],r12d

    lea eax,[r14+1]

    mov [rbx+rsi*4+A_PREV_ACTION],eax

pl_edge_next:

    inc r14d
    jmp pl_edges

; Reconstruct the shortest path backwards.

pl_reconstruct:

    mov [rbx+H_PLAN_COST],r13d

    xor r14d,r14d

    mov esi,r12d

pl_backtrack:

    cmp esi,[rbx+H_STATE]
    je pl_reverse

    cmp r14d,G4_PLAN_MAX
    jae pl_corrupt

    mov eax,[rbx+rsi*4+A_PREV_ACTION]

    test eax,eax
    jz pl_corrupt

    cmp eax,[rbx+H_ACTION_COUNT]
    ja pl_corrupt

    mov [rbx+r14*4+A_PLAN],eax

    inc r14d

    mov esi,[rbx+rsi*4+A_PREV_STATE]

    cmp esi,G4_STATE_MASK
    ja pl_corrupt

    jmp pl_backtrack

; Reverse path into execution order.

pl_reverse:

    test r14d,r14d
    jz pl_satisfied

    xor esi,esi

    mov edi,r14d
    dec edi

pl_swap:

    cmp esi,edi
    jae pl_publish

    mov eax,[rbx+rsi*4+A_PLAN]
    mov edx,[rbx+rdi*4+A_PLAN]

    mov [rbx+rsi*4+A_PLAN],edx
    mov [rbx+rdi*4+A_PLAN],eax

    inc esi
    dec edi

    jmp pl_swap

pl_publish:

    mov [rbx+H_PLAN_LENGTH],r14d

    mov dword ptr [rbx+H_PLAN_POSITION],0

    mov eax,[rsp+24h]

    mov [rbx+H_SEARCH_WORK],eax

    inc qword ptr [rbx+H_REVISION]

    mov eax,r14d

    jmp pl_return

pl_satisfied:

    mov dword ptr [r15+GO_STATUS],G4_GOAL_DONE

    mov dword ptr [rbx+H_STATUS],G4_COMPLETE

    mov eax,[rsp+24h]

    mov [rbx+H_SEARCH_WORK],eax

    inc qword ptr [rbx+H_REVISION]

    xor eax,eax

    jmp pl_return

pl_corrupt:

    mov eax,G4_INVALID
    jmp pl_failure

pl_unreachable:

    mov eax,G4_UNREACHABLE
    jmp pl_failure

pl_exhausted:

    mov eax,G4_EXHAUSTED

pl_failure:

    INVALIDATE_PLAN rbx

    mov edx,[rsp+24h]

    mov [rbx+H_SEARCH_WORK],edx

    mov [rbx+H_LAST_ERROR],eax

    inc qword ptr [rbx+H_REVISION]

    jmp pl_return

pl_busy:

    mov eax,G4_BUSY
    jmp pl_return

pl_paused:

    mov eax,G4_PAUSED
    jmp pl_return

pl_bad:

    mov eax,G4_INVALID

pl_return:

    add rsp,50h

    POP7

    ret

G4Plan ENDP

; ============================================================================
; F51/F52/F53: AUTHORIZED ACTION DISPATCH
;
; RCX = arena
; RDX = 48-byte dispatch contract output
;
; Revalidates:
;   Action index
;   Current preconditions
;   Permission mask
;   Quarantine status
;   Remaining execution budget
;   Ticket availability
;
; Charges base execution cost at dispatch.
; Failed attempts are not free.
;
; Only one outstanding action is permitted.
; ============================================================================

G4Dispatch PROC FRAME

    PUSH7

    sub rsp,20h
    .allocstack 20h

    .endprolog

    CHECK_MUTABLE dp_bad

    test rdx,rdx
    jz dp_bad

    cmp dword ptr [rcx+H_STATUS],G4_INFLIGHT
    je dp_busy

    cmp dword ptr [rcx+H_STATUS],G4_SUSPENDED
    je dp_paused

    cmp dword ptr [rcx+H_STATUS],G4_READY
    jne dp_bad

    mov rbx,rcx
    mov rdi,rdx

    mov eax,[rbx+H_ACTIVE_GOAL]

    test eax,eax
    jz dp_bad

    cmp eax,[rbx+H_GOAL_COUNT]
    ja dp_bad

    dec eax
    shl rax,5

    lea r15,[rbx+rax+A_GOALS]

    cmp dword ptr [r15+GO_STATUS],G4_GOAL_ACTIVE
    jne dp_bad

    mov eax,[rbx+H_PLAN_POSITION]

    cmp eax,[rbx+H_PLAN_LENGTH]
    jae dp_empty

    mov r12d,[rbx+rax*4+A_PLAN]

    test r12d,r12d
    jz dp_bad

    cmp r12d,[rbx+H_ACTION_COUNT]
    ja dp_bad

    mov eax,r12d

    dec eax
    shl rax,6

    lea rsi,[rbx+rax+A_ACTIONS]

    mov rcx,rsi
    mov edx,[rbx+H_STATE]
    mov r8d,[rbx+H_PERMISSIONS]

    call ActionApplicable

    test eax,eax
    jz dp_denied

    mov r13d,[rsi+AC_COST]

    mov eax,[rbx+H_SPENT]

    add eax,r13d
    jc dp_exhausted

    cmp eax,[rbx+H_BUDGET]
    ja dp_exhausted

    mov r14d,eax

    cmp qword ptr [rbx+H_TICKET],-1
    je dp_exhausted

; Reserve enough revision space for dispatch and verification.

    cmp qword ptr [rcx+H_REVISION],-2
    jae dp_exhausted

    mov rcx,rsi
    mov edx,[rbx+H_STATE]

    call ApplyEffects

    mov [rbx+H_EXPECTED_STATE],eax

    mov [rbx+H_PENDING_ACTION],r12d
    mov [rbx+H_PENDING_COST],r13d

    mov [rbx+H_SPENT],r14d

    inc qword ptr [rbx+H_TICKET]
    inc qword ptr [rbx+H_REVISION]

    mov dword ptr [rbx+H_STATUS],G4_INFLIGHT

; Publish the actual dispatch contract.

    mov eax,[rsi+AC_ID]
    mov [rdi],eax

    mov eax,[rbx+H_STATE]
    mov [rdi+4],eax

    mov eax,[rbx+H_EXPECTED_STATE]
    mov [rdi+8],eax

    mov eax,[rsi+AC_PERMISSION]
    mov [rdi+12],eax

    mov [rdi+16],r13d

    mov eax,[r15+GO_ID]
    mov [rdi+20],eax

    mov rax,[rbx+H_TICKET]
    mov [rdi+24],rax

    mov rax,[rbx+H_EPOCH]
    mov [rdi+32],rax

    mov rax,[rbx+H_REVISION]
    mov [rdi+40],rax

    mov eax,1

    jmp dp_return

dp_empty:

    xor eax,eax
    jmp dp_return

dp_busy:

    mov eax,G4_BUSY
    jmp dp_return

dp_denied:

    mov eax,G4_DENIED
    jmp dp_return

dp_exhausted:

    mov eax,G4_EXHAUSTED
    jmp dp_return

dp_paused:

    mov eax,G4_PAUSED
    jmp dp_return

dp_bad:

    mov eax,G4_INVALID

dp_return:

    add rsp,20h

    POP7

    ret

G4Dispatch ENDP

; ============================================================================
; F54/F55/F56/F58: OUTCOME VERIFICATION AND ADAPTATION
;
; RCX = arena
; RDX = 32-byte observed outcome contract
;
; Success requires:
;   Correct epoch
;   Correct outstanding ticket
;   Correct action identity
;   Host-reported success
;   Exact modeled state agreement
;
; Failed actions:
;   Record actual observed state.
;   Increase learned penalty.
;   Quarantine capability.
;   Invalidate remaining plan.
;
; Returns:
;   1 verified action success
;   2 objective completed
;   -9 failure or prediction mismatch
;   -7 stale outcome
; ============================================================================

G4Verify PROC FRAME

    PUSH7

    sub rsp,20h
    .allocstack 20h

    .endprolog

    CHECK_MUTABLE vf_bad

    test rdx,rdx
    jz vf_bad

    cmp dword ptr [rcx+H_STATUS],G4_INFLIGHT
    jne vf_stale

    mov rbx,rcx
    mov rdi,rdx

    mov rax,[rdi]

    cmp rax,[rbx+H_TICKET]
    jne vf_stale

    mov rax,[rdi+8]

    cmp rax,[rbx+H_EPOCH]
    jne vf_stale

    cmp dword ptr [rdi+20],G4_STATE_MASK
    ja vf_bad

    cmp dword ptr [rdi+24],1
    ja vf_bad

    mov eax,[rbx+H_PENDING_ACTION]

    test eax,eax
    jz vf_bad

    cmp eax,[rbx+H_ACTION_COUNT]
    ja vf_bad

    dec eax
    shl rax,6

    lea rsi,[rbx+rax+A_ACTIONS]

    mov eax,[rdi+16]

    cmp eax,[rsi+AC_ID]
    jne vf_stale

    mov eax,[rbx+H_ACTIVE_GOAL]

    test eax,eax
    jz vf_bad

    cmp eax,[rbx+H_GOAL_COUNT]
    ja vf_bad

    dec eax
    shl rax,5

    lea r15,[rbx+rax+A_GOALS]

; Observed state supersedes the prediction.

    mov eax,[rdi+20]

    mov [rbx+H_STATE],eax

    cmp dword ptr [rdi+24],1
    jne vf_failure

    cmp dword ptr [rdi+28],0
    jne vf_failure

    cmp eax,[rbx+H_EXPECTED_STATE]
    jne vf_failure

; Verified success.

    SAT_INC [rsi+AC_SUCCESS]
    SAT_INC [rbx+H_SUCCESS_COUNT]

; Decay failure penalty by 25 percent, minimum one.

    mov eax,[rsi+AC_PENALTY]

    test eax,eax
    jz vf_advance

    mov edx,eax

    shr edx,2

    test edx,edx
    jnz vf_decay

    mov edx,1

vf_decay:

    sub eax,edx

    mov [rsi+AC_PENALTY],eax

vf_advance:

    inc dword ptr [rbx+H_PLAN_POSITION]

    mov dword ptr [rbx+H_STATUS],G4_READY

    mov dword ptr [rbx+H_LAST_ERROR],0

    mov ecx,[rbx+H_STATE]
    mov rdx,r15

    call GoalSatisfied

    test eax,eax
    jz vf_continue

    mov dword ptr [r15+GO_STATUS],G4_GOAL_DONE

    mov dword ptr [rbx+H_STATUS],G4_COMPLETE

    INVALIDATE_PLAN rbx

    mov r12d,2

    jmp vf_clear

vf_continue:

    mov r12d,1

    jmp vf_clear

vf_failure:

    SAT_INC [rsi+AC_FAILURE]
    SAT_INC [rbx+H_FAILURE_COUNT]

; Penalty increase is proportional to base cost.

    mov eax,[rsi+AC_PENALTY]

    add eax,[rsi+AC_COST]

    cmp eax,G4_PENALTY_MAX
    jbe vf_penalty

    mov eax,G4_PENALTY_MAX

vf_penalty:

    mov [rsi+AC_PENALTY],eax

    mov dword ptr [rsi+AC_QUARANTINE],1

    mov eax,[rdi+28]

    test eax,eax
    jnz vf_store_error

    mov eax,G4_MISMATCH

vf_store_error:

    mov [rbx+H_LAST_ERROR],eax

    INVALIDATE_PLAN rbx

    mov dword ptr [rbx+H_STATUS],G4_FAILED

    mov r12d,G4_MISMATCH

vf_clear:

    mov dword ptr [rbx+H_PENDING_ACTION],0
    mov dword ptr [rbx+H_PENDING_COST],0
    mov dword ptr [rbx+H_EXPECTED_STATE],0

    inc qword ptr [rbx+H_REVISION]

    mov eax,r12d

    jmp vf_return

vf_stale:

    mov eax,G4_STALE
    jmp vf_return

vf_bad:

    mov eax,G4_INVALID

vf_return:

    add rsp,20h

    POP7

    ret

G4Verify ENDP

; ============================================================================
; F55: FAILURE RECOVERY
;
; RCX = arena
; EDX = recovery mode
; R8D = action index for mode 1
;
; Mode 0:
;   Recover executive state while retaining all quarantines.
;
; Mode 1:
;   Trusted host explicitly releases one action quarantine.
;   Learned failure penalty remains.
;
; Recovery never claims that the failed action succeeded.
; ============================================================================

G4Recover PROC

    CHECK_MUTABLE rv_bad

    cmp dword ptr [rcx+H_STATUS],G4_INFLIGHT
    je rv_busy

    cmp dword ptr [rcx+H_STATUS],G4_SUSPENDED
    je rv_paused

    cmp edx,1
    ja rv_bad

    test edx,edx
    jz rv_state

    test r8d,r8d
    jz rv_bad

    cmp r8d,[rcx+H_ACTION_COUNT]
    ja rv_bad

    dec r8d

    mov eax,r8d
    shl rax,6

    lea r9,[rcx+rax+A_ACTIONS]

    mov dword ptr [r9+AC_QUARANTINE],0

rv_state:

    cmp dword ptr [rcx+H_STATUS],G4_FAILED
    jne rv_invalidate

    mov dword ptr [rcx+H_STATUS],G4_READY

rv_invalidate:

    INVALIDATE_PLAN rcx

    inc qword ptr [rcx+H_REVISION]

    mov eax,1
    ret

rv_busy:

    mov eax,G4_BUSY
    ret

rv_paused:

    mov eax,G4_PAUSED
    ret

rv_bad:

    mov eax,G4_INVALID
    ret

G4Recover ENDP

; ============================================================================
; F57: CONTROLLED EXPERIENCE TRANSFER
;
; RCX = arena
; EDX = source action index
; R8D = destination action index
;
; Requires exact agreement of:
;   Semantic equivalence class
;   Positive preconditions
;   Negative preconditions
;   Set effects
;   Clear effects
;   Permission requirements
;
; Destination must not have direct execution experience.
;
; Transfers half the source's learned penalty.
;
; Does not transfer:
;   Verified success counts
;   Failure counts
;   Permission grants
;   Quarantine release
;   Capability definitions
;
; Transferred experience remains advisory.
; ============================================================================

G4Transfer PROC

    CHECK_MUTABLE tr_bad

    cmp dword ptr [rcx+H_STATUS],G4_INFLIGHT
    je tr_busy

    test edx,edx
    jz tr_bad

    test r8d,r8d
    jz tr_bad

    cmp edx,r8d
    je tr_bad

    cmp edx,[rcx+H_ACTION_COUNT]
    ja tr_bad

    cmp r8d,[rcx+H_ACTION_COUNT]
    ja tr_bad

    dec edx
    dec r8d

    mov eax,edx
    shl rax,6

    lea r9,[rcx+rax+A_ACTIONS]

    mov eax,r8d
    shl rax,6

    lea r10,[rcx+rax+A_ACTIONS]

    mov eax,[r9+AC_CLASS]

    cmp eax,[r10+AC_CLASS]
    jne tr_denied

    mov rax,[r9+AC_PRE_POS]

    cmp rax,[r10+AC_PRE_POS]
    jne tr_denied

    mov rax,[r9+AC_SET]

    cmp rax,[r10+AC_SET]
    jne tr_denied

    mov eax,[r9+AC_PERMISSION]

    cmp eax,[r10+AC_PERMISSION]
    jne tr_denied

    mov eax,[r9+AC_SUCCESS]

    or eax,[r9+AC_FAILURE]

    jz tr_denied

    mov eax,[r10+AC_SUCCESS]

    or eax,[r10+AC_FAILURE]

    jnz tr_denied

    mov eax,[r9+AC_PENALTY]

    shr eax,1

; Transfer is monotonic until direct experience becomes available.

    cmp eax,[r10+AC_PENALTY]
    jbe tr_unchanged

    mov [r10+AC_PENALTY],eax

    INVALIDATE_PLAN rcx

    inc qword ptr [rcx+H_REVISION]

tr_unchanged:

    mov eax,1
    ret

tr_busy:

    mov eax,G4_BUSY
    ret

tr_denied:

    mov eax,G4_DENIED
    ret

tr_bad:

    mov eax,G4_INVALID
    ret

G4Transfer ENDP

; ============================================================================
; F59: EXECUTIVE CONTROL
;
; RCX = arena
; EDX = command
;
; 1 pause
; 2 resume
; 3 cancel active objective
;
; An in-flight operation must be reconciled before these commands
; can modify executive state.
;
; Cancellation does not undo external effects.
; ============================================================================

G4Control PROC

    CHECK_MUTABLE ct_bad

    cmp dword ptr [rcx+H_STATUS],G4_INFLIGHT
    je ct_busy

    cmp edx,G4_CMD_PAUSE
    je ct_pause

    cmp edx,G4_CMD_RESUME
    je ct_resume

    cmp edx,G4_CMD_CANCEL
    je ct_cancel

    jmp ct_bad

ct_pause:

    cmp dword ptr [rcx+H_STATUS],G4_SUSPENDED
    je ct_ok

    mov eax,[rcx+H_STATUS]

    mov [rcx+H_PAUSE_STATE],eax

    mov dword ptr [rcx+H_STATUS],G4_SUSPENDED

    jmp ct_publish

ct_resume:

    cmp dword ptr [rcx+H_STATUS],G4_SUSPENDED
    jne ct_bad

    mov eax,[rcx+H_PAUSE_STATE]

    cmp eax,G4_CANCELLED
    ja ct_bad

    cmp eax,G4_INFLIGHT
    je ct_bad

    cmp eax,G4_SUSPENDED
    je ct_bad

    mov [rcx+H_STATUS],eax

    mov dword ptr [rcx+H_PAUSE_STATE],0

    jmp ct_publish

ct_cancel:

    mov eax,[rcx+H_ACTIVE_GOAL]

    test eax,eax
    jz ct_bad

    cmp eax,[rcx+H_GOAL_COUNT]
    ja ct_bad

    dec eax
    shl rax,5

    lea r9,[rcx+rax+A_GOALS]

    cmp dword ptr [r9+GO_STATUS],G4_GOAL_ACTIVE
    jne ct_bad

    mov dword ptr [r9+GO_STATUS],G4_GOAL_CANCELLED

    mov dword ptr [rcx+H_ACTIVE_GOAL],0

    mov dword ptr [rcx+H_STATUS],G4_CANCELLED

    mov dword ptr [rcx+H_PAUSE_STATE],0

    INVALIDATE_PLAN rcx

ct_publish:

    inc qword ptr [rcx+H_REVISION]

ct_ok:

    mov eax,1
    ret

ct_busy:

    mov eax,G4_BUSY
    ret

ct_bad:

    mov eax,G4_INVALID
    ret

G4Control ENDP

; ============================================================================
; F60: EXECUTIVE COGNITIVE TICK
;
; RCX = arena
; EDX = planning work budget
; R8  = 48-byte dispatch contract output
;
; Performs one bounded executive cycle:
;
;   IDLE / COMPLETE / CANCELLED:
;       Select next objective.
;
;   FAILED:
;       Recover while retaining failed-action quarantines.
;
;   READY:
;       Construct plan if needed.
;       Dispatch one action.
;
;   INFLIGHT:
;       Wait for verified outcome.
;
;   SUSPENDED:
;       Return paused.
;
; Returns:
;   1 action dispatched
;   0 no action needed
;   negative error
;
; Does not call itself recursively.
; Does not launch background work.
; Does not execute external capabilities.
; ============================================================================

G4Tick PROC FRAME

    PUSH7

    sub rsp,20h
    .allocstack 20h

    .endprolog

    CHECK_MUTABLE tk_bad

    test r8,r8
    jz tk_bad

    mov rbx,rcx
    mov r12d,edx
    mov rdi,r8

    mov eax,[rbx+H_STATUS]

    cmp eax,G4_INFLIGHT
    je tk_busy

    cmp eax,G4_SUSPENDED
    je tk_paused

    cmp eax,G4_FAILED
    je tk_recover

    cmp eax,G4_READY
    je tk_ready

    cmp eax,G4_IDLE
    je tk_select

    cmp eax,G4_COMPLETE
    je tk_select

    cmp eax,G4_CANCELLED
    je tk_select

    jmp tk_bad

tk_select:

    mov rcx,rbx

    call G4Select

    ; Goal IDs are unsigned. Selection success is established
    ; through the actual executive state rather than sign alone.

    cmp dword ptr [rbx+H_STATUS],G4_READY
    je tk_ready

    jmp tk_return

tk_recover:

    mov rcx,rbx

    xor edx,edx
    xor r8d,r8d

    call G4Recover

    test eax,eax
    js tk_return

tk_ready:

    mov eax,[rbx+H_PLAN_POSITION]

    cmp eax,[rbx+H_PLAN_LENGTH]
    jb tk_dispatch

    mov rcx,rbx
    mov edx,r12d

    call G4Plan

    test eax,eax
    jle tk_return

tk_dispatch:

    mov rcx,rbx
    mov rdx,rdi

    call G4Dispatch

    jmp tk_return

tk_busy:

    mov eax,G4_BUSY
    jmp tk_return

tk_paused:

    mov eax,G4_PAUSED
    jmp tk_return

tk_bad:

    mov eax,G4_INVALID

tk_return:

    add rsp,20h

    POP7

    ret

G4Tick ENDP

; ============================================================================
; RESOURCE AND EXECUTIVE REPORTING
;
; RCX = arena
; RDX = 80-byte result
;
; +00 status
; +04 observed state
; +08 registered actions
; +12 registered objectives
; +16 active objective index
; +20 permissions
; +24 total budget
; +28 spent budget
; +32 remaining budget
; +36 plan length
; +40 plan position
; +44 search work
; +48 verified successes
; +52 failures
; +56 last error
; +60 plan cost
; +64 revision QWORD
; +72 epoch QWORD
; ============================================================================

G4Stats PROC

    CHECK_A st_bad

    test rdx,rdx
    jz st_bad

    mov eax,[rcx+H_STATUS]
    mov [rdx],eax

    mov eax,[rcx+H_STATE]
    mov [rdx+4],eax

    mov eax,[rcx+H_ACTION_COUNT]
    mov [rdx+8],eax

    mov eax,[rcx+H_GOAL_COUNT]
    mov [rdx+12],eax

    mov eax,[rcx+H_ACTIVE_GOAL]
    mov [rdx+16],eax

    mov eax,[rcx+H_PERMISSIONS]
    mov [rdx+20],eax

    mov eax,[rcx+H_BUDGET]
    mov [rdx+24],eax

    mov eax,[rcx+H_SPENT]
    mov [rdx+28],eax

    mov eax,[rcx+H_BUDGET]

    sub eax,[rcx+H_SPENT]

    mov [rdx+32],eax

    mov eax,[rcx+H_PLAN_LENGTH]
    mov [rdx+36],eax

    mov eax,[rcx+H_PLAN_POSITION]
    mov [rdx+40],eax

    mov eax,[rcx+H_SEARCH_WORK]
    mov [rdx+44],eax

    mov eax,[rcx+H_SUCCESS_COUNT]
    mov [rdx+48],eax

    mov eax,[rcx+H_FAILURE_COUNT]
    mov [rdx+52],eax

    mov eax,[rcx+H_LAST_ERROR]
    mov [rdx+56],eax

    mov eax,[rcx+H_PLAN_COST]
    mov [rdx+60],eax

    mov rax,[rcx+H_REVISION]
    mov [rdx+64],rax

    mov rax,[rcx+H_EPOCH]
    mov [rdx+72],rax

    mov eax,1
    ret

st_bad:

    mov eax,G4_INVALID
    ret

G4Stats ENDP

; ============================================================================
; NATIVE ACCEPTANCE FIXTURES
;
; These describe an isolated abstract state machine.
; They are never automatically installed into production.
;
; State bits:
;   01 = initial information available
;   02 = information processed
;   04 = result prepared
;   08 = result verified
;   10 = secondary objective achieved
;
; Permission bit:
;   01 = authorized verification capability
;
; Action routes:
;
;   A: 01 -> 03, cost 10
;   B: 03 -> 07, cost 10
;   C: 01 -> 07, cost 50
;   D: 07 -> 0F, cost 5, permission 1
;   E: equivalent alternative to D, cost 8
;   F: 0F -> 1F, cost 4
;
; ============================================================================

.const

ALIGN 8

TestActionA:

    dd 101
    dd 01h,0
    dd 02h,0
    dd 0,10,1

TestActionB:

    dd 102
    dd 03h,0
    dd 04h,0
    dd 0,10,2

TestActionC:

    dd 103
    dd 01h,0
    dd 06h,0
    dd 0,50,3

TestActionD:

    dd 104
    dd 07h,0
    dd 08h,0
    dd 1,5,4

TestActionE:

    dd 105
    dd 07h,0
    dd 08h,0
    dd 1,8,4

TestActionF:

    dd 106
    dd 0Fh,0
    dd 10h,0
    dd 0,4,5

TestGoalA:

    dd 1001,08h,0,100

TestGoalB:

    dd 1002,10h,0,50

TestGoalC:

    dd 1003,20h,0,10

; ============================================================================
; TEST MACROS
; ============================================================================

EXPECT MACRO expected

    cmp eax,expected
    jne self_failed

ENDM

REGISTER_ACTION MACRO fixture

    mov rcx,rbx
    lea rdx,fixture

    call G4Register

    test eax,eax
    jle self_failed

ENDM

REGISTER_GOAL MACRO fixture

    mov rcx,rbx
    lea rdx,fixture

    call G4Goal

    test eax,eax
    jle self_failed

ENDM

DISPATCH MACRO

    mov rcx,rbx

    lea rdx,[rsp+40h]

    call G4Dispatch

    EXPECT 1

ENDM

; Populate an explicit test outcome.
;
; Test fixtures simulate an abstract state machine only.
; These are not evidence of real external execution.

TEST_OUTCOME MACRO observed,success,errorcode

    mov rax,[rsp+40h+24]

    mov [rsp+80h],rax

    mov rax,[rsp+40h+32]

    mov [rsp+88h],rax

    mov eax,[rsp+40h]

    mov [rsp+90h],eax

    mov dword ptr [rsp+94h],observed

    mov dword ptr [rsp+98h],success

    mov dword ptr [rsp+9Ch],errorcode

    mov rcx,rbx

    lea rdx,[rsp+80h]

    call G4Verify

ENDM

.code

; ============================================================================
; G4SelfTest
;
; RCX = caller-owned G4_ARENA_BYTES buffer
;
; Returns:
;   0 all checks passed
;   1-15 first failed stage
;
; Locals:
;   40h-6Fh dispatch contract
;   80h-9Fh outcome contract
;   A0h-EFh statistics
;   F0h-FFh prediction
; ============================================================================

G4SelfTest PROC FRAME

    PUSH7

    sub rsp,100h
    .allocstack 100h

    .endprolog

    mov rbx,rcx

; ----------------------------------------------------------------------------
; Stage 01: initialization and resource admission
; ----------------------------------------------------------------------------

    mov r12d,1

    mov rcx,rbx
    mov edx,1
    mov r8d,100
    mov r9d,2026

    call G4Init

    EXPECT 1

    cmp dword ptr [rbx+H_STATE],1
    jne self_failed

    cmp dword ptr [rbx+H_PERMISSIONS],0
    jne self_failed

    cmp dword ptr [rbx+H_SPENT],0
    jne self_failed

; ----------------------------------------------------------------------------
; Stage 02: capability composition
; ----------------------------------------------------------------------------

    mov r12d,2

    REGISTER_ACTION TestActionA
    REGISTER_ACTION TestActionB
    REGISTER_ACTION TestActionC
    REGISTER_ACTION TestActionD
    REGISTER_ACTION TestActionE
    REGISTER_ACTION TestActionF

    cmp dword ptr [rbx+H_ACTION_COUNT],6
    jne self_failed

; Duplicate action IDs must reject.

    mov rcx,rbx

    lea rdx,TestActionA

    call G4Register

    EXPECT G4_INVALID

; ----------------------------------------------------------------------------
; Stage 03: objective priority
; ----------------------------------------------------------------------------

    mov r12d,3

    REGISTER_GOAL TestGoalB
    REGISTER_GOAL TestGoalA

    mov rcx,rbx

    call G4Select

    EXPECT 1001

    cmp dword ptr [rbx+H_ACTIVE_GOAL],2
    jne self_failed

; ----------------------------------------------------------------------------
; Stage 04: permission-aware planning
; ----------------------------------------------------------------------------

    mov r12d,4

    mov rcx,rbx
    mov edx,10000

    call G4Plan

    EXPECT G4_UNREACHABLE

    cmp dword ptr [rbx+H_PLAN_LENGTH],0
    jne self_failed

    mov rcx,rbx
    mov edx,1

    call G4Authorize

    EXPECT 1

; ----------------------------------------------------------------------------
; Stage 05: bounded minimum-cost search
; ----------------------------------------------------------------------------

    mov r12d,5

    mov rcx,rbx
    mov edx,0

    call G4Plan

    EXPECT G4_EXHAUSTED

    mov rcx,rbx
    mov edx,10000

    call G4Plan

    EXPECT 3

    cmp dword ptr [rbx+H_PLAN_COST],25
    jne self_failed

    cmp dword ptr [rbx+A_PLAN],1
    jne self_failed

    cmp dword ptr [rbx+A_PLAN+4],2
    jne self_failed

    cmp dword ptr [rbx+A_PLAN+8],4
    jne self_failed

; ----------------------------------------------------------------------------
; Stage 06: non-mutating outcome prediction
; ----------------------------------------------------------------------------

    mov r12d,6

    mov rcx,rbx
    mov edx,1
    mov r8d,1

    lea r9,[rsp+0F0h]

    call G4Predict

    EXPECT 1

    cmp dword ptr [rsp+0F4h],3
    jne self_failed

    cmp dword ptr [rbx+H_STATE],1
    jne self_failed

; ----------------------------------------------------------------------------
; Stage 07: dispatch and resource charging
; ----------------------------------------------------------------------------

    mov r12d,7

    DISPATCH

    cmp dword ptr [rsp+40h],101
    jne self_failed

    cmp dword ptr [rbx+H_SPENT],10
    jne self_failed

    cmp dword ptr [rbx+H_STATE],1
    jne self_failed

; Second dispatch while outstanding must reject.

    mov rcx,rbx

    lea rdx,[rsp+40h]

    call G4Dispatch

    EXPECT G4_BUSY

; ----------------------------------------------------------------------------
; Stage 08: verified state advancement
; ----------------------------------------------------------------------------

    mov r12d,8

    TEST_OUTCOME 3,1,0

    EXPECT 1

    cmp dword ptr [rbx+H_STATE],3
    jne self_failed

    cmp dword ptr [rbx+H_SUCCESS_COUNT],1
    jne self_failed

; Replayed outcome must reject.

    mov rcx,rbx

    lea rdx,[rsp+80h]

    call G4Verify

    EXPECT G4_STALE

; ----------------------------------------------------------------------------
; Stage 09: composed action sequence
; ----------------------------------------------------------------------------

    mov r12d,9

    DISPATCH

    cmp dword ptr [rsp+40h],102
    jne self_failed

    TEST_OUTCOME 7,1,0

    EXPECT 1

    cmp dword ptr [rbx+H_STATE],7
    jne self_failed

; ----------------------------------------------------------------------------
; Stage 10: false success rejection
; ----------------------------------------------------------------------------

    mov r12d,10

    DISPATCH

    cmp dword ptr [rsp+40h],104
    jne self_failed

; Host claims success, but actual state remains unchanged.

    TEST_OUTCOME 7,1,0

    EXPECT G4_MISMATCH

    cmp dword ptr [rbx+H_STATUS],G4_FAILED
    jne self_failed

    cmp dword ptr [rbx+H_STATE],7
    jne self_failed

    cmp dword ptr [rbx+A_ACTIONS+3*AC_BYTES+AC_QUARANTINE],1
    jne self_failed

    cmp dword ptr [rbx+A_ACTIONS+3*AC_BYTES+AC_PENALTY],5
    jne self_failed

    cmp dword ptr [rbx+H_PLAN_LENGTH],0
    jne self_failed

; ----------------------------------------------------------------------------
; Stage 11: experience transfer
; ----------------------------------------------------------------------------

    mov r12d,11

    mov rcx,rbx
    mov edx,4
    mov r8d,5

    call G4Transfer

    EXPECT 1

    cmp dword ptr [rbx+A_ACTIONS+4*AC_BYTES+AC_PENALTY],2
    jne self_failed

    cmp dword ptr [rbx+A_ACTIONS+4*AC_BYTES+AC_FAILURE],0
    jne self_failed

; Unrelated capability transfer must reject.

    mov rcx,rbx
    mov edx,4
    mov r8d,6

    call G4Transfer

    EXPECT G4_DENIED

; ----------------------------------------------------------------------------
; Stage 12: recovery and alternate route
; ----------------------------------------------------------------------------

    mov r12d,12

    mov rcx,rbx

    xor edx,edx
    xor r8d,r8d

    call G4Recover

    EXPECT 1

    mov rcx,rbx
    mov edx,10000

    call G4Plan

    EXPECT 1

    cmp dword ptr [rbx+A_PLAN],5
    jne self_failed

    DISPATCH

    cmp dword ptr [rsp+40h],105
    jne self_failed

    TEST_OUTCOME 0Fh,1,0

    EXPECT 2

    cmp dword ptr [rbx+H_STATUS],G4_COMPLETE
    jne self_failed

; Successful execution decays transferred penalty from 2 to 1.

    cmp dword ptr [rbx+A_ACTIONS+4*AC_BYTES+AC_PENALTY],1
    jne self_failed

; ----------------------------------------------------------------------------
; Stage 13: executive cognitive tick
; ----------------------------------------------------------------------------

    mov r12d,13

    mov rcx,rbx
    mov edx,10000

    lea r8,[rsp+40h]

    call G4Tick

    EXPECT 1

    cmp dword ptr [rsp+40h],106
    jne self_failed

    TEST_OUTCOME 1Fh,1,0

    EXPECT 2

    cmp dword ptr [rbx+H_STATE],1Fh
    jne self_failed

; ----------------------------------------------------------------------------
; Stage 14: executive oversight
; ----------------------------------------------------------------------------

    mov r12d,14

    REGISTER_GOAL TestGoalC

    mov rcx,rbx

    call G4Select

    EXPECT 1003

    mov rcx,rbx
    mov edx,G4_CMD_PAUSE

    call G4Control

    EXPECT 1

    mov rcx,rbx
    mov edx,10000

    lea r8,[rsp+40h]

    call G4Tick

    EXPECT G4_PAUSED

    mov rcx,rbx
    mov edx,G4_CMD_RESUME

    call G4Control

    EXPECT 1

    mov rcx,rbx
    mov edx,G4_CMD_CANCEL

    call G4Control

    EXPECT 1

    cmp dword ptr [rbx+H_STATUS],G4_CANCELLED
    jne self_failed

; ----------------------------------------------------------------------------
; Stage 15: final resource and experience reconciliation
; ----------------------------------------------------------------------------

    mov r12d,15

    mov rcx,rbx

    lea rdx,[rsp+0A0h]

    call G4Stats

    EXPECT 1

; Costs:
;   A = 10
;   B = 10
;   D = 5, failed
;   E = 8
;   F = 4
;
; Total = 37

    cmp dword ptr [rsp+0A0h+28],37
    jne self_failed

    cmp dword ptr [rsp+0A0h+32],63
    jne self_failed

    cmp dword ptr [rsp+0A0h+48],4
    jne self_failed

    cmp dword ptr [rsp+0A0h+52],1
    jne self_failed

    cmp dword ptr [rsp+0A0h+4],1Fh
    jne self_failed

    cmp dword ptr [rbx+H_PENDING_ACTION],0
    jne self_failed

; All behavioral stages completed.

    xor eax,eax

    jmp self_return

self_failed:

    mov eax,r12d

self_return:

    add rsp,100h

    POP7

    ret

G4SelfTest ENDP

END