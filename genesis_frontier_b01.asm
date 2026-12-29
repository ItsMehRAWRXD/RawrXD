; ============================================================================
; GENESIS FRONTIER BATCH 01 OF 04
; F01-F15: AUTHORITATIVE SYMBOLIC COGNITION
;
; Microsoft x64 MASM
; No external imports
; No CRT
; No external runtime
; No transformers
; No dynamic allocation
; No placeholder procedures
;
; CALLER CONTRACT
; ---------------
; All buffers must be valid and sufficiently sized.
; Buffers and input records must not overlap unless explicitly allowed.
; Operations on the same arena must be serialized.
; Epochs must be unique across arena initialization/reuse.
; Owner tokens are logical ownership checks, not security credentials.
;
; Scores represent heuristic evidence strengths, not probabilities.
; ============================================================================

OPTION CASEMAP:NONE

; ============================================================================
; PUBLIC ABI
; ============================================================================

PUBLIC G1Init
PUBLIC G1PutFact
PUBLIC G1PutRule
PUBLIC G1RetractFact
PUBLIC G1Forget
PUBLIC G1Fork
PUBLIC G1Infer
PUBLIC G1Query
PUBLIC G1Next
PUBLIC G1Proof
PUBLIC G1Stats
PUBLIC G1ClearWork
PUBLIC G1SelfTest

PUBLIC G1ArenaBytes
PUBLIC G1WorkBytes

; ============================================================================
; CONSTANTS
; ============================================================================

G1_MAGIC           EQU 047314131h
G1_WMAGIC          EQU 047315731h

G1_MAX_FACTS       EQU 128
G1_MAX_RULES       EQU 64
G1_MAX_NODES       EQU 1024

G1_MAX_SCORE       EQU 1000

G1_POSITIVE        EQU 1
G1_NEGATIVE        EQU 2

G1_UNKNOWN         EQU 0
G1_SUPPORTED       EQU 1
G1_REFUTED         EQU 2
G1_CONTRADICTED    EQU 3

G1_COMPLETE        EQU 0
G1_BUDGET          EQU 1
G1_CAPACITY        EQU 2

G1_INVALID         EQU -1
G1_FULL            EQU -2

; ============================================================================
; KNOWLEDGE ARENA
; ============================================================================

A_MAGIC            EQU 0
A_FACT_COUNT       EQU 4
A_RULE_COUNT       EQU 8
A_SCOPE            EQU 12

A_TOKEN            EQU 16
A_EPOCH            EQU 24
A_REVISION         EQU 32

A_HEADER           EQU 64

; Fact:
;   subject, relation, object
;   polarity, score, source
;   reserved, reserved

F_SUB              EQU 0
F_REL              EQU 4
F_OBJ              EQU 8
F_SIGN             EQU 12
F_SCORE            EQU 16
F_SOURCE           EQU 20
F_RESERVED0        EQU 24
F_RESERVED1        EQU 28

F_BYTES            EQU 32

A_FACTS            EQU A_HEADER

; Rule:
;   left relation
;   right relation
;   output relation
;   score penalty
;   reserved
;   source
;   reserved
;   reserved

R_LEFT             EQU 0
R_RIGHT            EQU 4
R_OUT              EQU 8
R_PENALTY          EQU 12
R_RESERVED0        EQU 16
R_SOURCE           EQU 20

R_BYTES            EQU 32

A_RULES            EQU A_FACTS + G1_MAX_FACTS * F_BYTES

G1_ARENA_BYTES     EQU A_RULES + G1_MAX_RULES * R_BYTES

; ============================================================================
; REASONING WORKSPACE
; ============================================================================

W_MAGIC            EQU 0
W_COUNT            EQU 4
W_STATUS           EQU 8
W_SCOPE            EQU 12

W_OWNER            EQU 16
W_EPOCH            EQU 24
W_REVISION         EQU 32
W_TOKEN            EQU 40

W_USED             EQU 48
W_BASE             EQU 52

W_HEADER           EQU 64
W_NODES            EQU W_HEADER

; Proof node:
; First 32 bytes share the fact layout.

N_PARENT_A         EQU 32
N_PARENT_B         EQU 36
N_RULE             EQU 40
N_DEPTH            EQU 44
N_BLOCK            EQU 48
N_KIND             EQU 52

N_ASSERTED         EQU 0
N_DERIVED          EQU 1

N_BYTES            EQU 64

G1_WORK_BYTES      EQU W_HEADER + G1_MAX_NODES * N_BYTES

; ============================================================================
; QUERY STRUCTURE
;
; First 12 bytes are input.
; Remaining fields are populated by G1Query.
; ============================================================================

Q_SUB              EQU 0
Q_REL              EQU 4
Q_OBJ              EQU 8

Q_POS_INDEX        EQU 12
Q_NEG_INDEX        EQU 16
Q_POS_SCORE        EQU 20
Q_NEG_SCORE        EQU 24
Q_COMPLETE         EQU 28
Q_STATUS           EQU 32

Q_BYTES            EQU 36

; ============================================================================
; STATISTICS STRUCTURE
; ============================================================================

S_FACTS            EQU 0
S_RULES            EQU 4
S_SCOPE            EQU 8
S_RESERVED         EQU 12
S_EPOCH            EQU 16
S_REVISION         EQU 24

S_BYTES            EQU 32

; ============================================================================
; VALIDATION MACROS
; ============================================================================

AUTH MACRO failure

    test rcx,rcx
    jz failure

    cmp dword ptr [rcx+A_MAGIC],G1_MAGIC
    jne failure

    test rdx,rdx
    jz failure

    cmp qword ptr [rcx+A_TOKEN],rdx
    jne failure

    cmp dword ptr [rcx+A_FACT_COUNT],G1_MAX_FACTS
    ja failure

    cmp dword ptr [rcx+A_RULE_COUNT],G1_MAX_RULES
    ja failure

    cmp qword ptr [rcx+A_EPOCH],0
    je failure

    cmp qword ptr [rcx+A_REVISION],0
    je failure

ENDM

VALID_WORK MACRO failure

    test r8,r8
    jz failure

    cmp dword ptr [r8+W_MAGIC],G1_WMAGIC
    jne failure

    cmp qword ptr [r8+W_OWNER],rcx
    jne failure

    cmp qword ptr [r8+W_TOKEN],rdx
    jne failure

    mov rax,[rcx+A_EPOCH]

    cmp [r8+W_EPOCH],rax
    jne failure

    mov rax,[rcx+A_REVISION]

    cmp [r8+W_REVISION],rax
    jne failure

    mov eax,[rcx+A_SCOPE]

    cmp [r8+W_SCOPE],eax
    jne failure

    cmp dword ptr [r8+W_COUNT],G1_MAX_NODES
    ja failure

    cmp dword ptr [r8+W_STATUS],G1_CAPACITY
    ja failure

ENDM

; All variable-length reasoning searches consume work units.

CHARGE MACRO failure

    cmp dword ptr [rsp+20h],0
    je failure

    dec dword ptr [rsp+20h]

ENDM

; ============================================================================
; EXPORTED SIZE VALUES
; ============================================================================

.const

ALIGN 8

G1ArenaBytes dq G1_ARENA_BYTES
G1WorkBytes  dq G1_WORK_BYTES

.code

; ============================================================================
; F01 - CONTEXT INITIALIZATION
;
; RCX = arena
; RDX = owner token
; R8D = nonzero scope identifier
; R9  = unique nonzero epoch
;
; EAX = 1 success
; EAX = -1 invalid
; ============================================================================

G1Init PROC FRAME

    push rdi
    .pushreg rdi

    .endprolog

    test rcx,rcx
    jz init_bad

    test rdx,rdx
    jz init_bad

    test r8d,r8d
    jz init_bad

    test r9,r9
    jz init_bad

    mov r10,rcx
    mov rdi,rcx

    xor eax,eax
    mov ecx,G1_ARENA_BYTES / 8

    cld
    rep stosq

    mov dword ptr [r10+A_MAGIC],G1_MAGIC

    mov [r10+A_SCOPE],r8d
    mov [r10+A_TOKEN],rdx
    mov [r10+A_EPOCH],r9

    mov qword ptr [r10+A_REVISION],1

    mov eax,1

    pop rdi
    ret

init_bad:

    mov eax,G1_INVALID

    pop rdi
    ret

G1Init ENDP

; ============================================================================
; INTERNAL RECORD INSERTION
;
; RCX = validated arena
; R8  = 32-byte record
; R9D = 0 fact, 1 rule
;
; Record identity is:
;   first three DWORD fields + source
;
; Existing records are updated in place.
; New records are appended if capacity remains.
; ============================================================================

PutRecord PROC FRAME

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

    .endprolog

    mov rbx,rcx
    mov rsi,r8

    test r9d,r9d
    jnz pr_rule

    lea rdi,[rbx+A_FACTS]
    lea r12,[rbx+A_FACT_COUNT]

    mov r13d,G1_MAX_FACTS

    jmp pr_start

pr_rule:

    lea rdi,[rbx+A_RULES]
    lea r12,[rbx+A_RULE_COUNT]

    mov r13d,G1_MAX_RULES

pr_start:

    xor r8d,r8d

pr_search:

    cmp r8d,[r12]
    jae pr_append

    mov eax,r8d
    shl rax,5

    lea r10,[rdi+rax]

    mov eax,[rsi]
    cmp [r10],eax
    jne pr_next

    mov eax,[rsi+4]
    cmp [r10+4],eax
    jne pr_next

    mov eax,[rsi+8]
    cmp [r10+8],eax
    jne pr_next

    mov eax,[rsi+20]
    cmp [r10+20],eax
    jne pr_next

    jmp pr_write

pr_next:

    inc r8d
    jmp pr_search

pr_append:

    cmp r8d,r13d
    jae pr_full

    mov eax,r8d
    shl rax,5

    lea r10,[rdi+rax]

    inc dword ptr [r12]

pr_write:

    movdqu xmm0,xmmword ptr [rsi]
    movdqu xmm1,xmmword ptr [rsi+16]

    movdqu xmmword ptr [r10],xmm0
    movdqu xmmword ptr [r10+16],xmm1

    mov qword ptr [r10+24],0

    test r9d,r9d
    jz pr_revision

    mov dword ptr [r10+R_RESERVED0],0

pr_revision:

    inc qword ptr [rbx+A_REVISION]

    mov eax,1
    jmp pr_return

pr_full:

    mov eax,G1_FULL

pr_return:

    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

PutRecord ENDP

; ============================================================================
; F02/F03 - FACT ACQUISITION AND CORRECTION
;
; RCX = arena
; RDX = owner token
; R8  = fact
;
; EAX:
;   1 inserted/updated
;  -1 invalid
;  -2 capacity exhausted
; ============================================================================

G1PutFact PROC

    AUTH pf_bad

    test r8,r8
    jz pf_bad

    cmp dword ptr [r8+F_SUB],0
    je pf_bad

    cmp dword ptr [r8+F_REL],0
    je pf_bad

    cmp dword ptr [r8+F_OBJ],0
    je pf_bad

    cmp dword ptr [r8+F_SOURCE],0
    je pf_bad

    mov eax,[r8+F_SIGN]

    cmp eax,G1_POSITIVE
    je pf_score

    cmp eax,G1_NEGATIVE
    jne pf_bad

pf_score:

    mov eax,[r8+F_SCORE]

    test eax,eax
    jz pf_bad

    cmp eax,G1_MAX_SCORE
    ja pf_bad

    cmp qword ptr [rcx+A_REVISION],-1
    je pf_bad

    xor r9d,r9d

    jmp PutRecord

pf_bad:

    mov eax,G1_INVALID
    ret

G1PutFact ENDP

; ============================================================================
; F04 - RUNTIME RULE ACQUISITION
;
; P(x,y) AND Q(y,z) -> R(x,z)
;
; RCX = arena
; RDX = owner token
; R8  = rule
; ============================================================================

G1PutRule PROC

    AUTH rule_bad

    test r8,r8
    jz rule_bad

    cmp dword ptr [r8+R_LEFT],0
    je rule_bad

    cmp dword ptr [r8+R_RIGHT],0
    je rule_bad

    cmp dword ptr [r8+R_OUT],0
    je rule_bad

    cmp dword ptr [r8+R_SOURCE],0
    je rule_bad

    cmp dword ptr [r8+R_PENALTY],G1_MAX_SCORE-1
    ja rule_bad

    cmp qword ptr [rcx+A_REVISION],-1
    je rule_bad

    mov r9d,1

    jmp PutRecord

rule_bad:

    mov eax,G1_INVALID
    ret

G1PutRule ENDP

; ============================================================================
; INTERNAL RECORD REMOVAL
;
; RCX = record array
; RDX = record count pointer
; R8D = record index
;
; Compact by moving the final record into the removed position.
; Clear vacated memory.
; ============================================================================

DropRecord PROC

    mov r9d,[rdx]
    dec r9d

    mov eax,r9d
    shl rax,5

    lea r10,[rcx+rax]

    mov eax,r8d
    shl rax,5

    lea r11,[rcx+rax]

    movdqu xmm0,xmmword ptr [r10]
    movdqu xmm1,xmmword ptr [r10+16]

    movdqu xmmword ptr [r11],xmm0
    movdqu xmmword ptr [r11+16],xmm1

    pxor xmm0,xmm0

    movdqu xmmword ptr [r10],xmm0
    movdqu xmmword ptr [r10+16],xmm0

    mov [rdx],r9d

    ret

DropRecord ENDP

; ============================================================================
; F03 - EXACT FACT RETRACTION
;
; RCX = arena
; RDX = owner token
; R8  = fact identity
;
; Polarity and score are ignored for identity matching.
; ============================================================================

G1RetractFact PROC FRAME

    push rbx
    .pushreg rbx

    sub rsp,20h
    .allocstack 20h

    .endprolog

    AUTH rf_bad

    test r8,r8
    jz rf_bad

    cmp qword ptr [rcx+A_REVISION],-1
    je rf_bad

    mov rbx,rcx
    mov r9,r8

    xor r8d,r8d

rf_loop:

    cmp r8d,[rbx+A_FACT_COUNT]
    jae rf_missing

    mov eax,r8d
    shl rax,5

    lea r10,[rbx+rax+A_FACTS]

    mov eax,[r9+F_SUB]
    cmp [r10+F_SUB],eax
    jne rf_next

    mov eax,[r9+F_REL]
    cmp [r10+F_REL],eax
    jne rf_next

    mov eax,[r9+F_OBJ]
    cmp [r10+F_OBJ],eax
    jne rf_next

    mov eax,[r9+F_SOURCE]
    cmp [r10+F_SOURCE],eax
    jne rf_next

    lea rcx,[rbx+A_FACTS]
    lea rdx,[rbx+A_FACT_COUNT]

    call DropRecord

    inc qword ptr [rbx+A_REVISION]

    mov eax,1
    jmp rf_return

rf_next:

    inc r8d
    jmp rf_loop

rf_missing:

    xor eax,eax
    jmp rf_return

rf_bad:

    mov eax,G1_INVALID

rf_return:

    add rsp,20h

    pop rbx
    ret

G1RetractFact ENDP

; ============================================================================
; F10/F11 - SELECTIVE FORGETTING
;
; RCX = arena
; RDX = owner token
; R8D = mode
; R9D = match identifier
;
; Mode 0: entire context
; Mode 1: matching source
; Mode 2: matching symbol
;
; Both fact and rule records participate.
;
; Return = number of records removed, or -1.
; ============================================================================

G1Forget PROC FRAME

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

    sub rsp,30h
    .allocstack 30h

    .endprolog

    AUTH forget_bad

    cmp r8d,2
    ja forget_bad

    test r8d,r8d
    jz forget_valid

    test r9d,r9d
    jz forget_bad

forget_valid:

    cmp qword ptr [rcx+A_REVISION],-1
    je forget_bad

    mov rbx,rcx

    mov r12d,r8d
    mov r13d,r9d

    xor r14d,r14d
    xor r15d,r15d

forget_pass:

    test r15d,r15d
    jnz forget_rules

    lea rsi,[rbx+A_FACTS]
    lea rdi,[rbx+A_FACT_COUNT]

    jmp forget_begin

forget_rules:

    lea rsi,[rbx+A_RULES]
    lea rdi,[rbx+A_RULE_COUNT]

forget_begin:

    mov dword ptr [rsp+20h],0

forget_loop:

    mov r8d,[rsp+20h]

    cmp r8d,[rdi]
    jae forget_pass_done

    mov eax,r8d
    shl rax,5

    lea r10,[rsi+rax]

    test r12d,r12d
    jz forget_drop

    cmp r12d,1
    je forget_source

    cmp [r10],r13d
    je forget_drop

    cmp [r10+4],r13d
    je forget_drop

    cmp [r10+8],r13d
    je forget_drop

    jmp forget_next

forget_source:

    cmp [r10+20],r13d
    jne forget_next

forget_drop:

    mov rcx,rsi
    mov rdx,rdi

    call DropRecord

    inc r14d

    ; Same index now contains a different record.

    jmp forget_loop

forget_next:

    inc dword ptr [rsp+20h]

    jmp forget_loop

forget_pass_done:

    inc r15d

    cmp r15d,2
    jb forget_pass

    test r14d,r14d
    jz forget_result

    inc qword ptr [rbx+A_REVISION]

forget_result:

    mov eax,r14d

    jmp forget_return

forget_bad:

    mov eax,G1_INVALID

forget_return:

    add rsp,30h

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

G1Forget ENDP

; ============================================================================
; F12 - COUNTERFACTUAL KNOWLEDGE FORKING
;
; RCX = original arena
; RDX = owner token
; R8  = independent destination arena
; R9  = new unique epoch
;
; Destination must not overlap original.
; ============================================================================

G1Fork PROC FRAME

    push rsi
    .pushreg rsi

    push rdi
    .pushreg rdi

    .endprolog

    AUTH fork_bad

    test r8,r8
    jz fork_bad

    test r9,r9
    jz fork_bad

    cmp [rcx+A_EPOCH],r9
    je fork_bad

    mov rax,r8
    sub rax,rcx

    jnc fork_distance

    mov rax,rcx
    sub rax,r8

fork_distance:

    cmp rax,G1_ARENA_BYTES
    jb fork_bad

    mov r10,r8
    mov r11,r9

    mov rsi,rcx
    mov rdi,r8

    mov ecx,G1_ARENA_BYTES / 8

    cld
    rep movsq

    mov [r10+A_EPOCH],r11

    mov eax,1
    jmp fork_return

fork_bad:

    mov eax,G1_INVALID

fork_return:

    pop rdi
    pop rsi

    ret

G1Fork ENDP

; ============================================================================
; F07/F08 - BEST EVIDENCE LOOKUP
;
; RCX = workspace
; RDX = proposition, first 12 bytes
; R8  = remaining budget pointer, or NULL for ordinary query
;
; Return:
;   EAX  = best positive proof index
;   EDX  = best negative proof index
;   R10D = 1 if budget exhausted
;
; Proof indexes are one-based.
; Every searched node consumes one work unit when budgeted.
; ============================================================================

LookupBest PROC FRAME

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

    .endprolog

    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8

    xor r12d,r12d
    xor r13d,r13d

    xor r14d,r14d
    xor r15d,r15d

    xor r9d,r9d
    xor r10d,r10d

lb_loop:

    cmp r9d,[rbx+W_COUNT]
    jae lb_return

    test rdi,rdi
    jz lb_access

    cmp dword ptr [rdi],0
    je lb_exhausted

    dec dword ptr [rdi]

lb_access:

    mov eax,r9d
    shl rax,6

    lea r11,[rbx+rax+W_NODES]

    mov eax,[rsi]
    cmp [r11+F_SUB],eax
    jne lb_next

    mov eax,[rsi+4]
    cmp [r11+F_REL],eax
    jne lb_next

    mov eax,[rsi+8]
    cmp [r11+F_OBJ],eax
    jne lb_next

    cmp dword ptr [r11+F_SIGN],G1_POSITIVE
    je lb_positive

    cmp dword ptr [r11+F_SIGN],G1_NEGATIVE
    jne lb_next

    mov eax,[r11+F_SCORE]

    cmp eax,r15d
    jbe lb_next

    mov r15d,eax

    lea r13d,[r9+1]

    jmp lb_next

lb_positive:

    mov eax,[r11+F_SCORE]

    cmp eax,r14d
    jbe lb_next

    mov r14d,eax

    lea r12d,[r9+1]

lb_next:

    inc r9d
    jmp lb_loop

lb_exhausted:

    mov r10d,1

lb_return:

    mov eax,r12d
    mov edx,r13d

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

LookupBest ENDP

; ============================================================================
; F05/F06/F07/F08/F11/F13/F14
; COMPLETE BOUNDED INFERENCE
;
; RCX = authoritative arena
; RDX = owner token
; R8  = reasoning workspace
; R9D = computation budget
;
; Return:
;   0 fixed point
;   1 computation budget exhausted
;   2 proof capacity exhausted
;  -1 invalid
;
; Inference rebuilds the workspace from authoritative facts.
;
; All variable-length inference searches consume budget:
;   - assertion seeding
;   - contradiction scans
;   - rule scans
;   - left premise scans
;   - right premise scans
;   - duplicate/alternative proof searches
;
; Fixed-size initialization is not charged.
;
; A stronger derivation appends a new immutable proof.
; Existing proof rows are never overwritten during reasoning.
;
; Stack locals:
;   20h remaining budget
;   24h rule index
;   28h left index
;   2Ch right index
;   30h frozen row count
;   40h-7Fh candidate proof node
; ============================================================================

G1Infer PROC FRAME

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

    sub rsp,80h
    .allocstack 80h

    .endprolog

    AUTH inf_bad

    test r8,r8
    jz inf_bad

    mov rbx,rcx
    mov rsi,r8

    mov r14d,r9d

    mov [rsp+20h],r9d

; ----------------------------------------------------------------------------
; Clear every byte of the reasoning workspace.
; Prevent old proof content surviving a new inference operation.
; ----------------------------------------------------------------------------

    mov rdi,rsi

    xor eax,eax
    mov ecx,G1_WORK_BYTES / 8

    cld
    rep stosq

    mov [rsi+W_OWNER],rbx

    mov rax,[rbx+A_TOKEN]
    mov [rsi+W_TOKEN],rax

    mov rax,[rbx+A_EPOCH]
    mov [rsi+W_EPOCH],rax

    mov rax,[rbx+A_REVISION]
    mov [rsi+W_REVISION],rax

    mov eax,[rbx+A_SCOPE]
    mov [rsi+W_SCOPE],eax

; ----------------------------------------------------------------------------
; Seed asserted evidence.
; ----------------------------------------------------------------------------

    mov dword ptr [rsp+28h],0

inf_seed:

    mov eax,[rsp+28h]

    cmp eax,[rbx+A_FACT_COUNT]
    jae inf_seed_done

    CHARGE inf_budget

    shl rax,5

    lea r12,[rbx+rax+A_FACTS]

    mov eax,[rsi+W_COUNT]
    shl rax,6

    lea rdi,[rsi+rax+W_NODES]

    movdqu xmm0,xmmword ptr [r12]
    movdqu xmm1,xmmword ptr [r12+16]

    movdqu xmmword ptr [rdi],xmm0
    movdqu xmmword ptr [rdi+16],xmm1

    inc dword ptr [rsi+W_COUNT]
    inc dword ptr [rsi+W_BASE]

    inc dword ptr [rsp+28h]

    jmp inf_seed

inf_seed_done:

; ----------------------------------------------------------------------------
; Detect all explicitly contradicted asserted positive propositions.
; No derivation begins until this phase completes.
; ----------------------------------------------------------------------------

    mov dword ptr [rsp+28h],0

inf_mark:

    mov eax,[rsp+28h]

    cmp eax,[rsi+W_BASE]
    jae inf_round

    CHARGE inf_budget

    shl rax,6

    lea rdi,[rsi+rax+W_NODES]

    cmp dword ptr [rdi+F_SIGN],G1_POSITIVE
    jne inf_mark_next

    mov rcx,rsi
    mov rdx,rdi

    lea r8,[rsp+20h]

    call LookupBest

    test r10d,r10d
    jnz inf_budget

    mov [rdi+N_BLOCK],edx

inf_mark_next:

    inc dword ptr [rsp+28h]
    jmp inf_mark

; ----------------------------------------------------------------------------
; Freeze the current proof count for one inference round.
; ----------------------------------------------------------------------------

inf_round:

    mov eax,[rsi+W_COUNT]

    mov [rsp+30h],eax

    mov dword ptr [rsp+24h],0

inf_rule:

    mov eax,[rsp+24h]

    cmp eax,[rbx+A_RULE_COUNT]
    jae inf_round_done

    CHARGE inf_budget

    shl rax,5

    lea r13,[rbx+rax+A_RULES]

    mov dword ptr [rsp+28h],0

; ----------------------------------------------------------------------------
; Search first premise.
; ----------------------------------------------------------------------------

inf_left:

    mov eax,[rsp+28h]

    cmp eax,[rsp+30h]
    jae inf_rule_next

    CHARGE inf_budget

    shl rax,6

    lea rdi,[rsi+rax+W_NODES]

    cmp dword ptr [rdi+F_SIGN],G1_POSITIVE
    jne inf_left_next

    cmp dword ptr [rdi+N_BLOCK],0
    jne inf_left_next

    mov eax,[r13+R_LEFT]

    cmp [rdi+F_REL],eax
    jne inf_left_next

    mov dword ptr [rsp+2Ch],0

; ----------------------------------------------------------------------------
; Search second premise.
; ----------------------------------------------------------------------------

inf_right:

    mov eax,[rsp+2Ch]

    cmp eax,[rsp+30h]
    jae inf_left_next

    CHARGE inf_budget

    shl rax,6

    lea r12,[rsi+rax+W_NODES]

    cmp dword ptr [r12+F_SIGN],G1_POSITIVE
    jne inf_right_next

    cmp dword ptr [r12+N_BLOCK],0
    jne inf_right_next

    mov eax,[r13+R_RIGHT]

    cmp [r12+F_REL],eax
    jne inf_right_next

    mov eax,[rdi+F_OBJ]

    cmp [r12+F_SUB],eax
    jne inf_right_next

; ----------------------------------------------------------------------------
; Compute evidence strength.
; ----------------------------------------------------------------------------

    mov eax,[rdi+F_SCORE]
    mov ecx,[r12+F_SCORE]

    cmp eax,ecx
    cmova eax,ecx

    mov ecx,[r13+R_PENALTY]

    cmp eax,ecx
    jbe inf_right_next

    sub eax,ecx

; ----------------------------------------------------------------------------
; Construct candidate proof.
; ----------------------------------------------------------------------------

    pxor xmm0,xmm0

    movdqu xmmword ptr [rsp+40h],xmm0
    movdqu xmmword ptr [rsp+50h],xmm0
    movdqu xmmword ptr [rsp+60h],xmm0
    movdqu xmmword ptr [rsp+70h],xmm0

    mov [rsp+40h+F_SCORE],eax

    mov eax,[rdi+F_SUB]
    mov [rsp+40h+F_SUB],eax

    mov eax,[r13+R_OUT]
    mov [rsp+40h+F_REL],eax

    mov eax,[r12+F_OBJ]
    mov [rsp+40h+F_OBJ],eax

    mov dword ptr [rsp+40h+F_SIGN],G1_POSITIVE

    mov eax,[r13+R_SOURCE]
    mov [rsp+40h+F_SOURCE],eax

    mov eax,[rsp+28h]
    inc eax

    mov [rsp+40h+N_PARENT_A],eax

    mov eax,[rsp+2Ch]
    inc eax

    mov [rsp+40h+N_PARENT_B],eax

    mov eax,[rsp+24h]
    inc eax

    mov [rsp+40h+N_RULE],eax

    mov eax,[rdi+N_DEPTH]
    mov ecx,[r12+N_DEPTH]

    cmp eax,ecx
    cmovb eax,ecx

    inc eax

    mov [rsp+40h+N_DEPTH],eax

    mov dword ptr [rsp+40h+N_KIND],N_DERIVED

; ----------------------------------------------------------------------------
; Alternative proof selection.
;
; A candidate is retained only if:
;   no positive proof exists, or
;   the candidate is stronger than the current best positive proof.
;
; Older proofs remain immutable because later proofs may reference them.
; ----------------------------------------------------------------------------

    mov rcx,rsi

    lea rdx,[rsp+40h]
    lea r8,[rsp+20h]

    call LookupBest

    test r10d,r10d
    jnz inf_budget

    mov [rsp+40h+N_BLOCK],edx

    test eax,eax
    jz inf_append

    dec eax
    shl rax,6

    lea r11,[rsi+rax+W_NODES]

    mov eax,[rsp+40h+F_SCORE]

    cmp eax,[r11+F_SCORE]
    jbe inf_right_next

; ----------------------------------------------------------------------------
; Publish immutable derived proof.
; ----------------------------------------------------------------------------

inf_append:

    mov eax,[rsi+W_COUNT]

    cmp eax,G1_MAX_NODES
    jae inf_capacity

    shl rax,6

    lea r11,[rsi+rax+W_NODES]

    movdqu xmm0,xmmword ptr [rsp+40h]
    movdqu xmm1,xmmword ptr [rsp+50h]
    movdqu xmm2,xmmword ptr [rsp+60h]
    movdqu xmm3,xmmword ptr [rsp+70h]

    movdqu xmmword ptr [r11],xmm0
    movdqu xmmword ptr [r11+16],xmm1
    movdqu xmmword ptr [r11+32],xmm2
    movdqu xmmword ptr [r11+48],xmm3

    inc dword ptr [rsi+W_COUNT]

inf_right_next:

    inc dword ptr [rsp+2Ch]
    jmp inf_right

inf_left_next:

    inc dword ptr [rsp+28h]
    jmp inf_left

inf_rule_next:

    inc dword ptr [rsp+24h]
    jmp inf_rule

; ----------------------------------------------------------------------------
; No new proof means the supported inference system reached a fixed point.
; ----------------------------------------------------------------------------

inf_round_done:

    mov eax,[rsp+30h]

    cmp eax,[rsi+W_COUNT]
    jne inf_round

    mov eax,G1_COMPLETE
    jmp inf_publish

inf_budget:

    mov eax,G1_BUDGET
    jmp inf_publish

inf_capacity:

    mov eax,G1_CAPACITY

inf_publish:

    mov [rsi+W_STATUS],eax

    mov ecx,r14d

    sub ecx,[rsp+20h]

    mov [rsi+W_USED],ecx

    mov dword ptr [rsi+W_MAGIC],G1_WMAGIC

    jmp inf_return

inf_bad:

    mov eax,G1_INVALID

inf_return:

    add rsp,80h

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

G1Infer ENDP

; ============================================================================
; F06/F07/F09 - KNOWLEDGE QUERY
;
; RCX = arena
; RDX = owner token
; R8  = workspace
; R9  = 36-byte input/output query
;
; Returns:
;   0 unknown
;   1 supported
;   2 refuted
;   3 contradicted
;  -1 invalid/stale
;
; Incomplete workspaces may contain partial evidence.
; Caller must inspect Q_COMPLETE.
; ============================================================================

G1Query PROC FRAME

    push rbx
    .pushreg rbx

    push rsi
    .pushreg rsi

    push rdi
    .pushreg rdi

    sub rsp,20h
    .allocstack 20h

    .endprolog

    AUTH query_bad
    VALID_WORK query_bad

    test r9,r9
    jz query_bad

    cmp dword ptr [r9+Q_SUB],0
    je query_bad

    cmp dword ptr [r9+Q_REL],0
    je query_bad

    cmp dword ptr [r9+Q_OBJ],0
    je query_bad

    mov rsi,r8
    mov rdi,r9

    mov rcx,rsi
    mov rdx,rdi

    xor r8d,r8d

    call LookupBest

    mov [rdi+Q_POS_INDEX],eax
    mov [rdi+Q_NEG_INDEX],edx

    mov dword ptr [rdi+Q_POS_SCORE],0
    mov dword ptr [rdi+Q_NEG_SCORE],0

    xor ebx,ebx

    test eax,eax
    jz query_negative

    or ebx,G1_SUPPORTED

    dec eax
    shl rax,6

    mov eax,[rsi+rax+W_NODES+F_SCORE]

    mov [rdi+Q_POS_SCORE],eax

query_negative:

    mov eax,[rdi+Q_NEG_INDEX]

    test eax,eax
    jz query_complete

    or ebx,G1_REFUTED

    dec eax
    shl rax,6

    mov eax,[rsi+rax+W_NODES+F_SCORE]

    mov [rdi+Q_NEG_SCORE],eax

query_complete:

    xor eax,eax

    cmp dword ptr [rsi+W_STATUS],G1_COMPLETE
    sete al

    mov [rdi+Q_COMPLETE],eax

    mov [rdi+Q_STATUS],ebx

    mov eax,ebx

    jmp query_return

query_bad:

    mov eax,G1_INVALID

query_return:

    add rsp,20h

    pop rdi
    pop rsi
    pop rbx

    ret

G1Query ENDP

; ============================================================================
; F09 - ASSOCIATIVE ENUMERATION
;
; RCX = arena
; RDX = owner token
; R8  = workspace
; R9  = 16-byte filter:
;       subject, relation, object, previous proof index
;
; Zero filter fields mean wildcard.
;
; Return:
;   positive proof index
;   zero end
;   -1 invalid/stale
;
; Includes asserted, derived, disputed and negative rows.
; ============================================================================

G1Next PROC

    AUTH next_bad
    VALID_WORK next_bad

    test r9,r9
    jz next_bad

    mov r10d,[r9+12]

    cmp r10d,[r8+W_COUNT]
    ja next_bad

next_loop:

    cmp r10d,[r8+W_COUNT]
    jae next_end

    mov eax,r10d
    shl rax,6

    lea r11,[r8+rax+W_NODES]

    mov eax,[r9]

    test eax,eax
    jz next_rel

    cmp [r11+F_SUB],eax
    jne next_advance

next_rel:

    mov eax,[r9+4]

    test eax,eax
    jz next_obj

    cmp [r11+F_REL],eax
    jne next_advance

next_obj:

    mov eax,[r9+8]

    test eax,eax
    jz next_found

    cmp [r11+F_OBJ],eax
    jne next_advance

next_found:

    lea eax,[r10+1]

    ret

next_advance:

    inc r10d
    jmp next_loop

next_end:

    xor eax,eax
    ret

next_bad:

    mov eax,G1_INVALID
    ret

G1Next ENDP

; ============================================================================
; F08 - PROOF EXTRACTION
;
; RCX = arena
; RDX = owner token
; R8  = workspace
; R9  = 72-byte input/output record
;
; Input:
;   DWORD [R9] = one-based proof index
;
; Output:
;   64-byte proof copied to [R9+8]
;
; Every derived proof refers to existing earlier premise indexes.
; ============================================================================

G1Proof PROC

    AUTH proof_bad
    VALID_WORK proof_bad

    test r9,r9
    jz proof_bad

    mov eax,[r9]

    test eax,eax
    jz proof_bad

    cmp eax,[r8+W_COUNT]
    ja proof_bad

    dec eax
    shl rax,6

    lea r10,[r8+rax+W_NODES]

    movdqu xmm0,xmmword ptr [r10]
    movdqu xmm1,xmmword ptr [r10+16]
    movdqu xmm2,xmmword ptr [r10+32]
    movdqu xmm3,xmmword ptr [r10+48]

    movdqu xmmword ptr [r9+8],xmm0
    movdqu xmmword ptr [r9+24],xmm1
    movdqu xmmword ptr [r9+40],xmm2
    movdqu xmmword ptr [r9+56],xmm3

    mov eax,1
    ret

proof_bad:

    mov eax,G1_INVALID
    ret

G1Proof ENDP

; ============================================================================
; F13/F14 - RESOURCE AND REVISION REPORTING
;
; RCX = arena
; RDX = owner token
; R8  = 32-byte statistics buffer
; ============================================================================

G1Stats PROC

    AUTH stats_bad

    test r8,r8
    jz stats_bad

    mov eax,[rcx+A_FACT_COUNT]
    mov [r8+S_FACTS],eax

    mov eax,[rcx+A_RULE_COUNT]
    mov [r8+S_RULES],eax

    mov eax,[rcx+A_SCOPE]
    mov [r8+S_SCOPE],eax

    mov dword ptr [r8+S_RESERVED],0

    mov rax,[rcx+A_EPOCH]
    mov [r8+S_EPOCH],rax

    mov rax,[rcx+A_REVISION]
    mov [r8+S_REVISION],rax

    mov eax,1
    ret

stats_bad:

    mov eax,G1_INVALID
    ret

G1Stats ENDP

; ============================================================================
; F10 - PHYSICAL WORKSPACE CLEARING
;
; RCX = caller-owned workspace
;
; Clears every byte, including old proof content.
; Does not erase other workspaces or external persistent copies.
; ============================================================================

G1ClearWork PROC FRAME

    push rdi
    .pushreg rdi

    .endprolog

    test rcx,rcx
    jz clear_bad

    mov rdi,rcx

    xor eax,eax
    mov ecx,G1_WORK_BYTES / 8

    cld
    rep stosq

    mov eax,1

    pop rdi
    ret

clear_bad:

    mov eax,G1_INVALID

    pop rdi
    ret

G1ClearWork ENDP

; ============================================================================
; F15 - NATIVE SELF-TEST FIXTURES
;
; Fixtures are used exclusively by G1SelfTest.
; They are never automatically inserted into production knowledge.
; ============================================================================

.const

ALIGN 16

TestA LABEL DWORD

    dd 10,100,20
    dd G1_POSITIVE
    dd 900
    dd 41
    dd 0,0

TestBWeak LABEL DWORD

    dd 20,101,30
    dd G1_POSITIVE
    dd 500
    dd 42
    dd 0,0

TestBStrong LABEL DWORD

    dd 20,101,30
    dd G1_POSITIVE
    dd 800
    dd 43
    dd 0,0

TestC LABEL DWORD

    dd 30,103,40
    dd G1_POSITIVE
    dd 850
    dd 45
    dd 0,0

TestNegative LABEL DWORD

    dd 20,101,30
    dd G1_NEGATIVE
    dd 950
    dd 44
    dd 0,0

TestCorrection LABEL DWORD

    dd 20,101,30
    dd G1_NEGATIVE
    dd 800
    dd 43
    dd 0,0

TestRule1 LABEL DWORD

    dd 100,101,102
    dd 50
    dd 0
    dd 900
    dd 0,0

TestRule2 LABEL DWORD

    dd 102,103,104
    dd 25
    dd 0
    dd 901
    dd 0,0

; ============================================================================
; SELF-TEST MACROS
; ============================================================================

TFACT MACRO arena,fixture

    mov rcx,arena
    mov rdx,r13

    lea r8,fixture

    call G1PutFact

    cmp eax,1
    jne test_failed

ENDM

TRULE MACRO arena,fixture

    mov rcx,arena
    mov rdx,r13

    lea r8,fixture

    call G1PutRule

    cmp eax,1
    jne test_failed

ENDM

TINFER MACRO arena,budget

    mov rcx,arena
    mov rdx,r13

    mov r8,rsi
    mov r9d,budget

    call G1Infer

ENDM

TQUERY MACRO arena,subject,relation,object

    mov dword ptr [rsp+40h+Q_SUB],subject
    mov dword ptr [rsp+40h+Q_REL],relation
    mov dword ptr [rsp+40h+Q_OBJ],object

    mov rcx,arena
    mov rdx,r13

    mov r8,rsi

    lea r9,[rsp+40h]

    call G1Query

ENDM

TEXPECT MACRO expected

    cmp eax,expected
    jne test_failed

ENDM

.code

; ============================================================================
; G1SelfTest
;
; RCX = test arena, 6208 bytes
; RDX = test workspace, 65600 bytes
; R8  = test fork arena, 6208 bytes
;
; Destructively uses all three test regions.
;
; Return:
;   0     all executed checks passed
;   1-15  failed stage
;
; Stack:
;   00h-3Fh outgoing call space
;   40h-63h query
;   80h-C7h proof
; ============================================================================

G1SelfTest PROC FRAME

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

    sub rsp,0D0h
    .allocstack 0D0h

    .endprolog

    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8

    mov r13,12345678h

; ----------------------------------------------------------------------------
; STAGE 01 - Initialization
; ----------------------------------------------------------------------------

    mov r12d,1

    test rbx,rbx
    jz test_failed

    test rsi,rsi
    jz test_failed

    test rdi,rdi
    jz test_failed

    mov rcx,rbx
    mov rdx,r13

    mov r8d,1
    mov r9d,100

    call G1Init

    TEXPECT 1

; ----------------------------------------------------------------------------
; STAGE 02 - Ownership rejection
; ----------------------------------------------------------------------------

    mov r12d,2

    mov rcx,rbx
    mov edx,999

    lea r8,TestA

    call G1PutFact

    TEXPECT G1_INVALID

    cmp dword ptr [rbx+A_FACT_COUNT],0
    jne test_failed

; ----------------------------------------------------------------------------
; STAGE 03 - Incremental acquisition
; ----------------------------------------------------------------------------

    mov r12d,3

    TFACT rbx,TestA
    TFACT rbx,TestBWeak
    TFACT rbx,TestBStrong
    TFACT rbx,TestC

    TRULE rbx,TestRule1
    TRULE rbx,TestRule2

    cmp dword ptr [rbx+A_FACT_COUNT],4
    jne test_failed

    cmp dword ptr [rbx+A_RULE_COUNT],2
    jne test_failed

; ----------------------------------------------------------------------------
; STAGE 04 - Bounded inference
; ----------------------------------------------------------------------------

    mov r12d,4

    TINFER rbx,0

    TEXPECT G1_BUDGET

    TQUERY rbx,10,102,30

    TEXPECT G1_UNKNOWN

    cmp dword ptr [rsp+40h+Q_COMPLETE],0
    jne test_failed

; ----------------------------------------------------------------------------
; STAGE 05 - Alternative stronger proofs
; ----------------------------------------------------------------------------

    mov r12d,5

    TINFER rbx,1000000

    TEXPECT G1_COMPLETE

    TQUERY rbx,10,102,30

    TEXPECT G1_SUPPORTED

    cmp dword ptr [rsp+40h+Q_POS_SCORE],750
    jne test_failed

    cmp dword ptr [rsp+40h+Q_COMPLETE],1
    jne test_failed

; ----------------------------------------------------------------------------
; STAGE 06 - Multi-hop reasoning
; ----------------------------------------------------------------------------

    mov r12d,6

    TQUERY rbx,10,104,40

    TEXPECT G1_SUPPORTED

    cmp dword ptr [rsp+40h+Q_POS_SCORE],725
    jne test_failed

; ----------------------------------------------------------------------------
; STAGE 07 - Immutable proof extraction
; ----------------------------------------------------------------------------

    mov r12d,7

    mov eax,[rsp+40h+Q_POS_INDEX]

    mov [rsp+80h],eax

    mov rcx,rbx
    mov rdx,r13

    mov r8,rsi

    lea r9,[rsp+80h]

    call G1Proof

    TEXPECT 1

    cmp dword ptr [rsp+88h+N_KIND],N_DERIVED
    jne test_failed

    cmp dword ptr [rsp+88h+N_DEPTH],2
    jne test_failed

    cmp dword ptr [rsp+88h+N_PARENT_A],0
    je test_failed

    cmp dword ptr [rsp+88h+N_PARENT_B],0
    je test_failed

    cmp dword ptr [rsp+88h+F_SOURCE],901
    jne test_failed

; ----------------------------------------------------------------------------
; STAGE 08 - Counterfactual knowledge fork
; ----------------------------------------------------------------------------

    mov r12d,8

    mov rcx,rbx
    mov rdx,r13

    mov r8,rdi
    mov r9d,101

    call G1Fork

    TEXPECT 1

    TFACT rdi,TestNegative

    cmp dword ptr [rbx+A_FACT_COUNT],4
    jne test_failed

    cmp dword ptr [rdi+A_FACT_COUNT],5
    jne test_failed

; ----------------------------------------------------------------------------
; STAGE 09 - Contradiction awareness
; ----------------------------------------------------------------------------

    mov r12d,9

    TINFER rdi,1000000

    TEXPECT G1_COMPLETE

    TQUERY rdi,20,101,30

    TEXPECT G1_CONTRADICTED

    cmp dword ptr [rsp+40h+Q_POS_SCORE],800
    jne test_failed

    cmp dword ptr [rsp+40h+Q_NEG_SCORE],950
    jne test_failed

; ----------------------------------------------------------------------------
; STAGE 10 - Contradiction containment
; ----------------------------------------------------------------------------

    mov r12d,10

    TQUERY rdi,10,102,30

    TEXPECT G1_UNKNOWN

    TQUERY rdi,10,104,40

    TEXPECT G1_UNKNOWN

; ----------------------------------------------------------------------------
; STAGE 11 - Selective forgetting and inference recovery
; ----------------------------------------------------------------------------

    mov r12d,11

    mov rcx,rdi
    mov rdx,r13

    mov r8d,1
    mov r9d,44

    call G1Forget

    TEXPECT 1

    TINFER rdi,1000000

    TEXPECT G1_COMPLETE

    TQUERY rdi,10,104,40

    TEXPECT G1_SUPPORTED

; ----------------------------------------------------------------------------
; STAGE 12 - Workspace ownership and epoch isolation
; ----------------------------------------------------------------------------

    mov r12d,12

    TQUERY rbx,10,104,40

    TEXPECT G1_INVALID

    TINFER rbx,1000000

    TEXPECT G1_COMPLETE

    TQUERY rbx,10,104,40

    TEXPECT G1_SUPPORTED

; ----------------------------------------------------------------------------
; STAGE 13 - Knowledge correction and stale proof rejection
; ----------------------------------------------------------------------------

    mov r12d,13

    TFACT rbx,TestCorrection

    TQUERY rbx,10,104,40

    TEXPECT G1_INVALID

    TINFER rbx,1000000

    TEXPECT G1_COMPLETE

    TQUERY rbx,20,101,30

    TEXPECT G1_CONTRADICTED

    TQUERY rbx,10,104,40

    TEXPECT G1_UNKNOWN

; ----------------------------------------------------------------------------
; STAGE 14 - Retraction and associative enumeration
; ----------------------------------------------------------------------------

    mov r12d,14

    mov rcx,rbx
    mov rdx,r13

    lea r8,TestCorrection

    call G1RetractFact

    TEXPECT 1

    TINFER rbx,1000000

    TEXPECT G1_COMPLETE

    TQUERY rbx,10,104,40

    TEXPECT G1_SUPPORTED

    cmp dword ptr [rsp+40h+Q_POS_SCORE],425
    jne test_failed

    mov dword ptr [rsp+40h],10
    mov dword ptr [rsp+44h],0
    mov dword ptr [rsp+48h],0
    mov dword ptr [rsp+4Ch],0

    mov rcx,rbx
    mov rdx,r13

    mov r8,rsi

    lea r9,[rsp+40h]

    call G1Next

    test eax,eax
    jle test_failed

; ----------------------------------------------------------------------------
; STAGE 15 - Whole-context forgetting and workspace erasure
; ----------------------------------------------------------------------------

    mov r12d,15

    mov rcx,rbx
    mov rdx,r13

    xor r8d,r8d
    xor r9d,r9d

    call G1Forget

    TEXPECT 5

    cmp dword ptr [rbx+A_FACT_COUNT],0
    jne test_failed

    cmp dword ptr [rbx+A_RULE_COUNT],0
    jne test_failed

    mov rcx,rsi

    call G1ClearWork

    TEXPECT 1

    xor ecx,ecx

test_zero_scan:

    cmp ecx,G1_WORK_BYTES
    jae test_success

    cmp byte ptr [rsi+rcx],0
    jne test_failed

    inc ecx

    jmp test_zero_scan

test_success:

    xor eax,eax

    jmp test_return

test_failed:

    mov eax,r12d

test_return:

    add rsp,0D0h

    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

G1SelfTest ENDP

END