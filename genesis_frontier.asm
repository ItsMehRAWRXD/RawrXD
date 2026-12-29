; ============================================================================
; GENESIS FRONTIER 02
; Adaptive Symbolic Cognition Engine
;
; Architecture:      x64 MASM
; ABI:               Microsoft Windows x64
; External imports:  NONE
; CRT:               NONE
; Transformers:      NONE
; External models:   NONE
; Dynamic allocation:NONE
;
; All memory is supplied by the caller.
;
; Knowledge:
;   Subject -- Predicate --> Object
;
; Evidence:
;   Scope, proposition, polarity, strength, source
;
; Inference:
;   A -- P --> B
;   B -- Q --> C
;   Rule(P,Q,R)
;   Therefore A -- R --> C
;
; Safety and correctness:
;   Explicit negative evidence never becomes a positive premise.
;   Contradicted positive premises cannot propagate conclusions.
;   Derived facts never silently become asserted knowledge.
;   Every derived conclusion retains its supporting premises.
;   Mutation invalidates existing reasoning views.
;   Counterfactual reasoning uses independent arena copies.
;
; Caller contract:
;   Supply valid writable, nonoverlapping memory regions.
;   Serialize operations on each arena and workspace.
;   Symbol IDs and source IDs are nonzero caller-defined identifiers.
;   Do not reinitialize an arena while retaining its old workspaces.
;
; This module performs no filesystem, network or process operations.
; ============================================================================

OPTION CASEMAP:NONE

; ============================================================================
; PUBLIC API
; ============================================================================

PUBLIC GxInit
PUBLIC GxPutFact
PUBLIC GxPutRule
PUBLIC GxRetractFact

PUBLIC GxForgetScope
PUBLIC GxForgetSource
PUBLIC GxForgetSymbol

PUBLIC GxFork
PUBLIC GxInfer
PUBLIC GxQuery
PUBLIC GxNext
PUBLIC GxProofRow

PUBLIC GxRevision
PUBLIC GxStats
PUBLIC GxSelfTest

; ============================================================================
; CONSTANTS
; ============================================================================

GX_AMAGIC       EQU 047584131h
GX_WMAGIC       EQU 047585731h

GX_MAX_FACTS    EQU 256
GX_MAX_RULES    EQU 64
GX_MAX_ROWS     EQU 512

GX_MAX_SCORE    EQU 1000

GX_POSITIVE     EQU 1
GX_NEGATIVE     EQU 2

GX_UNKNOWN      EQU 0
GX_SUPPORTED    EQU 1
GX_REFUTED      EQU 2
GX_CONTRADICTED EQU 3

GX_COMPLETE     EQU 0
GX_BUDGET       EQU 1
GX_CAPACITY     EQU 2

GX_INVALID      EQU -1
GX_FULL         EQU -2

; ============================================================================
; ARENA ABI
; ============================================================================

A_MAGIC         EQU 0
A_NFACT         EQU 4
A_NRULE         EQU 8
A_REV           EQU 16

A_HEADER        EQU 64

F_SIZE          EQU 32

F_SCOPE         EQU 0
F_SUB           EQU 4
F_REL           EQU 8
F_OBJ           EQU 12
F_SIGN          EQU 16
F_SCORE         EQU 20
F_SOURCE        EQU 24
F_RESERVED      EQU 28

A_FACTS         EQU A_HEADER

R_SIZE          EQU 32

R_SCOPE         EQU 0
R_LEFT          EQU 4
R_RIGHT         EQU 8
R_OUT           EQU 12
R_PENALTY       EQU 16
R_SOURCE        EQU 20
R_RESERVED0     EQU 24
R_RESERVED1     EQU 28

A_RULES         EQU A_FACTS + GX_MAX_FACTS * F_SIZE

GX_ARENA_BYTES  EQU A_RULES + GX_MAX_RULES * R_SIZE

; ============================================================================
; REASONING WORKSPACE ABI
; ============================================================================

W_MAGIC         EQU 0
W_COUNT         EQU 4
W_STATUS        EQU 8
W_SCOPE         EQU 12
W_REV           EQU 16
W_OWNER         EQU 24
W_STEPS         EQU 32
W_BASE          EQU 36

W_HEADER        EQU 64
W_ROWS          EQU W_HEADER

WR_SIZE         EQU 64

; First 32 bytes share the asserted fact layout.

WR_PARENT_A     EQU 32
WR_PARENT_B     EQU 36
WR_KIND         EQU 40
WR_DEPTH        EQU 44
WR_BLOCKED      EQU 48

WR_ASSERTED     EQU 0
WR_DERIVED      EQU 1

GX_WORK_BYTES   EQU W_HEADER + GX_MAX_ROWS * WR_SIZE

; ============================================================================
; QUERY ABI
; ============================================================================

K_SUB           EQU 0
K_REL           EQU 4
K_OBJ           EQU 8

K_SIZE          EQU 12

Q_POS_INDEX     EQU 0
Q_NEG_INDEX     EQU 4
Q_POS_SCORE     EQU 8
Q_NEG_SCORE     EQU 12
Q_STATUS        EQU 16
Q_COMPLETE      EQU 20

Q_SIZE          EQU 24

; ============================================================================
; STATISTICS ABI
; ============================================================================

S_FACTS         EQU 0
S_RULES         EQU 4
S_REV           EQU 8

S_SIZE          EQU 16

; ============================================================================
; VALIDATION MACROS
; ============================================================================

CHECK_A MACRO failure

    test rcx,rcx
    jz failure

    cmp dword ptr [rcx+A_MAGIC],GX_AMAGIC
    jne failure

    cmp dword ptr [rcx+A_NFACT],GX_MAX_FACTS
    ja failure

    cmp dword ptr [rcx+A_NRULE],GX_MAX_RULES
    ja failure

ENDM

CHECK_W MACRO failure

    test rdx,rdx
    jz failure

    cmp dword ptr [rdx+W_MAGIC],GX_WMAGIC
    jne failure

    cmp qword ptr [rdx+W_OWNER],rcx
    jne failure

    mov rax,[rcx+A_REV]

    cmp qword ptr [rdx+W_REV],rax
    jne failure

    cmp dword ptr [rdx+W_COUNT],GX_MAX_ROWS
    ja failure

    cmp dword ptr [rdx+W_STATUS],GX_CAPACITY
    ja failure

ENDM

; ============================================================================
; REMOVE RECORD MACRO
;
; RCX = arena
; R8D = zero-based record index
;
; Replaces removed record with final record.
; Vacated storage is zeroed.
; ============================================================================

DROP_RECORD MACRO countOffset,baseOffset

    mov r10d,[rcx+countOffset]
    dec r10d

    mov r9d,r10d
    shl r9,5

    lea r9,[rcx+r9+baseOffset]

    mov eax,r8d
    shl rax,5

    lea r11,[rcx+rax+baseOffset]

    movdqu xmm0,xmmword ptr [r9]
    movdqu xmm1,xmmword ptr [r9+16]

    movdqu xmmword ptr [r11],xmm0
    movdqu xmmword ptr [r11+16],xmm1

    pxor xmm0,xmm0

    movdqu xmmword ptr [r9],xmm0
    movdqu xmmword ptr [r9+16],xmm0

    mov [rcx+countOffset],r10d

ENDM

; ============================================================================
; CODE
; ============================================================================

.code

; ============================================================================
; F01 — INITIALIZATION AND CONTEXT ISOLATION
;
; GxInit
;
; RCX = arena of GX_ARENA_BYTES
;
; Return:
;   EAX = 1 success
;   EAX = -1 invalid
; ============================================================================

GxInit PROC FRAME

    push rdi
    .pushreg rdi
    .endprolog

    test rcx,rcx
    jz gi_init_bad

    mov rdx,rcx
    mov rdi,rcx

    xor eax,eax
    mov ecx,GX_ARENA_BYTES / 8

    cld
    rep stosq

    mov dword ptr [rdx+A_MAGIC],GX_AMAGIC
    mov qword ptr [rdx+A_REV],1

    mov eax,1

    pop rdi
    ret

gi_init_bad:

    mov eax,GX_INVALID

    pop rdi
    ret

GxInit ENDP

; ============================================================================
; F02 / F03 — KNOWLEDGE ACQUISITION AND CORRECTION
;
; GxPutFact
;
; RCX = arena
; RDX = 32-byte fact
;
; Identity:
;   Scope + Subject + Relation + Object + Source
;
; An existing assertion from the same source is updated.
; Different sources retain independent assertions.
;
; Return:
;   1  inserted or updated
;  -1  invalid
;  -2  capacity exhausted
; ============================================================================

GxPutFact PROC

    CHECK_A gpf_bad

    test rdx,rdx
    jz gpf_bad

    cmp dword ptr [rdx+F_SCOPE],0
    je gpf_bad

    cmp dword ptr [rdx+F_SUB],0
    je gpf_bad

    cmp dword ptr [rdx+F_REL],0
    je gpf_bad

    cmp dword ptr [rdx+F_OBJ],0
    je gpf_bad

    cmp dword ptr [rdx+F_SOURCE],0
    je gpf_bad

    mov eax,[rdx+F_SIGN]

    cmp eax,GX_POSITIVE
    je gpf_score

    cmp eax,GX_NEGATIVE
    jne gpf_bad

gpf_score:

    mov eax,[rdx+F_SCORE]

    test eax,eax
    jz gpf_bad

    cmp eax,GX_MAX_SCORE
    ja gpf_bad

    cmp qword ptr [rcx+A_REV],-1
    je gpf_bad

    xor r8d,r8d

gpf_search:

    cmp r8d,[rcx+A_NFACT]
    jae gpf_insert

    mov eax,r8d
    shl rax,5

    lea r9,[rcx+rax+A_FACTS]

    mov eax,[rdx+F_SCOPE]
    cmp [r9+F_SCOPE],eax
    jne gpf_next

    mov eax,[rdx+F_SUB]
    cmp [r9+F_SUB],eax
    jne gpf_next

    mov eax,[rdx+F_REL]
    cmp [r9+F_REL],eax
    jne gpf_next

    mov eax,[rdx+F_OBJ]
    cmp [r9+F_OBJ],eax
    jne gpf_next

    mov eax,[rdx+F_SOURCE]
    cmp [r9+F_SOURCE],eax
    jne gpf_next

    jmp gpf_write

gpf_next:

    inc r8d
    jmp gpf_search

gpf_insert:

    cmp r8d,GX_MAX_FACTS
    jae gpf_full

    mov eax,r8d
    shl rax,5

    lea r9,[rcx+rax+A_FACTS]

    inc dword ptr [rcx+A_NFACT]

gpf_write:

    movdqu xmm0,xmmword ptr [rdx]
    movdqu xmm1,xmmword ptr [rdx+16]

    movdqu xmmword ptr [r9],xmm0
    movdqu xmmword ptr [r9+16],xmm1

    mov dword ptr [r9+F_RESERVED],0

    inc qword ptr [rcx+A_REV]

    mov eax,1
    ret

gpf_bad:

    mov eax,GX_INVALID
    ret

gpf_full:

    mov eax,GX_FULL
    ret

GxPutFact ENDP

; ============================================================================
; F04 — RUNTIME REASONING RULE ACQUISITION
;
; GxPutRule
;
; RCX = arena
; RDX = 32-byte rule
;
; Rule:
;   P(x,y) AND Q(y,z) -> R(x,z)
;
; Rule identities include their source.
; Penalty is subtracted from the weaker premise.
;
; Return:
;   1  inserted or updated
;  -1  invalid
;  -2  capacity exhausted
; ============================================================================

GxPutRule PROC

    CHECK_A gpr_bad

    test rdx,rdx
    jz gpr_bad

    cmp dword ptr [rdx+R_SCOPE],0
    je gpr_bad

    cmp dword ptr [rdx+R_LEFT],0
    je gpr_bad

    cmp dword ptr [rdx+R_RIGHT],0
    je gpr_bad

    cmp dword ptr [rdx+R_OUT],0
    je gpr_bad

    cmp dword ptr [rdx+R_SOURCE],0
    je gpr_bad

    cmp dword ptr [rdx+R_PENALTY],GX_MAX_SCORE-1
    ja gpr_bad

    cmp qword ptr [rcx+A_REV],-1
    je gpr_bad

    xor r8d,r8d

gpr_search:

    cmp r8d,[rcx+A_NRULE]
    jae gpr_insert

    mov eax,r8d
    shl rax,5

    lea r9,[rcx+rax+A_RULES]

    mov eax,[rdx+R_SCOPE]
    cmp [r9+R_SCOPE],eax
    jne gpr_next

    mov eax,[rdx+R_LEFT]
    cmp [r9+R_LEFT],eax
    jne gpr_next

    mov eax,[rdx+R_RIGHT]
    cmp [r9+R_RIGHT],eax
    jne gpr_next

    mov eax,[rdx+R_OUT]
    cmp [r9+R_OUT],eax
    jne gpr_next

    mov eax,[rdx+R_SOURCE]
    cmp [r9+R_SOURCE],eax
    jne gpr_next

    jmp gpr_write

gpr_next:

    inc r8d
    jmp gpr_search

gpr_insert:

    cmp r8d,GX_MAX_RULES
    jae gpr_full

    mov eax,r8d
    shl rax,5

    lea r9,[rcx+rax+A_RULES]

    inc dword ptr [rcx+A_NRULE]

gpr_write:

    movdqu xmm0,xmmword ptr [rdx]
    movdqu xmm1,xmmword ptr [rdx+16]

    movdqu xmmword ptr [r9],xmm0
    movdqu xmmword ptr [r9+16],xmm1

    mov dword ptr [r9+R_RESERVED0],0
    mov dword ptr [r9+R_RESERVED1],0

    inc qword ptr [rcx+A_REV]

    mov eax,1
    ret

gpr_bad:

    mov eax,GX_INVALID
    ret

gpr_full:

    mov eax,GX_FULL
    ret

GxPutRule ENDP

; ============================================================================
; F03 — SOURCE-SPECIFIC RETRACTION
;
; RCX = arena
; RDX = fact identity
;
; Polarity and score are not identity fields.
;
; Return:
;   1  removed
;   0  not found
;  -1  invalid
; ============================================================================

GxRetractFact PROC

    CHECK_A grf_bad

    test rdx,rdx
    jz grf_bad

    cmp qword ptr [rcx+A_REV],-1
    je grf_bad

    xor r8d,r8d

grf_search:

    cmp r8d,[rcx+A_NFACT]
    jae grf_missing

    mov eax,r8d
    shl rax,5

    lea r9,[rcx+rax+A_FACTS]

    mov eax,[rdx+F_SCOPE]
    cmp [r9+F_SCOPE],eax
    jne grf_next

    mov eax,[rdx+F_SUB]
    cmp [r9+F_SUB],eax
    jne grf_next

    mov eax,[rdx+F_REL]
    cmp [r9+F_REL],eax
    jne grf_next

    mov eax,[rdx+F_OBJ]
    cmp [r9+F_OBJ],eax
    jne grf_next

    mov eax,[rdx+F_SOURCE]
    cmp [r9+F_SOURCE],eax
    jne grf_next

    DROP_RECORD A_NFACT,A_FACTS

    inc qword ptr [rcx+A_REV]

    mov eax,1
    ret

grf_next:

    inc r8d
    jmp grf_search

grf_missing:

    xor eax,eax
    ret

grf_bad:

    mov eax,GX_INVALID
    ret

GxRetractFact ENDP

; ============================================================================
; F10 — SELECTIVE FORGETTING
;
; Modes:
;   0 = complete scope
;   1 = source
;   2 = symbol
;
; Scope isolation is enforced for all modes.
; Removes matching facts and rules.
; ============================================================================

ForgetCore PROC FRAME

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

    CHECK_A fc_bad

    test edx,edx
    jz fc_bad

    cmp r8d,2
    ja fc_bad

    test r8d,r8d
    jz fc_valid

    test r9d,r9d
    jz fc_bad

fc_valid:

    cmp qword ptr [rcx+A_REV],-1
    je fc_bad

    mov rbx,rcx
    mov r12d,edx
    mov r13d,r8d
    mov edi,r9d

    xor esi,esi
    xor r8d,r8d

; ----------------------------------------------------------------------------
; Remove matching asserted facts.
; ----------------------------------------------------------------------------

fc_facts:

    cmp r8d,[rbx+A_NFACT]
    jae fc_rules_start

    mov eax,r8d
    shl rax,5

    lea r9,[rbx+rax+A_FACTS]

    cmp [r9+F_SCOPE],r12d
    jne fc_fact_next

    cmp r13d,0
    je fc_fact_drop

    cmp r13d,1
    je fc_fact_source

    cmp [r9+F_SUB],edi
    je fc_fact_drop

    cmp [r9+F_REL],edi
    je fc_fact_drop

    cmp [r9+F_OBJ],edi
    je fc_fact_drop

    jmp fc_fact_next

fc_fact_source:

    cmp [r9+F_SOURCE],edi
    jne fc_fact_next

fc_fact_drop:

    mov rcx,rbx

    DROP_RECORD A_NFACT,A_FACTS

    inc esi

    ; The final record was moved into this position.
    ; Inspect the same index again.

    jmp fc_facts

fc_fact_next:

    inc r8d
    jmp fc_facts

; ----------------------------------------------------------------------------
; Remove matching reasoning rules.
; ----------------------------------------------------------------------------

fc_rules_start:

    xor r8d,r8d

fc_rules:

    cmp r8d,[rbx+A_NRULE]
    jae fc_done

    mov eax,r8d
    shl rax,5

    lea r9,[rbx+rax+A_RULES]

    cmp [r9+R_SCOPE],r12d
    jne fc_rule_next

    cmp r13d,0
    je fc_rule_drop

    cmp r13d,1
    je fc_rule_source

    cmp [r9+R_LEFT],edi
    je fc_rule_drop

    cmp [r9+R_RIGHT],edi
    je fc_rule_drop

    cmp [r9+R_OUT],edi
    je fc_rule_drop

    jmp fc_rule_next

fc_rule_source:

    cmp [r9+R_SOURCE],edi
    jne fc_rule_next

fc_rule_drop:

    mov rcx,rbx

    DROP_RECORD A_NRULE,A_RULES

    inc esi
    jmp fc_rules

fc_rule_next:

    inc r8d
    jmp fc_rules

fc_done:

    test esi,esi
    jz fc_result

    inc qword ptr [rbx+A_REV]

fc_result:

    mov eax,esi
    jmp fc_return

fc_bad:

    mov eax,GX_INVALID

fc_return:

    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

ForgetCore ENDP

; ----------------------------------------------------------------------------
; RCX = arena
; EDX = scope
; ----------------------------------------------------------------------------

GxForgetScope PROC

    xor r8d,r8d
    xor r9d,r9d

    jmp ForgetCore

GxForgetScope ENDP

; ----------------------------------------------------------------------------
; RCX = arena
; EDX = scope
; R8D = source
; ----------------------------------------------------------------------------

GxForgetSource PROC

    mov r9d,r8d
    mov r8d,1

    jmp ForgetCore

GxForgetSource ENDP

; ----------------------------------------------------------------------------
; RCX = arena
; EDX = scope
; R8D = symbol
; ----------------------------------------------------------------------------

GxForgetSymbol PROC

    mov r9d,r8d
    mov r8d,2

    jmp ForgetCore

GxForgetSymbol ENDP

; ============================================================================
; F12 — COUNTERFACTUAL KNOWLEDGE FORKING
;
; GxFork
;
; RCX = original arena
; RDX = independent destination arena
;
; Destination must have GX_ARENA_BYTES writable.
; Overlapping regions are rejected.
; ============================================================================

GxFork PROC FRAME

    push rsi
    .pushreg rsi

    push rdi
    .pushreg rdi

    .endprolog

    CHECK_A gf_bad

    test rdx,rdx
    jz gf_bad

    cmp rcx,rdx
    je gf_bad

    mov rax,rdx

    sub rax,rcx
    jnc gf_distance

    mov rax,rcx
    sub rax,rdx

gf_distance:

    cmp rax,GX_ARENA_BYTES
    jb gf_bad

    mov rsi,rcx
    mov rdi,rdx

    mov ecx,GX_ARENA_BYTES / 8

    cld
    rep movsq

    mov eax,1
    jmp gf_return

gf_bad:

    mov eax,GX_INVALID

gf_return:

    pop rdi
    pop rsi

    ret

GxFork ENDP

; ============================================================================
; F06 — NEGATIVE EVIDENCE DETECTION
;
; RCX = workspace
; RDX = reasoning row
;
; Returns 1 if the same proposition has negative evidence.
;
; Workspace contains only the active scope.
; ============================================================================

HasNegative PROC

    xor r8d,r8d

hn_loop:

    cmp r8d,[rcx+W_COUNT]
    jae hn_false

    mov eax,r8d
    shl rax,6

    lea r9,[rcx+rax+W_ROWS]

    cmp dword ptr [r9+F_SIGN],GX_NEGATIVE
    jne hn_next

    mov eax,[rdx+F_SUB]
    cmp [r9+F_SUB],eax
    jne hn_next

    mov eax,[rdx+F_REL]
    cmp [r9+F_REL],eax
    jne hn_next

    mov eax,[rdx+F_OBJ]
    cmp [r9+F_OBJ],eax
    jne hn_next

    mov eax,1
    ret

hn_next:

    inc r8d
    jmp hn_loop

hn_false:

    xor eax,eax
    ret

HasNegative ENDP

; ============================================================================
; F05 / F07 / F08 — DERIVED KNOWLEDGE CONSTRUCTION
;
; RCX = workspace
; RDX = first premise row
; R8  = second premise row
; R9  = rule
;
; Evidence strength:
;   min(premise A, premise B) - rule penalty
;
; Zero-strength conclusions are not emitted.
;
; Return:
;   0 = no new conclusion
;   1 = derived conclusion appended
;   2 = capacity exhausted
; ============================================================================

AddDerived PROC FRAME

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
    mov r12,r9

    mov r13d,[rsi+F_SCORE]
    mov eax,[rdi+F_SCORE]

    cmp r13d,eax
    cmova r13d,eax

    mov eax,[r12+R_PENALTY]

    cmp r13d,eax
    jbe ad_none

    sub r13d,eax

    xor r14d,r14d
    xor r15d,r15d

; ----------------------------------------------------------------------------
; Detect duplicate positive conclusions.
; Independently detect explicit negative evidence.
; ----------------------------------------------------------------------------

ad_search:

    cmp r15d,[rbx+W_COUNT]
    jae ad_append

    mov eax,r15d
    shl rax,6

    lea r9,[rbx+rax+W_ROWS]

    mov eax,[rsi+F_SUB]
    cmp [r9+F_SUB],eax
    jne ad_next

    mov eax,[r12+R_OUT]
    cmp [r9+F_REL],eax
    jne ad_next

    mov eax,[rdi+F_OBJ]
    cmp [r9+F_OBJ],eax
    jne ad_next

    cmp dword ptr [r9+F_SIGN],GX_POSITIVE
    je ad_none

    cmp dword ptr [r9+F_SIGN],GX_NEGATIVE
    jne ad_next

    mov r14d,1

ad_next:

    inc r15d
    jmp ad_search

; ----------------------------------------------------------------------------
; Append actual derived conclusion.
; ----------------------------------------------------------------------------

ad_append:

    mov eax,[rbx+W_COUNT]

    cmp eax,GX_MAX_ROWS
    jae ad_capacity

    shl rax,6

    lea r9,[rbx+rax+W_ROWS]

    pxor xmm0,xmm0

    movdqu xmmword ptr [r9],xmm0
    movdqu xmmword ptr [r9+16],xmm0
    movdqu xmmword ptr [r9+32],xmm0
    movdqu xmmword ptr [r9+48],xmm0

    mov eax,[rbx+W_SCOPE]
    mov [r9+F_SCOPE],eax

    mov eax,[rsi+F_SUB]
    mov [r9+F_SUB],eax

    mov eax,[r12+R_OUT]
    mov [r9+F_REL],eax

    mov eax,[rdi+F_OBJ]
    mov [r9+F_OBJ],eax

    mov dword ptr [r9+F_SIGN],GX_POSITIVE

    mov [r9+F_SCORE],r13d

    mov eax,[r12+R_SOURCE]
    mov [r9+F_SOURCE],eax

; ----------------------------------------------------------------------------
; Preserve supporting premise indexes.
; Public proof indexes are one-based.
; ----------------------------------------------------------------------------

    mov rax,rsi

    lea rcx,[rbx+W_ROWS]

    sub rax,rcx
    shr rax,6
    inc eax

    mov [r9+WR_PARENT_A],eax

    mov rax,rdi

    sub rax,rcx
    shr rax,6
    inc eax

    mov [r9+WR_PARENT_B],eax

    mov dword ptr [r9+WR_KIND],WR_DERIVED

    mov eax,[rsi+WR_DEPTH]
    mov ecx,[rdi+WR_DEPTH]

    cmp eax,ecx
    cmovb eax,ecx

    inc eax

    mov [r9+WR_DEPTH],eax
    mov [r9+WR_BLOCKED],r14d

    inc dword ptr [rbx+W_COUNT]

    mov eax,1
    jmp ad_return

ad_capacity:

    mov eax,GX_CAPACITY
    jmp ad_return

ad_none:

    xor eax,eax

ad_return:

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

AddDerived ENDP

; ============================================================================
; F05 / F11 / F13 — BOUNDED MULTI-HOP INFERENCE
;
; GxInfer
;
; RCX = arena
; RDX = reasoning workspace
; R8D = scope
; R9D = pair-evaluation budget
;
; Return:
;   0 = fixed point reached
;   1 = reasoning budget exhausted
;   2 = derived knowledge capacity exhausted
;  -1 = invalid arguments
;
; The workspace is rebuilt from authoritative assertions every time.
;
; Local stack:
;   00h-1Fh shadow
;   20h     rule index
;   24h     left premise index
;   28h     right premise index
; ============================================================================

GxInfer PROC FRAME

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

    sub rsp,40h
    .allocstack 40h

    .endprolog

    CHECK_A gxinf_invalid

    test rdx,rdx
    jz gxinf_invalid

    test r8d,r8d
    jz gxinf_invalid

    mov rbx,rcx
    mov r12,rdx
    mov r13d,r8d
    mov r14d,r9d

; ----------------------------------------------------------------------------
; Establish a new revision-bound reasoning view.
; ----------------------------------------------------------------------------

    pxor xmm0,xmm0

    movdqu xmmword ptr [r12],xmm0
    movdqu xmmword ptr [r12+16],xmm0
    movdqu xmmword ptr [r12+32],xmm0
    movdqu xmmword ptr [r12+48],xmm0

    mov [r12+W_SCOPE],r13d
    mov [r12+W_OWNER],rbx

    mov rax,[rbx+A_REV]
    mov [r12+W_REV],rax

; ----------------------------------------------------------------------------
; Seed only assertions belonging to the requested context.
; ----------------------------------------------------------------------------

    xor r8d,r8d

gxinf_seed:

    cmp r8d,[rbx+A_NFACT]
    jae gxinf_seed_done

    mov eax,r8d
    shl rax,5

    lea rsi,[rbx+rax+A_FACTS]

    cmp [rsi+F_SCOPE],r13d
    jne gxinf_seed_next

    mov eax,[r12+W_COUNT]
    shl rax,6

    lea rdi,[r12+rax+W_ROWS]

    movdqu xmm0,xmmword ptr [rsi]
    movdqu xmm1,xmmword ptr [rsi+16]

    movdqu xmmword ptr [rdi],xmm0
    movdqu xmmword ptr [rdi+16],xmm1

    pxor xmm0,xmm0

    movdqu xmmword ptr [rdi+32],xmm0
    movdqu xmmword ptr [rdi+48],xmm0

    inc dword ptr [r12+W_COUNT]

gxinf_seed_next:

    inc r8d
    jmp gxinf_seed

gxinf_seed_done:

    mov eax,[r12+W_COUNT]
    mov [r12+W_BASE],eax

; ----------------------------------------------------------------------------
; Identify contradictory asserted propositions before inference.
; ----------------------------------------------------------------------------

    mov dword ptr [rsp+24h],0

gxinf_mark:

    mov eax,[rsp+24h]

    cmp eax,[r12+W_COUNT]
    jae gxinf_round

    shl rax,6

    lea rdi,[r12+rax+W_ROWS]

    cmp dword ptr [rdi+F_SIGN],GX_POSITIVE
    jne gxinf_mark_next

    mov rcx,r12
    mov rdx,rdi

    call HasNegative

    mov [rdi+WR_BLOCKED],eax

gxinf_mark_next:

    inc dword ptr [rsp+24h]
    jmp gxinf_mark

; ----------------------------------------------------------------------------
; Fixed-point reasoning.
;
; Each round uses a frozen initial row count.
; Newly derived conclusions participate in subsequent rounds.
; ----------------------------------------------------------------------------

gxinf_round:

    mov r15d,[r12+W_COUNT]

    mov dword ptr [rsp+20h],0

gxinf_rule:

    mov eax,[rsp+20h]

    cmp eax,[rbx+A_NRULE]
    jae gxinf_round_done

    shl rax,5

    lea rsi,[rbx+rax+A_RULES]

    cmp [rsi+R_SCOPE],r13d
    jne gxinf_rule_next

    mov dword ptr [rsp+24h],0

; ----------------------------------------------------------------------------
; Find left-hand premise.
; ----------------------------------------------------------------------------

gxinf_left:

    mov eax,[rsp+24h]

    cmp eax,r15d
    jae gxinf_rule_next

    shl rax,6

    lea rdi,[r12+rax+W_ROWS]

    cmp dword ptr [rdi+F_SIGN],GX_POSITIVE
    jne gxinf_left_next

    cmp dword ptr [rdi+WR_BLOCKED],0
    jne gxinf_left_next

    mov eax,[rsi+R_LEFT]

    cmp [rdi+F_REL],eax
    jne gxinf_left_next

    mov dword ptr [rsp+28h],0

; ----------------------------------------------------------------------------
; Find right-hand premise.
; ----------------------------------------------------------------------------

gxinf_right:

    mov eax,[rsp+28h]

    cmp eax,r15d
    jae gxinf_left_next

    test r14d,r14d
    jz gxinf_budget

    dec r14d

    inc dword ptr [r12+W_STEPS]

    shl rax,6

    lea r8,[r12+rax+W_ROWS]

    cmp dword ptr [r8+F_SIGN],GX_POSITIVE
    jne gxinf_right_next

    cmp dword ptr [r8+WR_BLOCKED],0
    jne gxinf_right_next

    mov eax,[rsi+R_RIGHT]

    cmp [r8+F_REL],eax
    jne gxinf_right_next

; ----------------------------------------------------------------------------
; Join:
;   Left.Object == Right.Subject
; ----------------------------------------------------------------------------

    mov eax,[rdi+F_OBJ]

    cmp [r8+F_SUB],eax
    jne gxinf_right_next

; ----------------------------------------------------------------------------
; Derive a conclusion from two actual supporting rows.
; ----------------------------------------------------------------------------

    mov rcx,r12
    mov rdx,rdi
    mov r9,rsi

    call AddDerived

    cmp eax,GX_CAPACITY
    je gxinf_capacity

gxinf_right_next:

    inc dword ptr [rsp+28h]
    jmp gxinf_right

gxinf_left_next:

    inc dword ptr [rsp+24h]
    jmp gxinf_left

gxinf_rule_next:

    inc dword ptr [rsp+20h]
    jmp gxinf_rule

; ----------------------------------------------------------------------------
; Stop only when no new conclusions were discovered.
; ----------------------------------------------------------------------------

gxinf_round_done:

    cmp [r12+W_COUNT],r15d
    jne gxinf_round

    mov eax,GX_COMPLETE
    jmp gxinf_publish

gxinf_budget:

    mov eax,GX_BUDGET
    jmp gxinf_publish

gxinf_capacity:

    mov eax,GX_CAPACITY

gxinf_publish:

    mov [r12+W_STATUS],eax

    mov dword ptr [r12+W_MAGIC],GX_WMAGIC

    jmp gxinf_return

gxinf_invalid:

    mov eax,GX_INVALID

gxinf_return:

    add rsp,40h

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

GxInfer ENDP

; ============================================================================
; F06 / F07 / F09 — CONTEXTUAL QUERY AND EVIDENCE EVALUATION
;
; GxQuery
;
; RCX = arena
; RDX = workspace
; R8  = 12-byte proposition
; R9  = 24-byte result
;
; Return:
;   0 = unknown
;   1 = supported
;   2 = refuted
;   3 = contradictory
;  -1 = invalid or stale workspace
;
; Q_COMPLETE distinguishes incomplete searches from fixed points.
; Both positive and negative witnesses are retained.
; ============================================================================

GxQuery PROC FRAME

    push rbx
    .pushreg rbx

    push rsi
    .pushreg rsi

    push rdi
    .pushreg rdi

    .endprolog

    CHECK_A gq_bad
    CHECK_W gq_bad

    test r8,r8
    jz gq_bad

    test r9,r9
    jz gq_bad

    cmp dword ptr [r8+K_SUB],0
    je gq_bad

    cmp dword ptr [r8+K_REL],0
    je gq_bad

    cmp dword ptr [r8+K_OBJ],0
    je gq_bad

    mov rbx,rdx
    mov rsi,r8
    mov rdi,r9

    pxor xmm0,xmm0

    movdqu xmmword ptr [rdi],xmm0

    mov qword ptr [rdi+16],0

    xor eax,eax

    cmp dword ptr [rbx+W_STATUS],GX_COMPLETE
    sete al

    mov [rdi+Q_COMPLETE],eax

    xor r8d,r8d

gq_search:

    cmp r8d,[rbx+W_COUNT]
    jae gq_done

    mov eax,r8d
    shl rax,6

    lea r9,[rbx+rax+W_ROWS]

    mov eax,[rsi+K_SUB]

    cmp [r9+F_SUB],eax
    jne gq_next

    mov eax,[rsi+K_REL]

    cmp [r9+F_REL],eax
    jne gq_next

    mov eax,[rsi+K_OBJ]

    cmp [r9+F_OBJ],eax
    jne gq_next

    mov eax,[r9+F_SIGN]

    cmp eax,GX_POSITIVE
    je gq_positive

    cmp eax,GX_NEGATIVE
    je gq_negative

    jmp gq_next

gq_positive:

    or dword ptr [rdi+Q_STATUS],GX_SUPPORTED

    mov eax,[r9+F_SCORE]

    cmp eax,[rdi+Q_POS_SCORE]
    jbe gq_next

    mov [rdi+Q_POS_SCORE],eax

    lea eax,[r8+1]

    mov [rdi+Q_POS_INDEX],eax

    jmp gq_next

gq_negative:

    or dword ptr [rdi+Q_STATUS],GX_REFUTED

    mov eax,[r9+F_SCORE]

    cmp eax,[rdi+Q_NEG_SCORE]
    jbe gq_next

    mov [rdi+Q_NEG_SCORE],eax

    lea eax,[r8+1]

    mov [rdi+Q_NEG_INDEX],eax

gq_next:

    inc r8d

    jmp gq_search

gq_done:

    mov eax,[rdi+Q_STATUS]

    jmp gq_return

gq_bad:

    mov eax,GX_INVALID

gq_return:

    pop rdi
    pop rsi
    pop rbx

    ret

GxQuery ENDP

; ============================================================================
; F09 — ASSOCIATIVE RECALL AND FILTERED ENUMERATION
;
; GxNext
;
; RCX = arena
; RDX = workspace
; R8  = 12-byte search filter
; R9D = previous returned index, or zero initially
;
; Zero in any filter field means wildcard.
;
; Return:
;   Positive index = matching knowledge row
;   Zero           = enumeration complete
;   -1             = invalid/stale
;
; Includes asserted, derived, disputed and negative rows.
; ============================================================================

GxNext PROC

    CHECK_A gn_bad
    CHECK_W gn_bad

    test r8,r8
    jz gn_bad

    cmp r9d,[rdx+W_COUNT]
    ja gn_bad

    mov r10d,r9d

gn_search:

    cmp r10d,[rdx+W_COUNT]
    jae gn_end

    mov eax,r10d
    shl rax,6

    lea r11,[rdx+rax+W_ROWS]

    mov eax,[r8+K_SUB]

    test eax,eax
    jz gn_relation

    cmp [r11+F_SUB],eax
    jne gn_next

gn_relation:

    mov eax,[r8+K_REL]

    test eax,eax
    jz gn_object

    cmp [r11+F_REL],eax
    jne gn_next

gn_object:

    mov eax,[r8+K_OBJ]

    test eax,eax
    jz gn_match

    cmp [r11+F_OBJ],eax
    jne gn_next

gn_match:

    lea eax,[r10+1]

    ret

gn_next:

    inc r10d
    jmp gn_search

gn_end:

    xor eax,eax

    ret

gn_bad:

    mov eax,GX_INVALID

    ret

GxNext ENDP

; ============================================================================
; F08 — EXPLAINABLE REASONING
;
; GxProofRow
;
; RCX = arena
; RDX = workspace
; R8D = one-based reasoning row index
; R9  = output buffer, 64 bytes
;
; Copies an actual asserted or derived row.
;
; Derived parents always refer to earlier rows.
; Repeated calls reconstruct the proof DAG.
;
; Return:
;   1  success
;  -1  invalid or stale
; ============================================================================

GxProofRow PROC

    CHECK_A gproof_bad
    CHECK_W gproof_bad

    test r9,r9
    jz gproof_bad

    test r8d,r8d
    jz gproof_bad

    cmp r8d,[rdx+W_COUNT]
    ja gproof_bad

    dec r8d

    mov eax,r8d
    shl rax,6

    lea r10,[rdx+rax+W_ROWS]

    movdqu xmm0,xmmword ptr [r10]
    movdqu xmm1,xmmword ptr [r10+16]
    movdqu xmm2,xmmword ptr [r10+32]
    movdqu xmm3,xmmword ptr [r10+48]

    movdqu xmmword ptr [r9],xmm0
    movdqu xmmword ptr [r9+16],xmm1
    movdqu xmmword ptr [r9+32],xmm2
    movdqu xmmword ptr [r9+48],xmm3

    mov eax,1

    ret

gproof_bad:

    mov eax,GX_INVALID

    ret

GxProofRow ENDP

; ============================================================================
; F14 — KNOWLEDGE REVISION TRACKING
;
; RCX = arena
;
; RAX = revision, or zero if invalid
; ============================================================================

GxRevision PROC

    CHECK_A grev_bad

    mov rax,[rcx+A_REV]

    ret

grev_bad:

    xor eax,eax

    ret

GxRevision ENDP

; ============================================================================
; F13 — RESOURCE AWARENESS
;
; GxStats
;
; RCX = arena
; RDX = 16-byte statistics output
;
; Returns fact count, rule count and revision.
; ============================================================================

GxStats PROC

    CHECK_A gs_bad

    test rdx,rdx
    jz gs_bad

    mov eax,[rcx+A_NFACT]
    mov [rdx+S_FACTS],eax

    mov eax,[rcx+A_NRULE]
    mov [rdx+S_RULES],eax

    mov rax,[rcx+A_REV]
    mov [rdx+S_REV],rax

    mov eax,1

    ret

gs_bad:

    mov eax,GX_INVALID

    ret

GxStats ENDP

; ============================================================================
; F15 — NATIVE BEHAVIORAL SELF-EVALUATION
;
; No expected-success return without executing the checks.
;
; The following records are test fixtures, not operational knowledge.
; ============================================================================

.const

ALIGN 16

TestFactA LABEL DWORD

    dd 1              ; scope
    dd 10             ; subject
    dd 100            ; relation
    dd 20             ; object
    dd GX_POSITIVE
    dd 900            ; strength
    dd 41             ; source
    dd 0

TestFactB LABEL DWORD

    dd 1
    dd 20
    dd 101
    dd 30
    dd GX_POSITIVE
    dd 800
    dd 42
    dd 0

TestOtherScope LABEL DWORD

    dd 2
    dd 10
    dd 100
    dd 20
    dd GX_NEGATIVE
    dd 1000
    dd 43
    dd 0

TestContradiction LABEL DWORD

    dd 1
    dd 20
    dd 101
    dd 30
    dd GX_NEGATIVE
    dd 950
    dd 44
    dd 0

TestRule LABEL DWORD

    dd 1              ; scope
    dd 100            ; left relation
    dd 101            ; right relation
    dd 102            ; conclusion relation
    dd 50             ; strength penalty
    dd 900            ; rule source
    dd 0
    dd 0

TestSecondRule LABEL DWORD

    dd 1
    dd 102
    dd 103
    dd 104
    dd 25
    dd 901
    dd 0
    dd 0

TestFactC LABEL DWORD

    dd 1
    dd 30
    dd 103
    dd 40
    dd GX_POSITIVE
    dd 850
    dd 45
    dd 0

TestQueryDerived LABEL DWORD

    dd 10,102,30

TestQueryMultiHop LABEL DWORD

    dd 10,104,40

TestQueryPremise LABEL DWORD

    dd 20,101,30

TestQueryScope LABEL DWORD

    dd 10,100,20

TestFilter LABEL DWORD

    dd 10,0,0

TestCorrection LABEL DWORD

    dd 1
    dd 20
    dd 101
    dd 30
    dd GX_NEGATIVE
    dd 850
    dd 42
    dd 0

; ============================================================================
; SELF-TEST MACROS
; ============================================================================

T_PUT MACRO arenaRegister,recordName

    mov rcx,arenaRegister

    lea rdx,recordName

    call GxPutFact

    cmp eax,1
    jne gst_fail

ENDM

T_RULE MACRO arenaRegister,recordName

    mov rcx,arenaRegister

    lea rdx,recordName

    call GxPutRule

    cmp eax,1
    jne gst_fail

ENDM

T_INFER MACRO arenaRegister,scopeId,budgetValue

    mov rcx,arenaRegister
    mov rdx,rsi

    mov r8d,scopeId
    mov r9d,budgetValue

    call GxInfer

ENDM

T_QUERY MACRO arenaRegister,queryName

    mov rcx,arenaRegister
    mov rdx,rsi

    lea r8,queryName
    lea r9,[rsp+40h]

    call GxQuery

ENDM

.code

; ============================================================================
; GxSelfTest
;
; RCX = test arena
; RDX = test workspace
; R8  = independent fork arena
;
; All three supplied regions are destructively used for testing.
;
; Return:
;   0  all implemented self-test stages passed
;   1-15 failing stage
;
; Local layout:
;   00h-3Fh outgoing arguments
;   40h-57h query result
;   60h-9Fh proof row
; ============================================================================

GxSelfTest PROC FRAME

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

    sub rsp,0A0h
    .allocstack 0A0h

    .endprolog

    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8

; ----------------------------------------------------------------------------
; Stage 1: Initialization
; ----------------------------------------------------------------------------

    mov r12d,1

    test rbx,rbx
    jz gst_fail

    test rsi,rsi
    jz gst_fail

    test rdi,rdi
    jz gst_fail

    mov rcx,rbx

    call GxInit

    cmp eax,1
    jne gst_fail

; ----------------------------------------------------------------------------
; Stage 2: Runtime knowledge acquisition
; ----------------------------------------------------------------------------

    mov r12d,2

    T_PUT rbx,TestFactA
    T_PUT rbx,TestFactB
    T_PUT rbx,TestFactC
    T_PUT rbx,TestOtherScope

    T_RULE rbx,TestRule
    T_RULE rbx,TestSecondRule

; ----------------------------------------------------------------------------
; Stage 3: Single rule composition
; ----------------------------------------------------------------------------

    mov r12d,3

    T_INFER rbx,1,100000

    cmp eax,GX_COMPLETE
    jne gst_fail

    T_QUERY rbx,TestQueryDerived

    cmp eax,GX_SUPPORTED
    jne gst_fail

    cmp dword ptr [rsp+40h+Q_POS_SCORE],750
    jne gst_fail

    cmp dword ptr [rsp+40h+Q_COMPLETE],1
    jne gst_fail

; ----------------------------------------------------------------------------
; Stage 4: Proof provenance
; ----------------------------------------------------------------------------

    mov r12d,4

    mov rcx,rbx
    mov rdx,rsi

    mov r8d,[rsp+40h+Q_POS_INDEX]

    lea r9,[rsp+60h]

    call GxProofRow

    cmp eax,1
    jne gst_fail

    cmp dword ptr [rsp+60h+WR_KIND],WR_DERIVED
    jne gst_fail

    cmp dword ptr [rsp+60h+WR_PARENT_A],0
    je gst_fail

    cmp dword ptr [rsp+60h+WR_PARENT_B],0
    je gst_fail

    cmp dword ptr [rsp+60h+F_SOURCE],900
    jne gst_fail

    cmp dword ptr [rsp+60h+WR_DEPTH],1
    jne gst_fail

; ----------------------------------------------------------------------------
; Stage 5: Multi-hop reasoning
; ----------------------------------------------------------------------------

    mov r12d,5

    T_QUERY rbx,TestQueryMultiHop

    cmp eax,GX_SUPPORTED
    jne gst_fail

    cmp dword ptr [rsp+40h+Q_POS_SCORE],725
    jne gst_fail

    mov rcx,rbx
    mov rdx,rsi

    mov r8d,[rsp+40h+Q_POS_INDEX]

    lea r9,[rsp+60h]

    call GxProofRow

    cmp eax,1
    jne gst_fail

    cmp dword ptr [rsp+60h+WR_DEPTH],2
    jne gst_fail

; ----------------------------------------------------------------------------
; Stage 6: Counterfactual fork
; ----------------------------------------------------------------------------

    mov r12d,6

    mov rcx,rbx
    mov rdx,rdi

    call GxFork

    cmp eax,1
    jne gst_fail

    T_PUT rdi,TestContradiction

    T_INFER rdi,1,100000

    cmp eax,GX_COMPLETE
    jne gst_fail

; ----------------------------------------------------------------------------
; Stage 7: Explicit contradiction awareness
; ----------------------------------------------------------------------------

    mov r12d,7

    T_QUERY rdi,TestQueryPremise

    cmp eax,GX_CONTRADICTED
    jne gst_fail

    cmp dword ptr [rsp+40h+Q_POS_SCORE],800
    jne gst_fail

    cmp dword ptr [rsp+40h+Q_NEG_SCORE],950
    jne gst_fail

; ----------------------------------------------------------------------------
; Stage 8: Contradicted premises cannot propagate.
; ----------------------------------------------------------------------------

    mov r12d,8

    T_QUERY rdi,TestQueryDerived

    cmp eax,GX_UNKNOWN
    jne gst_fail

    T_QUERY rdi,TestQueryMultiHop

    cmp eax,GX_UNKNOWN
    jne gst_fail

; ----------------------------------------------------------------------------
; Stage 9: Selective forgetting and reasoning recovery
; ----------------------------------------------------------------------------

    mov r12d,9

    mov rcx,rdi
    mov edx,1
    mov r8d,44

    call GxForgetSource

    cmp eax,1
    jne gst_fail

    T_INFER rdi,1,100000

    cmp eax,GX_COMPLETE
    jne gst_fail

    T_QUERY rdi,TestQueryMultiHop

    cmp eax,GX_SUPPORTED
    jne gst_fail

; ----------------------------------------------------------------------------
; Stage 10: Resource budget exhaustion
; ----------------------------------------------------------------------------

    mov r12d,10

    T_INFER rdi,1,0

    cmp eax,GX_BUDGET
    jne gst_fail

    T_QUERY rdi,TestQueryDerived

    cmp eax,GX_UNKNOWN
    jne gst_fail

    cmp dword ptr [rsp+40h+Q_COMPLETE],0
    jne gst_fail

; ----------------------------------------------------------------------------
; Stage 11: Original remains independent of counterfactual.
; ----------------------------------------------------------------------------

    mov r12d,11

    T_INFER rbx,1,100000

    cmp eax,GX_COMPLETE
    jne gst_fail

    T_QUERY rbx,TestQueryMultiHop

    cmp eax,GX_SUPPORTED
    jne gst_fail

; ----------------------------------------------------------------------------
; Stage 12: Knowledge correction and stale view rejection
; ----------------------------------------------------------------------------

    mov r12d,12

    T_PUT rbx,TestCorrection

    T_QUERY rbx,TestQueryDerived

    cmp eax,GX_INVALID
    jne gst_fail

    T_INFER rbx,1,100000

    cmp eax,GX_COMPLETE
    jne gst_fail

    T_QUERY rbx,TestQueryPremise

    cmp eax,GX_REFUTED
    jne gst_fail

    T_QUERY rbx,TestQueryMultiHop

    cmp eax,GX_UNKNOWN
    jne gst_fail

; ----------------------------------------------------------------------------
; Stage 13: Explicit assertion retraction
; ----------------------------------------------------------------------------

    mov r12d,13

    mov rcx,rbx
    lea rdx,TestCorrection

    call GxRetractFact

    cmp eax,1
    jne gst_fail

    T_INFER rbx,1,100000

    cmp eax,GX_COMPLETE
    jne gst_fail

    T_QUERY rbx,TestQueryPremise

    cmp eax,GX_UNKNOWN
    jne gst_fail

; ----------------------------------------------------------------------------
; Stage 14: Symbol and context forgetting
; ----------------------------------------------------------------------------

    mov r12d,14

    mov rcx,rdi
    mov edx,1
    mov r8d,20

    call GxForgetSymbol

    cmp eax,2
    jne gst_fail

    mov rcx,rdi
    mov edx,1

    call GxForgetScope

    ; One remaining fact and two rules.

    cmp eax,3
    jne gst_fail

    T_INFER rdi,2,100000

    cmp eax,GX_COMPLETE
    jne gst_fail

    T_QUERY rdi,TestQueryScope

    cmp eax,GX_REFUTED
    jne gst_fail

; ----------------------------------------------------------------------------
; Stage 15: Contextual enumeration and statistics
; ----------------------------------------------------------------------------

    mov r12d,15

    mov rcx,rdi
    mov rdx,rsi

    lea r8,TestFilter

    xor r9d,r9d

    call GxNext

    cmp eax,1
    jne gst_fail

    mov rcx,rdi
    mov rdx,rsi

    lea r8,TestFilter

    mov r9d,1

    call GxNext

    test eax,eax
    jne gst_fail

    mov rcx,rdi
    lea rdx,[rsp+60h]

    call GxStats

    cmp eax,1
    jne gst_fail

    cmp dword ptr [rsp+60h+S_FACTS],1
    jne gst_fail

    cmp dword ptr [rsp+60h+S_RULES],0
    jne gst_fail

    mov rcx,rdi

    call GxRevision

    cmp rax,[rsp+60h+S_REV]
    jne gst_fail

; ----------------------------------------------------------------------------
; All executed checks passed.
; ----------------------------------------------------------------------------

    xor eax,eax

    jmp gst_return

gst_fail:

    mov eax,r12d

gst_return:

    add rsp,0A0h

    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

GxSelfTest ENDP

END