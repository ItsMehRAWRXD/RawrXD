; ============================================================================
; GENESIS FRONTIER BATCH 03 OF 04
; F31-F45: METACOGNITIVE AND ADAPTIVE INTELLIGENCE
;
; Architecture: Microsoft Windows x64 MASM
; External imports: NONE
; CRT: NONE
; Transformers: NONE
; Dynamic allocation: NONE
; External runtime dependencies: NONE
;
; Implements:
;   Metacognitive assessment
;   Knowledge-gap classification
;   Active-learning question scheduling
;   Training/holdout-separated rule induction
;   Explicit counterexample detection
;   Belief revision
;   Alternative proof ranking
;   Attention-limited memory retrieval
;   Working memory
;   Episodic memory
;   Semantic memory
;   Procedural memory
;   Prospective memory
;   Contextual concept disambiguation
;   Compositional hypothesis generation
;
; CALLER CONTRACT:
;   Supply valid, sufficiently sized, nonoverlapping buffers.
;   Serialize operations on each arena.
;   Scope identifiers are logical isolation, not security credentials.
;   Epoch identifiers must be unique across arena reuse.
;   Symbol identifiers must agree with Batch 1 and Batch 2.
;
; RULE INDUCTION:
;   The caller provides observed relational-chain examples.
;   Training observations generate candidates.
;   Held-out observations evaluate candidates.
;   Neither candidate rules nor hypotheses become authoritative
;   facts automatically.
;
; All confidence scores are heuristic evidence strengths.
; ============================================================================

OPTION CASEMAP:NONE

PUBLIC G3Init
PUBLIC G3PutMemory
PUBLIC G3ReadMemory
PUBLIC G3Forget
PUBLIC G3Attend
PUBLIC G3Belief
PUBLIC G3Assess
PUBLIC G3QueueGap
PUBLIC G3RankProofs
PUBLIC G3PutCase
PUBLIC G3Mine
PUBLIC G3Falsify
PUBLIC G3SenseOutcome
PUBLIC G3Resolve
PUBLIC G3Compose
PUBLIC G3Stats
PUBLIC G3SelfTest
PUBLIC G3ArenaBytes

; ============================================================================
; CONSTANTS
; ============================================================================

G3_MAGIC          EQU 047334131h
G3_VERSION        EQU 1

G3_MAX_MEMORY     EQU 128
G3_MAX_CASES      EQU 128
G3_MAX_SENSES     EQU 64
G3_MAX_PROOFS     EQU 1024

G3_MAX_SCORE      EQU 1000
G3_MAX_OUTCOMES   EQU 1000000

G3_INVALID        EQU -1
G3_AMBIGUOUS      EQU -2
G3_FULL           EQU -3
G3_CONFLICT       EQU -4

G3_UNKNOWN        EQU 0
G3_SUPPORTED      EQU 1
G3_REFUTED        EQU 2
G3_CONTRADICTED   EQU 3

G3_WORKING        EQU 1
G3_EPISODIC       EQU 2
G3_SEMANTIC       EQU 3
G3_PROCEDURAL     EQU 4
G3_PROSPECTIVE    EQU 5

G3_NEGATIVE       EQU 1
G3_DONE           EQU 2

G3_TRAIN          EQU 1
G3_HOLDOUT        EQU 2

G3_CONFIRM        EQU 1
G3_COUNTEREXAMPLE EQU 2

G3_ANSWER         EQU 0
G3_GATHER         EQU 1
G3_RESOLVE        EQU 2
G3_MORE_REASONING EQU 3

G3_RULE_UNKNOWN   EQU 0
G3_RULE_SUPPORTED EQU 1
G3_RULE_FALSIFIED EQU 2

; ============================================================================
; ARENA HEADER
; ============================================================================

A_MAGIC           EQU 0
A_VERSION         EQU 4
A_MEMORY_COUNT    EQU 8
A_CASE_COUNT      EQU 12
A_SENSE_COUNT     EQU 16
A_REVISION        EQU 24
A_EPOCH           EQU 32

A_HEADER          EQU 64

; ============================================================================
; MEMORY RECORD: 64 BYTES
;
; Kind:
;   1 working
;   2 episodic
;   3 semantic
;   4 procedural
;   5 prospective
;
; Flags:
;   Semantic: bit 0 indicates negative evidence.
;   Prospective: bit 1 indicates completed obligation.
;   Other memory kinds require zero flags.
;
; Due:
;   Prospective deadline or earliest question activation.
;   Zero for all other kinds.
;
; Value:
;   Caller-defined payload.
; ============================================================================

M_KIND            EQU 0
M_SCOPE           EQU 4
M_SUB             EQU 8
M_REL             EQU 12
M_OBJ             EQU 16
M_SOURCE          EQU 20
M_SCORE           EQU 24
M_FLAGS           EQU 28
M_STAMP           EQU 32
M_DUE             EQU 40
M_VALUE           EQU 48
M_RESERVED        EQU 56

M_BYTES           EQU 64

A_MEMORY          EQU A_HEADER

; ============================================================================
; RULE OBSERVATION: 32 BYTES
;
; Observed relational chain:
;
;   P(x,y)
;   Q(y,z)
;
; Outcome:
;   1 = R(x,z) confirmed
;   2 = R(x,z) explicitly refuted
;
; Missing observations are not negative evidence.
;
; A case ID must never cross training/holdout partitions
; within the same scope.
; ============================================================================

C_SCOPE           EQU 0
C_CASE            EQU 4
C_SPLIT           EQU 8
C_LEFT            EQU 12
C_RIGHT           EQU 16
C_OUT             EQU 20
C_LABEL           EQU 24
C_SOURCE          EQU 28

C_BYTES           EQU 32

A_CASES           EQU A_MEMORY + G3_MAX_MEMORY * M_BYTES

; ============================================================================
; CONTEXTUAL MEANING EXPERIENCE: 32 BYTES
; ============================================================================

S_SCOPE           EQU 0
S_WORD            EQU 4
S_SENSE           EQU 8
S_CUE             EQU 12
S_SUCCESS         EQU 16
S_FAILURE         EQU 20

S_BYTES           EQU 32

A_SENSES          EQU A_CASES + G3_MAX_CASES * C_BYTES

G3_ARENA_BYTES    EQU A_SENSES + G3_MAX_SENSES * S_BYTES

; ============================================================================
; ATTENTION REQUEST: 48 BYTES
; ============================================================================

AT_SCOPE          EQU 0
AT_KIND           EQU 4
AT_SUB            EQU 8
AT_REL            EQU 12
AT_OBJ            EQU 16
AT_SOURCE         EQU 20
AT_NOW            EQU 24
AT_MODE           EQU 32
AT_BUDGET         EQU 36
AT_REVISION       EQU 40

; Attention result: 32 bytes.

AR_INDEX          EQU 0
AR_SCORE          EQU 4
AR_SCANNED        EQU 8
AR_COMPLETE       EQU 12
AR_REVISION       EQU 16
AR_STAMP          EQU 24

; ============================================================================
; BELIEF REQUEST: 24 BYTES
; ============================================================================

B_SCOPE           EQU 0
B_SUB             EQU 4
B_REL             EQU 8
B_OBJ             EQU 12
B_NOW             EQU 16

; Belief result: 24 bytes.

BR_STATUS         EQU 0
BR_POS_SCORE      EQU 4
BR_NEG_SCORE      EQU 8
BR_POS_COUNT      EQU 12
BR_NEG_COUNT      EQU 16
BR_RESERVED       EQU 20

; ============================================================================
; METACOGNITIVE INPUT: 24 BYTES
; ============================================================================

MC_STATUS         EQU 0
MC_COMPLETE       EQU 4
MC_POS            EQU 8
MC_NEG            EQU 12
MC_USED           EQU 16
MC_BUDGET         EQU 20

; Metacognitive output: 16 bytes.

MR_ACTION         EQU 0
MR_UNCERTAINTY    EQU 4
MR_REASON         EQU 8
MR_RESERVED       EQU 12

; ============================================================================
; VALIDATION MACROS
; ============================================================================

CHECK_A MACRO failure

    test rcx,rcx
    jz failure

    cmp dword ptr [rcx+A_MAGIC],G3_MAGIC
    jne failure

    cmp dword ptr [rcx+A_VERSION],G3_VERSION
    jne failure

    cmp dword ptr [rcx+A_MEMORY_COUNT],G3_MAX_MEMORY
    ja failure

    cmp dword ptr [rcx+A_CASE_COUNT],G3_MAX_CASES
    ja failure

    cmp dword ptr [rcx+A_SENSE_COUNT],G3_MAX_SENSES
    ja failure

    cmp qword ptr [rcx+A_EPOCH],0
    je failure

    cmp qword ptr [rcx+A_REVISION],0
    je failure

ENDM

CHECK_MUTABLE MACRO failure

    CHECK_A failure

    cmp qword ptr [rcx+A_REVISION],-1
    je failure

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

COPY64 MACRO destination,source

    movdqu xmm0,xmmword ptr [source]
    movdqu xmm1,xmmword ptr [source+16]
    movdqu xmm2,xmmword ptr [source+32]
    movdqu xmm3,xmmword ptr [source+48]

    movdqu xmmword ptr [destination],xmm0
    movdqu xmmword ptr [destination+16],xmm1
    movdqu xmmword ptr [destination+32],xmm2
    movdqu xmmword ptr [destination+48],xmm3

ENDM

ZERO64 MACRO destination

    pxor xmm0,xmm0

    movdqu xmmword ptr [destination],xmm0
    movdqu xmmword ptr [destination+16],xmm0
    movdqu xmmword ptr [destination+32],xmm0
    movdqu xmmword ptr [destination+48],xmm0

ENDM

.const

ALIGN 8

G3ArenaBytes dq G3_ARENA_BYTES

.code

; ============================================================================
; INITIALIZATION
;
; RCX = arena
; RDX = unique nonzero epoch
;
; Returns 1 or -1.
; ============================================================================

G3Init PROC FRAME

    push rdi
    .pushreg rdi
    .endprolog

    test rcx,rcx
    jz init_bad

    test rdx,rdx
    jz init_bad

    mov r10,rcx
    mov rdi,rcx

    xor eax,eax

    mov ecx,G3_ARENA_BYTES / 8

    cld
    rep stosq

    mov dword ptr [r10+A_MAGIC],G3_MAGIC
    mov dword ptr [r10+A_VERSION],G3_VERSION

    mov qword ptr [r10+A_REVISION],1
    mov [r10+A_EPOCH],rdx

    mov eax,1

    pop rdi
    ret

init_bad:

    mov eax,G3_INVALID

    pop rdi
    ret

G3Init ENDP

; ============================================================================
; F39-F43: TYPED MEMORY VALIDATION
;
; RCX = memory record
;
; Returns 1 valid or 0 invalid.
; ============================================================================

ValidateMemory PROC

    test rcx,rcx
    jz vm_bad

    mov eax,[rcx+M_KIND]

    cmp eax,G3_WORKING
    jb vm_bad

    cmp eax,G3_PROSPECTIVE
    ja vm_bad

    cmp dword ptr [rcx+M_SCOPE],0
    je vm_bad

    cmp dword ptr [rcx+M_SUB],0
    je vm_bad

    cmp dword ptr [rcx+M_REL],0
    je vm_bad

    cmp dword ptr [rcx+M_OBJ],0
    je vm_bad

    cmp dword ptr [rcx+M_SOURCE],0
    je vm_bad

    mov edx,[rcx+M_SCORE]

    test edx,edx
    jz vm_bad

    cmp edx,G3_MAX_SCORE
    ja vm_bad

    cmp eax,G3_PROSPECTIVE
    je vm_prospective

    cmp qword ptr [rcx+M_DUE],0
    jne vm_bad

    cmp eax,G3_SEMANTIC
    je vm_semantic

    cmp dword ptr [rcx+M_FLAGS],0
    jne vm_bad

    jmp vm_valid

vm_semantic:

    cmp dword ptr [rcx+M_FLAGS],G3_NEGATIVE
    ja vm_bad

    jmp vm_valid

vm_prospective:

    mov edx,[rcx+M_FLAGS]

    test edx,edx
    jz vm_due

    cmp edx,G3_DONE
    jne vm_bad

vm_due:

    mov rax,[rcx+M_DUE]

    cmp rax,[rcx+M_STAMP]
    jb vm_bad

vm_valid:

    mov eax,1
    ret

vm_bad:

    xor eax,eax
    ret

ValidateMemory ENDP

; ============================================================================
; F36/F39-F43: MEMORY ACQUISITION AND CORRECTION
;
; RCX = arena
; RDX = 64-byte memory record
;
; Identity:
;   kind, scope, subject, relation, object, source
;
; Episodic records additionally include timestamp in identity.
; This allows repeated experiences to remain distinct.
;
; Semantic corrections replace the same source's assertion.
;
; Returns:
;   positive one-based index
;   -1 invalid
;   -3 full
; ============================================================================

G3PutMemory PROC FRAME

    push rbx
    .pushreg rbx

    push rsi
    .pushreg rsi

    push rdi
    .pushreg rdi

    sub rsp,20h
    .allocstack 20h

    .endprolog

    CHECK_MUTABLE pm_bad

    mov rbx,rcx
    mov rsi,rdx

    mov rcx,rsi
    call ValidateMemory

    test eax,eax
    jz pm_bad

    xor r8d,r8d

pm_search:

    cmp r8d,[rbx+A_MEMORY_COUNT]
    jae pm_insert

    mov eax,r8d
    shl rax,6

    lea rdi,[rbx+rax+A_MEMORY]

    mov rax,[rsi]
    cmp [rdi],rax
    jne pm_next

    mov rax,[rsi+8]
    cmp [rdi+8],rax
    jne pm_next

    mov rax,[rsi+16]
    cmp [rdi+16],rax
    jne pm_next

    cmp dword ptr [rsi+M_KIND],G3_EPISODIC
    jne pm_write

    mov rax,[rsi+M_STAMP]
    cmp [rdi+M_STAMP],rax
    jne pm_next

    jmp pm_write

pm_next:

    inc r8d
    jmp pm_search

pm_insert:

    cmp r8d,G3_MAX_MEMORY
    jae pm_full

    mov eax,r8d
    shl rax,6

    lea rdi,[rbx+rax+A_MEMORY]

    inc dword ptr [rbx+A_MEMORY_COUNT]

pm_write:

    COPY64 rdi,rsi

    mov qword ptr [rdi+M_RESERVED],0

    inc qword ptr [rbx+A_REVISION]

    lea eax,[r8+1]
    jmp pm_return

pm_full:

    mov eax,G3_FULL
    jmp pm_return

pm_bad:

    mov eax,G3_INVALID

pm_return:

    add rsp,20h

    pop rdi
    pop rsi
    pop rbx

    ret

G3PutMemory ENDP

; ============================================================================
; REVISION-BOUND MEMORY READING
;
; RCX = arena
; EDX = one-based record index
; R8  = expected revision
; R9  = 64-byte output
;
; Returns 1 or -1.
; ============================================================================

G3ReadMemory PROC

    CHECK_A rm_bad

    test r9,r9
    jz rm_bad

    cmp [rcx+A_REVISION],r8
    jne rm_bad

    test edx,edx
    jz rm_bad

    cmp edx,[rcx+A_MEMORY_COUNT]
    ja rm_bad

    dec edx

    mov eax,edx
    shl rax,6

    lea r10,[rcx+rax+A_MEMORY]

    COPY64 r9,r10

    mov eax,1
    ret

rm_bad:

    mov eax,G3_INVALID
    ret

G3ReadMemory ENDP

; ============================================================================
; TYPED SELECTIVE MEMORY FORGETTING
;
; RCX = arena
; EDX = scope
; R8D = memory kind, zero means any
; R9D = source, zero means any
;
; Removes matching memory records and clears vacated storage.
;
; Case evidence and contextual meaning experience are separate
; stores and are not erased by this function.
;
; Return number removed or -1.
; ============================================================================

G3Forget PROC FRAME

    push rbx
    .pushreg rbx
    .endprolog

    CHECK_MUTABLE fg_bad

    test edx,edx
    jz fg_bad

    cmp r8d,G3_PROSPECTIVE
    ja fg_bad

    xor ebx,ebx
    xor r10d,r10d

fg_loop:

    cmp r10d,[rcx+A_MEMORY_COUNT]
    jae fg_done

    mov eax,r10d
    shl rax,6

    lea r11,[rcx+rax+A_MEMORY]

    cmp [r11+M_SCOPE],edx
    jne fg_next

    test r8d,r8d
    jz fg_source

    cmp [r11+M_KIND],r8d
    jne fg_next

fg_source:

    test r9d,r9d
    jz fg_drop

    cmp [r11+M_SOURCE],r9d
    jne fg_next

fg_drop:

    mov eax,[rcx+A_MEMORY_COUNT]
    dec eax

    mov [rcx+A_MEMORY_COUNT],eax

    shl rax,6

    lea rax,[rcx+rax+A_MEMORY]

    COPY64 r11,rax

    ZERO64 rax

    inc ebx

    jmp fg_loop

fg_next:

    inc r10d
    jmp fg_loop

fg_done:

    test ebx,ebx
    jz fg_result

    inc qword ptr [rcx+A_REVISION]

fg_result:

    mov eax,ebx
    pop rbx
    ret

fg_bad:

    mov eax,G3_INVALID
    pop rbx
    ret

G3Forget ENDP

; ============================================================================
; F38/F39-F43: ATTENTION-LIMITED MEMORY RETRIEVAL
;
; RCX = arena
; RDX = 48-byte attention request
; R8  = 32-byte attention result
;
; Scope is mandatory.
; Zero kind, subject, relation, object and source are wildcards.
;
; Mode:
;   0 = ordinary retrieval
;   1 = pending prospective memories due by requested time
;
; Ranking:
;   greater evidence/priority score
;   more recent timestamp
;   lower record index on exact ties
;
; Budget:
;   maximum number of memory records inspected.
;
; Return:
;   1 selected record
;   0 no matching record encountered
;  -1 invalid
;
; AR_COMPLETE indicates whether the entire table was scanned.
; ============================================================================

G3Attend PROC FRAME

    PUSH7
    .endprolog

    CHECK_A at_bad

    test rdx,rdx
    jz at_bad

    test r8,r8
    jz at_bad

    cmp dword ptr [rdx+AT_SCOPE],0
    je at_bad

    cmp dword ptr [rdx+AT_KIND],G3_PROSPECTIVE
    ja at_bad

    cmp dword ptr [rdx+AT_MODE],1
    ja at_bad

    mov rax,[rcx+A_REVISION]

    cmp [rdx+AT_REVISION],rax
    jne at_bad

    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8

    pxor xmm0,xmm0

    movdqu xmmword ptr [rdi],xmm0
    movdqu xmmword ptr [rdi+16],xmm0

    mov [rdi+AR_REVISION],rax

    xor r12d,r12d

    mov r13d,[rsi+AT_BUDGET]

at_loop:

    cmp r12d,[rbx+A_MEMORY_COUNT]
    jae at_complete

    test r13d,r13d
    jz at_done

    dec r13d

    inc dword ptr [rdi+AR_SCANNED]

    mov eax,r12d
    shl rax,6

    lea r14,[rbx+rax+A_MEMORY]

    mov eax,[rsi+AT_SCOPE]

    cmp [r14+M_SCOPE],eax
    jne at_next

    mov eax,[rsi+AT_KIND]

    test eax,eax
    jz at_subject

    cmp [r14+M_KIND],eax
    jne at_next

at_subject:

    mov eax,[rsi+AT_SUB]

    test eax,eax
    jz at_relation

    cmp [r14+M_SUB],eax
    jne at_next

at_relation:

    mov eax,[rsi+AT_REL]

    test eax,eax
    jz at_object

    cmp [r14+M_REL],eax
    jne at_next

at_object:

    mov eax,[rsi+AT_OBJ]

    test eax,eax
    jz at_source

    cmp [r14+M_OBJ],eax
    jne at_next

at_source:

    mov eax,[rsi+AT_SOURCE]

    test eax,eax
    jz at_time

    cmp [r14+M_SOURCE],eax
    jne at_next

at_time:

    mov rax,[r14+M_STAMP]

    cmp rax,[rsi+AT_NOW]
    ja at_next

    cmp dword ptr [rsi+AT_MODE],0
    je at_rank

    cmp dword ptr [r14+M_KIND],G3_PROSPECTIVE
    jne at_next

    test dword ptr [r14+M_FLAGS],G3_DONE
    jnz at_next

    mov rax,[r14+M_DUE]

    cmp rax,[rsi+AT_NOW]
    ja at_next

at_rank:

    mov r15d,[r14+M_SCORE]

    cmp dword ptr [rdi+AR_INDEX],0
    je at_select

    cmp r15d,[rdi+AR_SCORE]
    ja at_select

    jb at_next

    mov rax,[r14+M_STAMP]

    cmp rax,[rdi+AR_STAMP]
    jbe at_next

at_select:

    lea eax,[r12+1]

    mov [rdi+AR_INDEX],eax
    mov [rdi+AR_SCORE],r15d

    mov rax,[r14+M_STAMP]
    mov [rdi+AR_STAMP],rax

at_next:

    inc r12d
    jmp at_loop

at_complete:

    mov dword ptr [rdi+AR_COMPLETE],1

at_done:

    xor eax,eax

    cmp dword ptr [rdi+AR_INDEX],0
    setne al

    jmp at_return

at_bad:

    mov eax,G3_INVALID

at_return:

    POP7
    ret

G3Attend ENDP

; ============================================================================
; F36: BELIEF REVISION AND EVIDENCE AGGREGATION
;
; RCX = arena
; RDX = 24-byte proposition request
; R8  = 24-byte evidence result
;
; Uses semantic memory only.
;
; Positive and negative evidence are separately retained.
; Current source-specific corrections replace old assertions.
;
; Historical interval semantics remain the responsibility
; of Batch 2.
;
; Return:
;   0 unknown
;   1 supported
;   2 refuted
;   3 contradicted
;  -1 invalid
; ============================================================================

G3Belief PROC

    CHECK_A bl_bad

    test rdx,rdx
    jz bl_bad

    test r8,r8
    jz bl_bad

    cmp dword ptr [rdx+B_SCOPE],0
    je bl_bad

    cmp dword ptr [rdx+B_SUB],0
    je bl_bad

    cmp dword ptr [rdx+B_REL],0
    je bl_bad

    cmp dword ptr [rdx+B_OBJ],0
    je bl_bad

    pxor xmm0,xmm0

    movdqu xmmword ptr [r8],xmm0
    mov qword ptr [r8+16],0

    xor r10d,r10d

bl_loop:

    cmp r10d,[rcx+A_MEMORY_COUNT]
    jae bl_done

    mov eax,r10d
    shl rax,6

    lea r11,[rcx+rax+A_MEMORY]

    cmp dword ptr [r11+M_KIND],G3_SEMANTIC
    jne bl_next

    mov eax,[rdx+B_SCOPE]
    cmp [r11+M_SCOPE],eax
    jne bl_next

    mov eax,[rdx+B_SUB]
    cmp [r11+M_SUB],eax
    jne bl_next

    mov eax,[rdx+B_REL]
    cmp [r11+M_REL],eax
    jne bl_next

    mov eax,[rdx+B_OBJ]
    cmp [r11+M_OBJ],eax
    jne bl_next

    mov rax,[r11+M_STAMP]

    cmp rax,[rdx+B_NOW]
    ja bl_next

    test dword ptr [r11+M_FLAGS],G3_NEGATIVE
    jnz bl_negative

    or dword ptr [r8+BR_STATUS],G3_SUPPORTED

    inc dword ptr [r8+BR_POS_COUNT]

    mov eax,[r11+M_SCORE]

    cmp eax,[r8+BR_POS_SCORE]
    jbe bl_next

    mov [r8+BR_POS_SCORE],eax

    jmp bl_next

bl_negative:

    or dword ptr [r8+BR_STATUS],G3_REFUTED

    inc dword ptr [r8+BR_NEG_COUNT]

    mov eax,[r11+M_SCORE]

    cmp eax,[r8+BR_NEG_SCORE]
    jbe bl_next

    mov [r8+BR_NEG_SCORE],eax

bl_next:

    inc r10d
    jmp bl_loop

bl_done:

    mov eax,[r8+BR_STATUS]
    ret

bl_bad:

    mov eax,G3_INVALID
    ret

G3Belief ENDP

; ============================================================================
; F31/F32: METACOGNITIVE ASSESSMENT
;
; RCX = 24-byte reasoning report:
;   evidence classification
;   search complete: 0/1
;   positive strength
;   negative strength
;   work consumed
;   allocated budget
;
; RDX = 16-byte assessment output:
;   recommended next action
;   uncertainty score
;   original evidence classification
;   reserved
;
; Recommendations:
;   0 answer
;   1 gather information
;   2 resolve contradiction
;   3 allocate more reasoning
;
; Incomplete searches are never treated as complete answers.
; ============================================================================

G3Assess PROC

    test rcx,rcx
    jz ma_bad

    test rdx,rdx
    jz ma_bad

    mov r8d,[rcx+MC_STATUS]

    cmp r8d,G3_CONTRADICTED
    ja ma_bad

    mov r9d,[rcx+MC_COMPLETE]

    cmp r9d,1
    ja ma_bad

    mov r10d,[rcx+MC_POS]
    mov r11d,[rcx+MC_NEG]

    cmp r10d,G3_MAX_SCORE
    ja ma_bad

    cmp r11d,G3_MAX_SCORE
    ja ma_bad

    mov eax,[rcx+MC_USED]

    cmp eax,[rcx+MC_BUDGET]
    ja ma_bad

; Verify that scores agree with evidence classification.

    xor eax,eax

    test r10d,r10d
    jz ma_negative_bit

    or eax,G3_SUPPORTED

ma_negative_bit:

    test r11d,r11d
    jz ma_status_check

    or eax,G3_REFUTED

ma_status_check:

    cmp eax,r8d
    jne ma_bad

    mov [rdx+MR_REASON],r8d
    mov dword ptr [rdx+MR_RESERVED],0

    test r9d,r9d
    jz ma_incomplete

    cmp r8d,G3_CONTRADICTED
    je ma_disputed

    cmp r8d,G3_UNKNOWN
    je ma_unknown

    cmp r10d,r11d
    cmovb r10d,r11d

    mov eax,1000
    sub eax,r10d

    mov [rdx+MR_UNCERTAINTY],eax

; A policy threshold, not a calibrated probability.

    cmp r10d,650
    jb ma_weak

    mov eax,G3_ANSWER
    jmp ma_publish

ma_weak:

    mov eax,G3_GATHER
    jmp ma_publish

ma_incomplete:

    mov eax,G3_MORE_REASONING
    jmp ma_max_uncertainty

ma_disputed:

    mov eax,G3_RESOLVE
    jmp ma_max_uncertainty

ma_unknown:

    mov eax,G3_GATHER

ma_max_uncertainty:

    mov dword ptr [rdx+MR_UNCERTAINTY],1000

ma_publish:

    mov [rdx+MR_ACTION],eax
    ret

ma_bad:

    mov eax,G3_INVALID
    ret

G3Assess ENDP

; ============================================================================
; F33/F43: ACTIVE-LEARNING QUESTION SCHEDULING
;
; RCX = arena
; RDX = 48-byte question request:
;
;   +00 scope
;   +04 subject
;   +08 relation
;   +12 object
;   +16 source
;   +20 reason: 1 gather, 2 resolve, 3 more reasoning
;   +24 creation timestamp, QWORD
;   +32 earliest activation, QWORD
;   +40 priority, DWORD 1..1000
;   +44 reserved
;
; Creates an actual prospective-memory record.
; G3Attend mode 1 retrieves questions due for attention.
;
; The question is not automatically answered or executed.
; ============================================================================

G3QueueGap PROC FRAME

    push rbx
    .pushreg rbx

    sub rsp,60h
    .allocstack 60h

    .endprolog

    CHECK_MUTABLE qg_bad

    test rdx,rdx
    jz qg_bad

    mov eax,[rdx+20]

    cmp eax,G3_GATHER
    jb qg_bad

    cmp eax,G3_MORE_REASONING
    ja qg_bad

    mov rbx,rcx

    lea r10,[rsp+20h]

    ZERO64 r10

    mov dword ptr [r10+M_KIND],G3_PROSPECTIVE

    mov eax,[rdx]
    mov [r10+M_SCOPE],eax

    mov eax,[rdx+4]
    mov [r10+M_SUB],eax

    mov eax,[rdx+8]
    mov [r10+M_REL],eax

    mov eax,[rdx+12]
    mov [r10+M_OBJ],eax

    mov eax,[rdx+16]
    mov [r10+M_SOURCE],eax

    mov eax,[rdx+20]
    mov [r10+M_VALUE],rax

    mov rax,[rdx+24]
    mov [r10+M_STAMP],rax

    mov rax,[rdx+32]
    mov [r10+M_DUE],rax

    mov eax,[rdx+40]
    mov [r10+M_SCORE],eax

    mov rcx,rbx
    mov rdx,r10

    call G3PutMemory

    jmp qg_return

qg_bad:

    mov eax,G3_INVALID

qg_return:

    add rsp,60h

    pop rbx
    ret

G3QueueGap ENDP

; ============================================================================
; F37: ALTERNATIVE PROOF SELECTION
;
; RCX = array of 16-byte proof summaries
; EDX = proof count, maximum 1024
; R8D = scan budget
; R9  = 16-byte result:
;
; Each summary:
;   +0  proof identifier
;   +4  evidence strength
;   +8  proof depth
;   +12 flags
;
; Flags:
;   1 = caller-verified and eligible
;   2 = disputed
;   3 = verified but disputed
;   0 = unverified
;
; Selection:
;   higher strength
;   shorter proof
;   lower proof ID
;
; Result:
;   proof ID, strength, records scanned, complete
;
; This ranks trusted proof metadata supplied by Batch 1.
; It does not independently validate the underlying proof DAG.
; ============================================================================

G3RankProofs PROC FRAME

    PUSH7
    .endprolog

    test rcx,rcx
    jz rp_bad

    test r9,r9
    jz rp_bad

    cmp edx,G3_MAX_PROOFS
    ja rp_bad

    mov rbx,rcx
    mov r12d,edx
    mov r13d,r8d
    mov rdi,r9

    pxor xmm0,xmm0
    movdqu xmmword ptr [rdi],xmm0

    xor esi,esi
    mov r14d,0FFFFFFFFh

rp_loop:

    cmp esi,r12d
    jae rp_complete

    test r13d,r13d
    jz rp_done

    dec r13d

    inc dword ptr [rdi+8]

    mov eax,esi
    shl rax,4

    lea r15,[rbx+rax]

    cmp dword ptr [r15],0
    je rp_next

    cmp dword ptr [r15+12],1
    jne rp_next

    mov eax,[r15+4]

    test eax,eax
    jz rp_next

    cmp eax,G3_MAX_SCORE
    ja rp_next

    cmp dword ptr [rdi],0
    je rp_select

    cmp eax,[rdi+4]
    ja rp_select

    jb rp_next

    mov ecx,[r15+8]

    cmp ecx,r14d
    jb rp_select

    ja rp_next

    mov ecx,[r15]

    cmp ecx,[rdi]
    jae rp_next

rp_select:

    mov eax,[r15]
    mov [rdi],eax

    mov eax,[r15+4]
    mov [rdi+4],eax

    mov r14d,[r15+8]

rp_next:

    inc esi
    jmp rp_loop

rp_complete:

    mov dword ptr [rdi+12],1

rp_done:

    xor eax,eax

    cmp dword ptr [rdi],0
    setne al

    jmp rp_return

rp_bad:

    mov eax,G3_INVALID

rp_return:

    POP7
    ret

G3RankProofs ENDP

; ============================================================================
; F34/F35: RULE OBSERVATION ACQUISITION
;
; RCX = arena
; RDX = 32-byte rule observation
;
; Enforces training/holdout separation by scope and case ID.
;
; A case contributes at most one observation to a specific
; relational-chain candidate.
;
; Exact duplicate:
;   return 0
;
; Contradictory duplicate or partition conflict:
;   return -4
;
; Successful insertion:
;   return 1
; ============================================================================

G3PutCase PROC

    CHECK_MUTABLE pc_bad

    test rdx,rdx
    jz pc_bad

    cmp dword ptr [rdx+C_SCOPE],0
    je pc_bad

    cmp dword ptr [rdx+C_CASE],0
    je pc_bad

    mov eax,[rdx+C_SPLIT]

    cmp eax,G3_TRAIN
    je pc_fields

    cmp eax,G3_HOLDOUT
    jne pc_bad

pc_fields:

    cmp dword ptr [rdx+C_LEFT],0
    je pc_bad

    cmp dword ptr [rdx+C_RIGHT],0
    je pc_bad

    cmp dword ptr [rdx+C_OUT],0
    je pc_bad

    cmp dword ptr [rdx+C_SOURCE],0
    je pc_bad

    mov eax,[rdx+C_LABEL]

    cmp eax,G3_CONFIRM
    je pc_search_start

    cmp eax,G3_COUNTEREXAMPLE
    jne pc_bad

pc_search_start:

    xor r8d,r8d

pc_search:

    cmp r8d,[rcx+A_CASE_COUNT]
    jae pc_insert

    mov eax,r8d
    shl rax,5

    lea r9,[rcx+rax+A_CASES]

    mov rax,[rdx]

    cmp [r9],rax
    jne pc_next

; Same scope and case must remain in the same partition.

    mov eax,[rdx+C_SPLIT]

    cmp [r9+C_SPLIT],eax
    jne pc_conflict

    mov eax,[rdx+C_LEFT]
    cmp [r9+C_LEFT],eax
    jne pc_next

    mov eax,[rdx+C_RIGHT]
    cmp [r9+C_RIGHT],eax
    jne pc_next

    mov eax,[rdx+C_OUT]
    cmp [r9+C_OUT],eax
    jne pc_next

; Same case and rule must not be counted twice.

    mov eax,[rdx+C_LABEL]

    cmp [r9+C_LABEL],eax
    jne pc_conflict

    xor eax,eax
    ret

pc_next:

    inc r8d
    jmp pc_search

pc_insert:

    cmp r8d,G3_MAX_CASES
    jae pc_full

    mov eax,r8d
    shl rax,5

    lea r9,[rcx+rax+A_CASES]

    movdqu xmm0,xmmword ptr [rdx]
    movdqu xmm1,xmmword ptr [rdx+16]

    movdqu xmmword ptr [r9],xmm0
    movdqu xmmword ptr [r9+16],xmm1

    inc dword ptr [rcx+A_CASE_COUNT]

    inc qword ptr [rcx+A_REVISION]

    mov eax,1
    ret

pc_conflict:

    mov eax,G3_CONFLICT
    ret

pc_full:

    mov eax,G3_FULL
    ret

pc_bad:

    mov eax,G3_INVALID
    ret

G3PutCase ENDP

; ============================================================================
; F34: AUTOMATIC CANDIDATE RULE INDUCTION
;
; RCX = arena
; RDX = 16-byte mining request:
;
;   +0 scope
;   +4 minimum positive training observations
;   +8 minimum empirical precision, 1..1000
;   +12 work budget
;
; R8 = 32-byte result:
;
;   +0  left predicate
;   +4  right predicate
;   +8  proposed output predicate
;   +12 positive training count
;   +16 negative training count
;   +20 empirical precision
;   +24 work units consumed
;   +28 complete
;
; Candidate enumeration uses training observations only.
; Candidate scoring uses training observations only.
;
; Precision:
;   1000 * confirmed / (confirmed + refuted)
;
; Ranking:
;   higher precision
;   higher positive support
;   earlier encountered candidate on exact ties
;
; Return:
;   1 candidate discovered
;   0 no qualifying candidate encountered
;  -1 invalid
;
; An incomplete search can return a provisional candidate.
; ============================================================================

G3Mine PROC FRAME

    PUSH7

    sub rsp,30h
    .allocstack 30h

    .endprolog

    CHECK_A mn_bad

    test rdx,rdx
    jz mn_bad

    test r8,r8
    jz mn_bad

    cmp dword ptr [rdx],0
    je mn_bad

    mov eax,[rdx+4]

    test eax,eax
    jz mn_bad

    cmp eax,G3_MAX_CASES
    ja mn_bad

    mov eax,[rdx+8]

    test eax,eax
    jz mn_bad

    cmp eax,1000
    ja mn_bad

    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8

    pxor xmm0,xmm0

    movdqu xmmword ptr [rdi],xmm0
    movdqu xmmword ptr [rdi+16],xmm0

    xor r12d,r12d

    mov r14d,[rsi+12]

mn_outer:

    cmp r12d,[rbx+A_CASE_COUNT]
    jae mn_complete

    test r14d,r14d
    jz mn_done

    dec r14d

    mov eax,r12d
    shl rax,5

    lea r13,[rbx+rax+A_CASES]

    mov eax,[rsi]

    cmp [r13+C_SCOPE],eax
    jne mn_next

    cmp dword ptr [r13+C_SPLIT],G3_TRAIN
    jne mn_next

    cmp dword ptr [r13+C_LABEL],G3_CONFIRM
    jne mn_next

    mov dword ptr [rsp+20h],0
    mov dword ptr [rsp+24h],0

    xor r15d,r15d

mn_inner:

    cmp r15d,[rbx+A_CASE_COUNT]
    jae mn_score

    test r14d,r14d
    jz mn_done

    dec r14d

    mov eax,r15d
    shl rax,5

    lea r11,[rbx+rax+A_CASES]

    mov eax,[r13+C_SCOPE]

    cmp [r11+C_SCOPE],eax
    jne mn_inner_next

    cmp dword ptr [r11+C_SPLIT],G3_TRAIN
    jne mn_inner_next

    mov eax,[r13+C_LEFT]
    cmp [r11+C_LEFT],eax
    jne mn_inner_next

    mov eax,[r13+C_RIGHT]
    cmp [r11+C_RIGHT],eax
    jne mn_inner_next

    mov eax,[r13+C_OUT]
    cmp [r11+C_OUT],eax
    jne mn_inner_next

    cmp dword ptr [r11+C_LABEL],G3_CONFIRM
    jne mn_negative

    inc dword ptr [rsp+20h]
    jmp mn_inner_next

mn_negative:

    inc dword ptr [rsp+24h]

mn_inner_next:

    inc r15d
    jmp mn_inner

mn_score:

    mov eax,[rsp+20h]

    cmp eax,[rsi+4]
    jb mn_next

    mov ecx,eax

    add ecx,[rsp+24h]

    imul eax,eax,1000

    xor edx,edx
    div ecx

    cmp eax,[rsi+8]
    jb mn_next

    cmp dword ptr [rdi],0
    je mn_select

    cmp eax,[rdi+20]
    ja mn_select

    jb mn_next

    mov ecx,[rsp+20h]

    cmp ecx,[rdi+12]
    jbe mn_next

mn_select:

    mov [rdi+20],eax

    mov eax,[r13+C_LEFT]
    mov [rdi],eax

    mov eax,[r13+C_RIGHT]
    mov [rdi+4],eax

    mov eax,[r13+C_OUT]
    mov [rdi+8],eax

    mov eax,[rsp+20h]
    mov [rdi+12],eax

    mov eax,[rsp+24h]
    mov [rdi+16],eax

mn_next:

    inc r12d
    jmp mn_outer

mn_complete:

    mov dword ptr [rdi+28],1

mn_done:

    mov eax,[rsi+12]
    sub eax,r14d

    mov [rdi+24],eax

    xor eax,eax

    cmp dword ptr [rdi],0
    setne al

    jmp mn_return

mn_bad:

    mov eax,G3_INVALID

mn_return:

    add rsp,30h

    POP7
    ret

G3Mine ENDP

; ============================================================================
; F35: INDEPENDENT RULE FALSIFICATION
;
; RCX = arena
; RDX = 20-byte request:
;
;   scope
;   left predicate
;   right predicate
;   output predicate
;   minimum held-out confirmations
;
; R8 = 24-byte result:
;
;   +0  held-out confirmations
;   +4  held-out counterexamples
;   +8  total held-out observations
;   +12 precision
;   +16 rule status
;   +20 first counterexample case ID
;
; Strict universal-rule policy:
;   Any explicit held-out counterexample falsifies the candidate.
;
; Status:
;   0 insufficient observations
;   1 supported by available held-out examples
;   2 falsified
;
; Supported does not mean universally proven.
; ============================================================================

G3Falsify PROC

    CHECK_A fs_bad

    test rdx,rdx
    jz fs_bad

    test r8,r8
    jz fs_bad

    cmp dword ptr [rdx],0
    je fs_bad

    cmp dword ptr [rdx+4],0
    je fs_bad

    cmp dword ptr [rdx+8],0
    je fs_bad

    cmp dword ptr [rdx+12],0
    je fs_bad

    mov eax,[rdx+16]

    test eax,eax
    jz fs_bad

    cmp eax,G3_MAX_CASES
    ja fs_bad

    pxor xmm0,xmm0

    movdqu xmmword ptr [r8],xmm0
    mov qword ptr [r8+16],0

    xor r10d,r10d

fs_loop:

    cmp r10d,[rcx+A_CASE_COUNT]
    jae fs_done

    mov eax,r10d
    shl rax,5

    lea r11,[rcx+rax+A_CASES]

    cmp dword ptr [r11+C_SPLIT],G3_HOLDOUT
    jne fs_next

    mov eax,[rdx]
    cmp [r11+C_SCOPE],eax
    jne fs_next

    mov eax,[rdx+4]
    cmp [r11+C_LEFT],eax
    jne fs_next

    mov eax,[rdx+8]
    cmp [r11+C_RIGHT],eax
    jne fs_next

    mov eax,[rdx+12]
    cmp [r11+C_OUT],eax
    jne fs_next

    inc dword ptr [r8+8]

    cmp dword ptr [r11+C_LABEL],G3_CONFIRM
    jne fs_negative

    inc dword ptr [r8]
    jmp fs_next

fs_negative:

    inc dword ptr [r8+4]

    cmp dword ptr [r8+20],0
    jne fs_next

    mov eax,[r11+C_CASE]

    mov [r8+20],eax

fs_next:

    inc r10d
    jmp fs_loop

fs_done:

; Preserve minimum required confirmations before division.

    mov r9d,[rdx+16]

    mov ecx,[r8+8]

    test ecx,ecx
    jz fs_classify

    mov eax,[r8]

    imul eax,eax,1000

    xor edx,edx
    div ecx

    mov [r8+12],eax

fs_classify:

    cmp dword ptr [r8+4],0
    jne fs_falsified

    mov eax,[r8]

    cmp eax,r9d
    jb fs_unknown

    mov eax,G3_RULE_SUPPORTED
    jmp fs_publish

fs_falsified:

    mov eax,G3_RULE_FALSIFIED
    jmp fs_publish

fs_unknown:

    mov eax,G3_RULE_UNKNOWN

fs_publish:

    mov [r8+16],eax
    ret

fs_bad:

    mov eax,G3_INVALID
    ret

G3Falsify ENDP

; ============================================================================
; F44: EXPERIENCE-BASED CONCEPT DISAMBIGUATION
;
; RCX = arena
; RDX = 20-byte contextual meaning outcome:
;
;   scope
;   word ID
;   sense ID
;   contextual cue ID
;   confirmed: 0/1
;
; Stores actual caller-reported meaning selections.
;
; Maximum observations per contextual binding: 1,000,000.
; ============================================================================

G3SenseOutcome PROC

    CHECK_MUTABLE so_bad

    test rdx,rdx
    jz so_bad

    cmp dword ptr [rdx],0
    je so_bad

    cmp dword ptr [rdx+4],0
    je so_bad

    cmp dword ptr [rdx+8],0
    je so_bad

    cmp dword ptr [rdx+12],0
    je so_bad

    cmp dword ptr [rdx+16],1
    ja so_bad

    xor r8d,r8d

so_search:

    cmp r8d,[rcx+A_SENSE_COUNT]
    jae so_insert

    mov eax,r8d
    shl rax,5

    lea r9,[rcx+rax+A_SENSES]

    mov rax,[rdx]

    cmp [r9],rax
    jne so_next

    mov rax,[rdx+8]

    cmp [r9+8],rax
    je so_update

so_next:

    inc r8d
    jmp so_search

so_insert:

    cmp r8d,G3_MAX_SENSES
    jae so_full

    mov eax,r8d
    shl rax,5

    lea r9,[rcx+rax+A_SENSES]

    movdqu xmm0,xmmword ptr [rdx]

    movdqu xmmword ptr [r9],xmm0

    pxor xmm0,xmm0

    movdqu xmmword ptr [r9+16],xmm0

    inc dword ptr [rcx+A_SENSE_COUNT]

so_update:

    mov eax,[r9+S_SUCCESS]
    add eax,[r9+S_FAILURE]

    cmp eax,G3_MAX_OUTCOMES
    jae so_full

    cmp dword ptr [rdx+16],1
    je so_success

    inc dword ptr [r9+S_FAILURE]

    jmp so_publish

so_success:

    inc dword ptr [r9+S_SUCCESS]

so_publish:

    inc qword ptr [rcx+A_REVISION]

    mov eax,1
    ret

so_full:

    mov eax,G3_FULL
    ret

so_bad:

    mov eax,G3_INVALID
    ret

G3SenseOutcome ENDP

; ============================================================================
; F44: CONTEXTUAL MEANING RESOLUTION
;
; RCX = arena
; RDX = 12-byte request:
;       scope, word ID, contextual cue ID
;
; R8 = 16-byte result:
;      best sense ID
;      smoothed score
;      observation count
;      competing sense ID on tie
;
; Score:
;   1000 * (successes+1)/(observations+2)
;
; Returns:
;    1 contextual preference established
;    0 insufficient positive evidence
;   -2 tied competing meanings
;   -1 invalid
;
; Equal-strength competing senses require clarification.
; ============================================================================

G3Resolve PROC FRAME

    PUSH7
    .endprolog

    CHECK_A rs_bad

    test rdx,rdx
    jz rs_bad

    test r8,r8
    jz rs_bad

    cmp dword ptr [rdx],0
    je rs_bad

    cmp dword ptr [rdx+4],0
    je rs_bad

    cmp dword ptr [rdx+8],0
    je rs_bad

    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8

    pxor xmm0,xmm0
    movdqu xmmword ptr [rdi],xmm0

    xor r12d,r12d

rs_loop:

    cmp r12d,[rbx+A_SENSE_COUNT]
    jae rs_done

    mov eax,r12d
    shl rax,5

    lea r13,[rbx+rax+A_SENSES]

    mov eax,[rsi]
    cmp [r13+S_SCOPE],eax
    jne rs_next

    mov eax,[rsi+4]
    cmp [r13+S_WORD],eax
    jne rs_next

    mov eax,[rsi+8]
    cmp [r13+S_CUE],eax
    jne rs_next

    mov r14d,[r13+S_SUCCESS]

    add r14d,[r13+S_FAILURE]

    test r14d,r14d
    jz rs_next

    mov eax,[r13+S_SUCCESS]
    inc eax

    imul eax,eax,1000

    lea ecx,[r14+2]

    xor edx,edx
    div ecx

    cmp dword ptr [rdi],0
    je rs_select

    cmp eax,[rdi+4]
    ja rs_select

    jb rs_next

    mov ecx,[r13+S_SENSE]

    cmp ecx,[rdi]
    je rs_next

    mov [rdi+12],ecx

    jmp rs_next

rs_select:

    mov [rdi+4],eax

    mov eax,[r13+S_SENSE]

    mov [rdi],eax
    mov [rdi+8],r14d

    mov dword ptr [rdi+12],0

rs_next:

    inc r12d
    jmp rs_loop

rs_done:

    cmp dword ptr [rdi],0
    je rs_unknown

    cmp dword ptr [rdi+4],500
    jbe rs_unknown

    cmp dword ptr [rdi+12],0
    jne rs_ambiguous

    mov eax,1
    jmp rs_return

rs_ambiguous:

    mov eax,G3_AMBIGUOUS
    jmp rs_return

rs_unknown:

    xor eax,eax
    jmp rs_return

rs_bad:

    mov eax,G3_INVALID

rs_return:

    POP7
    ret

G3Resolve ENDP

; ============================================================================
; F45: COMPOSITIONAL GENERALIZATION
;
; RCX = arena
; RDX = 24-byte composition request:
;
;   +0  scope
;   +4  first component
;   +8  second component
;   +12 target composite
;   +16 observation timestamp, QWORD
;
; R8 = 24-byte result:
;
;   +0 candidate relation
;   +4 candidate object
;   +8 candidate strength
;   +12 source rows inspected
;   +16 complete
;   +20 reserved
;
; Finds shared properties supported by both components.
; Excludes contradicted component properties.
; Excludes properties already supported or refuted for target.
;
; Candidate strength = weaker component's evidence strength.
;
; Important:
;   A shared component property does not logically guarantee
;   that the composite possesses that property.
;
; This generates an explicit hypothesis for later evaluation.
; It does not assert that hypothesis as a fact.
;
; All scans are bounded by G3_MAX_MEMORY.
; ============================================================================

G3Compose PROC FRAME

    PUSH7

    sub rsp,60h
    .allocstack 60h

    .endprolog

    CHECK_A cg_bad

    test rdx,rdx
    jz cg_bad

    test r8,r8
    jz cg_bad

    cmp dword ptr [rdx],0
    je cg_bad

    mov eax,[rdx+4]

    test eax,eax
    jz cg_bad

    cmp dword ptr [rdx+8],0
    je cg_bad

    cmp dword ptr [rdx+12],0
    je cg_bad

    cmp eax,[rdx+8]
    je cg_bad

    cmp eax,[rdx+12]
    je cg_bad

    mov eax,[rdx+8]

    cmp eax,[rdx+12]
    je cg_bad

    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8

    pxor xmm0,xmm0

    movdqu xmmword ptr [rdi],xmm0
    mov qword ptr [rdi+16],0

    mov r15d,[rsi]

    mov [rsp+20h+B_SCOPE],r15d

    mov rax,[rsi+16]
    mov [rsp+20h+B_NOW],rax

    xor r12d,r12d

cg_loop:

    cmp r12d,[rbx+A_MEMORY_COUNT]
    jae cg_done

    inc dword ptr [rdi+12]

    mov eax,r12d
    shl rax,6

    lea r13,[rbx+rax+A_MEMORY]

    cmp dword ptr [r13+M_KIND],G3_SEMANTIC
    jne cg_next

    cmp [r13+M_SCOPE],r15d
    jne cg_next

    mov eax,[rsi+4]

    cmp [r13+M_SUB],eax
    jne cg_next

    test dword ptr [r13+M_FLAGS],G3_NEGATIVE
    jnz cg_next

; Verify positive knowledge about the first component.

    mov [rsp+20h+B_SUB],eax

    mov eax,[r13+M_REL]

    mov [rsp+20h+B_REL],eax

    mov eax,[r13+M_OBJ]

    mov [rsp+20h+B_OBJ],eax

    mov rcx,rbx

    lea rdx,[rsp+20h]
    lea r8,[rsp+40h]

    call G3Belief

    cmp eax,G3_SUPPORTED
    jne cg_next

    mov r14d,[rsp+40h+BR_POS_SCORE]

; Verify the shared property in the second component.

    mov eax,[rsi+8]

    mov [rsp+20h+B_SUB],eax

    mov rcx,rbx

    lea rdx,[rsp+20h]
    lea r8,[rsp+40h]

    call G3Belief

    cmp eax,G3_SUPPORTED
    jne cg_next

    mov eax,[rsp+40h+BR_POS_SCORE]

    cmp r14d,eax
    cmova r14d,eax

; Do not transfer a property when the target already has evidence.

    mov eax,[rsi+12]

    mov [rsp+20h+B_SUB],eax

    mov rcx,rbx

    lea rdx,[rsp+20h]
    lea r8,[rsp+40h]

    call G3Belief

    cmp eax,G3_UNKNOWN
    jne cg_next

    cmp r14d,[rdi+8]
    jbe cg_next

    mov eax,[r13+M_REL]
    mov [rdi],eax

    mov eax,[r13+M_OBJ]
    mov [rdi+4],eax

    mov [rdi+8],r14d

cg_next:

    inc r12d
    jmp cg_loop

cg_done:

    mov dword ptr [rdi+16],1

    xor eax,eax

    cmp dword ptr [rdi],0
    setne al

    jmp cg_return

cg_bad:

    mov eax,G3_INVALID

cg_return:

    add rsp,60h

    POP7
    ret

G3Compose ENDP

; ============================================================================
; RESOURCE AND REVISION REPORTING
;
; RCX = arena
; RDX = 32-byte result:
;
;   memory count
;   case count
;   sense count
;   reserved
;   revision
;   epoch
; ============================================================================

G3Stats PROC

    CHECK_A st_bad

    test rdx,rdx
    jz st_bad

    mov eax,[rcx+A_MEMORY_COUNT]

    mov [rdx],eax

    mov eax,[rcx+A_CASE_COUNT]

    mov [rdx+4],eax

    mov eax,[rcx+A_SENSE_COUNT]

    mov [rdx+8],eax

    mov dword ptr [rdx+12],0

    mov rax,[rcx+A_REVISION]

    mov [rdx+16],rax

    mov rax,[rcx+A_EPOCH]

    mov [rdx+24],rax

    mov eax,1
    ret

st_bad:

    mov eax,G3_INVALID
    ret

G3Stats ENDP

; ============================================================================
; F31-F45: NATIVE BEHAVIORAL ACCEPTANCE
;
; Test fixtures are never loaded automatically into production.
; ============================================================================

.const

ALIGN 8

; Semantic facts.

TestSemanticA:

    dd G3_SEMANTIC,1
    dd 10,100,20,501
    dd 900,0
    dq 10,0,0,0

TestSemanticB:

    dd G3_SEMANTIC,1
    dd 11,100,20,502
    dd 800,0
    dq 10,0,0,0

TestNegative:

    dd G3_SEMANTIC,1
    dd 10,100,20,503
    dd 950,G3_NEGATIVE
    dq 20,0,0,0

TestOtherScope:

    dd G3_SEMANTIC,2
    dd 10,100,20,504
    dd 1000,G3_NEGATIVE
    dq 10,0,0,0

; Working memory.

TestWorking:

    dd G3_WORKING,1
    dd 10,101,30,601
    dd 700,0
    dq 20,0,99,0

; Two distinct episodes.

TestEpisodeA:

    dd G3_EPISODIC,1
    dd 10,102,40,602
    dd 600,0
    dq 21,0,100,0

TestEpisodeB:

    dd G3_EPISODIC,1
    dd 10,102,40,602
    dd 800,0
    dq 22,0,200,0

; Procedural knowledge.

TestProcedure:

    dd G3_PROCEDURAL,1
    dd 500,103,700,603
    dd 850,0
    dq 23,0,300,0

; Active-learning question.

TestGap:

    dd 1,10,100,20
    dd 604,G3_RESOLVE
    dq 24,30
    dd 950,0

; Belief request.

TestBelief:

    dd 1,10,100,20
    dq 50

; Composition request.

TestCompose:

    dd 1,10,11,12
    dq 50

; Metacognitive evidence reports.

TestMetaUnknown:

    dd G3_UNKNOWN,1,0,0,500,1000

TestMetaConflict:

    dd G3_CONTRADICTED,1,900,950,500,1000

TestMetaPartial:

    dd G3_SUPPORTED,0,900,0,1000,1000

TestMetaSupported:

    dd G3_SUPPORTED,1,900,0,500,1000

; Proof alternatives.

TestProofs:

    dd 1,700,2,1
    dd 2,900,3,1
    dd 3,1000,1,3
    dd 4,900,2,1

; Training observations.

Train1:

    dd 1,1,G3_TRAIN
    dd 100,101,102,G3_CONFIRM,900

Train2:

    dd 1,2,G3_TRAIN
    dd 100,101,102,G3_CONFIRM,901

Train3:

    dd 1,3,G3_TRAIN
    dd 100,101,102,G3_CONFIRM,902

Train4:

    dd 1,4,G3_TRAIN
    dd 100,101,105,G3_CONFIRM,903

Train5:

    dd 1,5,G3_TRAIN
    dd 100,101,105,G3_COUNTEREXAMPLE,904

; Independent held-out observations.

Holdout1:

    dd 1,10,G3_HOLDOUT
    dd 100,101,102,G3_CONFIRM,905

Holdout2:

    dd 1,11,G3_HOLDOUT
    dd 100,101,102,G3_CONFIRM,906

HoldoutNegative:

    dd 1,12,G3_HOLDOUT
    dd 100,101,102,G3_COUNTEREXAMPLE,907

; Intentional partition violation.

LeakedCase:

    dd 1,1,G3_HOLDOUT
    dd 100,101,102,G3_CONFIRM,908

TestMining:

    dd 1,2,750,10000

TestFalsification:

    dd 1,100,101,102,2

; Contextual sense experience.

SenseA:

    dd 1,1000,2000,3000,1

SenseB:

    dd 1,1000,2001,3000,0

SenseC:

    dd 1,1000,2001,3001,1

SenseRequestA:

    dd 1,1000,3000

SenseRequestB:

    dd 1,1000,3001

; ============================================================================
; TEST MACROS
; ============================================================================

EXPECT MACRO expected

    cmp eax,expected
    jne test_failed

ENDM

PUT_MEMORY MACRO fixture

    mov rcx,rbx
    lea rdx,fixture

    call G3PutMemory

    test eax,eax
    jle test_failed

ENDM

PUT_CASE MACRO fixture

    mov rcx,rbx
    lea rdx,fixture

    call G3PutCase

    EXPECT 1

ENDM

SENSE_OUTCOME MACRO fixture

    mov rcx,rbx
    lea rdx,fixture

    call G3SenseOutcome

    EXPECT 1

ENDM

ASSESS MACRO fixture

    lea rcx,fixture
    lea rdx,[rsp+80h]

    call G3Assess

ENDM

.code

; ============================================================================
; G3SelfTest
;
; RCX = caller-owned 14400-byte test arena
;
; Return:
;   0 all executed checks passed
;   1-15 first failed behavioral stage
;
; Locals:
;   40h-6Fh attention request
;   80h-9Fh result
;   A0h-DFh memory record
;   E0h-FFh statistics
; ============================================================================

G3SelfTest PROC FRAME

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

    sub rsp,100h
    .allocstack 100h

    .endprolog

    mov rbx,rcx

; ----------------------------------------------------------------------------
; Stage 01: Arena initialization
; ----------------------------------------------------------------------------

    mov r12d,1

    test rbx,rbx
    jz test_failed

    mov rcx,rbx
    mov edx,100

    call G3Init

    EXPECT 1

    cmp dword ptr [rbx+A_MEMORY_COUNT],0
    jne test_failed

    cmp qword ptr [rbx+A_REVISION],1
    jne test_failed

; ----------------------------------------------------------------------------
; Stage 02: Independent memory categories
; ----------------------------------------------------------------------------

    mov r12d,2

    PUT_MEMORY TestSemanticA
    PUT_MEMORY TestSemanticB
    PUT_MEMORY TestOtherScope

    PUT_MEMORY TestWorking

    PUT_MEMORY TestEpisodeA
    PUT_MEMORY TestEpisodeB

    PUT_MEMORY TestProcedure

    cmp dword ptr [rbx+A_MEMORY_COUNT],7
    jne test_failed

; ----------------------------------------------------------------------------
; Stage 03: Scope-aware belief evaluation
; ----------------------------------------------------------------------------

    mov r12d,3

    mov rcx,rbx
    lea rdx,TestBelief

    lea r8,[rsp+80h]

    call G3Belief

    EXPECT G3_SUPPORTED

    cmp dword ptr [rsp+80h+BR_POS_SCORE],900
    jne test_failed

    cmp dword ptr [rsp+80h+BR_NEG_COUNT],0
    jne test_failed

; ----------------------------------------------------------------------------
; Stage 04: Compositional hypothesis generation
; ----------------------------------------------------------------------------

    mov r12d,4

    mov rcx,rbx
    lea rdx,TestCompose

    lea r8,[rsp+80h]

    call G3Compose

    EXPECT 1

    cmp dword ptr [rsp+80h],100
    jne test_failed

    cmp dword ptr [rsp+84h],20
    jne test_failed

    cmp dword ptr [rsp+88h],800
    jne test_failed

; Hypothesis generation must not modify authoritative memory.

    cmp dword ptr [rbx+A_MEMORY_COUNT],7
    jne test_failed

; ----------------------------------------------------------------------------
; Stage 05: Contradiction detection and belief revision
; ----------------------------------------------------------------------------

    mov r12d,5

    PUT_MEMORY TestNegative

    mov rcx,rbx
    lea rdx,TestBelief

    lea r8,[rsp+80h]

    call G3Belief

    EXPECT G3_CONTRADICTED

    cmp dword ptr [rsp+80h+BR_POS_SCORE],900
    jne test_failed

    cmp dword ptr [rsp+80h+BR_NEG_SCORE],950
    jne test_failed

; A contradicted component cannot generate the shared hypothesis.

    mov rcx,rbx
    lea rdx,TestCompose

    lea r8,[rsp+80h]

    call G3Compose

    EXPECT 0

; ----------------------------------------------------------------------------
; Stage 06: Metacognitive knowledge-gap detection
; ----------------------------------------------------------------------------

    mov r12d,6

    ASSESS TestMetaUnknown

    EXPECT G3_GATHER

    cmp dword ptr [rsp+80h+MR_UNCERTAINTY],1000
    jne test_failed

    ASSESS TestMetaConflict

    EXPECT G3_RESOLVE

    ASSESS TestMetaPartial

    EXPECT G3_MORE_REASONING

    ASSESS TestMetaSupported

    EXPECT G3_ANSWER

    cmp dword ptr [rsp+80h+MR_UNCERTAINTY],100
    jne test_failed

; ----------------------------------------------------------------------------
; Stage 07: Active-learning question scheduling
; ----------------------------------------------------------------------------

    mov r12d,7

    mov rcx,rbx
    lea rdx,TestGap

    call G3QueueGap

    test eax,eax
    jle test_failed

    cmp dword ptr [rbx+A_MEMORY_COUNT],9
    jne test_failed

; ----------------------------------------------------------------------------
; Stage 08: Prospective memory and activation time
; ----------------------------------------------------------------------------

    mov r12d,8

    lea rdi,[rsp+40h]

    xor eax,eax
    mov ecx,6

    cld
    rep stosq

    mov dword ptr [rsp+40h+AT_SCOPE],1
    mov dword ptr [rsp+40h+AT_KIND],G3_PROSPECTIVE

    mov qword ptr [rsp+40h+AT_NOW],29

    mov dword ptr [rsp+40h+AT_MODE],1
    mov dword ptr [rsp+40h+AT_BUDGET],128

    mov rax,[rbx+A_REVISION]

    mov [rsp+40h+AT_REVISION],rax

    mov rcx,rbx

    lea rdx,[rsp+40h]
    lea r8,[rsp+80h]

    call G3Attend

    EXPECT 0

; The question becomes eligible at timestamp 30.

    mov qword ptr [rsp+40h+AT_NOW],30

    mov rcx,rbx

    lea rdx,[rsp+40h]
    lea r8,[rsp+80h]

    call G3Attend

    EXPECT 1

    cmp dword ptr [rsp+80h+AR_SCORE],950
    jne test_failed

; ----------------------------------------------------------------------------
; Stage 09: Revision-bound memory retrieval
; ----------------------------------------------------------------------------

    mov r12d,9

    mov edx,[rsp+80h+AR_INDEX]

    mov r8,[rsp+80h+AR_REVISION]

    mov rcx,rbx

    lea r9,[rsp+0A0h]

    call G3ReadMemory

    EXPECT 1

    cmp dword ptr [rsp+0A0h+M_KIND],G3_PROSPECTIVE
    jne test_failed

    cmp qword ptr [rsp+0A0h+M_VALUE],G3_RESOLVE
    jne test_failed

; Mark the actual prospective record completed.

    mov dword ptr [rsp+0A0h+M_FLAGS],G3_DONE

    mov rcx,rbx

    lea rdx,[rsp+0A0h]

    call G3PutMemory

    test eax,eax
    jle test_failed

; The old attention request must now be rejected.

    mov rcx,rbx

    lea rdx,[rsp+40h]
    lea r8,[rsp+80h]

    call G3Attend

    EXPECT G3_INVALID

; Refresh the revision and confirm the completed question is absent.

    mov rax,[rbx+A_REVISION]

    mov [rsp+40h+AT_REVISION],rax

    mov rcx,rbx

    lea rdx,[rsp+40h]
    lea r8,[rsp+80h]

    call G3Attend

    EXPECT 0

; ----------------------------------------------------------------------------
; Stage 10: Alternative proof selection
; ----------------------------------------------------------------------------

    mov r12d,10

    lea rcx,TestProofs

    mov edx,4
    mov r8d,4

    lea r9,[rsp+80h]

    call G3RankProofs

    EXPECT 1

; Proof 3 is stronger numerically but disputed.
; Proof 4 defeats proof 2 using the shorter-depth tie-break.

    cmp dword ptr [rsp+80h],4
    jne test_failed

    cmp dword ptr [rsp+84h],900
    jne test_failed

    cmp dword ptr [rsp+8Ch],1
    jne test_failed

; ----------------------------------------------------------------------------
; Stage 11: Training and holdout isolation
; ----------------------------------------------------------------------------

    mov r12d,11

    PUT_CASE Train1
    PUT_CASE Train2
    PUT_CASE Train3
    PUT_CASE Train4
    PUT_CASE Train5

    PUT_CASE Holdout1
    PUT_CASE Holdout2

    mov rcx,rbx
    lea rdx,LeakedCase

    call G3PutCase

    EXPECT G3_CONFLICT

; Duplicate observations cannot inflate support.

    mov rcx,rbx
    lea rdx,Train1

    call G3PutCase

    EXPECT 0

    cmp dword ptr [rbx+A_CASE_COUNT],7
    jne test_failed

; ----------------------------------------------------------------------------
; Stage 12: Automatic candidate rule discovery
; ----------------------------------------------------------------------------

    mov r12d,12

    mov rcx,rbx
    lea rdx,TestMining

    lea r8,[rsp+80h]

    call G3Mine

    EXPECT 1

    cmp dword ptr [rsp+80h],100
    jne test_failed

    cmp dword ptr [rsp+84h],101
    jne test_failed

    cmp dword ptr [rsp+88h],102
    jne test_failed

; Training count must exclude held-out confirmations.

    cmp dword ptr [rsp+8Ch],3
    jne test_failed

    cmp dword ptr [rsp+90h],0
    jne test_failed

    cmp dword ptr [rsp+94h],1000
    jne test_failed

    cmp dword ptr [rsp+9Ch],1
    jne test_failed

; ----------------------------------------------------------------------------
; Stage 13: Rule falsification
; ----------------------------------------------------------------------------

    mov r12d,13

    mov rcx,rbx
    lea rdx,TestFalsification

    lea r8,[rsp+80h]

    call G3Falsify

    EXPECT G3_RULE_SUPPORTED

    cmp dword ptr [rsp+80h],2
    jne test_failed

    PUT_CASE HoldoutNegative

    mov rcx,rbx
    lea rdx,TestFalsification

    lea r8,[rsp+80h]

    call G3Falsify

    EXPECT G3_RULE_FALSIFIED

    cmp dword ptr [rsp+84h],1
    jne test_failed

    cmp dword ptr [rsp+94h],12
    jne test_failed

; ----------------------------------------------------------------------------
; Stage 14: Contextual concept disambiguation
; ----------------------------------------------------------------------------

    mov r12d,14

    SENSE_OUTCOME SenseA
    SENSE_OUTCOME SenseA
    SENSE_OUTCOME SenseB
    SENSE_OUTCOME SenseC

    mov rcx,rbx

    lea rdx,SenseRequestA
    lea r8,[rsp+80h]

    call G3Resolve

    EXPECT 1

    cmp dword ptr [rsp+80h],2000
    jne test_failed

    cmp dword ptr [rsp+84h],750
    jne test_failed

    mov rcx,rbx

    lea rdx,SenseRequestB
    lea r8,[rsp+80h]

    call G3Resolve

    EXPECT 1

    cmp dword ptr [rsp+80h],2001
    jne test_failed

; ----------------------------------------------------------------------------
; Stage 15: Selective memory removal and capacity reporting
; ----------------------------------------------------------------------------

    mov r12d,15

    mov rcx,rbx

    mov edx,1
    mov r8d,G3_SEMANTIC
    mov r9d,503

    call G3Forget

    EXPECT 1

    mov rcx,rbx
    lea rdx,TestBelief

    lea r8,[rsp+80h]

    call G3Belief

    EXPECT G3_SUPPORTED

; Previously excluded hypothesis can now be reconsidered.

    mov rcx,rbx
    lea rdx,TestCompose

    lea r8,[rsp+80h]

    call G3Compose

    EXPECT 1

    mov rcx,rbx
    lea rdx,[rsp+0E0h]

    call G3Stats

    EXPECT 1

    cmp dword ptr [rsp+0E0h],8
    jne test_failed

    cmp dword ptr [rsp+0E4h],8
    jne test_failed

    cmp dword ptr [rsp+0E8h],3
    jne test_failed

; All executed behavioral checks passed.

    xor eax,eax
    jmp test_return

test_failed:

    mov eax,r12d

test_return:

    add rsp,100h

    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

G3SelfTest ENDP

END