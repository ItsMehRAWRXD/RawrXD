; ============================================================================
; GENESIS FRONTIER BATCH 02 OF 04
; F16-F30: SEMANTIC AND CONTEXTUAL INTELLIGENCE
;
; Architecture: Microsoft x64 MASM
; Imports:      NONE
; CRT:          NONE
; Transformers: NONE
; Allocation:   Caller-owned memory
;
; LANGUAGE GRAMMAR
;
;   subject predicate object
;   subject not predicate object
;   does subject predicate object
;   does subject not predicate object
;
;   "it" resolves to the preceding subject or object according
;   to its position in the sentence.
;
; Vocabulary is dynamically registered. It is not restricted
; to hard-coded domain nouns or predicates.
;
; All operations on an arena must be serialized by the caller.
; Buffers must be valid, sufficiently sized and nonoverlapping.
; Epochs must be unique across initialization and restoration.
;
; Time intervals are unsigned, half-open: [begin,end).
; UINT64_MAX can represent an open-ended interval.
;
; Evidence strengths are heuristic scores, not probabilities.
; ============================================================================

OPTION CASEMAP:NONE

PUBLIC G2Init
PUBLIC G2Context
PUBLIC G2Bind
PUBLIC G2Lookup
PUBLIC G2Parse
PUBLIC G2Observe
PUBLIC G2CloseFact
PUBLIC G2At
PUBLIC G2Consolidate
PUBLIC G2Hypothesis
PUBLIC G2Compare
PUBLIC G2Outcome
PUBLIC G2Choose
PUBLIC G2PutGoal
PUBLIC G2Plan
PUBLIC G2Render
PUBLIC G2ProofText
PUBLIC G2RecordEval
PUBLIC G2EvalReport
PUBLIC G2CRC64
PUBLIC G2Pack
PUBLIC G2Restore
PUBLIC G2SelfTest

PUBLIC G2ArenaBytes
PUBLIC G2SnapshotBytes

EXTERN CopyZ:PROC

; ============================================================================
; CONSTANTS
; ============================================================================

G2_MAGIC        EQU 047324131h
G2_CTX_MAGIC    EQU 047324331h
G2_SNAP_MAGIC   EQU 047325331h

G2_VERSION      EQU 1

G2_MAX_WORDS    EQU 128
G2_MAX_FACTS    EQU 128
G2_MAX_METHODS  EQU 64
G2_MAX_GOALS    EQU 64
G2_MAX_EVAL     EQU 128

G2_MAX_LEAVES   EQU 64
G2_MAX_DEPTH    EQU 16
G2_MAX_SHARED   EQU 32

G2_ENTITY       EQU 1
G2_RELATION     EQU 2

G2_POSITIVE     EQU 1
G2_NEGATIVE     EQU 2

G2_UNKNOWN      EQU 0
G2_SUPPORTED    EQU 1
G2_REFUTED      EQU 2
G2_CONTRADICTED EQU 3

G2_ASSERTION    EQU 1
G2_QUESTION     EQU 2

G2_INVALID      EQU -1
G2_AMBIGUOUS    EQU -2
G2_NO_REFERENT  EQU -3
G2_FULL         EQU -4
G2_BUDGET       EQU -5
G2_CYCLE        EQU -6

; ============================================================================
; ARENA HEADER
; ============================================================================

A_MAGIC         EQU 0
A_VERSION       EQU 4
A_REVISION      EQU 8
A_WORDS         EQU 16
A_FACTS         EQU 20
A_METHODS       EQU 24
A_GOALS         EQU 28
A_EVALS         EQU 32
A_EPOCH         EQU 40

A_HEADER        EQU 64

; ============================================================================
; VOCABULARY RECORD: 64 BYTES
; ============================================================================

V_LENGTH        EQU 0
V_ROLE          EQU 4
V_MEANING       EQU 8
V_TEXT          EQU 16

V_BYTES         EQU 64

A_VOCAB         EQU A_HEADER

; ============================================================================
; TEMPORAL FACT: 48 BYTES
;
; subject, relation, object, sign, strength, source,
; begin timestamp, end timestamp, reserved.
; ============================================================================

F_SUB           EQU 0
F_REL           EQU 4
F_OBJ           EQU 8
F_SIGN          EQU 12
F_SCORE         EQU 16
F_SOURCE        EQU 20
F_BEGIN         EQU 24
F_END           EQU 32

F_BYTES         EQU 48

A_FACT_TABLE    EQU A_VOCAB + G2_MAX_WORDS * V_BYTES

; ============================================================================
; LEARNED STRATEGY: 32 BYTES
; ============================================================================

M_GOAL          EQU 0
M_ACTION        EQU 4
M_SUCCESS       EQU 8
M_FAILURE       EQU 12
M_COST          EQU 16

M_BYTES         EQU 32

A_METHOD_TABLE  EQU A_FACT_TABLE + G2_MAX_FACTS * F_BYTES

; ============================================================================
; GOAL DECOMPOSITION RULE: 16 BYTES
;
; Objective -> prerequisite A -> prerequisite B
; ============================================================================

D_GOAL          EQU 0
D_LEFT          EQU 4
D_RIGHT         EQU 8
D_SOURCE        EQU 12

D_BYTES         EQU 16

A_GOAL_TABLE    EQU A_METHOD_TABLE + G2_MAX_METHODS * M_BYTES

; ============================================================================
; LONGITUDINAL EVALUATION RECORD: 24 BYTES
; ============================================================================

E_SUITE         EQU 0
E_CASE          EQU 4
E_EXPECTED      EQU 8
E_BASELINE      EQU 12
E_CANDIDATE     EQU 16

E_BYTES         EQU 24

A_EVAL_TABLE    EQU A_GOAL_TABLE + G2_MAX_GOALS * D_BYTES

G2_ARENA_BYTES  EQU A_EVAL_TABLE + G2_MAX_EVAL * E_BYTES

; ============================================================================
; CONVERSATION CONTEXT: 32 BYTES
; ============================================================================

C_MAGIC         EQU 0
C_SUB           EQU 4
C_OBJ           EQU 8
C_OWNER         EQU 16
C_EPOCH         EQU 24

C_BYTES         EQU 32

; ============================================================================
; PARSED SENTENCE: 32 BYTES
; ============================================================================

P_KIND          EQU 0
P_SUB           EQU 4
P_REL           EQU 8
P_OBJ           EQU 12
P_SIGN          EQU 16
P_ERROR_TOKEN   EQU 20
P_MEANING_A     EQU 24
P_MEANING_B     EQU 28

P_BYTES         EQU 32

; ============================================================================
; TEMPORAL QUERY: 24 BYTES
;
; DWORD subject, relation, object, reserved
; QWORD timestamp
;
; Result: 16 bytes
;   status, positive score, negative score, matching record count
; ============================================================================

T_SUB           EQU 0
T_REL           EQU 4
T_OBJ           EQU 8
T_TIME          EQU 16

T_STATUS        EQU 0
T_POS_SCORE     EQU 4
T_NEG_SCORE     EQU 8
T_MATCHES       EQU 12

; ============================================================================
; SNAPSHOT HEADER: 32 BYTES
; ============================================================================

H_MAGIC         EQU 0
H_VERSION       EQU 4
H_LENGTH        EQU 8
H_CRC           EQU 16
H_RESERVED      EQU 24

H_BYTES         EQU 32

G2_SNAPSHOT_BYTES EQU H_BYTES + G2_ARENA_BYTES

; ============================================================================
; VALIDATION MACROS
; ============================================================================

CHECK_A MACRO failure
    test rcx,rcx
    jz failure

    cmp dword ptr [rcx+A_MAGIC],G2_MAGIC
    jne failure

    cmp dword ptr [rcx+A_VERSION],G2_VERSION
    jne failure

    cmp dword ptr [rcx+A_WORDS],G2_MAX_WORDS
    ja failure

    cmp dword ptr [rcx+A_FACTS],G2_MAX_FACTS
    ja failure

    cmp dword ptr [rcx+A_METHODS],G2_MAX_METHODS
    ja failure

    cmp dword ptr [rcx+A_GOALS],G2_MAX_GOALS
    ja failure

    cmp dword ptr [rcx+A_EVALS],G2_MAX_EVAL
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

FOLD_AL MACRO
    LOCAL folded

    cmp al,'A'
    jb folded

    cmp al,'Z'
    ja folded

    add al,32

folded:
ENDM

; ============================================================================
; EXPORTED SIZES
; ============================================================================

.const

ALIGN 8

G2ArenaBytes    dq G2_ARENA_BYTES
G2SnapshotBytes dq G2_SNAPSHOT_BYTES

TextSupported   db "Supported: ",0
TextRefuted     db "Refuted: ",0
TextDisputed    db "Contradicted: ",0
TextUnknown     db "Unknown: ",0

TextSpace       db " ",0
TextPeriod      db ".",0
TextBecause     db " because ",0
TextAnd         db " and ",0

.code

; ============================================================================
; BASIC NATIVE UTILITIES
; ============================================================================

; RCX = destination
; RDX = source
; RAX = cursor at terminating zero


; ----------------------------------------------------------------------------
; ValidWord
;
; RCX = null-terminated vocabulary spelling
;
; Allowed:
;   ASCII letters, digits, underscore, hyphen
;
; Returns length 1..47, or zero.
; Reads at most 48 bytes.
; ----------------------------------------------------------------------------

ValidWord PROC

    test rcx,rcx
    jz vw_bad

    xor edx,edx

vw_loop:

    cmp edx,48
    jae vw_bad

    mov al,[rcx+rdx]

    test al,al
    jz vw_end

    FOLD_AL

    cmp al,'a'
    jb vw_other

    cmp al,'z'
    jbe vw_next

vw_other:

    cmp al,'0'
    jb vw_symbol

    cmp al,'9'
    jbe vw_next

vw_symbol:

    cmp al,'_'
    je vw_next

    cmp al,'-'
    jne vw_bad

vw_next:

    inc edx
    jmp vw_loop

vw_end:

    mov eax,edx
    ret

vw_bad:

    xor eax,eax
    ret

ValidWord ENDP

; ----------------------------------------------------------------------------
; ValidateFact
; RCX = temporal fact record
; ----------------------------------------------------------------------------

ValidateFact PROC

    test rcx,rcx
    jz vf_bad

    cmp dword ptr [rcx+F_SUB],0
    je vf_bad

    cmp dword ptr [rcx+F_REL],0
    je vf_bad

    cmp dword ptr [rcx+F_OBJ],0
    je vf_bad

    cmp dword ptr [rcx+F_SOURCE],0
    je vf_bad

    mov eax,[rcx+F_SIGN]

    cmp eax,G2_POSITIVE
    je vf_score

    cmp eax,G2_NEGATIVE
    jne vf_bad

vf_score:

    mov eax,[rcx+F_SCORE]

    test eax,eax
    jz vf_bad

    cmp eax,1000
    ja vf_bad

    mov rax,[rcx+F_BEGIN]

    cmp rax,[rcx+F_END]
    jae vf_bad

    mov eax,1
    ret

vf_bad:

    xor eax,eax
    ret

ValidateFact ENDP

; ----------------------------------------------------------------------------
; Disjoint
;
; RCX = first address
; RDX = first length
; R8  = second address
; R9  = second length
;
; Return 1 when regions do not overlap.
; ----------------------------------------------------------------------------

Disjoint PROC

    cmp rcx,r8
    jb dj_first

    mov rax,rcx
    sub rax,r8

    cmp rax,r9
    jb dj_bad

    mov eax,1
    ret

dj_first:

    mov rax,r8
    sub rax,rcx

    cmp rax,rdx
    jb dj_bad

    mov eax,1
    ret

dj_bad:

    xor eax,eax
    ret

Disjoint ENDP

; ============================================================================
; F16/F17 - ARENA INITIALIZATION
;
; RCX = arena
; RDX = unique nonzero epoch
; ============================================================================

G2Init PROC FRAME

    push rdi
    .pushreg rdi
    .endprolog

    test rcx,rcx
    jz gi_bad

    test rdx,rdx
    jz gi_bad

    mov r10,rcx
    mov rdi,rcx

    xor eax,eax
    mov ecx,G2_ARENA_BYTES / 8

    cld
    rep stosq

    mov dword ptr [r10+A_MAGIC],G2_MAGIC
    mov dword ptr [r10+A_VERSION],G2_VERSION

    mov qword ptr [r10+A_REVISION],1
    mov [r10+A_EPOCH],rdx

    mov eax,1
    pop rdi
    ret

gi_bad:

    mov eax,G2_INVALID
    pop rdi
    ret

G2Init ENDP

; ============================================================================
; F19 - CONVERSATION CONTEXT INITIALIZATION
;
; RCX = arena
; RDX = 32-byte conversation context
; ============================================================================

G2Context PROC

    CHECK_A gc_bad

    test rdx,rdx
    jz gc_bad

    pxor xmm0,xmm0

    movdqu xmmword ptr [rdx],xmm0
    movdqu xmmword ptr [rdx+16],xmm0

    mov dword ptr [rdx+C_MAGIC],G2_CTX_MAGIC
    mov [rdx+C_OWNER],rcx

    mov rax,[rcx+A_EPOCH]
    mov [rdx+C_EPOCH],rax

    mov eax,1
    ret

gc_bad:

    mov eax,G2_INVALID
    ret

G2Context ENDP

; ============================================================================
; F16/F17 - DYNAMIC VOCABULARY AND SEMANTIC BINDING
;
; RCX = arena
; RDX = spelling
; R8D = semantic meaning ID
; R9D = role: entity or relation
;
; Different spellings can map to the same meaning.
; The same spelling can map to several meanings.
; Exact duplicate bindings do not consume additional storage.
;
; Returns:
;   positive vocabulary index
;   -1 invalid
;   -4 full
; ============================================================================

G2Bind PROC FRAME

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

    sub rsp,20h
    .allocstack 20h
    .endprolog

    CHECK_MUTABLE gb_bad

    test rdx,rdx
    jz gb_bad

    test r8d,r8d
    jz gb_bad

    cmp r9d,G2_ENTITY
    je gb_valid

    cmp r9d,G2_RELATION
    jne gb_bad

gb_valid:

    mov rbx,rcx
    mov rsi,rdx
    mov r12d,r8d
    mov r13d,r9d

    mov rcx,rsi
    call ValidWord

    test eax,eax
    jz gb_bad

    mov r14d,eax
    xor r15d,r15d

gb_search:

    cmp r15d,[rbx+A_WORDS]
    jae gb_insert

    mov eax,r15d
    shl rax,6

    lea rdi,[rbx+rax+A_VOCAB]

    cmp [rdi+V_LENGTH],r14d
    jne gb_next

    cmp [rdi+V_ROLE],r13d
    jne gb_next

    cmp [rdi+V_MEANING],r12d
    jne gb_next

    xor ecx,ecx

gb_compare:

    cmp ecx,r14d
    jae gb_existing

    mov al,[rsi+rcx]
    FOLD_AL

    cmp al,[rdi+rcx+V_TEXT]
    jne gb_next

    inc ecx
    jmp gb_compare

gb_next:

    inc r15d
    jmp gb_search

gb_existing:

    lea eax,[r15+1]
    jmp gb_return

gb_insert:

    cmp r15d,G2_MAX_WORDS
    jae gb_full

    mov eax,r15d
    shl rax,6

    lea rdi,[rbx+rax+A_VOCAB]

    pxor xmm0,xmm0

    movdqu xmmword ptr [rdi],xmm0
    movdqu xmmword ptr [rdi+16],xmm0
    movdqu xmmword ptr [rdi+32],xmm0
    movdqu xmmword ptr [rdi+48],xmm0

    mov [rdi+V_LENGTH],r14d
    mov [rdi+V_ROLE],r13d
    mov [rdi+V_MEANING],r12d

    xor ecx,ecx

gb_copy:

    cmp ecx,r14d
    jae gb_publish

    mov al,[rsi+rcx]
    FOLD_AL

    mov [rdi+rcx+V_TEXT],al

    inc ecx
    jmp gb_copy

gb_publish:

    inc dword ptr [rbx+A_WORDS]
    inc qword ptr [rbx+A_REVISION]

    lea eax,[r15+1]
    jmp gb_return

gb_full:

    mov eax,G2_FULL
    jmp gb_return

gb_bad:

    mov eax,G2_INVALID

gb_return:

    add rsp,20h

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

G2Bind ENDP

; ============================================================================
; F20 - LEXICAL RESOLUTION AND AMBIGUITY DETECTION
;
; RCX = arena
; RDX = spelling
; R8D = requested role
; R9  = two DWORD meaning IDs
;
; Return:
;   1  unique meaning
;   0  unknown spelling in requested role
;  -2  at least two distinct meanings
;  -1  invalid
;
; The first two distinct meanings are returned for clarification.
; ============================================================================

G2Lookup PROC FRAME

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

    sub rsp,20h
    .allocstack 20h
    .endprolog

    CHECK_A gl_bad

    test rdx,rdx
    jz gl_bad

    test r9,r9
    jz gl_bad

    cmp r8d,G2_ENTITY
    je gl_valid

    cmp r8d,G2_RELATION
    jne gl_bad

gl_valid:

    mov rbx,rcx
    mov rsi,rdx
    mov r12d,r8d
    mov r13,r9

    mov qword ptr [r13],0

    mov rcx,rsi
    call ValidWord

    test eax,eax
    jz gl_bad

    mov r14d,eax
    xor r15d,r15d

gl_loop:

    cmp r15d,[rbx+A_WORDS]
    jae gl_done

    mov eax,r15d
    shl rax,6

    lea rdi,[rbx+rax+A_VOCAB]

    cmp [rdi+V_ROLE],r12d
    jne gl_next

    cmp [rdi+V_LENGTH],r14d
    jne gl_next

    xor ecx,ecx

gl_compare:

    cmp ecx,r14d
    jae gl_match

    mov al,[rsi+rcx]
    FOLD_AL

    cmp al,[rdi+rcx+V_TEXT]
    jne gl_next

    inc ecx
    jmp gl_compare

gl_match:

    mov eax,[rdi+V_MEANING]

    cmp dword ptr [r13],0
    je gl_first

    cmp [r13],eax
    je gl_next

    mov [r13+4],eax

    mov eax,G2_AMBIGUOUS
    jmp gl_return

gl_first:

    mov [r13],eax

gl_next:

    inc r15d
    jmp gl_loop

gl_done:

    xor eax,eax

    cmp dword ptr [r13],0
    setne al

    jmp gl_return

gl_bad:

    mov eax,G2_INVALID

gl_return:

    add rsp,20h

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

G2Lookup ENDP

; ============================================================================
; F18 - BOUNDED TOKENIZATION
;
; RCX = input string
; RDX = 240-byte token buffer, five slots of 48 bytes
;
; Return 1..5 tokens, or -1.
;
; Space and tab delimit tokens.
; ASCII case is normalized.
; Input maximum: 255 characters.
; ============================================================================

Tokenize PROC

    xor r8d,r8d
    xor r9d,r9d
    xor r10d,r10d

tok_loop:

    cmp r10d,256
    jae tok_bad

    mov al,[rcx+r10]

    test al,al
    jz tok_end

    inc r10d

    cmp al,32
    je tok_space

    cmp al,9
    je tok_space

    cmp r9d,5
    jae tok_bad

    cmp r8d,47
    jae tok_bad

    FOLD_AL

    mov [rdx+r8],al
    inc r8d

    jmp tok_loop

tok_space:

    test r8d,r8d
    jz tok_loop

    mov byte ptr [rdx+r8],0

    inc r9d
    add rdx,48
    xor r8d,r8d

    jmp tok_loop

tok_end:

    test r8d,r8d
    jz tok_count

    mov byte ptr [rdx+r8],0
    inc r9d

tok_count:

    test r9d,r9d
    jz tok_bad

    mov eax,r9d
    ret

tok_bad:

    mov eax,G2_INVALID
    ret

Tokenize ENDP

; ============================================================================
; F19 - CONTEXTUAL ENTITY RESOLUTION
;
; RCX = arena
; RDX = normalized token
; R8D = previous contextual entity
; R9  = meaning output pair
; ============================================================================

ResolveEntity PROC

    cmp word ptr [rdx],7469h
    jne re_lookup

    cmp byte ptr [rdx+2],0
    jne re_lookup

    mov qword ptr [r9],0

    test r8d,r8d
    jz re_missing

    mov [r9],r8d

    mov eax,1
    ret

re_missing:

    mov eax,G2_NO_REFERENT
    ret

re_lookup:

    mov r8d,G2_ENTITY
    jmp G2Lookup

ResolveEntity ENDP

; ============================================================================
; F18/F19/F20 - SENTENCE COMPREHENSION
;
; RCX = arena
; RDX = conversation context
; R8  = input string
; R9  = parsed sentence output, 32 bytes
;
; Supports dynamically registered subject-predicate-object sentences.
; Context is updated only after successful complete interpretation.
;
; Return:
;   1  complete interpretation
;   0  unknown word
;  -1  invalid grammar/context
;  -2  ambiguous meaning
;  -3  missing contextual referent
; ============================================================================

G2Parse PROC FRAME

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

    sub rsp,140h
    .allocstack 140h
    .endprolog

    CHECK_A gp_bad

    test rdx,rdx
    jz gp_bad

    test r8,r8
    jz gp_bad

    test r9,r9
    jz gp_bad

    cmp dword ptr [rdx+C_MAGIC],G2_CTX_MAGIC
    jne gp_bad

    cmp [rdx+C_OWNER],rcx
    jne gp_bad

    mov rax,[rcx+A_EPOCH]

    cmp [rdx+C_EPOCH],rax
    jne gp_bad

    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r9

    pxor xmm0,xmm0

    movdqu xmmword ptr [rdi],xmm0
    movdqu xmmword ptr [rdi+16],xmm0

    mov dword ptr [rdi+P_KIND],G2_ASSERTION
    mov dword ptr [rdi+P_SIGN],G2_POSITIVE

    lea r13,[rsp+40h]

    mov rcx,r8
    mov rdx,r13

    call Tokenize

    cmp eax,3
    jl gp_bad

    mov r15d,eax
    xor r14d,r14d

; Optional question prefix: does

    cmp dword ptr [r13],73656F64h
    jne gp_subject_count

    cmp byte ptr [r13+4],0
    jne gp_subject_count

    mov dword ptr [rdi+P_KIND],G2_QUESTION
    inc r14d

gp_subject_count:

    mov eax,r15d
    sub eax,r14d

    cmp eax,3
    jb gp_bad

    cmp eax,4
    ja gp_bad

; Resolve subject.

    imul eax,r14d,48

    mov rcx,rbx
    lea rdx,[r13+rax]

    mov r8d,[rsi+C_SUB]
    lea r9,[rdi+P_MEANING_A]

    call ResolveEntity

    cmp eax,1
    jne gp_resolution_failure

    mov eax,[rdi+P_MEANING_A]
    mov [rdi+P_SUB],eax

    inc r14d

; Optional negative polarity: not

    imul eax,r14d,48

    cmp dword ptr [r13+rax],00746F6Eh
    jne gp_relation

    mov dword ptr [rdi+P_SIGN],G2_NEGATIVE

    inc r14d

gp_relation:

    mov eax,r15d
    sub eax,r14d

    cmp eax,2
    jne gp_bad

    imul eax,r14d,48

    mov rcx,rbx
    lea rdx,[r13+rax]

    mov r8d,G2_RELATION
    lea r9,[rdi+P_MEANING_A]

    call G2Lookup

    cmp eax,1
    jne gp_resolution_failure

    mov eax,[rdi+P_MEANING_A]
    mov [rdi+P_REL],eax

    inc r14d

; Resolve object.

    imul eax,r14d,48

    mov rcx,rbx
    lea rdx,[r13+rax]

    mov r8d,[rsi+C_OBJ]
    lea r9,[rdi+P_MEANING_A]

    call ResolveEntity

    cmp eax,1
    jne gp_resolution_failure

    mov eax,[rdi+P_MEANING_A]
    mov [rdi+P_OBJ],eax

; Commit successful conversational context.

    mov eax,[rdi+P_SUB]
    mov [rsi+C_SUB],eax

    mov eax,[rdi+P_OBJ]
    mov [rsi+C_OBJ],eax

    mov qword ptr [rdi+P_MEANING_A],0

    mov eax,1
    jmp gp_return

gp_resolution_failure:

    lea ecx,[r14+1]
    mov [rdi+P_ERROR_TOKEN],ecx

    jmp gp_return

gp_bad:

    mov eax,G2_INVALID

gp_return:

    add rsp,140h

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

G2Parse ENDP

; ============================================================================
; F21/F25 - TEMPORAL KNOWLEDGE ACQUISITION
;
; RCX = arena
; RDX = 48-byte fact
;
; Identical proposition, source, polarity and interval:
;   update the existing strength.
;
; Otherwise:
;   append a separate observation.
;
; Returns one-based fact index, or negative error.
; ============================================================================

G2Observe PROC FRAME

    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi

    sub rsp,20h
    .allocstack 20h
    .endprolog

    CHECK_MUTABLE go_bad

    mov rbx,rcx
    mov rsi,rdx

    mov rcx,rsi
    call ValidateFact

    test eax,eax
    jz go_bad

    xor r8d,r8d

go_search:

    cmp r8d,[rbx+A_FACTS]
    jae go_insert

    imul eax,r8d,F_BYTES

    lea rdi,[rbx+rax+A_FACT_TABLE]

    mov rax,[rsi]
    cmp [rdi],rax
    jne go_next

    mov rax,[rsi+8]
    cmp [rdi+8],rax
    jne go_next

    mov eax,[rsi+F_SOURCE]
    cmp [rdi+F_SOURCE],eax
    jne go_next

    mov rax,[rsi+F_BEGIN]
    cmp [rdi+F_BEGIN],rax
    jne go_next

    mov rax,[rsi+F_END]
    cmp [rdi+F_END],rax
    jne go_next

    mov eax,[rsi+F_SCORE]
    mov [rdi+F_SCORE],eax

    jmp go_publish

go_next:

    inc r8d
    jmp go_search

go_insert:

    cmp r8d,G2_MAX_FACTS
    jae go_full

    imul eax,r8d,F_BYTES

    lea rdi,[rbx+rax+A_FACT_TABLE]

    movdqu xmm0,xmmword ptr [rsi]
    movdqu xmm1,xmmword ptr [rsi+16]
    movdqu xmm2,xmmword ptr [rsi+32]

    movdqu xmmword ptr [rdi],xmm0
    movdqu xmmword ptr [rdi+16],xmm1
    movdqu xmmword ptr [rdi+32],xmm2

    mov qword ptr [rdi+40],0

    inc dword ptr [rbx+A_FACTS]

go_publish:

    inc qword ptr [rbx+A_REVISION]

    lea eax,[r8+1]
    jmp go_return

go_full:

    mov eax,G2_FULL
    jmp go_return

go_bad:

    mov eax,G2_INVALID

go_return:

    add rsp,20h

    pop rdi
    pop rsi
    pop rbx
    ret

G2Observe ENDP

; ============================================================================
; F21 - CLOSE A TEMPORAL KNOWLEDGE INTERVAL
;
; RCX = arena
; EDX = one-based fact index
; R8  = new ending timestamp
; R9  = expected arena revision
;
; Old indexes cannot be used after unrelated arena mutations.
; ============================================================================

G2CloseFact PROC

    CHECK_MUTABLE cf_bad

    cmp [rcx+A_REVISION],r9
    jne cf_bad

    test edx,edx
    jz cf_bad

    cmp edx,[rcx+A_FACTS]
    ja cf_bad

    dec edx

    imul eax,edx,F_BYTES

    lea r10,[rcx+rax+A_FACT_TABLE]

    cmp r8,[r10+F_BEGIN]
    jbe cf_bad

    cmp r8,[r10+F_END]
    ja cf_bad

    mov [r10+F_END],r8

    inc qword ptr [rcx+A_REVISION]

    mov eax,1
    ret

cf_bad:

    mov eax,G2_INVALID
    ret

G2CloseFact ENDP

; ============================================================================
; F21 - HISTORICAL AND CURRENT KNOWLEDGE QUERY
;
; RCX = arena
; RDX = temporal query, 24 bytes
; R8  = result, 16 bytes
;
; Returns four-state evidence classification.
; Positive and negative observations remain independent.
; ============================================================================

G2At PROC

    CHECK_A at_bad

    test rdx,rdx
    jz at_bad

    test r8,r8
    jz at_bad

    cmp dword ptr [rdx+T_SUB],0
    je at_bad

    cmp dword ptr [rdx+T_REL],0
    je at_bad

    cmp dword ptr [rdx+T_OBJ],0
    je at_bad

    pxor xmm0,xmm0
    movdqu xmmword ptr [r8],xmm0

    xor r10d,r10d

at_loop:

    cmp r10d,[rcx+A_FACTS]
    jae at_done

    imul eax,r10d,F_BYTES

    lea r11,[rcx+rax+A_FACT_TABLE]

    mov eax,[rdx+T_SUB]
    cmp [r11+F_SUB],eax
    jne at_next

    mov eax,[rdx+T_REL]
    cmp [r11+F_REL],eax
    jne at_next

    mov eax,[rdx+T_OBJ]
    cmp [r11+F_OBJ],eax
    jne at_next

    mov rax,[rdx+T_TIME]

    cmp rax,[r11+F_BEGIN]
    jb at_next

    cmp rax,[r11+F_END]
    jae at_next

    inc dword ptr [r8+T_MATCHES]

    cmp dword ptr [r11+F_SIGN],G2_POSITIVE
    je at_positive

    cmp dword ptr [r11+F_SIGN],G2_NEGATIVE
    jne at_next

    or dword ptr [r8+T_STATUS],G2_REFUTED

    mov eax,[r11+F_SCORE]

    cmp eax,[r8+T_NEG_SCORE]
    jbe at_next

    mov [r8+T_NEG_SCORE],eax
    jmp at_next

at_positive:

    or dword ptr [r8+T_STATUS],G2_SUPPORTED

    mov eax,[r11+F_SCORE]

    cmp eax,[r8+T_POS_SCORE]
    jbe at_next

    mov [r8+T_POS_SCORE],eax

at_next:

    inc r10d
    jmp at_loop

at_done:

    mov eax,[r8+T_STATUS]
    ret

at_bad:

    mov eax,G2_INVALID
    ret

G2At ENDP

; ============================================================================
; F25 - KNOWLEDGE CONSOLIDATION
;
; RCX = arena
;
; Merge overlapping or adjacent intervals only when:
;   subject, relation, object, polarity, score and source
;   are identical.
;
; Different sources and different evidence strengths remain separate.
;
; Returns number of redundant records removed.
; ============================================================================

G2Consolidate PROC FRAME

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

    CHECK_MUTABLE co_bad

    mov rbx,rcx
    xor r14d,r14d

co_restart:

    xor r12d,r12d

co_outer:

    cmp r12d,[rbx+A_FACTS]
    jae co_done

    imul eax,r12d,F_BYTES

    lea rsi,[rbx+rax+A_FACT_TABLE]

    lea r13d,[r12+1]

co_inner:

    cmp r13d,[rbx+A_FACTS]
    jae co_next_outer

    imul eax,r13d,F_BYTES

    lea rdi,[rbx+rax+A_FACT_TABLE]

    mov rax,[rsi]
    cmp [rdi],rax
    jne co_next_inner

    mov rax,[rsi+8]
    cmp [rdi+8],rax
    jne co_next_inner

    mov rax,[rsi+16]
    cmp [rdi+16],rax
    jne co_next_inner

; Check interval adjacency or overlap.

    mov rax,[rsi+F_BEGIN]

    cmp rax,[rdi+F_END]
    ja co_next_inner

    mov rax,[rdi+F_BEGIN]

    cmp rax,[rsi+F_END]
    ja co_next_inner

; Merge the earlier start and later end.

    mov rax,[rdi+F_BEGIN]

    cmp rax,[rsi+F_BEGIN]
    jae co_end_time

    mov [rsi+F_BEGIN],rax

co_end_time:

    mov rax,[rdi+F_END]

    cmp rax,[rsi+F_END]
    jbe co_drop

    mov [rsi+F_END],rax

co_drop:

    mov eax,[rbx+A_FACTS]
    dec eax

    mov [rbx+A_FACTS],eax

    imul eax,eax,F_BYTES

    lea r15,[rbx+rax+A_FACT_TABLE]

    movdqu xmm0,xmmword ptr [r15]
    movdqu xmm1,xmmword ptr [r15+16]
    movdqu xmm2,xmmword ptr [r15+32]

    movdqu xmmword ptr [rdi],xmm0
    movdqu xmmword ptr [rdi+16],xmm1
    movdqu xmmword ptr [rdi+32],xmm2

    pxor xmm0,xmm0

    movdqu xmmword ptr [r15],xmm0
    movdqu xmmword ptr [r15+16],xmm0
    movdqu xmmword ptr [r15+32],xmm0

    inc r14d

; Restart because interval expansion may enable another merge.

    jmp co_restart

co_next_inner:

    inc r13d
    jmp co_inner

co_next_outer:

    inc r12d
    jmp co_outer

co_done:

    test r14d,r14d
    jz co_result

    inc qword ptr [rbx+A_REVISION]

co_result:

    mov eax,r14d
    jmp co_return

co_bad:

    mov eax,G2_INVALID

co_return:

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

G2Consolidate ENDP

; ============================================================================
; F22 - CAUSAL HYPOTHESIS EVIDENCE
;
; RCX = arena
; RDX = two DWORD predicates: proposed cause, proposed effect
; R8  = four DWORD counters:
;       total positive effect records
;       effects with earlier matching cause
;       effects with later matching cause
;       effects with neither
;
; Events are matched by subject and object.
; Each effect record contributes at most once to each counter.
;
; Temporal precedence is evidence for a hypothesis, NOT proof
; of causation. Confounds and intervention data are not inferred.
; ============================================================================

G2Hypothesis PROC FRAME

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

    CHECK_A hy_bad

    test rdx,rdx
    jz hy_bad

    test r8,r8
    jz hy_bad

    mov eax,[rdx]

    test eax,eax
    jz hy_bad

    cmp dword ptr [rdx+4],0
    je hy_bad

    cmp eax,[rdx+4]
    je hy_bad

    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8

    pxor xmm0,xmm0
    movdqu xmmword ptr [rdi],xmm0

    xor r12d,r12d

hy_effect:

    cmp r12d,[rbx+A_FACTS]
    jae hy_done

    imul eax,r12d,F_BYTES

    lea r13,[rbx+rax+A_FACT_TABLE]

    cmp dword ptr [r13+F_SIGN],G2_POSITIVE
    jne hy_next_effect

    mov eax,[rsi+4]

    cmp [r13+F_REL],eax
    jne hy_next_effect

    inc dword ptr [rdi]

    xor r14d,r14d
    xor r15d,r15d

hy_cause:

    cmp r14d,[rbx+A_FACTS]
    jae hy_count

    imul eax,r14d,F_BYTES

    lea r11,[rbx+rax+A_FACT_TABLE]

    cmp dword ptr [r11+F_SIGN],G2_POSITIVE
    jne hy_next_cause

    mov eax,[rsi]
    cmp [r11+F_REL],eax
    jne hy_next_cause

    mov eax,[r13+F_SUB]
    cmp [r11+F_SUB],eax
    jne hy_next_cause

    mov eax,[r13+F_OBJ]
    cmp [r11+F_OBJ],eax
    jne hy_next_cause

    mov rax,[r11+F_END]

    cmp rax,[r13+F_BEGIN]
    ja hy_reverse

    or r15d,1

hy_reverse:

    mov rax,[r13+F_END]

    cmp rax,[r11+F_BEGIN]
    ja hy_next_cause

    or r15d,2

hy_next_cause:

    inc r14d
    jmp hy_cause

hy_count:

    test r15d,1
    jz hy_reverse_count

    inc dword ptr [rdi+4]

hy_reverse_count:

    test r15d,2
    jz hy_neither

    inc dword ptr [rdi+8]

hy_neither:

    test r15d,r15d
    jnz hy_next_effect

    inc dword ptr [rdi+12]

hy_next_effect:

    inc r12d
    jmp hy_effect

hy_done:

    mov eax,1
    jmp hy_return

hy_bad:

    mov eax,G2_INVALID

hy_return:

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

G2Hypothesis ENDP

; ============================================================================
; F23/F24 - ANALOGY AND COMMON-PROPERTY ABSTRACTION
;
; RCX = arena
; RDX = request:
;       DWORD source entity
;       DWORD target entity
;       QWORD timestamp
;
; R8 = 272-byte output:
;      +0  shared property count
;      +4  candidate transferred relation
;      +8  candidate transferred object
;      +12 shared output truncated flag
;      +16 shared properties, 32 pairs of relation/object
;
; An analogy candidate is emitted only when at least one shared
; property exists and the proposed target property is unknown.
;
; No hypothetical property is committed automatically.
; Contradicted properties are excluded.
; ============================================================================

G2Compare PROC FRAME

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

    sub rsp,60h
    .allocstack 60h
    .endprolog

    CHECK_A cmp_bad

    test rdx,rdx
    jz cmp_bad

    test r8,r8
    jz cmp_bad

    mov r14d,[rdx]
    mov r15d,[rdx+4]

    test r14d,r14d
    jz cmp_bad

    test r15d,r15d
    jz cmp_bad

    cmp r14d,r15d
    je cmp_bad

    mov rbx,rcx
    mov rsi,rdx

    mov [rsp+50h],r8

    mov rdi,r8

    xor eax,eax
    mov ecx,34

    cld
    rep stosq

    mov rdi,[rsp+50h]

    mov rax,[rsi+8]
    mov [rsp+20h+T_TIME],rax

    mov dword ptr [rsp+2Ch],0

    xor r12d,r12d

cmp_fact:

    cmp r12d,[rbx+A_FACTS]
    jae cmp_done

    imul eax,r12d,F_BYTES

    lea r13,[rbx+rax+A_FACT_TABLE]

    cmp [r13+F_SUB],r14d
    jne cmp_next

    cmp dword ptr [r13+F_SIGN],G2_POSITIVE
    jne cmp_next

; Verify the source property at the requested timestamp.

    mov [rsp+20h+T_SUB],r14d

    mov eax,[r13+F_REL]
    mov [rsp+20h+T_REL],eax

    mov eax,[r13+F_OBJ]
    mov [rsp+20h+T_OBJ],eax

    mov rcx,rbx

    lea rdx,[rsp+20h]
    lea r8,[rsp+38h]

    call G2At

    cmp eax,G2_SUPPORTED
    jne cmp_next

; Compare the same property against the target entity.

    mov [rsp+20h+T_SUB],r15d

    mov rcx,rbx
    lea rdx,[rsp+20h]
    lea r8,[rsp+38h]

    call G2At

    cmp eax,G2_SUPPORTED
    je cmp_shared

    cmp eax,G2_UNKNOWN
    jne cmp_next

; Save the first unsupported transfer candidate.

    cmp dword ptr [rdi+4],0
    jne cmp_next

    mov eax,[r13+F_REL]
    mov [rdi+4],eax

    mov eax,[r13+F_OBJ]
    mov [rdi+8],eax

    jmp cmp_next

cmp_shared:

; Deduplicate the shared property list.

    xor ecx,ecx

cmp_unique:

    cmp ecx,[rdi]
    jae cmp_append

    mov eax,[r13+F_REL]

    cmp [rdi+rcx*8+16],eax
    jne cmp_unique_next

    mov eax,[r13+F_OBJ]

    cmp [rdi+rcx*8+20],eax
    je cmp_next

cmp_unique_next:

    inc ecx
    jmp cmp_unique

cmp_append:

    cmp ecx,G2_MAX_SHARED
    jae cmp_truncated

    mov eax,[r13+F_REL]
    mov [rdi+rcx*8+16],eax

    mov eax,[r13+F_OBJ]
    mov [rdi+rcx*8+20],eax

    inc dword ptr [rdi]

    jmp cmp_next

cmp_truncated:

    mov dword ptr [rdi+12],1

cmp_next:

    inc r12d
    jmp cmp_fact

cmp_done:

    cmp dword ptr [rdi],0
    jne cmp_success

; No common evidence: withdraw the analogy candidate.

    mov dword ptr [rdi+4],0
    mov dword ptr [rdi+8],0

cmp_success:

    mov eax,1
    jmp cmp_return

cmp_bad:

    mov eax,G2_INVALID

cmp_return:

    add rsp,60h

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

G2Compare ENDP

; ============================================================================
; F26 - EXPERIENCE-BASED STRATEGY LEARNING
;
; RCX = arena
; RDX = outcome:
;       goal ID
;       strategy ID
;       success: 0 or 1
;       observed cost
;
; Accumulates real caller-reported outcomes.
; Each strategy supports up to 1,000,000 observations.
; ============================================================================

G2Outcome PROC

    CHECK_MUTABLE out_bad

    test rdx,rdx
    jz out_bad

    cmp dword ptr [rdx],0
    je out_bad

    cmp dword ptr [rdx+4],0
    je out_bad

    cmp dword ptr [rdx+8],1
    ja out_bad

    xor r8d,r8d

out_search:

    cmp r8d,[rcx+A_METHODS]
    jae out_new

    mov eax,r8d
    shl rax,5

    lea r9,[rcx+rax+A_METHOD_TABLE]

    mov rax,[rdx]

    cmp [r9],rax
    je out_update

    inc r8d
    jmp out_search

out_new:

    cmp r8d,G2_MAX_METHODS
    jae out_full

    mov eax,r8d
    shl rax,5

    lea r9,[rcx+rax+A_METHOD_TABLE]

    pxor xmm0,xmm0

    movdqu xmmword ptr [r9],xmm0
    movdqu xmmword ptr [r9+16],xmm0

    mov rax,[rdx]
    mov [r9],rax

    inc dword ptr [rcx+A_METHODS]

out_update:

    mov eax,[r9+M_SUCCESS]
    add eax,[r9+M_FAILURE]

    cmp eax,1000000
    jae out_full

    cmp dword ptr [rdx+8],1
    je out_success

    inc dword ptr [r9+M_FAILURE]
    jmp out_cost

out_success:

    inc dword ptr [r9+M_SUCCESS]

out_cost:

    mov eax,[rdx+12]

    add [r9+M_COST],rax

    inc qword ptr [rcx+A_REVISION]

    lea eax,[r8+1]
    ret

out_full:

    mov eax,G2_FULL
    ret

out_bad:

    mov eax,G2_INVALID
    ret

G2Outcome ENDP

; ============================================================================
; F26 - ADAPTIVE STRATEGY RANKING
;
; RCX = arena
; EDX = goal ID
; R8  = 16-byte result:
;       chosen strategy
;       smoothed success score, 0..1000
;       mean observed cost
;       observation count
;
; Score = 1000 * (successes + 1) / (observations + 2)
;
; Tie-break:
;   lower mean cost, then lower strategy ID.
;
; Return 1 selected, 0 no experience, -1 invalid.
; ============================================================================

G2Choose PROC FRAME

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

    CHECK_A ch_bad

    test edx,edx
    jz ch_bad

    test r8,r8
    jz ch_bad

    mov rbx,rcx
    mov r12d,edx
    mov rdi,r8

    pxor xmm0,xmm0
    movdqu xmmword ptr [rdi],xmm0

    xor r13d,r13d

ch_loop:

    cmp r13d,[rbx+A_METHODS]
    jae ch_done

    mov eax,r13d
    shl rax,5

    lea rsi,[rbx+rax+A_METHOD_TABLE]

    cmp [rsi+M_GOAL],r12d
    jne ch_next

    mov r14d,[rsi+M_SUCCESS]
    add r14d,[rsi+M_FAILURE]

    test r14d,r14d
    jz ch_next

    mov eax,[rsi+M_SUCCESS]
    inc eax

    imul eax,eax,1000

    lea ecx,[r14+2]

    xor edx,edx
    div ecx

    mov r15d,eax

    mov rax,[rsi+M_COST]

    mov ecx,r14d

    xor edx,edx
    div rcx

    mov r10d,eax

    cmp dword ptr [rdi],0
    je ch_select

    cmp r15d,[rdi+4]
    ja ch_select

    jb ch_next

    cmp r10d,[rdi+8]
    jb ch_select

    ja ch_next

    mov eax,[rsi+M_ACTION]

    cmp eax,[rdi]
    jae ch_next

ch_select:

    mov eax,[rsi+M_ACTION]
    mov [rdi],eax

    mov [rdi+4],r15d
    mov [rdi+8],r10d
    mov [rdi+12],r14d

ch_next:

    inc r13d
    jmp ch_loop

ch_done:

    xor eax,eax

    cmp dword ptr [rdi],0
    setne al

    jmp ch_return

ch_bad:

    mov eax,G2_INVALID

ch_return:

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

G2Choose ENDP

; ============================================================================
; F27 - RUNTIME GOAL DECOMPOSITION RULES
;
; RCX = arena
; RDX = 16-byte rule:
;       goal, first prerequisite, second prerequisite, source
;
; One authoritative decomposition per goal.
; Existing recipes can be corrected.
; ============================================================================

G2PutGoal PROC

    CHECK_MUTABLE pg_bad

    test rdx,rdx
    jz pg_bad

    mov eax,[rdx+D_GOAL]

    test eax,eax
    jz pg_bad

    cmp dword ptr [rdx+D_LEFT],0
    je pg_bad

    cmp dword ptr [rdx+D_RIGHT],0
    je pg_bad

    cmp dword ptr [rdx+D_SOURCE],0
    je pg_bad

    cmp eax,[rdx+D_LEFT]
    je pg_bad

    cmp eax,[rdx+D_RIGHT]
    je pg_bad

    xor r8d,r8d

pg_search:

    cmp r8d,[rcx+A_GOALS]
    jae pg_insert

    mov eax,r8d
    shl rax,4

    lea r9,[rcx+rax+A_GOAL_TABLE]

    mov eax,[rdx+D_GOAL]

    cmp [r9+D_GOAL],eax
    je pg_write

    inc r8d
    jmp pg_search

pg_insert:

    cmp r8d,G2_MAX_GOALS
    jae pg_full

    mov eax,r8d
    shl rax,4

    lea r9,[rcx+rax+A_GOAL_TABLE]

    inc dword ptr [rcx+A_GOALS]

pg_write:

    movdqu xmm0,xmmword ptr [rdx]
    movdqu xmmword ptr [r9],xmm0

    inc qword ptr [rcx+A_REVISION]

    mov eax,1
    ret

pg_full:

    mov eax,G2_FULL
    ret

pg_bad:

    mov eax,G2_INVALID
    ret

G2PutGoal ENDP

; ============================================================================
; F27 - BOUNDED SYMBOLIC GOAL PLANNER
;
; RCX = arena
; EDX = root objective
; R8  = 272-byte plan output:
;       +0  number of leaf tasks
;       +4  status
;       +8  computation units consumed
;       +12 reserved
;       +16 up to 64 ordered leaf task IDs
;
; This planner expands registered decomposition rules.
; It does not execute tasks or discover external capabilities.
;
; Active-path cycle detection.
; Maximum depth: 16.
; Maximum leaves: 64.
; Computation budget: 4096.
;
; On failure no partial plan is published.
; ============================================================================

G2Plan PROC FRAME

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

    sub rsp,140h
    .allocstack 140h
    .endprolog

    CHECK_A plan_bad

    test edx,edx
    jz plan_bad

    test r8,r8
    jz plan_bad

    mov rbx,rcx
    mov rsi,r8
    mov r14d,edx

    mov rdi,rsi
    xor eax,eax
    mov ecx,34

    cld
    rep stosq

    lea r13,[rsp+40h]

    mov [r13],r14d
    mov dword ptr [r13+4],0

    mov r12d,1
    mov r15d,4096

plan_loop:

    test r12d,r12d
    jz plan_success

    test r15d,r15d
    jz plan_budget

    dec r15d

    lea eax,[r12-1]
    shl rax,4

    lea r13,[rsp+rax+40h]

    mov eax,[r13+4]

    cmp eax,1
    je plan_right

    cmp eax,2
    je plan_pop

; Find a decomposition for the current objective.

    xor r14d,r14d

plan_search:

    cmp r14d,[rbx+A_GOALS]
    jae plan_leaf

    test r15d,r15d
    jz plan_budget

    dec r15d

    mov eax,r14d
    shl rax,4

    lea r11,[rbx+rax+A_GOAL_TABLE]

    mov eax,[r13]

    cmp [r11+D_GOAL],eax
    je plan_expand

    inc r14d
    jmp plan_search

plan_expand:

    mov eax,[r11+D_LEFT]
    mov [r13+8],eax

    mov eax,[r11+D_RIGHT]
    mov [r13+12],eax

    mov dword ptr [r13+4],1

    mov r14d,[r13+8]

    jmp plan_push

plan_right:

    mov dword ptr [r13+4],2

    mov r14d,[r13+12]

plan_push:

; Detect recursive cycles on the active path.

    xor ecx,ecx

plan_cycle_scan:

    cmp ecx,r12d
    jae plan_push_checked

    test r15d,r15d
    jz plan_budget

    dec r15d

    mov eax,ecx
    shl rax,4

    cmp [rsp+rax+40h],r14d
    je plan_cycle

    inc ecx
    jmp plan_cycle_scan

plan_push_checked:

    cmp r12d,G2_MAX_DEPTH
    jae plan_full

    mov eax,r12d
    shl rax,4

    lea r11,[rsp+rax+40h]

    mov [r11],r14d
    mov dword ptr [r11+4],0

    inc r12d

    jmp plan_loop

plan_leaf:

    mov ecx,[rsi]

    cmp ecx,G2_MAX_LEAVES
    jae plan_full

    mov eax,[r13]

    mov [rsi+rcx*4+16],eax

    inc dword ptr [rsi]

plan_pop:

    dec r12d
    jmp plan_loop

plan_success:

    mov eax,1

    mov [rsi+4],eax

    mov ecx,4096
    sub ecx,r15d

    mov [rsi+8],ecx

    jmp plan_return

plan_cycle:

    mov eax,G2_CYCLE
    jmp plan_failure

plan_full:

    mov eax,G2_FULL
    jmp plan_failure

plan_budget:

    mov eax,G2_BUDGET

plan_failure:

    mov r10d,eax

    mov rdi,rsi

    xor eax,eax
    mov ecx,34

    cld
    rep stosq

    mov [rsi+4],r10d

    mov ecx,4096
    sub ecx,r15d

    mov [rsi+8],ecx

    mov eax,r10d

    jmp plan_return

plan_bad:

    mov eax,G2_INVALID

plan_return:

    add rsp,140h

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

G2Plan ENDP

; ============================================================================
; F28 - SEMANTIC NAME RETRIEVAL
;
; RCX = arena
; EDX = meaning
; R8D = role
;
; Returns first registered canonical spelling or NULL.
; ============================================================================

FindName PROC

    xor r9d,r9d

fn_loop:

    cmp r9d,[rcx+A_WORDS]
    jae fn_missing

    mov eax,r9d
    shl rax,6

    lea r10,[rcx+rax+A_VOCAB]

    cmp [r10+V_MEANING],edx
    jne fn_next

    cmp [r10+V_ROLE],r8d
    jne fn_next

    lea rax,[r10+V_TEXT]
    ret

fn_next:

    inc r9d
    jmp fn_loop

fn_missing:

    xor eax,eax
    ret

FindName ENDP

; ============================================================================
; ComposeTriple
;
; RCX = arena
; RDX = subject, relation, object
; R8  = output cursor, room for at least 144 bytes
;
; RAX = terminating cursor, or NULL.
; ============================================================================

ComposeTriple PROC FRAME

    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi

    sub rsp,20h
    .allocstack 20h
    .endprolog

    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8

    mov edx,[rsi]
    mov r8d,G2_ENTITY

    call FindName

    test rax,rax
    jz ct_missing

    mov rcx,rdi
    mov rdx,rax

    call CopyZ

    mov rcx,rax
    lea rdx,TextSpace

    call CopyZ

    mov rdi,rax

    mov rcx,rbx
    mov edx,[rsi+4]
    mov r8d,G2_RELATION

    call FindName

    test rax,rax
    jz ct_missing

    mov rcx,rdi
    mov rdx,rax

    call CopyZ

    mov rcx,rax
    lea rdx,TextSpace

    call CopyZ

    mov rdi,rax

    mov rcx,rbx
    mov edx,[rsi+8]
    mov r8d,G2_ENTITY

    call FindName

    test rax,rax
    jz ct_missing

    mov rcx,rdi
    mov rdx,rax

    call CopyZ

    jmp ct_return

ct_missing:

    xor eax,eax

ct_return:

    add rsp,20h

    pop rdi
    pop rsi
    pop rbx
    ret

ComposeTriple ENDP

; ============================================================================
; F28 - NATURAL-LANGUAGE ANSWER COMPOSITION
;
; RCX = arena
; RDX = four DWORDs:
;       subject, relation, object, evidence classification
; R8  = output buffer
; R9D = output capacity, minimum 192
;
; Return byte length or negative error.
;
; Output is dynamically composed from registered symbols.
; ============================================================================

G2Render PROC FRAME

    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi

    sub rsp,20h
    .allocstack 20h
    .endprolog

    CHECK_A render_bad

    test rdx,rdx
    jz render_bad

    test r8,r8
    jz render_bad

    cmp r9d,192
    jb render_bad

    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8

    mov byte ptr [rdi],0

    mov eax,[rsi+12]

    cmp eax,G2_UNKNOWN
    je render_unknown

    cmp eax,G2_SUPPORTED
    je render_supported

    cmp eax,G2_REFUTED
    je render_refuted

    cmp eax,G2_CONTRADICTED
    jne render_bad

    lea rdx,TextDisputed
    jmp render_prefix

render_unknown:

    lea rdx,TextUnknown
    jmp render_prefix

render_supported:

    lea rdx,TextSupported
    jmp render_prefix

render_refuted:

    lea rdx,TextRefuted

render_prefix:

    mov rcx,rdi
    call CopyZ

    mov rcx,rbx
    mov rdx,rsi
    mov r8,rax

    call ComposeTriple

    test rax,rax
    jz render_clear

    mov rcx,rax
    lea rdx,TextPeriod

    call CopyZ

    sub rax,rdi
    jmp render_return

render_clear:

    mov byte ptr [rdi],0

render_bad:

    mov eax,G2_INVALID

render_return:

    add rsp,20h

    pop rdi
    pop rsi
    pop rbx
    ret

G2Render ENDP

; ============================================================================
; F28 - PROOF-BASED EXPLANATION
;
; RCX = semantic arena
; RDX = three G1Proof records from Batch 1:
;       root proof   (72 bytes)
;       first parent (72 bytes)
;       second parent(72 bytes)
; R8  = output buffer
; R9D = capacity, minimum 512 bytes
;
; Checks:
;   root is derived
;   all three nodes are positive and unblocked
;   parent indexes match the root
;   parents precede the root
;   subject/object join is structurally correct
;
; Caller must retrieve proofs from the same valid G1 workspace.
; This formatter does not independently revalidate the G1 rule table.
; ============================================================================

G2ProofText PROC FRAME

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

    sub rsp,20h
    .allocstack 20h
    .endprolog

    CHECK_A pt_bad

    test rdx,rdx
    jz pt_bad

    test r8,r8
    jz pt_bad

    cmp r9d,512
    jb pt_bad

    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8

    lea r12,[rsi+72]
    lea r13,[rsi+144]

    mov byte ptr [rdi],0

    cmp dword ptr [rsi+60],1
    jne pt_bad

    cmp dword ptr [rsi+20],G2_POSITIVE
    jne pt_bad

    cmp dword ptr [r12+20],G2_POSITIVE
    jne pt_bad

    cmp dword ptr [r13+20],G2_POSITIVE
    jne pt_bad

    cmp dword ptr [rsi+56],0
    jne pt_bad

    cmp dword ptr [r12+56],0
    jne pt_bad

    cmp dword ptr [r13+56],0
    jne pt_bad

    mov eax,[r12]

    test eax,eax
    jz pt_bad

    cmp eax,[rsi]
    jae pt_bad

    cmp eax,[rsi+40]
    jne pt_bad

    mov eax,[r13]

    test eax,eax
    jz pt_bad

    cmp eax,[rsi]
    jae pt_bad

    cmp eax,[rsi+44]
    jne pt_bad

; Verify structural join.

    mov eax,[rsi+8]
    cmp [r12+8],eax
    jne pt_bad

    mov eax,[r12+16]
    cmp [r13+8],eax
    jne pt_bad

    mov eax,[rsi+16]
    cmp [r13+16],eax
    jne pt_bad

; Compose conclusion.

    mov rcx,rbx
    lea rdx,[rsi+8]
    mov r8,rdi

    call ComposeTriple

    test rax,rax
    jz pt_clear

    mov rcx,rax
    lea rdx,TextBecause

    call CopyZ

; Compose first supporting premise.

    mov rcx,rbx
    lea rdx,[r12+8]
    mov r8,rax

    call ComposeTriple

    test rax,rax
    jz pt_clear

    mov rcx,rax
    lea rdx,TextAnd

    call CopyZ

; Compose second supporting premise.

    mov rcx,rbx
    lea rdx,[r13+8]
    mov r8,rax

    call ComposeTriple

    test rax,rax
    jz pt_clear

    mov rcx,rax
    lea rdx,TextPeriod

    call CopyZ

    sub rax,rdi
    jmp pt_return

pt_clear:

    mov byte ptr [rdi],0

pt_bad:

    mov eax,G2_INVALID

pt_return:

    add rsp,20h

    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

G2ProofText ENDP

; ============================================================================
; F30 - LONGITUDINAL EVALUATION
;
; RCX = arena
; RDX = 24-byte evaluation record:
;       suite ID
;       case ID
;       expected answer ID
;       baseline answer ID
;       candidate answer ID
;       reserved
;
; Duplicate suite/case pairs are rejected rather than counted twice.
; Evaluation records never become ordinary knowledge assertions.
; ============================================================================

G2RecordEval PROC

    CHECK_MUTABLE ev_bad

    test rdx,rdx
    jz ev_bad

    cmp dword ptr [rdx+E_SUITE],0
    je ev_bad

    cmp dword ptr [rdx+E_CASE],0
    je ev_bad

    xor r8d,r8d

ev_search:

    cmp r8d,[rcx+A_EVALS]
    jae ev_insert

    imul eax,r8d,E_BYTES

    lea r9,[rcx+rax+A_EVAL_TABLE]

    mov rax,[rdx]

    cmp [r9],rax
    je ev_duplicate

    inc r8d
    jmp ev_search

ev_insert:

    cmp r8d,G2_MAX_EVAL
    jae ev_full

    imul eax,r8d,E_BYTES

    lea r9,[rcx+rax+A_EVAL_TABLE]

    movdqu xmm0,xmmword ptr [rdx]

    movdqu xmmword ptr [r9],xmm0

    mov eax,[rdx+16]

    mov [r9+16],eax
    mov dword ptr [r9+20],0

    inc dword ptr [rcx+A_EVALS]
    inc qword ptr [rcx+A_REVISION]

    mov eax,1
    ret

ev_duplicate:

    xor eax,eax
    ret

ev_full:

    mov eax,G2_FULL
    ret

ev_bad:

    mov eax,G2_INVALID
    ret

G2RecordEval ENDP

; ============================================================================
; F30 - PAIRED EVALUATION REPORT
;
; RCX = arena
; EDX = suite ID
; R8  = six DWORD result fields:
;       total
;       baseline correct
;       candidate correct
;       improved
;       regressed
;       unchanged correctness
; ============================================================================

G2EvalReport PROC

    CHECK_A er_bad

    test edx,edx
    jz er_bad

    test r8,r8
    jz er_bad

    pxor xmm0,xmm0

    movdqu xmmword ptr [r8],xmm0
    mov qword ptr [r8+16],0

    xor r10d,r10d

er_loop:

    cmp r10d,[rcx+A_EVALS]
    jae er_done

    imul eax,r10d,E_BYTES

    lea r11,[rcx+rax+A_EVAL_TABLE]

    cmp [r11+E_SUITE],edx
    jne er_next

    inc dword ptr [r8]

    mov eax,[r11+E_EXPECTED]

    cmp eax,[r11+E_BASELINE]
    je er_base_correct

    cmp eax,[r11+E_CANDIDATE]
    jne er_same

    inc dword ptr [r8+8]
    inc dword ptr [r8+12]

    jmp er_next

er_base_correct:

    inc dword ptr [r8+4]

    cmp eax,[r11+E_CANDIDATE]
    jne er_regression

    inc dword ptr [r8+8]

er_same:

    inc dword ptr [r8+20]
    jmp er_next

er_regression:

    inc dword ptr [r8+16]

er_next:

    inc r10d
    jmp er_loop

er_done:

    mov eax,1
    ret

er_bad:

    mov eax,G2_INVALID
    ret

G2EvalReport ENDP

; ============================================================================
; F29 - NATIVE CRC64 / ECMA-182
;
; RCX = input bytes
; RDX = byte count
;
; Polynomial  = 42F0E1EBA9EA3693
; Initial     = 0
; Final XOR   = 0
; Reflection  = false
;
; RAX = CRC64
; ============================================================================

G2CRC64 PROC

    xor eax,eax

    mov r9,042F0E1EBA9EA3693h

crc_byte:

    test rdx,rdx
    jz crc_done

    movzx r8d,byte ptr [rcx]

    shl r8,56
    xor rax,r8

    mov r10d,8

crc_bit:

    shl rax,1
    jnc crc_next_bit

    xor rax,r9

crc_next_bit:

    dec r10d
    jnz crc_bit

    inc rcx
    dec rdx

    jmp crc_byte

crc_done:

    ret

G2CRC64 ENDP

; ============================================================================
; F29 - FULL ACTIVE-RECORD STRUCTURAL VALIDATION
;
; Validates arena geometry and every active record.
;
; Does not assert that the stored knowledge is factually correct.
; CRC64 protects against accidental corruption, not malicious
; authenticated modification.
; ============================================================================

ValidateArena PROC FRAME

    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi

    sub rsp,20h
    .allocstack 20h
    .endprolog

    CHECK_A va_bad

    mov rbx,rcx
    xor esi,esi

va_words:

    cmp esi,[rbx+A_WORDS]
    jae va_fact_start

    mov eax,esi
    shl rax,6

    lea rdi,[rbx+rax+A_VOCAB]

    cmp dword ptr [rdi+V_MEANING],0
    je va_bad

    mov eax,[rdi+V_ROLE]

    cmp eax,G2_ENTITY
    je va_word_text

    cmp eax,G2_RELATION
    jne va_bad

va_word_text:

    lea rcx,[rdi+V_TEXT]

    call ValidWord

    test eax,eax
    jz va_bad

    cmp eax,[rdi+V_LENGTH]
    jne va_bad

; Stored vocabulary must be in canonical lowercase form.

    xor ecx,ecx

va_word_case:

    cmp ecx,[rdi+V_LENGTH]
    jae va_word_next

    mov al,[rdi+rcx+V_TEXT]

    cmp al,'A'
    jb va_word_case_next

    cmp al,'Z'
    jbe va_bad

va_word_case_next:

    inc ecx
    jmp va_word_case

va_word_next:

    inc esi
    jmp va_words

va_fact_start:

    xor esi,esi

va_facts:

    cmp esi,[rbx+A_FACTS]
    jae va_method_start

    imul eax,esi,F_BYTES

    lea rcx,[rbx+rax+A_FACT_TABLE]

    call ValidateFact

    test eax,eax
    jz va_bad

    inc esi
    jmp va_facts

va_method_start:

    xor esi,esi

va_methods:

    cmp esi,[rbx+A_METHODS]
    jae va_goal_start

    mov eax,esi
    shl rax,5

    lea rdi,[rbx+rax+A_METHOD_TABLE]

    cmp dword ptr [rdi+M_GOAL],0
    je va_bad

    cmp dword ptr [rdi+M_ACTION],0
    je va_bad

    mov eax,[rdi+M_SUCCESS]

    cmp eax,1000000
    ja va_bad

    mov ecx,[rdi+M_FAILURE]

    cmp ecx,1000000
    ja va_bad

    add eax,ecx

    test eax,eax
    jz va_bad

    cmp eax,1000000
    ja va_bad

    mov ecx,0FFFFFFFFh

    imul rax,rcx

    cmp [rdi+M_COST],rax
    ja va_bad

    inc esi
    jmp va_methods

va_goal_start:

    xor esi,esi

va_goals:

    cmp esi,[rbx+A_GOALS]
    jae va_eval_start

    mov eax,esi
    shl rax,4

    lea rdi,[rbx+rax+A_GOAL_TABLE]

    mov eax,[rdi+D_GOAL]

    test eax,eax
    jz va_bad

    cmp dword ptr [rdi+D_LEFT],0
    je va_bad

    cmp dword ptr [rdi+D_RIGHT],0
    je va_bad

    cmp dword ptr [rdi+D_SOURCE],0
    je va_bad

    cmp eax,[rdi+D_LEFT]
    je va_bad

    cmp eax,[rdi+D_RIGHT]
    je va_bad

    inc esi
    jmp va_goals

va_eval_start:

    xor esi,esi

va_evals:

    cmp esi,[rbx+A_EVALS]
    jae va_success

    imul eax,esi,E_BYTES

    lea rdi,[rbx+rax+A_EVAL_TABLE]

    cmp dword ptr [rdi+E_SUITE],0
    je va_bad

    cmp dword ptr [rdi+E_CASE],0
    je va_bad

    inc esi
    jmp va_evals

va_success:

    mov eax,1
    jmp va_return

va_bad:

    xor eax,eax

va_return:

    add rsp,20h

    pop rdi
    pop rsi
    pop rbx
    ret

ValidateArena ENDP

; ============================================================================
; F29 - VERSIONED SNAPSHOT CONSTRUCTION
;
; RCX = live arena
; RDX = output snapshot buffer
; R8  = output capacity
;
; Returns exact snapshot length, or -1.
;
; Snapshot contains:
;   magic/version
;   exact payload length
;   independent native CRC64
;   complete semantic arena
; ============================================================================

G2Pack PROC FRAME

    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi

    sub rsp,20h
    .allocstack 20h
    .endprolog

    test rcx,rcx
    jz pk_bad

    test rdx,rdx
    jz pk_bad

    cmp r8,G2_SNAPSHOT_BYTES
    jb pk_bad

    mov rbx,rcx
    mov rsi,rdx

    call ValidateArena

    test eax,eax
    jz pk_bad

    mov rcx,rbx
    mov edx,G2_ARENA_BYTES

    mov r8,rsi
    mov r9d,G2_SNAPSHOT_BYTES

    call Disjoint

    test eax,eax
    jz pk_bad

; Build the snapshot header.

    mov dword ptr [rsi+H_MAGIC],G2_SNAP_MAGIC
    mov dword ptr [rsi+H_VERSION],G2_VERSION

    mov qword ptr [rsi+H_LENGTH],G2_ARENA_BYTES
    mov qword ptr [rsi+H_CRC],0
    mov qword ptr [rsi+H_RESERVED],0

; Copy arena into its immutable serialized representation.

    mov rdi,rsi
    add rdi,H_BYTES

    mov rsi,rbx

    mov ecx,G2_ARENA_BYTES / 8

    cld
    rep movsq

; Recover snapshot base from advanced output cursor.

    mov rsi,rdi
    sub rsi,G2_SNAPSHOT_BYTES

    lea rcx,[rsi+H_BYTES]
    mov edx,G2_ARENA_BYTES

    call G2CRC64

    mov [rsi+H_CRC],rax

    mov eax,G2_SNAPSHOT_BYTES
    jmp pk_return

pk_bad:

    mov eax,G2_INVALID

pk_return:

    add rsp,20h

    pop rdi
    pop rsi
    pop rbx
    ret

G2Pack ENDP

; ============================================================================
; F29 - VALIDATE-BEFORE-RESTORE TRANSACTION
;
; RCX = destination arena
; RDX = immutable snapshot
; R8  = exact snapshot length
; R9  = fresh unique epoch
;
; All validation precedes destination modification:
;   length
;   header
;   nonoverlap
;   CRC64
;   active-record structure
;   new epoch
;
; Return 1 restored, -1 rejected.
;
; Caller serialization is mandatory. This is a memory transaction,
; not a power-loss-safe filesystem transaction.
; ============================================================================

G2Restore PROC FRAME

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

    sub rsp,20h
    .allocstack 20h
    .endprolog

    test rcx,rcx
    jz rs_bad

    test rdx,rdx
    jz rs_bad

    test r9,r9
    jz rs_bad

    cmp r8,G2_SNAPSHOT_BYTES
    jne rs_bad

    mov rbx,rcx
    mov rsi,rdx
    mov r12,r9

    cmp dword ptr [rsi+H_MAGIC],G2_SNAP_MAGIC
    jne rs_bad

    cmp dword ptr [rsi+H_VERSION],G2_VERSION
    jne rs_bad

    cmp qword ptr [rsi+H_LENGTH],G2_ARENA_BYTES
    jne rs_bad

    cmp qword ptr [rsi+H_RESERVED],0
    jne rs_bad

    mov rcx,rbx
    mov edx,G2_ARENA_BYTES

    mov r8,rsi
    mov r9d,G2_SNAPSHOT_BYTES

    call Disjoint

    test eax,eax
    jz rs_bad

    lea r13,[rsi+H_BYTES]

    mov rcx,r13
    mov edx,G2_ARENA_BYTES

    call G2CRC64

    cmp rax,[rsi+H_CRC]
    jne rs_bad

    mov rcx,r13

    call ValidateArena

    test eax,eax
    jz rs_bad

    cmp [r13+A_EPOCH],r12
    je rs_bad

    cmp dword ptr [rbx+A_MAGIC],G2_MAGIC
    jne rs_commit

    cmp [rbx+A_EPOCH],r12
    je rs_bad

rs_commit:

; No destination bytes have been modified before this point.

    mov rsi,r13
    mov rdi,rbx

    mov ecx,G2_ARENA_BYTES / 8

    cld
    rep movsq

; Invalidate every previous conversation context.

    mov [rbx+A_EPOCH],r12

    mov eax,1
    jmp rs_return

rs_bad:

    mov eax,G2_INVALID

rs_return:

    add rsp,20h

    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

G2Restore ENDP

; ============================================================================
; NATIVE BEHAVIORAL ACCEPTANCE FIXTURES
; ============================================================================

.const

WordRawr       db "rawrxd",0
WordMasm       db "masm",0
WordUses       db "uses",0
WordRuns       db "runs",0
WordNative     db "native",0
WordOther      db "other",0

Sentence1      db "rawrxd uses masm",0
Sentence2      db "does it uses masm",0
Sentence3      db "rawrxd runs native",0

CRCVector      db "123456789"

ALIGN 8

Fact1:

    dd 10,100,20
    dd G2_POSITIVE,900,501
    dq 10,20,0

Fact2:

    dd 10,100,20
    dd G2_POSITIVE,900,501
    dq 20,30,0

Fact3:

    dd 11,100,20
    dd G2_POSITIVE,850,502
    dq 10,30,0

Fact4:

    dd 10,101,21
    dd G2_POSITIVE,800,503
    dq 20,40,0

FactNegative:

    dd 10,100,20
    dd G2_NEGATIVE,950,504
    dq 25,30,0

Goal1:

    dd 500,501,502,900

Goal2:

    dd 501,503,504,901

GoalCycle:

    dd 504,500,505,902

Outcome1:

    dd 500,601,1,100

Outcome2:

    dd 500,602,0,50

Outcome3:

    dd 500,601,1,80

Eval1:

    dd 1,1,10,20,10,0

Eval2:

    dd 1,2,20,20,10,0

Eval3:

    dd 1,3,30,20,30,0

ExpectedRender db "Supported: rawrxd uses masm.",0

; ============================================================================
; TEST MACROS
; ============================================================================

EXPECT MACRO value

    cmp eax,value
    jne test_fail

ENDM

BIND_WORD MACRO spelling,meaning,role

    mov rcx,rbx
    lea rdx,spelling

    mov r8d,meaning
    mov r9d,role

    call G2Bind

    test eax,eax
    jle test_fail

ENDM

OBSERVE MACRO fixture

    mov rcx,rbx
    lea rdx,fixture

    call G2Observe

    test eax,eax
    jle test_fail

ENDM

RECORD_OUTCOME MACRO fixture

    mov rcx,rbx
    lea rdx,fixture

    call G2Outcome

    test eax,eax
    jle test_fail

ENDM

PUT_GOAL MACRO fixture

    mov rcx,rbx
    lea rdx,fixture

    call G2PutGoal

    EXPECT 1

ENDM

PARSE_TEXT MACRO sentence

    mov rcx,rbx

    lea rdx,[rsp+40h]
    lea r8,sentence
    lea r9,[rsp+60h]

    call G2Parse

ENDM

; ============================================================================
; G2SelfTest
;
; RCX = test arena
; RDX = snapshot buffer
; R8  = independent restoration arena
;
; All buffers are destructively used for acceptance testing.
;
; Return:
;   0     all checks passed
;   1-15  failed test stage
;
; Locals:
;   40h-5Fh   conversation context
;   60h-7Fh   parsed sentence
;   80h-97h   temporal query
;   A0h-B7h   temporary results
;   C0h-1CFh  comparison/plan output
;   200h-3FFh rendering output
; ============================================================================

.code

G2SelfTest PROC FRAME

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

    sub rsp,400h
    .allocstack 400h
    .endprolog

    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8

; ----------------------------------------------------------------------------
; Stage 1: initialization
; ----------------------------------------------------------------------------

    mov r12d,1

    test rbx,rbx
    jz test_fail

    test rsi,rsi
    jz test_fail

    test rdi,rdi
    jz test_fail

    mov rcx,rbx
    mov edx,100

    call G2Init

    EXPECT 1

    mov rcx,rdi
    mov edx,200

    call G2Init

    EXPECT 1

    mov rcx,rbx
    lea rdx,[rsp+40h]

    call G2Context

    EXPECT 1

; ----------------------------------------------------------------------------
; Stage 2: dynamic vocabulary and semantic grounding
; ----------------------------------------------------------------------------

    mov r12d,2

    BIND_WORD WordRawr,10,G2_ENTITY
    BIND_WORD WordOther,11,G2_ENTITY
    BIND_WORD WordMasm,20,G2_ENTITY
    BIND_WORD WordNative,21,G2_ENTITY
    BIND_WORD WordUses,100,G2_RELATION
    BIND_WORD WordRuns,101,G2_RELATION

    cmp dword ptr [rbx+A_WORDS],6
    jne test_fail

    BIND_WORD WordMasm,20,G2_ENTITY

    cmp dword ptr [rbx+A_WORDS],6
    jne test_fail

; ----------------------------------------------------------------------------
; Stage 3: grammar interpretation
; ----------------------------------------------------------------------------

    mov r12d,3

    PARSE_TEXT Sentence1

    EXPECT 1

    cmp dword ptr [rsp+60h+P_KIND],G2_ASSERTION
    jne test_fail

    cmp dword ptr [rsp+60h+P_SUB],10
    jne test_fail

    cmp dword ptr [rsp+60h+P_REL],100
    jne test_fail

    cmp dword ptr [rsp+60h+P_OBJ],20
    jne test_fail

; ----------------------------------------------------------------------------
; Stage 4: contextual pronoun resolution
; ----------------------------------------------------------------------------

    mov r12d,4

    PARSE_TEXT Sentence2

    EXPECT 1

    cmp dword ptr [rsp+60h+P_KIND],G2_QUESTION
    jne test_fail

    cmp dword ptr [rsp+60h+P_SUB],10
    jne test_fail

; ----------------------------------------------------------------------------
; Stage 5: ambiguous meaning detection
; ----------------------------------------------------------------------------

    mov r12d,5

    BIND_WORD WordMasm,22,G2_ENTITY

    PARSE_TEXT Sentence1

    EXPECT G2_AMBIGUOUS

    cmp dword ptr [rsp+60h+P_ERROR_TOKEN],3
    jne test_fail

    cmp dword ptr [rsp+60h+P_MEANING_A],20
    jne test_fail

    cmp dword ptr [rsp+60h+P_MEANING_B],22
    jne test_fail

; ----------------------------------------------------------------------------
; Stage 6: temporal facts and interval consolidation
; ----------------------------------------------------------------------------

    mov r12d,6

    OBSERVE Fact1
    OBSERVE Fact2
    OBSERVE Fact3
    OBSERVE Fact4

    mov rcx,rbx

    call G2Consolidate

    EXPECT 1

    cmp dword ptr [rbx+A_FACTS],3
    jne test_fail

; ----------------------------------------------------------------------------
; Stage 7: temporal query and time boundaries
; ----------------------------------------------------------------------------

    mov r12d,7

    mov dword ptr [rsp+80h],10
    mov dword ptr [rsp+84h],100
    mov dword ptr [rsp+88h],20
    mov dword ptr [rsp+8Ch],0

    mov qword ptr [rsp+90h],19

    mov rcx,rbx
    lea rdx,[rsp+80h]
    lea r8,[rsp+0A0h]

    call G2At

    EXPECT G2_SUPPORTED

    mov qword ptr [rsp+90h],30

    mov rcx,rbx
    lea rdx,[rsp+80h]
    lea r8,[rsp+0A0h]

    call G2At

    EXPECT G2_UNKNOWN

; ----------------------------------------------------------------------------
; Stage 8: temporal contradiction
; ----------------------------------------------------------------------------

    mov r12d,8

    OBSERVE FactNegative

    mov qword ptr [rsp+90h],27

    mov rcx,rbx
    lea rdx,[rsp+80h]
    lea r8,[rsp+0A0h]

    call G2At

    EXPECT G2_CONTRADICTED

    cmp dword ptr [rsp+0A0h+T_POS_SCORE],900
    jne test_fail

    cmp dword ptr [rsp+0A0h+T_NEG_SCORE],950
    jne test_fail

; ----------------------------------------------------------------------------
; Stage 9: analogy and abstraction
; ----------------------------------------------------------------------------

    mov r12d,9

    mov dword ptr [rsp+80h],10
    mov dword ptr [rsp+84h],11
    mov qword ptr [rsp+88h],22

    mov rcx,rbx
    lea rdx,[rsp+80h]
    lea r8,[rsp+0C0h]

    call G2Compare

    EXPECT 1

    cmp dword ptr [rsp+0C0h],1
    jne test_fail

    cmp dword ptr [rsp+0C4h],101
    jne test_fail

    cmp dword ptr [rsp+0C8h],21
    jne test_fail

    cmp dword ptr [rsp+0D0h],100
    jne test_fail

    cmp dword ptr [rsp+0D4h],20
    jne test_fail

; ----------------------------------------------------------------------------
; Stage 10: adaptive strategy selection
; ----------------------------------------------------------------------------

    mov r12d,10

    RECORD_OUTCOME Outcome1
    RECORD_OUTCOME Outcome2
    RECORD_OUTCOME Outcome3

    mov rcx,rbx
    mov edx,500
    lea r8,[rsp+0A0h]

    call G2Choose

    EXPECT 1

    cmp dword ptr [rsp+0A0h],601
    jne test_fail

    cmp dword ptr [rsp+0A4h],750
    jne test_fail

    cmp dword ptr [rsp+0A8h],90
    jne test_fail

; ----------------------------------------------------------------------------
; Stage 11: recursive goal decomposition
; ----------------------------------------------------------------------------

    mov r12d,11

    PUT_GOAL Goal1
    PUT_GOAL Goal2

    mov rcx,rbx
    mov edx,500
    lea r8,[rsp+0C0h]

    call G2Plan

    EXPECT 1

    cmp dword ptr [rsp+0C0h],3
    jne test_fail

    cmp dword ptr [rsp+0D0h],503
    jne test_fail

    cmp dword ptr [rsp+0D4h],504
    jne test_fail

    cmp dword ptr [rsp+0D8h],502
    jne test_fail

; ----------------------------------------------------------------------------
; Stage 12: recursive cycle rejection
; ----------------------------------------------------------------------------

    mov r12d,12

    PUT_GOAL GoalCycle

    mov rcx,rbx
    mov edx,500
    lea r8,[rsp+0C0h]

    call G2Plan

    EXPECT G2_CYCLE

    cmp dword ptr [rsp+0C0h],0
    jne test_fail

; ----------------------------------------------------------------------------
; Stage 13: dynamic language composition
; ----------------------------------------------------------------------------

    mov r12d,13

    mov dword ptr [rsp+80h],10
    mov dword ptr [rsp+84h],100
    mov dword ptr [rsp+88h],20
    mov dword ptr [rsp+8Ch],G2_SUPPORTED

    mov rcx,rbx
    lea rdx,[rsp+80h]
    lea r8,[rsp+200h]
    mov r9d,512

    call G2Render

    test eax,eax
    jle test_fail

    lea r10,[rsp+200h]
    lea r11,ExpectedRender

test_render_compare:

    mov al,[r10]

    cmp al,[r11]
    jne test_fail

    test al,al
    jz test_render_done

    inc r10
    inc r11

    jmp test_render_compare

test_render_done:

; ----------------------------------------------------------------------------
; Stage 14: longitudinal evaluation
; ----------------------------------------------------------------------------

    mov r12d,14

    mov rcx,rbx
    lea rdx,Eval1

    call G2RecordEval
    EXPECT 1

    mov rcx,rbx
    lea rdx,Eval2

    call G2RecordEval
    EXPECT 1

    mov rcx,rbx
    lea rdx,Eval3

    call G2RecordEval
    EXPECT 1

    mov rcx,rbx
    lea rdx,Eval1

    call G2RecordEval
    EXPECT 0

    mov rcx,rbx
    mov edx,1
    lea r8,[rsp+0A0h]

    call G2EvalReport

    EXPECT 1

    cmp dword ptr [rsp+0A0h],3
    jne test_fail

    cmp dword ptr [rsp+0A4h],1
    jne test_fail

    cmp dword ptr [rsp+0A8h],2
    jne test_fail

    cmp dword ptr [rsp+0ACh],2
    jne test_fail

    cmp dword ptr [rsp+0B0h],1
    jne test_fail

; ----------------------------------------------------------------------------
; Stage 15: native integrity and transactional restoration
; ----------------------------------------------------------------------------

    mov r12d,15

    lea rcx,CRCVector
    mov edx,9

    call G2CRC64

    mov r10,06C40DF5F0B497347h

    cmp rax,r10
    jne test_fail

    mov rcx,rbx
    mov rdx,rsi
    mov r8d,G2_SNAPSHOT_BYTES

    call G2Pack

    EXPECT G2_SNAPSHOT_BYTES

    mov rcx,rdi
    mov rdx,rsi
    mov r8d,G2_SNAPSHOT_BYTES
    mov r9d,300

    call G2Restore

    EXPECT 1

    cmp qword ptr [rdi+A_EPOCH],300
    jne test_fail

    cmp dword ptr [rdi+A_WORDS],7
    jne test_fail

    cmp dword ptr [rdi+A_FACTS],4
    jne test_fail

    cmp dword ptr [rdi+A_EVALS],3
    jne test_fail

; Capture the complete restored arena CRC before corruption test.

    mov rcx,rdi
    mov edx,G2_ARENA_BYTES

    call G2CRC64

    mov r13,rax

; Corrupt the snapshot payload.

    xor byte ptr [rsi+H_BYTES+A_VOCAB+V_TEXT],1

    mov rcx,rdi
    mov rdx,rsi
    mov r8d,G2_SNAPSHOT_BYTES
    mov r9d,301

    call G2Restore

    EXPECT G2_INVALID

; Failed restoration must not change any destination byte.

    mov rcx,rdi
    mov edx,G2_ARENA_BYTES

    call G2CRC64

    cmp rax,r13
    jne test_fail

; Recover the original test snapshot.

    xor byte ptr [rsi+H_BYTES+A_VOCAB+V_TEXT],1

    xor eax,eax
    jmp test_return

test_fail:

    mov eax,r12d

test_return:

    add rsp,400h

    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

G2SelfTest ENDP

END