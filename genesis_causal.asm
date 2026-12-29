option casemap:none

; ============================================================
; GENESIS EXACT CAUSAL INFERENCE
;
; Windows x64 MASM / SSE2 / x87 / Zero CRT / No imports
;
; Up to 8 binary variables.
; Directed acyclic graph, topologically ordered.
;
; Supports:
;   P(Query)
;   P(Query | Evidence)
;   P(Query | do(Intervention))
;   P(Query | Evidence, do(Intervention))
;
; Exact enumeration of all 2^(variable_count) world states.
; No imports or external libraries.
; ============================================================

PUBLIC gn_causal

GC_MAX        EQU 8
GC_ROWS       EQU 256

GC_N          EQU 0
GC_EMASK      EQU 4
GC_EVALUE     EQU 8
GC_DMASK      EQU 12
GC_DVALUE     EQU 16
GC_QMASK      EQU 20
GC_QVALUE     EQU 24
GC_PARENT     EQU 28
GC_CPT        EQU 60

GC_BYTES      EQU GC_CPT+GC_MAX*GC_ROWS*4

.const

ALIGN 16

gc_zero       REAL4 0.0
gc_one        REAL4 1.0
gc_error      REAL4 -1.0

gc_oned       REAL8 1.0

.code

; ============================================================
; PUBLIC API
;
; float gn_causal(const void* descriptor);
;
; Descriptor:
; DWORD variable_count;
; DWORD evidence_mask;
; DWORD evidence_values;
; DWORD intervention_mask;
; DWORD intervention_values;
; DWORD query_mask;
; DWORD query_values;
; DWORD parent_masks[8];
; FLOAT probability[8][256];
;
; Probability table entries:
;   P(variable_i = 1 | parent_assignment)
; Parent assignment uses original variable bit positions.
;
; Returns:
;   Probability between 0 and 1
;   -1 for invalid model or impossible evidence.
; ============================================================

gn_causal PROC
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15

    test rcx,rcx
    jz gc_bad

    mov rbx,rcx

    mov r14d,[rbx+GC_N]

    cmp r14d,1
    jb gc_bad

    cmp r14d,GC_MAX
    ja gc_bad

    ; Number of possible complete assignments: 2^variable_count.

    mov ecx,r14d

    mov r13d,1
    shl r13d,cl

    lea r8d,[r13-1]       ; valid variable bit mask

    ; Validate evidence, intervention and query masks.
    ; Values must be subsets of masks; masks must be subsets of valid bits.

    mov ecx,GC_EMASK

gc_masks:
    mov eax,[rbx+rcx]
    mov edx,[rbx+rcx+4]

    mov r9d,r8d
    not r9d

    test eax,r9d          ; mask bits outside valid range
    jnz gc_bad

    mov r9d,eax
    not r9d

    test edx,r9d          ; value bits outside mask
    jnz gc_bad

    add ecx,8
    cmp ecx,GC_PARENT
    jb gc_masks

    ; Validate DAG topology: only lower-index nodes may be parents.
    ; Validate every meaningful CPT row: probability in [0,1].

    xor r15d,r15d

gc_validate_node:
    cmp r15d,r14d
    jae gc_enumerate_init

    mov ecx,r15d

    mov eax,1
    shl eax,cl
    dec eax
    not eax               ; bits above this node

    mov edi,[rbx+r15*4+GC_PARENT]

    test edi,eax          ; parent must be lower index
    jnz gc_bad

    mov r9d,edi
    not r9d

    xor edx,edx

gc_validate_row:
    cmp edx,1
    jb gc_validate_nextrow_setup

    ; For each node, parent assignment space is 2^(num_parent_bits).
    ; But we only validate rows where all set bits are parent bits.
    ; Number of rows = 2^(popcount(parent_mask)). Cap at 256.

    ; Simpler: iterate all 256 rows, skip rows with non-parent bits.

    mov r10d,edx
    and r10d,r9d          ; non-parent bits in this row

    cmp r10d,0
    jne gc_validate_rownext

    mov eax,r15d
    shl eax,8

    add eax,edx

    movss xmm0,DWORD PTR [rbx+rax*4+GC_CPT]

    ucomiss xmm0,gc_zero
    jp gc_bad
    jb gc_bad

    ucomiss xmm0,gc_one
    ja gc_bad

gc_validate_rownext:
    inc edx
    cmp edx,GC_ROWS
    jb gc_validate_row

gc_validate_nextrow_setup:
    inc r15d
    jmp gc_validate_node

; ============================================================
; ENUMERATE COMPLETE WORLD STATES
;
; For each world state:
;   1. Check evidence mask/values
;   2. Check intervention mask/values
;   3. Compute joint probability P(world) = prod P(var_i | parents)
;      For intervened variables, P(var_i) is replaced by the
;      imposed value (delta distribution).
;   4. Accumulate denominator (evidence mass)
;   5. Accumulate numerator (evidence AND query mass)
; ============================================================

gc_enumerate_init:
    xor r12d,r12d         ; world state counter

    xorpd xmm4,xmm4       ; denominator mass
    xorpd xmm5,xmm5       ; numerator mass

gc_world:
    cmp r12d,r13d
    jae gc_result

    ; Enforce evidence.

    mov eax,r12d
    and eax,[rbx+GC_EMASK]

    cmp eax,[rbx+GC_EVALUE]
    jne gc_nextworld

    ; Enforce externally imposed intervention.

    mov eax,r12d
    and eax,[rbx+GC_DMASK]

    cmp eax,[rbx+GC_DVALUE]
    jne gc_nextworld

    movsd xmm3,gc_oned    ; joint probability for this world

    xor r15d,r15d         ; variable index

gc_factor:
    cmp r15d,r14d
    jae gc_accumulate

    ; Intervened variables: incoming causal mechanism replaced
    ; by imposed value (delta distribution at that value).

    mov eax,1
    mov cl,r15b
    shl eax,cl

    mov r9d,[rbx+GC_DMASK]

    test eax,r9d
    jz gc_mechanism

    ; This variable is intervened. Its contribution is 1.0
    ; if the world value matches the imposed value, else 0.

    test eax,r12d
    jz gc_var_zero

    ; World has bit = 1. Imposed value bit?

    test eax,[rbx+GC_DVALUE]
    jnz gc_nextfactor     ; matches imposed value -> factor 1.0

    ; Mismatch -> this world has zero probability.

    jmp gc_nextworld

gc_var_zero:
    ; World has bit = 0. Imposed value bit?

    test eax,[rbx+GC_DVALUE]
    jz gc_nextfactor      ; matches imposed value -> factor 1.0

    jmp gc_nextworld      ; mismatch -> zero probability

gc_mechanism:
    ; P(var_i = 1 | parent_assignment)
    ; Parent assignment uses original variable bit positions.

    mov eax,[rbx+r15*4+GC_PARENT]

    and eax,r12d

    mov edx,r15d
    shl edx,8

    add eax,edx

    movss xmm0,DWORD PTR [rbx+rax*4+GC_CPT]

    cvtss2sd xmm0,xmm0

    ; Factor is P(node=1 | parents) or 1-P(node=1 | parents).

    mov eax,1
    mov cl,r15b
    shl eax,cl

    test eax,r12d
    jz gc_factor_zero

    jmp gc_multiply

gc_factor_zero:
    movsd xmm1,gc_oned
    subsd xmm1,xmm0

    movapd xmm0,xmm1

gc_multiply:
    mulsd xmm3,xmm0

gc_nextfactor:
    inc r15d
    jmp gc_factor

gc_accumulate:
    addsd xmm4,xmm3

    ; Does this state also satisfy the query?

    mov eax,r12d
    and eax,[rbx+GC_QMASK]

    cmp eax,[rbx+GC_QVALUE]
    jne gc_nextworld

    addsd xmm5,xmm3

gc_nextworld:
    inc r12d
    jmp gc_world

; ============================================================
; NORMALIZE CONDITIONAL PROBABILITY
; ============================================================

gc_result:
    xorpd xmm0,xmm0

    ucomisd xmm4,xmm0
    jbe gc_bad

    divsd xmm5,xmm4

    cvtsd2ss xmm0,xmm5

    maxss xmm0,gc_zero
    minss xmm0,gc_one

    jmp gc_done

gc_bad:
    movss xmm0,gc_error

gc_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gn_causal ENDP

END
