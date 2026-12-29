option casemap:none

; ============================================================
; GENESIS INTELLIGENCE CORE
; Windows x64 MASM / Zero CRT / No imports
;
; 1. Example-driven arithmetic program synthesis
; 2. Learned stochastic world models
; 3. Conservative finite-horizon planning
; 4. Structural counterfactual reasoning
; 5. Native acceptance harness
; ============================================================

PUBLIC gs_fit
PUBLIC gs_eval
PUBLIC gsf_checkpoint
PUBLIC sf_count
PUBLIC sf_budget
PUBLIC sf_seed

PUBLIC gt_diag_opcode
PUBLIC gt_diag_left
PUBLIC gt_diag_right
PUBLIC gt_diag_result
PUBLIC gsf_trace_count
PUBLIC gsf_trace_id
PUBLIC gsf_trace_rsp
PUBLIC gsf_trace_sf_count
PUBLIC gsf_trace_budget
PUBLIC gsf_trace_i
PUBLIC gsf_trace_j
PUBLIC gsf_trace_cost
PUBLIC gsf_trace_seed

PUBLIC gw_reset
PUBLIC gw_observe
PUBLIC gw_plan
PUBLIC gw_export
PUBLIC gw_import
PUBLIC gw_model_bytes

PUBLIC gc_counterfactual
PUBLIC genesis_intelligence_selftest

IFDEF GENESIS_TEST_SEAM
PUBLIC Genesis_TestConsider
PUBLIC Genesis_TestReplayCaptured
PUBLIC sf_debug_branch
ENDIF

IFDEF GENESIS_CAPTURE
PUBLIC genesis_capture_nodes
PUBLIC genesis_capture_candidate
PUBLIC genesis_capture_descriptor
PUBLIC genesis_capture_sf_count
PUBLIC genesis_capture_sf_limit
PUBLIC genesis_capture_sf_cost
PUBLIC genesis_capture_sf_opcode
PUBLIC genesis_capture_sf_i
PUBLIC genesis_capture_sf_j
PUBLIC genesis_capture_return
ENDIF

; ============================================================
; SYNTHESIS CONFIGURATION
; ============================================================

GS_EXAMPLES     EQU 8
GS_MAXCOST      EQU 7
GS_MAXNODE      EQU 2048
GS_BUDGET       EQU 100000

GS_NODEBYTES    EQU 80

GS_NOP          EQU 0
GS_NLEFT        EQU 4
GS_NRIGHT       EQU 8
GS_NCOST        EQU 12
GS_NSIG         EQU 16

GS_TRAIN        EQU 8
GS_TEST         EQU GS_TRAIN+GS_EXAMPLES*24
GS_DESCBYTES    EQU GS_TEST+GS_EXAMPLES*24

GS_PROGBYTES    EQU 8+GS_MAXCOST*8

; Arithmetic instruction set.

GS_X            EQU 0
GS_Y            EQU 1
GS_CONST        EQU 2
GS_ADD          EQU 3
GS_SUB          EQU 4
GS_MUL          EQU 5
GS_XOR          EQU 6
GS_AND          EQU 7
GS_OR           EQU 8
GS_MIN          EQU 9
GS_MAX          EQU 10

; ============================================================
; WORLD MODEL CONFIGURATION
; ============================================================

GW_STATES       EQU 16
GW_ACTIONS      EQU 8
GW_ROWS         EQU GW_STATES*GW_ACTIONS
GW_COUNTS       EQU GW_ROWS*GW_STATES

GW_MAXOBS       EQU 1000000
GW_MAXHORIZON   EQU 32

GW_MODELBYTES   EQU GW_COUNTS*4

GW_POLICYOFF    EQU GW_STATES*8
GW_PLANBYTES    EQU GW_POLICYOFF+GW_STATES*4

; ============================================================
; STRUCTURAL CAUSAL CONFIGURATION
; ============================================================

SC_MAX          EQU 8

SC_N            EQU 0
SC_EMASK        EQU 4
SC_EVALUE       EQU 8
SC_DMASK        EQU 12
SC_DVALUE       EQU 16
SC_QMASK        EQU 20
SC_QVALUE       EQU 24

SC_PARENTS      EQU 28
SC_PRIORS       EQU 60
SC_TABLE        EQU 92

SC_BYTES        EQU SC_TABLE+SC_MAX*256

.const

ALIGN 16

gx_one          REAL8 1.0
gx_zero         REAL8 0.0
gx_prior        REAL8 2.0
gx_error        REAL8 -1.0

gx_fzero        REAL4 0.0
gx_fone         REAL4 1.0

gx_tolerance    REAL8 0.000001

gx_absmask      dq 7FFFFFFFFFFFFFFFh
                dq 7FFFFFFFFFFFFFFFh

.data?

ALIGN 16

; ============================================================
; SYNTHESIS MEMORY
; ============================================================

sf_nodes        db GS_MAXNODE*GS_NODEBYTES dup(?)
sf_candidate    db GS_NODEBYTES dup(?)

sf_program      db GS_PROGBYTES dup(?)

IFDEF GENESIS_TEST_SEAM
sf_debug_branch dd ?
ENDIF

IFDEF GENESIS_CAPTURE
ALIGN 16
genesis_capture_nodes      db GS_MAXNODE*GS_NODEBYTES dup(?)
genesis_capture_candidate  db GS_NODEBYTES dup(?)
genesis_capture_descriptor dq ?
genesis_capture_sf_count   dd ?
genesis_capture_sf_limit   dd ?
genesis_capture_sf_cost    dd ?
genesis_capture_sf_opcode  dd ?
genesis_capture_sf_i       dd ?
genesis_capture_sf_j       dd ?
genesis_capture_return     dq ?
ENDIF

ALIGN 8

sf_descriptor   dq ?
sf_destination  dq ?

sf_count        dd ?
sf_budget       dd ?

sf_seed         dd ?
sf_cost         dd ?
sf_limit        dd ?

sf_i            dd ?
sf_j            dd ?
sf_opcode       dd ?

sf_testindex    dd ?

sf_result       dq ?
gsf_checkpoint  dd ?

; Call-free transition trace.  Each record is written with ordinary stores;
; no console, allocator, or helper call is made from the checkpoint path.
ALIGN 16
gsf_trace_count dd ?
gsf_trace_id    dd 64 dup(?)
gsf_trace_rsp   dq 64 dup(?)
gsf_trace_sf_count dd 64 dup(?)
gsf_trace_budget dd 64 dup(?)
gsf_trace_i     dd 64 dup(?)
gsf_trace_j     dd 64 dup(?)
gsf_trace_cost  dd 64 dup(?)
gsf_trace_seed  dd 64 dup(?)

GSF_TRACE MACRO trace_id
    LOCAL trace_restore
    push    r11
    push    r10
    push    rax
    mov     r11d, DWORD PTR [gsf_trace_count]
    and     r11d, 63              ; circular slot: retain the latest 64 records
    lea     r10, gsf_trace_id
    mov     DWORD PTR [r10+r11*4], trace_id
    lea     r10, gsf_trace_rsp
    mov     QWORD PTR [r10+r11*8], rsp
    mov     eax, sf_count
    lea     r10, gsf_trace_sf_count
    mov     DWORD PTR [r10+r11*4], eax
    mov     eax, sf_budget
    lea     r10, gsf_trace_budget
    mov     DWORD PTR [r10+r11*4], eax
    mov     eax, sf_i
    lea     r10, gsf_trace_i
    mov     DWORD PTR [r10+r11*4], eax
    mov     eax, sf_j
    lea     r10, gsf_trace_j
    mov     DWORD PTR [r10+r11*4], eax
    mov     eax, sf_cost
    lea     r10, gsf_trace_cost
    mov     DWORD PTR [r10+r11*4], eax
    mov     eax, sf_seed
    lea     r10, gsf_trace_seed
    mov     DWORD PTR [r10+r11*4], eax
    inc     DWORD PTR [gsf_trace_count]
trace_restore:
    pop     rax
    pop     r10
    pop     r11
ENDM

; ============================================================
; STOCHASTIC WORLD MODEL
; ============================================================

ALIGN 16

gw_counts       dd GW_COUNTS dup(?)
gw_totals       dd GW_ROWS dup(?)

gw_previous     REAL8 GW_STATES dup(?)
gw_next         REAL8 GW_STATES dup(?)

gw_policy       dd GW_STATES dup(?)

; ============================================================
; SELF-TEST MEMORY
; ============================================================

ALIGN 16

gt_program      db GS_PROGBYTES dup(?)
gt_plan         db GW_PLANBYTES dup(?)

gt_result       dq ?
gt_iteration    dd ?

gt_diag_opcode  dd ?
gt_diag_left    dq ?
gt_diag_right   dq ?
gt_diag_result  dq ?

.const

; ============================================================
; HELD-OUT SYNTHESIS TEST
;
; Hidden objective:
; f(x,y) = x + x*y
;
; Training and validation examples are separate.
; ============================================================

ALIGN 8

gt_examples LABEL BYTE

dd 4
dd 2

; Training examples.

dq 2,3,8
dq 4,2,12
dq 0,7,0
dq 5,5,30

dq 12 dup(0)

; Held-out examples.

dq 7,9,70
dq 1,8,9

dq 18 dup(0)

; ============================================================
; COUNTERFACTUAL TEST MODEL
;
; X = U0
; Y = X OR U1
;
; P(U0=1) = 0.25
; P(U1=1) = 0.10
;
; Observe Y=1.
; Counterfactually impose X=0.
; Query Y=1.
;
; Expected:
; P(U1=1 | Y=1) = 0.1 / 0.325
;                = 0.3076923077
; ============================================================

ALIGN 4

gt_causal LABEL BYTE

dd 2

dd 2                    ; factual evidence mask
dd 2                    ; factual evidence value

dd 1                    ; intervention mask
dd 0                    ; intervention value

dd 2                    ; counterfactual query mask
dd 2                    ; counterfactual query value

dd 0,1,6 dup(0)         ; endogenous parent masks

REAL4 0.25,0.10
REAL4 6 dup(0.0)

; X = U0.

db 0,1
db 254 dup(0)

; Y = X OR U1.

db 0,1,1,1
db 252 dup(0)

db 1536 dup(0)

gt_expectedcf REAL8 0.3076923076923077

.code

; ============================================================
; PURE INTEGER OPERATION EVALUATOR
;
; ECX opcode
; RDX left operand
; R8  right operand
;
; RAX result
;
; Arithmetic is modulo 2^64.
; Min/max compare unsigned integers.
; ============================================================

sf_binary PROC

    ; DIAGNOSTIC: capture sf_binary inputs at entry
    mov DWORD PTR [gt_diag_opcode], ecx
    mov QWORD PTR [gt_diag_left], rdx
    mov QWORD PTR [gt_diag_right], r8

    mov rax,rdx

    cmp ecx,GS_ADD
    je sb_add

    cmp ecx,GS_SUB
    je sb_sub

    cmp ecx,GS_MUL
    je sb_mul

    cmp ecx,GS_XOR
    je sb_xor

    cmp ecx,GS_AND
    je sb_and

    cmp ecx,GS_OR
    je sb_or

    cmp ecx,9
    je sb_min

    ; GS_MAX
    cmp rax,r8
    jae sb_max_done
    mov rax,r8
sb_max_done:
    mov QWORD PTR [gt_diag_result], rax   ; DIAGNOSTIC: capture MAX result
    ret

sb_min:
    mov rax,rdx
    cmp rax,r8
    jbe sb_min_done
    mov rax,r8
sb_min_done:
    ret

sb_add:
    add rax,r8
    ret

sb_sub:
    sub rax,r8
    ret

sb_mul:
    imul rax,r8
    ret

sb_xor:
    xor rax,r8
    ret

sb_and:
    and rax,r8
    ret

sb_or:
    or rax,r8
    ret

sf_binary ENDP

; ============================================================
; CANDIDATE SEMANTIC EVALUATION
;
; Evaluate candidate only against training inputs.
;
; Candidate node:
; DWORD opcode
; DWORD left
; DWORD right
; DWORD expression cost
; QWORD training_signature[8]
;
; Returns:
;  1 candidate fits all training targets
;  0 continue search
; -2 search capacity exhausted
;
; Candidate signatures are deduplicated.
; ============================================================

sf_consider PROC

    GSF_TRACE 7                    ; CP07 evaluator entered

    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp,20h

    cmp sf_budget,0
    je sfc_limit

    dec sf_budget

    mov rbx,sf_descriptor
    lea rdi,sf_candidate

    xor esi,esi

sfc_values:

    cmp esi,[rbx]
    jae sfc_matchinit

    mov ecx,[rdi+GS_NOP]

    cmp ecx,GS_X
    je sfc_x

    cmp ecx,GS_Y
    je sfc_y

    cmp ecx,GS_CONST
    je sfc_const

    ; Binary expression: obtain values previously
    ; computed for both child expressions.

    mov eax,[rdi+GS_NLEFT]
    imul eax,GS_NODEBYTES

    lea r12,sf_nodes
    add r12,rax

    mov eax,[rdi+GS_NRIGHT]
    imul eax,GS_NODEBYTES

    lea r13,sf_nodes
    add r13,rax

    mov rdx,[r12+rsi*8+GS_NSIG]
    mov r8,[r13+rsi*8+GS_NSIG]

    call sf_binary
    jmp sfc_store

sfc_x:

    mov eax,esi
    imul eax,24

    mov rax,[rbx+rax+GS_TRAIN]
    jmp sfc_store

sfc_y:

    mov eax,esi
    imul eax,24

    mov rax,[rbx+rax+GS_TRAIN+8]
    jmp sfc_store

sfc_const:

    mov eax,[rdi+GS_NLEFT]

sfc_store:

    mov [rdi+rsi*8+GS_NSIG],rax

    inc esi
    jmp sfc_values

; ============================================================
; DOES THE EXPRESSION FIT THE TRAINING DATA?
; ============================================================

sfc_matchinit:

    xor esi,esi

sfc_match:

    cmp esi,[rbx]
    jae sfc_found

    mov eax,esi
    imul eax,24

    mov rdx,[rbx+rax+GS_TRAIN+16]

    cmp rdx,[rdi+rsi*8+GS_NSIG]
    jne sfc_dedupinit

    inc esi
    jmp sfc_match

sfc_found:

    GSF_TRACE 9                    ; CP09 score/result committed

IFDEF GENESIS_TEST_SEAM
    mov sf_debug_branch,1
ENDIF

    mov r12d,1
    jmp sfc_append

; ============================================================
; SEMANTIC DEDUPLICATION
;
; Different syntax with identical training behavior
; shares a single representative.
; ============================================================

sfc_dedupinit:

IFDEF GENESIS_TEST_SEAM
    mov sf_debug_branch,2
ENDIF

    lea r13,sf_nodes
    xor r12d,r12d

sfc_dedup:

    cmp r12d,sf_count
    jae sfc_unique

    xor esi,esi

sfc_signature:

    cmp esi,[rbx]
    jae sfc_duplicate

    mov rax,[r13+rsi*8+GS_NSIG]

    cmp rax,[rdi+rsi*8+GS_NSIG]
    jne sfc_nextnode

    inc esi
    jmp sfc_signature

sfc_nextnode:

    add r13,GS_NODEBYTES
    inc r12d
    jmp sfc_dedup

sfc_unique:

    xor r12d,r12d

sfc_append:

    mov eax,sf_count

    cmp eax,GS_MAXNODE
    jae sfc_limit

    imul eax,GS_NODEBYTES

    lea rdi,sf_nodes
    add rdi,rax

    lea rsi,sf_candidate
    mov ecx,GS_NODEBYTES/8

    cld
    rep movsq

    inc sf_count

    mov eax,r12d
    jmp sfc_done

sfc_duplicate:

IFDEF GENESIS_TEST_SEAM
    mov sf_debug_branch,3
ENDIF

    xor eax,eax
    jmp sfc_done

sfc_limit:

IFDEF GENESIS_TEST_SEAM
    mov sf_debug_branch,4
ENDIF

    mov eax,-2

sfc_done:

    GSF_TRACE 8                    ; CP08 evaluator returned

IFDEF GENESIS_TEST_SEAM
    mov sf_debug_branch,5
ENDIF

    add rsp,20h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

sf_consider ENDP

IFDEF GENESIS_CAPTURE
; Test-build-only immutable snapshot. No allocation, calls, or console I/O.
; The caller invokes this immediately before the live sf_consider call.
genesis_capture_state PROC
    pushfq
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11

    lea rsi,sf_nodes
    lea rdi,genesis_capture_nodes
    mov ecx,(GS_MAXNODE*GS_NODEBYTES)/8
    rep movsq

    lea rsi,sf_candidate
    lea rdi,genesis_capture_candidate
    mov ecx,GS_NODEBYTES/8
    rep movsq

    mov rax,sf_descriptor
    mov genesis_capture_descriptor,rax
    mov eax,sf_count
    mov genesis_capture_sf_count,eax
    mov eax,sf_limit
    mov genesis_capture_sf_limit,eax
    mov eax,sf_cost
    mov genesis_capture_sf_cost,eax
    mov eax,sf_opcode
    mov genesis_capture_sf_opcode,eax
    mov eax,sf_i
    mov genesis_capture_sf_i,eax
    mov eax,sf_j
    mov genesis_capture_sf_j,eax

    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
    popfq
    ret
genesis_capture_state ENDP
ENDIF

IFDEF GENESIS_TEST_SEAM
; Focused acceptance seam.  It initializes two production seed nodes (X/Y),
; installs one candidate, and invokes the real sf_consider implementation.
; RCX=descriptor, EDX=opcode, R8D=left node, R9D=right node.
Genesis_TestConsider PROC
    push rbx
    push rsi
    push rdi
    sub rsp,20h

    mov sf_descriptor,rcx
    mov sf_count,5
    mov sf_budget,100000

    ; Seed node 0 = X and node 1 = Y, including independent signatures.
    lea rbx,sf_nodes
    mov dword ptr [rbx+GS_NOP],GS_X
    mov dword ptr [rbx+GS_NCOST],1
    mov dword ptr [rbx+GS_NOP+GS_NODEBYTES],GS_Y
    mov dword ptr [rbx+GS_NCOST+GS_NODEBYTES],1

    ; Complete production seed population: CONST 0, 1 and 2.
    mov dword ptr [rbx+GS_NOP+GS_NODEBYTES*2],GS_CONST
    mov dword ptr [rbx+GS_NLEFT+GS_NODEBYTES*2],0
    mov dword ptr [rbx+GS_NCOST+GS_NODEBYTES*2],1
    mov dword ptr [rbx+GS_NOP+GS_NODEBYTES*3],GS_CONST
    mov dword ptr [rbx+GS_NLEFT+GS_NODEBYTES*3],1
    mov dword ptr [rbx+GS_NCOST+GS_NODEBYTES*3],1
    mov dword ptr [rbx+GS_NOP+GS_NODEBYTES*4],GS_CONST
    mov dword ptr [rbx+GS_NLEFT+GS_NODEBYTES*4],2
    mov dword ptr [rbx+GS_NCOST+GS_NODEBYTES*4],1

    xor esi,esi
gts_seed:
    cmp esi,[rcx]
    jae gts_candidate
    mov eax,esi
    imul eax,24
    mov rax,[rcx+rax+GS_TRAIN]
    mov [rbx+GS_NSIG+rsi*8],rax
    mov eax,esi
    imul eax,24
    mov rax,[rcx+rax+GS_TRAIN+8]
    mov [rbx+GS_NSIG+GS_NODEBYTES+rsi*8],rax
    mov qword ptr [rbx+GS_NSIG+GS_NODEBYTES*2+rsi*8],0
    mov qword ptr [rbx+GS_NSIG+GS_NODEBYTES*3+rsi*8],1
    mov qword ptr [rbx+GS_NSIG+GS_NODEBYTES*4+rsi*8],2
    inc esi
    jmp gts_seed

gts_candidate:
    lea rdi,sf_candidate
    mov dword ptr [rdi+GS_NOP],edx
    mov dword ptr [rdi+GS_NLEFT],r8d
    mov dword ptr [rdi+GS_NRIGHT],r9d
    mov dword ptr [rdi+GS_NCOST],3
    call sf_consider

    add rsp,20h
    pop rdi
    pop rsi
    pop rbx
    ret
Genesis_TestConsider ENDP

; RCX=descriptor, RDX=captured nodes, R8=candidate, R9D=sf_count.
Genesis_TestReplayCaptured PROC
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp,20h
    mov sf_descriptor,rcx
    mov sf_debug_branch,9
    mov sf_count,r9d
    mov sf_budget,100000
    lea rsi,[rdx]
    lea rdi,sf_nodes
    mov ecx,(GS_MAXNODE*GS_NODEBYTES)/8
    rep movsq
    lea rsi,[r8]
    lea rdi,sf_candidate
    mov ecx,GS_NODEBYTES/8
    rep movsq
    call sf_consider
    add rsp,20h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
Genesis_TestReplayCaptured ENDP
ENDIF

; ============================================================
; COMPILE EXPRESSION TREE TO POSTFIX BYTECODE
;
; ECX = synthesized node index.
;
; Output bytecode:
; DWORD instruction_count
; DWORD reserved
; repeated:
;   DWORD opcode
;   DWORD immediate
; ============================================================

sf_emit PROC

    push rbx
    sub rsp,20h

    mov eax,ecx
    imul eax,GS_NODEBYTES

    lea rbx,sf_nodes
    add rbx,rax

    cmp dword ptr [rbx+GS_NOP],GS_CONST
    jbe sfe_append

    ; Postfix order: left, right, operator.

    mov ecx,[rbx+GS_NLEFT]
    call sf_emit

    mov ecx,[rbx+GS_NRIGHT]
    call sf_emit

sfe_append:

    mov eax,dword ptr [sf_program]

    lea rdx,sf_program+8
    lea rdx,[rdx+rax*8]

    mov ecx,[rbx+GS_NOP]
    mov [rdx],ecx

    xor eax,eax

    cmp ecx,GS_CONST
    jne sfe_immediate

    mov eax,[rbx+GS_NLEFT]

sfe_immediate:

    mov [rdx+4],eax

    inc dword ptr [sf_program]

    add rsp,20h
    pop rbx
    ret

sf_emit ENDP

; ============================================================
; INDEPENDENT SYNTHESIZED PROGRAM EVALUATOR
;
; int gs_eval(
;   const void* program, RCX
;   uint64_t x,          RDX
;   uint64_t y,          R8
;   uint64_t* result     R9
; );
;
; Returns 1 on success, 0 on invalid bytecode.
;
; No native-code generation, arbitrary memory instructions,
; system calls, indirect jumps or external side effects.
; ============================================================

gs_eval PROC

    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp,01B0h

    test rcx,rcx
    jz gse_bad

    test r9,r9
    jz gse_bad

    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8
    mov r12,r9

    mov r13d,[rbx]

    cmp r13d,1
    jb gse_bad

    cmp r13d,GS_MAXCOST
    ja gse_bad

    cmp dword ptr [rbx+4],0
    jne gse_bad

    xor r10d,r10d            ; instruction index
    xor r11d,r11d            ; stack depth

gse_instruction:

    cmp r10d,r13d
    jae gse_finish

    lea rax,[rbx+r10*8+8]

    mov ecx,[rax]
    mov eax,[rax+4]

    cmp ecx,GS_MAX
    ja gse_bad

    cmp ecx,GS_CONST
    je gse_constant

    test eax,eax
    jnz gse_bad

    cmp ecx,GS_X
    je gse_x

    cmp ecx,GS_Y
    je gse_y

    ; Binary operation consumes two stack entries.

    cmp r11d,2
    jb gse_bad

    dec r11d
    mov r8,[rsp+r11*8+20h]

    dec r11d
    mov rdx,[rsp+r11*8+20h]

    ; DIAGNOSTIC: capture sf_binary inputs
    mov DWORD PTR [gt_diag_opcode], ecx
    mov QWORD PTR [gt_diag_left], rdx
    mov QWORD PTR [gt_diag_right], r8

    ; Inline MIN/MAX to bypass sf_binary cmova/cmovb defect
    cmp ecx, 9          ; GS_MIN?
    je gs_min_inline
    cmp ecx, 10         ; GS_MAX?
    je gs_max_inline
    call sf_binary
    jmp gse_push

gs_min_inline:
    mov rax, rdx        ; RAX = left operand
    cmp rax, r8         ; Compare left vs right (unsigned)
    jbe gs_min_done     ; If left <= right, keep left
    mov rax, r8         ; Otherwise right is smaller
gs_min_done:
    jmp gse_push

gs_max_inline:
    mov rax, rdx        ; RAX = left operand
    cmp rax, r8         ; Compare left vs right (unsigned)
    jae gs_max_done     ; If left >= right, keep left
    mov rax, r8         ; Otherwise right is larger
gs_max_done:
    jmp gse_push

gse_constant:

    cmp eax,2
    ja gse_bad

    jmp gse_push

gse_x:

    mov rax,rsi
    jmp gse_push

gse_y:

    mov rax,rdi

gse_push:

    cmp r11d,GS_MAXCOST
    jae gse_bad

    mov [rsp+r11*8+20h],rax

    inc r11d
    inc r10d

    jmp gse_instruction

gse_finish:

    cmp r11d,1
    jne gse_bad

    mov rax,[rsp+20h]
    mov [r12],rax

    mov eax,1
    jmp gse_done

gse_bad:

    xor eax,eax

gse_done:

    add rsp,01B0h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

gs_eval ENDP

; ============================================================
; EXAMPLE-DRIVEN PROGRAM SYNTHESIS
;
; int gs_fit(
;   const void* descriptor, RCX
;   uint32_t bytes,         EDX
;   void* output_program    R8
; );
;
; Descriptor:
; DWORD training_count
; DWORD validation_count
; QWORD training[8][3]    ; x,y,target
; QWORD validation[8][3]  ; x,y,target
;
; Output program capacity: GS_PROGBYTES.
;
; Returns:
;  1 discovered program passes validation
;  2 training fit, failed held-out validation
;  0 no expression found in represented search space
; -1 invalid descriptor
; -2 resource boundary reached
;
; Validation is NOT used to select or rank candidates.
; Only the first training-fit program is tested.
; Output is published only after validation succeeds.
; ============================================================

gs_fit PROC

    GSF_TRACE 1                    ; CP01 entry

    push rbx
    push rsi
    push rdi
    sub rsp,20h

    mov DWORD PTR [gsf_checkpoint],1

    test rcx,rcx
    jz gsf_bad

    test r8,r8
    jz gsf_bad

    cmp edx,GS_DESCBYTES
    jne gsf_bad

    cmp dword ptr [rcx],2
    mov DWORD PTR [gsf_checkpoint],201
    jb gsf_bad

    cmp dword ptr [rcx],GS_EXAMPLES
    mov DWORD PTR [gsf_checkpoint],202
    ja gsf_bad

    cmp dword ptr [rcx+4],1
    mov DWORD PTR [gsf_checkpoint],203
    jb gsf_bad

    cmp dword ptr [rcx+4],GS_EXAMPLES
    mov DWORD PTR [gsf_checkpoint],204
    ja gsf_bad

    mov DWORD PTR [gsf_checkpoint],205

    mov sf_descriptor,rcx
    mov sf_destination,r8

    GSF_TRACE 2                    ; CP02 descriptor validation complete

    mov DWORD PTR [gsf_checkpoint],3

    mov sf_count,0
    mov sf_budget,GS_BUDGET

    lea rdi,sf_candidate
    mov ecx,GS_NODEBYTES/8

    xor eax,eax
    cld
    rep stosq

    GSF_TRACE 3                    ; CP03 candidate storage initialized

    mov DWORD PTR [gsf_checkpoint],4

    ; Seed the search with x, y, 0, 1 and 2.

    mov sf_seed,0

gsf_seed:

    mov DWORD PTR [gsf_checkpoint],5

    mov eax,sf_seed

    cmp eax,5
    jae gsf_begin

    mov dword ptr [sf_candidate+GS_NCOST],1

    mov dword ptr [sf_candidate+GS_NLEFT],0
    mov dword ptr [sf_candidate+GS_NRIGHT],0

    cmp eax,2
    jb gsf_seedop

    sub eax,2

    mov dword ptr [sf_candidate+GS_NLEFT],eax

    mov eax,GS_CONST

gsf_seedop:

    mov dword ptr [sf_candidate+GS_NOP],eax

    mov DWORD PTR [gsf_checkpoint],6

    call sf_consider

    mov DWORD PTR [gsf_checkpoint],7

    cmp eax,1
    je gsf_found

    cmp eax,-2
    je gsf_limit

    inc sf_seed
    jmp gsf_seed

; ============================================================
; BOTTOM-UP EXPRESSION SEARCH
;
; Tree costs increase as 1,3,5,7.
;
; New expression cost:
; left.cost + right.cost + 1
; ============================================================

gsf_begin:

    GSF_TRACE 4                    ; CP04 candidate enumeration begins

    mov DWORD PTR [gsf_checkpoint], 801
    mov sf_cost,3

gsf_costloop:

    mov DWORD PTR [gsf_checkpoint], 802
    mov eax,sf_cost
    cmp eax,GS_MAXCOST
    ja gsf_none

    mov eax,sf_count
    mov sf_limit,eax

    mov sf_i,0

gsf_left:

    mov eax,sf_i

    cmp eax,sf_limit
    jae gsf_nextcost

    mov sf_j,0

gsf_right:

    mov eax,sf_j

    cmp eax,sf_limit
    jae gsf_nextleft

    mov eax,sf_i
    imul eax,GS_NODEBYTES

    lea rbx,sf_nodes
    add rbx,rax

    mov eax,sf_j
    imul eax,GS_NODEBYTES

    lea rdx,sf_nodes
    add rdx,rax

    mov eax,[rbx+GS_NCOST]

    add eax,[rdx+GS_NCOST]
    inc eax

    cmp eax,sf_cost
    jne gsf_nextright

    mov dword ptr [sf_candidate+GS_NCOST],eax

    mov eax,sf_i
    mov dword ptr [sf_candidate+GS_NLEFT],eax

    mov eax,sf_j
    mov dword ptr [sf_candidate+GS_NRIGHT],eax

    mov sf_opcode,GS_ADD

gsf_operator:

    GSF_TRACE 5                    ; CP05 candidate selected

    mov eax,sf_opcode

    cmp eax,GS_MAX
    ja gsf_nextright

    mov dword ptr [sf_candidate+GS_NOP],eax

    GSF_TRACE 6                    ; CP06 candidate node constructed

    ; Trace the canonical cost-3 X/Y MIN shape without changing search.
    cmp eax,GS_MIN
    jne gsf_trace_done
    cmp sf_i,0
    jne gsf_trace_done
    cmp sf_j,1
    jne gsf_trace_done
    mov DWORD PTR [gsf_checkpoint], 901
gsf_trace_done:

IFDEF GENESIS_CAPTURE
    call genesis_capture_state
ENDIF

    call sf_consider

IFDEF GENESIS_CAPTURE
    movsxd rax,eax
    mov genesis_capture_return,rax
ENDIF

    cmp eax,1
    je gsf_found

    cmp eax,-2
    je gsf_limit

    inc sf_opcode
    jmp gsf_operator

gsf_nextright:

    GSF_TRACE 10                   ; CP10 next candidate transition

    inc sf_j
    jmp gsf_right

gsf_nextleft:

    inc sf_i
    jmp gsf_left

gsf_nextcost:

    add sf_cost,2
    jmp gsf_costloop

; ============================================================
; COMPILE DISCOVERED EXPRESSION
; ============================================================

gsf_found:

    GSF_TRACE 11                   ; CP11 winning candidate selected

    lea rdi,sf_program
    mov ecx,GS_PROGBYTES/8

    xor eax,eax

    cld
    rep stosq

    mov ecx,sf_count
    dec ecx

    call sf_emit

    ; Replay all training examples using the separate VM,
    ; not the memoized candidate signatures.

    mov sf_testindex,0

gsf_replaytraining:

    mov eax,sf_testindex
    mov rbx,sf_descriptor

    cmp eax,[rbx]
    jae gsf_validationinit

    imul eax,24

    lea rsi,[rbx+rax+GS_TRAIN]

    lea rcx,sf_program
    mov rdx,[rsi]
    mov r8,[rsi+8]
    lea r9,sf_result

    call gs_eval

    test eax,eax
    jz gsf_bad

    mov rax,sf_result

    cmp rax,[rsi+16]
    jne gsf_bad

    inc sf_testindex
    jmp gsf_replaytraining

; ============================================================
; HELD-OUT VALIDATION
; ============================================================

gsf_validationinit:

    mov sf_testindex,0

gsf_validate:

    mov eax,sf_testindex
    mov rbx,sf_descriptor

    cmp eax,[rbx+4]
    jae gsf_publish

    imul eax,24

    lea rsi,[rbx+rax+GS_TEST]

    lea rcx,sf_program
    mov rdx,[rsi]
    mov r8,[rsi+8]
    lea r9,sf_result

    call gs_eval

    test eax,eax
    jz gsf_failedvalidation

    mov rax,sf_result

    cmp rax,[rsi+16]
    jne gsf_failedvalidation

    inc sf_testindex
    jmp gsf_validate

gsf_publish:

    mov rdi,sf_destination
    lea rsi,sf_program

    mov ecx,GS_PROGBYTES/8

    cld
    rep movsq

    GSF_TRACE 12                   ; CP12 output descriptor written

    mov eax,1
    GSF_TRACE 13                   ; CP13 successful return
    jmp gsf_done

gsf_failedvalidation:

    mov DWORD PTR [gsf_checkpoint], 804
    mov eax,2
    jmp gsf_done

gsf_none:

    mov DWORD PTR [gsf_checkpoint], 803
    xor eax,eax
    jmp gsf_done

gsf_limit:

    mov eax,-2
    jmp gsf_done

gsf_bad:
    mov eax,-1

gsf_done:

    add rsp,20h
    pop rdi
    pop rsi
    pop rbx
    ret

gs_fit ENDP

; ============================================================
; STOCHASTIC WORLD MODEL
;
; Learns:
; P(next_state | current_state, action)
;
; Observations are accumulated as integer transition counts.
; No transition probabilities are hard-coded.
; ============================================================

gw_reset PROC

    push rdi

    lea rdi,gw_counts
    mov ecx,GW_COUNTS

    xor eax,eax

    cld
    rep stosd

    lea rdi,gw_totals
    mov ecx,GW_ROWS

    rep stosd

    pop rdi

    mov eax,1
    ret

gw_reset ENDP

; ============================================================
; RECORD AN OBSERVED TRANSITION
;
; ECX current state
; EDX action
; R8D resulting state
;
; EAX = 1 accepted, 0 rejected.
;
; Saturated rows reject additional observations rather
; than overflow or silently alter their statistics.
; ============================================================

gw_observe PROC

    cmp ecx,GW_STATES
    jae gwo_bad

    cmp edx,GW_ACTIONS
    jae gwo_bad

    cmp r8d,GW_STATES
    jae gwo_bad

    ; Row = state*8 + action.

    lea eax,[rcx*8+rdx]

    lea r9,gw_totals

    cmp dword ptr [r9+rax*4],GW_MAXOBS
    jae gwo_bad

    inc dword ptr [r9+rax*4]

    ; Transition = row*16 + next_state.

    shl eax,4
    add eax,r8d

    lea r9,gw_counts

    inc dword ptr [r9+rax*4]

    mov eax,1
    ret

gwo_bad:

    xor eax,eax
    ret

gw_observe ENDP

; ============================================================
; PLANNING UNDER UNCERTAINTY
;
; int gw_plan(
;   uint32_t goal_mask,    ECX
;   uint32_t horizon,      EDX
;   uint32_t min_samples,  R8D
;   void* output           R9
; );
;
; For each state, computes a first action and conservative
; probability estimate of reaching the goal within horizon.
;
; Recurrence:
;
; V[0,s] = 1 if goal(s), otherwise 0
;
; Q[h,s,a] =
;   sum(count[s,a,t] * V[h-1,t]) / (N[s,a] + 2)
;
; V[h,s] = max_a Q[h,s,a]
;
; The extra two pseudocounts represent an unknown failure
; outcome. This penalizes limited empirical evidence.
;
; It is NOT a formal statistical confidence bound.
;
; Actions with fewer than min_samples are excluded.
; Goals are absorbing for the reachability objective.
;
; Output:
; REAL8 probability[16]
; DWORD action[16]     ; -1 if no supported action or goal
;
; EAX = 1 success, 0 invalid arguments.
; ============================================================

gw_plan PROC

    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp,20h

    test ecx,ecx
    jz gwp_bad

    test ecx,0FFFF0000h
    jnz gwp_bad

    cmp edx,1
    jb gwp_bad

    cmp edx,GW_MAXHORIZON
    ja gwp_bad

    cmp r8d,1
    jb gwp_bad

    cmp r8d,GW_MAXOBS
    ja gwp_bad

    test r9,r9
    jz gwp_bad

    mov r12d,ecx             ; goal mask
    mov r13d,edx             ; horizon remaining
    mov r14d,r8d             ; minimum observations
    mov r15,r9               ; result buffer

    lea r10,gw_previous
    lea r11,gw_policy

    xor ebx,ebx

gwp_initialize:

    xorpd xmm0,xmm0

    bt r12d,ebx
    jnc gwp_initstore

    movsd xmm0,gx_one

gwp_initstore:

    movsd QWORD PTR [r10+rbx*8],xmm0

    mov dword ptr [r11+rbx*4],-1

    inc ebx

    cmp ebx,GW_STATES
    jb gwp_initialize

; ============================================================
; BELLMAN BACKWARD DYNAMIC PROGRAMMING
; ============================================================

gwp_horizon:

    xor ebx,ebx

gwp_state:

    xorpd xmm3,xmm3          ; best probability
    mov edi,-1               ; best action

    bt r12d,ebx
    jnc gwp_actioninit

    movsd xmm3,gx_one
    jmp gwp_storestate

gwp_actioninit:

    xor esi,esi

gwp_action:

    cmp esi,GW_ACTIONS
    jae gwp_storestate

    lea eax,[rbx*8+rsi]

    lea r10,gw_totals
    mov ecx,[r10+rax*4]

    ; Reject insufficiently observed actions.

    cmp ecx,r14d
    jb gwp_nextaction

    ; Denominator with conservative unknown-outcome prior.

    cvtsi2sd xmm4,ecx
    addsd xmm4,gx_prior

    ; Obtain transition-count row.

    shl eax,6

    lea r10,gw_counts
    add r10,rax

    lea r11,gw_previous

    xor edx,edx
    xorpd xmm2,xmm2

gwp_transition:

    mov eax,[r10+rdx*4]

    cvtsi2sd xmm0,eax

    mulsd xmm0,QWORD PTR [r11+rdx*8]

    addsd xmm2,xmm0

    inc edx

    cmp edx,GW_STATES
    jb gwp_transition

    divsd xmm2,xmm4

    ; Keep first action on equal scores.
    ; A zero-valued action is not recommended.

    ucomisd xmm2,xmm3
    jbe gwp_nextaction

    movapd xmm3,xmm2
    mov edi,esi

gwp_nextaction:

    inc esi
    jmp gwp_action

gwp_storestate:

    lea r10,gw_next
    movsd QWORD PTR [r10+rbx*8],xmm3

    lea r11,gw_policy
    mov [r11+rbx*4],edi

    inc ebx

    cmp ebx,GW_STATES
    jb gwp_state

    ; Promote complete horizon, never partially updated values.

    lea rsi,gw_next
    lea rdi,gw_previous

    mov ecx,GW_STATES

    cld
    rep movsq

    dec r13d
    jnz gwp_horizon

    ; Export probability and action arrays.

    mov rdi,r15
    lea rsi,gw_previous

    mov ecx,GW_STATES

    rep movsq

    lea rsi,gw_policy
    mov ecx,GW_STATES

    rep movsd

    mov eax,1
    jmp gwp_done

gwp_bad:

    xor eax,eax

gwp_done:

    add rsp,20h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

gw_plan ENDP

; ============================================================
; WORLD MODEL CHECKPOINT INTERFACE
;
; Checkpoint contains transition counts only.
; Row totals are independently reconstructed on import.
;
; Existing Genesis RAMF publication can persist this buffer.
; ============================================================

gw_model_bytes PROC

    mov eax,GW_MODELBYTES
    ret

gw_model_bytes ENDP

gw_export PROC

    test rcx,rcx
    jz gwe_bad

    cmp edx,GW_MODELBYTES
    jne gwe_bad

    push rsi
    push rdi

    mov rdi,rcx
    lea rsi,gw_counts

    mov ecx,GW_COUNTS

    cld
    rep movsd

    pop rdi
    pop rsi

    mov eax,1
    ret

gwe_bad:

    xor eax,eax
    ret

gw_export ENDP

; ============================================================
; VALIDATED CHECKPOINT IMPORT
;
; RCX count buffer
; EDX exact byte length
;
; Validate every row before changing live model.
; Caller must provide a stable nonoverlapping buffer.
; ============================================================

gw_import PROC

    push rbx
    push rsi
    push rdi

    test rcx,rcx
    jz gwi_bad

    cmp edx,GW_MODELBYTES
    jne gwi_bad

    mov rbx,rcx

    mov r10,rbx
    xor r8d,r8d

gwi_validate_row:

    xor r9d,r9d
    xor eax,eax

gwi_validate_count:

    mov edx,[r10+r9*4]

    cmp edx,GW_MAXOBS
    ja gwi_bad

    add eax,edx

    cmp eax,GW_MAXOBS
    ja gwi_bad

    inc r9d

    cmp r9d,GW_STATES
    jb gwi_validate_count

    add r10,GW_STATES*4

    inc r8d

    cmp r8d,GW_ROWS
    jb gwi_validate_row

    ; All input rows passed.

    mov rsi,rbx
    lea rdi,gw_counts

    mov ecx,GW_COUNTS

    cld
    rep movsd

    ; Independently reconstruct row totals.

    lea r10,gw_counts
    lea r11,gw_totals

    xor r8d,r8d

gwi_rebuild_row:

    xor eax,eax
    xor r9d,r9d

gwi_rebuild_count:

    add eax,[r10+r9*4]

    inc r9d

    cmp r9d,GW_STATES
    jb gwi_rebuild_count

    mov [r11+r8*4],eax

    add r10,GW_STATES*4

    inc r8d

    cmp r8d,GW_ROWS
    jb gwi_rebuild_row

    mov eax,1
    jmp gwi_done

gwi_bad:

    xor eax,eax

gwi_done:

    pop rdi
    pop rsi
    pop rbx
    ret

gw_import ENDP

; ============================================================
; STRUCTURAL CAUSAL MODEL
;
; Each endogenous variable is computed by a deterministic
; mechanism that depends on earlier endogenous variables
; and one independently distributed exogenous bit.
;
; For variable i:
;
; row = (world & parent_mask[i]) |
;       (latent_bit[i] << i)
;
; output = truth_table[i][row]
;
; The same latent assignment is reused in factual and
; counterfactual worlds.
; ============================================================

; RCX = structural descriptor
; EDX = latent state
; R8D = intervention mask
; R9D = intervention values
;
; Returns EAX = endogenous world assignment.

sc_world PROC

    xor eax,eax
    xor r10d,r10d

scw_node:

    cmp r10d,[rcx+SC_N]
    jae scw_done

    ; Interventions replace the structural mechanism.

    bt r8d,r10d
    jnc scw_mechanism

    bt r9d,r10d
    jnc scw_next

    bts eax,r10d
    jmp scw_next

scw_mechanism:

    mov r11d,[rcx+r10*4+SC_PARENTS]

    and r11d,eax

    ; Include this variable's exogenous input.

    bt edx,r10d
    jnc scw_index

    bts r11d,r10d

scw_index:

    ; Offset into the variable's 256-byte truth table.

    shl r10d,8
    add r11d,r10d
    shr r10d,8

    cmp byte ptr [rcx+r11+SC_TABLE],0
    je scw_next

    bts eax,r10d

scw_next:

    inc r10d
    jmp scw_node

scw_done:

    ret

sc_world ENDP

; ============================================================
; EXACT COUNTERFACTUAL INFERENCE
;
; double gc_counterfactual(
;   const void* descriptor, RCX
;   uint32_t bytes         EDX
; );
;
; Descriptor layout:
;
; DWORD variable_count
; DWORD factual_evidence_mask
; DWORD factual_evidence_values
; DWORD intervention_mask
; DWORD intervention_values
; DWORD counterfactual_query_mask
; DWORD counterfactual_query_values
; DWORD parent_masks[8]
; FLOAT exogenous_probability[8]
; BYTE  truth_table[8][256]
;
; Returns conditional counterfactual probability,
; or -1.0 if invalid or factual evidence is impossible.
; ============================================================

gc_counterfactual PROC

    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp,20h

    test rcx,rcx
    jz gcc_bad

    cmp edx,SC_BYTES
    jne gcc_bad

    mov rbx,rcx

    mov r14d,[rbx+SC_N]

    cmp r14d,1
    jb gcc_bad

    cmp r14d,SC_MAX
    ja gcc_bad

    ; Number of latent assignments.

    mov ecx,r14d
    mov r13d,1

    shl r13d,cl

    lea r8d,[r13-1]

    ; Validate all three mask/value pairs.

    mov ecx,SC_EMASK

gcc_mask:

    mov eax,[rbx+rcx]
    mov edx,[rbx+rcx+4]

    mov r9d,r8d
    not r9d

    test eax,r9d
    jnz gcc_bad

    mov r9d,eax
    not r9d

    test edx,r9d
    jnz gcc_bad

    add ecx,8

    cmp ecx,SC_PARENTS
    jb gcc_mask

    ; Validate topology, exogenous priors, truth tables.

    xor r15d,r15d

gcc_validate_node:

    cmp r15d,r14d
    jae gcc_begin

    mov ecx,r15d
    mov eax,1

    shl eax,cl
    dec eax
    not eax

    ; Parents must be lower-index variables.

    test eax,[rbx+r15*4+SC_PARENTS]
    jnz gcc_bad

    movss xmm0,DWORD PTR [rbx+r15*4+SC_PRIORS]

    ucomiss xmm0,gx_fzero
    jp gcc_bad
    jb gcc_bad

    ucomiss xmm0,gx_fone
    ja gcc_bad

    mov eax,r15d
    shl eax,8

    lea rsi,[rbx+rax+SC_TABLE]

    xor edi,edi

gcc_validate_table:

    cmp byte ptr [rsi+rdi],1
    ja gcc_bad

    inc edi

    cmp edi,256
    jb gcc_validate_table

    inc r15d
    jmp gcc_validate_node

; ============================================================
; ABDUCTION: CONDITION LATENT STATES ON FACTUAL EVIDENCE
; ACTION: APPLY INTERVENTION
; PREDICTION: EVALUATE COUNTERFACTUAL WORLD
; ============================================================

gcc_begin:

    xor r12d,r12d

    xorpd xmm4,xmm4         ; evidence probability
    xorpd xmm5,xmm5         ; counterfactual query mass

gcc_latent:

    cmp r12d,r13d
    jae gcc_result

    ; Factual world: no intervention.

    mov rcx,rbx
    mov edx,r12d

    xor r8d,r8d
    xor r9d,r9d

    call sc_world

    and eax,[rbx+SC_EMASK]

    cmp eax,[rbx+SC_EVALUE]
    jne gcc_nextlatent

    ; Compute prior mass of this latent assignment.

    movsd xmm3,gx_one

    xor r15d,r15d

gcc_probability:

    cmp r15d,r14d
    jae gcc_counterworld

    movss xmm0,DWORD PTR [rbx+r15*4+SC_PRIORS]

    cvtss2sd xmm0,xmm0

    bt r12d,r15d
    jc gcc_multiply

    movsd xmm1,gx_one
    subsd xmm1,xmm0

    movapd xmm0,xmm1

gcc_multiply:

    mulsd xmm3,xmm0

    inc r15d
    jmp gcc_probability

gcc_counterworld:

    addsd xmm4,xmm3

    ; Counterfactual world uses EXACTLY the same latent state.

    mov rcx,rbx
    mov edx,r12d

    mov r8d,[rbx+SC_DMASK]
    mov r9d,[rbx+SC_DVALUE]

    call sc_world

    and eax,[rbx+SC_QMASK]

    cmp eax,[rbx+SC_QVALUE]
    jne gcc_nextlatent

    addsd xmm5,xmm3

gcc_nextlatent:

    inc r12d
    jmp gcc_latent

gcc_result:

    xorpd xmm0,xmm0

    ucomisd xmm4,xmm0
    jbe gcc_bad

    movapd xmm0,xmm5
    divsd xmm0,xmm4

    maxsd xmm0,gx_zero
    minsd xmm0,gx_one

    jmp gcc_done

gcc_bad:

    movsd xmm0,gx_error

gcc_done:

    add rsp,20h

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

gc_counterfactual ENDP

; ============================================================
; NATIVE ACCEPTANCE HARNESS
;
; Return:
; 0 = all included tests passed
; 1 = synthesis failed
; 2 = synthesized program generalization failed
; 3 = world-model training failed
; 4 = immediate planning failed
; 5 = multi-step planning failed
; 6 = counterfactual inference failed
;
; The test resets the global world-model state.
; Run in an isolated test instance, not a live learned store.
; ============================================================

genesis_intelligence_selftest PROC

    sub rsp,28h

    ; ========================================================
    ; TEST 1: DISCOVER AN UNPROVIDED ARITHMETIC EXPRESSION
    ; ========================================================

    lea rcx,gt_examples
    mov edx,GS_DESCBYTES
    lea r8,gt_program

    call gs_fit

    cmp eax,1
    jne gt_fail1

    ; Additional example, not used in either
    ; training or the first validation set.

    lea rcx,gt_program

    mov edx,9
    mov r8d,4

    lea r9,gt_result

    call gs_eval

    cmp eax,1
    jne gt_fail2

    cmp gt_result,45
    jne gt_fail2

    ; ========================================================
    ; TEST 2: LEARN STOCHASTIC TRANSITIONS
    ;
    ; States:
    ; 0 = initial state
    ; 1 = intermediate state
    ; 2 = goal state
    ; 3 = failed state
    ;
    ; Action 0 from state 0:
    ; five successes, five failures.
    ;
    ; Action 1 from state 0:
    ; ten transitions to state 1.
    ;
    ; Action 0 from state 1:
    ; ten transitions to goal state 2.
    ; ========================================================

    call gw_reset

    mov gt_iteration,5

gt_risky:

    xor ecx,ecx
    xor edx,edx
    mov r8d,2

    call gw_observe

    test eax,eax
    jz gt_fail3

    xor ecx,ecx
    xor edx,edx
    mov r8d,3

    call gw_observe

    test eax,eax
    jz gt_fail3

    dec gt_iteration
    jnz gt_risky

    mov gt_iteration,10

gt_safe:

    xor ecx,ecx
    mov edx,1
    mov r8d,1

    call gw_observe

    test eax,eax
    jz gt_fail3

    mov ecx,1
    xor edx,edx
    mov r8d,2

    call gw_observe

    test eax,eax
    jz gt_fail3

    dec gt_iteration
    jnz gt_safe

    ; ========================================================
    ; TEST 3: ONE-STEP GOAL
    ;
    ; Only the risky direct action reaches the goal
    ; within one step.
    ; ========================================================

    mov ecx,4
    mov edx,1
    mov r8d,1
    lea r9,gt_plan

    call gw_plan

    test eax,eax
    jz gt_fail4

    cmp dword ptr [gt_plan+GW_POLICYOFF],0
    jne gt_fail4

    ; ========================================================
    ; TEST 4: TWO-STEP GOAL
    ;
    ; The longer route has a better conservative
    ; probability of success.
    ; ========================================================

    mov ecx,4
    mov edx,2
    mov r8d,1
    lea r9,gt_plan

    call gw_plan

    test eax,eax
    jz gt_fail5

    cmp dword ptr [gt_plan+GW_POLICYOFF],1
    jne gt_fail5

    ; Intermediate state chooses action 0.

    cmp dword ptr [gt_plan+GW_POLICYOFF+4],0
    jne gt_fail5

    ; Expected conservative estimate = (10/12)^2.

    mov eax,10
    cvtsi2sd xmm1,eax

    mov eax,12
    cvtsi2sd xmm2,eax

    divsd xmm1,xmm2
    mulsd xmm1,xmm1

    movsd xmm0,qword ptr [gt_plan]

    subsd xmm0,xmm1
    andpd xmm0,xmmword ptr [gx_absmask]

    ucomisd xmm0,gx_tolerance
    jp gt_fail5
    ja gt_fail5

    ; ========================================================
    ; TEST 5: EXACT STRUCTURAL COUNTERFACTUAL
    ; ========================================================

    lea rcx,gt_causal
    mov edx,SC_BYTES

    call gc_counterfactual

    subsd xmm0,gt_expectedcf
    andpd xmm0,xmmword ptr [gx_absmask]

    ucomisd xmm0,gx_tolerance
    jp gt_fail6
    ja gt_fail6

    xor eax,eax
    jmp gt_done

gt_fail1:
    mov eax,1
    jmp gt_done

gt_fail2:
    mov eax,2
    jmp gt_done

gt_fail3:
    mov eax,3
    jmp gt_done

gt_fail4:
    mov eax,4
    jmp gt_done

gt_fail5:
    mov eax,5
    jmp gt_done

gt_fail6:
    mov eax,6

gt_done:

    add rsp,28h
    ret

genesis_intelligence_selftest ENDP

END
