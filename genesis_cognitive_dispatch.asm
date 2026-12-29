option casemap:none

; ============================================================
; GENESIS UNIFIED COGNITIVE DISPATCH
;
; Links to previous native Genesis modules.
; No external runtime dependencies.
;
; All operations use caller-owned data buffers.
; Calls must be serialized because older Genesis modules
; have shared working memory.
;
; Public API:
;   genesis_solve - unified computational ABI
; ============================================================

EXTERN gs_fit:PROC
EXTERN gs_eval:PROC

EXTERN ga_fit:PROC
EXTERN ga_apply:PROC
EXTERN ga_compose:PROC

EXTERN gn_predict:PROC

EXTERN gw_plan:PROC

EXTERN gn_causal:PROC
EXTERN gc_counterfactual:PROC

EXTERN gm_predict:PROC
EXTERN gm_render:PROC

PUBLIC genesis_solve

; ============================================================
; REQUEST DESCRIPTOR, 32 bytes
;
; DWORD operation
; DWORD input_bytes
; DWORD output_bytes
; DWORD reserved, must be zero
; QWORD input_pointer
; QWORD output_pointer
;
; Return:
;   1 completed
;   0 no supported conclusion / invalid model evidence
;  -1 invalid request
;  -2 search resource boundary
;  -3 held-out validation rejected learned skill
; ============================================================

GD_OP           EQU 0
GD_INBYTES      EQU 4
GD_OUTBYTES     EQU 8
GD_RESERVED     EQU 12
GD_IN           EQU 16
GD_OUT          EQU 24

GD_ARITH_FIT    EQU 0
GD_ARITH_EVAL   EQU 1

GD_ABSTRACT_FIT EQU 2
GD_ABSTRACT_RUN EQU 3
GD_COMPOSE      EQU 4

GD_NEURAL       EQU 5
GD_WORLDPLAN    EQU 6

GD_CAUSAL       EQU 7
GD_COUNTERFACT  EQU 8

GD_MAP_PREDICT  EQU 9
GD_MAP_RENDER   EQU 10

GD_GS_DESC      EQU 392
GD_GS_PROGRAM   EQU 64

GD_GA_DESC      EQU 2056
GD_GA_SKILL     EQU 648

GD_GN_RESULT    EQU 1156
GD_WORLD_RESULT EQU 192

GD_CAUSAL_BYTES EQU 8252
GD_CF_BYTES     EQU 2140

GD_MAP_BYTES    EQU 67592

.const

gd_zero32       REAL4 0.0
gd_one32        REAL4 1.0

gd_sumlow       REAL4 0.999
gd_sumhigh      REAL4 1.001

gd_zero64       REAL8 0.0
gd_one64        REAL8 1.0

.code

genesis_solve PROC

    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp,4B0h

    test rcx,rcx
    jz gd_invalid

    cmp dword ptr [rcx+GD_RESERVED],0
    jne gd_invalid

    mov rbx,[rcx+GD_IN]
    mov rsi,[rcx+GD_OUT]

    test rbx,rbx
    jz gd_invalid

    test rsi,rsi
    jz gd_invalid

    mov edi,[rcx+GD_OP]

    mov r12d,[rcx+GD_INBYTES]
    mov r13d,[rcx+GD_OUTBYTES]

    cmp edi,GD_ARITH_FIT
    je gd_arithfit

    cmp edi,GD_ARITH_EVAL
    je gd_aritheval

    cmp edi,GD_ABSTRACT_FIT
    je gd_abstractfit

    cmp edi,GD_ABSTRACT_RUN
    je gd_abstractrun

    cmp edi,GD_COMPOSE
    je gd_compose

    cmp edi,GD_NEURAL
    je gd_neural

    cmp edi,GD_WORLDPLAN
    je gd_world

    cmp edi,GD_CAUSAL
    je gd_causal

    cmp edi,GD_COUNTERFACT
    je gd_counterfact

    cmp edi,GD_MAP_PREDICT
    je gd_mapping

    cmp edi,GD_MAP_RENDER
    je gd_mapping

    jmp gd_invalid

; ============================================================
; LEARN ARITHMETIC SKILL
; ============================================================

gd_arithfit:

    cmp r12d,GD_GS_DESC
    jne gd_invalid

    cmp r13d,GD_GS_PROGRAM
    jne gd_invalid

    mov rcx,rbx
    mov edx,r12d
    mov r8,rsi

    call gs_fit

    cmp eax,2
    je gd_validationfailed

    jmp gd_done

; ============================================================
; EXECUTE RESTRICTED ARITHMETIC SKILL
;
; Input:
;   program[64]
;   QWORD x
;   QWORD y
;
; Output: QWORD result
; ============================================================

gd_aritheval:

    cmp r12d,80
    jne gd_invalid

    cmp r13d,8
    jne gd_invalid

    mov rcx,rbx
    mov rdx,[rbx+64]
    mov r8,[rbx+72]
    mov r9,rsi

    call gs_eval

    jmp gd_done

; ============================================================
; DISCOVER SPATIAL AND SYMBOLIC SKILL
; ============================================================

gd_abstractfit:

    cmp r12d,GD_GA_DESC
    jne gd_invalid

    cmp r13d,GD_GA_SKILL
    jne gd_invalid

    mov rcx,rbx
    mov edx,r12d

    mov r8,rsi
    mov r9d,r13d

    call ga_fit

    cmp eax,2
    je gd_validationfailed

    jmp gd_done

; ============================================================
; APPLY ABSTRACT SKILL
;
; Input: skill[648] + grid[64]
; Output: grid[64]
; ============================================================

gd_abstractrun:

    cmp r12d,GD_GA_SKILL+64
    jne gd_invalid

    cmp r13d,64
    jne gd_invalid

    mov rcx,rbx

    lea rdx,[rbx+GD_GA_SKILL]
    mov r8,rsi

    call ga_apply

    jmp gd_done

; ============================================================
; COMPOSE TWO LEARNED SKILLS
;
; Input: A[648] + B[648]
; Output: composed skill[648]
; ============================================================

gd_compose:

    cmp r12d,GD_GA_SKILL*2
    jne gd_invalid

    cmp r13d,GD_GA_SKILL
    jne gd_invalid

    mov rcx,rbx

    lea rdx,[rbx+GD_GA_SKILL]
    mov r8,rsi

    call ga_compose

    jmp gd_done

; ============================================================
; NEURAL SEQUENCE PREDICTION
;
; Input: 1..64 raw bytes
;
; Output:
;   DWORD most probable byte
;   FLOAT probabilities[256]
;   FLOAT embedding[32]
;
; Stage output before numerical validation.
; ============================================================

gd_neural:

    cmp r12d,1
    jb gd_invalid

    cmp r12d,64
    ja gd_invalid

    cmp r13d,GD_GN_RESULT
    jne gd_invalid

    mov rcx,rbx
    mov edx,r12d

    lea r8,[rsp+24h]
    lea r9,[rsp+424h]

    call gn_predict

    cmp eax,255
    ja gd_unknown

    mov [rsp+20h],eax

    ; Validate normalized distribution.

    xor ecx,ecx
    xorps xmm2,xmm2

gd_distribution:

    mov eax,[rsp+rcx*4+24h]

    cmp eax,3F800000h
    ja gd_unknown

    movd xmm0,eax
    addss xmm2,xmm0

    inc ecx

    cmp ecx,256
    jb gd_distribution

    ucomiss xmm2,gd_sumlow
    jb gd_unknown

    ucomiss xmm2,gd_sumhigh
    ja gd_unknown

    ; Validate bounded softsign representation.

    xor ecx,ecx

gd_embedding:

    mov eax,[rsp+rcx*4+424h]
    and eax,7FFFFFFFh

    cmp eax,3F800000h
    ja gd_unknown

    inc ecx

    cmp ecx,32
    jb gd_embedding

    ; Commit result only after all numerical checks.

    mov rdi,rsi
    lea rsi,[rsp+20h]

    mov ecx,GD_GN_RESULT/4

    cld
    rep movsd

    mov eax,1
    jmp gd_done

; ============================================================
; LEARNED WORLD-MODEL PLANNING
;
; Input:
;   DWORD goal_mask
;   DWORD horizon
;   DWORD minimum_observations
;
; Output:
;   DOUBLE reachability[16]
;   DWORD first_action[16]
; ============================================================

gd_world:

    cmp r12d,12
    jne gd_invalid

    cmp r13d,GD_WORLD_RESULT
    jne gd_invalid

    mov ecx,[rbx]
    mov edx,[rbx+4]
    mov r8d,[rbx+8]

    mov r9,rsi

    call gw_plan

    jmp gd_done

; ============================================================
; CAUSAL CONDITIONAL OR INTERVENTION QUERY
; ============================================================

gd_causal:

    cmp r12d,GD_CAUSAL_BYTES
    jne gd_invalid

    cmp r13d,4
    jne gd_invalid

    mov rcx,rbx

    call gn_causal

    ucomiss xmm0,gd_zero32
    jp gd_unknown
    jb gd_unknown

    ucomiss xmm0,gd_one32
    ja gd_unknown

    movss DWORD PTR [rsi],xmm0

    mov eax,1
    jmp gd_done

; ============================================================
; STRUCTURAL COUNTERFACTUAL QUERY
; ============================================================

gd_counterfact:

    cmp r12d,GD_CF_BYTES
    jne gd_invalid

    cmp r13d,8
    jne gd_invalid

    mov rcx,rbx
    mov edx,r12d

    call gc_counterfactual

    ucomisd xmm0,gd_zero64
    jp gd_unknown
    jb gd_unknown

    ucomisd xmm0,gd_one64
    ja gd_unknown

    movsd QWORD PTR [rsi],xmm0

    mov eax,1
    jmp gd_done

; ============================================================
; LEARNED REPRESENTATION OR MEDIA PROJECTION
;
; Input:
;   mapping_model[67592]
;   FLOAT latent[32]
;
; Output:
;   GD_MAP_PREDICT = float vector
;   GD_MAP_RENDER  = byte vector
; ============================================================

gd_mapping:

    cmp r12d,GD_MAP_BYTES+128
    jne gd_invalid

    mov eax,[rbx]

    cmp eax,1
    jb gd_invalid

    cmp eax,512
    ja gd_invalid

    shl eax,2

    cmp eax,r13d
    jne gd_invalid

    mov rcx,rbx

    lea rdx,[rbx+GD_MAP_BYTES]
    mov r8,rsi

    call gm_predict

    jmp gd_done

gd_render:

    cmp eax,r13d
    jne gd_invalid

    mov rcx,rbx

    lea rdx,[rbx+GD_MAP_BYTES]
    mov r8,rsi

    call gm_render

    jmp gd_done

gd_validationfailed:

    mov eax,-3
    jmp gd_done

gd_invalid:

    mov eax,-1
    jmp gd_done

gd_unknown:

    xor eax,eax

gd_done:

    add rsp,4B0h

    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

genesis_solve ENDP

END
