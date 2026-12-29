option casemap:none

; ============================================================
; GENESIS UNIFIED ADAPTIVE INTELLIGENCE
;
; Existing native Genesis neural module is the only dependency.
; No imported operating-system functions.
; ============================================================

EXTERN gn_train:PROC
EXTERN gn_eval:PROC
EXTERN gn_tx_begin:PROC
EXTERN gn_tx_finish:PROC

PUBLIC gu_learn

PUBLIC gm_init
PUBLIC gm_predict
PUBLIC gm_train
PUBLIC gm_loss
PUBLIC gm_render
PUBLIC gm_model_bytes

PUBLIC gu_routes_reset
PUBLIC gu_feedback
PUBLIC gu_choose

; ============================================================
; CONTINUAL LEARNING DESCRIPTOR
;
; DWORD new_count                 +0
; DWORD replay_count              +4
; DWORD retention_count           +8
; DWORD acquisition_count         +12
; DWORD epochs                    +16
; FLOAT learning_rate             +20
; FLOAT maximum_retention_loss    +24
; FLOAT minimum_acquisition_gain  +28
; QWORD new_examples              +32
; QWORD replay_examples           +40
; QWORD retention_examples        +48
; QWORD acquisition_examples      +56
;
; Each example is 72 bytes:
; DWORD length
; BYTE sequence[65]
; BYTE padding[3]
;
; Sequence length must be 2..65.
; ============================================================

GU_NEWCOUNT     EQU 0
GU_REPLAYCOUNT  EQU 4
GU_RETAINCOUNT  EQU 8
GU_ACQUIRECOUNT EQU 12

GU_EPOCHS       EQU 16
GU_LR           EQU 20
GU_TOL          EQU 24
GU_GAIN         EQU 28

GU_NEWPTR       EQU 32
GU_REPLAYPTR    EQU 40
GU_RETAINPTR    EQU 48
GU_ACQUIREPTR   EQU 56

GU_RECORD       EQU 72

GU_CHECKSET MACRO ptrfield,countfield,lo,hi

    mov edx,[rbx+countfield]

    cmp edx,lo
    jb gul_bad

    cmp edx,hi
    ja gul_bad

    mov rcx,[rbx+ptrfield]

    call gu_checkset

    test eax,eax
    jz gul_bad

ENDM

GU_DISJOINT MACRO p1,c1,p2,c2

    mov rcx,[rbx+p1]
    mov edx,[rbx+c1]

    mov r8,[rbx+p2]
    mov r9d,[rbx+c2]

    call gu_disjoint

    test eax,eax
    jz gul_bad

ENDM

; ============================================================
; CROSS-MODAL LEARNED MAPPING
;
; Input dimensions: 32
; Output dimensions: 1..512
;
; Model:
; DWORD output_count
; DWORD magic
; FLOAT weights[512][33]
;
; Each row has 32 coefficients and one bias.
; ============================================================

GM_INPUT        EQU 32
GM_MAXOUTPUT    EQU 512
GM_ROWSIZE      EQU 132

GM_MAGIC        EQU 474D3031h
GM_BYTES        EQU 8+GM_MAXOUTPUT*GM_ROWSIZE

; ============================================================
; ADAPTIVE ROUTING
;
; Eight task families, eight cognitive routes.
;
; Each record:
; DWORD correct_results
; DWORD evaluated_results
;
; Table size: 512 bytes.
; ============================================================

GU_FAMILIES     EQU 8
GU_ROUTES       EQU 8
GU_ROUTE_BYTES  EQU 512
GU_MAXTRIALS    EQU 1000000

.const

ALIGN 16

gu_zero         REAL4 0.0
gu_maxlr        REAL4 0.1
gu_maxloss      REAL4 10.0
gu_error        REAL4 -1.0

gm_zero         REAL4 0.0
gm_one          REAL4 1.0
gm_half         REAL4 0.5
gm_255          REAL4 255.0
gm_maxweight    REAL4 8.0
gm_minweight    REAL4 -8.0

gu_dzero        REAL8 0.0
gu_done         REAL8 1.0
gu_half         REAL8 0.5
gu_quarter      REAL8 0.25

gu_z            REAL8 1.96
gu_z2           REAL8 3.8416
gu_minscore     REAL8 0.50

.data?

ALIGN 16

gu_before       REAL4 16 dup(?)
gu_after        REAL4 16 dup(?)
gu_metrics      REAL4 3 dup(?)

.code

; ============================================================
; VALIDATE SEQUENCE COLLECTION
;
; RCX record array
; EDX record count
; ============================================================

gu_checkset PROC

    test edx,edx
    jz gcs_good

    test rcx,rcx
    jz gcs_bad

gcs_loop:

    mov eax,[rcx]

    cmp eax,2
    jb gcs_bad

    cmp eax,65
    ja gcs_bad

    add rcx,GU_RECORD

    dec edx
    jnz gcs_loop

gcs_good:

    mov eax,1
    ret

gcs_bad:

    xor eax,eax
    ret

gu_checkset ENDP

; ============================================================
; EXACT SEQUENCE EQUALITY
; ============================================================

gu_equal PROC

    mov r8d,[rcx]

    cmp r8d,[rdx]
    jne gqe_no

    xor r9d,r9d

gqe_loop:

    cmp r9d,r8d
    jae gqe_yes

    mov al,[rcx+r9+4]

    cmp al,[rdx+r9+4]
    jne gqe_no

    inc r9d
    jmp gqe_loop

gqe_yes:

    mov eax,1
    ret

gqe_no:

    xor eax,eax
    ret

gu_equal ENDP

; ============================================================
; PREVENT EXACT TRAINING / VALIDATION DUPLICATION
;
; RCX first collection
; EDX first count
; R8 second collection
; R9D second count
;
; EAX = 1 no identical sequences
; EAX = 0 overlap detected
; ============================================================

gu_disjoint PROC

    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp,20h

    mov rbx,rcx
    mov r12d,edx

    mov rdi,r8
    mov r13d,r9d

gqd_outer:

    test r12d,r12d
    jz gqd_good

    mov rsi,rdi
    mov r14d,r13d

gqd_inner:

    test r14d,r14d
    jz gqd_nextouter

    mov rcx,rbx
    mov rdx,rsi

    call gu_equal

    test eax,eax
    jnz gqd_bad

    add rsi,GU_RECORD

    dec r14d
    jmp gqd_inner

gqd_nextouter:

    add rbx,GU_RECORD

    dec r12d
    jmp gqd_outer

gqd_good:

    mov eax,1
    jmp gqd_done

gqd_bad:

    xor eax,eax

gqd_done:

    add rsp,20h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

gu_disjoint ENDP

; ============================================================
; EVALUATE AN ENTIRE COLLECTION
;
; RCX records
; EDX count
; R8 optional individual-loss array
;
; XMM0 mean negative log likelihood, or -1.
; ============================================================

gu_measure PROC

    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp,30h

    mov rbx,rcx
    mov esi,edx
    mov r12d,edx
    mov rdi,r8

    test esi,esi
    jz gqm_bad

    mov dword ptr [rsp+20h],0

gqm_loop:

    lea rcx,[rbx+4]
    mov edx,[rbx]

    lea r8,gu_metrics

    call gn_eval

    test eax,eax
    jz gqm_bad

    movss xmm0,dword ptr [gu_metrics]

    movd eax,xmm0

    ; Nonnegative finite loss only.

    cmp eax,7F800000h
    jae gqm_bad

    test rdi,rdi
    jz gqm_accumulate

    movss DWORD PTR [rdi],xmm0
    add rdi,4

gqm_accumulate:

    addss xmm0,dword ptr [rsp+20h]
    movss dword ptr [rsp+20h],xmm0

    add rbx,GU_RECORD

    dec esi
    jnz gqm_loop

    movss xmm0,dword ptr [rsp+20h]

    cvtsi2ss xmm1,r12d
    divss xmm0,xmm1

    jmp gqm_done

gqm_bad:

    movss xmm0,gu_error

gqm_done:

    add rsp,30h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

gu_measure ENDP

; ============================================================
; ONE NATIVE TRAINING UPDATE
;
; RCX example record
; XMM2 learning rate
; ============================================================

gu_trainone PROC

    sub rsp,28h

    mov edx,[rcx]
    add rcx,4

    xor r9d,r9d

    call gn_train

    movd eax,xmm0

    cmp eax,7F800000h
    jae gto_bad

    mov eax,1
    jmp gto_done

gto_bad:

    xor eax,eax

gto_done:

    add rsp,28h
    ret

gu_trainone ENDP

; ============================================================
; TRANSACTIONAL CONTINUAL LEARNING
;
; RCX 64-byte descriptor
; RDX output report, four floats
;
; Report:
; +0 baseline retention loss
; +4 candidate retention loss
; +8 baseline acquisition loss
; +12 candidate acquisition loss
;
; Unmeasured values remain -1.
;
; EAX:
;  1 accepted and committed
;  0 rejected and restored
; -1 invalid descriptor or exact test contamination
; -2 numeric failure or unavailable transaction
;
; Reported candidate metrics remain available on rejection.
; ============================================================

gu_learn PROC

    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp,40h

    test rcx,rcx
    jz gul_bad

    test rdx,rdx
    jz gul_bad

    mov rbx,rcx
    mov rsi,rdx

    GU_CHECKSET GU_NEWPTR,GU_NEWCOUNT,1,8
    GU_CHECKSET GU_REPLAYPTR,GU_REPLAYCOUNT,0,16
    GU_CHECKSET GU_RETAINPTR,GU_RETAINCOUNT,1,16
    GU_CHECKSET GU_ACQUIREPTR,GU_ACQUIRECOUNT,1,16

    mov eax,[rbx+GU_EPOCHS]

    cmp eax,1
    jb gul_bad

    cmp eax,16
    ja gul_bad

    movss xmm0,DWORD PTR [rbx+GU_LR]

    ucomiss xmm0,gu_zero
    jbe gul_bad

    ucomiss xmm0,gu_maxlr
    ja gul_bad

    movss xmm0,DWORD PTR [rbx+GU_TOL]

    ucomiss xmm0,gu_zero
    jb gul_bad

    ucomiss xmm0,gu_maxloss
    ja gul_bad

    movss xmm0,DWORD PTR [rbx+GU_GAIN]

    ucomiss xmm0,gu_zero
    jb gul_bad

    ucomiss xmm0,gu_maxloss
    ja gul_bad

    ; Never use identical training sequences as validation.

    GU_DISJOINT GU_NEWPTR,GU_NEWCOUNT,GU_RETAINPTR,GU_RETAINCOUNT

    GU_DISJOINT GU_NEWPTR,GU_NEWCOUNT,GU_ACQUIREPTR,GU_ACQUIRECOUNT

    GU_DISJOINT GU_REPLAYPTR,GU_REPLAYCOUNT,GU_RETAINPTR,GU_RETAINCOUNT

    GU_DISJOINT GU_REPLAYPTR,GU_REPLAYCOUNT,GU_ACQUIREPTR,GU_ACQUIRECOUNT

    GU_DISJOINT GU_RETAINPTR,GU_RETAINCOUNT,GU_ACQUIREPTR,GU_ACQUIRECOUNT

    mov eax,0BF800000h

    mov [rsi],eax
    mov [rsi+4],eax
    mov [rsi+8],eax
    mov [rsi+12],eax

    ; Establish protected retention baseline.

    mov rcx,[rbx+GU_RETAINPTR]
    mov edx,[rbx+GU_RETAINCOUNT]
    lea r8,gu_before

    call gu_measure

    ucomiss xmm0,gu_zero
    jb gul_numeric

    movss DWORD PTR [rsi],xmm0

    ; Establish acquisition baseline.

    mov rcx,[rbx+GU_ACQUIREPTR]
    mov edx,[rbx+GU_ACQUIRECOUNT]
    xor r8d,r8d

    call gu_measure

    ucomiss xmm0,gu_zero
    jb gul_numeric

    movss DWORD PTR [rsi+8],xmm0

    ; Snapshot weights AND optimizer state.

    call gn_tx_begin

    test eax,eax
    jz gul_numeric

    mov r12d,[rbx+GU_EPOCHS]

    mov r14,[rbx+GU_NEWPTR]
    mov r15,[rbx+GU_REPLAYPTR]

gul_epoch:

    xor r13d,r13d

gul_training:

    ; Interleave new and replay observations.

    cmp r13d,[rbx+GU_NEWCOUNT]
    jae gul_replay

    imul eax,r13d,GU_RECORD
    lea rcx,[r14+rax]

    movss xmm2,DWORD PTR [rbx+GU_LR]

    call gu_trainone

    test eax,eax
    jz gul_abortnumeric

gul_replay:

    cmp r13d,[rbx+GU_REPLAYCOUNT]
    jae gul_nextrecord

    imul eax,r13d,GU_RECORD
    lea rcx,[r15+rax]

    movss xmm2,DWORD PTR [rbx+GU_LR]

    call gu_trainone

    test eax,eax
    jz gul_abortnumeric

gul_nextrecord:

    inc r13d

    cmp r13d,[rbx+GU_NEWCOUNT]
    jb gul_training

    cmp r13d,[rbx+GU_REPLAYCOUNT]
    jb gul_training

    dec r12d
    jnz gul_epoch

    ; Evaluate candidate on untouched retention examples.

    mov rcx,[rbx+GU_RETAINPTR]
    mov edx,[rbx+GU_RETAINCOUNT]
    lea r8,gu_after

    call gu_measure

    ucomiss xmm0,gu_zero
    jb gul_abortnumeric

    movss DWORD PTR [rsi+4],xmm0

    ; Evaluate candidate on untouched acquisition examples.

    mov rcx,[rbx+GU_ACQUIREPTR]
    mov edx,[rbx+GU_ACQUIRECOUNT]
    xor r8d,r8d

    call gu_measure

    ucomiss xmm0,gu_zero
    jb gul_abortnumeric

    movss DWORD PTR [rsi+12],xmm0

    ; Reject regression on ANY protected example.

    xor ecx,ecx

    lea r8,gu_before
    lea r9,gu_after

gul_retention:

    cmp ecx,[rbx+GU_RETAINCOUNT]
    jae gul_acquisition

    movss xmm0,DWORD PTR [r8+rcx*4]
    addss xmm0,DWORD PTR [rbx+GU_TOL]

    movss xmm1,DWORD PTR [r9+rcx*4]

    ucomiss xmm1,xmm0
    ja gul_rejected

    inc ecx
    jmp gul_retention

gul_acquisition:

    ; Require measurable improvement on the new domain.

    movss xmm0,DWORD PTR [rsi+8]
    subss xmm0,DWORD PTR [rsi+12]

    ucomiss xmm0,DWORD PTR [rbx+GU_GAIN]
    jb gul_rejected

    ; Final finite-parameter validation occurs in commit.

    mov ecx,1
    call gn_tx_finish

    test eax,eax
    jz gul_numeric

    mov eax,1
    jmp gul_done

gul_rejected:

    xor ecx,ecx
    call gn_tx_finish

    xor eax,eax
    jmp gul_done

gul_abortnumeric:

    xor ecx,ecx
    call gn_tx_finish

gul_numeric:

    mov eax,-2
    jmp gul_done

gul_bad:

    mov eax,-1

gul_done:

    add rsp,40h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

gu_learn ENDP

; ============================================================
; CROSS-MODAL ADAPTIVE REPRESENTATION ENGINE
;
; Each model is caller-owned.
;
; Input:
; 32 finite floats, each in [-1,1].
;
; Target:
; 1..512 finite floats, each in [-1,1].
;
; Learns:
; y = W*x + b
;
; Update:
; W += lr * error * x / (1 + dot(x,x))
;
; Includes projected weight bounds for numerical stability.
; ============================================================

gm_model_bytes PROC

    mov eax,GM_BYTES
    ret

gm_model_bytes ENDP

; RCX model buffer
; EDX number of outputs
; R8D exact buffer capacity

gm_init PROC

    test rcx,rcx
    jz gmi_bad

    cmp r8d,GM_BYTES
    jne gmi_bad

    cmp edx,1
    jb gmi_bad

    cmp edx,GM_MAXOUTPUT
    ja gmi_bad

    push rdi

    mov r10,rcx
    mov r9d,edx

    mov rdi,rcx
    mov ecx,GM_BYTES/4

    xor eax,eax

    cld
    rep stosd

    mov [r10],r9d
    mov dword ptr [r10+4],GM_MAGIC

    pop rdi

    mov eax,1
    ret

gmi_bad:

    xor eax,eax
    ret

gm_init ENDP

; ============================================================
; BOUNDED FLOAT VECTOR VALIDATION
;
; RCX vector
; EDX float count
; R8D maximum allowed absolute value, IEEE-754 bits
; ============================================================

gm_vecok PROC

    test rcx,rcx
    jz gmv_bad

gmv_loop:

    test edx,edx
    jz gmv_good

    mov eax,[rcx]
    and eax,7FFFFFFFh

    cmp eax,r8d
    ja gmv_bad

    add rcx,4

    dec edx
    jmp gmv_loop

gmv_good:

    mov eax,1
    ret

gmv_bad:

    xor eax,eax
    ret

gm_vecok ENDP

; Validate mapping shape and all active weights.

gm_modelok PROC

    test rcx,rcx
    jz gmm_bad

    cmp dword ptr [rcx+4],GM_MAGIC
    jne gmm_bad

    mov edx,[rcx]

    cmp edx,1
    jb gmm_bad

    cmp edx,GM_MAXOUTPUT
    ja gmm_bad

    ; 33 floats per output row.

    imul edx,33

    add rcx,8

    ; Absolute weight <=8.0.

    mov r8d,41000000h
    jmp gm_vecok

gmm_bad:

    xor eax,eax
    ret

gm_modelok ENDP

; ============================================================
; LINEAR PREDICTION FOR ONE OUTPUT
;
; RCX weight row
; RDX input vector
; ============================================================

gm_dot PROC

    movss xmm0,DWORD PTR [rcx+GM_INPUT*4]

    xor r8d,r8d

gmd_loop:

    movss xmm1,DWORD PTR [rcx+r8*4]
    mulss xmm1,DWORD PTR [rdx+r8*4]

    addss xmm0,xmm1

    inc r8d

    cmp r8d,GM_INPUT
    jb gmd_loop

    ret

gm_dot ENDP

; ============================================================
; LEARNED FORWARD PROJECTION
;
; RCX model
; RDX input[32]
; R8 output buffer
;
; gm_predict:
; Output consists of raw floating-point predictions.
;
; gm_render:
; Output consists of unsigned bytes.
; Values are clipped to [0,1], then scaled to [0,255].
;
; EAX = 1 success
; EAX = 0 invalid model/input
; ============================================================

gm_predict PROC

    xor r9d,r9d
    jmp gm_forward

gm_predict ENDP

gm_render PROC

    mov r9d,1
    jmp gm_forward

gm_render ENDP

gm_forward PROC

    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp,20h

    test r8,r8
    jz gmf_bad

    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8

    mov r12d,r9d

    call gm_modelok

    test eax,eax
    jz gmf_bad

    mov rcx,rsi
    mov edx,GM_INPUT
    mov r8d,3F800000h

    call gm_vecok

    test eax,eax
    jz gmf_bad

    mov r13d,[rbx]
    add rbx,8

gmf_output:

    test r13d,r13d
    jz gmf_good

    mov rcx,rbx
    mov rdx,rsi

    call gm_dot

    test r12d,r12d
    jnz gmf_pixel

    ; Raw latent / numeric prediction.

    movss DWORD PTR [rdi],xmm0
    add rdi,4

    jmp gmf_next

gmf_pixel:

    ; Learned reconstruction as a media byte.

    maxss xmm0,gm_zero
    minss xmm0,gm_one

    mulss xmm0,gm_255
    addss xmm0,gm_half

    cvttss2si eax,xmm0

    mov [rdi],al
    inc rdi

gmf_next:

    add rbx,GM_ROWSIZE

    dec r13d
    jmp gmf_output

gmf_good:

    mov eax,1
    jmp gmf_done

gmf_bad:

    xor eax,eax

gmf_done:

    add rsp,20h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

gm_forward ENDP

; ============================================================
; LEARN A REPRESENTATION TRANSFORMATION
;
; RCX model
; RDX input[32]
; R8 target[output_count]
; XMM3 learning rate
;
; gm_train returns pre-update mean squared error.
; Invalid input returns -1.
;
; gm_loss evaluates without modifying weights.
; ============================================================

gm_train PROC

    ucomiss xmm3,gm_zero
    jbe gmt_bad

    ucomiss xmm3,gm_one
    ja gmt_bad

    jmp gm_update

gmt_bad:

    movss xmm0,gu_error
    ret

gm_train ENDP

gm_loss PROC

    xorps xmm3,xmm3
    jmp gm_update

gm_loss ENDP

gm_update PROC

    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp,40h

    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8

    movss dword ptr [rsp+20h],xmm3

    ; Validate every input before modifying any weights.

    call gm_modelok

    test eax,eax
    jz gmu_bad

    mov rcx,rsi
    mov edx,GM_INPUT
    mov r8d,3F800000h

    call gm_vecok

    test eax,eax
    jz gmu_bad

    mov r12d,[rbx]

    mov rcx,rdi
    mov edx,r12d
    mov r8d,3F800000h

    call gm_vecok

    test eax,eax
    jz gmu_bad

    ; Compute normalization:
    ; 1 + sum(x_i^2)
    ;
    ; The extra one accounts for the bias input.

    movss xmm0,gm_one

    xor ecx,ecx

gmu_norm:

    movss xmm1,DWORD PTR [rsi+rcx*4]
    mulss xmm1,xmm1

    addss xmm0,xmm1

    inc ecx

    cmp ecx,GM_INPUT
    jb gmu_norm

    movss xmm1,dword ptr [rsp+20h]
    divss xmm1,xmm0

    movss dword ptr [rsp+28h],xmm1

    ; Accumulate pre-update squared prediction errors.

    mov dword ptr [rsp+24h],0

    lea r14,[rbx+8]
    xor r13d,r13d

gmu_output:

    cmp r13d,r12d
    jae gmu_finish

    mov rcx,r14
    mov rdx,rsi

    call gm_dot

    ; error = target - prediction.

    movss xmm2,DWORD PTR [rdi+r13*4]
    subss xmm2,xmm0

    movaps xmm1,xmm2
    mulss xmm1,xmm1

    addss xmm1,dword ptr [rsp+24h]
    movss dword ptr [rsp+24h],xmm1

    ; gm_loss sets the update scale to zero.

    movss xmm3,dword ptr [rsp+28h]

    ucomiss xmm3,gm_zero
    je gmu_nextoutput

    mulss xmm2,xmm3

    xor ecx,ecx

gmu_weight:

    movss xmm0,DWORD PTR [rsi+rcx*4]
    mulss xmm0,xmm2

    addss xmm0,DWORD PTR [r14+rcx*4]

    ; Project into finite bounded parameter space.

    maxss xmm0,gm_minweight
    minss xmm0,gm_maxweight

    movss DWORD PTR [r14+rcx*4],xmm0

    inc ecx

    cmp ecx,GM_INPUT
    jb gmu_weight

    ; Train the bias.

    movss xmm0,DWORD PTR [r14+GM_INPUT*4]
    addss xmm0,xmm2

    maxss xmm0,gm_minweight
    minss xmm0,gm_maxweight

    movss DWORD PTR [r14+GM_INPUT*4],xmm0

gmu_nextoutput:

    add r14,GM_ROWSIZE

    inc r13d
    jmp gmu_output

gmu_finish:

    movss xmm0,dword ptr [rsp+24h]

    cvtsi2ss xmm1,r12d
    divss xmm0,xmm1

    jmp gmu_done

gmu_bad:

    movss xmm0,gu_error

gmu_done:

    add rsp,40h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

gm_update ENDP

; ============================================================
; EXPERIENCE-BASED COGNITIVE ROUTING
;
; Eight task families, eight cognitive routes.
;
; Each record:
; DWORD correct_results
; DWORD evaluated_results
;
; Table size: 512 bytes.
; ============================================================

; RCX caller-owned statistics table
; EDX exact size, 512 bytes

gu_routes_reset PROC

    test rcx,rcx
    jz grr_bad

    cmp edx,GU_ROUTE_BYTES
    jne grr_bad

    push rdi

    mov rdi,rcx
    mov ecx,GU_ROUTE_BYTES/4

    xor eax,eax

    cld
    rep stosd

    pop rdi

    mov eax,1
    ret

grr_bad:

    xor eax,eax
    ret

gu_routes_reset ENDP

; ============================================================
; RECORD VERIFIED COGNITIVE PERFORMANCE
;
; RCX statistics table
; EDX task family, 0..7
; R8D cognitive route, 0..7
; R9D independently evaluated outcome, 0 or 1
;
; EAX = 1 accepted
; EAX = 0 rejected
; ============================================================

gu_feedback PROC

    test rcx,rcx
    jz gfb_bad

    cmp edx,GU_FAMILIES
    jae gfb_bad

    cmp r8d,GU_ROUTES
    jae gfb_bad

    cmp r9d,1
    ja gfb_bad

    mov eax,edx

    shl eax,3
    add eax,r8d

    lea rcx,[rcx+rax*8]

    mov edx,[rcx+4]

    cmp edx,GU_MAXTRIALS
    jae gfb_bad

    cmp dword ptr [rcx],edx
    ja gfb_bad

    inc dword ptr [rcx+4]

    add [rcx],r9d

    mov eax,1
    ret

gfb_bad:

    xor eax,eax
    ret

gu_feedback ENDP

; ============================================================
; WILSON LOWER SCORE
;
; ECX successful evaluations
; EDX total evaluations
;
; XMM0 = lower endpoint of Wilson interval.
;
; z = 1.96
;
;               p + z^2/2n - z*sqrt((p(1-p)+z^2/4n)/n)
; lower score = --------------------------------------
;                          1 + z^2/n
;
; Caller validates counts.
; ============================================================

gu_wilson PROC

    cvtsi2sd xmm0,ecx
    cvtsi2sd xmm1,edx

    ; p = successes / total.

    divsd xmm0,xmm1

    ; p*(1-p).

    movsd xmm2,gu_done
    subsd xmm2,xmm0

    mulsd xmm2,xmm0

    ; z^2/n.

    movsd xmm3,gu_z2
    divsd xmm3,xmm1

    ; z^2/(4n).

    movapd xmm4,xmm3
    mulsd xmm4,gu_quarter

    addsd xmm2,xmm4

    divsd xmm2,xmm1
    sqrtsd xmm2,xmm2

    mulsd xmm2,gu_z

    ; Numerator.

    movapd xmm4,xmm3
    mulsd xmm4,gu_half

    addsd xmm0,xmm4
    subsd xmm0,xmm2

    ; Denominator.

    addsd xmm3,gu_done
    divsd xmm0,xmm3

    maxsd xmm0,gu_dzero
    minsd xmm0,gu_done

    ret

gu_wilson ENDP

; ============================================================
; SELECT AN EVIDENCE-SUPPORTED COGNITIVE ROUTE
;
; RCX statistics table
; EDX task family
; R8D eligible route mask
; R9D minimum evaluated examples per route
;
; Eligibility must be established by the calling subsystem.
;
; EAX = route identifier, 0..7
; EAX = -1 no sufficiently supported route
;
; XMM0 = corresponding Wilson score, or zero.
;
; Minimum accepted lower score is 0.50.
; ============================================================

gu_choose PROC

    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp,30h

    test rcx,rcx
    jz gch_bad

    cmp edx,GU_FAMILIES
    jae gch_bad

    test r8d,0FFFFFF00h
    jnz gch_bad

    test r8d,r8d
    jz gch_bad

    cmp r9d,1
    jb gch_bad

    cmp r9d,GU_MAXTRIALS
    ja gch_bad

    mov eax,edx
    shl eax,6

    lea rbx,[rcx+rax]

    mov esi,r8d
    mov edi,r9d

    xor r12d,r12d
    mov r13d,-1

    mov qword ptr [rsp+20h],0

gch_route:

    cmp r12d,GU_ROUTES
    jae gch_finish

    bt esi,r12d
    jnc gch_next

    mov ecx,[rbx+r12*8]
    mov edx,[rbx+r12*8+4]

    cmp edx,edi
    jb gch_next

    cmp edx,GU_MAXTRIALS
    ja gch_next

    cmp ecx,edx
    ja gch_next

    call gu_wilson

    ; Abstain from insufficiently supported routes.

    ucomisd xmm0,gu_minscore
    jb gch_next

    ucomisd xmm0,qword ptr [rsp+20h]
    jbe gch_next

    movsd qword ptr [rsp+20h],xmm0

    mov r13d,r12d

gch_next:

    inc r12d
    jmp gch_route

gch_finish:

    mov eax,r13d
    movsd xmm0,qword ptr [rsp+20h]

    jmp gch_done

gch_bad:

    mov eax,-1
    xorpd xmm0,xmm0

gch_done:

    add rsp,30h

    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

gu_choose ENDP

END
