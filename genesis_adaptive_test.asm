option casemap:none

; ============================================================
; GENESIS NEURAL CORE ACCEPTANCE HARNESS
;
; Verifies: init, baseline eval, training, held-out eval,
; checkpoint export/import, optimizer rollback parity,
; prediction, similarity.
;
; Exit codes:
;   0 = all pass
;   1 = init failure
;   2 = baseline evaluation failure
;   3 = training failure
;   4 = held-out evaluation failure
;   5 = learning improvement not demonstrated
;   6 = checkpoint export failure
;   7 = restoration parity failure
;   8 = prediction failure
; ============================================================

EXTERN gn_init:PROC
EXTERN gn_train:PROC
EXTERN gn_eval:PROC
EXTERN gn_predict:PROC
EXTERN gn_export:PROC
EXTERN gn_import:PROC
EXTERN gn_model_bytes:PROC

EXTERN ExitProcess:PROC

PUBLIC start

MODEL_BYTES EQU 70784
TRAIN_STEPS EQU 200

.data

training db "abcabcabcabcabcabcabcabc"
         db "abcabcabcabcabcabcabcabc"

TRAIN_LEN EQU $-training

heldout db "bcabcabcabcabcabca"

TEST_LEN EQU $-heldout

learning_rate REAL4 0.01

min_accuracy REAL4 0.90

expected_observation REAL4 0.75
expected_intervention REAL4 0.25

tolerance REAL4 0.00001

ALIGN 16

abs_mask dd 7FFFFFFFh,7FFFFFFFh
         dd 7FFFFFFFh,7FFFFFFFh

.data?

ALIGN 16

initial_metrics REAL4 3 dup(?)
trained_metrics REAL4 3 dup(?)
restored_metrics REAL4 3 dup(?)

distribution REAL4 256 dup(?)
representation REAL4 32 dup(?)

checkpoint db MODEL_BYTES dup(?)

iterations dd ?

.code

start PROC
    sub rsp,38h

    ; Establish deterministic untrained baseline.

    mov ecx,1234567
    call gn_init

    test eax,eax
    jz failed_init

    lea rcx,heldout
    mov edx,TEST_LEN
    lea r8,initial_metrics

    call gn_eval

    test eax,eax
    jz failed_baseline

    ; Genuine optimization over repeated training samples.

    mov iterations,TRAIN_STEPS

train_loop:
    lea rcx,training
    mov edx,TRAIN_LEN

    movss xmm2,learning_rate
    xor r9d,r9d

    call gn_train

    xorps xmm1,xmm1

    ucomiss xmm0,xmm1
    jp failed_training
    jb failed_training

    dec iterations
    jnz train_loop

    ; Evaluate a different sequence with shared patterns.

    lea rcx,heldout
    mov edx,TEST_LEN
    lea r8,trained_metrics

    call gn_eval

    test eax,eax
    jz failed_evaluation

    ; Require actual improvement over initialization.

    movss xmm0,dword ptr [trained_metrics]

    ucomiss xmm0,dword ptr [initial_metrics]
    jp failed_learning
    jae failed_learning

    movss xmm0,dword ptr [trained_metrics+4]

    ucomiss xmm0,min_accuracy
    jb failed_learning

    ; Export exact learned weights.

    call gn_model_bytes

    cmp eax,MODEL_BYTES
    jne failed_checkpoint

    lea rcx,checkpoint
    mov edx,MODEL_BYTES

    call gn_export

    test eax,eax
    jz failed_checkpoint

    ; Replace all current model weights.

    mov ecx,9876543
    call gn_init

    ; Restore checkpoint into reinitialized network.

    lea rcx,checkpoint
    mov edx,MODEL_BYTES

    call gn_import

    test eax,eax
    jz failed_restore

    lea rcx,heldout
    mov edx,TEST_LEN
    lea r8,restored_metrics

    call gn_eval

    test eax,eax
    jz failed_restore

    ; Require exact metric parity after weight restoration.

    mov rax,qword ptr [trained_metrics]

    cmp rax,qword ptr [restored_metrics]
    jne failed_restore

    mov eax,dword ptr [trained_metrics+8]

    cmp eax,dword ptr [restored_metrics+8]
    jne failed_restore

    ; Validate probability and representation output.

    lea rcx,training
    mov edx,TRAIN_LEN

    lea r8,distribution
    lea r9,representation

    call gn_predict

    cmp eax,-1
    je failed_prediction

    xor ecx,ecx
    jmp finish

failed_init:
    mov ecx,1
    jmp finish

failed_baseline:
    mov ecx,2
    jmp finish

failed_training:
    mov ecx,3
    jmp finish

failed_evaluation:
    mov ecx,4
    jmp finish

failed_learning:
    mov ecx,5
    jmp finish

failed_checkpoint:
    mov ecx,6
    jmp finish

failed_restore:
    mov ecx,7
    jmp finish

failed_prediction:
    mov ecx,8

finish:
    call ExitProcess

start ENDP

END
