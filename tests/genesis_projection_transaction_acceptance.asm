OPTION CASEMAP:NONE
INCLUDE genesis_g19.inc
EXTERN Genesis_UnifiedProjectionInit:PROC
EXTERN Genesis_UnifiedProjectionValidate:PROC
EXTERN Genesis_UnifiedProjectionAcquire:PROC
EXTERN Genesis_UnifiedProjectionRelease:PROC
EXTERN Genesis_UnifiedProjectionPublish:PROC
EXTERN Genesis_UnifiedProjectionRollback:PROC
EXTERN ExitProcess:PROC
EXTERN CreateThread:PROC
EXTERN WaitForMultipleObjects:PROC
EXTERN CloseHandle:PROC
EXTERN Genesis_AdvanceGeneration:PROC
EXTERN Genesis_Create:PROC
EXTERN Genesis_LearnText:PROC
EXTERN Genesis_Destroy:PROC

WAIT_OBJECT_0 EQU 0
WAIT_TIMEOUT EQU 102h
WAIT_FAILED EQU 0FFFFFFFFh
.const
learn_fixture DW 'g','c','0','1','_','l','e','a','r','n','.','t','x','t',0

.data
ALIGN 8
active_desc db 104 dup(0)
candidate_desc db 104 dup(0)
active_arena db 67648 dup(0AAh)
candidate_arena db 67648 dup(055h)
active_mapf dd 1024 dup(0FFFFFFFFh)
candidate_mapf dd 1024 dup(0FFFFFFFFh)
active_mapr dd 1024 dup(0FFFFFFFFh)
candidate_mapr dd 1024 dup(0FFFFFFFFh)
active_prov db 65536 dup(0A5h)
candidate_prov db 65536 dup(05Ah)
active_ep dd 2048 dup(0)
candidate_ep dd 2048 dup(0)
handles dq 5 dup(0)
stress_fail dd 0
stress_published dd 0
ALIGN 8
learnctx GENESIS_CTX <>

.code
worker PROC
    push r12
    push r13
    sub rsp, 28h
    test rcx, rcx
    jnz mutation_worker
    mov r12d, 20000
worker_loop:
    lea rcx, active_desc
    call Genesis_UnifiedProjectionAcquire
    test eax, eax
    jz worker_fail
    lea rcx, active_desc
    lea rdx, candidate_desc
    call Genesis_UnifiedProjectionPublish
    cmp eax, -2
    jne worker_fail_release
    lea rcx, active_desc
    call Genesis_UnifiedProjectionRelease
    test eax, eax
    jnz worker_fail
    mov r13d, 64
worker_publish_retry:
    lea rcx, active_desc
    lea rdx, candidate_desc
    call Genesis_UnifiedProjectionPublish
    cmp eax, 1
    je worker_published
    cmp eax, -2
    jne worker_fail
    dec r13d
    jnz worker_publish_retry
    ; Readers may keep the projection busy; progress is checked globally.
    jmp worker_next
worker_published:
    lock inc DWORD PTR [stress_published]
worker_next:
    dec r12d
    jnz worker_loop
    xor eax, eax
    add rsp, 28h
    pop r13
    pop r12
    ret
worker_fail_release:
    lea rcx, active_desc
    call Genesis_UnifiedProjectionRelease
worker_fail:
    lea r10, stress_fail
    lock inc DWORD PTR [r10]
    mov eax, 1
    add rsp, 28h
    pop r13
    pop r12
    ret
mutation_worker:
    mov r12d, 1000
mutation_loop:
    lea rcx, learnctx
    lea rdx, learn_fixture
    call Genesis_LearnText
    test eax, eax
    jnz worker_fail
    dec r12d
    jnz mutation_loop
    xor eax, eax
    add rsp, 28h
    pop r13
    pop r12
    ret
worker ENDP

PUBLIC mainCRTStartup
mainCRTStartup PROC
    sub rsp, 58h
    lea rcx, learnctx
    call Genesis_Create
    test eax, eax
    jnz bad20
    lea rcx, active_desc
    lea rdx, active_arena
    mov r8d, 67648
    lea r9, active_mapf
    lea rax, active_mapr
    mov [rsp+20h], rax
    lea rax, active_prov
    mov [rsp+28h], rax
    mov QWORD PTR [rsp+30h], 65536
    call Genesis_UnifiedProjectionInit
    test eax, eax
    jz bad1
    lea rcx, candidate_desc
    lea rdx, candidate_arena
    mov r8d, 67648
    lea r9, candidate_mapf
    lea rax, candidate_mapr
    mov [rsp+20h], rax
    lea rax, candidate_prov
    mov [rsp+28h], rax
    mov QWORD PTR [rsp+30h], 65536
    call Genesis_UnifiedProjectionInit
    test eax, eax
    jz bad2
    mov QWORD PTR [active_desc+30h], 10
    mov QWORD PTR [candidate_desc+30h], 10
    lea rcx, active_desc
    call Genesis_UnifiedProjectionAcquire
    test eax, eax
    jz bad3
    lea rcx, active_desc
    lea rdx, candidate_desc
    call Genesis_UnifiedProjectionPublish
    cmp eax, -2
    jne bad4
    lea rcx, active_desc
    call Genesis_UnifiedProjectionRelease
    test eax, eax
    jnz bad5
    lea rcx, active_desc
    lea rdx, candidate_desc
    call Genesis_UnifiedProjectionPublish
    cmp eax, 1
    jne bad6
    lea rax, candidate_arena
    cmp QWORD PTR [active_desc], rax
    jne bad7
    ; A valid-but-stale candidate cannot replace the published projection.
    mov QWORD PTR [candidate_desc+30h], 9
    lea rcx, active_desc
    lea rdx, candidate_desc
    call Genesis_UnifiedProjectionPublish
    cmp eax, -3
    jne bad8
    lea rax, candidate_arena
    cmp QWORD PTR [active_desc], rax
    jne bad9
    ; Candidate rollback must not invalidate the active projection.
    lea rcx, candidate_desc
    call Genesis_UnifiedProjectionRollback
    test eax, eax
    jnz bad10
    cmp DWORD PTR [active_desc+40h], 1
    jne bad11
    lea rcx, active_desc
    call Genesis_UnifiedProjectionValidate
    test eax, eax
    jz bad12
    mov QWORD PTR [candidate_desc+30h], 10
    mov DWORD PTR [candidate_desc+40h], 1
    mov r12d, 100
tx_cycle:
    lea rcx, active_desc
    call Genesis_UnifiedProjectionAcquire
    test eax, eax
    jz bad13
    lea rcx, active_desc
    lea rdx, candidate_desc
    call Genesis_UnifiedProjectionPublish
    cmp eax, -2
    jne bad14
    lea rcx, active_desc
    call Genesis_UnifiedProjectionRelease
    test eax, eax
    jnz bad15
    lea rcx, active_desc
    lea rdx, candidate_desc
    call Genesis_UnifiedProjectionPublish
    cmp eax, 1
    jne bad16
    dec r12d
    jnz tx_cycle
    xor r12d, r12d
create_workers:
    cmp r12d, 5
    jae wait_workers
    xor ecx, ecx
    xor edx, edx
    lea r8, worker
    xor r9d, r9d
    cmp r12d, 4
    jne normal_worker
    mov r9d, 1
normal_worker:
    mov QWORD PTR [rsp+20h], 0
    mov QWORD PTR [rsp+28h], 0
    call CreateThread
    test rax, rax
    jz bad17
    lea r10, handles
    mov [r10+r12*8], rax
    inc r12d
    jmp create_workers
wait_workers:
    mov ecx, 5
    lea rdx, handles
    mov r8d, 1
    mov r9d, 0FFFFFFFFh
    call WaitForMultipleObjects
    cmp eax, WAIT_OBJECT_0
    jne bad18
    lea r10, stress_fail
    cmp DWORD PTR [r10], 0
    jne bad19
    cmp DWORD PTR [stress_published], 0
    je bad19
    xor r12d, r12d
close_workers:
    cmp r12d, 5
    jae stress_done
    lea r10, handles
    mov rcx, [r10+r12*8]
    call CloseHandle
    inc r12d
    jmp close_workers
stress_done:
    ; Genesis_Create starts at generation 0; the mutation worker performs
    ; exactly 1000 successful LearnText commits.
    cmp QWORD PTR [learnctx+GENESIS_CTX.authoritative_generation], 1000
    jne bad21
    lea rcx, learnctx
    call Genesis_Destroy
    xor ecx, ecx
    call ExitProcess
bad1: mov ecx, 401
    jmp done
bad2: mov ecx, 402
    jmp done
bad3: mov ecx, 403
    jmp done
bad4: mov ecx, 404
    jmp done
bad5: mov ecx, 405
    jmp done
bad6: mov ecx, 406
    jmp done
bad7: mov ecx, 407
    jmp done
bad8: mov ecx, 408
    jmp done
bad9: mov ecx, 409
    jmp done
bad10: mov ecx, 410
    jmp done
bad11: mov ecx, 411
    jmp done
bad12: mov ecx, 412
    jmp done
bad13: mov ecx, 413
    jmp done
bad14: mov ecx, 414
    jmp done
bad15: mov ecx, 415
    jmp done
bad16: mov ecx, 416
    jmp done
bad17: mov ecx, 417
    jmp done
bad18: mov ecx, 418
    jmp done
bad19: mov ecx, 419
    jmp done
bad20: mov ecx, 420
    jmp done
bad21: mov ecx, 421
done:
    call ExitProcess
    add rsp, 58h
    ret
mainCRTStartup ENDP
END
