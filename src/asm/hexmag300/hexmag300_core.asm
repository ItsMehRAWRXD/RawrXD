; =============================================================================
; hexmag300_core.asm — shared reasoning state, cycle loop, helpers
; Additive HexMag 300 core. Does not replace RawrXD_HexMag_Swarm.
; Kernel32-free static state. CRT=0.
; =============================================================================

INCLUDE hexmag300.inc

PUBLIC g_hm3
PUBLIC HexMag300_Init
PUBLIC HexMag300_Shutdown
PUBLIC HexMag300_IsInit
PUBLIC HexMag300_Submit
PUBLIC HexMag300_Run
PUBLIC HexMag300_LastStatus
PUBLIC HexMag300_LastPhase
PUBLIC HexMag300_Kind
PUBLIC HexMag300_Op
PUBLIC HexMag300_Verified
PUBLIC HexMag300_Retained
PUBLIC HexMag300_CycleCount
PUBLIC HexMag300_Progress
PUBLIC HexMag300_ActivatedCount
PUBLIC HexMag300_ActivatedId
PUBLIC HexMag300_ProcessSpawns
PUBLIC HexMag300_ModelsLoaded
PUBLIC HexMag300_PoolRuns
PUBLIC HexMag300_CopyObjective
PUBLIC HexMag300_CopyFacts
PUBLIC HexMag300_CopyCandidate
PUBLIC HexMag300_CopyMissing
PUBLIC HexMag300_CopyResult
PUBLIC HexMag300_CopyRetained
PUBLIC HexMag300_InjectCandidate
PUBLIC HexMag300_GetN0
PUBLIC HexMag300_GetN1
PUBLIC HexMag300_StateHash
PUBLIC HexMag300_Zero
PUBLIC HexMag300_Copy
PUBLIC HexMag300_Len
PUBLIC HexMag300_Fnv
PUBLIC HexMag300_Starts
PUBLIC HexMag300_SkipWs
PUBLIC HexMag300_ParseI64
PUBLIC HexMag300_Itoa
PUBLIC HexMag300_Append
PUBLIC HexMag300_SetMissing
PUBLIC HexMag300_ComputeProgress
PUBLIC HexMag300_HashState
PUBLIC HexMag300_SeenHash
PUBLIC HexMag300_PushHash

EXTERN HexMag300_RegisterAll:PROC
EXTERN HexMag300_BindDistinct:PROC
EXTERN HexMag300_Obtain:PROC
EXTERN HexMag300_Know:PROC
EXTERN HexMag300_Create:PROC
EXTERN HexMag300_Verify:PROC
EXTERN HexMag300_Relay:PROC
EXTERN HexMag300_Retain:PROC

.DATA?
ALIGN 16
g_hm3               HM3_STATE <>

.CODE

; -----------------------------------------------------------------------------
; HexMag300_Zero — RCX=dst, EDX=len
; -----------------------------------------------------------------------------
HexMag300_Zero PROC
    test    rcx, rcx
    jz      z_done
    test    edx, edx
    jz      z_done
    xor     eax, eax
z_loop:
    mov     BYTE PTR [rcx], al
    inc     rcx
    dec     edx
    jnz     z_loop
z_done:
    ret
HexMag300_Zero ENDP

; -----------------------------------------------------------------------------
; HexMag300_Copy — RCX=dst, RDX=src, R8D=len
; -----------------------------------------------------------------------------
HexMag300_Copy PROC
    test    rcx, rcx
    jz      c_done
    test    rdx, rdx
    jz      c_done
    test    r8d, r8d
    jz      c_done
c_loop:
    mov     al, BYTE PTR [rdx]
    mov     BYTE PTR [rcx], al
    inc     rcx
    inc     rdx
    dec     r8d
    jnz     c_loop
c_done:
    ret
HexMag300_Copy ENDP

; -----------------------------------------------------------------------------
; HexMag300_Len — RCX=cstr → EAX
; -----------------------------------------------------------------------------
HexMag300_Len PROC
    xor     eax, eax
    test    rcx, rcx
    jz      l_done
l_loop:
    cmp     BYTE PTR [rcx+rax], 0
    je      l_done
    inc     eax
    cmp     eax, 4096
    jb      l_loop
l_done:
    ret
HexMag300_Len ENDP

; -----------------------------------------------------------------------------
; HexMag300_Fnv — RCX=ptr, EDX=len → RAX fnv1a64
; -----------------------------------------------------------------------------
HexMag300_Fnv PROC
    mov     rax, 0CBF29CE484222325h
    test    rcx, rcx
    jz      f_done
    test    edx, edx
    jz      f_done
    mov     r8, 100000001B3h
f_loop:
    movzx   r9d, BYTE PTR [rcx]
    xor     rax, r9
    imul    rax, r8
    inc     rcx
    dec     edx
    jnz     f_loop
f_done:
    ret
HexMag300_Fnv ENDP

; -----------------------------------------------------------------------------
; HexMag300_Starts — RCX=hay, RDX=needle → EAX 1/0
; -----------------------------------------------------------------------------
HexMag300_Starts PROC
    xor     eax, eax
    test    rcx, rcx
    jz      s_done
    test    rdx, rdx
    jz      s_done
s_loop:
    mov     r8b, BYTE PTR [rdx]
    test    r8b, r8b
    jz      s_yes
    mov     r9b, BYTE PTR [rcx]
    cmp     r8b, r9b
    jne     s_done
    inc     rcx
    inc     rdx
    jmp     s_loop
s_yes:
    mov     eax, 1
s_done:
    ret
HexMag300_Starts ENDP

; -----------------------------------------------------------------------------
; HexMag300_SkipWs — RCX=ptr → RAX advanced ptr
; -----------------------------------------------------------------------------
HexMag300_SkipWs PROC
    mov     rax, rcx
    test    rax, rax
    jz      w_done
w_loop:
    mov     dl, BYTE PTR [rax]
    cmp     dl, 32
    je      w_adv
    cmp     dl, 9
    je      w_adv
    cmp     dl, 13
    je      w_adv
    cmp     dl, 10
    je      w_adv
    jmp     w_done
w_adv:
    inc     rax
    jmp     w_loop
w_done:
    ret
HexMag300_SkipWs ENDP

; -----------------------------------------------------------------------------
; HexMag300_ParseI64 — RCX=ptr
;   RAX=value, RDX=chars consumed, R8D=1 if parsed else 0
; -----------------------------------------------------------------------------
HexMag300_ParseI64 PROC
    xor     eax, eax
    xor     edx, edx
    xor     r8d, r8d
    test    rcx, rcx
    jz      p_done
    mov     r9, rcx
    xor     r10d, r10d                  ; sign 0:+ 1:-
    mov     r11b, BYTE PTR [r9]
    cmp     r11b, '-'
    jne     p_digits
    mov     r10d, 1
    inc     r9
    inc     edx
p_digits:
    xor     r11d, r11d                  ; digit count
    xor     rax, rax
p_dloop:
    movzx   ecx, BYTE PTR [r9]
    cmp     cl, '0'
    jb      p_end
    cmp     cl, '9'
    ja      p_end
    imul    rax, rax, 10
    sub     cl, '0'
    movzx   ecx, cl
    add     rax, rcx
    inc     r9
    inc     edx
    inc     r11d
    cmp     r11d, 18
    jb      p_dloop
p_end:
    test    r11d, r11d
    jz      p_fail
    test    r10d, r10d
    jz      p_ok
    neg     rax
p_ok:
    mov     r8d, 1
    ret
p_fail:
    xor     eax, eax
    xor     edx, edx
    xor     r8d, r8d
p_done:
    ret
HexMag300_ParseI64 ENDP

; -----------------------------------------------------------------------------
; HexMag300_Itoa — RCX=buf, EDX=bufsize, R8=value → EAX len
; -----------------------------------------------------------------------------
HexMag300_Itoa PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 40h
    .allocstack 40h
    .endprolog
    xor     eax, eax
    test    rcx, rcx
    jz      i_done
    cmp     edx, 2
    jb      i_done
    mov     rdi, rcx
    mov     esi, edx
    mov     rbx, r8
    lea     r9, [rsp+20h]
    xor     r10d, r10d
    xor     r11d, r11d
    test    rbx, rbx
    jns     i_abs
    mov     r11d, 1
    neg     rbx
i_abs:
    test    rbx, rbx
    jnz     i_div
    mov     BYTE PTR [r9], '0'
    mov     r10d, 1
    jmp     i_emit
i_div:
    mov     rax, rbx
    mov     rcx, 10
i_dloop:
    xor     edx, edx
    div     rcx
    add     dl, '0'
    mov     BYTE PTR [r9+r10], dl
    inc     r10d
    test    rax, rax
    jnz     i_dloop
i_emit:
    xor     eax, eax
    test    r11d, r11d
    jz      i_rev
    cmp     esi, 2
    jb      i_done
    mov     BYTE PTR [rdi], '-'
    inc     rdi
    mov     eax, 1
    dec     esi
i_rev:
    mov     ecx, r10d
i_rloop:
    test    ecx, ecx
    jz      i_term
    cmp     esi, 1
    jbe     i_term
    dec     ecx
    mov     dl, BYTE PTR [r9+rcx]
    mov     BYTE PTR [rdi], dl
    inc     rdi
    inc     eax
    dec     esi
    jmp     i_rloop
i_term:
    mov     BYTE PTR [rdi], 0
i_done:
    add     rsp, 40h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
HexMag300_Itoa ENDP

; -----------------------------------------------------------------------------
; HexMag300_Append — RCX=dst, EDX=dstcap, R8D=used, R9=src
;   EAX=new used
; -----------------------------------------------------------------------------
HexMag300_Append PROC
    mov     eax, r8d
    test    rcx, rcx
    jz      a_done
    test    r9, r9
    jz      a_done
    test    edx, edx
    jz      a_done
a_loop:
    mov     r10b, BYTE PTR [r9]
    test    r10b, r10b
    jz      a_term
    mov     r11d, eax
    inc     r11d
    cmp     r11d, edx
    jae     a_term
    mov     BYTE PTR [rcx+rax], r10b
    inc     eax
    inc     r9
    jmp     a_loop
a_term:
    mov     BYTE PTR [rcx+rax], 0
a_done:
    ret
HexMag300_Append ENDP

; -----------------------------------------------------------------------------
; HexMag300_SetMissing — RCX=cstr
; -----------------------------------------------------------------------------
HexMag300_SetMissing PROC
    push    rbx
    lea     rbx, g_hm3
    lea     rcx, [rbx].HM3_STATE.missing
    mov     edx, HM3_MISS_BYTES
    call    HexMag300_Zero
    pop     rbx
    ret
HexMag300_SetMissing ENDP

; copy missing from RCX
PUBLIC HexMag300_WriteMissing
HexMag300_WriteMissing PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    mov     rsi, rcx
    lea     rbx, g_hm3
    lea     rcx, [rbx].HM3_STATE.missing
    mov     edx, HM3_MISS_BYTES
    call    HexMag300_Zero
    test    rsi, rsi
    jz      wm_empty
    mov     rcx, rsi
    call    HexMag300_Len
    cmp     eax, HM3_MISS_BYTES-1
    jbe     wm_ok
    mov     eax, HM3_MISS_BYTES-1
wm_ok:
    mov     DWORD PTR [rbx].HM3_STATE.missing_len, eax
    lea     rcx, [rbx].HM3_STATE.missing
    mov     rdx, rsi
    mov     r8d, eax
    call    HexMag300_Copy
    jmp     wm_done
wm_empty:
    mov     DWORD PTR [rbx].HM3_STATE.missing_len, 0
wm_done:
    add     rsp, 28h
    pop     rsi
    pop     rbx
    ret
HexMag300_WriteMissing ENDP

; -----------------------------------------------------------------------------
; HexMag300_ComputeProgress
; -----------------------------------------------------------------------------
HexMag300_ComputeProgress PROC
    lea     rcx, g_hm3
    xor     eax, eax
    cmp     DWORD PTR [rcx].HM3_STATE.objective_len, 0
    je      cp_facts
    or      eax, HM3_PROG_OBJ
cp_facts:
    cmp     DWORD PTR [rcx].HM3_STATE.n0_ok, 0
    jne     cp_f2
    cmp     DWORD PTR [rcx].HM3_STATE.facts_len, 0
    je      cp_cand
cp_f2:
    or      eax, HM3_PROG_FACTS
cp_cand:
    cmp     DWORD PTR [rcx].HM3_STATE.candidate_len, 0
    je      cp_ver
    or      eax, HM3_PROG_CAND
cp_ver:
    cmp     DWORD PTR [rcx].HM3_STATE.verified, 0
    je      cp_store
    or      eax, HM3_PROG_VERIFY
cp_store:
    mov     DWORD PTR [rcx].HM3_STATE.progress, eax
    ret
HexMag300_ComputeProgress ENDP

; -----------------------------------------------------------------------------
; HexMag300_HashState → RAX
; -----------------------------------------------------------------------------
HexMag300_HashState PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog
    lea     rbx, g_hm3
    lea     rcx, [rbx].HM3_STATE.objective
    mov     edx, DWORD PTR [rbx].HM3_STATE.objective_len
    call    HexMag300_Fnv
    mov     r8, rax
    lea     rcx, [rbx].HM3_STATE.facts
    mov     edx, DWORD PTR [rbx].HM3_STATE.facts_len
    call    HexMag300_Fnv
    xor     r8, rax
    rol     r8, 7
    lea     rcx, [rbx].HM3_STATE.candidate
    mov     edx, DWORD PTR [rbx].HM3_STATE.candidate_len
    call    HexMag300_Fnv
    xor     r8, rax
    rol     r8, 11
    lea     rcx, [rbx].HM3_STATE.missing
    mov     edx, DWORD PTR [rbx].HM3_STATE.missing_len
    call    HexMag300_Fnv
    xor     r8, rax
    mov     eax, DWORD PTR [rbx].HM3_STATE.progress
    xor     r8, rax
    mov     QWORD PTR [rbx].HM3_STATE.state_hash, r8
    mov     rax, r8
    add     rsp, 20h
    pop     rbx
    ret
HexMag300_HashState ENDP

; -----------------------------------------------------------------------------
; HexMag300_SeenHash — RCX=hash → EAX 1 if seen
; -----------------------------------------------------------------------------
HexMag300_SeenHash PROC
    lea     rdx, g_hm3
    mov     r8d, DWORD PTR [rdx].HM3_STATE.hash_count
    xor     eax, eax
    test    r8d, r8d
    jz      sh_done
    xor     r9d, r9d
sh_loop:
    cmp     r9d, r8d
    jae     sh_done
    cmp     QWORD PTR [rdx].HM3_STATE.hash_hist[r9*8], rcx
    je      sh_yes
    inc     r9d
    jmp     sh_loop
sh_yes:
    mov     eax, 1
sh_done:
    ret
HexMag300_SeenHash ENDP

; -----------------------------------------------------------------------------
; HexMag300_PushHash — RCX=hash
; -----------------------------------------------------------------------------
HexMag300_PushHash PROC
    lea     rdx, g_hm3
    mov     r8d, DWORD PTR [rdx].HM3_STATE.hash_count
    cmp     r8d, HM3_HASH_HIST
    jb      ph_store
    ; shift left
    xor     r9d, r9d
ph_shift:
    cmp     r9d, HM3_HASH_HIST-1
    jae     ph_tail
    mov     rax, QWORD PTR [rdx].HM3_STATE.hash_hist[r9*8+8]
    mov     QWORD PTR [rdx].HM3_STATE.hash_hist[r9*8], rax
    inc     r9d
    jmp     ph_shift
ph_tail:
    mov     r8d, HM3_HASH_HIST-1
ph_store:
    mov     QWORD PTR [rdx].HM3_STATE.hash_hist[r8*8], rcx
    inc     r8d
    cmp     r8d, HM3_HASH_HIST
    jbe     ph_cnt
    mov     r8d, HM3_HASH_HIST
ph_cnt:
    mov     DWORD PTR [rdx].HM3_STATE.hash_count, r8d
    ret
HexMag300_PushHash ENDP

; -----------------------------------------------------------------------------
; copy helpers for harness
; -----------------------------------------------------------------------------
copy_field PROC
    ; RCX=dst, EDX=cap, R8=src, R9D=len → EAX copied
    xor     eax, eax
    test    rcx, rcx
    jz      cf_done
    test    edx, edx
    jz      cf_done
    mov     BYTE PTR [rcx], 0
    test    r8, r8
    jz      cf_done
    mov     eax, r9d
    mov     r10d, edx
    dec     r10d
    cmp     eax, r10d
    jbe     cf_n
    mov     eax, r10d
cf_n:
    push    rcx
    push    rax
    mov     rdx, r8
    mov     r8d, eax
    call    HexMag300_Copy
    pop     rax
    pop     rcx
    mov     BYTE PTR [rcx+rax], 0
cf_done:
    ret
copy_field ENDP

HexMag300_CopyObjective PROC
    lea     rax, g_hm3
    mov     r8, rax
    add     r8, HM3_STATE.objective
    mov     r9d, DWORD PTR [rax].HM3_STATE.objective_len
    jmp     copy_field
HexMag300_CopyObjective ENDP

HexMag300_CopyFacts PROC
    lea     rax, g_hm3
    mov     r8, rax
    add     r8, HM3_STATE.facts
    mov     r9d, DWORD PTR [rax].HM3_STATE.facts_len
    jmp     copy_field
HexMag300_CopyFacts ENDP

HexMag300_CopyCandidate PROC
    lea     rax, g_hm3
    mov     r8, rax
    add     r8, HM3_STATE.candidate
    mov     r9d, DWORD PTR [rax].HM3_STATE.candidate_len
    jmp     copy_field
HexMag300_CopyCandidate ENDP

HexMag300_CopyMissing PROC
    lea     rax, g_hm3
    mov     r8, rax
    add     r8, HM3_STATE.missing
    mov     r9d, DWORD PTR [rax].HM3_STATE.missing_len
    jmp     copy_field
HexMag300_CopyMissing ENDP

HexMag300_CopyResult PROC
    lea     rax, g_hm3
    mov     r8, rax
    add     r8, HM3_STATE.result
    mov     r9d, DWORD PTR [rax].HM3_STATE.result_len
    jmp     copy_field
HexMag300_CopyResult ENDP

HexMag300_CopyRetained PROC
    lea     rax, g_hm3
    mov     r8, rax
    add     r8, HM3_STATE.retained_blob
    mov     r9d, DWORD PTR [rax].HM3_STATE.retained_len
    jmp     copy_field
HexMag300_CopyRetained ENDP

HexMag300_InjectCandidate PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    mov     rsi, rcx
    lea     rbx, g_hm3
    cmp     DWORD PTR [rbx].HM3_STATE.initialized, 1
    jne     ic_fail
    lea     rcx, [rbx].HM3_STATE.candidate
    mov     edx, HM3_CAND_BYTES
    call    HexMag300_Zero
    test    rsi, rsi
    jz      ic_empty
    mov     rcx, rsi
    call    HexMag300_Len
    cmp     eax, HM3_CAND_BYTES-1
    jbe     ic_n
    mov     eax, HM3_CAND_BYTES-1
ic_n:
    mov     DWORD PTR [rbx].HM3_STATE.candidate_len, eax
    lea     rcx, [rbx].HM3_STATE.candidate
    mov     rdx, rsi
    mov     r8d, eax
    call    HexMag300_Copy
    mov     DWORD PTR [rbx].HM3_STATE.verified, 0
    mov     DWORD PTR [rbx].HM3_STATE.retained, 0
    xor     eax, eax
    jmp     ic_done
ic_empty:
    mov     DWORD PTR [rbx].HM3_STATE.candidate_len, 0
    mov     DWORD PTR [rbx].HM3_STATE.verified, 0
    xor     eax, eax
    jmp     ic_done
ic_fail:
    mov     eax, HM3_ERR_NOT_INIT
ic_done:
    add     rsp, 28h
    pop     rsi
    pop     rbx
    ret
HexMag300_InjectCandidate ENDP

; -----------------------------------------------------------------------------
; Init / Shutdown / Submit / Run
; -----------------------------------------------------------------------------
HexMag300_Init PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog
    lea     rbx, g_hm3
    cmp     DWORD PTR [rbx].HM3_STATE.initialized, 1
    je      init_already
    lea     rcx, g_hm3
    mov     edx, SIZEOF HM3_STATE
    call    HexMag300_Zero
    mov     DWORD PTR [rbx].HM3_STATE.max_cycles, HM3_MAX_CYCLES
    call    HexMag300_RegisterAll
    test    eax, eax
    jnz     init_fail
    call    HexMag300_BindDistinct
    test    eax, eax
    jnz     init_fail
    mov     DWORD PTR [rbx].HM3_STATE.initialized, 1
    mov     DWORD PTR [rbx].HM3_STATE.process_spawns, 0
    mov     DWORD PTR [rbx].HM3_STATE.models_loaded, 0
    xor     eax, eax
    jmp     init_done
init_already:
    mov     eax, HM3_ERR_ALREADY
    jmp     init_done
init_fail:
    mov     DWORD PTR [rbx].HM3_STATE.initialized, 0
init_done:
    add     rsp, 20h
    pop     rbx
    ret
HexMag300_Init ENDP

HexMag300_Shutdown PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    lea     rcx, g_hm3
    mov     edx, SIZEOF HM3_STATE
    call    HexMag300_Zero
    xor     eax, eax
    add     rsp, 28h
    ret
HexMag300_Shutdown ENDP

HexMag300_IsInit PROC
    lea     rcx, g_hm3
    mov     eax, DWORD PTR [rcx].HM3_STATE.initialized
    ret
HexMag300_IsInit ENDP

HexMag300_Submit PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    lea     rbx, g_hm3
    cmp     DWORD PTR [rbx].HM3_STATE.initialized, 1
    jne     sub_ni
    test    rcx, rcx
    jz      sub_bad
    mov     rsi, rcx
    mov     r10d, edx
    ; clear working fields, keep registry
    lea     rcx, [rbx].HM3_STATE.objective
    mov     edx, HM3_OBJ_BYTES
    call    HexMag300_Zero
    lea     rcx, [rbx].HM3_STATE.facts
    mov     edx, HM3_FACTS_BYTES
    call    HexMag300_Zero
    lea     rcx, [rbx].HM3_STATE.candidate
    mov     edx, HM3_CAND_BYTES
    call    HexMag300_Zero
    lea     rcx, [rbx].HM3_STATE.missing
    mov     edx, HM3_MISS_BYTES
    call    HexMag300_Zero
    lea     rcx, [rbx].HM3_STATE.result
    mov     edx, HM3_RESULT_BYTES
    call    HexMag300_Zero
    lea     rcx, [rbx].HM3_STATE.retained_blob
    mov     edx, HM3_RESULT_BYTES
    call    HexMag300_Zero
    mov     DWORD PTR [rbx].HM3_STATE.objective_len, 0
    mov     DWORD PTR [rbx].HM3_STATE.facts_len, 0
    mov     DWORD PTR [rbx].HM3_STATE.candidate_len, 0
    mov     DWORD PTR [rbx].HM3_STATE.missing_len, 0
    mov     DWORD PTR [rbx].HM3_STATE.result_len, 0
    mov     DWORD PTR [rbx].HM3_STATE.retained_len, 0
    mov     DWORD PTR [rbx].HM3_STATE.verified, 0
    mov     DWORD PTR [rbx].HM3_STATE.retained, 0
    mov     DWORD PTR [rbx].HM3_STATE.cycle, 0
    mov     DWORD PTR [rbx].HM3_STATE.activated, 0
    mov     DWORD PTR [rbx].HM3_STATE.kind, 0
    mov     DWORD PTR [rbx].HM3_STATE.op, 0
    mov     DWORD PTR [rbx].HM3_STATE.code_op, 0
    mov     DWORD PTR [rbx].HM3_STATE.progress, 0
    mov     DWORD PTR [rbx].HM3_STATE.last_progress, 0
    mov     DWORD PTR [rbx].HM3_STATE.stall_count, 0
    mov     DWORD PTR [rbx].HM3_STATE.hash_count, 0
    mov     DWORD PTR [rbx].HM3_STATE.n0_ok, 0
    mov     DWORD PTR [rbx].HM3_STATE.n1_ok, 0
    mov     QWORD PTR [rbx].HM3_STATE.n0, 0
    mov     QWORD PTR [rbx].HM3_STATE.n1, 0
    mov     QWORD PTR [rbx].HM3_STATE.metric, 0
    mov     DWORD PTR [rbx].HM3_STATE.pool_runs, 0
    test    r10d, r10d
    jnz     sub_have_len
    mov     rcx, rsi
    call    HexMag300_Len
    mov     r10d, eax
sub_have_len:
    test    r10d, r10d
    jz      sub_bad
    cmp     r10d, HM3_OBJ_BYTES-1
    jbe     sub_lenok
    mov     r10d, HM3_OBJ_BYTES-1
sub_lenok:
    mov     DWORD PTR [rbx].HM3_STATE.objective_len, r10d
    lea     rcx, [rbx].HM3_STATE.objective
    mov     rdx, rsi
    mov     r8d, r10d
    call    HexMag300_Copy
    xor     eax, eax
    mov     DWORD PTR [rbx].HM3_STATE.last_status, eax
    jmp     sub_done
sub_ni:
    mov     eax, HM3_ERR_NOT_INIT
    jmp     sub_done
sub_bad:
    mov     eax, HM3_ERR_BAD_ARG
sub_done:
    add     rsp, 28h
    pop     rsi
    pop     rbx
    ret
HexMag300_Submit ENDP

HexMag300_Run PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    lea     rbx, g_hm3
    cmp     DWORD PTR [rbx].HM3_STATE.initialized, 1
    jne     run_ni
    cmp     DWORD PTR [rbx].HM3_STATE.objective_len, 0
    je      run_bad
    mov     esi, DWORD PTR [rbx].HM3_STATE.max_cycles
    test    esi, esi
    jnz     run_loop
    mov     esi, HM3_MAX_CYCLES
run_loop:
    cmp     DWORD PTR [rbx].HM3_STATE.cycle, esi
    jae     run_stall
    inc     DWORD PTR [rbx].HM3_STATE.cycle

    mov     DWORD PTR [rbx].HM3_STATE.last_phase, HM3_PH_OBTAIN
    call    HexMag300_Obtain
    test    eax, eax
    jnz     run_phase_fail

    mov     DWORD PTR [rbx].HM3_STATE.last_phase, HM3_PH_KNOW
    call    HexMag300_Know
    cmp     eax, HM3_ERR_UNSUPPORTED
    je      run_unsup
    test    eax, eax
    jnz     run_phase_fail

    mov     DWORD PTR [rbx].HM3_STATE.last_phase, HM3_PH_CREATE
    call    HexMag300_Create
    ; CREATE may leave candidate empty when operands missing

    mov     DWORD PTR [rbx].HM3_STATE.last_phase, HM3_PH_VERIFY
    call    HexMag300_Verify
    cmp     eax, HM3_OK
    je      run_verified
    ; verify did not establish correctness

    call    HexMag300_ComputeProgress
    call    HexMag300_HashState
    mov     rcx, rax
    call    HexMag300_SeenHash
    test    eax, eax
    jz      run_fresh
    ; repeated unsuccessful state
    mov     eax, HM3_ERR_CYCLE
    mov     DWORD PTR [rbx].HM3_STATE.last_status, eax
    jmp     run_done

run_fresh:
    mov     rcx, QWORD PTR [rbx].HM3_STATE.state_hash
    call    HexMag300_PushHash

    mov     eax, DWORD PTR [rbx].HM3_STATE.progress
    cmp     eax, DWORD PTR [rbx].HM3_STATE.last_progress
    ja      run_progressed
    inc     DWORD PTR [rbx].HM3_STATE.stall_count
    jmp     run_relay
run_progressed:
    mov     DWORD PTR [rbx].HM3_STATE.last_progress, eax
    mov     DWORD PTR [rbx].HM3_STATE.stall_count, 0

run_relay:
    mov     DWORD PTR [rbx].HM3_STATE.last_phase, HM3_PH_RELAY
    call    HexMag300_Relay

    cmp     DWORD PTR [rbx].HM3_STATE.stall_count, 2
    jae     run_stall
    ; missing operands: continue only if progress still possible; else cycle
    jmp     run_loop

run_verified:
    mov     DWORD PTR [rbx].HM3_STATE.last_phase, HM3_PH_RETAIN
    call    HexMag300_Retain
    test    eax, eax
    jnz     run_phase_fail
    xor     eax, eax
    mov     DWORD PTR [rbx].HM3_STATE.last_status, eax
    jmp     run_done

run_unsup:
    mov     DWORD PTR [rbx].HM3_STATE.verified, 0
    mov     DWORD PTR [rbx].HM3_STATE.retained, 0
    mov     eax, HM3_ERR_UNSUPPORTED
    mov     DWORD PTR [rbx].HM3_STATE.last_status, eax
    jmp     run_done

run_phase_fail:
    mov     DWORD PTR [rbx].HM3_STATE.last_status, eax
    jmp     run_done

run_stall:
    ; fail closed: verification never established correctness
    cmp     DWORD PTR [rbx].HM3_STATE.verified, 1
    je      run_verified
    mov     eax, HM3_ERR_VERIFY
    cmp     DWORD PTR [rbx].HM3_STATE.missing_len, 0
    je      run_stall_set
    mov     eax, HM3_ERR_MISSING
run_stall_set:
    cmp     DWORD PTR [rbx].HM3_STATE.stall_count, 2
    jb      run_stall_store
    cmp     DWORD PTR [rbx].HM3_STATE.hash_count, 1
    jbe     run_stall_store
    mov     eax, HM3_ERR_CYCLE
run_stall_store:
    mov     DWORD PTR [rbx].HM3_STATE.last_status, eax
    mov     DWORD PTR [rbx].HM3_STATE.verified, 0
    mov     DWORD PTR [rbx].HM3_STATE.retained, 0
    jmp     run_done

run_ni:
    mov     eax, HM3_ERR_NOT_INIT
    jmp     run_done
run_bad:
    mov     eax, HM3_ERR_BAD_ARG
run_done:
    add     rsp, 28h
    pop     rsi
    pop     rbx
    ret
HexMag300_Run ENDP

HexMag300_LastStatus PROC
    lea     rcx, g_hm3
    mov     eax, DWORD PTR [rcx].HM3_STATE.last_status
    ret
HexMag300_LastStatus ENDP

HexMag300_LastPhase PROC
    lea     rcx, g_hm3
    mov     eax, DWORD PTR [rcx].HM3_STATE.last_phase
    ret
HexMag300_LastPhase ENDP

HexMag300_Kind PROC
    lea     rcx, g_hm3
    mov     eax, DWORD PTR [rcx].HM3_STATE.kind
    ret
HexMag300_Kind ENDP

HexMag300_Op PROC
    lea     rcx, g_hm3
    mov     eax, DWORD PTR [rcx].HM3_STATE.op
    ret
HexMag300_Op ENDP

HexMag300_Verified PROC
    lea     rcx, g_hm3
    mov     eax, DWORD PTR [rcx].HM3_STATE.verified
    ret
HexMag300_Verified ENDP

HexMag300_Retained PROC
    lea     rcx, g_hm3
    mov     eax, DWORD PTR [rcx].HM3_STATE.retained
    ret
HexMag300_Retained ENDP

HexMag300_CycleCount PROC
    lea     rcx, g_hm3
    mov     eax, DWORD PTR [rcx].HM3_STATE.cycle
    ret
HexMag300_CycleCount ENDP

HexMag300_Progress PROC
    lea     rcx, g_hm3
    mov     eax, DWORD PTR [rcx].HM3_STATE.progress
    ret
HexMag300_Progress ENDP

HexMag300_ActivatedCount PROC
    lea     rcx, g_hm3
    mov     eax, DWORD PTR [rcx].HM3_STATE.activated
    ret
HexMag300_ActivatedCount ENDP

HexMag300_ActivatedId PROC
    lea     rax, g_hm3
    cmp     ecx, HM3_MAX_ACTIVE
    jae     aid_bad
    cmp     ecx, DWORD PTR [rax].HM3_STATE.activated
    jae     aid_bad
    mov     eax, DWORD PTR [rax].HM3_STATE.activated_ids[rcx*4]
    ret
aid_bad:
    mov     eax, 0FFFFFFFFh
    ret
HexMag300_ActivatedId ENDP

HexMag300_ProcessSpawns PROC
    lea     rcx, g_hm3
    mov     eax, DWORD PTR [rcx].HM3_STATE.process_spawns
    ret
HexMag300_ProcessSpawns ENDP

HexMag300_ModelsLoaded PROC
    lea     rcx, g_hm3
    mov     eax, DWORD PTR [rcx].HM3_STATE.models_loaded
    ret
HexMag300_ModelsLoaded ENDP

HexMag300_PoolRuns PROC
    lea     rcx, g_hm3
    mov     eax, DWORD PTR [rcx].HM3_STATE.pool_runs
    ret
HexMag300_PoolRuns ENDP

HexMag300_GetN0 PROC
    lea     rcx, g_hm3
    mov     rax, QWORD PTR [rcx].HM3_STATE.n0
    ret
HexMag300_GetN0 ENDP

HexMag300_GetN1 PROC
    lea     rcx, g_hm3
    mov     rax, QWORD PTR [rcx].HM3_STATE.n1
    ret
HexMag300_GetN1 ENDP

HexMag300_StateHash PROC
    lea     rcx, g_hm3
    mov     rax, QWORD PTR [rcx].HM3_STATE.state_hash
    ret
HexMag300_StateHash ENDP

END
