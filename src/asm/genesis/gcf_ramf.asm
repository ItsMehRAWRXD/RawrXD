; gcf_ramf.asm - GCF state persistence
; Pure x64 MASM | Zero-CRT | Kernel32 only
; File layout: 32-byte header, the five record tables, the budget and the lexicon.

INCLUDE genesis_gcf.inc
OPTION CASEMAP:NONE

PUBLIC GCF_RamfSave
PUBLIC GCF_RamfLoad
PUBLIC GCF_RamfAcquireState

EXTERNDEF CreateFileW:PROC
EXTERNDEF WriteFile:PROC
EXTERNDEF ReadFile:PROC
EXTERNDEF CloseHandle:PROC
EXTERNDEF GetFileSizeEx:PROC

.CONST
ALIGN 4
; table offset, count offset, record size, capacity
g_Tables DD GCF_STATE.pSrcTable, GCF_STATE.source_count, SIZEOF GCF_SRC_REC, GCF_CAP_SOURCES
         DD GCF_STATE.pNoveltyTable, GCF_STATE.novelty_count, SIZEOF GCF_NOVELTY_REC, GCF_CAP_NOVELTY
         DD GCF_STATE.pGapTable, GCF_STATE.gap_count, SIZEOF GCF_GAP_REC, GCF_CAP_GAPS
         DD GCF_STATE.pHypothesisTable, GCF_STATE.hypothesis_count, SIZEOF GCF_HYPOTHESIS_REC, GCF_CAP_HYPOTHESES
         DD GCF_STATE.pSkillTable, GCF_STATE.skill_count, SIZEOF GCF_SKILL_REC, GCF_CAP_SKILLS

.CODE

; GCF_RamfAcquireState(RCX = pState, RDX = Genesis core arena) -> GCF_OK / err
GCF_RamfAcquireState PROC
    mov     eax, GCF_ERR_ARGS
    test    rcx, rcx
    jz      ra_ret
    test    rdx, rdx
    jz      ra_ret
    cmp     DWORD PTR [rcx].GCF_STATE.magic, GCF_MAGIC
    jne     ra_ret
    mov     [rcx].GCF_STATE.pCtx, rdx
    xor     eax, eax
ra_ret:
    ret
GCF_RamfAcquireState ENDP

DoRead PROC
    jmp     ReadFile
DoRead ENDP
DoWrite PROC
    jmp     WriteFile
DoWrite ENDP

; Xfer: RCX = handle, RDX = buf, R8D = len, R9 = ReadFile/WriteFile -> EAX = 1 ok
Xfer PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 30h
    .ALLOCSTACK 30h
    .ENDPROLOG
    mov     ebx, r8d
    mov     eax, 1
    test    ebx, ebx
    jz      xf_done
    mov     r10, r9
    lea     r9, [rsp + 28h]
    mov     DWORD PTR [rsp + 28h], 0
    mov     QWORD PTR [rsp + 20h], 0
    call    r10
    test    eax, eax
    jz      xf_done
    xor     eax, eax
    cmp     DWORD PTR [rsp + 28h], ebx
    sete    al
xf_done:
    add     rsp, 30h
    pop     rbx
    ret
Xfer ENDP

; Body: RCX = pState, RDX = handle, R8 = io -> EAX = 1 ok
Body PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    push    r12
    .PUSHREG r12
    push    r13
    .PUSHREG r13
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG
    mov     rbx, rcx
    mov     rsi, rdx
    mov     r12, r8
    lea     rdi, g_Tables
    mov     r13d, 5
bd_loop:
    mov     eax, DWORD PTR [rdi]
    mov     rdx, QWORD PTR [rbx + rax]
    mov     eax, DWORD PTR [rdi + 4]
    mov     r8d, DWORD PTR [rbx + rax]
    imul    r8d, DWORD PTR [rdi + 8]
    mov     rcx, rsi
    mov     r9, r12
    call    Xfer
    test    eax, eax
    jz      bd_done
    add     rdi, 16
    dec     r13d
    jnz     bd_loop
    mov     rcx, rsi
    mov     rdx, [rbx].GCF_STATE.pBudget
    mov     r8d, SIZEOF GCF_BUDGET_REC
    mov     r9, r12
    call    Xfer
    test    eax, eax
    jz      bd_done
    mov     rcx, rsi
    mov     rdx, [rbx].GCF_STATE.pLexicon
    mov     r8d, [rbx].GCF_STATE.lexicon_used
    mov     r9, r12
    call    Xfer
bd_done:
    add     rsp, 20h
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Body ENDP

ENTER_R MACRO lbl
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 70h
    .ALLOCSTACK 70h
    .ENDPROLOG
    mov     rbx, rcx
    mov     rsi, rdx
    mov     eax, GCF_ERR_ARGS
    test    rbx, rbx
    jz      lbl
    test    rsi, rsi
    jz      lbl
    cmp     DWORD PTR [rbx].GCF_STATE.magic, GCF_MAGIC
    jne     lbl
ENDM

LEAVE_R MACRO lbl
lbl:

    add     rsp, 70h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
ENDM

; GCF_RamfSave(RCX = pState, RDX = pPathW) -> GCF_OK / err
GCF_RamfSave PROC FRAME
    ENTER_R rs_done
    mov     DWORD PTR [rsp + 40h], GCF_MAGIC
    mov     DWORD PTR [rsp + 44h], GCF_VERSION
    xor     ecx, ecx
rs_hdr:
    mov     eax, DWORD PTR [rbx + GCF_STATE.source_count + rcx*4]
    mov     DWORD PTR [rsp + 48h + rcx*4], eax
    inc     ecx
    cmp     ecx, 5
    jb      rs_hdr
    mov     eax, [rbx].GCF_STATE.lexicon_used
    mov     DWORD PTR [rsp + 5Ch], eax
    mov     rcx, rsi
    mov     edx, 40000000h
    xor     r8d, r8d
    xor     r9d, r9d
    mov     QWORD PTR [rsp + 20h], 2
    mov     QWORD PTR [rsp + 28h], 80h
    mov     QWORD PTR [rsp + 30h], 0
    call    CreateFileW
    mov     rdi, rax
    mov     eax, GCF_ERR_IO
    cmp     rdi, -1
    je      rs_done
    mov     rcx, rdi
    lea     rdx, [rsp + 40h]
    mov     r8d, 32
    lea     r9, DoWrite
    call    Xfer
    test    eax, eax
    jz      rs_close
    mov     rcx, rbx
    mov     rdx, rdi
    lea     r8, DoWrite
    call    Body
rs_close:
    mov     esi, eax
    mov     rcx, rdi
    call    CloseHandle
    xor     eax, eax
    test    esi, esi
    jnz     rs_done
    mov     eax, GCF_ERR_IO
    LEAVE_R rs_done
GCF_RamfSave ENDP

; GCF_RamfLoad(RCX = pState, RDX = pPathW) -> GCF_OK / err
GCF_RamfLoad PROC FRAME
    ENTER_R rl_done
    mov     rcx, rsi
    mov     edx, 80000000h
    mov     r8d, 1
    xor     r9d, r9d
    mov     QWORD PTR [rsp + 20h], 3
    mov     QWORD PTR [rsp + 28h], 80h
    mov     QWORD PTR [rsp + 30h], 0
    call    CreateFileW
    mov     rdi, rax
    mov     eax, GCF_ERR_IO
    cmp     rdi, -1
    je      rl_done
    mov     rcx, rdi
    lea     rdx, [rsp + 60h]
    call    GetFileSizeEx
    mov     esi, GCF_ERR_IO
    test    eax, eax
    jz      rl_close
    mov     esi, GCF_ERR_CORRUPT
    mov     rcx, rdi
    lea     rdx, [rsp + 40h]
    mov     r8d, 32
    lea     r9, DoRead
    call    Xfer
    test    eax, eax
    jz      rl_close
    cmp     DWORD PTR [rsp + 40h], GCF_MAGIC
    jne     rl_close
    cmp     DWORD PTR [rsp + 44h], GCF_VERSION
    jne     rl_close
    mov     r10d, DWORD PTR [rsp + 5Ch]
    cmp     r10d, GCF_CAP_LEXICON
    ja      rl_close
    add     r10, 32 + SIZEOF GCF_BUDGET_REC
    lea     r8, g_Tables
    xor     ecx, ecx
rl_chk:
    mov     eax, DWORD PTR [rsp + 48h + rcx*4]
    cmp     eax, DWORD PTR [r8 + 12]
    ja      rl_close
    mov     edx, DWORD PTR [r8 + 8]
    imul    rax, rdx
    add     r10, rax
    add     r8, 16
    inc     ecx
    cmp     ecx, 5
    jb      rl_chk
    cmp     r10, QWORD PTR [rsp + 60h]
    jne     rl_close
    xor     ecx, ecx
rl_set:
    mov     eax, DWORD PTR [rsp + 48h + rcx*4]
    mov     DWORD PTR [rbx + GCF_STATE.source_count + rcx*4], eax
    inc     ecx
    cmp     ecx, 5
    jb      rl_set
    mov     eax, DWORD PTR [rsp + 5Ch]
    mov     [rbx].GCF_STATE.lexicon_used, eax
    mov     rcx, rbx
    mov     rdx, rdi
    lea     r8, DoRead
    call    Body
    xor     esi, esi
    test    eax, eax
    jnz     rl_close
    mov     esi, GCF_ERR_IO
rl_close:
    mov     rcx, rdi
    call    CloseHandle
    mov     eax, esi
    LEAVE_R rl_done
GCF_RamfLoad ENDP

END
