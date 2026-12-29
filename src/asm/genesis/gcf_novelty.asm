; ==============================================================================
; gcf_novelty.asm — GCF Semantic Novelty Detection & Concept Extraction (DS002, DS003)
; Pure x64 MASM | Zero-CRT | Kernel32 Only
; Integrates with: genesis_g19.inc, genesis_gcf.inc, genesis_core.asm
; ==============================================================================

INCLUDE genesis_gcf.inc

OPTION CASEMAP:NONE

PUBLIC GCF_NoveltyScore
PUBLIC GCF_IsNovel
PUBLIC GCF_ExtractConcepts
PUBLIC GCF_Deduplicate

EXTERNDEF GenesisDictIntern:PROC
EXTERNDEF GenesisDictLookup:PROC
EXTERNDEF GenesisEdgeAdd:PROC
EXTERNDEF PrintA:PROC

.CONST
GCF_NOVELTY_THRESHOLD   EQU 4000h   ; 0.25 in Q16 — above this is "novel"
GCF_REDUNDANCY_THRESHOLD EQU 0C000h   ; 0.75 in Q16 — above this is "redundant"

szNoveltyOk   BYTE "[GCF] Novelty evaluated",13,10,0
szNovelNew    BYTE "[GCF] Novel concept detected",13,10,0
szNovelKnown  BYTE "[GCF] Concept already known",13,10,0
szNewline     BYTE 13,10,0

.CODE

; ------------------------------------------------------------------------------
; GCF_NoveltyScore(RCX = pState, RDX = concept_id) -> RAX = novelty_q16 / err
; Returns novelty score in Q16.16 fixed-point: 0 = fully known, CONF_FULL = novel
; ==============================================================================
GCF_NoveltyScore PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    sub     rsp, 32
    .ALLOCSTACK 32
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args

    cmp     edx, GCF_CAP_SOURCES
    jae     @@fail_args

    ; Check if concept exists in novelty table
    mov     rsi, QWORD PTR [rbx + 18h] ; pNoveltyTable
    test    rsi, rsi
    jz      @@nov_not_tracked

    ; Linear scan for concept_id (small table, acceptable)
    xor     rax, rax
@@nov_scan:
    mov     ecx, DWORD PTR [rbx + 44h] ; novelty_count
    cmp     rax, rcx
    jae     @@nov_not_tracked

    ; Compute slot offset: rax * 24
    mov     r8, rax
    imul    r8, 24                     ; r8 = rax * sizeof(GCF_NOVELTY_REC)
    cmp     DWORD PTR [rsi + r8], edx ; concept_id match
    je      @@nov_found

    inc     rax
    jmp     @@nov_scan

@@nov_not_tracked:
    ; Concept not in novelty table — assume fully novel (max novelty)
    mov     eax, CONF_FULL
    jmp     @@nov_done

@@nov_found:
    mov     eax, DWORD PTR [rsi + r8 + 4] ; novelty_q16 (r8 still holds offset)
    jmp     @@nov_done

@@fail_args:
    mov     eax, GCF_ERR_ARGS
    jmp     @@nov_done

@@nov_done:
    add     rsp, 32
    pop     rsi
    pop     rbx
    ret
GCF_NoveltyScore ENDP

; ------------------------------------------------------------------------------
; GCF_IsNovel(RCX = pState, RDX = concept_id) -> RAX = 1 (novel) / 0 (known) / err
; ==============================================================================
GCF_IsNovel PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 40
    .ALLOCSTACK 40
    .ENDPROLOG

    mov     rbx, rcx

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args2

    call    GCF_NoveltyScore
    test    eax, eax
    js      @@done3    ; error propagated

    cmp     eax, GCF_NOVELTY_THRESHOLD
    jb      @@not_novel
    mov     eax, 1
    jmp     @@done3

@@not_novel:
    xor     eax, eax
    jmp     @@done3

@@fail_args2:
    mov     eax, GCF_ERR_ARGS
@@done3:
    add     rsp, 40
    pop     rbx
    ret
GCF_IsNovel ENDP

; ------------------------------------------------------------------------------
; GCF_ExtractConcepts(RCX = pState, RDX = text, R8D = textLen) -> RAX = count / err
; Tokenizes text and interns each unique concept via GenesisDictIntern
; ==============================================================================
GCF_ExtractConcepts PROC FRAME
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
    sub     rsp, 40
    .ALLOCSTACK 40
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState
    mov     rsi, rdx                 ; rsi = pText
    mov     r12d, r8d                ; r12d = textLen

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args3

    test    rsi, rsi
    jz      @@fail_args3
    test    r12d, r12d
    jz      @@fail_args3

    ; Get pCtx for GenesisDictIntern
    mov     rcx, QWORD PTR [rbx + 8] ; pCtx
    test    rcx, rcx
    jz      @@fail_no_ctx

    xor     r13, r13                 ; r13 = concept count
    xor     rax, rax                 ; rax = cursor

@@tok_scan:
    cmp     rax, r12
    jae     @@tok_done

    ; Skip whitespace
    movzx   eax, BYTE PTR [rsi + rax]
    cmp     al, ' '
    je      @@tok_skip
    cmp     al, 9
    je      @@tok_skip
    cmp     al, 10
    je      @@tok_skip
    cmp     al, 13
    je      @@tok_skip
    jmp     @@tok_start

@@tok_skip:
    inc     rax
    jmp     @@tok_scan

@@tok_start:
    mov     rdi, rax                 ; rdi = token start
@@tok_scan_end:
    cmp     rax, r12
    jae     @@tok_commit
    mov     r9, rax                  ; save cursor position before loading byte
    movzx   eax, BYTE PTR [rsi + rax]
    cmp     al, ' '
    je      @@tok_commit
    cmp     al, 9
    je      @@tok_commit
    cmp     al, 10
    je      @@tok_commit
    cmp     al, 13
    je      @@tok_commit
    inc     rax
    jmp     @@tok_scan_end

@@tok_commit:
    cmp     rax, rdi
    je      @@tok_skip               ; zero-length token

    ; Intern token via GenesisDictIntern
    mov     rcx, QWORD PTR [rbx + 8] ; pCtx
    mov     rdx, rsi                 ; pText
    lea     rdx, [rsi + rdi]         ; token start pointer
    mov     r8d, r9d                 ; token length = cursor - start
    sub     r8d, edi
    call    GenesisDictIntern
    test    eax, eax
    jns     @@tok_interned
    jmp @@tok_skip

@@tok_interned:
    inc     r13                      ; increment concept count
    jmp @@tok_skip

@@tok_done:
    mov     eax, r13d                ; return concept count
    jmp     @@done4

@@fail_args3:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done4

@@fail_no_ctx:
    mov     eax, GCF_ERR_NOT_READY
    jmp     @@done4

@@done4:
    add     rsp, 40
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GCF_ExtractConcepts ENDP

; ------------------------------------------------------------------------------
; GCF_Deduplicate(RCX = pState, RDX = concept_id) -> RAX = 1 (is duplicate) / 0 (unique) / err
; ==============================================================================
GCF_Deduplicate PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 40
    .ALLOCSTACK 40
    .ENDPROLOG

    mov     rbx, rcx

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args4

    ; Check novelty table for this concept
    mov     rsi, QWORD PTR [rbx + 18h] ; pNoveltyTable
    test    rsi, rsi
    jz      @@dedup_not_dup

    xor     rax, rax
@@dedup_scan:
    mov     ecx, DWORD PTR [rbx + 44h] ; novelty_count
    cmp     rax, rcx
    jae     @@dedup_not_dup

    ; Compute slot offset: rax * 24
    mov     r8, rax
    imul    r8, 24                     ; r8 = rax * sizeof(GCF_NOVELTY_REC)
    cmp     DWORD PTR [rsi + r8], edx ; concept_id match
    je      @@dedup_is_dup

    inc     rax
    jmp     @@dedup_scan

@@dedup_is_dup:
    mov     eax, 1
    jmp     @@done5

@@dedup_not_dup:
    xor     eax, eax
    jmp     @@done5

@@fail_args4:
    mov     eax, GCF_ERR_ARGS
@@done5:
    add     rsp, 40
    pop     rbx
    ret
GCF_Deduplicate ENDP

END
