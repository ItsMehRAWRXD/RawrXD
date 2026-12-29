; ==============================================================================
; genesis_intent.asm — Intent classification for Genesis queries
; Pure x64 MASM | Zero-CRT | No imports | Windows x64 ABI
;
; Classifies a wide-char input query into one of three intents:
;   INTENT_RETRIEVAL  (1) — knowledge-graph lookup via Genesis_Query
;   INTENT_CALCULATION (2) — numerical expression evaluation via learned skills
;   INTENT_SYNTHESIS   (3) — train a new program via gs_fit
;
; Output buffer (caller-owned, 16 bytes):
;   +00 DWORD intent          one of INTENT_*
;   +04 DWORD confidence      0..100 heuristic score
;   +08 QWORD reserved        for future use
; ==============================================================================

OPTION CASEMAP:NONE

PUBLIC IntentClassify

INTENT_UNKNOWN    EQU 0
INTENT_RETRIEVAL  EQU 1
INTENT_CALCULATION EQU 2
INTENT_SYNTHESIS  EQU 3

MAX_INPUT_LEN     EQU 256

.code

; ------------------------------------------------------------------------------
; Helper: eq_word(RCX=ptr, WORD value) -> RAX=1 if *RCX==value else 0
; ------------------------------------------------------------------------------

eq_word PROC FRAME
    .endprolog
    movzx   eax, WORD PTR [rcx]
    cmp     ax, dx
    sete    al
    movzx   eax, al
    ret
eq_word ENDP

; ------------------------------------------------------------------------------
; IntentClassify
; RCX = input NUL-terminated wide-char (UTF-16) query
; RDX = output buffer (>= 16 bytes)
; RAX = 1 classified, 0 unable to classify / invalid args
; ------------------------------------------------------------------------------

IntentClassify PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    sub     rsp, 80h
    .allocstack 80h
    .endprolog

    mov     rbx, rcx                 ; rbx = input cursor
    mov     rsi, rdx                 ; rsi = output buffer
    mov     rdi, rdx                 ; rdi = output cursor

    test    rbx, rbx
    jz      ic_fail
    test    rsi, rsi
    jz      ic_fail

    ; Zero output buffer (2 qwords).
    xor     rax, rax
    mov     rcx, rsi
    mov     edx, 2
    cld
    rep     stosq

    ; ------------------------------------------------------------------
    ; Phase 1: skip leading whitespace
    ; ------------------------------------------------------------------
ic_skip_ws:
    movzx   eax, WORD PTR [rbx]
    test    ax, ax
    jz      ic_fail                  ; empty input
    cmp     ax, ' '
    je      ic_ws_advance
    cmp     ax, 9
    je      ic_ws_advance
    cmp     ax, 10
    je      ic_ws_advance
    cmp     ax, 13
    je      ic_ws_advance
    jmp     ic_scan_word

ic_ws_advance:
    add     rbx, 2
    jmp     ic_skip_ws

; ------------------------------------------------------------------
; Phase 2: read first word (letters, digits, underscore)
; ------------------------------------------------------------------
ic_scan_word:
    lea     rdi, [rsp + 20h]         ; rdi = word buffer (stack, 64 bytes = 32 WORDs)
    xor     r12d, r12d               ; r12d = word length in WORDs

ic_word_loop:
    cmp     r12d, 30
    jae     ic_word_done             ; max word length
    movzx   eax, WORD PTR [rbx]
    test    ax, ax
    jz      ic_word_done
    cmp     ax, ' '
    je      ic_word_done
    cmp     ax, 9
    je      ic_word_done
    cmp     ax, 10
    je      ic_word_done
    cmp     ax, 13
    je      ic_word_done
    cmp     ax, '('
    je      ic_word_done
    cmp     ax, ')'
    je      ic_word_done
    cmp     ax, ','
    je      ic_word_done
    cmp     ax, ':'
    je      ic_word_done
    cmp     ax, ';'
    je      ic_word_done
    cmp     ax, '?'
    je      ic_word_done
    cmp     ax, '!'
    je      ic_word_done
    cmp     ax, '.'
    je      ic_word_done
    ; Accept ASCII letter, digit, or underscore
    mov     WORD PTR [rdi + r12*2], ax
    inc     r12d
    add     rbx, 2
    jmp     ic_word_loop

ic_word_done:
    cmp     r12d, 0
    je      ic_fail                  ; no word found
    mov     WORD PTR [rdi + r12*2], 0 ; NUL-terminate (WORD)

    ; ------------------------------------------------------------------
    ; Phase 3: keyword matching (wide-char, case-sensitive lowercase)
    ; ------------------------------------------------------------------
    ; Word buffer at [rsp+20h], length in r12d.

    ; Check synthesis keywords: "learn"(5), "fit"(3), "train"(5), "synthesize"(10)
    cmp     r12d, 5
    je      ic_try_learn
    cmp     r12d, 3
    je      ic_try_fit
    cmp     r12d, 5
    je      ic_try_train
    cmp     r12d, 10
    je      ic_try_synthesize
    jmp     ic_check_calc_kw

ic_try_learn:
    ; wcmp [rsp+20h], L(0x6C), e(0x65), a(0x61), r(0x72), n(0x6E)
    mov     rcx, rsp
    add     rcx, 20h
    mov     dx, 006Ch
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     rcx, rsp
    add     rcx, 22h
    mov     dx, 0065h
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     rcx, rsp
    add     rcx, 24h
    mov     dx, 0061h
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     rcx, rsp
    add     rcx, 26h
    mov     dx, 0072h
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     rcx, rsp
    add     rcx, 28h
    mov     dx, 006Eh
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     DWORD PTR [rsi], INTENT_SYNTHESIS
    mov     DWORD PTR [rsi + 4], 90
    jmp ic_done

ic_try_fit:
    mov     rcx, rsp
    add     rcx, 20h
    mov     dx, 0066h        ; f
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     rcx, rsp
    add     rcx, 22h
    mov     dx, 0069h        ; i
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     rcx, rsp
    add     rcx, 24h
    mov     dx, 0074h        ; t
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     DWORD PTR [rsi], INTENT_SYNTHESIS
    mov     DWORD PTR [rsi + 4], 95
    jmp ic_done

ic_try_train:
    mov     rcx, rsp
    add     rcx, 20h
    mov     dx, 0074h        ; t
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     rcx, rsp
    add     rcx, 22h
    mov     dx, 0072h        ; r
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     rcx, rsp
    add     rcx, 24h
    mov     dx, 0061h        ; a
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     rcx, rsp
    add     rcx, 26h
    mov     dx, 0069h        ; i
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     rcx, rsp
    add     rcx, 28h
    mov     dx, 006Eh        ; n
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     DWORD PTR [rsi], INTENT_SYNTHESIS
    mov     DWORD PTR [rsi + 4], 90
    jmp ic_done

ic_try_synthesize:
    mov     rcx, rsp
    add     rcx, 20h
    mov     dx, 0073h        ; s
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     rcx, rsp
    add     rcx, 22h
    mov     dx, 0079h        ; y
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     rcx, rsp
    add     rcx, 24h
    mov     dx, 006Eh        ; n
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     rcx, rsp
    add     rcx, 26h
    mov     dx, 0074h        ; t
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     rcx, rsp
    add     rcx, 28h
    mov     dx, 0065h        ; e
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     rcx, rsp
    add     rcx, 2Ah
    mov     dx, 0072h        ; r
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     rcx, rsp
    add     rcx, 2Ch
    mov     dx, 0069h        ; i
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     rcx, rsp
    add     rcx, 2Eh
    mov     dx, 007Ah        ; z
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     rcx, rsp
    add     rcx, 30h
    mov     dx, 0065h        ; e
    call    eq_word
    test    eax, eax
    jz      ic_check_calc_kw
    mov     DWORD PTR [rsi], INTENT_SYNTHESIS
    mov     DWORD PTR [rsi + 4], 85
    jmp ic_done

ic_check_calc_kw:
    ; Check calculation keywords: "calculate"(9), "compute"(7), "eval"(4)
    cmp     r12d, 9
    je      ic_try_calculate
    cmp     r12d, 7
    je      ic_try_compute
    cmp     r12d, 4
    je      ic_try_eval
    ; If first char is a digit or '(', it's a bare expression -> calculation
    movzx   eax, WORD PTR [rsp + 20h]
    cmp     al, '0'
    jb      ic_check_retrieval_kw
    cmp     al, '9'
    jbe     ic_mark_calc
    cmp     al, '('
    je      ic_mark_calc
    jmp     ic_check_retrieval_kw

ic_try_calculate:
    mov     rcx, rsp
    add     rcx, 20h
    mov     dx, 0063h        ; c
    call    eq_word
    test    eax, eax
    jz      ic_check_retrieval_kw
    mov     rcx, rsp
    add     rcx, 22h
    mov     dx, 0061h        ; a
    call    eq_word
    test    eax, eax
    jz      ic_check_retrieval_kw
    mov     rcx, rsp
    add     rcx, 24h
    mov     dx, 006Ch        ; l
    call    eq_word
    test    eax, eax
    jz      ic_check_retrieval_kw
    mov     rcx, rsp
    add     rcx, 26h
    mov     dx, 0063h        ; c
    call    eq_word
    test    eax, eax
    jz      ic_check_retrieval_kw
    mov     rcx, rsp
    add     rcx, 28h
    mov     dx, 0075h        ; u
    call    eq_word
    test    eax, eax
    jz      ic_check_retrieval_kw
    mov     rcx, rsp
    add     rcx, 2Ah
    mov     dx, 006Ch        ; l
    call    eq_word
    test    eax, eax
    jz      ic_check_retrieval_kw
    mov     rcx, rsp
    add     rcx, 2Ch
    mov     dx, 0061h        ; a
    call    eq_word
    test    eax, eax
    jz      ic_check_retrieval_kw
    mov     rcx, rsp
    add     rcx, 2Eh
    mov     dx, 0074h        ; t
    call    eq_word
    test    eax, eax
    jz      ic_check_retrieval_kw
    mov     rcx, rsp
    add     rcx, 30h
    mov     dx, 0065h        ; e
    call    eq_word
    test    eax, eax
    jz      ic_check_retrieval_kw
    jmp ic_mark_calc

ic_try_compute:
    mov     rcx, rsp
    add     rcx, 20h
    mov     dx, 0063h        ; c
    call    eq_word
    test    eax, eax
    jz      ic_check_retrieval_kw
    mov     rcx, rsp
    add     rcx, 22h
    mov     dx, 006Fh        ; o
    call    eq_word
    test    eax, eax
    jz      ic_check_retrieval_kw
    mov     rcx, rsp
    add     rcx, 24h
    mov     dx, 006Dh        ; m
    call    eq_word
    test    eax, eax
    jz      ic_check_retrieval_kw
    mov     rcx, rsp
    add     rcx, 26h
    mov     dx, 0070h        ; p
    call    eq_word
    test    eax, eax
    jz      ic_check_retrieval_kw
    mov     rcx, rsp
    add     rcx, 28h
    mov     dx, 0075h        ; u
    call    eq_word
    test    eax, eax
    jz      ic_check_retrieval_kw
    mov     rcx, rsp
    add     rcx, 2Ah
    mov     dx, 0074h        ; t
    call    eq_word
    test    eax, eax
    jz      ic_check_retrieval_kw
    mov     rcx, rsp
    add     rcx, 2Ch
    mov     dx, 0065h        ; e
    call    eq_word
    test    eax, eax
    jz      ic_check_retrieval_kw
    jmp ic_mark_calc

ic_try_eval:
    mov     rcx, rsp
    add     rcx, 20h
    mov     dx, 0065h        ; e
    call    eq_word
    test    eax, eax
    jz      ic_check_retrieval_kw
    mov     rcx, rsp
    add     rcx, 22h
    mov     dx, 0076h        ; v
    call    eq_word
    test    eax, eax
    jz      ic_check_retrieval_kw
    mov     rcx, rsp
    add     rcx, 24h
    mov     dx, 0061h        ; a
    call    eq_word
    test    eax, eax
    jz      ic_check_retrieval_kw
    mov     rcx, rsp
    add     rcx, 26h
    mov     dx, 006Ch        ; l
    call    eq_word
    test    eax, eax
    jz      ic_check_retrieval_kw
    jmp ic_mark_calc

ic_mark_calc:
    mov     DWORD PTR [rsi], INTENT_CALCULATION
    mov     DWORD PTR [rsi + 4], 80
    jmp ic_done

ic_check_retrieval_kw:
    ; Check retrieval keywords: "what"(4), "is"(2), "retrieve"(8), "query"(5), "find"(4)
    cmp     r12d, 4
    je      ic_try_what
    cmp     r12d, 2
    je      ic_try_is
    cmp     r12d, 8
    je      ic_try_retrieve
    cmp     r12d, 5
    je      ic_try_query
    cmp     r12d, 4
    je      ic_try_find
    jmp ic_unknown

ic_try_what:
    mov     rcx, rsp
    add     rcx, 20h
    mov     dx, 0077h        ; w
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    mov     rcx, rsp
    add     rcx, 22h
    mov     dx, 0068h        ; h
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    mov     rcx, rsp
    add     rcx, 24h
    mov     dx, 0061h        ; a
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    mov     rcx, rsp
    add     rcx, 26h
    mov     dx, 0074h        ; t
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    jmp ic_mark_retrieval

ic_try_is:
    mov     rcx, rsp
    add     rcx, 20h
    mov     dx, 0069h        ; i
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    mov     rcx, rsp
    add     rcx, 22h
    mov     dx, 0073h        ; s
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    jmp ic_mark_retrieval

ic_try_retrieve:
    mov     rcx, rsp
    add     rcx, 20h
    mov     dx, 0072h        ; r
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    mov     rcx, rsp
    add     rcx, 22h
    mov     dx, 0065h        ; e
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    mov     rcx, rsp
    add     rcx, 24h
    mov     dx, 0074h        ; t
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    mov     rcx, rsp
    add     rcx, 26h
    mov     dx, 0072h        ; r
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    mov     rcx, rsp
    add     rcx, 28h
    mov     dx, 0069h        ; i
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    mov     rcx, rsp
    add     rcx, 2Ah
    mov     dx, 0076h        ; v
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    mov     rcx, rsp
    add     rcx, 2Ch
    mov     dx, 0065h        ; e
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    jmp ic_mark_retrieval

ic_try_query:
    mov     rcx, rsp
    add     rcx, 20h
    mov     dx, 0071h        ; q
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    mov     rcx, rsp
    add     rcx, 22h
    mov     dx, 0075h        ; u
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    mov     rcx, rsp
    add     rcx, 24h
    mov     dx, 0065h        ; e
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    mov     rcx, rsp
    add     rcx, 26h
    mov     dx, 0072h        ; r
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    mov     rcx, rsp
    add     rcx, 28h
    mov     dx, 0079h        ; y
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    jmp ic_mark_retrieval

ic_try_find:
    mov     rcx, rsp
    add     rcx, 20h
    mov     dx, 0066h        ; f
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    mov     rcx, rsp
    add     rcx, 22h
    mov     dx, 0069h        ; i
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    mov     rcx, rsp
    add     rcx, 24h
    mov     dx, 006Eh        ; n
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    mov     rcx, rsp
    add     rcx, 26h
    mov     dx, 0064h        ; d
    call    eq_word
    test    eax, eax
    jz      ic_unknown
    jmp ic_mark_retrieval

ic_mark_retrieval:
    mov     DWORD PTR [rsi], INTENT_RETRIEVAL
    mov     DWORD PTR [rsi + 4], 70
    jmp ic_done

ic_unknown:
    mov     DWORD PTR [rsi], INTENT_UNKNOWN
    mov     DWORD PTR [rsi + 4], 0
    jmp ic_done

ic_done:
    mov     eax, 1
    jmp ic_exit

ic_fail:
    xor     eax, eax

ic_exit:
    add     rsp, 80h
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
IntentClassify ENDP

END
