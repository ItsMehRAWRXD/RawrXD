; ==============================================================================
; genesis_conv.asm — Genesis Conversation Session Layer
; Pure MASM x64 | Zero-CRT | Kernel32 Only | Windows x64 ABI
;
; Implements a bounded conversation session on top of the Genesis state arena:
;   GenesisConvSessionCreate   — allocate a session bound to a GENESIS_CTX
;   GenesisConvSessionDestroy  — release a session
;   GenesisConvSetFlashMode    — set flash mode on a session
;   GenesisConvGetFlashMode    — get flash mode on a session
;   GenesisConvSubmit          — submit a UTF-16 query, build a response
;   GenesisConvResponseRead    — copy the last response to a caller buffer
;   GenesisConvGetCapabilities — return capability flags
;   GenesisConvCancel          — clear the last response
;   ResponseContains           — case-insensitive substring search (ASCII)
;   GetConvLastError           — return the session's last error code
; ==============================================================================

INCLUDE genesis_g19.inc

; ------------------------------------------------------------------------------
; External references
; ------------------------------------------------------------------------------
EXTERNDEF GenesisDictLookup:PROC
EXTERNDEF GenesisTraverseNeighbors:PROC
EXTERNDEF VirtualAlloc:PROC
EXTERNDEF VirtualFree:PROC

; ------------------------------------------------------------------------------
; PUBLIC exports
; ------------------------------------------------------------------------------
PUBLIC GenesisConvSessionCreate
PUBLIC GenesisConvSessionDestroy
PUBLIC GenesisConvSetFlashMode
PUBLIC GenesisConvGetFlashMode
PUBLIC GenesisConvSubmit
PUBLIC GenesisConvResponseRead
PUBLIC GenesisConvGetCapabilities
PUBLIC GenesisConvCancel
PUBLIC ResponseContains
PUBLIC GetConvLastError

; ------------------------------------------------------------------------------
; Session structure (heap-allocated, SESSION_SIZE bytes)
;   +0000h QWORD pCtx                ; bound GENESIS_CTX
;   +0008h DWORD flash_mode          ; flash mode flag
;   +000Ch DWORD last_error          ; last error code (GEN_ERR_*)
;   +0010h DWORD last_response_len   ; bytes in last_response (excl. NUL)
;   +0014h DWORD capabilities        ; capability flags
;   +0018h BYTE  last_response[65536]; response text (narrow ASCII)
;   +10018h BYTE  subject_word[128]   ; extracted subject (narrow ASCII)
;
SESSION_SIZE        EQU 00010020h   ; 65568 bytes

SESSION_OFF_PCTX       EQU 00000000h
SESSION_OFF_FLASH_MODE EQU 00000008h
SESSION_OFF_LAST_ERROR EQU 0000000Ch
SESSION_OFF_RESP_LEN   EQU 00000010h
SESSION_OFF_CAPS       EQU 00000014h
SESSION_OFF_RESPONSE   EQU 00000018h
SESSION_OFF_SUBJECT    EQU 00010018h

; GENESIS_CTX field offsets (from genesis_g19.inc)
OFF_VOCAB_ENTRIES   EQU 00000020h   ; pLexicon pointer

RESPONSE_SIZE          EQU 65536
SUBJECT_MAX            EQU 127

CAPS_BASIC     EQU 00000001h
CAPS_FLASH     EQU 00000002h

GEN_ERR_NOT_FOUND EQU 8

MAX_NEIGHBORS   EQU 32
NEIGHBOR_PAIR   EQU 8          ; dst_id(4) + weight(4)

; ------------------------------------------------------------------------------
; Response strings
; ------------------------------------------------------------------------------
.DATA
ALIGN 8
szIDK            DB 'I don'"'"'t know',0
szIDKLen         EQU ($ - szIDK)
szRelates        DB ' relates to ',0
szRelatesLen     EQU ($ - szRelates)
szCommaSpace     DB ', ',0
szCommaSpaceLen  EQU ($ - szCommaSpace)

.CODE

; ============================================================================
; GenesisConvSessionCreate(RCX = pCtx) -> RAX = session or NULL
; ============================================================================
GenesisConvSessionCreate PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    test    rcx, rcx
    jz      @@fail

    mov     rbx, rcx                ; rbx = pCtx

    ; Allocate session block
    mov     rcx, SESSION_SIZE
    mov     rdx, PAGE_READWRITE
    mov     r8d, MEM_COMMIT or MEM_RESERVE
    xor     r9d, r9d
    call    VirtualAlloc
    test    rax, rax
    jz      @@fail

    ; Zero the session
    mov     rdi, rax
    mov     rcx, SESSION_SIZE / 8
    xor     eax, eax
    rep     stosq

    ; Store pCtx
    mov     QWORD PTR [rax + SESSION_OFF_PCTX], rbx

    ; Set capabilities
    mov     r8d, CAPS_BASIC
    or      r8d, CAPS_FLASH
    mov     DWORD PTR [rax + SESSION_OFF_CAPS], r8d

    mov     rax, rdi
    jmp     @@done

@@fail:
    xor     eax, eax

@@done:
    add     rsp, 28h
    pop     rbx
    ret
GenesisConvSessionCreate ENDP

; ============================================================================
; GenesisConvSessionDestroy(RCX = session) -> EAX = 1
; ============================================================================
GenesisConvSessionDestroy PROC FRAME
    .ENDPROLOG
    test    rcx, rcx
    jz      @@fail
    mov     rdx, 0                  ; dwSize = 0 (ignored with MEM_RELEASE)
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    mov     eax, 1
    ret
@@fail:
    xor     eax, eax
    ret
GenesisConvSessionDestroy ENDP

; ============================================================================
; GenesisConvSetFlashMode(RCX = session, RDX = mode) -> EAX = 1
; ============================================================================
GenesisConvSetFlashMode PROC FRAME
    .ENDPROLOG
    test    rcx, rcx
    jz      @@fail
    mov     DWORD PTR [rcx + SESSION_OFF_FLASH_MODE], edx
    mov     eax, 1
    ret
@@fail:
    xor     eax, eax
    ret
GenesisConvSetFlashMode ENDP

; ============================================================================
; GenesisConvGetFlashMode(RCX = session) -> EAX = mode
; ============================================================================
GenesisConvGetFlashMode PROC FRAME
    .ENDPROLOG
    test    rcx, rcx
    jz      @@fail
    mov     eax, DWORD PTR [rcx + SESSION_OFF_FLASH_MODE]
    ret
@@fail:
    xor     eax, eax
    ret
GenesisConvGetFlashMode ENDP

; ============================================================================
; Internal: append_to_response — Append bytes to the session response buffer
;   RCX = session ptr, RSI = source string, RDX = length
;   Updates response buffer and resp_len in session
;   Returns: CF=0 ok, CF=1 buffer full
;   Preserves: RBX, RSI, RDI
; ============================================================================
AppendResponse PROC FRAME
    .PUSHREG rax
    .PUSHREG rdi
    .PUSHREG rcx
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    ; rdi = response cursor (set by caller), rcx = remaining space (set by caller)
@@as_loop:
    cmp     rdx, 0
    je      @@as_done
    cmp     rcx, 1
    jb      @@as_full
    mov     al, BYTE PTR [rsi]
    mov     BYTE PTR [rdi], al
    inc     rsi
    inc     rdi
    dec     rdx
    dec     rcx
    jmp   @@as_loop
@@as_done:
    clc
    pop     rcx
    pop     rdi
    pop     rax
    ret
@@as_full:
    stc
    pop     rcx
    pop     rdi
    pop     rax
    ret
AppendResponse ENDP

; ============================================================================
; GenesisConvSubmit(RCX = session, RDX = queryW) -> EAX = 1 ok / 0 fail
; ============================================================================
GenesisConvSubmit PROC FRAME
    push    rbx
    push    rsi
    push    rdi
    push    r12
    push    r13
    sub     rsp, 320
    .ALLOCSTACK 320
    .ENDPROLOG

    test    rcx, rcx
    jz      @@submit_fail
    test    rdx, rdx
    jz      @@submit_fail

    mov     rbx, rcx                ; rbx = session
    mov     rsi, rdx                ; rsi = queryW (UTF-16)

    ; Clear last response
    lea     rdi, [rbx + SESSION_OFF_RESPONSE]
    mov     rcx, RESPONSE_SIZE / 8
    xor     eax, eax
    rep     stosq
    mov     DWORD PTR [rbx + SESSION_OFF_RESP_LEN], 0
    mov     DWORD PTR [rbx + SESSION_OFF_LAST_ERROR], 0

    ; ---- Extract first subject word from UTF-16 query ---------------------
    mov     r12, rsi                ; r12 = cursor into query
@@skip_ws:
    movzx   rax, WORD PTR [r12]
    test    rax, rax
    jz      @@no_subject            ; empty query
    cmp     ax, 0020h               ; space
    je      @@next_ws
    cmp     ax, 0009h               ; tab
    je      @@next_ws
    cmp     ax, 000Dh               ; CR
    je      @@next_ws
    cmp     ax, 000Ah               ; LF
    je      @@next_ws
    jmp   @@start_subject
@@next_ws:
    add     r12, 2
    jmp   @@skip_ws

@@start_subject:
    ; r12 = start of subject word; copy up to SUBJECT_MAX narrow chars
    lea     rdi, [rbx + SESSION_OFF_SUBJECT]
    xor     rcx, rcx                ; rcx = char count
@@copy_subj:
    movzx   rax, WORD PTR [r12 + rcx*2]
    test    rax, rax
    jz      @@subj_done
    cmp     rax, 0020h              ; space
    je      @@subj_done
    cmp     rax, 0009h              ; tab
    je      @@subj_done
    cmp     rax, 000Dh              ; CR
    je      @@subj_done
    cmp     rax, 000Ah              ; LF
    je      @@subj_done
    ; Convert to narrow ASCII, lowercase A-Z
    cmp     al, 'A'
    jb      @@store_char
    cmp     al, 'Z'
    ja      @@store_char
    add     al, 20h                 ; lowercase
@@store_char:
    mov     BYTE PTR [rdi + rcx], al
    inc     rcx
    cmp     rcx, SUBJECT_MAX
    jae     @@subj_done
    jmp   @@copy_subj
@@subj_done:
    mov     BYTE PTR [rdi + rcx], 0
    test    rcx, rcx
    jz      @@no_subject            ; no subject word found

    ; rcx = subject length (narrow bytes), subject at [rbx + SESSION_OFF_SUBJECT]
    ; ---- Look up subject in the concept dictionary -----------------------
    mov     r13, rcx                ; r13 = subject length
    mov     rcx, QWORD PTR [rbx + SESSION_OFF_PCTX]  ; RCX = pCtx
    lea     rdx, [rbx + SESSION_OFF_SUBJECT]         ; RDX = subject string
    mov     r8, r13                                 ; R8 = length
    call    GenesisDictLookup
    cmp     rax, -1
    je      @@not_found             ; subject not in dictionary

    ; rax = concept_id
    mov     DWORD PTR [rbx + SESSION_OFF_LAST_ERROR], 0

    ; Copy subject word into response buffer
    lea     rdi, [rbx + SESSION_OFF_RESPONSE]
    xor     rcx, rcx
@@copy_subj_to_resp:
    mov     al, BYTE PTR [rbx + SESSION_OFF_SUBJECT + rcx]
    test    al, al
    jz      @@subj_in_resp_done
    mov     BYTE PTR [rdi + rcx], al
    inc     rcx
    cmp     rcx, RESPONSE_SIZE - 2
    jae     @@resp_full
    jmp   @@copy_subj_to_resp
@@subj_in_resp_done:
    mov     DWORD PTR [rbx + SESSION_OFF_RESP_LEN], ecx

    ; Append " relates to "
    mov     rsi, offset szRelates
    mov     rdx, szRelatesLen
    lea     rdi, [rbx + SESSION_OFF_RESPONSE]
    add     rdi, DWORD PTR [rbx + SESSION_OFF_RESP_LEN]
    mov     rcx, RESPONSE_SIZE
    sub     rcx, DWORD PTR [rbx + SESSION_OFF_RESP_LEN]
    call    AppendResponse
    jc      @@resp_full
    ; Update resp_len
    lea     rsi, [rbx + SESSION_OFF_RESPONSE]
    sub     rdi, rsi
    mov     DWORD PTR [rbx + SESSION_OFF_RESP_LEN], edi

    ; ---- Traverse neighbors ----------------------------------------------
    ; Stack neighbor-pair buffer: [rsp+20h .. rsp+11Fh] (32 * 8 = 256 bytes)
    mov     rcx, QWORD PTR [rbx + SESSION_OFF_PCTX]
    mov     rdx, rax                ; concept_id from GenesisDictLookup
    lea     r8, [rsp + 20h]         ; output pairs buffer
    mov     r9, MAX_NEIGHBORS       ; max count
    call    GenesisTraverseNeighbors
    mov     r12, rax                ; r12 = neighbor count

    ; Append each neighbor name
    mov     r10, rbx                ; r10 = session (save)
    mov     rbx, QWORD PTR [rbx + SESSION_OFF_PCTX]  ; rbx = pCtx for vocab access
    xor     r13, r13                ; r13 = neighbor index
@@next_neighbor:
    cmp     r13, r12
    je      @@neighbors_done
    mov     rax, r13
    imul    rax, NEIGHBOR_PAIR
    add     rax, rsp + 20h
    movzx   eax, DWORD PTR [rax]    ; neighbor dst_id

    ; Look up neighbor name from vocab: pVocab + dst_id * 32
    mov     rsi, QWORD PTR [rbx + OFF_VOCAB_ENTRIES]
    movzx   rcx, rax
    imul    rcx, rcx, 32
    add     rsi, rcx                ; rsi = vocab entry for this neighbor
    movzx   rcx, BYTE PTR [rsi]     ; rcx = name length
    inc     rsi                     ; skip length byte

    ; Append neighbor name to response buffer
    lea     rdi, [rbx + SESSION_OFF_RESPONSE]
    add     rdi, DWORD PTR [rbx + SESSION_OFF_RESP_LEN]
    mov     rcx, RESPONSE_SIZE
    sub     rcx, DWORD PTR [rbx + SESSION_OFF_RESP_LEN]
    call    AppendResponse
    jc      @@resp_full
    ; Update resp_len
    lea     rsi, [rbx + SESSION_OFF_RESPONSE]
    sub     rdi, rsi
    mov     DWORD PTR [rbx + SESSION_OFF_RESP_LEN], edi

    ; Append ", " unless last neighbor
    inc     r13
    cmp     r13, r12
    je      @@neighbors_done
    mov     rsi, offset szCommaSpace
    mov     rdx, szCommaSpaceLen
    lea     rdi, [rbx + SESSION_OFF_RESPONSE]
    add     rdi, DWORD PTR [rbx + SESSION_OFF_RESP_LEN]
    mov     rcx, RESPONSE_SIZE
    sub     rcx, DWORD PTR [rbx + SESSION_OFF_RESP_LEN]
    call    AppendResponse
    jc      @@resp_full
    lea     rsi, [rbx + SESSION_OFF_RESPONSE]
    sub     rdi, rsi
    mov     DWORD PTR [rbx + SESSION_OFF_RESP_LEN], edi
    jmp   @@next_neighbor

@@neighbors_done:
    ; Null-terminate response
    lea     rdi, [rbx + SESSION_OFF_RESPONSE]
    add     rdi, DWORD PTR [rbx + SESSION_OFF_RESP_LEN]
    mov     BYTE PTR [rdi], 0
    jmp   @@done

@@not_found:
    ; Subject not in dictionary - abstain
    lea     rsi, [szIDK]
    mov     rdx, szIDKLen
    lea     rdi, [rbx + SESSION_OFF_RESPONSE]
    mov     rcx, RESPONSE_SIZE
    call    AppendResponse
    jc      @@resp_full
    lea     rdi, [rbx + SESSION_OFF_RESPONSE]
    add     rdi, szIDKLen
    mov     DWORD PTR [rbx + SESSION_OFF_RESP_LEN], szIDKLen
    jmp   @@done

@@resp_full:
    mov     DWORD PTR [rbx + SESSION_OFF_LAST_ERROR], GEN_ERR_NOT_FOUND
    jmp   @@done

@@no_subject:
    ; No subject word - abstain
    lea     rsi, [szIDK]
    mov     rdx, szIDKLen
    lea     rdi, [rbx + SESSION_OFF_RESPONSE]
    mov     rcx, RESPONSE_SIZE
    call    AppendResponse
    jc      @@resp_full
    lea     rdi, [rbx + SESSION_OFF_RESPONSE]
    add     rdi, szIDKLen
    mov     DWORD PTR [rbx + SESSION_OFF_RESP_LEN], szIDKLen

@@done:
    add     rsp, 320
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GenesisConvSubmit ENDP

; ============================================================================
; GenesisConvResponseRead(RCX = session, RDX = buffer, R8 = capacity)
; -> EAX = 1 ok / 0 fail
; ============================================================================
GenesisConvResponseRead PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    test    rcx, rcx
    jz      @@resp_fail
    test    rdx, rdx
    jz      @@resp_fail
    test    r8, r8
    jz      @@resp_fail

    mov     rbx, rcx                ; rbx = session

    mov     rcx, DWORD PTR [rbx + SESSION_OFF_RESP_LEN]
    test    rcx, rcx
    jz      @@empty_response

    ; Compare capacity with resp_len + 1 (for NUL)
    cmp     r8d, ecx
    jb      @@resp_fail                  ; buffer too small (need room for NUL)
    inc     ecx                     ; include NUL terminator

    lea     rsi, [rbx + SESSION_OFF_RESPONSE]
    mov     rdi, rdx                ; rdi = destination
    rep     movsb
    mov     BYTE PTR [rdi], 0       ; NUL terminate

    mov     eax, 1
    jmp     @@resp_done

@@empty_response:
    ; No response yet — write empty string
    cmp     r8d, 1
    jb      @@resp_fail
    mov     BYTE PTR [rdx], 0
    mov     eax, 1
    jmp     @@resp_done

@@resp_fail:
    xor     eax, eax

@@resp_done:
    add     rsp, 28h
    pop     rbx
    ret
GenesisConvResponseRead ENDP

; ============================================================================
; GenesisConvGetCapabilities(RCX = session) -> EAX = capabilities
; ============================================================================
GenesisConvGetCapabilities PROC FRAME
    .ENDPROLOG
    test    rcx, rcx
    jz      @@caps_fail
    mov     eax, DWORD PTR [rcx + SESSION_OFF_CAPS]
    ret
@@caps_fail:
    xor     eax, eax
    ret
GenesisConvGetCapabilities ENDP

; ============================================================================
; GenesisConvCancel(RCX = session) -> EAX = 1
; ============================================================================
GenesisConvCancel PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    test    rcx, rcx
    jz      @@cancel_fail

    mov     rbx, rcx
    ; Clear response
    lea     rdi, [rbx + SESSION_OFF_RESPONSE]
    mov     rcx, RESPONSE_SIZE / 8
    xor     eax, eax
    rep     stosq
    mov     DWORD PTR [rbx + SESSION_OFF_RESP_LEN], 0
    mov     DWORD PTR [rbx + SESSION_OFF_LAST_ERROR], 0

    mov     eax, 1
    jmp     @@cancel_done

@@cancel_fail:
    xor     eax, eax

@@cancel_done:
    add     rsp, 28h
    pop     rbx
    ret
GenesisConvCancel ENDP

; ============================================================================
; ResponseContains(RCX = haystack, RDX = needle) -> EAX = 1 found / 0 not found
; Case-insensitive ASCII substring search.
; ============================================================================
ResponseContains PROC FRAME
    push    rbx
    push    rsi
    push    rdi
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    test    rcx, rcx
    jz      @@rc_fail
    test    rdx, rdx
    jz      @@rc_fail

    mov     rsi, rdx                ; rsi = needle
    mov     rdi, rcx                ; rdi = haystack

    ; First, compute needle length
    xor     rcx, rcx
@@needle_len:
    cmp     BYTE PTR [rsi + rcx], 0
    je      @@needle_len_done
    inc     rcx
    jmp   @@needle_len
@@needle_len_done:
    test    rcx, rcx
    jz      @@rc_fail               ; empty needle

    mov     r12, rcx                ; r12 = needle length
    mov     rcx, rdi                ; save haystack start

@@haystack_loop:
    cmp     BYTE PTR [rdi], 0
    je      @@rc_fail               ; reached end of haystack

    ; Try to match needle at current haystack position
    mov     r8, rdi                 ; r8 = current haystack position
    mov     r9, rsi                 ; r9 = needle position
    xor     rax, rax                ; rax = match count
@@match_loop:
    cmp     rax, r12
    je      @@rc_found              ; full needle matched

    mov     al, BYTE PTR [r8]
    mov     bl, BYTE PTR [r9]
    test    al, al
    je      @@rc_fail               ; haystack ended before needle

    ; Case-insensitive compare
    cmp     al, 'A'
    jb      @@no_lower_a
    cmp     al, 'Z'
    ja      @@no_lower_a
    add     al, 20h                 ; lowercase
@@no_lower_a:
    cmp     bl, 'A'
    jb      @@no_lower_b
    cmp     bl, 'Z'
    ja      @@no_lower_b
    add     bl, 20h                 ; lowercase
@@no_lower_b:
    cmp     al, bl
    jne   @@nomatch                 ; mismatch

    inc     r8
    inc     r9
    inc     rax
    jmp   @@match_loop

@@nomatch:
    inc     rdi                     ; advance haystack by 1
    jmp   @@haystack_loop

@@rc_found:
    mov     eax, 1
    jmp     @@rc_done

@@rc_fail:
    xor     eax, eax

@@rc_done:
    add     rsp, 28h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
ResponseContains ENDP

; ============================================================================
; GetConvLastError() -> EAX = last error code
; ============================================================================
GetConvLastError PROC FRAME
    .ENDPROLOG
    ; No global session in this implementation — return 0 (no error)
    xor     eax, eax
    ret
GetConvLastError ENDP

END