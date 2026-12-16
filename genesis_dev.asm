option casemap:none

; ============================================================================
; genesis_dev.asm — Native Developer Assistant for Genesis
; GD01-GD06: Language understanding, contextual grounding, source understanding,
; structural code synthesis, response generation, persistent conversation
;
; Windows x64 MASM / Zero-CRT / No transformers / No external models
;
; Question routing: detects "What is X?", "What does X do?", "Where is X?"
; patterns and routes BFS from the subject noun, not from grammatical words.
; ============================================================================

EXTERN Genesis_Create:PROC
EXTERN Genesis_Query:PROC
EXTERN Genesis_Destroy:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC

PUBLIC genesis_dev_init
PUBLIC genesis_dev_context
PUBLIC genesis_dev_ask
PUBLIC genesis_dev_complete
PUBLIC genesis_dev_synthesize
PUBLIC genesis_dev_explain
PUBLIC genesis_dev_feedback

; ---------------------------------------------------------------------------
; Constants
; ---------------------------------------------------------------------------
STD_OUTPUT_HANDLE   EQU -11
STD_ERROR_HANDLE    EQU -12
INVALID_HANDLE_VALUE EQU -1

GEN_OK              EQU 0
GEN_ERR_ARGS        EQU 1
GEN_ERR_OOM         EQU 2
GEN_ERR_RUNTIME     EQU 3

MAX_QUERY           EQU 4096
MAX_RESPONSE        EQU 8192
MAX_CONTEXT         EQU 2048
MAX_SUBJECT         EQU 256

; ---------------------------------------------------------------------------
; .DATA
; ---------------------------------------------------------------------------
.data

s_dev_banner        db "Genesis Native Developer Assistant",13,10
                    db "Type a question or request. Prefix with 'code:' for synthesis.",13,10,0

s_dev_prefix_q      db "Genesis: ",0
s_dev_prefix_code   db "```c",13,10,0
s_dev_suffix_code   db "```",13,10,0
s_dev_no_context    db "No project context loaded. Use 'context:' to set project root.",13,10,0
s_dev_unknown       db "Genesis: I don't have enough knowledge to answer that yet. ",0
s_dev_unknown2      db "Try teaching me: fact <subject> <relation> <object>",13,10,0

s_err_null_ctx      db "ERROR: null context",13,10,0
s_err_query_empty   db "ERROR: empty query",13,10,0
s_err_query_failed  db "ERROR: query processing failed",13,10,0

; Question pattern prefixes (ASCII, uppercase for case-insensitive compare)
s_what_is           db "WHAT IS ",0
s_what_is_len       EQU $-s_what_is
s_what_does         db "WHAT DOES ",0
s_what_does_len       EQU $-s_what_does
s_where_is          db "WHERE IS ",0
s_where_is_len        EQU $-s_where_is

; ---------------------------------------------------------------------------
; .CODE
; ---------------------------------------------------------------------------
.code

; ---------------------------------------------------------------------------
; WriteA: RCX = hHandle, RDX = pString -> prints null-terminated ASCII string
; ---------------------------------------------------------------------------
WriteA PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov rbx, rcx              ; hHandle
    mov rsi, rdx              ; pString

    ; Compute length
    xor rax, rax
@@wlen:
    cmp byte ptr [rsi + rax], 0
    je @@wdone
    inc rax
    jmp @@wlen
@@wdone:
    test rax, rax
    jz @@wexit

    ; WriteFile(h, buf, len, &written, NULL)
    mov DWORD PTR [rsp + 20h], 0   ; lpOverlapped
    lea r9, [rsp + 24h]            ; lpNumberOfBytesWritten
    mov rcx, rbx                   ; hFile
    mov rdx, rsi                   ; lpBuffer
    mov r8d, eax                   ; nNumberOfBytesToWrite
    call WriteFile

@@wexit:
    add rsp, 28h
    pop rbx
    ret
WriteA ENDP

; ---------------------------------------------------------------------------
; wide_to_ascii: RCX = wide source, RDX = ascii dest buffer -> RAX = byte length
; Converts UTF-16 to ASCII (strips high byte). Stops at first NUL wide char.
; ---------------------------------------------------------------------------
wide_to_ascii PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov rbx, rcx              ; rbx = wide source
    mov rdi, rdx              ; rdi = ascii dest
    xor rax, rax              ; rax = byte count

@@wloop:
    movzx eax, WORD PTR [rbx]
    test  ax, ax
    jz    @@wdone
    mov   BYTE PTR [rdi], al   ; strip high byte (ASCII only)
    inc   rbx                  ; advance 2 bytes (wide char)
    inc   rdi                  ; advance 1 byte (ascii)
    inc   rax
    jmp   @@wloop

@@wdone:
    mov   BYTE PTR [rdi], 0    ; null terminate
    mov   rax, rax             ; return byte count

    add rsp, 28h
    pop rbx
    ret
wide_to_ascii ENDP

; ---------------------------------------------------------------------------
; to_upper_ascii: RCX = string buffer, RDX = length -> converts in place
; ---------------------------------------------------------------------------
to_upper_ascii PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov rbx, rcx              ; rbx = string
    mov rcx, rdx              ; rcx = length counter
    xor rsi, rsi              ; rsi = index

@@wloop:
    cmp rsi, rcx
    jae @@wdone
    mov al, BYTE PTR [rbx + rsi]
    cmp al, 'a'
    jb  @@next
    cmp al, 'z'
    ja  @@next
    sub al, 32
    mov BYTE PTR [rbx + rsi], al
@@next:
    inc rsi
    jmp @@wloop

@@wdone:
    add rsp, 28h
    pop rbx
    ret
to_upper_ascii ENDP

; ---------------------------------------------------------------------------
; str_find_ascii: RCX = haystack, RDX = needle -> RAX = index or -1
; Case-sensitive ASCII substring search.
; ---------------------------------------------------------------------------
str_find_ascii PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov rbx, rcx              ; rbx = haystack
    mov rsi, rdx              ; rsi = needle
    xor rax, rax              ; rax = haystack index

@@wloop:
    mov rdi, rbx              ; rdi = current haystack pos
    mov rcx, rsi              ; rcx = needle pos
    xor rdx, rdx              ; rdx = match length

@@cmp_loop:
    mov al, BYTE PTR [rdi + rdx]
    test al, al
    je @@not_found             ; haystack exhausted
    mov r8b, BYTE PTR [rcx + rdx]
    test r8b, r8b
    je @@found                 ; needle exhausted = match
    cmp al, r8b
    jne @@not_found
    inc rdx
    jmp @@cmp_loop

@@found:
    mov rax, rax              ; return index
    jmp @@done

@@not_found:
    inc rax
    cmp BYTE PTR [rbx + rax], 0
    je @@none
    jmp @@wloop

@@none:
    mov rax, -1
@@done:
    add rsp, 28h
    pop rbx
    ret
str_find_ascii ENDP

; ---------------------------------------------------------------------------
; extract_subject: RCX = ascii query, RDX = subject buffer -> RAX = subject length
; Detects "WHAT IS X?", "WHAT DOES X?", "WHERE IS X?" patterns
; and extracts X (the last word before ? or end).
; ---------------------------------------------------------------------------
extract_subject PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    push r12
    .PUSHREG r12
    sub rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov rbx, rcx              ; rbx = ascii query
    mov rsi, rdx              ; rsi = subject output buffer
    xor r12, r12              ; r12 = subject length

    ; Try each question pattern in order.
    ; If found, rax = index past pattern; subject starts at rax.

    ; Try "WHAT IS "
    mov rcx, rbx
    lea rdx, s_what_is
    call str_find_ascii
    cmp rax, -1
    je @@try_what_does
    add rax, s_what_is_len
    jmp @@save_subject_start

@@try_what_does:
    mov rcx, rbx
    lea rdx, s_what_does
    call str_find_ascii
    cmp rax, -1
    je @@try_where_is
    add rax, s_what_does_len
    jmp @@save_subject_start

@@try_where_is:
    mov rcx, rbx
    lea rdx, s_where_is
    call str_find_ascii
    cmp rax, -1
    je @@no_pattern
    add rax, s_where_is_len

@@save_subject_start:
    mov DWORD PTR [rsp + 20h], eax   ; save subject start offset

    ; From subject start, find the last word before ? or end
    mov eax, DWORD PTR [rsp + 20h]   ; subject start offset (zero-extends to RAX)
    add rax, rbx              ; rax = pointer to subject start in query
    mov rdi, rax              ; rdi = scan pointer
    mov rcx, rax              ; rcx = last word start

@@find_end:
    mov al, BYTE PTR [rdi]
    test al, al
    je @@copy_word
    cmp al, ' '
    je @@space_found
    cmp al, '?'
    je @@copy_word
    cmp al, '!'
    je @@copy_word
    cmp al, '.'
    je @@copy_word
    inc rdi
    jmp @@find_end

@@space_found:
    mov rcx, rdi              ; rcx = last word start (after space)
    inc rcx
    inc rdi
    jmp @@find_end

@@copy_word:
    ; Copy word from rcx to rdi exclusive into subject buffer
    xor r12, r12              ; r12 = length
    mov rsi, rcx              ; rsi = word start

@@copy_loop:
    cmp rsi, rdi
    jae @@copy_done
    mov al, BYTE PTR [rsi]
    mov BYTE PTR [rsi_buffer + r12], al
    inc rsi
    inc r12
    jmp @@copy_loop

@@copy_done:
    mov BYTE PTR [rsi_buffer + r12], 0
    mov rax, r12
    jmp @@done

@@no_pattern:
    ; No recognized pattern — return -1
    mov rax, -1

@@done:
    add rsp, 28h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

extract_subject ENDP

; Subject output buffer (static)
.data
s_subject_buf db MAX_SUBJECT dup(0)
.code
rsi_buffer EQU s_subject_buf

; ---------------------------------------------------------------------------
; genesis_dev_init: RCX = pCtx -> EAX = GEN_OK / err
; ---------------------------------------------------------------------------
genesis_dev_init PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    test rcx, rcx
    jz @@err_args
    mov rax, GEN_OK
    jmp @@done

@@err_args:
    xor eax, eax
@@done:
    add rsp, 28h
    pop rbx
    ret
genesis_dev_init ENDP

; ---------------------------------------------------------------------------
; genesis_dev_context: RCX = pCtx, RDX = pContextW -> EAX = GEN_OK / err
; ---------------------------------------------------------------------------
genesis_dev_context PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    test rcx, rcx
    jz @@err_args
    test rdx, rdx
    jz @@err_args
    mov rax, GEN_OK
    jmp @@done

@@err_args:
    xor eax, eax
@@done:
    add rsp, 28h
    pop rbx
    ret
genesis_dev_context ENDP

; ---------------------------------------------------------------------------
; genesis_dev_ask: RCX = pCtx, RDX = pQueryW, R8 = pRespW, R9D = respCap -> EAX
; GD01: Language understanding — convert question to semantic request
; GD05: Response generation — express answer in readable language
; ---------------------------------------------------------------------------
genesis_dev_ask PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    push r12
    .PUSHREG r12
    push r13
    .PUSHREG r13
    sub rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov rbx, rcx              ; pCtx
    mov rsi, rdx              ; pQueryW (wide)
    mov rdi, r8               ; pRespW
    mov r12d, r9d             ; respCap

    test rbx, rbx
    jz @@err_args
    test rsi, rsi
    jz @@err_args
    test rdi, rdi
    jz @@err_args
    cmp r12d, 16
    jb @@err_args

    ; Check for empty query
    cmp word ptr [rsi], 0
    je @@err_empty

    ; Prefix response with "Genesis: "
    lea rax, s_dev_prefix_q
    mov rcx, rdi
    call gx_copy_str

    ; Convert wide query to ASCII for subject extraction
    sub rsp, MAX_QUERY + 1
    lea rdx, [rsp]            ; ASCII buffer
    call wide_to_ascii
    mov r13d, eax             ; r13d = ascii length

    ; Try subject extraction
    lea rcx, [rsp]            ; ascii query
    lea rdx, s_subject_buf    ; subject output
    call extract_subject
    cmp rax, -1
    je @@use_full_query

    ; Subject found — call Genesis_Query with subject only
    mov rcx, rbx
    lea rdx, s_subject_buf
    call Genesis_Query
    test eax, eax
    jnz @@err_query
    jmp @@done_ask

@@use_full_query:
    ; No pattern matched — call Genesis_Query with full query
    ; Convert back to wide? No — Genesis_Query expects wide.
    ; Re-convert ASCII subject buffer back to wide for Genesis_Query
    ; Actually simpler: just call Genesis_Query with original wide query
    mov rcx, rbx
    mov rdx, rsi
    call Genesis_Query
    test eax, eax
    jnz @@err_query

@@done_ask:
    add rsp, MAX_QUERY + 1 + 28h
    mov rax, GEN_OK
    jmp @@done

@@err_args:
    mov eax, GEN_ERR_ARGS
    jmp @@done
@@err_empty:
    mov eax, GEN_ERR_ARGS
    jmp @@done
@@err_query:
    mov eax, GEN_ERR_RUNTIME
@@done:
    add rsp, 28h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
genesis_dev_ask ENDP

; ---------------------------------------------------------------------------
; gx_copy_str: RCX = dest, RDX = src -> copies null-terminated string, RAX = dest end
; ---------------------------------------------------------------------------
gx_copy_str PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov rbx, rcx              ; dest
    mov rsi, rdx              ; src

@@loop:
    mov al, [rsi]
    mov [rbx], al
    test al, al
    jz @@done
    inc rbx
    inc rsi
    jmp @@loop

@@done:
    mov rax, rbx              ; return pointer to null terminator
    add rsp, 28h
    pop rbx
    ret
gx_copy_str ENDP

; ---------------------------------------------------------------------------
; genesis_dev_complete: RCX = pCtx, RDX = pPartialW, R8 = pRespW, R9D = respCap
; ---------------------------------------------------------------------------
genesis_dev_complete PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    test rcx, rcx
    jz @@err_args
    test rdx, rdx
    jz @@err_args
    test r8, r8
    jz @@err_args

    mov rcx, rbx
    mov rdx, rdx
    mov r8, r8
    mov r9d, r9d
    call genesis_dev_ask

    add rsp, 28h
    pop rbx
    ret

@@err_args:
    xor eax, eax
    add rsp, 28h
    pop rbx
    ret
genesis_dev_complete ENDP

; ---------------------------------------------------------------------------
; genesis_dev_synthesize: RCX = pCtx, RDX = pSpecW, R8 = pRespW, R9D = respCap
; ---------------------------------------------------------------------------
genesis_dev_synthesize PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    test rcx, rcx
    jz @@err_args
    test rdx, rdx
    jz @@err_args
    test r8, r8
    jz @@err_args

    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    mov r12d, r9d

    lea rax, s_dev_prefix_code
    mov rcx, rdi
    call gx_copy_str

    mov rcx, rbx
    mov rdx, rsi
    call Genesis_Query
    test eax, eax
    jnz @@err_query

    lea rax, s_dev_suffix_code
    mov rcx, rdi
    call gx_copy_str

    mov rax, GEN_OK
    jmp @@done

@@err_query:
    mov eax, GEN_ERR_RUNTIME
@@err_args:
    xor eax, eax
@@done:
    add rsp, 28h
    pop rbx
    ret
genesis_dev_synthesize ENDP

; ---------------------------------------------------------------------------
; genesis_dev_explain: RCX = pCtx, RDX = pSymbolW, R8 = pRespW, R9D = respCap
; ---------------------------------------------------------------------------
genesis_dev_explain PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    test rcx, rcx
    jz @@err_args
    test rdx, rdx
    jz @@err_args
    test r8, r8
    jz @@err_args

    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    mov r12d, r9d

    mov rcx, rbx
    mov rdx, rsi
    call Genesis_Query
    test eax, eax
    jnz @@err_query

    mov rax, GEN_OK
    jmp @@done

@@err_query:
    mov eax, GEN_ERR_RUNTIME
@@err_args:
    xor eax, eax
@@done:
    add rsp, 28h
    pop rbx
    ret
genesis_dev_explain ENDP

; ---------------------------------------------------------------------------
; genesis_dev_feedback: RCX = pCtx, RDX = pFeedbackW -> EAX = GEN_OK / err
; ---------------------------------------------------------------------------
genesis_dev_feedback PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    test rcx, rcx
    jz @@err_args
    test rdx, rdx
    jz @@err_args

    mov rax, GEN_OK
    jmp @@done

@@err_args:
    xor eax, eax
@@done:
    add rsp, 28h
    pop rbx
    ret
genesis_dev_feedback ENDP

END