EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC
__IMPL_RgieTok_Classify EQU 1
__IMPL_RgieTok_CountCodepoints EQU 1
__IMPL_RgieTokenize_Run EQU 1
;==============================================================================
; rgie_tokenizer.asm ??? Dynamic Tokenization (RGIE Module 003)
; Splits UTF-8 input into word / number / punctuation / space tokens and
; records offset, length, codepoint count and type for each token.
;==============================================================================

INCLUDE rgie.inc

.CODE

;---------------------------------------------------------------------------
; RgieTok_Classify (internal)
;   al = byte
; Returns: al = TOK_TYPE_*
;---------------------------------------------------------------------------
RgieTok_Classify PROC
    cmp al, 20h
    jbe @@RgieTok_Classify_space              ; 0x00..0x20 -> space
    cmp al, 30h
    jb @@RgieTok_Classify_punct
    cmp al, 39h
    jbe @@RgieTok_Classify_number             ; 0x30..0x39 -> number
    cmp al, 41h
    jb @@RgieTok_Classify_punct
    cmp al, 5Ah
    jbe @@RgieTok_Classify_word               ; 0x41..0x5A -> word
    cmp al, 61h
    jb @@RgieTok_Classify_punct
    cmp al, 7Ah
    jbe @@RgieTok_Classify_word               ; 0x61..0x7A -> word
    cmp al, 80h
    jb @@RgieTok_Classify_punct               ; 0x7B..0x7F -> punct
    jmp @@RgieTok_Classify_word               ; >= 0x80 UTF-8 -> word
@@space:
    mov al, TOK_TYPE_SPACE
    ret
@@number:
    mov al, TOK_TYPE_NUMBER
    ret
@@word:
    mov al, TOK_TYPE_WORD
    ret
@@punct:
    mov al, TOK_TYPE_PUNCT
    ret
RgieTok_Classify ENDP

;---------------------------------------------------------------------------
; RgieTok_CountCodepoints (internal)
;   rcx = ptr, rdx = len
; Returns: rax = number of valid UTF-8 lead bytes in range
;---------------------------------------------------------------------------
RgieTok_CountCodepoints PROC
    push rbx
    push rsi
    mov rsi, rcx              ; rsi = base
    mov rcx, rdx              ; rcx = length limit
    xor rax, rax              ; count
    xor rbx, rbx              ; index
@@next:
    cmp rbx, rcx
    jge @@RgieTok_CountCodepoints_done
    movzx r8d, byte [rsi + rbx]
    call RgieUtf8_LeadByteLen   ; al = seqlen (0 = continuation/invalid)
    test al, al
    jz @@RgieTok_CountCodepoints_skip
    inc rax
@@skip:
    inc rbx
    jmp @@RgieTok_CountCodepoints_next
@@done:
    pop rsi
    pop rbx
    ret
RgieTok_CountCodepoints ENDP

;---------------------------------------------------------------------------
; RgieTokenize_Run
;   rcx = ctx
; Builds token table in request work memory. Sets ctx->tokens_ptr and
; ctx->token_count. Returns RGIE_OK or RGIE_ERR_OUT_OF_MEMORY.
;---------------------------------------------------------------------------
PUBLIC RgieTokenize_Run
RgieTokenize_Run PROC
    push rbp
    mov rbp, rsp
    and rsp, -16
    sub rsp, 0A0h             ; 160 = shadow(32) + locals(128)
    ; locals:
    ; [rsp+32]  ctx
    ; [rsp+40]  input ptr
    ; [rsp+48]  input len
    ; [rsp+56]  tokbuf ptr
    ; [rsp+64]  max tokens
    ; [rsp+72]  w  (write index)
    ; [rsp+80]  i  (scan index)
    ; [rsp+88]  s  (open token start)
    ; [rsp+96]  oc (open token class)
    ; [rsp+104] have (open token flag)
    mov [rsp+32], rcx
    mov rax, [rcx + CTX_input_ptr]
    mov [rsp+40], rax
    mov rax, [rcx + CTX_input_len]
    mov [rsp+48], rax
    mov rax, [rsp+48]
    mov [rsp+64], rax         ; max tokens = input len
    ; allocate token buffer: max_tokens * TOK_RECORD_SIZE
    mov rcx, [rsp+32]
    mov rdx, [rsp+64]
    imul rdx, TOK_RECORD_SIZE
    call RgieContext_Alloc
    test rax, rax
    jz @@RgieTokenize_Run_oom
    mov [rsp+56], rax
    xor rax, rax
    mov [rsp+72], rax         ; w = 0
    mov [rsp+80], rax         ; i = 0
    mov [rsp+88], rax         ; s = 0
    mov [rsp+96], rax         ; oc = 0
    mov [rsp+104], rax        ; have = 0
    cmp qword [rsp+48], 0
    je @@RgieTokenize_Run_finish                ; empty input
@@scan:
    mov rax, [rsp+80]         ; i
    cmp rax, [rsp+48]         ; inlen
    jge @@RgieTokenize_Run_flush
    mov rcx, [rsp+40]         ; input
    movzx eax, byte [rcx + rax]
    call RgieTok_Classify     ; al = class
    cmp al, TOK_TYPE_SPACE
    je @@RgieTokenize_Run_do_space
    cmp qword [rsp+104], 0    ; have open token?
    je @@RgieTokenize_Run_open_new
    cmp al, [rsp+96]          ; same class as open token?
    je @@RgieTokenize_Run_extend
    ; different class: close open token then open new
    call @@RgieTokenize_Run_emit_open
    jmp @@RgieTokenize_Run_open_new
@@extend:
    inc qword [rsp+80]        ; i++
    jmp @@RgieTokenize_Run_scan
@@open_new:
    mov rax, [rsp+80]
    mov [rsp+88], rax         ; s = i
    mov [rsp+96], al          ; oc = class
    mov qword [rsp+104], 1    ; have = 1
    inc qword [rsp+80]        ; i++
    jmp @@RgieTokenize_Run_scan
@@do_space:
    cmp qword [rsp+104], 0
    je @@RgieTokenize_Run_emit_space_only
    call @@RgieTokenize_Run_emit_open
@@emit_space_only:
    ; emit single space token at i
    mov rax, [rsp+80]         ; i
    mov rcx, [rsp+56]         ; tokbuf
    mov rdx, [rsp+72]         ; w
    imul rdx, TOK_RECORD_SIZE
    add rcx, rdx
    mov [rcx + TOK_offset], rax
    mov qword [rcx + TOK_length], 1
    mov qword [rcx + TOK_cp_count], 1
    mov qword [rcx + TOK_type], TOK_TYPE_SPACE
    inc qword [rsp+72]        ; w++
    inc qword [rsp+80]        ; i++
    mov qword [rsp+104], 0    ; have = 0
    jmp @@RgieTokenize_Run_scan
@@flush:
    cmp qword [rsp+104], 0
    je @@RgieTokenize_Run_finish
    call @@RgieTokenize_Run_emit_open
@@finish:
    ; store results into ctx
    mov rcx, [rsp+32]
    mov rax, [rsp+56]
    mov [rcx + CTX_tokens_ptr], rax
    mov rax, [rsp+72]
    mov [rcx + CTX_token_count], rax
    mov eax, RGIE_OK
    jmp @@RgieTokenize_Run_done
@@emit_open:
    ; emit token [s, i) of class oc into tokbuf[w]; requires s,i,oc,w set
    push rsi
    push rdi
    mov rax, [rsp+80]         ; i
    mov rcx, [rsp+88]         ; s
    sub rax, rcx              ; rax = length
    mov rdx, rax              ; rdx = length
    mov r8, [rsp+88]          ; r8 = s
    mov r9d, [rsp+96]         ; r9 = oc (class)
    ; count codepoints in [s, length)
    mov rcx, [rsp+40]         ; input
    add rcx, r8               ; ptr = input + s
    call RgieTok_CountCodepoints  ; rax = cp
    mov rdi, [rsp+56]         ; tokbuf
    mov rsi, [rsp+72]         ; w
    imul rsi, TOK_RECORD_SIZE
    add rdi, rsi
    mov [rdi + TOK_offset], r8
    mov [rdi + TOK_length], rdx
    mov [rdi + TOK_cp_count], rax
    mov [rdi + TOK_type], r9d
    inc qword [rsp+72]        ; w++
    pop rdi
    pop rsi
    ret
@@oom:
    mov eax, RGIE_ERR_OUT_OF_MEMORY
@@done:
    mov rsp, rbp
    pop rbp
    ret
RgieTokenize_Run ENDP
END
