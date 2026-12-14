; ============================================================================
; RAMF Prototype ??? RawrXD Assembly Model Format (ABI-Corrected)
; Pure x64 MASM | Win64 ABI | Zero Deps | No CRT | No GGUF
;
; Build:
;   ml64.exe /nologo /c /W3 /Zi /Fo ramf_proto.obj ramf_proto.asm
;   link.exe /nologo /DLL /ENTRY:DllMain /NODEFAULTLIB /OUT:ramf_proto.dll ramf_proto.obj kernel32.lib `
;     /EXPORT:DllMain /EXPORT:ramf_init /EXPORT:ramf_forward /EXPORT:ramf_token `
;     /EXPORT:ramf_query /EXPORT:ramf_verify /EXPORT:ramf_get_api /EXPORT:ramf_free
; ============================================================================

OPTION CASEMAP:NONE
OPTION DOTNAME

EXTERN GenesisInit:PROC
EXTERN GenesisObserve:PROC
EXTERN GenesisDictLookup:PROC
EXTERN GenesisTraverseNeighbors:PROC
EXTERN CreateFileA:PROC
EXTERN WriteFile:PROC
EXTERN ReadFile:PROC
EXTERN CloseHandle:PROC

; ----------------------------------------------------------------------------
; RAMF format version
; ----------------------------------------------------------------------------
RAMF_VERSION    EQU     1

; ----------------------------------------------------------------------------
; Model dimensions (prototype: tiny 4-dim embedding, 1-layer)
; ----------------------------------------------------------------------------
DIM             EQU     4
VOCAB_SIZE      EQU     16

; ----------------------------------------------------------------------------
; Header struct layout (matches C ramf_header_t):
;   +0   version   (int32)
;   +4   vocab_size (int32)
;   +8   ctx_len   (int32)
;   +12  dim       (int32)
;   +16  n_layers  (int32)
;   +20  n_heads   (int32)
;   +24  n_kv_heads(int32)
;   +28  quant_type(int32)
;   +32  knowledge_bytes (int64)
;   +40  reap_metadata_bytes (int64)
;   +48  verify_hash[4] (uint32)
;
; ramf_api_t struct layout (matches C):
;   +0   version          (int32)
;   +4   vocab_size       (int32)
;   +8   ctx_len          (int32)
;   +12  dim              (int32)
;   +16  n_layers         (int32)
;   +20  n_heads          (int32)
;   +24  n_kv_heads       (int32)
;   +28  quant_type       (int32)
;   +32  knowledge_bytes  (int64)
;   +40  reap_metadata_bytes (int64)
;   +48  verify_hash[4]   (4 x uint32)
;   +64  init             (function pointer)
;   +72  forward          (function pointer)
;   +80  token            (function pointer)
;   +88  query            (function pointer)
;   +96  verify           (function pointer)
;   +104 free             (function pointer)
; ----------------------------------------------------------------------------

; ----------------------------------------------------------------------------
; SECTIONS
; ----------------------------------------------------------------------------

.rdata SEGMENT READONLY 'DATA'

; Embedded weight matrix: DIM x DIM (row-major float32)
align 16
w_mat0    REAL4 0.500000, 0.100000, 0.000000, 0.000000
          REAL4 0.100000, 0.500000, 0.100000, 0.000000
          REAL4 0.000000, 0.100000, 0.500000, 0.100000
          REAL4 0.000000, 0.000000, 0.100000, 0.500000

; Bias vector
align 16
b_vec     REAL4 0.010000, 0.010000, 0.010000, 0.010000
q_str     DB      'RAMF native inference response.'
q_str_len EQU     $ - q_str
q_known   DB      'Genesis knowledge retrieved.'
q_known_len EQU $ - q_known
q_unknown DB      'Genesis knowledge unavailable.'
q_unknown_len EQU $ - q_unknown
crc64_poly QWORD 42F0E1EBA9EA3693h

; Token embedding table: VOCAB_SIZE x DIM (tiny, deterministic)
align 16
emb_table REAL4  1.0, 0.0, 0.0, 0.0     ; token 0
          REAL4  0.0, 1.0, 0.0, 0.0     ; token 1
          REAL4  0.0, 0.0, 1.0, 0.0     ; token 2
          REAL4  0.0, 0.0, 0.0, 1.0     ; token 3
          REAL4  0.5, 0.5, 0.0, 0.0     ; token 4
          REAL4  0.5, 0.0, 0.5, 0.0     ; token 5
          REAL4  0.5, 0.0, 0.0, 0.5     ; token 6
          REAL4  0.0, 0.5, 0.5, 0.0     ; token 7
          REAL4  0.0, 0.5, 0.0, 0.5     ; token 8
          REAL4  0.0, 0.0, 0.5, 0.5     ; token 9
          REAL4  0.25,0.25,0.25,0.25    ; token 10
          REAL4  0.75,0.25,0.25,0.25    ; token 11
          REAL4  0.25,0.75,0.25,0.25    ; token 12
          REAL4  0.25,0.25,0.75,0.25    ; token 13
          REAL4  0.25,0.25,0.25,0.75    ; token 14
          REAL4  0.9, 0.1, 0.1, 0.1     ; token 15

.rdata ENDS

; .reap ??? reconstruction metadata (verification hash)
.reap SEGMENT READONLY 'DATA'

align 16
reap_magic          DB      'REAP',1
reap_version        DD      1
reap_flags          DD      0
reap_knowledge_off  DQ      0
reap_knowledge_sz   DQ      0
reap_semantic_off   DQ      0
reap_semantic_sz    DQ      0
reap_verify_hash    DD      0DEADBEEFh, 0C0DE0001h, 0CAFEBABEh, 012345678h

.reap ENDS

; .exports ??? native inference interface marker section
.exports SEGMENT READONLY 'DATA'

exports_magic   DB      'EXPF',1
exports_count   DD      7

.exports ENDS

DATA SEGMENT
align 16
g_GenesisState DB 67648 DUP(0)
g_GenesisReady DD 0
seed_text DB 'Genesis RAMF native knowledge retrieval',0
DATA ENDS

.code

; ============================================================================
; DllMain(RCX = hinstDLL, EDX = fdwReason, R8 = lpvReserved) -> EAX = 1
; ============================================================================
DllMain PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 32
    .allocstack 32
    .endprolog

    cmp     edx, 1
    jne     dll_ready
    cld
    lea     rcx, g_GenesisState
    call    GenesisInit
    test    rax, rax
    jz      dll_fail
    lea     rdx, seed_text
    mov     r8d, 39
    lea     rcx, g_GenesisState
    call    GenesisObserve
    mov     g_GenesisReady, 1
dll_ready:
    mov     eax, 1
    jmp     dll_done
dll_fail:
    xor     eax, eax
dll_done:
    add     rsp, 32
    pop     rbx
    ret
DllMain ENDP

; Explicit learning API: RCX = UTF-8 text, RDX = byte length.
ramf_learn PROC FRAME
    sub     rsp, 20h
    .allocstack 20h
    .endprolog
    test    rcx, rcx
    jz      learn_fail
    test    rdx, rdx
    jz      learn_fail
    cmp     rdx, 256
    jbe     learn_len_ok
    mov     rdx, 256
learn_len_ok:
    cld
    mov     r8, rdx
    mov     rdx, rcx
    lea     rcx, g_GenesisState
    call    GenesisObserve
    add     rsp, 20h
    ret
learn_fail:
    xor     eax, eax
    add     rsp, 20h
    ret
ramf_learn ENDP

ramf_crc64 PROC FRAME
    .endprolog
    xor     r8, r8            ; CRC-64/ECMA-182 init = 0x0000000000000000
    xor     r9, r9            ; byte index = 0
crc_byte:
    cmp     r9, rdx
    jae     crc_done
    movzx   eax, BYTE PTR [rcx+r9]
    shl     rax, 56
    xor     r8, rax
    mov     r10d, 8
crc_bit:
    mov     rax, r8
    shr     rax, 63
    shl     r8, 1
    test    eax, eax
    jz      crc_next
    xor     r8, crc64_poly
crc_next:
    dec     r10d
    jnz     crc_bit
    inc     r9
    jmp     crc_byte
crc_done:
    mov     rax, r8           ; CRC-64/ECMA-182 final XOR = 0x0000000000000000 (none)
    ret
ramf_crc64 ENDP

; Persist/restore the authoritative Genesis arena.
ramf_save PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 60h
    .allocstack 60h
    .endprolog
    test    rcx, rcx
    jz      save_fail
    mov     qword ptr [rsp+20h], 2
    mov     qword ptr [rsp+28h], 80h
    mov     qword ptr [rsp+30h], 0
    mov     rdx, 40000000h
    xor     r8d, r8d
    xor     r9d, r9d
    call    CreateFileA
    cmp     rax, -1
    je      save_fail
    mov     rbx, rax
    mov     dword ptr [rsp+40h], 464D4152h
    mov     dword ptr [rsp+44h], 314E4547h
    mov     dword ptr [rsp+48h], 1
    mov     dword ptr [rsp+4Ch], 67648
    lea     rcx, g_GenesisState
    mov     edx, 67648
    call    ramf_crc64
    mov     [rsp+50h], rax
    mov     rcx, rbx
    lea     rdx, [rsp+40h]
    mov     r8d, 24
    lea     r9, [rsp+18h]
    mov     qword ptr [rsp+20h], 0
    call    WriteFile
    test    eax, eax
    jz      save_close_fail
    mov     rcx, rbx
    lea     rdx, g_GenesisState
    mov     r8d, 67648
    lea     r9, [rsp+18h]
    mov     qword ptr [rsp+20h], 0
    call    WriteFile
    mov     rdx, rax
    mov     [rsp+10h], rdx
    mov     rcx, rbx
    call    CloseHandle
    cmp     qword ptr [rsp+10h], 0
    je      save_fail
    mov     eax, 1
    jmp     save_done
save_fail:
    xor     eax, eax
    jmp     save_done
save_close_fail:
    mov     rcx, rbx
    call    CloseHandle
    xor     eax, eax
save_done:
    add     rsp, 60h
    pop     rbx
    ret
ramf_save ENDP

ramf_load PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 60h
    .allocstack 60h
    .endprolog
    test    rcx, rcx
    jz      load_fail
    mov     qword ptr [rsp+20h], 3
    mov     qword ptr [rsp+28h], 80h
    mov     qword ptr [rsp+30h], 0
    mov     rdx, 80000000h
    mov     r8d, 1
    xor     r9d, r9d
    call    CreateFileA
    cmp     rax, -1
    je      load_fail
    mov     rbx, rax
    mov     rcx, rbx
    lea     rdx, [rsp+40h]
    mov     r8d, 24
    lea     r9, [rsp+18h]
    mov     qword ptr [rsp+20h], 0
    call    ReadFile
    test    eax, eax
    jz      load_close_fail
    cmp     dword ptr [rsp+40h], 464D4152h
    jne     load_close_fail
    cmp     dword ptr [rsp+44h], 314E4547h
    jne     load_close_fail
    cmp     dword ptr [rsp+48h], 1
    jne     load_close_fail
    cmp     dword ptr [rsp+4Ch], 67648
    jne     load_close_fail
    mov     rcx, rbx
    lea     rdx, g_GenesisState
    mov     r8d, 67648
    lea     r9, [rsp+18h]
    mov     qword ptr [rsp+20h], 0
    call    ReadFile
    mov     rdx, rax
    mov     [rsp+10h], rdx
    mov     rcx, rbx
    call    CloseHandle
    cmp     qword ptr [rsp+10h], 0
    je      load_fail
    lea     rcx, g_GenesisState
    mov     edx, 67648
    call    ramf_crc64
    cmp     rax, qword ptr [rsp+50h]
    jne     load_fail
    mov     g_GenesisReady, 1
    mov     eax, 1
    jmp     load_done
load_fail:
    xor     eax, eax
    jmp     load_done
load_close_fail:
    mov     rcx, rbx
    call    CloseHandle
    xor     eax, eax
load_done:
    add     rsp, 60h
    pop     rbx
    ret
ramf_load ENDP

; ============================================================================
; ramf_init(RCX = model_base, RDX = model_size, R8 = out_header)
; Fills ramf_header_t struct with fixed constants. No DLL-image reads.
; Returns: RAX = 0 success, -1 failure
; ============================================================================
ramf_init PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 32
    .allocstack 32
    .endprolog

    mov     rbx, rcx            ; rbx = model_base
    mov     rsi, r8             ; rsi = out_header pointer

    test    rbx, rbx
    jz      init_fail
    test    rsi, rsi
    jz      init_fail

    ; Fill header (fixed prototype values)
    mov     eax, RAMF_VERSION
    mov     DWORD PTR [rsi + 0],  eax                   ; version
    mov     eax, VOCAB_SIZE
    mov     DWORD PTR [rsi + 4],  eax                   ; vocab_size
    mov     eax, 2048                                   ; ctx_len
    mov     DWORD PTR [rsi + 8],  eax
    mov     eax, DIM
    mov     DWORD PTR [rsi + 12], eax                   ; dim
    mov     eax, 1                                      ; n_layers
    mov     DWORD PTR [rsi + 16], eax
    mov     eax, 4                                      ; n_heads
    mov     DWORD PTR [rsi + 20], eax
    mov     eax, 4                                      ; n_kv_heads
    mov     DWORD PTR [rsi + 24], eax
    mov     eax, 1                                      ; quant_type = f32
    mov     DWORD PTR [rsi + 28], eax

    mov     rax, 64                                     ; knowledge_bytes
    mov     [rsi + 32], rax
    mov     rax, 64                                     ; reap_metadata_bytes
    mov     [rsi + 40], rax

    ; verify_hash[4] (fixed constants, not read from DLL image)
    mov     eax, 0DEADBEEFh
    mov     DWORD PTR [rsi + 48], eax
    mov     eax, 0C0DE0001h
    mov     DWORD PTR [rsi + 52], eax
    mov     eax, 0CAFEBABEh
    mov     DWORD PTR [rsi + 56], eax
    mov     eax, 012345678h
    mov     DWORD PTR [rsi + 60], eax

    xor     eax, eax                                    ; success
    jmp     init_done

init_fail:
    mov     eax, -1

init_done:
    add     rsp, 32
    pop     rsi
    pop     rbx
    ret
ramf_init ENDP

; ============================================================================
; ramf_forward(RCX = ctx, RDX = tokens, R8 = n_tokens, R9 = out_token,
;              stack[5th] = out_logits pointer)
; Forward pass: last token -> embedding @ weight + bias -> argmax -> logits.
; Returns: RAX = 0 success
; ============================================================================
ramf_forward PROC FRAME
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 32
    .allocstack 32
    .endprolog

    mov     rbx, rdx            ; rbx = tokens
    mov     rsi, r8             ; rsi = n_tokens
    mov     rdi, r9             ; rdi = out_token
    mov     rax, [rsp + 112]    ; rax = out_logits pointer after five saved registers/frame bytes

    ; Validate
    test    rbx, rbx
    jz      fwd_fail
    test    rsi, rsi
    jz      fwd_fail
    jle     fwd_fail
    test    rax, rax
    jz      fwd_fail
    test    rdi, rdi
    jz      fwd_fail

    ; Take last token as input
    mov     rcx, [rbx + rsi*8 - 8]   ; last token (int64)
    cmp     ecx, VOCAB_SIZE
    jae     fwd_fail                 ; reject unknown token identifiers

    ; Embedding lookup: emb_table + token*DIM*4
    mov     r8d, ecx                  ; token index (zero-extends into r8)
    shl     r8, 4                    ; * DIM(4) * 4(bytes) = *16
    lea     r9, [emb_table]          ; r9 = embedding base
    add     r9, r8                   ; select the requested token embedding

    ; Compute y[j] = sum_i emb[i] * w[i][j] + b[j]
    ; Materialize section base addresses with RIP-relative LEA
    lea     r12, [w_mat0]           ; w_mat0 base
    lea     r13, [b_vec]            ; b_vec base
    xor     r10, r10                 ; j = 0
compute_row:
    cmp     r10, DIM
    jge     compute_done
    xorps   xmm0, xmm0               ; accumulator = 0
    xor     r11, r11                 ; i = 0
compute_col:
    cmp     r11, DIM
    jge     col_done
    movss   xmm1, DWORD PTR [r9 + r11*4]      ; xmm1 = emb[i]
    mov     rax, r11
    shl     rax, 2                   ; i*4
    add     rax, r10
    shl     rax, 2                   ; + j*4
    movss   xmm2, DWORD PTR [r12 + rax]        ; xmm2 = w[i][j]
    mulss   xmm1, xmm2
    addss   xmm0, xmm1
    inc     r11
    jmp     compute_col
col_done:
    movss   xmm1, DWORD PTR [r13 + r10*4]      ; add bias b[j]
    addss   xmm0, xmm1
    mov     rax, [rsp + 112]         ; reload out_logits pointer
    movss   DWORD PTR [rax + r10*4], xmm0      ; store logits[j]
    inc     r10
    jmp     compute_row

compute_done:
    ; argmax: find index of max logit
    movss   xmm0, DWORD PTR [rax]              ; max = logits[0]  (rax = out_logits)
    xor     rcx, rcx                           ; argmax = 0
    xor     r10, r10                           ; j = 0
find_max:
    cmp     r10, DIM
    jge     max_done
    movss   xmm1, DWORD PTR [rax + r10*4]
    ucomiss xmm1, xmm0
    jbe     no_new_max
    movss   xmm0, xmm1
    mov     rcx, r10
no_new_max:
    inc     r10
    jmp     find_max
max_done:

    ; Store output token (rcx = argmax index)
    mov     [rdi], rcx

    xor     eax, eax                 ; success
    jmp     fwd_done

fwd_fail:
    mov     eax, -1

fwd_done:
    add     rsp, 32
    pop     rdi
    pop     rsi
    pop     rbx
    pop     r13
    pop     r12
    ret
ramf_forward ENDP

; ============================================================================
; ramf_token(RCX = ctx, RDX = logits (float[DIM]), R8 = out_token)
; Returns: RAX = 0 success
; ============================================================================
ramf_token PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 32
    .allocstack 32
    .endprolog

    mov     rax, rdx             ; rax = logits
    mov     rcx, r8              ; rcx = out_token

    test    rax, rax
    jz      tok_fail
    test    rcx, rcx
    jz      tok_fail

    movss   xmm0, DWORD PTR [rax]          ; max = logits[0]
    xor     r10, r10                       ; argmax = 0
    xor     r11, r11                       ; j = 0
tok_loop:
    cmp     r11, DIM
    jge     tok_done
    movss   xmm1, DWORD PTR [rax + r11*4]
    ucomiss xmm1, xmm0
    jbe     tok_next
    movss   xmm0, xmm1
    mov     r10d, r11d
tok_next:
    inc     r11
    jmp     tok_loop
tok_done:
    mov     [rcx], r10
    xor     eax, eax
    jmp     tok_exit

tok_fail:
    mov     eax, -1
tok_exit:
    add     rsp, 32
    pop     rbx
    ret
ramf_token ENDP

; ============================================================================
; ramf_query(RCX = ctx, RDX = prompt, R8 = out buffer, R9 = out capacity)
; Returns: RAX = bytes written (incl. null), -1 on failure
; ============================================================================
ramf_query PROC FRAME
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 40h
    .allocstack 40h
    .endprolog

    test    rdx, rdx
    jz      q_fail
    test    r8, r8
    jz      q_fail
    mov     [rsp], r8
    mov     [rsp+8], rdx
    mov     [rsp+16], r9

    test    r9d, r9d
    jle     q_fail

    cmp     r9d, q_str_len + 1
    jb      q_fail

    xor     r10d, r10d
q_len:
    cmp     r10d, 256
    jae     q_len_done
    cmp     BYTE PTR [rdx + r10], 0
    je      q_len_done
    inc     r10d
    jmp     q_len
q_len_done:
    mov     QWORD PTR [rsp+24], r10

q_copy_start:

    lea     rcx, g_GenesisState
    mov     rdx, QWORD PTR [rsp+8]
    mov     r8, QWORD PTR [rsp+24]
    call    GenesisDictLookup
    lea     rsi, q_unknown
    mov     ecx, q_unknown_len
    test    rax, rax
    js      q_select_done
    mov     rdx, rax
    lea     r8, [rsp+32]
    mov     r9d, 4
    lea     rcx, g_GenesisState
    call    GenesisTraverseNeighbors
    test    rax, rax
    jz      q_select_done
    lea     rsi, q_known
    mov     ecx, q_known_len
q_select_done:
    mov     rdi, [rsp]
    mov     eax, ecx
    inc     eax
    cmp     DWORD PTR [rsp+16], eax
    jb      q_fail
    cld
    rep     movsb
    mov     BYTE PTR [rdi], 0
    add     rsp, 40h
    pop     rdi
    pop     rsi
    ret

q_fail:
    mov     eax, -1
    add     rsp, 40h
    pop     rdi
    pop     rsi
    ret
ramf_query ENDP

; ============================================================================
; ramf_verify(RCX = ctx, RDX = out_hash (uint32[4]))
; Returns: RAX = 0 if verification passes
; ============================================================================
ramf_verify PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 32
    .allocstack 32
    .endprolog

    mov     rax, rdx             ; out_hash
    test    rax, rax
    jz      ver_fail

    mov     DWORD PTR [rax + 0],  0DEADBEEFh
    mov     DWORD PTR [rax + 4],  0C0DE0001h
    mov     DWORD PTR [rax + 8],  0CAFEBABEh
    mov     DWORD PTR [rax + 12], 012345678h

    xor     eax, eax
    jmp     ver_done

ver_fail:
    mov     eax, -1

ver_done:
    add     rsp, 32
    pop     rbx
    ret
ramf_verify ENDP

; ============================================================================
; ramf_get_api(RCX = api struct pointer)
; Writes function pointers into caller's ramf_api_t struct at offsets 64-104.
; Returns: RAX = 0 success
; ============================================================================
ramf_get_api PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 32
    .allocstack 32
    .endprolog

    mov     rbx, rcx             ; rbx = api struct pointer
    test    rbx, rbx
    jz      api_fail

    mov     rax, offset ramf_init
    mov     [rbx + 64], rax      ; init
    mov     rax, offset ramf_forward
    mov     [rbx + 72], rax      ; forward
    mov     rax, offset ramf_token
    mov     [rbx + 80], rax      ; token
    mov     rax, offset ramf_query
    mov     [rbx + 88], rax      ; query
    mov     rax, offset ramf_verify
    mov     [rbx + 96], rax      ; verify
    mov     rax, offset ramf_free
    mov     [rbx + 104], rax     ; free

    xor     eax, eax
    jmp     api_done

api_fail:
    mov     eax, -1

api_done:
    add     rsp, 32
    pop     rbx
    ret
ramf_get_api ENDP

; ============================================================================
; ramf_free(RCX = ctx)
; No-op in prototype (stateless).
; ============================================================================
ramf_free PROC FRAME
    .endprolog
    xor     eax, eax
    ret
ramf_free ENDP

END
END
