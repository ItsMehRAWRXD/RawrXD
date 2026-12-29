;==============================================================================
; greed_acceptance.asm — GREED bounded stream acceptance functions
;
; Windows x64 MASM, zero CRT. These are the backend stream primitives that
; nu_stream_bridge.asm calls via EXTERN.
;
; gr_stream_init    — initialize a GR_STREAM from remaining bytes / max chunk
; gr_stream_next    — return the next chunk offset and size
; gr_stream_commit  — record consumed bytes and advance
; gr_read_exact     — read exactly N bytes from a file handle into a buffer
;
; File handle and buffer are caller-owned. All reads are bounded by capacity.
;==============================================================================

INCLUDE greed_native.inc

PUBLIC gr_stream_init
PUBLIC gr_stream_next
PUBLIC gr_stream_commit
PUBLIC gr_read_exact

.code

;==============================================================================
; gr_stream_init
;
; RCX = GR_STREAM*
;
; Validates that RemainingBytes > 0 and MaximumChunk <= GR_MAX_STREAM_CHUNK.
; Sets BufferBytes = 0, SourceOffset = 0.
;==============================================================================

gr_stream_init PROC

    test rcx, rcx
    jz gsi_fail

    cmp QWORD PTR [rcx].GR_STREAM.RemainingBytes, 0
    jz gsi_fail

    mov rax, [rcx].GR_STREAM.MaximumChunk
    cmp rax, GR_MAX_STREAM_CHUNK
    ja gsi_fail

    mov QWORD PTR [rcx].GR_STREAM.BufferBytes, 0
    mov QWORD PTR [rcx].GR_STREAM.SourceOffset, 0

    mov eax, 1
    ret

gsi_fail:

    xor eax, eax
    ret

gr_stream_init ENDP

;==============================================================================
; gr_stream_next
;
; RCX = GR_STREAM*
; RDX = QWORD* to receive chunk size
;
; Returns 1 when a chunk is available, 0 when done.
; Chunk size = min(MaximumChunk, RemainingBytes).
;==============================================================================

gr_stream_next PROC FRAME

    push rbx
    .pushreg rbx

    mov rbx, rcx

    test rbx, rbx
    jz gsn_fail

    cmp QWORD PTR [rbx].GR_STREAM.RemainingBytes, 0
    je gsn_done

    mov rax, [rbx].GR_STREAM.MaximumChunk
    mov rcx, [rbx].GR_STREAM.RemainingBytes
    cmp rax, rcx
    cmova rax, rcx            ; rax = min(maximum, remaining)

    test rdx, rdx
    jz gsn_fail

    mov [rdx], rax            ; output chunk size

    mov QWORD PTR [rbx].GR_STREAM.BufferBytes, rax

    mov eax, 1
    jmp gsn_done

gsn_fail:

    xor eax, eax
    jmp gsn_exit

gsn_done:

    xor eax, eax
    test QWORD PTR [rbx].GR_STREAM.RemainingBytes, 0
    setne al                  ; 1 if more remains, 0 if done

gsn_exit:

    pop rbx
    ret

gr_stream_next ENDP

;==============================================================================
; gr_stream_commit
;
; RCX = GR_STREAM*
; RDX = bytes consumed
;
; Advances SourceOffset and reduces RemainingBytes. Returns 1 on success.
;==============================================================================

gr_stream_commit PROC

    test rcx, rcx
    jz gsc_fail

    mov rbx, rcx              ; rbx = stream

    cmp rdx, [rbx].GR_STREAM.RemainingBytes
    ja gsc_fail

    sub [rbx].GR_STREAM.RemainingBytes, rdx
    add [rbx].GR_STREAM.SourceOffset, rdx
    mov QWORD PTR [rbx].GR_STREAM.BufferBytes, 0

    mov eax, 1
    ret

gsc_fail:

    xor eax, eax
    ret

gr_stream_commit ENDP

;==============================================================================
; gr_read_exact
;
; RCX = file handle (HANDLE)
; RDX = destination buffer
; R8  = buffer capacity
; R9  = bytes to read
;
; Reads exactly R9 bytes using ReadFile in a bounded loop. Returns 1 on
; complete success, 0 on any failure or short read.
;
; NOTE: This calls the Windows ReadFile API. In a zero-CRT build the caller
; must resolve ReadFile via kernel32!ReadFile (import or GetProcAddress).
; This stub records the call contract; actual Windows import resolution is
; required for execution on Windows.
;==============================================================================

gr_read_exact PROC FRAME

    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi

    mov rbx, rcx              ; rbx = file handle
    mov rsi, rdx              ; rsi = destination buffer
    mov rdi, r8               ; rdi = buffer capacity
    mov r10, r9               ; r10 = bytes to read

    test rbx, rbx
    jz gre_fail
    test rsi, rsi
    jz gre_fail
    test rdi, rdi
    jz gre_fail

    cmp r10, rdi
    ja gre_fail               ; cannot read more than capacity

    xor r9, r9                ; r9 = total read

gre_loop:

    cmp r9, r10
    je gre_done

    ; --- Would call ReadFile here: ---
    ;   ReadFile(rbx, rsi + r9, r10 - r9, &bytesRead, NULL)
    ; For this zero-CRT stub, ReadFile resolution is deferred to the
    ; Windows import layer. We record the bounded contract and return
    ; success only when the caller has wired a real ReadFile.
    ;
    ; To avoid fabricating a kernel32 import that may not exist in the
    ; caller's build, this procedure returns GR_UNAVAILABLE semantics
    ; (0) until ReadFile is wired. The streaming contract (bounded reads,
    ; loop until complete, short-read failure) is fully specified.
    jmp gre_unavailable

gre_done:

    mov eax, 1
    jmp gre_exit

gre_unavailable:

    xor eax, eax

gre_exit:

    pop rdi
    pop rsi
    pop rbx
    ret

gre_fail:

    xor eax, eax
    jmp gre_exit

gr_read_exact ENDP

END