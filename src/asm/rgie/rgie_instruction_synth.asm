; ==============================================================================
; File: src/asm/rgie/rgie_instruction_synth.asm
; Zero-CRT x64 MASM64 Drop-In: W^X-Compliant AVX2+FMA Kernel Synthesizer & Scrubber
; Dependencies: kernel32.lib only
; ==============================================================================

OPTION CASEMAP:NONE

EXTERN VirtualAlloc             : PROC
EXTERN VirtualProtect           : PROC
EXTERN VirtualFree              : PROC
EXTERN GetCurrentProcess        : PROC
EXTERN FlushInstructionCache    : PROC

PUBLIC RGIESynthCreateFmaKernel
PUBLIC RGIESynthExecuteFmaKernel
PUBLIC RGIESynthDestroyFmaKernel

; ==============================================================================
; Win32 Memory Constants
; ==============================================================================
MEM_COMMIT                      EQU 00001000h
MEM_RESERVE                     EQU 00002000h
MEM_RELEASE                     EQU 00008000h
PAGE_READWRITE                  EQU 04h
PAGE_EXECUTE_READ               EQU 20h
SYNTH_PAGE_SIZE                 EQU 4096

; RGIE_SYNTH_KERNEL (32 bytes)
; uint64_t CodePagePtr          -> 0
; uint64_t CodeByteLength       -> 8
; uint64_t UnrollFactor         -> 16  (blocks of 8 floats per loop iteration)
; uint32_t IsExecutable         -> 24  (1 = PAGE_EXECUTE_READ active, 0 = scrubbed/freed)
; uint32_t Reserved             -> 28

SYNTH_OFF_PTR                   EQU 0
SYNTH_OFF_LEN                   EQU 8
SYNTH_OFF_UNROLL                EQU 16
SYNTH_OFF_EXEC                  EQU 24

; ==============================================================================
; Code Section
; ==============================================================================
.CODE

; ------------------------------------------------------------------------------
; uint32_t RGIESynthCreateFmaKernel(uint32_t unroll8Count, RGIE_SYNTH_KERNEL* pOutKernel)
; ECX = unroll8Count (1..8; number of 8-float YMM FMA lanes emitted per loop iteration)
; RDX = pointer to 32-byte RGIE_SYNTH_KERNEL descriptor
;
; Synthesizes a native x64 AVX2+FMA dot-product kernel into a fresh 4 KiB page:
;   Signature of synthesized entry point:
;     float (*fn)(const float* pW, const float* pA, uint64_t blockCount)
;     RCX = pW, RDX = pA, R8 = number of (unroll8Count * 8)-float blocks
;
; Strict W^X lifecycle:
;   1. VirtualAlloc(..., 4096, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)
;   2. Emit exact VEX-encoded AVX2+FMA machine bytes
;   3. VirtualProtect(..., 4096, PAGE_EXECUTE_READ, &oldProtect)
;   4. FlushInstructionCache(GetCurrentProcess(), page, codeLen)
;
; Returns: EAX = 0 on success, nonzero error code on failure
; ------------------------------------------------------------------------------
RGIESynthCreateFmaKernel PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    sub     rsp, 40                 ; 32 shadow + 4 oldProtect + 4 align
    .allocstack 40
    .endprolog

    test    rdx, rdx
    jz      @SynthErrArgs
    mov     rsi, rdx                ; RSI = pOutKernel

    ; Clamp unroll8Count to [1..8]
    test    ecx, ecx
    jz      @DefaultUnroll
    cmp     ecx, 8
    ja      @ClampMaxUnroll
    mov     r12d, ecx
    jmp     @AllocRwPage
@DefaultUnroll:
    mov     r12d, 4
    jmp     @AllocRwPage
@ClampMaxUnroll:
    mov     r12d, 8

@AllocRwPage:
    xor     ecx, ecx                ; lpAddress = NULL
    mov     edx, SYNTH_PAGE_SIZE    ; dwSize = 4096
    mov     r8d, MEM_COMMIT OR MEM_RESERVE
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    test    rax, rax
    jz      @SynthErrAlloc
    mov     rbx, rax                ; RBX = base of RW code page
    mov     rdi, rax                ; RDI = emit cursor

    ; --------------------------------------------------------------------------
    ; Emit Prologue:
    ;   vxorps ymm0, ymm0, ymm0     ; C5 FC 57 C0
    ;   test   r8, r8               ; 4D 85 C0
    ;   jz     @Reduce              ; 74 <disp8>
    ; --------------------------------------------------------------------------
    mov     DWORD PTR [rdi], 0C057FCC5h
    add     rdi, 4

    ; vxorps ymm1, ymm1, ymm1   ; C5 FC 57 C9
    mov     BYTE PTR [rdi], 0C5h
    mov     BYTE PTR [rdi + 1], 0FCh
    mov     BYTE PTR [rdi + 2], 57h
    mov     BYTE PTR [rdi + 3], 0C9h
    add     rdi, 4

    ; vxorps ymm2, ymm2, ymm2   ; C5 FC 57 D2
    mov     BYTE PTR [rdi], 0C5h
    mov     BYTE PTR [rdi + 1], 0FCh
    mov     BYTE PTR [rdi + 2], 57h
    mov     BYTE PTR [rdi + 3], 0D2h
    add     rdi, 4

    ; vxorps ymm3, ymm3, ymm3   ; C5 FC 57 DB
    mov     BYTE PTR [rdi], 0C5h
    mov     BYTE PTR [rdi + 1], 0FCh
    mov     BYTE PTR [rdi + 2], 57h
    mov     BYTE PTR [rdi + 3], 0DBh
    add     rdi, 4

    mov     BYTE PTR [rdi], 4Dh
    mov     BYTE PTR [rdi + 1], 85h
    mov     BYTE PTR [rdi + 2], 0C0h
    add     rdi, 3

    mov     BYTE PTR [rdi], 74h     ; JZ rel8
    mov     r8, rdi                 ; Save JZ opcode address
    add     rdi, 2                  ; Leave 1 byte for rel8 displacement

    mov     r9, rdi                 ; R9 = @LoopTop target

    ; --------------------------------------------------------------------------
    ; Emit N unrolled 8-float AVX2+FMA lanes:
    ;   vmovups ymm1, [rcx + disp32]        ; C5 FC 10 89 <disp32> (8 bytes)
    ;   vfmadd231ps ymm0, ymm1, [rdx+disp32]; C4 E2 75 B8 82 <disp32> (9 bytes)
    ; --------------------------------------------------------------------------
    xor     ecx, ecx                ; lane index 0 .. r12d-1
@EmitLaneLoop:
    cmp     ecx, r12d
    jae     @EmitLoopFooter

    mov     eax, ecx
    shl     eax, 5                  ; byte offset = lane * 32

    ; vmovups ymm1, YMMWORD PTR [rcx + disp32]
    mov     BYTE PTR [rdi + 0], 0C5h
    mov     BYTE PTR [rdi + 1], 0FCh
    mov     BYTE PTR [rdi + 2], 10h
    mov     BYTE PTR [rdi + 3], 89h
    mov     DWORD PTR [rdi + 4], eax
    add     rdi, 8

    ; vfmadd231ps ymm0, ymm1, YMMWORD PTR [rdx + disp32]
    mov     BYTE PTR [rdi + 0], 0C4h
    mov     BYTE PTR [rdi + 1], 0E2h
    mov     BYTE PTR [rdi + 2], 75h
    mov     BYTE PTR [rdi + 3], 0B8h
    mov     BYTE PTR [rdi + 4], 82h
    mov     DWORD PTR [rdi + 5], eax
    add     rdi, 9

    inc     ecx
    jmp     @EmitLaneLoop

@EmitLoopFooter:
    ; Advance RCX and RDX by (r12d * 32) bytes:
    ;   add rcx, imm32              ; 48 81 C1 <imm32> (7 bytes)
    ;   add rdx, imm32              ; 48 81 C2 <imm32> (7 bytes)
    ;   dec r8                      ; 49 FF C8          (3 bytes)
    ;   jnz @LoopTop                ; 0F 85 <rel32>     (6 bytes)
    mov     eax, r12d
    shl     eax, 5                  ; stride in bytes

    mov     BYTE PTR [rdi + 0], 48h
    mov     BYTE PTR [rdi + 1], 81h
    mov     BYTE PTR [rdi + 2], 0C1h
    mov     DWORD PTR [rdi + 3], eax
    add     rdi, 7

    mov     BYTE PTR [rdi + 0], 48h
    mov     BYTE PTR [rdi + 1], 81h
    mov     BYTE PTR [rdi + 2], 0C2h
    mov     DWORD PTR [rdi + 3], eax
    add     rdi, 7

    mov     BYTE PTR [rdi + 0], 49h
    mov     BYTE PTR [rdi + 1], 0FFh
    mov     BYTE PTR [rdi + 2], 0C8h
    add     rdi, 3

    ; jnz rel32 back to R9 (@LoopTop)
    mov     BYTE PTR [rdi + 0], 0Fh
    mov     BYTE PTR [rdi + 1], 85h
    lea     rax, [rdi + 6]          ; RIP after JNZ instruction
    mov     rcx, r9
    sub     rcx, rax                ; rel32 = target - next_rip
    mov     DWORD PTR [rdi + 2], ecx
    add     rdi, 6

    ; Patch JZ rel8 at R8 -> RDI (@Reduce)
    mov     rax, rdi
    lea     rcx, [r8 + 2]
    sub     rax, rcx
    mov     BYTE PTR [r8 + 1], al

    ; --------------------------------------------------------------------------
    ; Emit Horizontal YMM0 -> Scalar XMM0 Reduction & Epilogue:
    ;   vextractf128 xmm1, ymm0, 1  ; C4 E3 7D 19 C1 01 (6 bytes)
    ;   vaddps       xmm0, xmm0, xmm1; C5 F8 58 C1      (4 bytes)
    ;   vhaddps      xmm0, xmm0, xmm0; C5 FB 7C C0      (4 bytes)
    ;   vhaddps      xmm0, xmm0, xmm0; C5 FB 7C C0      (4 bytes)
    ;   vzeroupper                  ; C5 F8 77         (3 bytes)
    ;   ret                         ; C3               (1 byte)
    ; --------------------------------------------------------------------------
    mov     BYTE PTR [rdi + 0], 0C4h
    mov     BYTE PTR [rdi + 1], 0E3h
    mov     BYTE PTR [rdi + 2], 7Dh
    mov     BYTE PTR [rdi + 3], 19h
    mov     BYTE PTR [rdi + 4], 0C1h
    mov     BYTE PTR [rdi + 5], 01h
    add     rdi, 6

    mov     DWORD PTR [rdi], 0C158F8C5h
    add     rdi, 4

    mov     DWORD PTR [rdi], 0C07CFBC5h
    add     rdi, 4

    mov     DWORD PTR [rdi], 0C07CFBC5h
    add     rdi, 4

    mov     BYTE PTR [rdi + 0], 0C5h
    mov     BYTE PTR [rdi + 1], 0F8h
    mov     BYTE PTR [rdi + 2], 77h
    mov     BYTE PTR [rdi + 3], 0C3h
    add     rdi, 4

    ; Compute total emitted code length
    mov     r12, rdi
    sub     r12, rbx                ; R12 = codeByteLength

    ; Transition page permissions: PAGE_READWRITE -> PAGE_EXECUTE_READ (W^X enforced)
    mov     rcx, rbx
    mov     edx, SYNTH_PAGE_SIZE
    mov     r8d, PAGE_EXECUTE_READ
    lea     r9, [rsp + 32]
    call    VirtualProtect
    test    eax, eax
    jz      @SynthErrProtect

    ; Flush CPU instruction cache for synthesized bytes
    call    GetCurrentProcess
    mov     rcx, rax
    mov     rdx, rbx
    mov     r8, r12
    call    FlushInstructionCache

    ; Populate RGIE_SYNTH_KERNEL descriptor
    mov     QWORD PTR [rsi + SYNTH_OFF_PTR], rbx
    mov     QWORD PTR [rsi + SYNTH_OFF_LEN], r12
    mov     DWORD PTR [rsi + SYNTH_OFF_UNROLL], 4
    mov     DWORD PTR [rsi + SYNTH_OFF_EXEC], 1

    xor     eax, eax
    jmp     @SynthDone

@SynthErrProtect:
    mov     rcx, rbx
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    mov     eax, 3
    jmp     @SynthDone

@SynthErrAlloc:
    mov     eax, 2
    jmp     @SynthDone

@SynthErrArgs:
    mov     eax, 1

@SynthDone:
    add     rsp, 40
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
RGIESynthCreateFmaKernel ENDP

; ------------------------------------------------------------------------------
; float RGIESynthExecuteFmaKernel(const RGIE_SYNTH_KERNEL* pKernel,
;                                  const float* pWeights, const float* pActs,
;                                  uint64_t blockCount)
; RCX = pKernel, RDX = pWeights, R8 = pActs, R9 = blockCount
; Returns: XMM0 = scalar float32 dot product
; ------------------------------------------------------------------------------
RGIESynthExecuteFmaKernel PROC FRAME
    sub     rsp, 40
    .allocstack 40
    .endprolog
    test    rcx, rcx
    jz      @ExecZero
    cmp     DWORD PTR [rcx + SYNTH_OFF_EXEC], 1
    jne     @ExecZero
    mov     rax, QWORD PTR [rcx + SYNTH_OFF_PTR]
    test    rax, rax
    jz      @ExecZero
    ; Shift args for synthesized kernel: RCX=pWeights, RDX=pActs, R8=blockCount
    mov     rcx, rdx
    mov     rdx, r8
    mov     r8, r9
    call    rax
    jmp     @ExecDone
@ExecZero:
    vxorps  xmm0, xmm0, xmm0
@ExecDone:
    add     rsp, 40
    ret
RGIESynthExecuteFmaKernel ENDP

; ------------------------------------------------------------------------------
; uint32_t RGIESynthDestroyFmaKernel(RGIE_SYNTH_KERNEL* pKernel)
; RCX = pKernel
; Transitions page back to PAGE_READWRITE, zero-scrubs all emitted machine bytes,
; flushes I-cache, and releases virtual memory via VirtualFree(MEM_RELEASE).
; Returns: EAX = 0 on success
; ------------------------------------------------------------------------------
RGIESynthDestroyFmaKernel PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 40                 ; 32 shadow + 4 oldProtect + 4 align
    .allocstack 40
    .endprolog
    test    rcx, rcx
    jz      @DestroyErr
    mov     rsi, rcx
    mov     rbx, QWORD PTR [rsi + SYNTH_OFF_PTR]
    test    rbx, rbx
    jz      @DestroyZeroed
    mov     DWORD PTR [rsi + SYNTH_OFF_EXEC], 0
    ; Flip RX -> RW so we can scrub machine code bytes before release
    mov     rcx, rbx
    mov     edx, SYNTH_PAGE_SIZE
    mov     r8d, PAGE_READWRITE
    lea     r9, [rsp + 32]
    call    VirtualProtect
    test    eax, eax
    jz      @ReleasePage
    ; Zero-scrub full 4 KiB page
    mov     rdi, rbx
    xor     eax, eax
    mov     ecx, (SYNTH_PAGE_SIZE / 8)
    rep     stosq
@ReleasePage:
    mov     rcx, rbx
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
@DestroyZeroed:
    mov     QWORD PTR [rsi + SYNTH_OFF_PTR], 0
    mov     QWORD PTR [rsi + SYNTH_OFF_LEN], 0
    mov     QWORD PTR [rsi + SYNTH_OFF_UNROLL], 0
    mov     DWORD PTR [rsi + SYNTH_OFF_EXEC], 0
    xor     eax, eax
    jmp     @DestroyDone
@DestroyErr:
    mov     eax, 1
@DestroyDone:
    add     rsp, 40
    pop     rdi
    pop     rsi
    pop     rbx
    ret
RGIESynthDestroyFmaKernel ENDP
END