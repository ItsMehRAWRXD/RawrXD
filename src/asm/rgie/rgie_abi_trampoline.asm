; ==============================================================================
; File: src/asm/rgie/rgie_abi_trampoline.asm
; Zero-CRT x64 MASM64 Drop-In: Windows x64 ABI Call & Register Guard Trampoline
; Dependencies: None
; ==============================================================================

OPTION CASEMAP:NONE

PUBLIC RGIEAbiInvokeVerified4

; ==============================================================================
; ABI Violation Bitmask Flags
; ==============================================================================
ABI_ERR_GPR_CLOBBER             EQU 00000001h
ABI_ERR_XMM_CLOBBER             EQU 00000002h
ABI_ERR_DIR_FLAG_SET            EQU 00000004h
ABI_ERR_RSP_MISALIGNED          EQU 00000008h

; ==============================================================================
; Code Section
; ==============================================================================
.CODE

; ------------------------------------------------------------------------------
; uint32_t RGIEAbiInvokeVerified4(void* pTargetFn,
;                                 uint64_t arg1, uint64_t arg2,
;                                 uint64_t arg3, uint64_t arg4,
;                                 uint64_t* pOutReturnValue)
; RCX = pTargetFn
; RDX = arg1
; R8  = arg2
; R9  = arg3
; [rsp + 40] = arg4 (5th stack arg on entry before pushes)
; [rsp + 48] = pOutReturnValue (6th stack arg on entry before pushes)
;
; Snapshots all Windows x64 callee-saved GPRs (RBX, RBP, RSI, RDI, R12..R15),
; all callee-saved XMMs (XMM6..XMM15), RSP, and RFLAGS.DF around calling pTargetFn.
; Returns: EAX = 0 if target obeyed 100% of Windows x64 ABI rules,
;                nonzero bitmask of ABI_ERR_* if any register/flag was corrupted.
; ------------------------------------------------------------------------------
RGIEAbiInvokeVerified4 PROC FRAME
    push    rbx
    .pushreg rbx
    push    rbp
    .pushreg rbp
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    push    r14
    .pushreg r14
    push    r15
    .pushreg r15
    ; 8 pushes = 64 bytes; allocate 280 bytes -> total frame = 344 bytes (16B aligned after call)
    sub     rsp, 280
    .allocstack 280

    ; Save callee-saved XMM6..XMM15 at [rsp + 112 .. rsp + 271]
    vmovdqu XMMWORD PTR [rsp + 112], xmm6
    .savexmm128 xmm6, 112
    vmovdqu XMMWORD PTR [rsp + 128], xmm7
    .savexmm128 xmm7, 128
    vmovdqu XMMWORD PTR [rsp + 144], xmm8
    .savexmm128 xmm8, 144
    vmovdqu XMMWORD PTR [rsp + 160], xmm9
    .savexmm128 xmm9, 160
    vmovdqu XMMWORD PTR [rsp + 176], xmm10
    .savexmm128 xmm10, 176
    vmovdqu XMMWORD PTR [rsp + 192], xmm11
    .savexmm128 xmm11, 192
    vmovdqu XMMWORD PTR [rsp + 208], xmm12
    .savexmm128 xmm12, 208
    vmovdqu XMMWORD PTR [rsp + 224], xmm13
    .savexmm128 xmm13, 224
    vmovdqu XMMWORD PTR [rsp + 240], xmm14
    .savexmm128 xmm14, 240
    vmovdqu XMMWORD PTR [rsp + 256], xmm15
    .savexmm128 xmm15, 256
    .endprolog

    ; Entry stack offset from current RSP = 280 + 64 = 344
    ; Entry arg4 is at [rsp + 344 + 40] = [rsp + 384]
    ; Entry pOutReturnValue is at [rsp + 344 + 48] = [rsp + 392]

    test    rcx, rcx
    jz      @AbiNullTarget

    ; Snapshot pre-call GPRs at [rsp + 32 .. rsp + 103]
    mov     QWORD PTR [rsp + 32], rbx
    mov     QWORD PTR [rsp + 40], rbp
    mov     QWORD PTR [rsp + 48], rsi
    mov     QWORD PTR [rsp + 56], rdi
    mov     QWORD PTR [rsp + 64], r12
    mov     QWORD PTR [rsp + 72], r13
    mov     QWORD PTR [rsp + 80], r14
    mov     QWORD PTR [rsp + 88], r15
    mov     QWORD PTR [rsp + 96], rsp

    ; Clear direction flag before call per Windows x64 ABI
    cld

    ; Prepare target call:
    ;   target_fn = RCX -> RAX
    ;   target_arg1 (RDX) -> RCX
    ;   target_arg2 (R8)  -> RDX
    ;   target_arg3 (R9)  -> R8
    ;   target_arg4 ([rsp + 384]) -> R9
    mov     rax, rcx
    mov     rcx, rdx
    mov     rdx, r8
    mov     r8, r9
    mov     r9, QWORD PTR [rsp + 384]
    call    rax

    ; Save target return value (RAX) at [rsp + 104]
    mov     QWORD PTR [rsp + 104], rax

    ; Capture post-call RFLAGS immediately before modifying flags
    pushfq
    pop     r10                     ; R10 = post-call RFLAGS

    xor     r11d, r11d              ; R11D = accumulated ABI violation mask

    ; 1. Verify Direction Flag (DF, bit 10 = 0x400) is 0
    test    r10, 0400h
    jz      @CheckRsp
    or      r11d, ABI_ERR_DIR_FLAG_SET
    cld                             ; Restore DF=0 immediately

@CheckRsp:
    ; 2. Verify RSP matches snapshot [rsp + 96]
    cmp     rsp, QWORD PTR [rsp + 96]
    je      @CheckGprs
    or      r11d, ABI_ERR_RSP_MISALIGNED
    mov     rsp, QWORD PTR [rsp + 96]

@CheckGprs:
    ; 3. Verify all 8 callee-saved GPRs
    cmp     rbx, QWORD PTR [rsp + 32]
    jne     @GprClobbered
    cmp     rbp, QWORD PTR [rsp + 40]
    jne     @GprClobbered
    cmp     rsi, QWORD PTR [rsp + 48]
    jne     @GprClobbered
    cmp     rdi, QWORD PTR [rsp + 56]
    jne     @GprClobbered
    cmp     r12, QWORD PTR [rsp + 64]
    jne     @GprClobbered
    cmp     r13, QWORD PTR [rsp + 72]
    jne     @GprClobbered
    cmp     r14, QWORD PTR [rsp + 80]
    jne     @GprClobbered
    cmp     r15, QWORD PTR [rsp + 88]
    je      @CheckXmms

@GprClobbered:
    or      r11d, ABI_ERR_GPR_CLOBBER

@CheckXmms:
    ; 4. Verify XMM6..XMM15 (compare 128-bit equality via VPCMPEQB + VPMOVMSKB == 0xFFFF)
    vpcmpeqb xmm0, xmm6, XMMWORD PTR [rsp + 112]
    vpmovmskb eax, xmm0
    cmp     eax, 0FFFFh
    jne     @XmmClobbered

    vpcmpeqb xmm0, xmm7, XMMWORD PTR [rsp + 128]
    vpmovmskb eax, xmm0
    cmp     eax, 0FFFFh
    jne     @XmmClobbered

    vpcmpeqb xmm0, xmm8, XMMWORD PTR [rsp + 144]
    vpmovmskb eax, xmm0
    cmp     eax, 0FFFFh
    jne     @XmmClobbered

    vpcmpeqb xmm0, xmm9, XMMWORD PTR [rsp + 160]
    vpmovmskb eax, xmm0
    cmp     eax, 0FFFFh
    jne     @XmmClobbered

    vpcmpeqb xmm0, xmm10, XMMWORD PTR [rsp + 176]
    vpmovmskb eax, xmm0
    cmp     eax, 0FFFFh
    jne     @XmmClobbered

    vpcmpeqb xmm0, xmm11, XMMWORD PTR [rsp + 192]
    vpmovmskb eax, xmm0
    cmp     eax, 0FFFFh
    jne     @XmmClobbered

    vpcmpeqb xmm0, xmm12, XMMWORD PTR [rsp + 208]
    vpmovmskb eax, xmm0
    cmp     eax, 0FFFFh
    jne     @XmmClobbered

    vpcmpeqb xmm0, xmm13, XMMWORD PTR [rsp + 224]
    vpmovmskb eax, xmm0
    cmp     eax, 0FFFFh
    jne     @XmmClobbered

    vpcmpeqb xmm0, xmm14, XMMWORD PTR [rsp + 240]
    vpmovmskb eax, xmm0
    cmp     eax, 0FFFFh
    jne     @XmmClobbered

    vpcmpeqb xmm0, xmm15, XMMWORD PTR [rsp + 256]
    vpmovmskb eax, xmm0
    cmp     eax, 0FFFFh
    je      @StoreOutRet

@XmmClobbered:
    or      r11d, ABI_ERR_XMM_CLOBBER

@StoreOutRet:
    mov     rdx, QWORD PTR [rsp + 392]  ; pOutReturnValue
    test    rdx, rdx
    jz      @FinishAbi
    mov     rax, QWORD PTR [rsp + 104]
    mov     QWORD PTR [rdx], rax

@FinishAbi:
    mov     eax, r11d
    jmp     @Epilogue

@AbiNullTarget:
    mov     eax, 0FFFFFFFFh

@Epilogue:
    ; Always restore clean callee-saved XMMs & GPRs before returning to caller
    vmovdqu xmm6,  XMMWORD PTR [rsp + 112]
    vmovdqu xmm7,  XMMWORD PTR [rsp + 128]
    vmovdqu xmm8,  XMMWORD PTR [rsp + 144]
    vmovdqu xmm9,  XMMWORD PTR [rsp + 160]
    vmovdqu xmm10, XMMWORD PTR [rsp + 176]
    vmovdqu xmm11, XMMWORD PTR [rsp + 192]
    vmovdqu xmm12, XMMWORD PTR [rsp + 208]
    vmovdqu xmm13, XMMWORD PTR [rsp + 224]
    vmovdqu xmm14, XMMWORD PTR [rsp + 240]
    vmovdqu xmm15, XMMWORD PTR [rsp + 256]

    mov     rbx, QWORD PTR [rsp + 32]
    mov     rbp, QWORD PTR [rsp + 40]
    mov     rsi, QWORD PTR [rsp + 48]
    mov     rdi, QWORD PTR [rsp + 56]
    mov     r12, QWORD PTR [rsp + 64]
    mov     r13, QWORD PTR [rsp + 72]
    mov     r14, QWORD PTR [rsp + 80]
    mov     r15, QWORD PTR [rsp + 88]

    add     rsp, 280
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbp
    pop     rbx
    ret
RGIEAbiInvokeVerified4 ENDP

END