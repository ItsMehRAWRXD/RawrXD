; ==============================================================================
; File: src/asm/rgie/rgie_universal_deep2_host.asm
; Zero-CRT x64 MASM64 Drop-In: Universal Deep2 Host with Single/Dual-GPU RAMF Gate
; Dependencies: kernel32.lib + rgie_gpu_dual_cert.obj
; ==============================================================================

OPTION CASEMAP:NONE

EXTERN RGIECertifySingleAndDualGpu : PROC

PUBLIC RGIEUniversalDeep2HostExecute

; ==============================================================================
; Structure Offsets
; ==============================================================================
; DEEP2_EXEC_CONTEXT (128 bytes)
; uint32_t ContextMagic         -> 0   ('D2CX' = 58433244h)
; uint32_t StructSize           -> 4   (128)
; uint64_t ModelSlicePtr        -> 8
; uint64_t ModelSliceBytes      -> 16
; uint64_t OutputBufferPtr      -> 24
; uint64_t OutputBufferBytes    -> 32
; uint64_t GpuCertReportPtr     -> 40  (Points to 128-byte RGIE_GPU_CERT_REPORT)
; uint64_t StreamCallbackPtr    -> 48  (uint32_t (*fn)(DEEP2_EXEC_CONTEXT*))
; uint32_t ActiveGpuCount       -> 56
; uint32_t DualGpuActive        -> 60
; uint32_t SplitBasisPoints     -> 64
; uint32_t LastStatusCode       -> 68
; uint64_t HardwareFingerprint  -> 72
; uint64_t PrimaryVramQuota     -> 80
; uint64_t SecondaryVramQuota   -> 88
; uint8_t  Reserved[32]         -> 96..127

DEEP2_CTX_MAGIC                 EQU 58433244h
DEEP2_CTX_SIZE                  EQU 128

D2_OFF_MAGIC                    EQU 0
D2_OFF_SIZE                     EQU 4
D2_OFF_SLICE_PTR                EQU 8
D2_OFF_SLICE_BYTES              EQU 16
D2_OFF_OUT_PTR                  EQU 24
D2_OFF_OUT_BYTES                EQU 32
D2_OFF_CERT_PTR                 EQU 40
D2_OFF_CALLBACK_PTR             EQU 48
D2_OFF_GPU_COUNT                EQU 56
D2_OFF_DUAL_ACTIVE              EQU 60
D2_OFF_SPLIT_BPS                EQU 64
D2_OFF_STATUS                   EQU 68
D2_OFF_FINGERPRINT              EQU 72
D2_OFF_PRI_QUOTA                EQU 80
D2_OFF_SEC_QUOTA                EQU 88

; RGIE_GPU_CERT_REPORT Offsets (matching rgie_gpu_dual_cert.asm)
CERT_OFF_GPU_COUNT              EQU 8
CERT_OFF_DUAL_CERT              EQU 12
CERT_OFF_SPLIT_BPS              EQU 20
CERT_OFF_PRI_VRAM               EQU 24
CERT_OFF_SEC_VRAM               EQU 32
CERT_OFF_FINGERPRINT            EQU 48

; ==============================================================================
; Code Section
; ==============================================================================
.CODE

; ------------------------------------------------------------------------------
; uint32_t RGIEUniversalDeep2HostExecute(DEEP2_EXEC_CONTEXT* pCtx)
; RCX = pointer to 128-byte DEEP2_EXEC_CONTEXT
; Returns: EAX = 0 on success, nonzero error code on validation/cert/dispatch failure
; ------------------------------------------------------------------------------
RGIEUniversalDeep2HostExecute PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 160                ; 32 shadow + 128 inline fallback cert report
    .allocstack 160
    .endprolog

    test    rcx, rcx
    jz      @ErrInvalidCtx

    mov     rbx, rcx                ; RBX = pCtx

    ; Validate Magic & StructSize
    cmp     DWORD PTR [rbx + D2_OFF_MAGIC], DEEP2_CTX_MAGIC
    jne     @ErrInvalidCtx
    cmp     DWORD PTR [rbx + D2_OFF_SIZE], DEEP2_CTX_SIZE
    jb      @ErrInvalidCtx

    ; Validate StreamCallbackPtr
    mov     rax, QWORD PTR [rbx + D2_OFF_CALLBACK_PTR]
    test    rax, rax
    jz      @ErrMissingCallback

    ; Use caller's GpuCertReportPtr if provided, else use stack-allocated 128B buffer
    mov     rsi, QWORD PTR [rbx + D2_OFF_CERT_PTR]
    test    rsi, rsi
    jnz     @RunCert
    lea     rsi, [rsp + 32]
    mov     QWORD PTR [rbx + D2_OFF_CERT_PTR], rsi

@RunCert:
    mov     rcx, rsi
    call    RGIECertifySingleAndDualGpu
    test    eax, eax
    jnz     @ErrCertFailed

    ; Bind certified topology & VRAM quotas into DEEP2_EXEC_CONTEXT
    mov     eax, DWORD PTR [rsi + CERT_OFF_GPU_COUNT]
    mov     DWORD PTR [rbx + D2_OFF_GPU_COUNT], eax

    mov     eax, DWORD PTR [rsi + CERT_OFF_DUAL_CERT]
    mov     DWORD PTR [rbx + D2_OFF_DUAL_ACTIVE], eax

    mov     eax, DWORD PTR [rsi + CERT_OFF_SPLIT_BPS]
    mov     DWORD PTR [rbx + D2_OFF_SPLIT_BPS], eax

    mov     rax, QWORD PTR [rsi + CERT_OFF_FINGERPRINT]
    mov     QWORD PTR [rbx + D2_OFF_FINGERPRINT], rax

    ; Apply 85% safe VRAM ceiling per GPU (quota = (vram * 85) / 100)
    mov     rax, QWORD PTR [rsi + CERT_OFF_PRI_VRAM]
    mov     rcx, 85
    mul     rcx
    mov     rcx, 100
    div     rcx
    mov     QWORD PTR [rbx + D2_OFF_PRI_QUOTA], rax

    mov     rax, QWORD PTR [rsi + CERT_OFF_SEC_VRAM]
    mov     rcx, 85
    mul     rcx
    mov     rcx, 100
    div     rcx
    mov     QWORD PTR [rbx + D2_OFF_SEC_QUOTA], rax

    ; Dispatch Deep2 stream execution callback: uint32_t (*fn)(DEEP2_EXEC_CONTEXT*)
    mov     rcx, rbx
    mov     rax, QWORD PTR [rbx + D2_OFF_CALLBACK_PTR]
    call    rax
    mov     DWORD PTR [rbx + D2_OFF_STATUS], eax
    jmp     @Done

@ErrInvalidCtx:
    mov     eax, 1001
    jmp     @Done

@ErrMissingCallback:
    mov     DWORD PTR [rbx + D2_OFF_STATUS], 1002
    mov     eax, 1002
    jmp     @Done

@ErrCertFailed:
    mov     DWORD PTR [rbx + D2_OFF_STATUS], eax

@Done:
    add     rsp, 160
    pop     rdi
    pop     rsi
    pop     rbx
    ret
RGIEUniversalDeep2HostExecute ENDP

END