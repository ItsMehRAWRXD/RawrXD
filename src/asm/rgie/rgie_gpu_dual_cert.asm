; ==============================================================================
; File: src/asm/rgie/rgie_gpu_dual_cert.asm
; Zero-CRT x64 MASM64 Drop-In: Single & Dual-GPU RAMF Residency Certifier
; Dependencies: kernel32.lib only (dynamically resolves dxgi.dll & vulkan-1.dll)
; ==============================================================================

OPTION CASEMAP:NONE

; Win32 API Imports (kernel32.lib)
EXTERN LoadLibraryA     : PROC
EXTERN GetProcAddress   : PROC
EXTERN FreeLibrary      : PROC
EXTERN GetProcessHeap   : PROC
EXTERN HeapAlloc        : PROC
EXTERN HeapFree         : PROC

; Public Exports
PUBLIC RGIECertifySingleAndDualGpu
PUBLIC RGIEComputeSplitBasisPoints
PUBLIC RGIEComputeAdapterFingerprint

; ==============================================================================
; ABI Constants & Offsets
; ==============================================================================
HEAP_ZERO_MEMORY                EQU 00000008h
S_OK                            EQU 00000000h
DXGI_ERROR_NOT_FOUND            EQU 887A0002h
DXGI_ADAPTER_FLAG_SOFTWARE      EQU 00000002h

; IDXGIFactory1 COM VTable Offsets (x64: 8 bytes per slot)
; 0:QueryInterface, 1:AddRef, 2:Release, 7:EnumAdapters, 12:EnumAdapters1
VTBL_IUNKNOWN_RELEASE           EQU 16          ; slot 2 * 8
VTBL_IDXGIFACTORY1_ENUMADAPTERS1 EQU 96         ; slot 12 * 8

; IDXGIAdapter1 COM VTable Offsets
; 10:GetDesc1
VTBL_IDXGIADAPTER1_GETDESC1     EQU 80          ; slot 10 * 8

; DXGI_ADAPTER_DESC1 Layout (x64, total 312 bytes)
; WCHAR Description[128]        -> offset 0   (256 bytes)
; UINT VendorId                 -> offset 256 (4 bytes)
; UINT DeviceId                 -> offset 260 (4 bytes)
; UINT SubSysId                 -> offset 264 (4 bytes)
; UINT Revision                 -> offset 268 (4 bytes)
; SIZE_T DedicatedVideoMemory   -> offset 272 (8 bytes)
; SIZE_T DedicatedSystemMemory  -> offset 280 (8 bytes)
; SIZE_T SharedSystemMemory     -> offset 288 (8 bytes)
; LUID AdapterLuid              -> offset 296 (8 bytes)
; UINT Flags                    -> offset 304 (4 bytes)
SIZEOF_DXGI_ADAPTER_DESC1       EQU 312
OFF_DESC1_VENDOR_ID             EQU 256
OFF_DESC1_DEVICE_ID             EQU 260
OFF_DESC1_DEDICATED_VRAM        EQU 272
OFF_DESC1_ADAPTER_LUID          EQU 296
OFF_DESC1_FLAGS                 EQU 304

; RGIE_GPU_CERT_REPORT Layout (128 bytes, 16-byte aligned)
; uint32_t Magic                -> 0   ('RGC2' = 32434752h)
; uint32_t Version              -> 4   (2)
; uint32_t HardwareGpuCount     -> 8
; uint32_t DualGpuCertified     -> 12  (1 if >= 2 hardware GPUs & Vulkan OK)
; uint32_t VulkanValidated      -> 16
; uint32_t SplitBasisPoints     -> 20  (Primary share in 0..10000 bps)
; uint64_t PrimaryVramBytes     -> 24
; uint64_t SecondaryVramBytes   -> 32
; uint64_t TotalVramBytes       -> 40
; uint64_t CombinedFingerprint  -> 48
; uint32_t PrimaryVendorId      -> 56
; uint32_t PrimaryDeviceId      -> 60
; uint32_t SecondaryVendorId    -> 64
; uint32_t SecondaryDeviceId    -> 68
; uint32_t ParityChecksum       -> 72
; uint32_t StatusCode           -> 76  (0 = OK)
; uint8_t  Reserved[48]         -> 80..127
RGIE_CERT_MAGIC                 EQU 32434752h
RGIE_CERT_VERSION               EQU 2

CERT_OFF_MAGIC                  EQU 0
CERT_OFF_VERSION                EQU 4
CERT_OFF_GPU_COUNT              EQU 8
CERT_OFF_DUAL_CERT              EQU 12
CERT_OFF_VK_VALID               EQU 16
CERT_OFF_SPLIT_BPS              EQU 20
CERT_OFF_PRI_VRAM               EQU 24
CERT_OFF_SEC_VRAM               EQU 32
CERT_OFF_TOT_VRAM               EQU 40
CERT_OFF_FINGERPRINT            EQU 48
CERT_OFF_PRI_VEN                EQU 56
CERT_OFF_PRI_DEV                EQU 60
CERT_OFF_SEC_VEN                EQU 64
CERT_OFF_SEC_DEV                EQU 68
CERT_OFF_PARITY                 EQU 72
CERT_OFF_STATUS                 EQU 76

; ==============================================================================
; Read-Only Data
; ==============================================================================
.CONST
ALIGN 16
szDxgiDll               DB "dxgi.dll", 0
szCreateDXGIFactory1    DB "CreateDXGIFactory1", 0
szVulkanDll             DB "vulkan-1.dll", 0
szVkCreateInstance      DB "vkCreateInstance", 0

; IID_IDXGIFactory1 = {770aae78-f26f-4dba-a829-253c83d1b387}
ALIGN 16
IID_IDXGIFactory1       DD 770aae78h
                        DW 0f26fh, 04dbah
                        DB 0a8h, 029h, 025h, 03ch, 083h, 0d1h, 0b3h, 087h

; ==============================================================================
; Code Section
; ==============================================================================
.CODE

; ------------------------------------------------------------------------------
; uint32_t RGIEComputeSplitBasisPoints(uint64_t primaryVram, uint64_t secondaryVram)
; RCX = primaryVram, RDX = secondaryVram
; Returns: EAX = primary VRAM share in basis points (0..10000)
; Example: 32 GiB + 16 GiB -> (32 * 10000) / 48 = 6666 bps
; ------------------------------------------------------------------------------
RGIEComputeSplitBasisPoints PROC FRAME
    .ENDPROLOG
    mov     rax, rcx
    add     rax, rdx
    jc      @OverflowFallback
    test    rax, rax
    jz      @ZeroFallback

    ; Scale down by 20 bits (MiB) if primaryVram > 2^48 to prevent 64-bit mul overflow
    mov     r8, rcx
    mov     r9, rax
    mov     r10, 0001000000000000h
    cmp     r8, r10
    jb      @DoExactDiv
    shr     r8, 20
    shr     r9, 20
    test    r9, r9
    jz      @ZeroFallback

@DoExactDiv:
    mov     rax, r8
    mov     r10, 10000
    mul     r10                     ; RDX:RAX = primary * 10000
    div     r9                      ; RAX = (primary * 10000) / total
    cmp     rax, 10000
    jbe     @Done
    mov     eax, 10000
@Done:
    ret

@OverflowFallback:
    mov     eax, 5000
    ret

@ZeroFallback:
    mov     eax, 10000
    ret
RGIEComputeSplitBasisPoints ENDP

; ------------------------------------------------------------------------------
; uint64_t RGIEComputeAdapterFingerprint(uint32_t vendorId, uint32_t deviceId,
;                                        uint64_t vramBytes, uint64_t luid)
; ECX = vendorId, EDX = deviceId, R8 = vramBytes, R9 = luid
; Returns: RAX = 64-bit FNV-1a deterministic hardware hash
; ------------------------------------------------------------------------------
RGIEComputeAdapterFingerprint PROC FRAME
    .ENDPROLOG
    mov     rax, 14695981039346656037   ; FNV-1a 64-bit offset basis
    mov     r10, 1099511628211          ; FNV-1a 64-bit prime

    ; Mix VendorId (4 bytes)
    mov     r11d, ecx
    mov     ecx, 4
@MixVen:
    movzx   edx, r11b
    xor     rax, rdx
    imul    rax, r10
    shr     r11d, 8
    dec     ecx
    jnz     @MixVen

    ; Mix DeviceId (4 bytes)
    mov     r11d, edx
    mov     ecx, 4
@MixDev:
    movzx   edx, r11b
    xor     rax, rdx
    imul    rax, r10
    shr     r11d, 8
    dec     ecx
    jnz     @MixDev

    ; Mix VRAM (8 bytes)
    mov     r11, r8
    mov     ecx, 8
@MixVram:
    movzx   edx, r11b
    xor     rax, rdx
    imul    rax, r10
    shr     r11, 8
    dec     ecx
    jnz     @MixVram

    ; Mix LUID (8 bytes)
    mov     r11, r9
    mov     ecx, 8
@MixLuid:
    movzx   edx, r11b
    xor     rax, rdx
    imul    rax, r10
    shr     r11, 8
    dec     ecx
    jnz     @MixLuid

    ret
RGIEComputeAdapterFingerprint ENDP

; ------------------------------------------------------------------------------
; uint32_t RGIECertifySingleAndDualGpu(void* pCertReport128)
; RCX = pointer to 128-byte RGIE_GPU_CERT_REPORT buffer
; Returns: EAX = 0 on success (1+ hardware GPUs verified), nonzero error code on failure
; Non-volatile registers preserved: RBX, RBP, RSI, RDI, R12, R13, R14, R15
; ------------------------------------------------------------------------------
RGIECertifySingleAndDualGpu PROC FRAME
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
    sub     rsp, 424                ; Shadow space (32) + locals (384) + 8 align
    .allocstack 424
    .endprolog

    ; Local Stack Frame Layout:
    ; [rsp + 32]  : hDxgi (8)
    ; [rsp + 40]  : pFactory (8)
    ; [rsp + 48]  : pAdapter (8)
    ; [rsp + 56]  : adapterIndex (4)
    ; [rsp + 60]  : hwGpuCount (4)
    ; [rsp + 64]  : desc1 buffer (312 bytes -> rsp+64 .. rsp+375)

    test    rcx, rcx
    jz      @ErrNullPtr

    mov     rbx, rcx                ; RBX = pCertReport128

    ; Zero-initialize 128-byte report buffer
    mov     rdi, rbx
    xor     eax, eax
    mov     ecx, 16
    rep     stosq

    mov     DWORD PTR [rbx + CERT_OFF_MAGIC], RGIE_CERT_MAGIC
    mov     DWORD PTR [rbx + CERT_OFF_VERSION], RGIE_CERT_VERSION

    ; Load dxgi.dll
    lea     rcx, szDxgiDll
    call    LoadLibraryA
    test    rax, rax
    jz      @ErrDxgiLoad
    mov     [rsp + 32], rax         ; hDxgi

    mov     rcx, rax
    lea     rdx, szCreateDXGIFactory1
    call    GetProcAddress
    test    rax, rax
    jz      @ErrDxgiProc

    ; CreateDXGIFactory1(&IID_IDXGIFactory1, &pFactory)
    lea     rcx, IID_IDXGIFactory1
    lea     rdx, [rsp + 40]
    call    rax
    test    eax, eax
    js      @ErrCreateFactory

    xor     r12d, r12d              ; R12D = DXGI adapter index
    xor     r13d, r13d              ; R13D = Hardware GPU count
    xor     r14, r14                ; R14  = Primary VRAM
    xor     r15, r15                ; R15  = Secondary VRAM
    mov     rsi, 14695981039346656037 ; RSI = Combined fingerprint accumulator

@EnumLoop:
    mov     rcx, [rsp + 40]         ; pFactory
    mov     edx, r12d               ; Adapter index
    lea     r8, [rsp + 48]          ; &pAdapter
    mov     rax, [rcx]              ; pFactory->lpVtbl
    call    QWORD PTR [rax + VTBL_IDXGIFACTORY1_ENUMADAPTERS1]
    cmp     eax, DXGI_ERROR_NOT_FOUND
    je      @EnumDone
    test    eax, eax
    js      @EnumDone
    ; pAdapter->GetDesc1(&desc1)
    mov     rcx, [rsp + 48]
    lea     rdx, [rsp + 64]
    mov     rax, [rcx]
    call    QWORD PTR [rax + VTBL_IDXGIADAPTER1_GETDESC1]
    mov     edi, eax                ; Save HRESULT
    ; Release pAdapter immediately after GetDesc1
    mov     rcx, [rsp + 48]
    mov     rax, [rcx]
    call    QWORD PTR [rax + VTBL_IUNKNOWN_RELEASE]
    test    edi, edi
    js      @NextAdapter
    ; Filter out WARP / software adapters
    mov     eax, DWORD PTR [rsp + 64 + OFF_DESC1_FLAGS]
    test    eax, DXGI_ADAPTER_FLAG_SOFTWARE
    jnz     @NextAdapter
    ; Filter out zero-VRAM display-only stubs
    mov     r8, QWORD PTR [rsp + 64 + OFF_DESC1_DEDICATED_VRAM]
    test    r8, r8
    jz      @NextAdapter
    ; Compute per-adapter fingerprint
    mov     ecx, DWORD PTR [rsp + 64 + OFF_DESC1_VENDOR_ID]
    mov     edx, DWORD PTR [rsp + 64 + OFF_DESC1_DEVICE_ID]
    mov     r9, QWORD PTR [rsp + 64 + OFF_DESC1_ADAPTER_LUID]
    call    RGIEComputeAdapterFingerprint
    xor     rsi, rax                ; Fold into combined fingerprint
    mov     r8, QWORD PTR [rsp + 64 + OFF_DESC1_DEDICATED_VRAM]
    mov     ecx, DWORD PTR [rsp + 64 + OFF_DESC1_VENDOR_ID]
    mov     edx, DWORD PTR [rsp + 64 + OFF_DESC1_DEVICE_ID]
    ; Rank top-2 discrete/hardware GPUs by DedicatedVideoMemory
    cmp     r8, r14
    jbe     @CheckSecondary
    ; Promote current Primary -> Secondary, new -> Primary
    mov     r15, r14
    mov     eax, DWORD PTR [rbx + CERT_OFF_PRI_VEN]
    mov     DWORD PTR [rbx + CERT_OFF_SEC_VEN], eax
    mov     eax, DWORD PTR [rbx + CERT_OFF_PRI_DEV]
    mov     DWORD PTR [rbx + CERT_OFF_SEC_DEV], eax
    mov     r14, r8
    mov     DWORD PTR [rbx + CERT_OFF_PRI_VEN], ecx
    mov     DWORD PTR [rbx + CERT_OFF_PRI_DEV], edx
    jmp     @CountIncrement
@CheckSecondary:
    cmp     r8, r15
    jbe     @CountIncrement
    mov     r15, r8
    mov     DWORD PTR [rbx + CERT_OFF_SEC_VEN], ecx
    mov     DWORD PTR [rbx + CERT_OFF_SEC_DEV], edx
@CountIncrement:
    inc     r13d
@NextAdapter:
    inc     r12d
    jmp     @EnumLoop
@EnumDone:
    ; Release pFactory
    mov     rcx, [rsp + 40]
    test    rcx, rcx
    jz      @SkipFactoryRelease
    mov     rax, [rcx]
    call    QWORD PTR [rax + VTBL_IUNKNOWN_RELEASE]
@SkipFactoryRelease:
    ; Free dxgi.dll
    mov     rcx, [rsp + 32]
    call    FreeLibrary
    ; Verify at least 1 hardware GPU found
    test    r13d, r13d
    jz      @ErrNoHardwareGpu
    ; Probe Vulkan runtime presence (vulkan-1.dll -> vkCreateInstance)
    xor     edi, edi                ; EDI = VulkanValidated (0 or 1)
    lea     rcx, szVulkanDll
    call    LoadLibraryA
    test    rax, rax
    jz      @StoreReport
    mov     rbp, rax                ; RBP = hVulkan
    mov     rcx, rax
    lea     rdx, szVkCreateInstance
    call    GetProcAddress
    test    rax, rax
    setnz   dil
    mov     rcx, rbp
    call    FreeLibrary
@StoreReport:
    mov     DWORD PTR [rbx + CERT_OFF_GPU_COUNT], r13d
    mov     DWORD PTR [rbx + CERT_OFF_VK_VALID], edi
    mov     QWORD PTR [rbx + CERT_OFF_PRI_VRAM], r14
    mov     QWORD PTR [rbx + CERT_OFF_SEC_VRAM], r15
    mov     rax, r14
    add     rax, r15
    mov     QWORD PTR [rbx + CERT_OFF_TOT_VRAM], rax
    mov     QWORD PTR [rbx + CERT_OFF_FINGERPRINT], rsi
    ; Compute VRAM-proportional SplitBasisPoints
    mov     rcx, r14
    mov     rdx, r15
    call    RGIEComputeSplitBasisPoints
    mov     DWORD PTR [rbx + CERT_OFF_SPLIT_BPS], eax
    ; DualGpuCertified = 1 iff HardwareGpuCount >= 2 AND VulkanValidated == 1
    xor     eax, eax
    cmp     r13d, 2
    jb      @SetDualFlag
    test    edi, edi
    jz      @SetDualFlag
    mov     eax, 1
@SetDualFlag:
    mov     DWORD PTR [rbx + CERT_OFF_DUAL_CERT], eax
    ; Compute 32-bit XOR parity checksum over fields [0..71]
    xor     eax, eax
    mov     ecx, 18                 ; 18 DWORDs = 72 bytes
    xor     edx, edx
@ParityLoop:
    xor     eax, DWORD PTR [rbx + rdx*4]
    inc     edx
    dec     ecx
    jnz     @ParityLoop
    mov     DWORD PTR [rbx + CERT_OFF_PARITY], eax
    mov     DWORD PTR [rbx + CERT_OFF_STATUS], 0
    xor     eax, eax                ; Return 0 (CERTIFIED)
    jmp     @Epilogue
@ErrNullPtr:
    mov     eax, 1
    jmp     @Epilogue
@ErrDxgiLoad:
    mov     DWORD PTR [rbx + CERT_OFF_STATUS], 2
    mov     eax, 2
    jmp     @Epilogue
@ErrDxgiProc:
    mov     rcx, [rsp + 32]
    call    FreeLibrary
    mov     DWORD PTR [rbx + CERT_OFF_STATUS], 3
    mov     eax, 3
    jmp     @Epilogue
@ErrCreateFactory:
    mov     rcx, [rsp + 32]
    call    FreeLibrary
    mov     DWORD PTR [rbx + CERT_OFF_STATUS], 4
    mov     eax, 4
    jmp     @Epilogue
@ErrNoHardwareGpu:
    mov     DWORD PTR [rbx + CERT_OFF_STATUS], 5
    mov     eax, 5
@Epilogue:
    add     rsp, 424
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbp
    pop     rbx
    ret
RGIECertifySingleAndDualGpu ENDP
END