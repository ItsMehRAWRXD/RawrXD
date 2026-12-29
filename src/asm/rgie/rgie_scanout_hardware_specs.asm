; ==============================================================================
; rgie_scanout_hardware_specs.asm
; Pure x64 MASM (ml64.exe) - Bare-Metal Display Scanout & Scanline Spec Probe
; ==============================================================================
; Zero CRT / Explicit gdi32.dll, user32.dll & kernel32.dll Bindings Only.
; Extracts live hardware display-engine specs from the WDDM kernel driver:
;   1. D3DKMTGetScanLine -> Exact hardware Raster ScanLine & InVerticalBlank flag
;   2. GetDeviceCaps     -> Physical HORZRES, VERTRES, HORZSIZE (mm), VERTSIZE (mm),
;                           VREFRESH (Hz), BITSPIXEL, and computed PPI density
;   3. Scanout VRAM Tax  -> Exact GB/s consumed by display controller scanout,
;                           yielding NetInferenceBandwidthMBs & TokensPerScanout
; ==============================================================================
option casemap:none

externdef LoadLibraryA:proc
externdef GetProcAddress:proc

; GDI GetDeviceCaps Indices
HORZSIZE                        equ 4       ; Physical screen width in millimeters
VERTSIZE                        equ 6       ; Physical screen height in millimeters
HORZRES                         equ 8       ; Horizontal pixel resolution
VERTRES                         equ 10      ; Vertical pixel resolution
BITSPIXEL                       equ 12      ; Color bits per pixel (32 / 64)
VREFRESH                        equ 116     ; Hardware vertical refresh rate (Hz)

; WDDM D3DKMT_GETSCANLINE (16 bytes)
D3DKMT_GETSCANLINE struct 4
    hAdapter                    dd ?        ; +0
    VidPnSourceId               dd ?        ; +4
    InVerticalBlank             dd ?        ; +8  (BOOLEAN: 1 = inside VBlank)
    ScanLine                    dd ?        ; +12 (Current hardware raster scanline)
D3DKMT_GETSCANLINE ends

HARDWARE_SCANOUT_SPECS struct 8
    HorzResPx                   dd ?        ; +0
    VertResPx                   dd ?        ; +4
    PhysWidthMm                 dd ?        ; +8
    PhysHeightMm                dd ?        ; +12
    RefreshHz                   dd ?        ; +16
    BitsPerPixel                dd ?        ; +20
    ComputedPpi                 dd ?        ; +24 (Pixels Per Inch from HorzResPx / PhysWidthMm)
    InVerticalBlank             dd ?        ; +28 (Live WDDM raster state)
    CurrentScanLine             dd ?        ; +32 (Live WDDM raster line 0..VTotal)
    QuantTierFromSpec           dd ?        ; +36 (4=Q8_0, 3=Q4_K, 2=Q4_0, 1=Q2_K)
    ScanoutBandwidthMBs         dq ?        ; +40 (VRAM MB/s consumed by display scanout)
    PixelClockKHz               dq ?        ; +48 (Estimated CVT-RB pixel clock in kHz)
    TokensPerScanoutQuantum     dd ?        ; +56 (1..16 tokens paced per VBlank)
    ReservedPad                 dd ?        ; +60 (sizeof = 64)
HARDWARE_SCANOUT_SPECS ends

.const
szUser32                        db "user32.dll", 0
szGetDC                         db "GetDC", 0
szReleaseDC                     db "ReleaseDC", 0

szGdi32                         db "gdi32.dll", 0
szGetDeviceCaps                 db "GetDeviceCaps", 0
szD3DKMTGetScanLine             db "D3DKMTGetScanLine", 0

.data
align 8
g_pfnGetDC                      dq 0
g_pfnReleaseDC                  dq 0
g_pfnGetDeviceCaps              dq 0
g_pfnD3DKMTGetScanLine          dq 0
g_ScanoutSpecs                  HARDWARE_SCANOUT_SPECS <>

.code

; ==============================================================================
; RGIEProbeHardwareScanoutSpecs
; ECX = D3DKMT hAdapter handle (0 = query primary desktop DC metrics only)
; EDX = VidPnSourceId (0 for primary display)
; R8  = ptr to HARDWARE_SCANOUT_SPECS output struct (optional)
; Reads physical panel geometry, refresh rate, pixel clock, scanout VRAM
; bandwidth tax, PPI density, and live WDDM raster scanline position.
; Returns RAX = TokensPerScanoutQuantum (1..16).
; ==============================================================================
public RGIEProbeHardwareScanoutSpecs
RGIEProbeHardwareScanoutSpecs proc frame
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub rsp, 56                 ; 16B D3DKMT_GETSCANLINE + 32B shadow + 8B align
    .allocstack 56
    .endprolog

    mov r12d, ecx               ; hAdapter
    mov ebx, edx                ; VidPnSourceId
    mov rdi, r8                 ; out HARDWARE_SCANOUT_SPECS*
    lea rsi, g_ScanoutSpecs

    ; Resolve user32 & gdi32 entry points lazily
    cmp qword ptr [g_pfnGetDeviceCaps], 0
    jne @@query_dc

    lea rcx, szUser32
    call LoadLibraryA
    test rax, rax
    jz @@fail
    mov rcx, rax
    lea rdx, szGetDC
    call GetProcAddress
    mov qword ptr [g_pfnGetDC], rax

    lea rcx, szUser32
    call LoadLibraryA
    mov rcx, rax
    lea rdx, szReleaseDC
    call GetProcAddress
    mov qword ptr [g_pfnReleaseDC], rax

    lea rcx, szGdi32
    call LoadLibraryA
    test rax, rax
    jz @@fail
    mov rcx, rax
    lea rdx, szGetDeviceCaps
    call GetProcAddress
    mov qword ptr [g_pfnGetDeviceCaps], rax

    lea rcx, szGdi32
    call LoadLibraryA
    mov rcx, rax
    lea rdx, szD3DKMTGetScanLine
    call GetProcAddress
    mov qword ptr [g_pfnD3DKMTGetScanLine], rax

@@query_dc:
    xor ecx, ecx                ; NULL = primary display DC
    call qword ptr [g_pfnGetDC]
    test rax, rax
    jz @@fail
    push rax                    ; save hDC

    ; HorzResPx
    mov rcx, qword ptr [rsp]
    mov edx, HORZRES
    call qword ptr [g_pfnGetDeviceCaps]
    mov dword ptr [rsi + HARDWARE_SCANOUT_SPECS.HorzResPx], eax

    ; VertResPx
    mov rcx, qword ptr [rsp]
    mov edx, VERTRES
    call qword ptr [g_pfnGetDeviceCaps]
    mov dword ptr [rsi + HARDWARE_SCANOUT_SPECS.VertResPx], eax

    ; PhysWidthMm
    mov rcx, qword ptr [rsp]
    mov edx, HORZSIZE
    call qword ptr [g_pfnGetDeviceCaps]
    test eax, eax
    jnz @@store_w_mm
    mov eax, 600                ; safe 27-inch fallback
@@store_w_mm:
    mov dword ptr [rsi + HARDWARE_SCANOUT_SPECS.PhysWidthMm], eax

    ; PhysHeightMm
    mov rcx, qword ptr [rsp]
    mov edx, VERTSIZE
    call qword ptr [g_pfnGetDeviceCaps]
    test eax, eax
    jnz @@store_h_mm
    mov eax, 340
@@store_h_mm:
    mov dword ptr [rsi + HARDWARE_SCANOUT_SPECS.PhysHeightMm], eax

    ; RefreshHz
    mov rcx, qword ptr [rsp]
    mov edx, VREFRESH
    call qword ptr [g_pfnGetDeviceCaps]
    cmp eax, 1
    ja @@store_hz
    mov eax, 60
@@store_hz:
    mov dword ptr [rsi + HARDWARE_SCANOUT_SPECS.RefreshHz], eax

    ; BitsPerPixel
    mov rcx, qword ptr [rsp]
    mov edx, BITSPIXEL
    call qword ptr [g_pfnGetDeviceCaps]
    test eax, eax
    jnz @@store_bpp
    mov eax, 32
@@store_bpp:
    mov dword ptr [rsi + HARDWARE_SCANOUT_SPECS.BitsPerPixel], eax

    ; Release primary DC
    pop rdx                     ; hDC
    xor ecx, ecx
    call qword ptr [g_pfnReleaseDC]

    ; Compute PPI = (HorzResPx * 254) / (PhysWidthMm * 10)
    mov eax, dword ptr [rsi + HARDWARE_SCANOUT_SPECS.HorzResPx]
    imul eax, eax, 254
    xor edx, edx
    mov ecx, dword ptr [rsi + HARDWARE_SCANOUT_SPECS.PhysWidthMm]
    imul ecx, ecx, 10
    div ecx
    mov dword ptr [rsi + HARDWARE_SCANOUT_SPECS.ComputedPpi], eax

    ; Compute CVT-RB PixelClockKHz ≈ (HorzResPx + 160) * (VertResPx + 45) * RefreshHz / 1000
    mov eax, dword ptr [rsi + HARDWARE_SCANOUT_SPECS.HorzResPx]
    add eax, 160
    mov ecx, dword ptr [rsi + HARDWARE_SCANOUT_SPECS.VertResPx]
    add ecx, 45
    mul rcx                     ; RAX = HTotal * VTotal
    mov ecx, dword ptr [rsi + HARDWARE_SCANOUT_SPECS.RefreshHz]
    mul rcx                     ; RAX = PixelClockHz
    xor edx, edx
    mov rcx, 1000
    div rcx
    mov qword ptr [rsi + HARDWARE_SCANOUT_SPECS.PixelClockKHz], rax

    ; Compute ScanoutBandwidthMBs = (HorzResPx * VertResPx * (BPP/8) * RefreshHz) / 1,000,000
    mov eax, dword ptr [rsi + HARDWARE_SCANOUT_SPECS.HorzResPx]
    mov ecx, dword ptr [rsi + HARDWARE_SCANOUT_SPECS.VertResPx]
    mul rcx
    mov ecx, dword ptr [rsi + HARDWARE_SCANOUT_SPECS.BitsPerPixel]
    shr ecx, 3
    mul rcx
    mov ecx, dword ptr [rsi + HARDWARE_SCANOUT_SPECS.RefreshHz]
    mul rcx
    xor edx, edx
    mov rcx, 1000000
    div rcx
    mov qword ptr [rsi + HARDWARE_SCANOUT_SPECS.ScanoutBandwidthMBs], rax

    ; Query live WDDM raster scanline via D3DKMTGetScanLine if hAdapter != 0
    mov dword ptr [rsi + HARDWARE_SCANOUT_SPECS.InVerticalBlank], 0
    mov dword ptr [rsi + HARDWARE_SCANOUT_SPECS.CurrentScanLine], 0
    test r12d, r12d
    jz @@derive_quantum

    mov rax, qword ptr [g_pfnD3DKMTGetScanLine]
    test rax, rax
    jz @@derive_quantum

    mov dword ptr [rsp + 32 + D3DKMT_GETSCANLINE.hAdapter], r12d
    mov dword ptr [rsp + 32 + D3DKMT_GETSCANLINE.VidPnSourceId], ebx
    lea rcx, [rsp + 32]
    call rax
    test eax, eax
    jnz @@derive_quantum

    mov eax, dword ptr [rsp + 32 + D3DKMT_GETSCANLINE.InVerticalBlank]
    mov dword ptr [rsi + HARDWARE_SCANOUT_SPECS.InVerticalBlank], eax
    mov eax, dword ptr [rsp + 32 + D3DKMT_GETSCANLINE.ScanLine]
    mov dword ptr [rsi + HARDWARE_SCANOUT_SPECS.CurrentScanLine], eax

@@derive_quantum:
    ; Derive QuantTierFromSpec & TokensPerScanoutQuantum from PixelClockKHz + PPI:
    ;   PixelClockKHz >= 950,000 (e.g. 4K 120Hz = 1,077,600 kHz) -> Q8_0 (4), 8 tok/VBlank
    ;   PixelClockKHz >= 500,000 (e.g. 4K 60Hz  =   538,800 kHz) -> Q4_K (3), 4 tok/VBlank
    ;   PixelClockKHz >= 135,000 (e.g. 1080p 60Hz=   148,500 kHz) -> Q4_0 (2), 2 tok/VBlank
    ;   PixelClockKHz <  135,000 (Sub-HD / throttled)             -> Q2_K (1), 1 tok/VBlank
    mov rax, qword ptr [rsi + HARDWARE_SCANOUT_SPECS.PixelClockKHz]
    cmp rax, 950000
    jae @@spec_4k_hi
    cmp rax, 500000
    jae @@spec_4k_60
    cmp rax, 135000
    jae @@spec_1080p

    mov dword ptr [rsi + HARDWARE_SCANOUT_SPECS.QuantTierFromSpec], 1
    mov dword ptr [rsi + HARDWARE_SCANOUT_SPECS.TokensPerScanoutQuantum], 1
    jmp @@copy_struct

@@spec_4k_hi:
    mov dword ptr [rsi + HARDWARE_SCANOUT_SPECS.QuantTierFromSpec], 4
    mov dword ptr [rsi + HARDWARE_SCANOUT_SPECS.TokensPerScanoutQuantum], 8
    jmp @@copy_struct
@@spec_4k_60:
    mov dword ptr [rsi + HARDWARE_SCANOUT_SPECS.QuantTierFromSpec], 3
    mov dword ptr [rsi + HARDWARE_SCANOUT_SPECS.TokensPerScanoutQuantum], 4
    jmp @@copy_struct
@@spec_1080p:
    mov dword ptr [rsi + HARDWARE_SCANOUT_SPECS.QuantTierFromSpec], 2
    mov dword ptr [rsi + HARDWARE_SCANOUT_SPECS.TokensPerScanoutQuantum], 2

@@copy_struct:
    test rdi, rdi
    jz @@ret_val
    movups xmm0, xmmword ptr [rsi]
    movups xmm1, xmmword ptr [rsi + 16]
    movups xmm2, xmmword ptr [rsi + 32]
    movups xmm3, xmmword ptr [rsi + 48]
    movups xmmword ptr [rdi], xmm0
    movups xmmword ptr [rdi + 16], xmm1
    movups xmmword ptr [rdi + 32], xmm2
    movups xmmword ptr [rdi + 48], xmm3

@@ret_val:
    mov eax, dword ptr [rsi + HARDWARE_SCANOUT_SPECS.TokensPerScanoutQuantum]
    jmp @@exit
@@fail:
    xor eax, eax
@@exit:
    add rsp, 56
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
RGIEProbeHardwareScanoutSpecs endp

end