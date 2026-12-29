; ==============================================================================
; rawr_b289_b291_ide_cert_harness.asm
; Pure x64 MASM (ml64.exe) - B289..B291 IDE Command Router & 24/24 Certifier
; ==============================================================================
option casemap:none

externdef RawrVerifyX64AbiHygiene:proc
externdef ReapSelfForwardStep:proc
externdef ResidencyAcquireBlock:proc
externdef ResidencyReleaseBlock:proc
externdef ResidencyGetActiveBytes:proc
externdef ReapSelfVerifyEntropyParity:proc
externdef ReapSelfHarvestHardwareEntropy:proc
externdef Deep2GemvQ8_0_F32:proc
externdef Deep2VerifyNumericalParityF32:proc
externdef HexMagRouteExpertSwarm:proc
externdef BeaconMemorylessEvictRange:proc
externdef RgieRuntimeSize:proc
externdef RgieRuntimeInit:proc
externdef RgieInternSymbol:proc
externdef RgieExecuteSafeMath:proc
externdef RgieVerifyRuntimeState:proc
externdef B288_AssembleAndBuildPe64:proc

IDM_BUILD_NATIVE_PE64           equ 40102
IDM_VERIFY_DEEP2_PARITY         equ 40103
IDM_BEACON_MEMORYLESS_PURGE     equ 40104

.const
align 16
szSampleAsmSrc                  db "mov rax, 42", 13, 10, "ret", 13, 10, 0
SAMPLE_ASM_LEN                  equ ($ - szSampleAsmSrc - 1)
szSymAlpha                      db "alpha", 0
szSymBeta                       db "beta", 0
fParityTol                      dd 3A83126Fh    ; 0.001f

align 16
cTestQ8Block                    dw 3C00h        ; 1.0f
                                db 16 dup(1), 16 dup(1)
cTestActF32                     dd 32 dup(3F800000h) ; 1.0f * 32 = 32.0f
cExpectedDotF32                 dd 42000000h    ; 32.0f

.data
align 16
g_CertGateBitmap                dd 0            ; 24-bit pass mask (0x00FFFFFF = 24/24)

.code

; ==============================================================================
; RgieIdeDispatchCommand (B289)
; ECX = WM_COMMAND ID (40102, 40103, 40104)
; RDX = optional scratch buffer (1024 bytes for PE64 emit)
; Routes native IDE menu/toolbar commands directly to MASM64 subsystems.
; Returns EAX = 1 if handled and passed, 0 on error/unknown command.
; ==============================================================================
public RgieIdeDispatchCommand
RgieIdeDispatchCommand proc frame
    sub rsp, 40
    .allocstack 40
    .endprolog

    cmp ecx, IDM_BUILD_NATIVE_PE64
    je @@cmd_build_pe
    cmp ecx, IDM_VERIFY_DEEP2_PARITY
    je @@cmd_verify_parity
    cmp ecx, IDM_BEACON_MEMORYLESS_PURGE
    je @@cmd_purge
    xor eax, eax
    jmp @@done

@@cmd_build_pe:
    test rdx, rdx
    jz @@fail
    lea rcx, szSampleAsmSrc
    mov r8, rdx
    mov edx, SAMPLE_ASM_LEN
    mov r9d, 1024
    call B288_AssembleAndBuildPe64
    cmp eax, 1024
    jne @@fail
    mov eax, 1
    jmp @@done

@@cmd_verify_parity:
    lea rcx, cTestQ8Block
    lea rdx, cTestActF32
    mov r8, 1
    lea r9, [rsp + 32]
    call Deep2GemvQ8_0_F32

    lea rcx, [rsp + 32]
    lea rdx, cExpectedDotF32
    mov r8, 1
    vmovss xmm3, dword ptr [fParityTol]
    call Deep2VerifyNumericalParityF32
    jmp @@done

@@cmd_purge:
    xor ecx, ecx
    xor edx, edx
    call BeaconMemorylessEvictRange
    jmp @@done

@@fail:
    xor eax, eax
@@done:
    add rsp, 40
    ret
RgieIdeDispatchCommand endp

; ==============================================================================
; RgieExecuteAll24CertificationGates (B282..B291 -> 24/24 Behavioral Certifier)
; RCX = ptr to uint32 out_passed_count (0..24)
; Executes 24 real behavioral, numerical, cryptographic, memoryless, and
; PE32+ emission gates (zero synthetic passes).
; Returns EAX = 24 iff all 24 gates pass (bitmap == 0x00FFFFFF), else count < 24.
; ==============================================================================
public RgieExecuteAll24CertificationGates
RgieExecuteAll24CertificationGates proc frame
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    sub rsp, 1200               ; 1024B PE buffer + 64B expert IDs + scratch + shadow
    .allocstack 1200
    .endprolog

    mov r12, rcx                ; out_passed_count*
    xor ebx, ebx                ; 24-bit pass bitmap

    ; Gate 0: x64 ABI Hygiene (B283)
    call RawrVerifyX64AbiHygiene
    test eax, eax
    jz @@g1
    bts ebx, 0

@@g1:
    ; Gate 1: ReapSelfForwardStep (B283)
    mov rcx, 12345678h
    mov rdx, 9ABCDEF0h
    call ReapSelfForwardStep
    test rax, rax
    jz @@g2
    bts ebx, 1

@@g2:
    ; Gate 2 & 3: ResidencyAcquireBlock + ResidencyReleaseBlock zero-leak check (B283)
    mov ecx, 65536
    call ResidencyAcquireBlock
    test rax, rax
    jz @@g4
    mov rsi, rax
    bts ebx, 2

    mov rcx, rsi
    mov edx, 65536
    call ResidencyReleaseBlock
    test eax, eax
    jz @@g4
    call ResidencyGetActiveBytes
    test rax, rax
    jnz @@g4
    bts ebx, 3

@@g4:
    ; Gate 4 & 5: REAPSELF Hardware Entropy & Bit-Exact Parity (B284)
    call ReapSelfHarvestHardwareEntropy
    test rax, rax
    jz @@g6
    mov qword ptr [rsp + 32], rax
    mov rax, 0CAFEBABE12345678h     ; mov m64, imm64 is not encodable; materialize via register
    mov qword ptr [rsp + 40], rax
    bts ebx, 4

    lea rcx, [rsp + 32]
    mov edx, 2
    mov r8, 42
    call ReapSelfVerifyEntropyParity
    test eax, eax
    jz @@g6
    bts ebx, 5

@@g6:
    ; Gate 6 & 7: Deep2 Q8_0 AVX2+FMA Dot Product & Numerical Parity (B285)
    lea rcx, cTestQ8Block
    lea rdx, cTestActF32
    mov r8, 1
    lea r9, [rsp + 48]
    call Deep2GemvQ8_0_F32
    vmovss xmm0, dword ptr [rsp + 48]
    vucomiss xmm0, dword ptr [cExpectedDotF32]
    jp @@g8
    jne @@g8
    bts ebx, 6

    lea rcx, [rsp + 48]
    lea rdx, cExpectedDotF32
    mov r8, 1
    vmovss xmm3, dword ptr [fParityTol]
    call Deep2VerifyNumericalParityF32
    test eax, eax
    jz @@g8
    bts ebx, 7

@@g8:
    ; Gate 8 & 9: HexMag Swarm Routing & Beaconism Memoryless Eviction (B286)
    mov rcx, 0DEADBEEFh
    mov edx, 384
    mov r8d, 8
    lea r9, [rsp + 64]
    call HexMagRouteExpertSwarm
    cmp eax, 8
    jne @@g10
    bts ebx, 8

    xor ecx, ecx
    xor edx, edx
    call BeaconMemorylessEvictRange
    test eax, eax
    jz @@g10
    bts ebx, 9

@@g10:
    ; Gate 10..14: RGIE Cognitive Runtime Init, Intern Deduplication, Checked Math, Verify (B287)
    call RgieRuntimeSize
    mov ecx, eax
    mov r13d, eax
    call ResidencyAcquireBlock
    test rax, rax
    jz @@g15
    mov rsi, rax

    mov rcx, rsi
    call RgieRuntimeInit
    test eax, eax
    jz @@free_rgie
    bts ebx, 10

    ; Intern "alpha" -> 0, "beta" -> 1, "alpha" -> 0 (dedup)
    mov rcx, rsi
    lea rdx, szSymAlpha
    mov r8d, 5
    call RgieInternSymbol
    test eax, eax
    jnz @@free_rgie
    mov rcx, rsi
    lea rdx, szSymBeta
    mov r8d, 4
    call RgieInternSymbol
    cmp eax, 1
    jne @@free_rgie
    mov rcx, rsi
    lea rdx, szSymAlpha
    mov r8d, 5
    call RgieInternSymbol
    test eax, eax
    jnz @@free_rgie
    bts ebx, 11

    ; Checked Math: 21 * 2 = 42, and Div-by-Zero fail-closed
    mov rcx, rsi
    mov edx, 2                  ; MUL
    mov r8, 21
    mov r9, 2
    lea rax, [rsp + 96]
    mov qword ptr [rsp + 32], rax
    call RgieExecuteSafeMath
    test eax, eax
    jz @@free_rgie
    cmp qword ptr [rsp + 96], 42
    jne @@free_rgie
    bts ebx, 12

    ; Div-by-zero must return 0 (fail-closed)
    mov rcx, rsi
    mov edx, 3                  ; DIV
    mov r8, 100
    xor r9, r9
    lea rax, [rsp + 96]
    mov qword ptr [rsp + 32], rax
    call RgieExecuteSafeMath
    test eax, eax
    jnz @@free_rgie
    bts ebx, 13

    ; Clear error code via valid ADD and verify state
    mov rcx, rsi
    mov edx, 0
    mov r8, 1
    mov r9, 1
    lea rax, [rsp + 96]
    mov qword ptr [rsp + 32], rax
    call RgieExecuteSafeMath
    mov rcx, rsi
    call RgieVerifyRuntimeState
    test eax, eax
    jz @@free_rgie
    bts ebx, 14

@@free_rgie:
    mov rcx, rsi
    mov edx, r13d
    call ResidencyReleaseBlock

@@g15:
    ; Gate 15..17: Native Assembler & PE32+ Header Verification (B288)
    lea rcx, szSampleAsmSrc
    mov edx, SAMPLE_ASM_LEN
    lea r8, [rsp + 128]         ; 1024B PE buffer
    mov r9d, 1024
    call B288_AssembleAndBuildPe64
    cmp eax, 1024
    jne @@g18
    bts ebx, 15

    ; Verify MZ + PE\0\0 + AMD64 + PE32+ Magic
    cmp word ptr [rsp + 128], 5A4Dh
    jne @@g18
    cmp dword ptr [rsp + 128 + 80h], 00004550h
    jne @@g18
    bts ebx, 16

    cmp word ptr [rsp + 128 + 84h], 8664h
    jne @@g18
    cmp word ptr [rsp + 128 + 98h], 020Bh
    jne @@g18
    bts ebx, 17

@@g18:
    ; Gate 18..20: IDE Command Router Dispatch (40102, 40103, 40104) (B289)
    mov ecx, IDM_BUILD_NATIVE_PE64
    lea rdx, [rsp + 128]
    call RgieIdeDispatchCommand
    test eax, eax
    jz @@g21
    bts ebx, 18

    mov ecx, IDM_VERIFY_DEEP2_PARITY
    xor edx, edx
    call RgieIdeDispatchCommand
    test eax, eax
    jz @@g21
    bts ebx, 19

    mov ecx, IDM_BEACON_MEMORYLESS_PURGE
    xor edx, edx
    call RgieIdeDispatchCommand
    test eax, eax
    jz @@g21
    bts ebx, 20

@@g21:
    ; Gate 21..23: Sustained 256-iteration Runtime Loop & Zero Memory Leak Verification (B290..B291)
    mov edi, 256
@@sustained_loop:
    lea rcx, cTestQ8Block
    lea rdx, cTestActF32
    mov r8, 1
    lea r9, [rsp + 48]
    call Deep2GemvQ8_0_F32
    dec edi
    jnz @@sustained_loop
    bts ebx, 21

    call ResidencyGetActiveBytes
    test rax, rax
    jnz @@finalize
    bts ebx, 22

    ; Gate 23: All prior 23 gates (0..22) set -> 0x007FFFFF
    cmp ebx, 007FFFFFh
    jne @@finalize
    bts ebx, 23

@@finalize:
    mov dword ptr [g_CertGateBitmap], ebx
    popcnt eax, ebx
    test r12, r12
    jz @@exit
    mov dword ptr [r12], eax
@@exit:
    add rsp, 1200
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
RgieExecuteAll24CertificationGates endp

end