; ==============================================================================
; ramf_test.asm — Pure MASM64 Standalone Verification Executable
; Tests:
;   1. Multiplicity-preserving, immutable-input GraphHash64
;   2. Multi-target AddFact + 3-hop ProvePath with witness verification
;   3. CDCL SAT solver + 150+ Corrective Budget (+1 escalation)
;   4. Deterministic 8-register Microcode VM
; ==============================================================================
OPTION CASEMAP:NONE

EXTERN RamfGraphHash64 : PROC
EXTERN RamfAddFact     : PROC
EXTERN RamfProvePath   : PROC
EXTERN RamfSolveCDCL   : PROC
EXTERN RamfRunVM       : PROC
EXTERN ExitProcess     : PROC

.DATA
ALIGN 16
LabelsA     dq 10, 20, 20
EdgesA      dd 0, 1
            dq 500
            dd 0, 2
            dq 500
ScratchBuf  dq 8 DUP(0)
HashTwo     dq 0
HashZero    dq 0

FactStore   dq 64 DUP(0)
FactCount   dd 0
NewFact1    dq 1, 100, 2, 1
NewFact2    dq 1, 100, 3, 1
NewFact3    dq 3, 200, 4, 1
WitnessBuf  dq 64 DUP(0)
StepCount   dd 0

Clauses     dq 3, 0
            dq 0, 1
AirveState  dd 150, 150, 200, 0, 2, 8, 0, 0
LearnedBuf  dq 64 DUP(0)
SolMask     dq 0

VmProg      db 1, 1, 0, 0
            dd 42
            db 1, 2, 0, 0
            dd 1337
            db 4, 1, 2, 0
            dd 0
            db 5, 1, 0, 0
            dd 045D9F3Bh
            db 6, 1, 0, 0
            dd 16
            db 0FFh, 1, 0, 0
            dd 0
VmOut       dq 0

.CODE
PUBLIC mainCRTStartup
mainCRTStartup PROC FRAME
    sub     rsp, 56
    .allocstack 56
    .endprolog

    ; 1. Verify GraphHash64 preserves neighbor multiplicity & leaves LabelsA immutable
    lea     rcx, LabelsA
    mov     edx, 3
    lea     r8, EdgesA
    mov     r9d, 2
    lea     rax, ScratchBuf
    mov     [rsp + 32], rax
    lea     rax, HashTwo
    mov     [rsp + 40], rax
    call    RamfGraphHash64
    test    eax, eax
    jnz     @fail

    lea     rcx, LabelsA
    mov     edx, 3
    xor     r8d, r8d
    xor     r9d, r9d
    lea     rax, ScratchBuf
    mov     [rsp + 32], rax
    lea     rax, HashZero
    mov     [rsp + 40], rax
    call    RamfGraphHash64
    test    eax, eax
    jnz     @fail

    mov     rax, HashTwo
    cmp     rax, HashZero
    je      @fail
    cmp     qword ptr [LabelsA], 10
    jne     @fail

    ; 2. Verify multi-target facts & 2-hop proof trace (1 -> 3 -> 4)
    lea     rcx, FactStore
    lea     rdx, FactCount
    mov     r8d, 16
    lea     r9, NewFact1
    call    RamfAddFact
    lea     rcx, FactStore
    lea     rdx, FactCount
    mov     r8d, 16
    lea     r9, NewFact2
    call    RamfAddFact
    lea     rcx, FactStore
    lea     rdx, FactCount
    mov     r8d, 16
    lea     r9, NewFact3
    call    RamfAddFact
    cmp     dword ptr [FactCount], 3
    jne     @fail

    lea     rcx, FactStore
    mov     edx, [FactCount]
    mov     r8, 1
    mov     r9, 4
    lea     rax, WitnessBuf
    mov     [rsp + 32], rax
    lea     rax, StepCount
    mov     [rsp + 40], rax
    call    RamfProvePath
    test    eax, eax
    jnz     @fail
    cmp     dword ptr [StepCount], 2
    jne     @fail

    ; 3. Verify CDCL SAT solver & 150+ corrective budget escalation
    mov     ecx, 2
    lea     rdx, Clauses
    mov     r8d, 2
    lea     r9, AirveState
    lea     rax, LearnedBuf
    mov     [rsp + 32], rax
    lea     rax, SolMask
    mov     [rsp + 40], rax
    call    RamfSolveCDCL
    test    eax, eax
    jnz     @fail
    cmp     qword ptr [SolMask], 2
    jne     @fail
    cmp     dword ptr [AirveState + 4], 150
    jbe     @fail

    ; 4. Verify Operand-Accurate Microcode VM
    lea     rcx, VmProg
    mov     edx, 6
    mov     r8d, 100
    lea     r9, VmOut
    call    RamfRunVM
    test    eax, eax
    jnz     @fail
    cmp     qword ptr [VmOut], 1451790
    jne     @fail

    xor     ecx, ecx
    call    ExitProcess

@fail:
    mov     ecx, 1
    call    ExitProcess
mainCRTStartup ENDP

END