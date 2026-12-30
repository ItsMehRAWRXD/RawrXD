; ==============================================================================
; genesis_curriculum_acceptance.asm - curriculum, core and unified bridge checks
; Pure MASM x64 | Zero-CRT | Kernel32 only
; ==============================================================================

INCLUDE genesis_g19.inc

IRP fn, <CurriculumSize, CurriculumInit, CurriculumInternWord, CurriculumConceptId>
EXTERNDEF fn:PROC
ENDM
IRP fn, <CurriculumNormalizeUTF8, CurriculumContextCreate, CurriculumContextDestroy>
EXTERNDEF fn:PROC
ENDM
IRP fn, <CurriculumAssociateConcepts, CurriculumObserveText, CurriculumPersistState>
EXTERNDEF fn:PROC
ENDM
IRP fn, <CurriculumRestoreState, CurriculumEvidenceLog, CurriculumConfidenceScore>
EXTERNDEF fn:PROC
ENDM
IRP fn, <CurriculumDetectContradiction, CurriculumRankCandidates, CurriculumExecuteVerified>
EXTERNDEF fn:PROC
ENDM
IRP fn, <CurriculumFeedbackAndCorrection, CurriculumGeneralizationTest>
EXTERNDEF fn:PROC
ENDM
IRP fn, <GenesisSize, GenesisInit, GenesisDictIntern, GenesisDictLookup, GenesisEdgeAdd>
EXTERNDEF fn:PROC
ENDM
IRP fn, <GenesisObserve, GenesisAim, GenesisStep, GenesisTraverseNeighbors>
EXTERNDEF fn:PROC
ENDM
IRP fn, <Genesis_UnifiedSize, Genesis_UnifiedInit, Genesis_UnifiedValidate>
EXTERNDEF fn:PROC
ENDM
IRP fn, <Genesis_UnifiedRespond, Genesis_UnifiedBindMap, Genesis_UnifiedMapConcept>
EXTERNDEF fn:PROC
ENDM
IRP fn, <Genesis_UnifiedDestroy>
EXTERNDEF fn:PROC
ENDM

PUBLIC mainCRTStartup

ABI MACRO fn
    lea     rax, fn
    call    AbiCall
ENDM

CHECK MACRO cond, code
    LOCAL ok
    j&cond  ok
    mov     ecx, code
    jmp     Fail
ok:
ENDM

TOKEN MACRO name, text_
name DB text_, 0
name&N EQU $ - name - 1
ENDM

.DATA
ALIGN 8
abiRsp  DQ 0
abiRegs DQ 8 DUP(0)
ctx     GENESIS_CTX <>
owner   BYTE 48h DUP(0)
qresp   BYTE 32 DUP(0)
pairs   DD 16 DUP(0)
outBuf  BYTE 64 DUP(0)
TOKEN sRiver, "River"
TOKEN sRiverL, "river"
TOKEN sSea, "sea"
TOKEN sText, "the river flows to the sea"
TOKEN sHeld, "river flows desert"
TOKEN sProg, "set r0 21; set r1 2; mul r0 r1; emit r0"
TOKEN sBadProg, "set r0 10; set r1 0; div r0 r1; emit r0"
sU8     DB 'A', 0C3h, 0A9h
sBadU8  DB 0C3h
ALIGN 2
pFacts  DW 'g','c','0','1','_','l','e','a','r','n','.','t','x','t',0
qAlpha  DW 'a','l','p','h','a'
TOKEN sAlpha, "alpha"

.DATA?
ALIGN 16
core    BYTE 67648 DUP(?)
core2   BYTE 67648 DUP(?)
saved   BYTE 272448 DUP(?)
mapf    DD 1024 DUP(?)
mapr    DD 1024 DUP(?)
resp    BYTE 4096 DUP(?)

.CODE

Fail PROC
    and     rsp, -16
    sub     rsp, 20h
    call    ExitProcess
Fail ENDP

AbiCall PROC FRAME
    sub     rsp, 38h
    .ALLOCSTACK 38h
    .ENDPROLOG
    ; Forward one stack argument from the caller.
    mov     r10, QWORD PTR [rsp + 38h + 28h]
    mov     QWORD PTR [rsp + 20h], r10
    lea     r10, abiRegs
    mov     [r10], rbx
    mov     [r10 + 8], rbp
    mov     [r10 + 16], rsi
    mov     [r10 + 24], rdi
    mov     [r10 + 32], r12
    mov     [r10 + 40], r13
    mov     [r10 + 48], r14
    mov     [r10 + 56], r15
    mov     abiRsp, rsp
    call    rax
    cmp     rsp, abiRsp
    CHECK   e, 99
    lea     r10, abiRegs
    cmp     rbx, [r10]
    CHECK   e, 99
    cmp     rbp, [r10 + 8]
    CHECK   e, 99
    cmp     rsi, [r10 + 16]
    CHECK   e, 99
    cmp     rdi, [r10 + 24]
    CHECK   e, 99
    cmp     r12, [r10 + 32]
    CHECK   e, 99
    cmp     r13, [r10 + 40]
    CHECK   e, 99
    cmp     r14, [r10 + 48]
    CHECK   e, 99
    cmp     r15, [r10 + 56]
    CHECK   e, 99
    add     rsp, 38h
    ret
AbiCall ENDP

mainCRTStartup PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    push    r12
    .PUSHREG r12
    push    r13
    .PUSHREG r13
    sub     rsp, 40h
    .ALLOCSTACK 40h
    .ENDPROLOG

    ABI     CurriculumSize
    cmp     eax, 272448
    CHECK   e, 1
    ABI     CurriculumContextCreate
    test    rax, rax
    CHECK   nz, 2
    mov     rbx, rax
    ABI     CurriculumContextCreate
    test    rax, rax
    CHECK   nz, 2
    mov     rsi, rax

    mov     rcx, rbx
    lea     rdx, sRiver
    mov     r8d, sRiverN
    ABI     CurriculumInternWord
    cmp     rax, 256
    CHECK   b, 3
    mov     r12, rax
    mov     rcx, rbx
    lea     rdx, sRiverL
    mov     r8d, sRiverLN
    ABI     CurriculumConceptId
    cmp     rax, r12
    CHECK   e, 4
    mov     rcx, rbx
    lea     rdx, sSea
    mov     r8d, sSeaN
    ABI     CurriculumConceptId
    cmp     rax, -1
    CHECK   e, 5

    mov     rcx, rbx
    lea     rdx, sText
    mov     r8d, sTextN
    ABI     CurriculumObserveText
    cmp     rax, 6
    CHECK   e, 6
    mov     rcx, rbx
    lea     rdx, sSea
    mov     r8d, sSeaN
    ABI     CurriculumConceptId
    cmp     rax, 256
    CHECK   b, 7
    mov     r13, rax

    mov     rcx, rbx
    mov     rdx, r12
    mov     r8, r13
    mov     r9d, 10
    ABI     CurriculumAssociateConcepts
    cmp     rax, 10
    CHECK   e, 8
    mov     rcx, rbx
    mov     rdx, r12
    ABI     CurriculumConfidenceScore
    cmp     rax, 14
    CHECK   e, 9
    mov     rcx, rbx
    mov     rdx, r12
    lea     r8, pairs
    mov     r9d, 8
    ABI     CurriculumRankCandidates
    cmp     rax, 2
    CHECK   e, 10
    cmp     DWORD PTR pairs, r13d
    CHECK   e, 11
    mov     rcx, rbx
    mov     rdx, r12
    mov     r8d, DWORD PTR pairs + 8
    ABI     CurriculumDetectContradiction
    cmp     rax, 10
    CHECK   e, 12
    mov     rcx, rbx
    mov     rdx, r12
    mov     r8, r13
    ABI     CurriculumDetectContradiction
    test    rax, rax
    CHECK   z, 13

    mov     rcx, rbx
    mov     rdx, r12
    xor     r8d, r8d
    mov     r9d, 5
    ABI     CurriculumEvidenceLog
    test    rax, rax
    CHECK   z, 14
    mov     rcx, rbx
    mov     rdx, r13
    mov     r8d, 7
    ABI     CurriculumFeedbackAndCorrection
    cmp     rax, 7
    CHECK   e, 15
    mov     rcx, rbx
    mov     rdx, r13
    mov     r8, -20
    ABI     CurriculumFeedbackAndCorrection
    test    rax, rax
    CHECK   z, 16

    lea     rcx, sU8
    mov     edx, 3
    lea     r8, outBuf
    mov     r9d, 64
    ABI     CurriculumNormalizeUTF8
    cmp     rax, 3
    CHECK   e, 17
    cmp     BYTE PTR outBuf, 'a'
    CHECK   e, 18
    cmp     BYTE PTR outBuf + 2, 0A9h
    CHECK   e, 19
    lea     rcx, sBadU8
    mov     edx, 1
    lea     r8, outBuf
    mov     r9d, 64
    ABI     CurriculumNormalizeUTF8
    cmp     rax, -1
    CHECK   e, 20

    mov     rcx, rbx
    lea     rdx, saved
    mov     r8d, 272448
    ABI     CurriculumPersistState
    cmp     rax, 272448
    CHECK   e, 21
    mov     rcx, rsi
    lea     rdx, saved
    mov     r8d, 1000
    ABI     CurriculumRestoreState
    cmp     rax, -1
    CHECK   e, 22
    mov     rcx, rsi
    lea     rdx, saved
    mov     r8d, 272448
    ABI     CurriculumRestoreState
    cmp     rax, 272448
    CHECK   e, 23
    mov     rcx, rsi
    lea     rdx, sHeld
    mov     r8d, sHeldN
    ABI     CurriculumGeneralizationTest
    cmp     rax, 2
    CHECK   e, 24

    mov     rcx, rbx
    lea     rdx, sProg
    mov     r8d, sProgN
    lea     r9, outBuf
    mov     QWORD PTR [rsp + 20h], 63
    ABI     CurriculumExecuteVerified
    cmp     rax, 2
    CHECK   e, 25
    cmp     WORD PTR outBuf, 3234h
    CHECK   e, 26
    mov     rcx, rbx
    lea     rdx, sBadProg
    mov     r8d, sBadProgN
    lea     r9, outBuf
    mov     QWORD PTR [rsp + 20h], 63
    ABI     CurriculumExecuteVerified
    cmp     rax, -1
    CHECK   e, 27

    xor     ecx, ecx
    ABI     CurriculumInit
    test    eax, eax
    CHECK   z, 28
    mov     rcx, rbx
    ABI     CurriculumContextDestroy
    test    eax, eax
    CHECK   nz, 29
    mov     rcx, rsi
    ABI     CurriculumContextDestroy
    test    eax, eax
    CHECK   nz, 29

    ; ---- Core ---------------------------------------------------------------
    ABI     GenesisSize
    cmp     eax, 67648
    CHECK   e, 30
    lea     rbx, core
    mov     rcx, rbx
    ABI     GenesisInit
    cmp     eax, 1
    CHECK   e, 31
    mov     rcx, rbx
    lea     rdx, sRiverL
    mov     r8d, sRiverLN
    ABI     GenesisDictIntern
    cmp     rax, 1024
    CHECK   b, 32
    mov     r12, rax
    mov     rcx, rbx
    lea     rdx, sSea
    mov     r8d, sSeaN
    ABI     GenesisDictIntern
    cmp     rax, 1024
    CHECK   b, 33
    mov     r13, rax
    mov     rcx, rbx
    lea     rdx, sSea
    mov     r8d, sSeaN
    ABI     GenesisDictLookup
    cmp     rax, r13
    CHECK   e, 34
    mov     rcx, rbx
    mov     rdx, r12
    mov     r8, r13
    mov     r9d, 4
    ABI     GenesisEdgeAdd
    test    rax, rax
    CHECK   z, 35
    mov     rcx, rbx
    mov     rdx, r12
    xor     r8d, r8d
    ABI     GenesisAim
    cmp     rax, r13
    CHECK   e, 36
    mov     rcx, rbx
    mov     rdx, r12
    lea     r8, pairs
    mov     r9d, 8
    ABI     GenesisTraverseNeighbors
    cmp     rax, 1
    CHECK   e, 37
    cmp     DWORD PTR pairs, r13d
    CHECK   e, 38
    mov     QWORD PTR [rbx + 16], r12
    mov     rcx, rbx
    xor     edx, edx
    ABI     GenesisStep
    cmp     rax, r13
    CHECK   e, 39
    mov     rcx, rbx
    lea     rdx, sText
    mov     r8d, sTextN
    ABI     GenesisObserve
    cmp     rax, 6
    CHECK   e, 40

    ; ---- Unified bridge -----------------------------------------------------
    ABI     Genesis_UnifiedSize
    cmp     eax, 48h
    CHECK   e, 41
    lea     rdi, owner
    mov     rcx, rdi
    lea     rdx, ctx
    lea     r8, core2
    mov     r9d, 100
    ABI     Genesis_UnifiedInit
    test    eax, eax
    CHECK   z, 42
    cmp     QWORD PTR ctx.pConcepts, 0
    CHECK   e, 43
    mov     rcx, rdi
    lea     rdx, ctx
    lea     r8, core2
    mov     r9d, 67648
    ABI     Genesis_UnifiedInit
    cmp     eax, 1
    CHECK   e, 44
    lea     rcx, ctx
    lea     rdx, pFacts
    ABI     Genesis_LearnText
    test    eax, eax
    CHECK   z, 45
    lea     rcx, ctx
    ABI     Genesis_CompactCsr
    test    eax, eax
    CHECK   z, 46
    mov     rcx, rdi
    ABI     Genesis_UnifiedValidate
    cmp     eax, 1
    CHECK   e, 47
    mov     rcx, rdi
    lea     rdx, mapf
    lea     r8, mapr
    mov     r9d, 1024
    ABI     Genesis_UnifiedBindMap
    cmp     eax, 1
    CHECK   e, 48
    mov     rcx, rdi
    xor     edx, edx
    lea     r8, sAlpha
    mov     r9d, sAlphaN
    ABI     Genesis_UnifiedMapConcept
    cmp     eax, 1024
    CHECK   b, 49
    cmp     DWORD PTR mapf, eax
    CHECK   e, 50
    lea     rdx, mapr
    cmp     DWORD PTR [rdx + rax*4], 0
    CHECK   e, 51
    lea     r9, qresp
    mov     DWORD PTR [r9], 32
    lea     rax, resp
    mov     QWORD PTR [r9 + 8], rax
    mov     DWORD PTR [r9 + 16], 4096
    mov     rcx, rdi
    lea     rdx, qAlpha
    mov     r8d, 5
    ABI     Genesis_UnifiedRespond
    cmp     eax, 1
    CHECK   e, 52
    mov     rcx, rdi
    ABI     Genesis_UnifiedDestroy
    cmp     QWORD PTR ctx.pConcepts, 0
    CHECK   e, 53
    mov     rcx, rdi
    ABI     Genesis_UnifiedValidate
    test    eax, eax
    CHECK   z, 54

    xor     ecx, ecx
    call    ExitProcess
mainCRTStartup ENDP

END
