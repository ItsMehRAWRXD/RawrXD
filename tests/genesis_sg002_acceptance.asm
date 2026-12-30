; ==============================================================================
; genesis_sg002_acceptance.asm - SG002 witness, publication and held-out
; inference, plus persistence, recovery, normalization, attribute, creative
; and lifecycle checks for the Genesis runtime.
; Pure MASM x64 | Zero-CRT | Kernel32 only
; ==============================================================================

INCLUDE genesis_g19.inc

IRP fn, <Genesis_QueryProof, GenesisFindConcept, Genesis_QueryResponse, Genesis_Generation, GenesisConvSessionCreate>
EXTERNDEF fn:PROC
ENDM
IRP fn, <GenesisConvSessionDestroy, GenesisConvSetFlashMode, GenesisConvSubmit, GenesisConvResponseRead, ResponseContains>
EXTERNDEF fn:PROC
ENDM
IRP fn, <Genesis_CreativePropertyReset, Genesis_CreativeMemUses, Genesis_CreativeDispatch, Genesis_B009_RestoreV4, Genesis_B015_CreativeGenerate>
EXTERNDEF fn:PROC
ENDM
IRP fn, <DS001_VehHandler, DS001_InstallVeh, DS001_RemoveVeh, Genesis_CandidateValidate, Genesis_CandidateHash>
EXTERNDEF fn:PROC
ENDM
IRP fn, <Genesis_CandidateEqual, Genesis_CandidateRestore, Genesis_CandidateScore, GetProcessHandleCount, GetCurrentProcess>
EXTERNDEF fn:PROC
ENDM
IRP fn, <VirtualQuery, SetEndOfFile>
EXTERNDEF fn:PROC
ENDM
EXTERNDEF DS001_FaultRecord:QWORD

PUBLIC mainCRTStartup

FILEBUF EQU 100000h

ABI MACRO fn
    lea     rax, fn
    call    AbiCall
ENDM

CHECK MACRO cond, label_
    LOCAL ok
    j&cond  ok
    lea     rcx, label_
    jmp     Fail
ok:
ENDM

PASS MACRO label_
    lea     rcx, label_
    call    Pass
ENDM

WIDE MACRO name, text_
name&A DB text_, 0
name&N EQU $ - name&A - 1
name DW name&N + 1 DUP(0)
ENDM

; Every WIDE string is widened from the table below.
WIDEN MACRO name
    lea     rcx, name&A
    lea     rdx, name
    call    Widen
ENDM

OK0 MACRO fn, label_
    ABI     fn
    test    eax, eax
    CHECK   z, label_
ENDM

FIND MACRO word_, dst, label_
    mov     rcx, rbx
    lea     rdx, word_
    mov     r8d, word_&N
    ABI     GenesisFindConcept
    cmp     eax, INVALID_ID
    CHECK   ne, label_
    mov     dst, eax
ENDM

TOKEN MACRO name, text_
name DB text_, 0
name&N EQU $ - name - 1
ENDM

ASK MACRO q, label_
    lea     rcx, q
    mov     edx, q&N
    call    Ask
ENDM

HAS MACRO s, label_
    lea     rcx, response
    lea     rdx, s
    call    ResponseContains
    test    eax, eax
    CHECK   nz, label_
ENDM

HASNOT MACRO s, label_
    lea     rcx, response
    lea     rdx, s
    call    ResponseContains
    test    eax, eax
    CHECK   z, label_
ENDM

PROVE MACRO q, label_
    lea     rdx, q
    mov     r8d, q&N
    call    Prove
    test    eax, eax
    CHECK   z, label_
ENDM

.DATA
ALIGN 8
hOut        DQ 0
abiRsp      DQ 0
abiRegs     DQ 8 DUP(0)
ctxA        GENESIS_CTX <>
ctxB        GENESIS_CTX <>
ctxC        GENESIS_CTX <>
proof       DD 16 DUP(0)
proof2      DD 16 DUP(0)
ALIGN 16
session     BYTE 4096 DUP(0)
response    BYTE 8192 DUP(0)
ALIGN 8
qresp       BYTE 32 DUP(0)
mbi         BYTE 48 DUP(0)
excRec      BYTE 160 DUP(0)
excCtx      BYTE 0FFh DUP(0), 0
excPtrs     DQ excRec, excCtx
handles0    DD 0
handles1    DD 0
ioCount     DD 0
ALIGN 8
fileLen     DQ 0
crcA        DQ 0
idA         DD 0
idB         DD 0
idC         DD 0
counts      DD 5 DUP(0)
ALIGN 8
scoreA      DQ 1, 2, 3, 4
scoreB      DQ 1, 9, 3, 4
restoreBuf  BYTE 8 DUP(0)
arenas      DD 00h, 08h, 10h, 18h, 20h, 28h, 30h, 38h, 40h, 0C0h, 0D0h, 0E0h, 0F0h, 100h, 110h

szBanner    DB "=== Genesis SG002 acceptance ===", 13, 10, 0
szPass      DB "[PASS] ", 0
szFail      DB "[FAIL] ", 0
szNl        DB 13, 10, 0
szDone      DB "=== Genesis SG002 acceptance complete ===", 13, 10, 0
szAbi       DB "ABI: nonvolatile register or stack corrupted", 0

lNull       DB "null context rejection", 0
lWitness    DB "SG002 witness validation", 0
lPublish    DB "SG002 derived publication", 0
lPersist    DB "save/reload concept and edge persistence", 0
lHeld       DB "SG002 held-out inference", 0
lNorm       DB "normalization", 0
lIndirect   DB "indirect relationships", 0
lColor      DB "color and attribute reasoning", 0
lMissing    DB "missing-answer behavior", 0
lCorrupt    DB "corrupted and partial state recovery", 0
lCreative   DB "creative generation", 0
lLarge      DB "large input limits", 0
lDet        DB "deterministic output", 0
lVeh        DB "VEH diagnostics propagate faults", 0
lCand       DB "candidate adapters", 0
lV4         DB "RAMF v4 round trip", 0
lClean      DB "shutdown and cleanup", 0

TOKEN wSparrow, "sparrow"
TOKEN wBird, "bird"
TOKEN wAnimal, "animal"
TOKEN wKestrel, "kestrel"
TOKEN wRaptor, "raptor"
TOKEN wPredator, "predator"
ePredator   DB "predator", 0
eHunter     DB "hunter", 0
eRed        DB "gemstone is red.", 0
eAbstain    DB "I don't know", 0
eSvg        DB "<svg", 0
eOcto       DB "#8A2BE2", 0
eCustom     DB "#123456", 0
eIsA        DB "kestrel --is-a--> raptor", 0

ALIGN 8
WIDE pWitness, "acceptance\runtime\sg002_witness.txt"
WIDE pHeld, "acceptance\runtime\sg002_heldout.txt"
WIDE pState, "sg002_state.ramf"
WIDE pBad, "sg002_bad.ramf"
WIDE pV4, "sg002_state4.ramf"
WIDE pHtml, "sg002_draw.html"
WIDE pBig, "sg002_big.txt"
WIDE pNone, "sg002_missing.txt"
WIDE qDirect, "is-a sparrow bird"
WIDE qDerived, "is-a sparrow animal"
WIDE qUnrel, "is-a sparrow mineral"
WIDE qUnknown, "is-a zebra animal"
WIDE qReverse, "is-a animal sparrow"
WIDE qMalformed, "is-a sparrow"
WIDE qH1, "is-a kestrel raptor"
WIDE qH2, "is-a KESTREL Predator"
WIDE qH3, "is-a raptor hunter"
WIDE qH4, "is-a salmon fish"
WIDE qH5, "is-a trout swimmer"
WIDE qH6, "is-a willow plant"
WIDE qH7, "is-a copper conductor"
WIDE qH8, "is-a kestrel hunter"
WIDE qH9, "is-a beetle limbs"
WIDE qH10, "is-a willow fish"
WIDE qH11, "is-a plant willow"
WIDE qH12, "is-a kestrel kestrel"
WIDE cKestrel, "What is a kestrel?"
WIDE cColor, "What color is a gemstone?"
WIDE cNoColor, "What color is a willow?"
WIDE cMissing, "What is a quokka?"
WIDE rKestrel, "What is kestrel?"
WIDE rMissing, "quokka"
WIDE dOcto, "An OCTOPUS!"
WIDE dFlamingo, "a flamingo riding a bicycle"
WIDE dUnicorn, "a unicorn"

ALIGN 8
WideTable LABEL QWORD
IRP n, <pWitness, pHeld, pState, pBad, pV4>
    DQ n&A, n
ENDM
IRP n, <pHtml, pBig, pNone, qDirect, qDerived>
    DQ n&A, n
ENDM
IRP n, <qUnrel, qUnknown, qReverse, qMalformed, qH1>
    DQ n&A, n
ENDM
IRP n, <qH2, qH3, qH4, qH5, qH6>
    DQ n&A, n
ENDM
IRP n, <qH7, qH8, qH9, qH10, qH11>
    DQ n&A, n
ENDM
IRP n, <qH12, cKestrel, cColor, cNoColor, cMissing>
    DQ n&A, n
ENDM
IRP n, <rKestrel, rMissing, dOcto, dFlamingo, dUnicorn>
    DQ n&A, n
ENDM
    DQ 0

; Held-out expectations: query, length, class, depth.
HeldOut LABEL QWORD
    DQ qH1, qH1N, 1, 1
    DQ qH2, qH2N, 2, 2
    DQ qH3, qH3N, 2, 2
    DQ qH4, qH4N, 2, 2
    DQ qH5, qH5N, 2, 2
    DQ qH6, qH6N, 2, 2
    DQ qH7, qH7N, 2, 2
    DQ qH8, qH8N, 3, 0
    DQ qH9, qH9N, 3, 0
    DQ qH10, qH10N, 3, 0
    DQ qH11, qH11N, 3, 0
    DQ qH12, qH12N, 3, 0
    DQ 0

.DATA?
ALIGN 16
fileBuf     BYTE FILEBUF DUP(?)
longQ       WORD 2048 DUP(?)

.CODE

Emit PROC
    mov     rdx, rcx
    mov     rcx, hOut
    jmp     PrintA
Emit ENDP

Pass PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG
    mov     rbx, rcx
    lea     rcx, szPass
    call    Emit
    mov     rcx, rbx
    call    Emit
    lea     rcx, szNl
    call    Emit
    add     rsp, 20h
    pop     rbx
    ret
Pass ENDP

Fail PROC
    and     rsp, -16
    sub     rsp, 30h
    mov     QWORD PTR [rsp + 20h], rcx
    lea     rcx, szFail
    call    Emit
    mov     rcx, QWORD PTR [rsp + 20h]
    call    Emit
    lea     rcx, szNl
    call    Emit
    mov     ecx, 1
    call    ExitProcess
Fail ENDP

; AbiCall: RAX = target, RCX/RDX/R8/R9 = arguments -> RAX = result
AbiCall PROC FRAME
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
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
    jne     abi_bad
    lea     r10, abiRegs
    cmp     rbx, [r10]
    jne     abi_bad
    cmp     rbp, [r10 + 8]
    jne     abi_bad
    cmp     rsi, [r10 + 16]
    jne     abi_bad
    cmp     rdi, [r10 + 24]
    jne     abi_bad
    cmp     r12, [r10 + 32]
    jne     abi_bad
    cmp     r13, [r10 + 40]
    jne     abi_bad
    cmp     r14, [r10 + 48]
    jne     abi_bad
    cmp     r15, [r10 + 56]
    jne     abi_bad
    add     rsp, 28h
    ret
abi_bad:
    lea     rcx, szAbi
    jmp     Fail
AbiCall ENDP

Widen PROC
w_loop:
    movzx   eax, BYTE PTR [rcx]
    mov     WORD PTR [rdx], ax
    inc     rcx
    add     rdx, 2
    test    eax, eax
    jnz     w_loop
    ret
Widen ENDP

; Prove: RBX = ctx, RDX = query, R8D = length
Prove PROC FRAME
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    lea     r9, proof
    mov     DWORD PTR [r9], 1
    mov     DWORD PTR [r9 + 4], 64
    mov     rcx, rbx
    ABI     Genesis_QueryProof
    add     rsp, 28h
    ret
Prove ENDP

; Ask: RCX = wide query, EDX = length
Ask PROC FRAME
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    mov     r8d, edx
    mov     rdx, rcx
    lea     rcx, session
    OK0     GenesisConvSubmit, lIndirect
    lea     rcx, session
    lea     rdx, response
    mov     r8d, 8192
    ABI     GenesisConvResponseRead
    test    eax, eax
    CHECK   nz, lIndirect
    add     rsp, 28h
    ret
Ask ENDP

; Triple: EAX = index -> RAX = TRIPLE_REC* in RBX
Triple PROC
    cmp     eax, [rbx].GENESIS_CTX.triple_count
    CHECK   b, lWitness
    shl     rax, 4
    add     rax, [rbx].GENESIS_CTX.pTriples
    cmp     WORD PTR [rax].TRIPLE_REC.rel_type, REL_IS_A
    CHECK   e, lWitness
    ret
Triple ENDP

; OpenF: RCX = path, EDX = access, R8D = disposition -> RAX = handle
OpenF PROC FRAME
    sub     rsp, 38h
    .ALLOCSTACK 38h
    .ENDPROLOG
    mov     QWORD PTR [rsp + 20h], r8
    xor     r8d, r8d
    xor     r9d, r9d
    mov     QWORD PTR [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp + 30h], 0
    call    CreateFileW
    cmp     rax, INVALID_HANDLE_VALUE
    CHECK   ne, lCorrupt
    add     rsp, 38h
    ret
OpenF ENDP

; LoadFile: RCX = path -> fileBuf, fileLen
LoadFile PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 30h
    .ALLOCSTACK 30h
    .ENDPROLOG
    mov     edx, GENERIC_READ
    mov     r8d, OPEN_EXISTING
    call    OpenF
    mov     rbx, rax
    mov     rcx, rbx
    lea     rdx, fileBuf
    mov     r8d, FILEBUF
    lea     r9, ioCount
    mov     QWORD PTR [rsp + 20h], 0
    call    ReadFile
    test    eax, eax
    CHECK   nz, lCorrupt
    mov     eax, ioCount
    mov     fileLen, rax
    mov     rcx, rbx
    call    CloseHandle
    add     rsp, 30h
    pop     rbx
    ret
LoadFile ENDP

; StoreFile: RCX = path, EDX = length of fileBuf
StoreFile PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    sub     rsp, 38h
    .ALLOCSTACK 38h
    .ENDPROLOG
    mov     esi, edx
    mov     edx, GENERIC_WRITE
    mov     r8d, CREATE_ALWAYS
    call    OpenF
    mov     rbx, rax
    mov     rcx, rbx
    lea     rdx, fileBuf
    mov     r8d, esi
    lea     r9, ioCount
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile
    test    eax, eax
    CHECK   nz, lCorrupt
    cmp     ioCount, esi
    CHECK   e, lCorrupt
    mov     rcx, rbx
    call    CloseHandle
    add     rsp, 38h
    pop     rsi
    pop     rbx
    ret
StoreFile ENDP

; RejectBad: RBX = ctx. Loading pBad must fail and leave the graph intact.
RejectBad PROC FRAME
    push    rsi
    .PUSHREG rsi
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG
    mov     esi, [rbx].GENESIS_CTX.concept_count
    mov     rcx, rbx
    lea     rdx, pBad
    ABI     Genesis_Load
    test    eax, eax
    CHECK   nz, lCorrupt
    cmp     [rbx].GENESIS_CTX.concept_count, esi
    CHECK   e, lCorrupt
    mov     rcx, rbx
    OK0     Genesis_Verify, lCorrupt
    add     rsp, 20h
    pop     rsi
    ret
RejectBad ENDP

; Same: RCX = a, RDX = b, R8 = length
Same PROC
s_loop:
    test    r8, r8
    jz      s_ret
    movzx   eax, BYTE PTR [rcx]
    cmp     al, BYTE PTR [rdx]
    CHECK   e, lPersist
    inc     rcx
    inc     rdx
    dec     r8
    jmp     s_loop
s_ret:
    ret
Same ENDP

; Draw: RBX = ctx, RDX = prompt
Draw PROC FRAME
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    mov     rcx, rbx
    lea     r8, pHtml
    OK0     Genesis_CreativeGenerate, lCreative
    mov     eax, [rbx].GENESIS_CTX.html_len
    test    eax, eax
    CHECK   nz, lCreative
    cmp     eax, [rbx].GENESIS_CTX.html_cap
    CHECK   b, lCreative
    mov     rcx, [rbx].GENESIS_CTX.pHtmlBuf
    mov     BYTE PTR [rcx + rax], 0
    add     rsp, 28h
    ret
Draw ENDP

HTMLHAS MACRO s
    mov     rcx, [rbx].GENESIS_CTX.pHtmlBuf
    lea     rdx, s
    call    ResponseContains
    test    eax, eax
    CHECK   nz, lCreative
ENDM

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
    cld

    mov     ecx, STD_OUTPUT_HANDLE
    call    GetStdHandle
    mov     hOut, rax
    lea     rcx, szBanner
    call    Emit
    call    DS001_InstallVeh
    test    rax, rax
    CHECK   nz, lVeh

    lea     rsi, WideTable
m_widen:
    mov     rcx, QWORD PTR [rsi]
    test    rcx, rcx
    jz      m_widened
    mov     rdx, QWORD PTR [rsi + 8]
    call    Widen
    add     rsi, 16
    jmp     m_widen
m_widened:

    ; Warm up lazy runtime state before sampling handles.
    lea     rcx, ctxC
    OK0     Genesis_Create, lNull
    lea     rcx, ctxC
    ABI     Genesis_Destroy
    call    GetCurrentProcess
    mov     rcx, rax
    lea     rdx, handles0
    call    GetProcessHandleCount

    ; ---- Null context -------------------------------------------------------
    IRP fn, <Genesis_Create, Genesis_LearnText, Genesis_LearnSource, Genesis_CompactCsr, Genesis_Save>
        xor     ecx, ecx
        lea     rdx, pState
        lea     r8, pHtml
        xor     r9d, r9d
        ABI     fn
        test    eax, eax
        CHECK   nz, lNull
    ENDM
IRP fn, <Genesis_Load, Genesis_Query, Genesis_Verify, Genesis_Inspect, Genesis_Certify>
        xor     ecx, ecx
        lea     rdx, pState
        lea     r8, pHtml
        xor     r9d, r9d
        ABI     fn
        test    eax, eax
        CHECK   nz, lNull
    ENDM
IRP fn, <Genesis_RamfV4Save, Genesis_RamfV4Load, Genesis_CreativeGenerate, Genesis_LearnBuffer, GenesisConvSubmit>
        xor     ecx, ecx
        lea     rdx, pState
        lea     r8, pHtml
        xor     r9d, r9d
        ABI     fn
        test    eax, eax
        CHECK   nz, lNull
    ENDM
    xor     ecx, ecx
    ABI     Genesis_Destroy
    xor     ecx, ecx
    lea     rdx, qDirect
    mov     r8d, qDirectN
    lea     r9, proof
    ABI     Genesis_QueryProof
    cmp     eax, GEN_ERR_ARGS
    CHECK   e, lNull
    PASS    lNull

    ; ---- SG002 witness ------------------------------------------------------
    lea     rbx, ctxA
    mov     rcx, rbx
    OK0     Genesis_Create, lWitness
    mov     rcx, rbx
    lea     rdx, pNone
    ABI     Genesis_LearnText
    cmp     eax, GEN_ERR_IO
    CHECK   e, lWitness
    mov     rcx, rbx
    lea     rdx, pWitness
    OK0     Genesis_LearnText, lWitness
    lea     rdx, qDirect
    mov     r8d, qDirectN
    call    Prove
    cmp     eax, GEN_ERR_ARGS
    CHECK   e, lWitness
    mov     rcx, rbx
    OK0     Genesis_CompactCsr, lWitness
    FIND    wSparrow, idA, lWitness
    FIND    wBird, idB, lWitness
    FIND    wAnimal, idC, lWitness

    PROVE   qDirect, lWitness
    lea     rsi, proof
    cmp     DWORD PTR [rsi + 8], 1
    CHECK   e, lWitness
    cmp     DWORD PTR [rsi + 0Ch], REL_IS_A
    CHECK   e, lWitness
    mov     eax, idA
    cmp     DWORD PTR [rsi + 10h], eax
    CHECK   e, lWitness
    cmp     DWORD PTR [rsi + 14h], INVALID_ID
    CHECK   e, lWitness
    mov     eax, idB
    cmp     DWORD PTR [rsi + 18h], eax
    CHECK   e, lWitness
    cmp     DWORD PTR [rsi + 1Ch], 1
    CHECK   e, lWitness
    cmp     DWORD PTR [rsi + 20h], 4
    CHECK   e, lWitness
    cmp     DWORD PTR [rsi + 34h], 15h
    CHECK   e, lWitness
    mov     eax, DWORD PTR [rsi + 24h]
    call    Triple
    mov     ecx, idA
    cmp     [rax].TRIPLE_REC.subj_id, ecx
    CHECK   e, lWitness
    mov     ecx, idB
    cmp     [rax].TRIPLE_REC.obj_id, ecx
    CHECK   e, lWitness
    mov     ecx, DWORD PTR [rsi + 2Ch]
    cmp     [rax].TRIPLE_REC.prov_id, ecx
    CHECK   e, lWitness

    IRP q, <qUnrel, qUnknown, qReverse>
        PROVE   q, lWitness
        cmp     DWORD PTR [rsi + 8], 3
        CHECK   e, lWitness
        cmp     DWORD PTR [rsi + 20h], 0
        CHECK   e, lWitness
        cmp     DWORD PTR [rsi + 34h], 0
        CHECK   e, lWitness
        cmp     QWORD PTR [rsi + 24h], -1
        CHECK   e, lWitness
    ENDM
    lea     rdx, qMalformed
    mov     r8d, qMalformedN
    call    Prove
    cmp     eax, GEN_ERR_ARGS
    CHECK   e, lWitness
    PASS    lWitness

    ; ---- SG002 derived publication -----------------------------------------
    PROVE   qDerived, lPublish
    cmp     DWORD PTR [rsi + 8], 2
    CHECK   e, lPublish
    mov     eax, idA
    cmp     DWORD PTR [rsi + 10h], eax
    CHECK   e, lPublish
    mov     eax, idB
    cmp     DWORD PTR [rsi + 14h], eax
    CHECK   e, lPublish
    mov     eax, idC
    cmp     DWORD PTR [rsi + 18h], eax
    CHECK   e, lPublish
    cmp     DWORD PTR [rsi + 1Ch], 2
    CHECK   e, lPublish
    cmp     DWORD PTR [rsi + 20h], 3
    CHECK   e, lPublish
    cmp     DWORD PTR [rsi + 34h], 3Fh
    CHECK   e, lPublish
    mov     rax, [rbx].GENESIS_CTX.authoritative_generation
    cmp     QWORD PTR [rsi + 38h], rax
    CHECK   e, lPublish
    mov     eax, DWORD PTR [rsi + 24h]
    call    Triple
    mov     ecx, idA
    cmp     [rax].TRIPLE_REC.subj_id, ecx
    CHECK   e, lPublish
    mov     ecx, idB
    cmp     [rax].TRIPLE_REC.obj_id, ecx
    CHECK   e, lPublish
    mov     ecx, DWORD PTR [rsi + 2Ch]
    cmp     [rax].TRIPLE_REC.prov_id, ecx
    CHECK   e, lPublish
    mov     eax, DWORD PTR [rsi + 28h]
    call    Triple
    mov     r12, rax
    mov     ecx, idB
    cmp     [rax].TRIPLE_REC.subj_id, ecx
    CHECK   e, lPublish
    mov     ecx, idC
    cmp     [rax].TRIPLE_REC.obj_id, ecx
    CHECK   e, lPublish
    mov     ecx, DWORD PTR [rsi + 30h]
    cmp     [rax].TRIPLE_REC.prov_id, ecx
    CHECK   e, lPublish
    lea     rdi, proof2
    mov     ecx, 8
    rep     movsq
    lea     rsi, proof

    ; A CSR edge without its canonical triple must not be published.
    mov     WORD PTR [r12].TRIPLE_REC.rel_type, REL_HAS_PART
    lea     rdx, qDerived
    mov     r8d, qDerivedN
    call    Prove
    cmp     eax, GEN_ERR_CORRUPT
    CHECK   e, lPublish
    cmp     DWORD PTR [rsi + 8], 3
    CHECK   e, lPublish
    cmp     DWORD PTR [rsi + 34h], 0
    CHECK   e, lPublish
    mov     WORD PTR [r12].TRIPLE_REC.rel_type, REL_IS_A
    mov     rcx, rbx
    OK0     Genesis_Certify, lPublish
    PASS    lPublish

    ; ---- Persistence --------------------------------------------------------
    mov     rcx, rbx
    lea     rdx, pState
    OK0     Genesis_Save, lPersist
    lea     r13, ctxB
    mov     rcx, r13
    OK0     Genesis_Create, lPersist
    mov     rcx, r13
    lea     rdx, pState
    OK0     Genesis_Load, lPersist
    lea     rcx, [rbx].GENESIS_CTX.concept_count
    lea     rdx, [r13].GENESIS_CTX.concept_count
    mov     r8d, 14h
    call    Same
    mov     rcx, [rbx].GENESIS_CTX.pConcepts
    mov     rdx, [r13].GENESIS_CTX.pConcepts
    mov     r8d, [rbx].GENESIS_CTX.concept_count
    shl     r8, 5
    call    Same
    mov     rcx, [rbx].GENESIS_CTX.pEdges
    mov     rdx, [r13].GENESIS_CTX.pEdges
    mov     eax, [rbx].GENESIS_CTX.edge_count
    imul    r8, rax, SIZEOF CSR_EDGE
    call    Same
    mov     rcx, [rbx].GENESIS_CTX.pRowPtr
    mov     rdx, [r13].GENESIS_CTX.pRowPtr
    mov     r8d, [rbx].GENESIS_CTX.concept_count
    inc     r8d
    shl     r8, 2
    call    Same
    mov     rcx, [rbx].GENESIS_CTX.pTriples
    mov     rdx, [r13].GENESIS_CTX.pTriples
    mov     r8d, [rbx].GENESIS_CTX.triple_count
    shl     r8, 4
    call    Same
    mov     rcx, [rbx].GENESIS_CTX.pLexicon
    mov     rdx, [r13].GENESIS_CTX.pLexicon
    mov     r8d, [rbx].GENESIS_CTX.lexicon_used
    call    Same
    mov     rcx, [rbx].GENESIS_CTX.pProvenance
    mov     rdx, [r13].GENESIS_CTX.pProvenance
    mov     r8d, [rbx].GENESIS_CTX.prov_count
    shl     r8, 6
    call    Same
    mov     rcx, rbx
    ABI     Genesis_Destroy
    mov     rbx, r13
    PROVE   qDerived, lPersist
    lea     rcx, proof
    lea     rdx, proof2
    mov     r8d, 64
    call    Same
    PASS    lPersist

    ; ---- Corruption and partial state --------------------------------------
    lea     rcx, pState
    call    LoadFile
    mov     r12, fileLen
    cmp     r12, 200h
    CHECK   a, lCorrupt
    lea     rdi, fileBuf
    xor     BYTE PTR [rdi + r12 - 1], 5Ah
    lea     rcx, pBad
    mov     edx, r12d
    call    StoreFile
    call    RejectBad
    xor     BYTE PTR [rdi + r12 - 1], 5Ah
    xor     BYTE PTR [rdi], 0FFh
    lea     rcx, pBad
    mov     edx, r12d
    call    StoreFile
    call    RejectBad
    xor     BYTE PTR [rdi], 0FFh
    lea     rcx, pBad
    mov     edx, r12d
    shr     edx, 1
    call    StoreFile
    call    RejectBad
    lea     rcx, pBad
    mov     edx, 16
    call    StoreFile
    call    RejectBad
    lea     rcx, pBad
    xor     edx, edx
    call    StoreFile
    call    RejectBad
    PROVE   qDerived, lCorrupt
    cmp     DWORD PTR [rsi + 8], 2
    CHECK   e, lCorrupt
    mov     rcx, rbx
    lea     rdx, pState
    OK0     Genesis_Load, lCorrupt
    mov     rcx, rbx
    ABI     Genesis_Destroy
    PASS    lCorrupt

    ; ---- Held-out inference -------------------------------------------------
    lea     rbx, ctxA
    mov     rcx, rbx
    OK0     Genesis_Create, lHeld
    mov     rcx, rbx
    lea     rdx, pHeld
    OK0     Genesis_LearnText, lHeld
    mov     rcx, rbx
    OK0     Genesis_CompactCsr, lHeld
    lea     rdi, HeldOut
m_held:
    mov     rdx, QWORD PTR [rdi]
    test    rdx, rdx
    jz      m_held_done
    mov     r8d, DWORD PTR [rdi + 8]
    call    Prove
    test    eax, eax
    CHECK   z, lHeld
    mov     eax, DWORD PTR [rdi + 16]
    cmp     DWORD PTR [rsi + 8], eax
    CHECK   e, lHeld
    mov     eax, DWORD PTR [rdi + 24]
    cmp     DWORD PTR [rsi + 1Ch], eax
    CHECK   e, lHeld
    add     rdi, 32
    jmp     m_held
m_held_done:
    FIND    wKestrel, idA, lHeld
    FIND    wRaptor, idB, lHeld
    FIND    wPredator, idC, lHeld
    PROVE   qH2, lHeld
    mov     eax, idB
    cmp     DWORD PTR [rsi + 14h], eax
    CHECK   e, lHeld
    mov     eax, idC
    cmp     DWORD PTR [rsi + 18h], eax
    CHECK   e, lHeld
    PASS    lHeld

    ; ---- Normalization ------------------------------------------------------
    mov     eax, idA
    shl     rax, 5
    add     rax, [rbx].GENESIS_CTX.pConcepts
    mov     ecx, [rax].CONCEPT_REC.lex_offset
    add     rcx, [rbx].GENESIS_CTX.pLexicon
    lea     rdx, wKestrel
    mov     r8d, wKestrelN
    call    Same
    lea     rdx, qresp
    mov     DWORD PTR [rdx], 32
    lea     rax, response
    mov     QWORD PTR [rdx + 8], rax
    mov     DWORD PTR [rdx + 16], 8192
    mov     rcx, rbx
    lea     rdx, rKestrel
    mov     r8d, rKestrelN
    lea     r9, qresp
    ABI     Genesis_QueryResponse
    cmp     eax, 1
    CHECK   e, lNorm
    HAS     eIsA, lNorm
    PASS    lNorm

    ; ---- Indirect relationships --------------------------------------------
    lea     r13, session
    mov     rcx, r13
    mov     edx, 4096
    ABI     GenesisConvSessionCreate
    cmp     rax, r13
    CHECK   e, lIndirect
    mov     QWORD PTR [r13 + 48h], rbx
    mov     rcx, r13
    mov     edx, 1
    ABI     GenesisConvSetFlashMode
    cmp     eax, 1
    CHECK   e, lIndirect
    ASK     cKestrel, lIndirect
    HAS     ePredator, lIndirect
    HASNOT  eHunter, lIndirect
    mov     rcx, r13
    mov     edx, 2
    ABI     GenesisConvSetFlashMode
    ASK     cKestrel, lIndirect
    HAS     eHunter, lIndirect
    PASS    lIndirect

    ; ---- Color --------------------------------------------------------------
    ASK     cColor, lColor
    HAS     eRed, lColor
    ASK     cNoColor, lColor
    HAS     eAbstain, lColor
    PASS    lColor

    ; ---- Missing answer -----------------------------------------------------
    ASK     cMissing, lMissing
    HAS     eAbstain, lMissing
    mov     rcx, rbx
    lea     rdx, rMissing
    mov     r8d, rMissingN
    lea     r9, qresp
    ABI     Genesis_QueryResponse
    cmp     eax, 2
    CHECK   e, lMissing
    PASS    lMissing

    ; ---- Determinism --------------------------------------------------------
    ASK     cKestrel, lDet
    lea     rcx, response
    mov     edx, 8192
    ABI     GenesisCrc64_Compute
    mov     crcA, rax
    mov     r12d, 5
m_det:
    ASK     cColor, lDet
    ASK     cKestrel, lDet
    lea     rcx, response
    mov     edx, 8192
    ABI     GenesisCrc64_Compute
    cmp     rax, crcA
    CHECK   e, lDet
    dec     r12d
    jnz     m_det
    PASS    lDet

    ; ---- Creative -----------------------------------------------------------
    ABI     Genesis_CreativePropertyReset
    lea     rdx, dOcto
    call    Draw
    HTMLHAS eSvg
    HTMLHAS eOcto
    cmp     DWORD PTR [rbx].GENESIS_CTX.scene_count, 1
    CHECK   e, lCreative
    cmp     DWORD PTR [rbx].GENESIS_CTX.parts_count, 8
    CHECK   ae, lCreative
    mov     rcx, rbx
    mov     edx, 3
    ABI     Genesis_CreativeMemUses
    cmp     eax, 1
    CHECK   e, lCreative
    mov     ecx, 3
    mov     edx, CREATIVE_PROP_COLOR
    mov     r8d, CREATIVE_VALUE_RGBA32
    mov     r9d, 123456h
    OK0     Genesis_CreativePropertyAcquire, lCreative
    lea     rdx, dOcto
    call    Draw
    HTMLHAS eCustom
    ABI     Genesis_CreativePropertyReset
    mov     rcx, rbx
    lea     rdx, dFlamingo
    lea     r8, pHtml
    OK0     Genesis_B015_CreativeGenerate, lCreative
    cmp     DWORD PTR [rbx].GENESIS_CTX.scene_count, 2
    CHECK   e, lCreative
    mov     rcx, rbx
    lea     rdx, dUnicorn
    mov     r8d, dUnicornN
    lea     r9, pHtml
    ABI     Genesis_CreativeDispatch
    cmp     eax, 3
    CHECK   e, lCreative
    PASS    lCreative

    ; ---- RAMF v4 ------------------------------------------------------------
    mov     rcx, rbx
    lea     rdx, pV4
    OK0     Genesis_RamfV4Save, lV4
    lea     rdi, ctxC
    mov     rcx, rdi
    OK0     Genesis_Create, lV4
    mov     rcx, rdi
    lea     rdx, pV4
    OK0     Genesis_B009_RestoreV4, lV4
    mov     eax, [rbx].GENESIS_CTX.concept_count
    cmp     [rdi].GENESIS_CTX.concept_count, eax
    CHECK   e, lV4
    mov     eax, [rbx].GENESIS_CTX.edge_count
    cmp     [rdi].GENESIS_CTX.edge_count, eax
    CHECK   e, lV4
    mov     rcx, rdi
    OK0     Genesis_Verify, lV4
    PASS    lV4

    ; ---- Large inputs -------------------------------------------------------
    lea     rdi, longQ
    mov     ecx, 2048
    mov     eax, 'a'
    rep     stosw
    mov     rcx, r13
    lea     rdx, longQ
    mov     r8d, 1024
    ABI     GenesisConvSubmit
    cmp     eax, 3
    CHECK   e, lLarge
    mov     rcx, rbx
    lea     rdx, longQ
    mov     r8d, 4097
    lea     r9, proof
    ABI     Genesis_QueryProof
    cmp     eax, GEN_ERR_ARGS
    CHECK   e, lLarge
    mov     rcx, rbx
    lea     rdx, longQ
    mov     r8d, 1024
    lea     r9, pHtml
    ABI     Genesis_CreativeDispatch
    cmp     eax, 4
    CHECK   e, lLarge
    mov     rcx, rbx
    lea     rdx, longQ
    mov     r8d, 513
    lea     r9, qresp
    ABI     Genesis_QueryResponse
    cmp     eax, -1
    CHECK   e, lLarge

    lea     rcx, pBig
    mov     edx, GENERIC_WRITE
    mov     r8d, CREATE_ALWAYS
    call    OpenF
    mov     r12, rax
    mov     rcx, r12
    mov     edx, 01000001h
    xor     r8d, r8d
    xor     r9d, r9d
    call    SetFilePointerEx
    mov     rcx, r12
    call    SetEndOfFile
    mov     rcx, r12
    call    CloseHandle
    mov     rcx, rbx
    lea     rdx, pBig
    ABI     Genesis_LearnText
    cmp     eax, GEN_ERR_CAPACITY
    CHECK   e, lLarge

    ; Exhaust the concept arena with distinct words.
    lea     rdi, fileBuf
    xor     r12d, r12d
m_fill:
    mov     eax, r12d
    mov     ecx, 4
m_word:
    mov     edx, eax
    and     edx, 0Fh
    add     dl, 'k'
    mov     BYTE PTR [rdi], dl
    inc     rdi
    shr     eax, 4
    dec     ecx
    jnz     m_word
    mov     BYTE PTR [rdi], ' '
    inc     rdi
    inc     r12d
    cmp     r12d, INIT_CAP_CONCEPTS + 16
    jb      m_fill
    lea     rcx, ctxC
    lea     rdx, fileBuf
    mov     r8d, (INIT_CAP_CONCEPTS + 16) * 5
    xor     r9d, r9d
    ABI     Genesis_LearnBuffer
    cmp     eax, GEN_ERR_CAPACITY
    CHECK   e, lLarge
    lea     rdi, ctxC
    mov     eax, [rdi].GENESIS_CTX.concept_count
    cmp     eax, INIT_CAP_CONCEPTS
    CHECK   be, lLarge
    mov     rcx, rdi
    ABI     Genesis_Destroy
    PASS    lLarge

    ; ---- Candidate adapters -------------------------------------------------
    mov     rcx, rbx
    lea     rdx, scoreA
    mov     r8d, 32
    ABI     Genesis_CandidateHash
    test    rax, rax
    CHECK   nz, lCand
    mov     rcx, rbx
    lea     rdx, scoreA
    lea     r8, scoreA
    mov     r9d, 32
    ABI     Genesis_CandidateEqual
    cmp     eax, 1
    CHECK   e, lCand
    mov     rcx, rbx
    lea     rdx, scoreA
    lea     r8, scoreB
    mov     r9d, 4
    ABI     Genesis_CandidateScore
    cmp     eax, 3
    CHECK   e, lCand
    mov     rcx, rbx
    lea     rdx, restoreBuf
    lea     r8, wKestrel
    mov     r9d, wKestrelN
    OK0     Genesis_CandidateRestore, lCand
    lea     rcx, restoreBuf
    lea     rdx, wKestrel
    mov     r8d, wKestrelN
    call    Same
    mov     rcx, rbx
    lea     rdx, scoreA
    mov     r8d, 32
    ABI     Genesis_CandidateValidate
    cmp     eax, GEN_ERR_CORRUPT
    CHECK   e, lCand
    PASS    lCand

    ; ---- VEH ----------------------------------------------------------------
    lea     rax, excRec
    mov     DWORD PTR [rax], 0C0000005h
    mov     DWORD PTR [rax + 18h], 2
    mov     QWORD PTR [rax + 28h], 1234h
    lea     rcx, excPtrs
    ABI     DS001_VehHandler
    test    eax, eax
    CHECK   z, lVeh
    lea     rax, DS001_FaultRecord
    cmp     QWORD PTR [rax], 1
    CHECK   e, lVeh
    cmp     QWORD PTR [rax + 24], 1234h
    CHECK   e, lVeh
    mov     QWORD PTR [rax], 0
    PASS    lVeh

    ; ---- Cleanup ------------------------------------------------------------
    mov     rcx, r13
    ABI     GenesisConvSessionDestroy
    cmp     eax, 1
    CHECK   e, lClean
    lea     rsi, arenas
    mov     r12d, 15
    lea     rdi, fileBuf
m_save_arena:
    mov     eax, DWORD PTR [rsi]
    mov     rax, QWORD PTR [rbx + rax]
    test    rax, rax
    CHECK   nz, lClean
    mov     QWORD PTR [rdi], rax
    add     rsi, 4
    add     rdi, 8
    dec     r12d
    jnz     m_save_arena
    mov     rcx, rbx
    ABI     Genesis_Destroy
    lea     rsi, arenas
    lea     rdi, fileBuf
    mov     r12d, 15
m_freed:
    mov     eax, DWORD PTR [rsi]
    cmp     QWORD PTR [rbx + rax], 0
    CHECK   e, lClean
    mov     rcx, QWORD PTR [rdi]
    lea     rdx, mbi
    mov     r8d, 48
    call    VirtualQuery
    test    rax, rax
    CHECK   nz, lClean
    cmp     DWORD PTR mbi + 20h, 10000h
    CHECK   e, lClean
    add     rsi, 4
    add     rdi, 8
    dec     r12d
    jnz     m_freed
    mov     rcx, rbx
    lea     rdx, qH1
    ABI     Genesis_Query
    cmp     eax, GEN_ERR_ARGS
    CHECK   e, lClean
    mov     rcx, rbx
    ABI     Genesis_Verify
    test    eax, eax
    CHECK   nz, lClean

    IRP f, <pState, pBad, pV4, pHtml, pBig>
        lea     rcx, f
        call    DeleteFileW
        test    eax, eax
        CHECK   nz, lClean
    ENDM
    call    GetCurrentProcess
    mov     rcx, rax
    lea     rdx, handles1
    call    GetProcessHandleCount
    mov     eax, handles1
    cmp     eax, handles0
    CHECK   be, lClean
    PASS    lClean

    call    DS001_RemoveVeh
    lea     rcx, szDone
    call    Emit
    xor     ecx, ecx
    call    ExitProcess
mainCRTStartup ENDP

END
