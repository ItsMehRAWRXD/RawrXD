; ============================================================================
; genesis_cert_harness.asm — CT01 sparse ingestion harness
; Opens acceptance/runtime/genesis_concepts.txt, builds the sparse index,
; checks hits and misses, materializes records into the Genesis core, reads
; keys and payloads, and runs a Beaconism eviction sweep.
; Zero CRT | Kernel32 only | Win64 ABI
; ============================================================================

OPTION CASEMAP:NONE

EXTERNDEF GetStdHandle:PROC
EXTERNDEF WriteFile:PROC
EXTERNDEF ExitProcess:PROC
EXTERNDEF GenesisInit:PROC
EXTERNDEF GenesisDictLookup:PROC
EXTERNDEF GenesisIdx_OpenMapped:PROC
EXTERNDEF GenesisIdx_CloseMapped:PROC
EXTERNDEF GenesisIdx_BuildFromConcepts:PROC
EXTERNDEF GenesisIdx_Lookup:PROC
EXTERNDEF GenesisIdx_MaterializeRecord:PROC
EXTERNDEF GenesisIdx_ReadKey:PROC
EXTERNDEF GenesisIdx_ReadPayload:PROC
EXTERNDEF GenesisIdx_EvictBeaconStep:PROC

WSTR MACRO lbl, txt
lbl LABEL WORD
    FORC ch, <txt>
        DW '&ch'
    ENDM
    DW 0
ENDM

.CONST
szBanner    DB "=== GENESIS CT01 sparse ingestion ===", 13, 10, 0
szPass      DB "=== ALL CT01 CHECKS PASSED ===", 13, 10, 0
szFail      DB "=== CT01 FAILURE ===", 13, 10, 0
szK1        DB "executeOnGCP", 0
szK2        DB "FSGSBASE", 0
szK3        DB "CLASS::TimingResult", 0
szK4        DB "Send", 0
szK5        DB "ggml_sycl_op_swiglu", 0
szM1        DB "zzz_nonexistent_concept_xyz", 0
szM2        DB "executeOnGC", 0
szPay       DB "Intelligent routing", 0
ALIGN 8
g_Keys      DQ szK1, szK2, szK3, szK4, szK5
g_Misses    DQ szM1, szM2
WSTR wszPath, acceptance/runtime/genesis_concepts.txt

.DATA?
ALIGN 16
g_State     DB 64 DUP(?)
g_Core      DB 67648 DUP(?)
g_Buf       DB 512 DUP(?)
g_Entry     DQ ?
g_Out       DQ ?
g_Id        DD ?
g_Syn       DD ?

.CODE

Len PROC
    xor     eax, eax
len_l:
    cmp     BYTE PTR [rcx + rax], 0
    je      len_d
    inc     eax
    jmp     len_l
len_d:
    ret
Len ENDP

Say PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 30h
    .allocstack 30h
    .endprolog
    mov     rbx, rcx
    call    Len
    mov     rcx, g_Out
    mov     rdx, rbx
    mov     r8d, eax
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile
    add     rsp, 30h
    pop     rbx
    ret
Say ENDP

; Lookup: RCX = key -> RAX = offset
Lookup PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog
    mov     rbx, rcx
    call    Len
    lea     rcx, g_State
    mov     rdx, rbx
    mov     r8d, eax
    lea     r9, g_Entry
    call    GenesisIdx_Lookup
    add     rsp, 20h
    pop     rbx
    ret
Lookup ENDP

; Same: RCX, RDX -> EAX = 1 when equal strings
Same PROC
    xor     eax, eax
same_l:
    mov     r8b, BYTE PTR [rcx + rax]
    cmp     r8b, BYTE PTR [rdx + rax]
    jne     same_n
    inc     eax
    test    r8b, r8b
    jnz     same_l
    mov     eax, 1
    ret
same_n:
    xor     eax, eax
    ret
Same ENDP

CHECK MACRO n
    mov     r15d, n
ENDM

PUBLIC mainCRTStartup
mainCRTStartup PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    r15
    .pushreg r15
    sub     rsp, 30h
    .allocstack 30h
    .endprolog
    mov     ecx, -11
    call    GetStdHandle
    mov     g_Out, rax
    lea     rcx, szBanner
    call    Say

    CHECK 1
    lea     rcx, g_Core
    call    GenesisInit
    test    eax, eax
    jz      fail
    CHECK 2
    lea     rcx, g_State
    lea     rdx, wszPath
    xor     r8d, r8d
    call    GenesisIdx_OpenMapped
    test    eax, eax
    jz      fail
    CHECK 3
    lea     rcx, g_State
    call    GenesisIdx_BuildFromConcepts
    cmp     eax, 5
    jb      fail

    xor     ebx, ebx
hit_loop:
    CHECK 4
    lea     rsi, g_Keys
    mov     rsi, QWORD PTR [rsi + rbx*8]
    mov     rcx, rsi
    call    Lookup
    cmp     rax, -1
    je      fail
    CHECK 5
    mov     rcx, g_Entry
    lea     rdx, g_State
    lea     r8, g_Buf
    mov     r9d, 512
    call    GenesisIdx_ReadKey
    test    eax, eax
    jz      fail
    lea     rcx, g_Buf
    mov     rdx, rsi
    call    Same
    test    eax, eax
    jz      fail
    CHECK 6
    lea     rcx, g_State
    mov     rdx, g_Entry
    lea     r8, g_Id
    lea     r9, g_Syn
    lea     rax, g_Core
    mov     QWORD PTR [rsp + 20h], rax
    call    GenesisIdx_MaterializeRecord
    test    eax, eax
    jz      fail
    CHECK 7
    mov     rcx, rsi
    call    Len
    lea     rcx, g_Core
    mov     rdx, rsi
    mov     r8d, eax
    call    GenesisDictLookup
    cmp     eax, g_Id
    jne     fail
    inc     ebx
    cmp     ebx, 5
    jb      hit_loop

    xor     ebx, ebx
miss_loop:
    CHECK 8
    lea     rax, g_Misses
    mov     rcx, QWORD PTR [rax + rbx*8]
    call    Lookup
    cmp     rax, -1
    jne     fail
    inc     ebx
    cmp     ebx, 2
    jb      miss_loop

    CHECK 9
    lea     rcx, szK1
    call    Lookup
    mov     rcx, g_Entry
    lea     rdx, g_State
    lea     r8, g_Buf
    mov     r9d, 512
    call    GenesisIdx_ReadPayload
    test    eax, eax
    jz      fail
    lea     rcx, g_Buf
    lea     rdx, szPay
    call    Same
    test    eax, eax
    jz      fail

    CHECK 10
    mov     rcx, g_Entry
    lea     rdx, g_State
    lea     r8, g_Buf
    mov     r9d, 4
    call    GenesisIdx_ReadKey
    test    eax, eax
    jnz     fail

    CHECK 11
    lea     rcx, g_State
    mov     edx, DWORD PTR [g_State + 28h]
    call    GenesisIdx_EvictBeaconStep
    test    eax, eax
    jnz     fail
    lea     rcx, g_State
    mov     edx, DWORD PTR [g_State + 28h]
    call    GenesisIdx_EvictBeaconStep
    test    eax, eax
    jz      fail

    lea     rcx, g_State
    call    GenesisIdx_CloseMapped
    lea     rcx, szPass
    call    Say
    xor     ecx, ecx
    call    ExitProcess
fail:
    lea     rcx, szFail
    call    Say
    mov     ecx, r15d
    call    ExitProcess
mainCRTStartup ENDP

END
