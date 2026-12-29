; ==============================================================================
; genesis_entry.asm  -  RGIE + Genesis + Curriculum + RAMF unified entry point
; Rewritten 2026-12-07 by Grok Bot verification run (previous 6:23 PM version kept
; in F:\rawrxd_rgie_alt_snapshot_20261207_183432\tree\genesis_entry.asm).
; Previous version: called GenesisArithmetic with 21 as the out pointer, treated
; GenesisInit/CurriculumInit success (1) as failure, mixed rgie_core/genesis_core
; state layouts, and printed "All 35 modules linked" before testing anything.
;
; This entry point only calls existing exported APIs with their documented
; contracts, prints each real return value, and exits with the failure count.
; Usage: rgie.exe [1|2|3|4]  (1 RGIE core, 2 RAMF+exec graph, 3 Curriculum,
;        4 Genesis core; default runs all in that order)
; Every call is routed through AbiProbeCall (rgie_abi_probe.asm) so non-volatile
; register / XMM6-15 clobbers are reported too.  No hardcoded results.
; Pure MASM64, kernel32 only (GetStdHandle, WriteFile, VirtualAlloc, ExitProcess).
; ==============================================================================
option casemap:none

externdef AbiProbeCall:proc
externdef AbiProbeLastMask:proc
; RGIE core
externdef RgieCore_Size:proc
externdef RgieCore_Init:proc
externdef RgieCore_Intern:proc
externdef RgieCore_Learn:proc
externdef RgieCore_Generate:proc
externdef RgieCore_Arithmetic:proc
; Genesis core (genesis_core.asm)
externdef GenesisSize:proc
externdef GenesisInit:proc
externdef GenesisDictIntern:proc
externdef GenesisDictLookup:proc
externdef GenesisObserve:proc
externdef GenesisAim:proc
externdef GenesisTraverseNeighbors:proc
; Genesis Curriculum (genesis_curriculum.asm)
externdef CurriculumSize:proc
externdef CurriculumInit:proc
externdef CurriculumInternWord:proc
externdef CurriculumConceptId:proc
externdef CurriculumObserveText:proc
externdef CurriculumPersistState:proc
externdef CurriculumRestoreState:proc
externdef CurriculumNormalizeUTF8:proc
; RAMF prototype + execution graph (ramf_proto.asm, genesis_exec_graph.asm)
externdef ramf_get_api:proc
externdef GenesisCompileAndRun:proc
; kernel32
externdef GetStdHandle:proc
externdef WriteFile:proc
externdef VirtualAlloc:proc
externdef ExitProcess:proc
externdef GetCommandLineA:proc

STD_OUTPUT_HANDLE   equ -11
MEM_COMMIT_RESERVE  equ 3000h
PAGE_READWRITE      equ 4

DEFSTR MACRO name:REQ, text:REQ
name db text
name&_L equ $ - name
    db 0
ENDM

.const
DEFSTR szHello,   "[rgie.exe] unified entry: RGIE core + Genesis core + Curriculum + RAMF/exec-graph"
DEFSTR szSecR,    "-- P3-10 RGIE core"
DEFSTR szSecG,    "-- P3-11a Genesis Curriculum"
DEFSTR szSecG2,   "-- P3-11b Genesis core (genesis_core.asm)"
DEFSTR szSecF,    "-- P3-12 RAMF prototype + Genesis execution graph"
DEFSTR szPass,    "[PASS] "
DEFSTR szFail,    "[FAIL] "
DEFSTR szAbi,     "[ABI-VIOLATION] mask=0x"
DEFSTR szIn,      " in "
DEFSTR szAct,     "  actual=0x"
DEFSTR szSum1,    "SUMMARY failures=0x"
DEFSTR szSum2,    " abi_violations=0x"
DEFSTR szSum3,    " checks=0x"
DEFSTR szCRLF,    <13,10>
DEFSTR szTxtA,    "a b c a b c a b c"
DEFSTR szA,       "a"
DEFSTR szB,       "b"
DEFSTR szCat,     "cat"
DEFSTR szThe,     "the"
DEFSTR szZebra,   "zebra"
DEFSTR szObs,     "the cat sat on the mat the cat ran"
DEFSTR szRiver,   "river"
DEFSTR szDesert,  "desert"
DEFSTR szSea,     "the river flows to the sea"
DEFSTR szBadU8,   <0C3h>
DEFSTR szProg42,  "set r0 21; set r1 2; mul r0 r1; emit r0"
DEFSTR szProgDz,  "set r0 10; set r1 0; div r0 r1; emit r0"
hexdig db "0123456789ABCDEF"

.data
align 16
g_hOut      dq 0
g_Sel       dq 0        ; 0 = all sections, 1 RGIE, 2 RAMF, 3 Curriculum, 4 Genesis core
g_Fail      dq 0
g_AbiFail   dq 0
g_Checks    dq 0
g_LastRet   dq 0
g_CurName   dq 0
g_CurNameL  dq 0
g_R         dq 0        ; RGIE state
g_G         dq 0        ; Genesis core state
g_C         dq 0        ; Curriculum state
g_C2        dq 0        ; Curriculum restore target
g_Buf       dq 0        ; persist buffer
g_Tmp1      dq 0
g_Tmp2      dq 0
g_Tmp3      dq 0
g_Ids       dd 16 dup(0)
g_Pairs     dd 64 dup(0)
g_Out128    dq 2 dup(0)
g_U8Out     db 16 dup(0)
g_ApiBuf    db 256 dup(0)
g_ExecOut   db 64 dup(0)
g_HexBuf    db 16 dup(0)

.code
; ---- Write(rcx=ptr, rdx=len) ------------------------------------------------
Write PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog
    mov r8, rdx
    mov rdx, rcx
    mov rcx, g_hOut
    lea r9, [rsp+30h]
    mov qword ptr [rsp+20h], 0
    call WriteFile
    add rsp, 38h
    ret
Write ENDP

; ---- WriteHex(rcx=value) ----------------------------------------------------
WriteHex PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    lea r8, g_HexBuf
    lea r9, hexdig
    mov r10d, 16
@@: mov rax, rcx
    shr rax, 60
    mov al, [r9+rax]
    mov [r8], al
    inc r8
    shl rcx, 4
    dec r10d
    jnz @B
    lea rcx, g_HexBuf
    mov edx, 16
    call Write
    add rsp, 28h
    ret
WriteHex ENDP

; ---- AfterCall: check probe mask for the call named g_CurName ----------------
AfterCall PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    call AbiProbeLastMask
    test rax, rax
    jz @F
    mov rbx, rax
    inc g_AbiFail
    lea rcx, szAbi
    mov edx, szAbi_L
    call Write
    mov rcx, rbx
    call WriteHex
    lea rcx, szIn
    mov edx, szIn_L
    call Write
    mov rcx, g_CurName
    mov rdx, g_CurNameL
    call Write
    lea rcx, szCRLF
    mov edx, szCRLF_L
    call Write
@@: add rsp, 20h
    pop rbx
    ret
AfterCall ENDP

; ---- Report(ecx=ok, rdx=label, r8=labellen, r9=actual) -----------------------
Report PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    mov rsi, rdx
    mov rdi, r8
    mov rbx, r9
    inc g_Checks
    test ecx, ecx
    jnz @F
    inc g_Fail
    lea rcx, szFail
    mov edx, szFail_L
    call Write
    jmp rp_l
@@: lea rcx, szPass
    mov edx, szPass_L
    call Write
rp_l:
    mov rcx, rsi
    mov rdx, rdi
    call Write
    lea rcx, szAct
    mov edx, szAct_L
    call Write
    mov rcx, rbx
    call WriteHex
    lea rcx, szCRLF
    mov edx, szCRLF_L
    call Write
    add rsp, 20h
    pop rdi
    pop rsi
    pop rbx
    ret
Report ENDP

SAY MACRO s
    lea rcx, s
    mov edx, s&_L
    call Write
    lea rcx, szCRLF
    mov edx, szCRLF_L
    call Write
ENDM

; PCALL fn, a1..a6 : rax = fn(a1..a6) via AbiProbeCall; also stored in g_LastRet
PCALL MACRO fn:REQ, a1:=<0>, a2:=<0>, a3:=<0>, a4:=<0>, a5:=<0>, a6:=<0>
    LOCAL nm, nmL
    .const
nm  db "&fn"
nmL equ $ - nm
    .code
    lea rax, nm
    mov g_CurName, rax
    mov g_CurNameL, nmL
    mov rax, a4
    mov [rsp+20h], rax
    mov rax, a5
    mov [rsp+28h], rax
    mov rax, a6
    mov [rsp+30h], rax
    mov r9, a3
    mov r8, a2
    mov rdx, a1
    lea rcx, fn
    call AbiProbeCall
    mov g_LastRet, rax
    call AfterCall
    mov rax, g_LastRet
ENDM

; EXPECT actual, expected, cc, "label"   (cc = e, ne, ge, g, l ...; signed compare)
EXPECT MACRO actual:REQ, expected:REQ, cc:REQ, label:REQ
    LOCAL lb, lbL
    .const
lb  db label
lbL equ $ - lb
    .code
    mov r9, actual
    mov rax, expected
    xor ecx, ecx
    cmp r9, rax
    set&cc cl
    lea rdx, lb
    mov r8d, lbL
    call Report
ENDM

ALLOC MACRO dst:REQ, sizeexpr:REQ
    xor ecx, ecx
    mov rdx, sizeexpr
    add rdx, 4096
    mov r8d, MEM_COMMIT_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    mov dst, rax
ENDM

public EntryPoint
EntryPoint PROC FRAME
    sub rsp, 48h
    .allocstack 48h
    .endprolog
    mov ecx, STD_OUTPUT_HANDLE
    call GetStdHandle
    mov g_hOut, rax
    SAY szHello

    ; ---- optional section selector: last char of command line '1'..'4'
    call GetCommandLineA
    mov rcx, rax
cl_end:
    cmp byte ptr [rcx], 0
    je cl_back
    inc rcx
    jmp cl_end
cl_back:
    cmp rcx, rax
    jbe cl_done
    dec rcx
    cmp byte ptr [rcx], ' '
    je cl_back
    movzx edx, byte ptr [rcx]
    sub edx, '0'
    cmp edx, 1
    jb cl_done
    cmp edx, 4
    ja cl_done
    mov g_Sel, rdx
cl_done:
    cmp g_Sel, 0
    je  sec1_run
    cmp g_Sel, 1
    jne sec1_skip
sec1_run:
    ; ================= P3-10: RGIE core =================
    SAY szSecR
    PCALL RgieCore_Size
    mov g_Tmp1, rax
    EXPECT g_Tmp1, 0, g, "RgieCore_Size > 0"
    ALLOC g_R, g_Tmp1
    EXPECT g_R, 0, ne, "VirtualAlloc RGIE state"
    PCALL RgieCore_Init, g_R
    EXPECT rax, 0, e, "RgieCore_Init == 0 (RGIE_OK)"
    PCALL RgieCore_Learn, g_R, OFFSET szTxtA, szTxtA_L
    EXPECT rax, 9, e, "RgieCore_Learn('a b c a b c a b c') == 9 tokens"
    PCALL RgieCore_Intern, g_R, OFFSET szA, szA_L
    mov g_Ids, eax
    PCALL RgieCore_Intern, g_R, OFFSET szB, szB_L
    mov g_Tmp2, rax
    PCALL RgieCore_Generate, g_R, OFFSET g_Ids, 1, OFFSET g_Ids+16, 4
    EXPECT rax, 1, ge, "RgieCore_Generate(seed=a max=4) length >= 1"
    mov eax, dword ptr [g_Ids+16]
    EXPECT rax, g_Tmp2, e, "RgieCore_Generate first token == id('b')"
    PCALL RgieCore_Arithmetic, g_R, 2, 0FFFFFFFFFFFFFFFFh, 2, OFFSET g_Out128
    EXPECT rax, 1, e, "RgieCore_Arithmetic MUL 2^64-1 * 2 reports overflow (1)"
    EXPECT g_Out128+8, 1, e, "RgieCore_Arithmetic MUL high qword == 1"

sec1_skip:
    cmp g_Sel, 0
    je  sec2_run
    cmp g_Sel, 2
    jne sec2_skip
sec2_run:
    ; ================= P3-12: RAMF + execution graph =================
    SAY szSecF
    PCALL ramf_get_api, OFFSET g_ApiBuf
    EXPECT rax, 0, e, "ramf_get_api == 0 (TRIVIAL: header fields are all zero)"
    PCALL GenesisCompileAndRun, OFFSET szProg42, szProg42_L, OFFSET g_ExecOut, 63
    EXPECT rax, 2, e, "GenesisCompileAndRun(21*2) emits 2 bytes"
    movzx eax, word ptr [g_ExecOut]
    EXPECT rax, 3234h, e, "GenesisCompileAndRun output text == '42'"
    mov qword ptr [g_ExecOut], 0
    PCALL GenesisCompileAndRun, OFFSET szProgDz, szProgDz_L, OFFSET g_ExecOut, 63
    EXPECT rax, 0, e, "GenesisCompileAndRun(div by zero) suppressed (0 bytes)"

sec2_skip:
    cmp g_Sel, 0
    je  sec3_run
    cmp g_Sel, 3
    jne sec3_skip
sec3_run:
    ; ================= P3-11: Genesis core + Curriculum =================
    SAY szSecG
    PCALL CurriculumSize
    mov g_Tmp1, rax
    EXPECT g_Tmp1, 272448, e, "CurriculumSize == 272448 (documented)"
    ALLOC g_C, g_Tmp1
    ALLOC g_C2, g_Tmp1
    ALLOC g_Buf, g_Tmp1
    PCALL CurriculumInit, g_C
    EXPECT rax, 1, e, "CurriculumInit == 1 (ok)"
    PCALL CurriculumInternWord, g_C, OFFSET szRiver, szRiver_L
    mov g_Tmp2, rax
    PCALL CurriculumInternWord, g_C, OFFSET szRiver, szRiver_L
    EXPECT rax, g_Tmp2, e, "CurriculumInternWord('river') dedup"
    PCALL CurriculumConceptId, g_C, OFFSET szRiver, szRiver_L
    EXPECT rax, g_Tmp2, e, "CurriculumConceptId('river') == interned id"
    PCALL CurriculumConceptId, g_C, OFFSET szDesert, szDesert_L
    EXPECT rax, -1, e, "CurriculumConceptId('desert') == -1 (unknown)"
    PCALL CurriculumObserveText, g_C, OFFSET szSea, szSea_L
    EXPECT rax, 6, e, "CurriculumObserveText(6 words) == 6"
    PCALL CurriculumNormalizeUTF8, OFFSET szBadU8, szBadU8_L, OFFSET g_U8Out, 16
    EXPECT rax, -1, e, "CurriculumNormalizeUTF8(truncated C3) == -1"
    PCALL CurriculumPersistState, g_C, g_Buf, g_Tmp1
    mov g_Tmp3, rax
    EXPECT g_Tmp3, 0, g, "CurriculumPersistState bytes > 0"
    PCALL CurriculumRestoreState, g_C2, g_Buf, g_Tmp3
    EXPECT rax, g_Tmp1, e, "CurriculumRestoreState == state size"
    PCALL CurriculumConceptId, g_C2, OFFSET szRiver, szRiver_L
    EXPECT rax, g_Tmp2, e, "restored state still knows 'river' (round trip)"

sec3_skip:
    cmp g_Sel, 0
    je  sec4_run
    cmp g_Sel, 4
    jne sec4_skip
sec4_run:
    ; ---- Genesis core runs last: GenesisInit faulted in the first run of this file
    SAY szSecG2
    PCALL GenesisSize
    mov g_Tmp1, rax
    EXPECT g_Tmp1, 49216, e, "GenesisSize == 49216 (documented arena size)"
    ALLOC g_G, g_Tmp1
    PCALL GenesisInit, g_G
    EXPECT rax, 1, e, "GenesisInit == 1 (ok)"
    PCALL GenesisDictIntern, g_G, OFFSET szCat, szCat_L
    mov g_Tmp2, rax
    EXPECT g_Tmp2, 0, ge, "GenesisDictIntern('cat') returns slot"
    PCALL GenesisDictIntern, g_G, OFFSET szCat, szCat_L
    EXPECT rax, g_Tmp2, e, "GenesisDictIntern('cat') again == same slot (dedup)"
    PCALL GenesisDictLookup, g_G, OFFSET szZebra, szZebra_L
    EXPECT rax, -1, e, "GenesisDictLookup('zebra') == -1 (absent)"
    PCALL GenesisObserve, g_G, OFFSET szObs, szObs_L
    EXPECT rax, 9, e, "GenesisObserve(9-word sentence) == 9 tokens"
    PCALL GenesisDictLookup, g_G, OFFSET szThe, szThe_L
    mov g_Tmp3, rax
    PCALL GenesisAim, g_G, g_Tmp3, 0
    EXPECT rax, g_Tmp2, e, "GenesisAim(from 'the') == 'cat' (strongest learned edge)"
    PCALL GenesisTraverseNeighbors, g_G, g_Tmp3, OFFSET g_Pairs, 32
    EXPECT rax, 2, ge, "GenesisTraverseNeighbors('the') >= 2 edges"


sec4_skip:
    ; ================= summary =================
    lea rcx, szSum1
    mov edx, szSum1_L
    call Write
    mov rcx, g_Fail
    call WriteHex
    lea rcx, szSum2
    mov edx, szSum2_L
    call Write
    mov rcx, g_AbiFail
    call WriteHex
    lea rcx, szSum3
    mov edx, szSum3_L
    call Write
    mov rcx, g_Checks
    call WriteHex
    lea rcx, szCRLF
    mov edx, szCRLF_L
    call Write
    mov rcx, g_Fail
    add rcx, g_AbiFail
    call ExitProcess
EntryPoint ENDP
END
