; ============================================================================
; nu_combiner_accept.asm -- Pure-MASM Acceptance Suite for NU Combiner V1
; and Repaired Greed Shard/Duplicate Procedures
; ============================================================================
; Zero CRT (/NODEFAULTLIB), ml64 /W3 /WX, links ONLY kernel32.lib + bcrypt.lib
; + src/fabric/*.obj + src/nu/*.obj + greed_shards.obj + greed_duplicates.obj.
;
; Gates:
;   G1: gi_parse_shard_index (Kimi, DeepSeek, expert, non-shard, out-of-range)
;   G2: gi_validate_shard_group (complete, missing/dup, bad single)
;   G3: gi_group_duplicates (pairwise SHA-256 + FileBytes)
;   G4: gi_group_shards (multi-model UTF-16 base-prefix grouping)
;   C1: Kimi K2 13-shard registration (1,096 tensors) + Resolver + UNMAPPED/OOB
;   C2: Router (CPU default, GPU fallback, strict GPU reject, unmapped reject)
;   C3: Dispatch (real Kimi tensor reads vs FabricTensorReadRange + UNMAPPED)
;   C4: Aggregate (ordered streaming SHA-256 + fail-closed partial failure)
;   C7: Second-model Resolver/Router/Dispatch test on DeepSeek-R1 (11 shards)
; ============================================================================
OPTION CASEMAP:NONE

INCLUDE ..\..\src\fabric\fabric_constants.inc
INCLUDE ..\..\src\fabric\fabric_layout.inc
INCLUDE ..\..\src\nu\nu_combiner_contract.inc
INCLUDE ..\..\src\asm\convergence\greed_inventory.inc

EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC

EXTERN gi_parse_shard_index:PROC
EXTERN gi_validate_shard_group:PROC
EXTERN gi_digest_equal:PROC
EXTERN gi_group_duplicates:PROC
EXTERN gi_group_shards:PROC

EXTERN FabricShardTableGetSize:PROC
EXTERN FabricTensorIndexCount:PROC
EXTERN FabricTensorIndexQueryStats:PROC
EXTERN FabricTensorReadRange:PROC
EXTERN FabricComputeSHA256:PROC

EXTERN NuCombinerInit:PROC
EXTERN NuCombinerShutdown:PROC
EXTERN NuCombinerRegisterShardW:PROC
EXTERN NuCombinerResolveTensorByName:PROC
EXTERN NuCombinerResolveLogical:PROC
EXTERN NuCombinerRoute:PROC
EXTERN NuCombinerDispatch:PROC
EXTERN NuCombinerAggregateBegin:PROC
EXTERN NuCombinerAggregateAdd:PROC
EXTERN NuCombinerAggregateFinish:PROC

STD_OUTPUT_HANDLE   EQU -11

.data
ALIGN 8
szBanner        BYTE "=== NU COMBINER CONTRACT V1 + GREED REPAIR ACCEPTANCE ===",13,10,0
szG1Pass        BYTE "[PASS] G1: gi_parse_shard_index (Kimi/DeepSeek/expert/non-shard/invalid)",13,10,0
szG2Pass        BYTE "[PASS] G2: gi_validate_shard_group (complete/dup-gap/bad-single)",13,10,0
szG3Pass        BYTE "[PASS] G3: gi_group_duplicates (SHA-256 + size pairwise marking)",13,10,0
szG4Pass        BYTE "[PASS] G4: gi_group_shards (Kimi + DeepSeek + standalone grouping)",13,10,0
szC1Pass        BYTE "[PASS] C1: Kimi K2 13 shards registered, 1096 tensors, Resolver + UNMAPPED/OOB",13,10,0
szC2Pass        BYTE "[PASS] C2: Router (CPU default, GPU fallback, strict-GPU reject, unmapped reject)",13,10,0
szC3Pass        BYTE "[PASS] C3: Dispatch (Kimi token_embd + output byte-exact vs Fabric + UNMAPPED)",13,10,0
szC4Pass        BYTE "[PASS] C4: Aggregate (ordered SHA-256 verified + fail-closed partial failure)",13,10,0
szC7Pass        BYTE "[PASS] C7: DeepSeek-R1 11 shards registered, Resolver + Dispatch verified",13,10,0
szAllPass       BYTE "=== ALL NU COMBINER V1 + GREED GATES PASSED (EXIT 0) ===",13,10,0
szFailPfx       BYTE "[FAIL] Gate code=",0
szKimiInfo      BYTE "  Kimi K2: tensors=",0
szDsInfo        BYTE "  DeepSeek-R1: tensors=",0
szEncInfo       BYTE " encoded_bytes=",0
szCrLf          BYTE 13,10,0

; UTF-8 tensor names
szTokEmbd       BYTE "token_embd.weight",0
szOutputW       BYTE "output.weight",0
szMissingT      BYTE "nonexistent_nu_tensor_xyz",0

; UTF-16 test filenames for G1/G4
wszKimi1        DW 'K','i','m','i','-','K','2','-','I','n','s','t','r','u','c','t','-','0','9','0','5','-','Q','4','_','K','_','M','-'
                DW '0','0','0','0','1','-','o','f','-','0','0','0','1','3','.','g','g','u','f',0
wszKimi2        DW 'K','i','m','i','-','K','2','-','I','n','s','t','r','u','c','t','-','0','9','0','5','-','Q','4','_','K','_','M','-'
                DW '0','0','0','0','2','-','o','f','-','0','0','0','1','3','.','g','g','u','f',0
wszDs11         DW 'D','e','e','p','S','e','e','k','-','R','1','-','Q','4','_','K','_','M','-'
                DW '0','0','0','1','1','-','o','f','-','0','0','0','1','1','.','g','g','u','f',0
wszExpert       DW 'k','2','_','l','5','6','_','e','3','6','8','_','s','2','_','d','o','w','n','.','b','i','n',0
wszModelfile    DW 'M','o','d','e','l','f','i','l','e',0
wszBadShard     DW 'b','a','d','-','0','0','0','1','4','-','o','f','-','0','0','0','1','3','.','g','g','u','f',0

; Path templates (UTF-16): index digits at fixed offsets
; "F:\OllamaModels\Kimi-K2-Instruct-0905-GGUF\Q4_K_M\Kimi-K2-Instruct-0905-Q4_K_M-00001-of-00013.gguf"
wszKimiTmpl     DW 'F',':','\','O','l','l','a','m','a','M','o','d','e','l','s','\'
                DW 'K','i','m','i','-','K','2','-','I','n','s','t','r','u','c','t','-','0','9','0','5','-','G','G','U','F','\'
                DW 'Q','4','_','K','_','M','\'
                DW 'K','i','m','i','-','K','2','-','I','n','s','t','r','u','c','t','-','0','9','0','5','-','Q','4','_','K','_','M','-'
wszKimiDigits   DW '0','0','0','0','1','-','o','f','-','0','0','0','1','3','.','g','g','u','f',0

; "F:\OllamaModels\DeepSeek-R1-Q4_K_M-COMPLETE\DeepSeek-R1-Q4_K_M-00001-of-00011.gguf"
wszDsTmpl       DW 'F',':','\','O','l','l','a','m','a','M','o','d','e','l','s','\'
                DW 'D','e','e','p','S','e','e','k','-','R','1','-','Q','4','_','K','_','M','-','C','O','M','P','L','E','T','E','\'
                DW 'D','e','e','p','S','e','e','k','-','R','1','-','Q','4','_','K','_','M','-'
wszDsDigits     DW '0','0','0','0','1','-','o','f','-','0','0','0','1','1','.','g','g','u','f',0

.data?
ALIGN 16
g_hStdOut       QWORD ?
g_NumBuf        BYTE 32 DUP(?)

; Greed test structs
ALIGN 16
g_Inv           GI_INVENTORY <>
g_Entries       GI_MODEL_ENTRY 4 DUP(<>)
g_ValGroup      GI_MODEL_ENTRY 3 DUP(<>)

; Combiner test structs
ALIGN 16
g_ScanStats     BYTE SHARD_SCAN_STATS_SIZE DUP(?)
g_Res0          BYTE NU_RESOLVE_RESULT_SIZE DUP(?)
g_Res1          BYTE NU_RESOLVE_RESULT_SIZE DUP(?)
g_Res2          BYTE NU_RESOLVE_RESULT_SIZE DUP(?)
g_Route0        BYTE NU_ROUTE_DECISION_SIZE DUP(?)
g_Route1        BYTE NU_ROUTE_DECISION_SIZE DUP(?)
g_Route2        BYTE NU_ROUTE_DECISION_SIZE DUP(?)
g_Route3        BYTE NU_ROUTE_DECISION_SIZE DUP(?)
g_Req0          BYTE NU_DISPATCH_REQ_SIZE DUP(?)
g_Req1          BYTE NU_DISPATCH_REQ_SIZE DUP(?)
g_ReqUnmap      BYTE NU_DISPATCH_REQ_SIZE DUP(?)
g_Comp0         BYTE NU_DISPATCH_COMPLETION_SIZE DUP(?)
g_Comp1         BYTE NU_DISPATCH_COMPLETION_SIZE DUP(?)
g_CompUnmap     BYTE NU_DISPATCH_COMPLETION_SIZE DUP(?)
g_AggCtx        BYTE NU_AGGREGATE_CTX_SIZE DUP(?)
g_Receipt       BYTE NU_AGGREGATE_RECEIPT_SIZE DUP(?)
g_ExpectedHash  BYTE 32 DUP(?)

; Contiguous 8 KiB payload buffer (g_Buf0 = 4 KiB, g_Buf1 = 4 KiB) + 4 KiB ref buf
ALIGN 16
g_Buf0          BYTE 4096 DUP(?)
g_Buf1          BYTE 4096 DUP(?)
g_RefBuf        BYTE 4096 DUP(?)

.code

; --- Print NUL-terminated ASCII string ---
PrintStr PROC FRAME
    push    rsi
    .pushreg rsi
    sub     rsp, 30h
    .allocstack 30h
    .endprolog

    mov     rsi, rcx
    xor     r8d, r8d
ps_len:
    cmp     byte ptr [rsi + r8], 0
    je      ps_go
    inc     r8d
    jmp     ps_len
ps_go:
    mov     rcx, [g_hStdOut]
    mov     rdx, rsi
    lea     r9, [rsp + 28h]
    mov     qword ptr [rsp + 20h], 0
    call    WriteFile

    add     rsp, 30h
    pop     rsi
    ret
PrintStr ENDP

; --- Print unsigned 64-bit integer in RCX ---
PrintU64 PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    lea     r9, [g_NumBuf + 30]
    mov     byte ptr [r9], 0
    mov     rax, rcx
    mov     r10, 10
    test    rax, rax
    jnz     pu_loop
    dec     r9
    mov     byte ptr [r9], '0'
    jmp     pu_out
pu_loop:
    test    rax, rax
    jz      pu_out
    xor     edx, edx
    div     r10
    add     dl, '0'
    dec     r9
    mov     byte ptr [r9], dl
    jmp     pu_loop
pu_out:
    mov     rcx, r9
    call    PrintStr

    add     rsp, 20h
    pop     rbx
    ret
PrintU64 ENDP

; --- Compare two buffers of length R8 bytes -> RAX = 1 if equal, 0 if diff ---
BufEqual PROC
    xor     r9, r9
be_loop:
    cmp     r9, r8
    jae     be_eq
    mov     al, byte ptr [rcx + r9]
    cmp     al, byte ptr [rdx + r9]
    jne     be_ne
    inc     r9
    jmp     be_loop
be_eq:
    mov     eax, 1
    ret
be_ne:
    xor     eax, eax
    ret
BufEqual ENDP

; --- Patch 2-digit shard index (1..99) at UTF-16 "000XX" (offset +6 bytes) ---
; RCX = pointer to "00001" UTF-16, EDX = shard number (1..99)
PatchShardDigits PROC
    mov     eax, edx
    xor     edx, edx
    mov     r8d, 10
    div     r8d                         ; eax = tens, edx = ones
    add     eax, '0'
    add     edx, '0'
    mov     word ptr [rcx + 6], ax
    mov     word ptr [rcx + 8], dx
    ret
PatchShardDigits ENDP

; --- Fail with exit code ECX ---
FailExit PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    mov     ebx, ecx
    lea     rcx, [szFailPfx]
    call    PrintStr
    mov     ecx, ebx
    call    PrintU64
    lea     rcx, [szCrLf]
    call    PrintStr
    mov     ecx, ebx
    call    ExitProcess

    add     rsp, 20h
    pop     rbx
    ret
FailExit ENDP

; ============================================================================
; mainCRTStartup
; ============================================================================
PUBLIC mainCRTStartup
mainCRTStartup PROC FRAME
    push    rbx
    .pushreg rbx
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
    sub     rsp, 60h
    .allocstack 60h
    .endprolog

    mov     ecx, STD_OUTPUT_HANDLE
    call    GetStdHandle
    mov     [g_hStdOut], rax

    lea     rcx, [szBanner]
    call    PrintStr

    ; ========================================================================
    ; G1: gi_parse_shard_index
    ; ========================================================================
    lea     rcx, [wszKimi1]
    lea     rdx, [rsp + 30h]
    lea     r8, [rsp + 38h]
    call    gi_parse_shard_index
    cmp     eax, 1
    jne     fail_g1
    cmp     qword ptr [rsp + 30h], 1
    jne     fail_g1
    cmp     qword ptr [rsp + 38h], 13
    jne     fail_g1

    lea     rcx, [wszDs11]
    lea     rdx, [rsp + 30h]
    lea     r8, [rsp + 38h]
    call    gi_parse_shard_index
    cmp     eax, 1
    jne     fail_g1
    cmp     qword ptr [rsp + 30h], 11
    jne     fail_g1
    cmp     qword ptr [rsp + 38h], 11
    jne     fail_g1

    lea     rcx, [wszExpert]
    lea     rdx, [rsp + 30h]
    lea     r8, [rsp + 38h]
    call    gi_parse_shard_index
    cmp     eax, 1
    jne     fail_g1
    cmp     qword ptr [rsp + 30h], 2
    jne     fail_g1

    lea     rcx, [wszModelfile]
    lea     rdx, [rsp + 30h]
    lea     r8, [rsp + 38h]
    call    gi_parse_shard_index
    test    eax, eax
    jnz     fail_g1

    lea     rcx, [wszBadShard]
    lea     rdx, [rsp + 30h]
    lea     r8, [rsp + 38h]
    call    gi_parse_shard_index
    test    eax, eax
    jnz     fail_g1

    lea     rcx, [szG1Pass]
    call    PrintStr

    ; ========================================================================
    ; G2: gi_validate_shard_group
    ; ========================================================================
    lea     rbx, [g_ValGroup]
    mov     qword ptr [rbx + 0*SIZEOF GI_MODEL_ENTRY].GI_MODEL_ENTRY.ShardIndex, 1
    mov     qword ptr [rbx + 0*SIZEOF GI_MODEL_ENTRY].GI_MODEL_ENTRY.ShardCount, 3
    mov     qword ptr [rbx + 1*SIZEOF GI_MODEL_ENTRY].GI_MODEL_ENTRY.ShardIndex, 2
    mov     qword ptr [rbx + 1*SIZEOF GI_MODEL_ENTRY].GI_MODEL_ENTRY.ShardCount, 3
    mov     qword ptr [rbx + 2*SIZEOF GI_MODEL_ENTRY].GI_MODEL_ENTRY.ShardIndex, 3
    mov     qword ptr [rbx + 2*SIZEOF GI_MODEL_ENTRY].GI_MODEL_ENTRY.ShardCount, 3

    mov     rcx, rbx
    mov     edx, 3
    call    gi_validate_shard_group
    cmp     eax, 1
    jne     fail_g2

    ; Break completeness: duplicate index 3, missing index 2
    mov     qword ptr [rbx + 1*SIZEOF GI_MODEL_ENTRY].GI_MODEL_ENTRY.ShardIndex, 3
    mov     rcx, rbx
    mov     edx, 3
    call    gi_validate_shard_group
    test    eax, eax
    jnz     fail_g2

    ; Single entry claiming ShardCount=3 must fail
    mov     rcx, rbx
    mov     edx, 1
    call    gi_validate_shard_group
    test    eax, eax
    jnz     fail_g2

    lea     rcx, [szG2Pass]
    call    PrintStr

    ; ========================================================================
    ; G3: gi_group_duplicates
    ; ========================================================================
    lea     rbx, [g_Entries]
    lea     r12, [rbx + 0*SIZEOF GI_MODEL_ENTRY]
    lea     r13, [rbx + 1*SIZEOF GI_MODEL_ENTRY]
    lea     r14, [rbx + 2*SIZEOF GI_MODEL_ENTRY]

    mov     qword ptr [r12].GI_MODEL_ENTRY.EntryId, 10
    mov     qword ptr [r12].GI_MODEL_ENTRY.FileBytes, 4096
    mov     qword ptr [r12].GI_MODEL_ENTRY.Flags, GI_FLAG_HASHED
    mov     byte ptr  [r12].GI_MODEL_ENTRY.Sha256, 0AAh
    mov     qword ptr [r12].GI_MODEL_ENTRY.Next, r13

    mov     qword ptr [r13].GI_MODEL_ENTRY.EntryId, 20
    mov     qword ptr [r13].GI_MODEL_ENTRY.FileBytes, 4096
    mov     qword ptr [r13].GI_MODEL_ENTRY.Flags, GI_FLAG_HASHED
    mov     byte ptr  [r13].GI_MODEL_ENTRY.Sha256, 0AAh
    mov     qword ptr [r13].GI_MODEL_ENTRY.Next, r14

    mov     qword ptr [r14].GI_MODEL_ENTRY.EntryId, 30
    mov     qword ptr [r14].GI_MODEL_ENTRY.FileBytes, 8192
    mov     qword ptr [r14].GI_MODEL_ENTRY.Flags, GI_FLAG_HASHED
    mov     byte ptr  [r14].GI_MODEL_ENTRY.Sha256, 0BBh
    mov     qword ptr [r14].GI_MODEL_ENTRY.Next, 0

    lea     rcx, [g_Inv]
    mov     qword ptr [rcx].GI_INVENTORY.Head, r12
    mov     qword ptr [rcx].GI_INVENTORY.EntryCount, 3
    call    gi_group_duplicates
    cmp     eax, GI_OK
    jne     fail_g3

    test    qword ptr [r13].GI_MODEL_ENTRY.Flags, GI_FLAG_DUPLICATE
    jz      fail_g3
    cmp     qword ptr [r13].GI_MODEL_ENTRY.DuplicateOf, 10
    jne     fail_g3
    lea     rcx, [g_Inv]
    cmp     qword ptr [rcx].GI_INVENTORY.DuplicateBytes, 4096
    jne     fail_g3
    cmp     qword ptr [rcx].GI_INVENTORY.UniqueBytes, 12288
    jne     fail_g3

    lea     rcx, [szG3Pass]
    call    PrintStr

    ; ========================================================================
    ; G4: gi_group_shards
    ; ========================================================================
    lea     r15, [rbx + 3*SIZEOF GI_MODEL_ENTRY]
    lea     rax, [wszKimi1]
    mov     qword ptr [r12].GI_MODEL_ENTRY.PathAddress, rax
    mov     qword ptr [r12].GI_MODEL_ENTRY.Next, r13
    lea     rax, [wszKimi2]
    mov     qword ptr [r13].GI_MODEL_ENTRY.PathAddress, rax
    mov     qword ptr [r13].GI_MODEL_ENTRY.Next, r14
    lea     rax, [wszDs11]
    mov     qword ptr [r14].GI_MODEL_ENTRY.PathAddress, rax
    mov     qword ptr [r14].GI_MODEL_ENTRY.Next, r15
    lea     rax, [wszModelfile]
    mov     qword ptr [r15].GI_MODEL_ENTRY.PathAddress, rax
    mov     qword ptr [r15].GI_MODEL_ENTRY.Next, 0

    lea     rcx, [g_Inv]
    mov     qword ptr [rcx].GI_INVENTORY.Head, r12
    mov     qword ptr [rcx].GI_INVENTORY.EntryCount, 4
    call    gi_group_shards
    cmp     eax, GI_OK
    jne     fail_g4

    lea     rcx, [g_Inv]
    cmp     qword ptr [rcx].GI_INVENTORY.ShardGroupCount, 2
    jne     fail_g4
    mov     rax, [r12].GI_MODEL_ENTRY.ShardGroupId
    cmp     rax, 1
    jne     fail_g4
    cmp     [r13].GI_MODEL_ENTRY.ShardGroupId, rax
    jne     fail_g4
    cmp     qword ptr [r14].GI_MODEL_ENTRY.ShardGroupId, 2
    jne     fail_g4
    cmp     qword ptr [r15].GI_MODEL_ENTRY.ShardGroupId, 0
    jne     fail_g4

    lea     rcx, [szG4Pass]
    call    PrintStr

    ; ========================================================================
    ; C1: Kimi K2 (13 shards) Registration + Resolver + UNMAPPED/OOB
    ; ========================================================================
    mov     ecx, 16777216               ; 16 MiB bounded RAM
    mov     edx, 64                     ; 64 pages
    mov     r8d, 8192                   ; max tensors
    call    NuCombinerInit
    test    eax, eax
    jnz     fail_c1

    xor     r12d, r12d                  ; shard i = 0..12
    xor     r13, r13                    ; cur_logical_base = 0
kimi_reg_loop:
    lea     rcx, [wszKimiDigits]
    lea     edx, [r12d + 1]
    call    PatchShardDigits

    lea     rcx, [wszKimiTmpl]
    mov     rdx, r13
    lea     r8, [rsp + 30h]             ; slot_out
    lea     r9, [g_ScanStats]
    call    NuCombinerRegisterShardW
    test    eax, eax
    jnz     fail_c1

    mov     ecx, dword ptr [rsp + 30h]
    lea     rdx, [rsp + 38h]
    call    FabricShardTableGetSize
    mov     rax, qword ptr [rsp + 38h]
    ; Advance cur_logical_base by page-aligned file size
    add     rax, 4095
    and     rax, -4096
    add     r13, rax

    inc     r12d
    cmp     r12d, 13
    jb      kimi_reg_loop

    ; Verify exact Kimi K2 tensor count == 1096
    lea     rcx, [rsp + 30h]
    lea     rdx, [rsp + 38h]
    lea     r8, [rsp + 40h]
    call    FabricTensorIndexQueryStats

    lea     rcx, [szKimiInfo]
    call    PrintStr
    mov     rcx, qword ptr [rsp + 30h]
    call    PrintU64
    lea     rcx, [szEncInfo]
    call    PrintStr
    mov     rcx, qword ptr [rsp + 38h]
    call    PrintU64
    lea     rcx, [szCrLf]
    call    PrintStr

    cmp     qword ptr [rsp + 30h], 1096
    jne     fail_c1

    ; Resolve token_embd.weight & output.weight
    lea     rcx, [szTokEmbd]
    lea     rdx, [g_Res0]
    call    NuCombinerResolveTensorByName
    test    eax, eax
    jnz     fail_c1

    lea     rcx, [szOutputW]
    lea     rdx, [g_Res1]
    call    NuCombinerResolveTensorByName
    test    eax, eax
    jnz     fail_c1

    ; Missing tensor must return ERR_UNMAPPED (4)
    lea     rcx, [szMissingT]
    lea     rdx, [g_Res2]
    call    NuCombinerResolveTensorByName
    cmp     eax, FABRIC_STATUS_ERR_UNMAPPED
    jne     fail_c1

    ; Unbacked logical offset (1,024 GiB) inside 3,200 GiB must return ERR_UNMAPPED (4)
    mov     rcx, 0000010000000000h
    mov     edx, 4096
    lea     r8, [rsp + 30h]
    lea     r9, [rsp + 38h]
    call    NuCombinerResolveLogical
    cmp     eax, FABRIC_STATUS_ERR_UNMAPPED
    jne     fail_c1

    ; Out-of-bounds offset (>= 3,200 GiB) must return ERR_INVALID (1)
    mov     rcx, FABRIC_CAPACITY_BYTES
    mov     edx, 4096
    lea     r8, [rsp + 30h]
    lea     r9, [rsp + 38h]
    call    NuCombinerResolveLogical
    cmp     eax, FABRIC_STATUS_ERR_INVALID
    jne     fail_c1

    lea     rcx, [szC1Pass]
    call    PrintStr

    ; ========================================================================
    ; C2: Router
    ; ========================================================================
    lea     r14, [g_Res0]
    mov     rcx, qword ptr [r14 + NURES_OFF_LOGICAL_START]
    mov     edx, 4096
    mov     r8d, NU_BACKEND_CPU_FABRIC
    xor     r9d, r9d
    lea     rax, [g_Route0]
    mov     qword ptr [rsp + 20h], rax
    call    NuCombinerRoute
    test    eax, eax
    jnz     fail_c2
    lea     rax, [g_Route0]
    cmp     dword ptr [rax + NURT_OFF_BACKEND_ID], NU_BACKEND_CPU_FABRIC
    jne     fail_c2
    cmp     dword ptr [rax + NURT_OFF_REASON_CODE], NU_REASON_CPU_DEFAULT
    jne     fail_c2

    ; Non-strict GPU request -> deterministic fallback to CPU
    mov     rcx, qword ptr [r14 + NURES_OFF_LOGICAL_START]
    mov     edx, 4096
    mov     r8d, NU_BACKEND_GPU_VULKAN
    xor     r9d, r9d
    lea     rax, [g_Route1]
    mov     qword ptr [rsp + 20h], rax
    call    NuCombinerRoute
    test    eax, eax
    jnz     fail_c2
    lea     rax, [g_Route1]
    cmp     dword ptr [rax + NURT_OFF_BACKEND_ID], NU_BACKEND_CPU_FABRIC
    jne     fail_c2
    cmp     dword ptr [rax + NURT_OFF_REASON_CODE], NU_REASON_GPU_FALLBACK_CPU
    jne     fail_c2

    ; Strict GPU request -> fail closed ERR_NOT_IMPLEMENTED (5)
    mov     rcx, qword ptr [r14 + NURES_OFF_LOGICAL_START]
    mov     edx, 4096
    mov     r8d, NU_BACKEND_GPU_VULKAN
    mov     r9d, NU_ROUTE_FLAG_STRICT_GPU
    lea     rax, [g_Route2]
    mov     qword ptr [rsp + 20h], rax
    call    NuCombinerRoute
    cmp     eax, FABRIC_STATUS_ERR_NOT_IMPLEMENTED
    jne     fail_c2

    ; Unmapped range -> fail closed ERR_UNMAPPED (4)
    mov     rcx, 0000010000000000h
    mov     edx, 4096
    mov     r8d, NU_BACKEND_CPU_FABRIC
    xor     r9d, r9d
    lea     rax, [g_Route3]
    mov     qword ptr [rsp + 20h], rax
    call    NuCombinerRoute
    cmp     eax, FABRIC_STATUS_ERR_UNMAPPED
    jne     fail_c2

    lea     rcx, [szC2Pass]
    call    PrintStr

    ; ========================================================================
    ; C3: Dispatch (2 real Kimi tensor reads + 1 unmapped)
    ; ========================================================================
    ; Req 0: token_embd.weight
    lea     rsi, [g_Req0]
    mov     qword ptr [rsi + NUDR_OFF_REQ_ID], 101
    mov     rax, qword ptr [r14 + NURES_OFF_LOGICAL_START]
    mov     qword ptr [rsi + NUDR_OFF_LOGICAL_START], rax
    mov     qword ptr [rsi + NUDR_OFF_LENGTH], 4096
    lea     rax, [g_Buf0]
    mov     qword ptr [rsi + NUDR_OFF_DST_BUF], rax
    lea     rax, [g_Route0]
    mov     qword ptr [rsi + NUDR_OFF_ROUTE_PTR], rax

    mov     rcx, rsi
    lea     rdx, [g_Comp0]
    call    NuCombinerDispatch
    test    eax, eax
    jnz     fail_c3

    ; Compare byte-for-byte against direct FabricTensorReadRange
    mov     ecx, dword ptr [r14 + NURES_OFF_TENSOR_IDX]
    xor     edx, edx
    lea     r8, [g_RefBuf]
    mov     r9d, 4096
    lea     rax, [rsp + 30h]
    mov     qword ptr [rsp + 20h], rax
    call    FabricTensorReadRange
    test    eax, eax
    jnz     fail_c3

    lea     rcx, [g_Buf0]
    lea     rdx, [g_RefBuf]
    mov     r8d, 4096
    call    BufEqual
    cmp     eax, 1
    jne     fail_c3

    ; Req 1: output.weight
    lea     r15, [g_Res1]
    lea     rsi, [g_Req1]
    mov     qword ptr [rsi + NUDR_OFF_REQ_ID], 102
    mov     rax, qword ptr [r15 + NURES_OFF_LOGICAL_START]
    mov     qword ptr [rsi + NUDR_OFF_LOGICAL_START], rax
    mov     qword ptr [rsi + NUDR_OFF_LENGTH], 4096
    lea     rax, [g_Buf1]
    mov     qword ptr [rsi + NUDR_OFF_DST_BUF], rax
    mov     qword ptr [rsi + NUDR_OFF_ROUTE_PTR], 0

    mov     rcx, rsi
    lea     rdx, [g_Comp1]
    call    NuCombinerDispatch
    test    eax, eax
    jnz     fail_c3

    mov     ecx, dword ptr [r15 + NURES_OFF_TENSOR_IDX]
    xor     edx, edx
    lea     r8, [g_RefBuf]
    mov     r9d, 4096
    lea     rax, [rsp + 30h]
    mov     qword ptr [rsp + 20h], rax
    call    FabricTensorReadRange
    test    eax, eax
    jnz     fail_c3

    lea     rcx, [g_Buf1]
    lea     rdx, [g_RefBuf]
    mov     r8d, 4096
    call    BufEqual
    cmp     eax, 1
    jne     fail_c3

    ; Req Unmapped
    lea     rsi, [g_ReqUnmap]
    mov     qword ptr [rsi + NUDR_OFF_REQ_ID], 103
    mov     rax, 0000010000000000h
    mov     qword ptr [rsi + NUDR_OFF_LOGICAL_START], rax
    mov     qword ptr [rsi + NUDR_OFF_LENGTH], 4096
    lea     rax, [g_RefBuf]
    mov     qword ptr [rsi + NUDR_OFF_DST_BUF], rax
    mov     qword ptr [rsi + NUDR_OFF_ROUTE_PTR], 0

    mov     rcx, rsi
    lea     rdx, [g_CompUnmap]
    call    NuCombinerDispatch
    cmp     eax, FABRIC_STATUS_ERR_UNMAPPED
    jne     fail_c3

    lea     rcx, [szC3Pass]
    call    PrintStr

    ; ========================================================================
    ; C4: Aggregate (happy path SHA-256 + fail-closed partial failure)
    ; ========================================================================
    lea     rcx, [g_AggCtx]
    call    NuCombinerAggregateBegin
    test    eax, eax
    jnz     fail_c4

    lea     rcx, [g_AggCtx]
    lea     rdx, [g_Comp0]
    lea     r8, [g_Buf0]
    call    NuCombinerAggregateAdd
    test    eax, eax
    jnz     fail_c4

    lea     rcx, [g_AggCtx]
    lea     rdx, [g_Comp1]
    lea     r8, [g_Buf1]
    call    NuCombinerAggregateAdd
    test    eax, eax
    jnz     fail_c4

    lea     rcx, [g_AggCtx]
    lea     rdx, [g_Receipt]
    call    NuCombinerAggregateFinish
    test    eax, eax
    jnz     fail_c4

    ; Independent single-shot SHA-256 over contiguous g_Buf0 || g_Buf1 (8192 bytes)
    lea     rcx, [g_Buf0]
    mov     edx, 8192
    lea     r8, [g_ExpectedHash]
    call    FabricComputeSHA256
    test    eax, eax
    jz      fail_c4

    lea     rcx, [g_Receipt + NURC_OFF_DIGEST32]
    lea     rdx, [g_ExpectedHash]
    call    gi_digest_equal
    cmp     eax, 1
    jne     fail_c4

    ; Partial failure aggregate: 1 OK + 1 UNMAPPED -> fail-closed ERR_UNMAPPED
    lea     rcx, [g_AggCtx]
    call    NuCombinerAggregateBegin
    test    eax, eax
    jnz     fail_c4

    lea     rcx, [g_AggCtx]
    lea     rdx, [g_Comp0]
    lea     r8, [g_Buf0]
    call    NuCombinerAggregateAdd

    lea     rcx, [g_AggCtx]
    lea     rdx, [g_CompUnmap]
    lea     r8, [g_RefBuf]
    call    NuCombinerAggregateAdd

    lea     rcx, [g_AggCtx]
    lea     rdx, [g_Receipt]
    call    NuCombinerAggregateFinish
    cmp     eax, FABRIC_STATUS_ERR_UNMAPPED
    jne     fail_c4
    lea     rax, [g_Receipt]
    cmp     dword ptr [rax + NURC_OFF_OK_REQS], 1
    jne     fail_c4
    cmp     dword ptr [rax + NURC_OFF_FAIL_REQS], 1
    jne     fail_c4

    lea     rcx, [szC4Pass]
    call    PrintStr

    call    NuCombinerShutdown

    ; ========================================================================
    ; C7: Second-Model Resolver + Dispatch Test -- DeepSeek-R1 (11 shards)
    ; ========================================================================
    mov     ecx, 16777216
    mov     edx, 64
    mov     r8d, 8192
    call    NuCombinerInit
    test    eax, eax
    jnz     fail_c7

    xor     r12d, r12d                  ; shard i = 0..10
    xor     r13, r13                    ; cur_logical_base = 0
ds_reg_loop:
    lea     rcx, [wszDsDigits]
    lea     edx, [r12d + 1]
    call    PatchShardDigits

    lea     rcx, [wszDsTmpl]
    mov     rdx, r13
    lea     r8, [rsp + 30h]
    lea     r9, [g_ScanStats]
    call    NuCombinerRegisterShardW
    test    eax, eax
    jnz     fail_c7

    mov     ecx, dword ptr [rsp + 30h]
    lea     rdx, [rsp + 38h]
    call    FabricShardTableGetSize
    mov     rax, qword ptr [rsp + 38h]
    add     rax, 4095
    and     rax, -4096
    add     r13, rax

    inc     r12d
    cmp     r12d, 11
    jb      ds_reg_loop

    lea     rcx, [rsp + 30h]
    lea     rdx, [rsp + 38h]
    lea     r8, [rsp + 40h]
    call    FabricTensorIndexQueryStats

    lea     rcx, [szDsInfo]
    call    PrintStr
    mov     rcx, qword ptr [rsp + 30h]
    call    PrintU64
    lea     rcx, [szEncInfo]
    call    PrintStr
    mov     rcx, qword ptr [rsp + 38h]
    call    PrintU64
    lea     rcx, [szCrLf]
    call    PrintStr

    cmp     qword ptr [rsp + 30h], 0
    je      fail_c7

    ; Resolve token_embd.weight & output.weight on DeepSeek-R1
    lea     rcx, [szTokEmbd]
    lea     rdx, [g_Res0]
    call    NuCombinerResolveTensorByName
    test    eax, eax
    jnz     fail_c7

    lea     rcx, [szOutputW]
    lea     rdx, [g_Res1]
    call    NuCombinerResolveTensorByName
    test    eax, eax
    jnz     fail_c7

    ; Dispatch 4 KiB read of DeepSeek-R1 token_embd.weight & compare byte-exact
    lea     r14, [g_Res0]
    lea     rsi, [g_Req0]
    mov     qword ptr [rsi + NUDR_OFF_REQ_ID], 201
    mov     rax, qword ptr [r14 + NURES_OFF_LOGICAL_START]
    mov     qword ptr [rsi + NUDR_OFF_LOGICAL_START], rax
    mov     qword ptr [rsi + NUDR_OFF_LENGTH], 4096
    lea     rax, [g_Buf0]
    mov     qword ptr [rsi + NUDR_OFF_DST_BUF], rax
    mov     qword ptr [rsi + NUDR_OFF_ROUTE_PTR], 0

    mov     rcx, rsi
    lea     rdx, [g_Comp0]
    call    NuCombinerDispatch
    test    eax, eax
    jnz     fail_c7

    mov     ecx, dword ptr [r14 + NURES_OFF_TENSOR_IDX]
    xor     edx, edx
    lea     r8, [g_RefBuf]
    mov     r9d, 4096
    lea     rax, [rsp + 30h]
    mov     qword ptr [rsp + 20h], rax
    call    FabricTensorReadRange
    test    eax, eax
    jnz     fail_c7

    lea     rcx, [g_Buf0]
    lea     rdx, [g_RefBuf]
    mov     r8d, 4096
    call    BufEqual
    cmp     eax, 1
    jne     fail_c7

    ; Unmapped offset on DeepSeek-R1 must still return ERR_UNMAPPED (4)
    mov     rcx, 0000010000000000h
    mov     edx, 4096
    lea     r8, [rsp + 30h]
    lea     r9, [rsp + 38h]
    call    NuCombinerResolveLogical
    cmp     eax, FABRIC_STATUS_ERR_UNMAPPED
    jne     fail_c7

    call    NuCombinerShutdown

    lea     rcx, [szC7Pass]
    call    PrintStr

    lea     rcx, [szAllPass]
    call    PrintStr

    xor     ecx, ecx
    call    ExitProcess

fail_g1:
    mov     ecx, 11
    call    FailExit
fail_g2:
    mov     ecx, 12
    call    FailExit
fail_g3:
    mov     ecx, 13
    call    FailExit
fail_g4:
    mov     ecx, 14
    call    FailExit
fail_c1:
    mov     ecx, 21
    call    FailExit
fail_c2:
    mov     ecx, 22
    call    FailExit
fail_c3:
    mov     ecx, 23
    call    FailExit
fail_c4:
    mov     ecx, 24
    call    FailExit
fail_c7:
    mov     ecx, 27
    call    FailExit

mainCRTStartup ENDP

END
