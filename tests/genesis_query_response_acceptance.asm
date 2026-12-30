INCLUDE genesis_g19.inc

EXTERN Genesis_QueryResponse:PROC
EXTERN Genesis_ResponseBytes:PROC
EXTERN Fnv1a64Hash:PROC

PUBLIC mainCRTStartup

GR_STRUCT       EQU 0
GR_STATUS       EQU 4
GR_TEXT         EQU 8
GR_CAPACITY     EQU 16
GR_WRITTEN      EQU 20
GR_EVIDENCE     EQU 24
GR_FLAGS        EQU 28
GR_BYTES        EQU 32

GR_OK           EQU 1
GR_ABSTAIN      EQU 2
GR_INVALID      EQU -1
GR_SMALL        EQU -2
GR_GRAPH        EQU -3

OUT_BYTES       EQU 4096
DIGEST_COUNT    EQU 10

GUARD_A         EQU 1122334455667788h
GUARD_B         EQU 8877665544332211h

.const

fixture_path dw 'g','c','0','1','_'
             dw 'l','e','a','r','n'
             dw '.','t','x','t',0

q_alpha LABEL WORD
    dw 'a','l','p','h','a'
q_alpha_len EQU ($-q_alpha)/2

q_definition LABEL WORD
    dw 'W','h','a','t',' '
    dw 'i','s',' '
    dw 'a','l','p','h','a','?'
q_definition_len EQU ($-q_definition)/2

q_unknown LABEL WORD
    dw 'z','z','y','z','x','_'
    dw 'm','i','s','s','i','n','g'
q_unknown_len EQU ($-q_unknown)/2

expected_first db "alpha --is-a--> beta",10
expected_first_len EQU $-expected_first

expected_second db "beta --has-part--> gamma",10
expected_second_len EQU $-expected_second

expected_abstain db "Insufficient learned knowledge for this query."
expected_abstain_len EQU $-expected_abstain

.data

ALIGN 16

ctx_guard_before dq GUARD_A
test_ctx GENESIS_CTX <>
ctx_guard_after dq GUARD_B

ALIGN 16

desc_guard_before dq GUARD_A

test_response LABEL BYTE
    dd GR_BYTES
    dd 0
    dq OFFSET test_output
    dd OUT_BYTES
    dd 0
    dd 0
    dd 0

desc_guard_after dq GUARD_B

ALIGN 16

out_guard_before dq GUARD_A
test_output db OUT_BYTES dup(0)
out_guard_after dq GUARD_B

ALIGN 16

digest_before dq DIGEST_COUNT dup(0)
digest_after  dq DIGEST_COUNT dup(0)

first_response db OUT_BYTES dup(0)
first_length dd 0

.code

; ============================================================
; Bounded substring search.
;
; RCX = response bytes
; EDX = response length
; R8  = expected byte sequence
; R9D = expected length
;
; EAX = 1 found, 0 absent
; ============================================================

gc_contains PROC

    test r9d, r9d
    jz gcc_found

    cmp edx, r9d
    jb gcc_missing

    sub edx, r9d

    xor r10d, r10d

gcc_outer:

    cmp r10d, edx
    ja gcc_missing

    xor r11d, r11d

gcc_inner:

    cmp r11d, r9d
    jae gcc_found

    mov eax, r10d
    add eax, r11d

    mov al, BYTE PTR [rcx+rax]

    cmp al, BYTE PTR [r8+r11]
    jne gcc_next

    inc r11d
    jmp gcc_inner

gcc_next:

    inc r10d
    jmp gcc_outer

gcc_found:

    mov eax, 1
    ret

gcc_missing:

    xor eax, eax
    ret

gc_contains ENDP

; ============================================================
; Capture context and learned-region fingerprints.
;
; RCX = GENESIS_CTX
; RDX = ten-QWORD digest destination
;
; Covers:
;   context descriptor
;   active concept records
;   CSR row pointers
;   active edges
;   provenance records
;   used lexicon
;   active triples
;   full hash table
;   active edge-build heads
;   active edge-build links
; ============================================================

GC_HASH MACRO ptrField, countField, stride, slot

    mov rcx, [rbx].GENESIS_CTX.ptrField
    mov edx, [rbx].GENESIS_CTX.countField

    imul rdx, stride

    call Fnv1a64Hash

    mov QWORD PTR [rsi+slot*8], rax

ENDM

gc_digest PROC FRAME

    push rbx
    .pushreg rbx

    push rsi
    .pushreg rsi

    sub rsp, 28h
    .allocstack 28h
    .endprolog

    mov rbx, rcx
    mov rsi, rdx

    mov rcx, rbx
    mov edx, SIZEOF GENESIS_CTX

    call Fnv1a64Hash

    mov QWORD PTR [rsi], rax

    GC_HASH pConcepts, concept_count, SIZEOF CONCEPT_REC, 1

    mov rcx, [rbx].GENESIS_CTX.pRowPtr
    mov edx, [rbx].GENESIS_CTX.concept_count
    inc rdx
    shl rdx, 2

    call Fnv1a64Hash

    mov QWORD PTR [rsi+16], rax

    GC_HASH pEdges, edge_count, SIZEOF CSR_EDGE, 3
    GC_HASH pProvenance, prov_count, SIZEOF PROVENANCE_REC, 4
    GC_HASH pLexicon, lexicon_used, 1, 5
    GC_HASH pTriples, triple_count, SIZEOF TRIPLE_REC, 6
    GC_HASH pConceptHashTab, hash_cap, 4, 7
    GC_HASH pEdgeBuildHead, concept_count, 4, 8
    GC_HASH pEdgeBuildNext, triple_count, 4, 9

    add rsp, 28h

    pop rsi
    pop rbx

    ret

gc_digest ENDP

; ============================================================
; Check all fixed canaries.
;
; EAX = 1 intact, 0 corrupted
; ============================================================

gc_guards PROC

    mov rax, GUARD_A

    cmp QWORD PTR [ctx_guard_before], rax
    jne gcg_bad

    cmp QWORD PTR [desc_guard_before], rax
    jne gcg_bad

    cmp QWORD PTR [out_guard_before], rax
    jne gcg_bad

    mov rax, GUARD_B

    cmp QWORD PTR [ctx_guard_after], rax
    jne gcg_bad

    cmp QWORD PTR [desc_guard_after], rax
    jne gcg_bad

    cmp QWORD PTR [out_guard_after], rax
    jne gcg_bad

    mov eax, 1
    ret

gcg_bad:

    xor eax, eax
    ret

gc_guards ENDP

; ============================================================
; Prepare and execute response request.
;
; R15D retains the failing acceptance stage.
; All bytes beyond declared capacity must remain CCh.
; ============================================================

GC_CALL MACRO queryLabel, queryLen, cap, stage

    mov r15d, stage

    lea rdi, test_output
    mov ecx, OUT_BYTES
    mov al, 0CCh

    cld
    rep stosb

    mov DWORD PTR [test_response+GR_STRUCT], GR_BYTES
    mov DWORD PTR [test_response+GR_STATUS], 0

    lea rax, test_output
    mov QWORD PTR [test_response+GR_TEXT], rax

    mov DWORD PTR [test_response+GR_CAPACITY], cap
    mov DWORD PTR [test_response+GR_WRITTEN], 0FFFFFFFFh
    mov DWORD PTR [test_response+GR_EVIDENCE], 0FFFFFFFFh
    mov DWORD PTR [test_response+GR_FLAGS], 0FFFFFFFFh

    lea rcx, test_ctx
    lea rdx, queryLabel
    mov r8d, queryLen
    lea r9, test_response

    call Genesis_QueryResponse

    mov r14d, eax

ENDM

; ============================================================
; Verify native status, descriptor status, termination,
; guards and writes beyond the declared output capacity.
; ============================================================

GC_CHECK MACRO expected, cap

    LOCAL gc_tail
    LOCAL gc_tail_done

    cmp r14d, expected
    jne gc_fail

    cmp DWORD PTR [test_response+GR_STATUS], expected
    jne gc_fail

    mov eax, DWORD PTR [test_response+GR_WRITTEN]

    IF expected LT 0

        test eax, eax
        jnz gc_fail

        cmp DWORD PTR [test_response+GR_EVIDENCE], 0
        jne gc_fail

        cmp DWORD PTR [test_response+GR_FLAGS], 0
        jne gc_fail

    ELSE

        test eax, eax
        jz gc_fail

    ENDIF

    cmp eax, cap
    jae gc_fail

    lea r11, test_output

    cmp BYTE PTR [r11+rax], 0
    jne gc_fail

    mov ecx, cap

gc_tail:

    cmp ecx, OUT_BYTES
    jae gc_tail_done

    cmp BYTE PTR [r11+rcx], 0CCh
    jne gc_fail

    inc ecx
    jmp gc_tail

gc_tail_done:

    call gc_guards

    cmp eax, 1
    jne gc_fail

ENDM

GC_EXPECT_TEXT MACRO expectedLabel, expectedLen

    lea rcx, test_output
    mov edx, DWORD PTR [test_response+GR_WRITTEN]

    lea r8, expectedLabel
    mov r9d, expectedLen

    call gc_contains

    cmp eax, 1
    jne gc_fail

ENDM

GC_UNCHANGED MACRO

    lea rcx, test_ctx
    lea rdx, digest_after

    call gc_digest

    lea rsi, digest_before
    lea rdi, digest_after

    mov ecx, DIGEST_COUNT

    cld
    repe cmpsq

    jne gc_fail

ENDM

; ============================================================
; Native executable entry.
; ============================================================

mainCRTStartup PROC FRAME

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

    push r14
    .pushreg r14

    push r15
    .pushreg r15

    sub rsp, 20h
    .allocstack 20h
    .endprolog

    ; --------------------------------------------------------
    ; Stage 1: ABI descriptor size.
    ; --------------------------------------------------------

    mov r15d, 1

    call Genesis_ResponseBytes

    cmp eax, GR_BYTES
    jne gc_fail

    ; --------------------------------------------------------
    ; Stage 2: Actual Genesis initialization.
    ; --------------------------------------------------------

    mov r15d, 2

    lea rcx, test_ctx

    call Genesis_Create

    test eax, eax
    jnz gc_fail

    ; --------------------------------------------------------
    ; Stage 3: Learn the external text fixture.
    ; --------------------------------------------------------

    mov r15d, 3

    lea rcx, test_ctx
    lea rdx, fixture_path

    call Genesis_LearnText

    test eax, eax
    jnz gc_fail

    ; --------------------------------------------------------
    ; Stage 4: Compact actual learned triples into CSR.
    ; --------------------------------------------------------

    mov r15d, 4

    lea rcx, test_ctx

    call Genesis_CompactCsr

    test eax, eax
    jnz gc_fail

    ; Ensure the learned store is nonempty.

    lea rbx, test_ctx

    cmp DWORD PTR [rbx].GENESIS_CTX.concept_count, 3
    jb gc_fail

    cmp DWORD PTR [rbx].GENESIS_CTX.edge_count, 2
    jb gc_fail

    cmp DWORD PTR [rbx].GENESIS_CTX.csr_dirty, 0
    jne gc_fail

    ; Preserve fingerprints before read-only queries.

    lea rcx, test_ctx
    lea rdx, digest_before

    call gc_digest

    ; --------------------------------------------------------
    ; Stage 5: Learned direct relationship and second hop.
    ; --------------------------------------------------------

    GC_CALL q_alpha, q_alpha_len, OUT_BYTES, 5
    GC_CHECK GR_OK, OUT_BYTES

    GC_EXPECT_TEXT expected_first, expected_first_len
    GC_EXPECT_TEXT expected_second, expected_second_len

    GC_UNCHANGED

    ; Retain the complete response for deterministic comparison.

    mov ecx, DWORD PTR [test_response+GR_WRITTEN]
    mov DWORD PTR [first_length], ecx

    inc ecx

    lea rsi, test_output
    lea rdi, first_response

    cld
    rep movsb

    ; --------------------------------------------------------
    ; Stage 6: Natural query grammar, same learned subject.
    ; --------------------------------------------------------

    GC_CALL q_definition, q_definition_len, OUT_BYTES, 6
    GC_CHECK GR_OK, OUT_BYTES

    GC_EXPECT_TEXT expected_first, expected_first_len
    GC_EXPECT_TEXT expected_second, expected_second_len

    mov eax, DWORD PTR [first_length]

    cmp DWORD PTR [test_response+GR_WRITTEN], eax
    jne gc_fail

    mov ecx, eax
    inc ecx

    lea rsi, first_response
    lea rdi, test_output

    cld
    repe cmpsb

    jne gc_fail

    GC_UNCHANGED

    ; --------------------------------------------------------
    ; Stage 7: Unknown subject must abstain without learning.
    ; --------------------------------------------------------

    GC_CALL q_unknown, q_unknown_len, OUT_BYTES, 7
    GC_CHECK GR_ABSTAIN, OUT_BYTES

    GC_EXPECT_TEXT expected_abstain, expected_abstain_len

    cmp DWORD PTR [test_response+GR_EVIDENCE], 0
    jne gc_fail

    cmp DWORD PTR [test_response+GR_FLAGS], 0
    jne gc_fail

    GC_UNCHANGED

    ; --------------------------------------------------------
    ; Stage 8: Deliberately undersized output capacity.
    ; --------------------------------------------------------

    GC_CALL q_alpha, q_alpha_len, 8, 8
    GC_CHECK GR_SMALL, 8

    GC_UNCHANGED

    ; --------------------------------------------------------
    ; Stage 9: One-byte output capacity.
    ; Only a terminating NUL can fit.
    ; --------------------------------------------------------

    GC_CALL q_alpha, q_alpha_len, 1, 9
    GC_CHECK GR_SMALL, 1

    GC_UNCHANGED

    ; --------------------------------------------------------
    ; Stage 10: Malformed CSR row rejection.
    ;
    ; Locate the actual learned alpha concept by exact lexicon
    ; bytes. Do not assume a fixture-specific concept ID.
    ; --------------------------------------------------------

    mov r15d, 10

    lea rbx, test_ctx

    xor r10d, r10d

gc_find_alpha:

    cmp r10d, [rbx].GENESIS_CTX.concept_count
    jae gc_fail

    mov eax, r10d

    shl rax, 5

    add rax, [rbx].GENESIS_CTX.pConcepts

    cmp WORD PTR [rax].CONCEPT_REC.lex_len, 5
    jne gc_find_next

    mov edx, [rax].CONCEPT_REC.lex_offset

    mov ecx, [rbx].GENESIS_CTX.lexicon_used

    cmp edx, ecx
    jae gc_fail

    sub ecx, edx
    cmp ecx, 5
    jb gc_fail

    mov rax, [rbx].GENESIS_CTX.pLexicon
    add rax, rdx

    cmp DWORD PTR [rax], 68706C61h
    jne gc_find_next

    cmp BYTE PTR [rax+4], 'a'
    jne gc_find_next

    jmp gc_alpha_found

gc_find_next:

    inc r10d
    jmp gc_find_alpha

gc_alpha_found:

    ; Preserve the row's end pointer and original value.

    mov r12, [rbx].GENESIS_CTX.pRowPtr

    lea r12, [r12+r10*4+4]

    mov r13d, DWORD PTR [r12]

    ; Force the selected row end beyond edge_count.

    mov eax, [rbx].GENESIS_CTX.edge_count
    inc eax

    mov DWORD PTR [r12], eax

    GC_CALL q_alpha, q_alpha_len, OUT_BYTES, 10

    ; Restore the original state before inspecting the result.

    mov DWORD PTR [r12], r13d

    GC_CHECK GR_GRAPH, OUT_BYTES

    GC_UNCHANGED

    ; --------------------------------------------------------
    ; Stage 11: Query remains functional after negative tests.
    ; --------------------------------------------------------

    GC_CALL q_alpha, q_alpha_len, OUT_BYTES, 11
    GC_CHECK GR_OK, OUT_BYTES

    mov eax, DWORD PTR [first_length]

    cmp DWORD PTR [test_response+GR_WRITTEN], eax
    jne gc_fail

    mov ecx, eax
    inc ecx

    lea rsi, first_response
    lea rdi, test_output

    cld
    repe cmpsb

    jne gc_fail

    GC_UNCHANGED

    ; --------------------------------------------------------
    ; Stage 12: Final memory-boundary verification.
    ; --------------------------------------------------------

    mov r15d, 12

    call gc_guards

    cmp eax, 1
    jne gc_fail

    lea rcx, test_ctx

    call Genesis_Destroy

    xor ecx, ecx
    jmp gc_exit

gc_fail:

    mov ecx, r15d

gc_exit:

    call ExitProcess

    add rsp, 20h

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

mainCRTStartup ENDP

END

```

## **2. Assemble and execute the actual production modules**

From the Visual Studio x64 developer PowerShell environment:

```
Set-Location F:\rawrxd

$source = Join-Path $PWD "src\asm\genesis"
$build = Join-Path $PWD "gc01_acceptance_build"

New-Item -ItemType Directory -Force $build | Out-Null

$fixture = @"
alpha is beta.
beta has gamma.
"@

[System.IO.File]::WriteAllText(
    (Join-Path $build "gc01_learn.txt"),
    $fixture,
    [System.Text.Encoding]::ASCII
)

$modules = @(
    "genesis_runtime"
    "genesis_learn"
    "genesis_csr_ramf"
    "genesis_query_response"
    "genesis_print_bridge"
)

$objects = @()

foreach ($module in $modules) {
    $object = Join-Path $build "$module.obj"
    $assembly = Join-Path $source "$module.asm"

    & ml64 /nologo /W3 /WX /c `
        "/I$source" "/Fo$object" $assembly

    if ($LASTEXITCODE -ne 0) {
        throw "Assembly failed: $module"
    }

    $objects += $object
}

$harness = Join-Path $build "gc01_acceptance.obj"

& ml64 /nologo /W3 /WX /c `
    "/I$source" "/Fo$harness" `
    tests\genesis_query_response_acceptance.asm

if ($LASTEXITCODE -ne 0) {
    throw "GC01 harness assembly failed"
}

$exe = Join-Path $build "gc01_acceptance.exe"

& link /nologo /nodefaultlib `
    /machine:x64 `
    /subsystem:console `
    /entry:mainCRTStartup `
    "/out:$exe" `
    $harness $objects kernel32.lib

if ($LASTEXITCODE -ne 0) {
    throw "GC01 acceptance linkage failed"
}

Push-Location $build

try {
    & $exe
    $result = $LASTEXITCODE

    Write-Host "GC01_ACCEPTANCE_EXIT=$result"

    Get-FileHash $exe -Algorithm SHA256
}
finally {
    Pop-Location
}
```

The harness calls the production learner to acquire its facts from a text file. The expected answers are independent assertions in the harness, not answers embedded into the response engine.

## **3. Expected learned-context response**

Learned fixture

**alpha is beta.**

**beta has gamma.**

**Query:** What is alpha?

Learned graph (stored relations):\
alpha --is-a--> beta\
beta --has-part--> gamma

Required response lines. Additional learned transition edges are permitted.

The acceptance test requires both typed relationships, rather than accepting any nonempty output.

## **4. Exact executable exit-code mapping**

| Exit  | Acceptance gate                                |
| ----- | ---------------------------------------------- |
| **0** | **All harness stages passed**                  |
| 1     | Response descriptor ABI size                   |
| 2     | Genesis context initialization                 |
| 3     | Actual text learning                           |
| 4     | CSR compaction                                 |
| 5     | Learned relationships and two-hop retrieval    |
| 6     | Natural query grammar and deterministic output |
| 7     | Unknown-subject abstention                     |
| 8     | Eight-byte output capacity rejection           |
| 9     | One-byte output capacity rejection             |
| 10    | Malformed CSR rejection                        |
| 11    | Correct response after negative tests          |
| 12    | Final memory-boundary verification             |

Context and learned-region fingerprints are checked after each query test. Fixed canaries and bytes beyond the declared output capacity are also checked.

## **5. Additional GC01 certification gates**

**GC01 certification checklist**

**0/12**

Production learner acquires the external fixture

Response API returns both learned typed relations

Natural query and exact subject produce identical output

Unknown subject produces explicit abstention

Undersized output is rejected

Output canaries and unused capacity remain intact

Malformed CSR is rejected

Learned-state fingerprints remain unchanged

Executable returns zero

Response object contains no console or external model calls

Existing unified V3 closure remains 13/13

Frozen R09 parity remains 3/3

## **6. Current implementation boundary**

```
GC01_RESPONSE_SOURCE=PRESENT
GC01_RESPONSE_ASSEMBLY=PASS_REPORTED
GC01_ACCEPTANCE_HARNESS=SUPPLIED

REAL_LEARNER_REQUIRED=1
MOCK_KNOWLEDGE=0
HARDCODED_ENGINE_ANSWERS=0
CONSOLE_CAPTURE=0
BACKEND_FALLBACK=0
NEW_EXTERNAL_DEPENDENCIES=0

GC01_RUNTIME_ACCEPTANCE=PEND
