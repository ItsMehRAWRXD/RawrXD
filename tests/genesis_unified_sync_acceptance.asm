OPTION CASEMAP:NONE
INCLUDE genesis_g19.inc

EXTERN Genesis_Create:PROC
EXTERN Genesis_Destroy:PROC
EXTERN Genesis_LearnText:PROC
EXTERN Genesis_CompactCsr:PROC
EXTERN Genesis_UnifiedSync:PROC
EXTERN Genesis_UnifiedProjectionInit:PROC
EXTERN Genesis_UnifiedProjectionValidate:PROC
EXTERN Genesis_UnifiedProjectionBindEdgeProvenance:PROC
EXTERN ExitProcess:PROC

.const
fixture_path DW 'g','c','0','1','_','l','e','a','r','n','.','t','x','t',0

.data
ALIGN 8
source_ctx GENESIS_CTX <>
owner_ctx GENESIS_CTX <>
candidate_desc db 104 dup(0)
candidate_arena db 67648 dup(0)
candidate_mapf dd 1024 dup(0FFFFFFFFh)
candidate_mapr dd 1024 dup(0FFFFFFFFh)
candidate_prov db 65536 dup(0)
candidate_edge_prov dd 2048 dup(0)
owner_core db 67648 dup(0)
owner db 88 dup(0)

.code
PUBLIC mainCRTStartup
mainCRTStartup PROC
    sub rsp, 58h
    lea rcx, source_ctx
    call Genesis_Create
    test eax, eax
    jnz bad1
    lea rax, source_ctx
    mov QWORD PTR [owner], rax
    mov DWORD PTR [owner+18h], 1
    lea rcx, source_ctx
    lea rdx, fixture_path
    call Genesis_LearnText
    test eax, eax
    jnz bad2
    lea rcx, source_ctx
    call Genesis_CompactCsr
    test eax, eax
    jnz bad3
    lea rcx, candidate_desc
    lea rdx, candidate_arena
    mov r8d, 67648
    lea r9, candidate_mapf
    lea rax, candidate_mapr
    mov [rsp+20h], rax
    lea rax, candidate_prov
    mov [rsp+28h], rax
    mov QWORD PTR [rsp+30h], 65536
    call Genesis_UnifiedProjectionInit
    test eax, eax
    jz bad4
    ; Missing edge-provenance storage is a real transaction precondition
    ; failure.  It must reject before publication.
    lea rcx, owner
    lea rdx, candidate_desc
    call Genesis_UnifiedSync
    cmp eax, -5
    jne bad20
    lea rcx, candidate_desc
    lea rdx, candidate_edge_prov
    mov r8d, 2048
    call Genesis_UnifiedProjectionBindEdgeProvenance
    test eax, eax
    jz bad18
    ; The owner layout used by the bridge begins with a GENESIS_CTX pointer.
    lea rcx, owner
    lea rdx, candidate_desc
    call Genesis_UnifiedSync
    cmp eax, 1
    jne bad5
    cmp QWORD PTR [candidate_arena], 0
    je bad7
    cmp QWORD PTR [candidate_arena+8], 0
    je bad8
    cmp DWORD PTR [candidate_mapf], 0FFFFFFFFh
    je bad9
    mov eax, DWORD PTR [source_ctx+GENESIS_CTX.concept_count]
    cmp rax, QWORD PTR [candidate_arena]
    jne bad10
    ; Edges sharing endpoints are merged by the cognitive arena.
    mov eax, DWORD PTR [source_ctx+GENESIS_CTX.edge_count]
    cmp QWORD PTR [candidate_arena+8], rax
    ja bad11
    mov rax, QWORD PTR [source_ctx+GENESIS_CTX.authoritative_generation]
    cmp rax, QWORD PTR [candidate_desc+30h]
    jne bad12
    xor r12d, r12d
    mov r13d, DWORD PTR [source_ctx+GENESIS_CTX.concept_count]
identity_compare:
    cmp r12d, r13d
    jae identity_done
    mov rsi, QWORD PTR [candidate_desc+10h]
    mov eax, DWORD PTR [rsi+r12*4]
    cmp eax, 0FFFFFFFFh
    je bad14
    mov rdi, QWORD PTR [candidate_desc+18h]
    cmp DWORD PTR [rdi+rax*4], r12d
    jne bad14
    inc r12d
    jmp identity_compare
identity_done:
    ; Verify one authoritative CSR edge survives endpoint remapping and
    ; relation-type projection.  The fixture is required to contain one edge.
    mov rsi, QWORD PTR [source_ctx+GENESIS_CTX.pRowPtr]
    mov ecx, DWORD PTR [rsi]
    mov edx, DWORD PTR [rsi+4]
    cmp ecx, edx
    jae bad15
    mov rdi, QWORD PTR [source_ctx+GENESIS_CTX.pEdges]
    imul rcx, 24
    add rdi, rcx
    mov r12d, DWORD PTR [rdi]
    movzx r13d, WORD PTR [rdi+4]
    mov rsi, QWORD PTR [candidate_desc+10h]
    mov eax, DWORD PTR [rsi]
    mov r15d, eax
    mov rsi, QWORD PTR [candidate_desc+10h]
    mov r14d, DWORD PTR [rsi+r12*4]
    mov rsi, QWORD PTR [candidate_desc+00h]
    movzx ecx, WORD PTR [rsi+41024+r15*2]
edge_match:
    cmp ecx, 0FFFFh
    je bad16
    mov rax, rcx
    imul rax, 12
    mov rsi, QWORD PTR [candidate_desc+00h]
    cmp WORD PTR [rsi+43072+rax], r14w
    jne edge_next
    cmp DWORD PTR [rsi+43072+rax+8], r13d
    jne edge_next
    jmp edge_done
edge_next:
    movzx ecx, WORD PTR [rsi+43072+rax+2]
    jmp edge_match
edge_done:
    mov rsi, QWORD PTR [source_ctx+GENESIS_CTX.pEdges]
    mov eax, DWORD PTR [rsi+0Ch]
    cmp DWORD PTR [candidate_edge_prov], eax
    jne bad19
    mov ecx, DWORD PTR [source_ctx+GENESIS_CTX.prov_count]
    imul rcx, 64
    jz provenance_done
    mov rsi, QWORD PTR [source_ctx+GENESIS_CTX.pProvenance]
    mov rdi, QWORD PTR [candidate_desc+20h]
provenance_compare:
    mov al, BYTE PTR [rsi]
    cmp al, BYTE PTR [rdi]
    jne bad13
    inc rsi
    inc rdi
    dec rcx
    jnz provenance_compare
provenance_done:
    mov QWORD PTR [source_ctx+GENESIS_CTX.authoritative_generation], 0
    lea rcx, owner
    lea rdx, candidate_desc
    call Genesis_UnifiedSync
    cmp eax, -4
    jne bad17
    mov QWORD PTR [source_ctx+GENESIS_CTX.authoritative_generation], 1
    lea rcx, candidate_desc
    call Genesis_UnifiedProjectionValidate
    test eax, eax
    jz bad6
    lea rcx, source_ctx
    call Genesis_Destroy
    xor ecx, ecx
    call ExitProcess
bad1: mov ecx, 301
    jmp done
bad2: mov ecx, 302
    jmp done
bad3: mov ecx, 303
    jmp done
bad4: mov ecx, 304
    jmp done
bad5: mov ecx, 305
    jmp done
bad6: mov ecx, 306
    jmp done
bad7: mov ecx, 307
    jmp done
bad8: mov ecx, 308
    jmp done
bad9: mov ecx, 309
    jmp done
bad10: mov ecx, 310
    jmp done
bad11: mov ecx, 311
    jmp done
bad12: mov ecx, 312
    jmp done
bad13: mov ecx, 313
    jmp done
bad14: mov ecx, 314
    jmp done
bad15: mov ecx, 315
    jmp done
bad16: mov ecx, 316
    jmp done
bad17: mov ecx, 317
    jmp done
bad18: mov ecx, 318
    jmp done
bad19: mov ecx, 319
    jmp done
bad20: mov ecx, 320
done:
    call ExitProcess
    add rsp, 58h
    ret
mainCRTStartup ENDP
END
