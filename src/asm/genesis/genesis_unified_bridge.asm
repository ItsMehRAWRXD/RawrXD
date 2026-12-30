; Unified ownership bridge.  The two native state layouts remain distinct;
; this owner makes that boundary explicit and prevents unsafe casts.
OPTION CASEMAP:NONE
INCLUDE genesis_g19.inc

PUBLIC Genesis_UnifiedSize
PUBLIC Genesis_UnifiedInit
PUBLIC Genesis_UnifiedValidate
PUBLIC Genesis_UnifiedRespond
PUBLIC Genesis_UnifiedDestroy
PUBLIC Genesis_UnifiedBindMap
PUBLIC Genesis_UnifiedMapConcept

UB_G19       EQU 00h
UB_CORE      EQU 08h
UB_COREBYTES EQU 10h
UB_FLAGS     EQU 18h
UB_STATUS    EQU 1Ch
UB_BYTES     EQU 20h
UB_MAPF      EQU 20h
UB_MAPR      EQU 28h
UB_MAPCAP    EQU 30h
UB_GENERATION EQU 34h
UB_ACTIVE    EQU 40h
UB_TOTAL     EQU 48h

EXTERN GenesisSize:PROC
EXTERN GenesisInit:PROC
EXTERN Genesis_QueryResponse:PROC
EXTERN GenesisDictIntern:PROC

.code

Genesis_UnifiedSize PROC
    mov eax, UB_TOTAL
    ret
Genesis_UnifiedSize ENDP

Genesis_UnifiedInit PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    mov rbx, rcx
    test rbx, rbx
    jz ub_init_bad
    test rdx, rdx
    jz ub_init_bad
    test r8, r8
    jz ub_init_bad
    mov rax, r9
    mov [rbx+UB_G19], rdx
    mov [rbx+UB_CORE], r8
    mov [rbx+UB_COREBYTES], r9d
    mov DWORD PTR [rbx+UB_FLAGS], 0
    mov DWORD PTR [rbx+UB_STATUS], 0
    xor eax, eax
    mov [rbx+UB_MAPF], rax
    mov [rbx+UB_MAPR], rax
    mov [rbx+UB_MAPCAP], rax
    mov [rbx+UB_ACTIVE], rax
    mov rcx, rdx
    call Genesis_Create
    test eax, eax
    jnz ub_init_fail
    mov rcx, r8
    call GenesisSize
    mov r9d, DWORD PTR [rbx+UB_COREBYTES]
    cmp r9, rax
    jb ub_init_fail_destroy
    mov rcx, [rbx+UB_CORE]
    call GenesisInit
    cmp eax, 1
    jne ub_init_fail_destroy
    mov DWORD PTR [rbx+UB_FLAGS], 1
    mov eax, 1
    jmp ub_done
ub_init_fail_destroy:
    mov rcx, [rbx+UB_G19]
    call Genesis_Destroy
ub_init_fail:
    mov DWORD PTR [rbx+UB_STATUS], 1
ub_init_bad:
    xor eax, eax
ub_done:
    add rsp, 20h
    pop rbx
    ret
Genesis_UnifiedInit ENDP

Genesis_UnifiedValidate PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    xor eax, eax
    test rcx, rcx
    jz ub_validate_done
    cmp DWORD PTR [rcx+UB_FLAGS], 1
    jne ub_validate_done
    mov rcx, [rcx+UB_G19]
    call Genesis_Verify
    test eax, eax
    setz al
    movzx eax, al
ub_validate_done:
    add rsp, 28h
    ret
Genesis_UnifiedValidate ENDP

; RCX = unified owner, RDX = UTF-16 query, R8D = code units, R9 = GenesisResponse
Genesis_UnifiedRespond PROC
    test rcx, rcx
    jz ub_respond_bad
    cmp DWORD PTR [rcx+UB_FLAGS], 1
    jne ub_respond_bad
    mov rcx, [rcx+UB_G19]
    jmp Genesis_QueryResponse
ub_respond_bad:
    mov eax, -1
    ret
Genesis_UnifiedRespond ENDP

; RCX = owner, RDX = DWORD[ramf_capacity] forward map,
; R8 = DWORD[cognitive_capacity] reverse map, R9D = capacity.
Genesis_UnifiedBindMap PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    mov rbx, rcx
    test rbx, rbx
    jz ub_map_bad
    test rdx, rdx
    jz ub_map_bad
    test r8, r8
    jz ub_map_bad
    test r9d, r9d
    jz ub_map_bad
    mov [rbx+UB_MAPF], rdx
    mov [rbx+UB_MAPR], r8
    mov [rbx+UB_MAPCAP], r9d
    mov rdi, rdx
    mov ecx, r9d
    mov eax, 0FFFFFFFFh
    rep stosd
    mov rdi, r8
    mov ecx, r9d
    rep stosd
    mov DWORD PTR [rbx+UB_GENERATION], 0
    mov eax, 1
    jmp ub_map_done
ub_map_bad:
    xor eax, eax
ub_map_done:
    add rsp, 20h
    pop rdi
    pop rsi
    pop rbx
    ret
Genesis_UnifiedBindMap ENDP

; RCX = owner, EDX = authoritative RAMF concept ID,
; R8 = exact UTF-8 token bytes, R9D = token length.
; Returns cognitive ID, or -1.  Mapping is published only after both
; directions have been written successfully.
Genesis_UnifiedMapConcept PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    mov rbx, rcx
    mov esi, edx
    mov rdi, r8
    test rbx, rbx
    jz ub_mapc_bad
    cmp DWORD PTR [rbx+UB_FLAGS], 1
    jne ub_mapc_bad
    cmp esi, DWORD PTR [rbx+UB_MAPCAP]
    jae ub_mapc_bad
    cmp QWORD PTR [rbx+UB_MAPF], 0
    je ub_mapc_bad
    cmp QWORD PTR [rbx+UB_MAPR], 0
    je ub_mapc_bad
    mov r11, [rbx+UB_MAPF]
    mov eax, DWORD PTR [r11+rsi*4]
    cmp eax, 0FFFFFFFFh
    jne ub_mapc_done
    mov rcx, [rbx+UB_CORE]
    mov rdx, rdi
    mov r8d, r9d
    call GenesisDictIntern
    cmp rax, -1
    je ub_mapc_bad
    cmp eax, DWORD PTR [rbx+UB_MAPCAP]
    jae ub_mapc_bad
    mov r11, [rbx+UB_MAPF]
    mov DWORD PTR [r11+rsi*4], eax
    mov r10d, esi
    mov r11, [rbx+UB_MAPR]
    mov DWORD PTR [r11+rax*4], r10d
ub_mapc_done:
    mov r11, [rbx+UB_MAPF]
    mov eax, DWORD PTR [r11+rsi*4]
    jmp ub_mapc_exit
ub_mapc_bad:
    mov eax, -1
ub_mapc_exit:
    add rsp, 20h
    pop rdi
    pop rsi
    pop rbx
    ret
Genesis_UnifiedMapConcept ENDP

Genesis_UnifiedDestroy PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    mov rbx, rcx
    test rbx, rbx
    jz ub_destroy_done
    cmp DWORD PTR [rbx+UB_FLAGS], 1
    jne ub_destroy_done
    mov rcx, [rbx+UB_G19]
    call Genesis_Destroy
    mov DWORD PTR [rbx+UB_FLAGS], 0
ub_destroy_done:
    add rsp, 20h
    pop rbx
    ret
Genesis_UnifiedDestroy ENDP

END
