INCLUDE genesis_g19.inc
INCLUDE genesis_epistemic_format.inc
EXTERN CreateFileW:PROC
EXTERN WriteFile:PROC
EXTERN FlushFileBuffers:PROC
EXTERN CloseHandle:PROC
EXTERN GetLastError:PROC
EXTERN ReadFile:PROC
EXTERN GetFileSizeEx:PROC
EXTERN Gv3_EpiClear:PROC
EXTERN Gv3_EpiSeal:PROC
EXTERN Gv3_EpiCheck:PROC
EPI_OK EQU 0
EPI_ERR_ARGS EQU 1
EPI_ERR_CAPACITY EQU 2
EPI_ERR_FORMAT EQU 3

.CODE
; RCX=store, RDX=destination, R8D=capacity, R9=written pointer.
PUBLIC GenesisEpistemicBuild
GenesisEpistemicBuild PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    push r12
    .PUSHREG r12
    sub rsp,38h
    .ALLOCSTACK 38h
    .ENDPROLOG
    test rcx,rcx
    jz build_bad
    test rdx,rdx
    jz build_bad
    test r9,r9
    jz build_bad
    mov DWORD PTR [r9],0
    mov rbx,rcx
    mov rdi,rdx
    mov [rsp+20h],rdx
    mov [rsp+28h],r9
    xor r12d,r12d
    add r12d,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses
    add r12d,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_checks
    add r12d,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_evidence
    add r12d,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_strategies
    imul r12,64
    add r12,GEPI_PAYLOAD_OFFSET
    mov r8d,r8d
    cmp r12,r8
    ja build_capacity
    mov rcx,rdi
    call Gv3_EpiClear
    mov rdx,[rsp+20h]
    mov DWORD PTR [rdi].GEPI_HDR.magic,GEPI_MAGIC
    mov WORD PTR [rdi].GEPI_HDR.version,GEPI_VERSION
    mov WORD PTR [rdi].GEPI_HDR.header_size,GEPI_HEADER_SIZE
    mov DWORD PTR [rdi].GEPI_HDR.section_count,4
    mov QWORD PTR [rdi].GEPI_HDR.generation,0
    mov QWORD PTR [rdi].GEPI_HDR.total_file_size,r12
    mov QWORD PTR [rdi].GEPI_HDR.directory_offset,80h
    mov QWORD PTR [rdi].GEPI_HDR.first_payload_off,GEPI_PAYLOAD_OFFSET
    lea rdi,[rdi+GEPI_PAYLOAD_OFFSET]
    mov rsi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pHypotheses
    mov ecx,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses
    imul ecx,8
    rep movsq
    mov rsi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pChecks
    mov ecx,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_checks
    imul ecx,8
    rep movsq
    mov rsi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pEvidence
    mov ecx,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_evidence
    imul ecx,8
    rep movsq
    mov rsi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pStrategies
    mov ecx,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_strategies
    imul ecx,8
    rep movsq
    ; Build four descriptors after payload copy so their offsets are fixed.
    mov rdi,rdx
    mov DWORD PTR [rdi+80h].GEPI_SEC_DESC.section_id,1
    mov QWORD PTR [rdi+80h].GEPI_SEC_DESC.file_offset,GEPI_PAYLOAD_OFFSET
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses
    imul eax,64
    mov DWORD PTR [rdi+80h].GEPI_SEC_DESC.byte_length,eax
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses
    mov DWORD PTR [rdi+80h].GEPI_SEC_DESC.record_count,eax
    mov DWORD PTR [rdi+80h].GEPI_SEC_DESC.record_stride,64
    mov DWORD PTR [rdi+0B0h].GEPI_SEC_DESC.section_id,2
    mov QWORD PTR [rdi+0B0h].GEPI_SEC_DESC.file_offset,GEPI_PAYLOAD_OFFSET
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses
    imul eax,64
    add QWORD PTR [rdi+0B0h].GEPI_SEC_DESC.file_offset,rax
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_checks
    mov DWORD PTR [rdi+0B0h].GEPI_SEC_DESC.record_count,eax
    imul eax,64
    mov DWORD PTR [rdi+0B0h].GEPI_SEC_DESC.byte_length,eax
    mov DWORD PTR [rdi+0B0h].GEPI_SEC_DESC.record_stride,64
    mov DWORD PTR [rdi+0E0h].GEPI_SEC_DESC.section_id,3
    mov QWORD PTR [rdi+0E0h].GEPI_SEC_DESC.file_offset,GEPI_PAYLOAD_OFFSET
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses
    add eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_checks
    imul eax,64
    add QWORD PTR [rdi+0E0h].GEPI_SEC_DESC.file_offset,rax
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_evidence
    mov DWORD PTR [rdi+0E0h].GEPI_SEC_DESC.record_count,eax
    imul eax,64
    mov DWORD PTR [rdi+0E0h].GEPI_SEC_DESC.byte_length,eax
    mov DWORD PTR [rdi+0E0h].GEPI_SEC_DESC.record_stride,64
    mov DWORD PTR [rdi+110h].GEPI_SEC_DESC.section_id,4
    mov QWORD PTR [rdi+110h].GEPI_SEC_DESC.file_offset,GEPI_PAYLOAD_OFFSET
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses
    add eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_checks
    add eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_evidence
    imul eax,64
    add QWORD PTR [rdi+110h].GEPI_SEC_DESC.file_offset,rax
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_strategies
    mov DWORD PTR [rdi+110h].GEPI_SEC_DESC.record_count,eax
    imul eax,64
    mov DWORD PTR [rdi+110h].GEPI_SEC_DESC.byte_length,eax
    mov DWORD PTR [rdi+110h].GEPI_SEC_DESC.record_stride,64
    mov rcx,[rsp+20h]
    call Gv3_EpiSeal
    mov r9,[rsp+28h]
    mov DWORD PTR [r9],r12d
    xor eax,eax
    jmp build_done
build_bad: mov eax,EPI_ERR_ARGS
    jmp build_done
build_capacity: mov eax,EPI_ERR_CAPACITY
build_done:
    add rsp,38h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
GenesisEpistemicBuild ENDP

; RCX=container, EDX=available bytes. Checks structure and both SHA-256 digests.
PUBLIC GenesisEpistemicValidate
GenesisEpistemicValidate PROC FRAME
    sub rsp,28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    mov edx,edx
    test rcx,rcx
    jz validate_bad
    cmp edx,GEPI_PAYLOAD_OFFSET
    jb validate_bad
    cmp DWORD PTR [rcx].GEPI_HDR.magic,GEPI_MAGIC
    jne validate_bad
    cmp WORD PTR [rcx].GEPI_HDR.version,GEPI_VERSION
    jne validate_bad
    cmp WORD PTR [rcx].GEPI_HDR.header_size,GEPI_HEADER_SIZE
    jne validate_bad
    cmp DWORD PTR [rcx].GEPI_HDR.section_count,4
    jne validate_bad
    mov rax,QWORD PTR [rcx].GEPI_HDR.total_file_size
    cmp rax,rdx
    ja validate_bad
    cmp QWORD PTR [rcx].GEPI_HDR.directory_offset,80h
    jne validate_bad
    cmp QWORD PTR [rcx].GEPI_HDR.first_payload_off,GEPI_PAYLOAD_OFFSET
    jne validate_bad
    call Gv3_EpiCheck
    add rsp,28h
    ret
validate_bad:
    mov eax,EPI_ERR_FORMAT
    add rsp,28h
    ret
GenesisEpistemicValidate ENDP

; RCX=store, RDX=pathW, R8=scratch, R9D=scratch capacity.
; Bounded durable save; caller owns scratch storage and path lifetime.
PUBLIC GenesisEpistemicSaveFile
GenesisEpistemicSaveFile PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    push r12
    .PUSHREG r12
    sub rsp,48h
    .ALLOCSTACK 48h
    .ENDPROLOG
    test rcx,rcx
    jz save_bad
    test rdx,rdx
    jz save_bad
    test r8,r8
    jz save_bad
    mov rbx,rcx
    mov r12,rdx
    mov rdi,r8
    mov r11d,r9d
    lea r9,[rsp+40h]
    mov DWORD PTR [rsp+40h],0
    mov rcx,rbx
    mov rdx,rdi
    mov r8d,r11d
    call GenesisEpistemicBuild
    test eax,eax
    jnz save_done
    mov rcx,r12
    mov edx,40000000h
    mov r8d,1
    xor r9d,r9d
    mov QWORD PTR [rsp+20h],2
    mov QWORD PTR [rsp+28h],80h
    mov QWORD PTR [rsp+30h],0
    call CreateFileW
    cmp rax,-1
    jne save_open_ok
    call GetLastError
    add eax,1000h
    jmp save_done
save_open_ok:
    mov QWORD PTR [rsp+38h],rax
    mov rcx,rax
    mov rdx,rdi
    mov r8d,DWORD PTR [rsp+40h]
    lea r9,[rsp+44h]
    mov DWORD PTR [rsp+44h],0
    mov QWORD PTR [rsp+20h],0
    call WriteFile
    test eax,eax
    jz save_close_fail
    mov eax,DWORD PTR [rsp+44h]
    cmp eax,DWORD PTR [rsp+40h]
    jne save_close_fail
    mov rcx,QWORD PTR [rsp+38h]
    call FlushFileBuffers
    test eax,eax
    jz save_close_fail
    mov rcx,QWORD PTR [rsp+38h]
    call CloseHandle
    xor eax,eax
    jmp save_done
save_close_fail:
    mov rcx,QWORD PTR [rsp+38h]
    call CloseHandle
save_bad:
    mov eax,EPI_ERR_ARGS
save_done:
    add rsp,48h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
GenesisEpistemicSaveFile ENDP

; RCX=pathW, RDX=scratch, R8D=scratch capacity.
; Reopens and validates one complete GEPI image without mutating a store.
PUBLIC GenesisEpistemicReopenValidate
GenesisEpistemicReopenValidate PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    push r12
    .PUSHREG r12
    sub rsp,58h
    .ALLOCSTACK 58h
    .ENDPROLOG
    test rcx,rcx
    jz reopen_bad
    test rdx,rdx
    jz reopen_bad
    mov r12,rcx
    mov rdi,rdx
    mov esi,r8d
    mov rcx,r12
    mov edx,80000000h
    mov r8d,1
    xor r9d,r9d
    mov QWORD PTR [rsp+20h],3
    mov QWORD PTR [rsp+28h],80h
    mov QWORD PTR [rsp+30h],0
    call CreateFileW
    cmp rax,-1
    je reopen_bad
    mov rbx,rax
    mov rcx,rbx
    lea rdx,[rsp+40h]
    call GetFileSizeEx
    test eax,eax
    jz reopen_close_bad
    cmp QWORD PTR [rsp+40h],0
    jle reopen_close_bad
    cmp QWORD PTR [rsp+40h],0FFFFFFFFh
    ja reopen_close_bad
    mov eax,DWORD PTR [rsp+40h]
    cmp eax,esi
    ja reopen_close_bad
    mov rcx,rbx
    mov rdx,rdi
    mov r8d,eax
    lea r9,[rsp+48h]
    mov DWORD PTR [rsp+48h],0
    mov QWORD PTR [rsp+20h],0
    call ReadFile
    test eax,eax
    jz reopen_close_bad
    mov eax,DWORD PTR [rsp+48h]
    cmp eax,DWORD PTR [rsp+40h]
    jne reopen_close_bad
    mov rcx,rdi
    mov edx,eax
    call GenesisEpistemicValidate
    test eax,eax
    jnz reopen_close_bad
    mov eax,DWORD PTR [rsp+48h]
    cmp QWORD PTR [rdi].GEPI_HDR.total_file_size,rax
    jne reopen_close_bad
    mov rcx,rbx
    call CloseHandle
    xor eax,eax
    jmp reopen_done
reopen_close_bad:
    mov rcx,rbx
    call CloseHandle
reopen_bad:
    mov eax,EPI_ERR_FORMAT
reopen_done:
    add rsp,58h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
GenesisEpistemicReopenValidate ENDP

; RCX=store, RDX=validated GEPI image, R8D=image bytes.
; Validation completes before any live-store counts are published.
PUBLIC GenesisEpistemicRestore
GenesisEpistemicRestore PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    push r12
    .PUSHREG r12
    push r13
    .PUSHREG r13
    sub rsp,20h
    .ALLOCSTACK 20h
    .ENDPROLOG
    test rcx,rcx
    jz restore_bad
    test rdx,rdx
    jz restore_bad
    mov rbx,rcx
    mov rsi,rdx
    mov r12,rdx
    mov r13d,r8d
    mov rcx,rsi
    mov rcx,r12
    mov edx,r13d
    call GenesisEpistemicValidate
    test eax,eax
    jnz restore_bad
    mov eax,DWORD PTR [rsi].GEPI_HDR.total_file_size
    cmp eax,r13d
    ja restore_bad
    mov eax,DWORD PTR [rsi+80h].GEPI_SEC_DESC.record_count
    cmp eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.cap_hypotheses
    ja restore_full
    mov eax,DWORD PTR [rsi+0B0h].GEPI_SEC_DESC.record_count
    cmp eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.cap_checks
    ja restore_full
    mov eax,DWORD PTR [rsi+0E0h].GEPI_SEC_DESC.record_count
    cmp eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.cap_evidence
    ja restore_full
    mov eax,DWORD PTR [rsi+110h].GEPI_SEC_DESC.record_count
    cmp eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.cap_strategies
    ja restore_full
    mov rdi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pHypotheses
    mov rax,QWORD PTR [r12+80h].GEPI_SEC_DESC.file_offset
    add rax,r12
    mov rsi,rax
    mov ecx,DWORD PTR [r12+80h].GEPI_SEC_DESC.record_count
    imul ecx,8
    rep movsq
    mov rsi,r12
    mov rdi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pChecks
    mov rax,QWORD PTR [r12+0B0h].GEPI_SEC_DESC.file_offset
    add rax,r12
    mov rsi,rax
    mov ecx,DWORD PTR [r12+0B0h].GEPI_SEC_DESC.record_count
    imul ecx,8
    rep movsq
    mov rsi,r12
    mov rdi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pEvidence
    mov rax,QWORD PTR [r12+0E0h].GEPI_SEC_DESC.file_offset
    add rax,r12
    mov rsi,rax
    mov ecx,DWORD PTR [r12+0E0h].GEPI_SEC_DESC.record_count
    imul ecx,8
    rep movsq
    mov rsi,r12
    mov rdi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pStrategies
    mov rax,QWORD PTR [r12+110h].GEPI_SEC_DESC.file_offset
    add rax,r12
    mov rsi,rax
    mov ecx,DWORD PTR [r12+110h].GEPI_SEC_DESC.record_count
    imul ecx,8
    rep movsq
    mov rsi,r12
    mov eax,DWORD PTR [rsi+80h].GEPI_SEC_DESC.record_count
    mov DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses,eax
    mov eax,DWORD PTR [rsi+0B0h].GEPI_SEC_DESC.record_count
    mov DWORD PTR [rbx].GENESIS_REASONING_STORE.count_checks,eax
    mov eax,DWORD PTR [rsi+0E0h].GEPI_SEC_DESC.record_count
    mov DWORD PTR [rbx].GENESIS_REASONING_STORE.count_evidence,eax
    mov eax,DWORD PTR [rsi+110h].GEPI_SEC_DESC.record_count
    mov DWORD PTR [rbx].GENESIS_REASONING_STORE.count_strategies,eax
    xor eax,eax
    jmp restore_done
restore_bad: mov eax,EPI_ERR_FORMAT
    jmp restore_done
restore_full: mov eax,EPI_ERR_CAPACITY
restore_done:
    add rsp,20h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
GenesisEpistemicRestore ENDP
END
